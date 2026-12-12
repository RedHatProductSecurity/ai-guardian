"""Host-provisioned sandbox identities; discovery never learns TLS trust."""

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import uuid

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from ai_guardian.config.utils import get_state_dir
from ai_guardian.daemon.rest_transport import (
    DaemonConnectionError,
    TLSOptions,
    _material_file,
    create_server_context,
)

CONTAINER_TLS_DIR = "/sandbox/.config/ai-guardian/container-tls"
_IDENTITY_ERROR = (
    "Container TLS identity is unavailable or invalid; check host provisioning, "
    "enrollment, and local file permissions. No daemon credentials were sent."
)


def _directory(
    path: Path, *, create: bool = False, allow_root_final: bool = False
) -> bool:
    """Reject symlinks and writable ancestors, including for missing records."""
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid identity path")
    for directory in (*reversed(path.parents), path):
        try:
            info = directory.lstat()
        except FileNotFoundError:
            if not create:
                return False
            directory.mkdir(mode=0o700, exist_ok=True)
            info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode):
            raise ValueError("Invalid identity directory")
        if os.name != "nt" and (
            info.st_uid not in {0, os.geteuid()}
            or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)
            or (
                directory == path
                and info.st_uid != os.geteuid()
                and not (allow_root_final and info.st_uid == 0)
            )
        ):
            raise ValueError("Unsafe identity directory")
    return True


def _private_material(path: Path) -> Path:
    _directory(path.parent)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        os.name != "nt" and info.st_uid != os.geteuid()
    ):
        raise ValueError("Invalid identity material")
    return _material_file(str(path), private=True)


def _mounted_material(path: Path) -> Path:
    """Validate read-only server material across rootless UID mappings."""
    _directory(path.parent, allow_root_final=True)
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode) or (
        os.name != "nt" and info.st_uid not in {0, os.geteuid()}
    ):
        raise ValueError("Invalid mounted identity material")
    return _material_file(str(path), private=True)


def _atomic_private(path: Path, content: bytes) -> None:
    fd, temporary = tempfile.mkstemp(prefix=".identity-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def _registry_path(root: Path, engine: str, container_id: str) -> Path:
    engine = Path(engine).name
    if engine not in {"docker", "podman"} or not re.fullmatch(
        r"[0-9a-fA-F]{64}", container_id
    ):
        raise ValueError("Invalid container identity")
    return root / "enrolled" / f"{engine}-{container_id.lower()}.json"


def _generate_server_identity(server: Path) -> bytes:
    """Generate the in-container server material and return its certificate."""
    _directory(server, create=True)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), True)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.IPAddress(ipaddress.ip_address("::1")),
                ]
            ),
            False,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False)
        .sign(key, hashes.SHA256())
    )
    pem = certificate.public_bytes(serialization.Encoding.PEM)
    _atomic_private(server / "server.pem", pem)
    _atomic_private(
        server / "server.key",
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ),
    )
    overlay = {
        "rest_tls": {
            "enabled": True,
            "cert_file": f"{CONTAINER_TLS_DIR}/server.pem",
            "key_file": f"{CONTAINER_TLS_DIR}/server.key",
            "client": {
                "ca_file": f"{CONTAINER_TLS_DIR}/server.pem",
                "server_name": "localhost",
                "certificate_sha256": certificate.fingerprint(hashes.SHA256()).hex(),
            },
        },
        "auth_token": secrets.token_urlsafe(32),
    }
    _atomic_private(server / "listener.json", json.dumps(overlay).encode("utf-8"))
    return pem


def prepare_container_tls() -> Path:
    """Create a fresh private bundle without reading host config or TLS keys.

    Mount only ``bundle/server`` at CONTAINER_TLS_DIR. ``bundle/trust.pem``
    remains host-owned and is never exposed to the sandbox.
    """
    try:
        root = get_state_dir().absolute() / "container-tls"
        _directory(root, create=True)
        bundle = root / uuid.uuid4().hex
        bundle.mkdir(mode=0o700)
        server = bundle / "server"
        server.mkdir(mode=0o700)
        pem = _generate_server_identity(server)
        _atomic_private(bundle / "trust.pem", pem)
        return bundle
    except (OSError, ValueError, TypeError):
        raise DaemonConnectionError(_IDENTITY_ERROR) from None


def prepare_container_tls_trust() -> Path:
    """Create a host-only trust bundle for a container-generated identity."""
    try:
        root = get_state_dir().absolute() / "container-tls"
        _directory(root, create=True)
        bundle = root / uuid.uuid4().hex
        bundle.mkdir(mode=0o700)
        return bundle
    except (OSError, ValueError, TypeError):
        raise DaemonConnectionError(_IDENTITY_ERROR) from None


def initialize_container_tls(config_path: Path, server_dir: Path) -> None:
    """Generate and apply identity entirely inside the container filesystem."""
    try:
        _generate_server_identity(server_dir)
        apply_container_tls(config_path, server_dir)
    except (OSError, ValueError, TypeError):
        raise DaemonConnectionError(_IDENTITY_ERROR) from None


def enroll_container_tls(bundle: Path, engine: str, container_id: str) -> None:
    """Enroll only an ID verified by the caller using a trusted local engine."""
    try:
        root = get_state_dir().absolute() / "container-tls"
        record = _registry_path(root, engine, container_id)
        if bundle.parent != root or not re.fullmatch(r"[0-9a-f]{32}", bundle.name):
            raise ValueError("Invalid identity bundle")
        trust = _private_material(bundle / "trust.pem")
        certificate = x509.load_pem_x509_certificate(trust.read_bytes())
        options = {
            "ca_file": str(trust),
            "server_name": "localhost",
            "certificate_sha256": certificate.fingerprint(hashes.SHA256()).hex(),
        }
        TLSOptions.from_config(options).context()
        _directory(record.parent, create=True)
        _atomic_private(record, json.dumps(options).encode("utf-8"))
    except (OSError, ValueError, TypeError):
        raise DaemonConnectionError(_IDENTITY_ERROR) from None


def container_tls_options(engine: str, container_id: str) -> dict | None:
    """Return explicit host trust, None only for a genuinely absent enrollment."""
    root = get_state_dir().absolute() / "container-tls"
    try:
        record = _registry_path(root, engine, container_id)
    except (ValueError, TypeError):
        # Legacy discovery can expose short IDs; these cannot name an enrollment.
        return None
    try:
        if not _directory(record.parent):
            return None
        try:
            record.lstat()
        except FileNotFoundError:
            return None
        options = json.loads(_private_material(record).read_text(encoding="utf-8"))
        if (
            not isinstance(options, dict)
            or set(options) != {"ca_file", "server_name", "certificate_sha256"}
            or options["server_name"] != "localhost"
            or not isinstance(options["ca_file"], str)
            or not isinstance(options["certificate_sha256"], str)
            or not re.fullmatch(r"[0-9a-f]{64}", options["certificate_sha256"])
        ):
            raise ValueError("Invalid enrollment")
        trust = Path(options["ca_file"])
        if (
            trust.name != "trust.pem"
            or trust.parent.parent != root
            or not re.fullmatch(r"[0-9a-f]{32}", trust.parent.name)
        ):
            raise ValueError("Invalid trust path")
        certificate = x509.load_pem_x509_certificate(
            _private_material(trust).read_bytes()
        )
        if (
            certificate.fingerprint(hashes.SHA256()).hex()
            != options["certificate_sha256"]
        ):
            raise ValueError("Invalid trust fingerprint")
        # The REST request builds the verified context; discovery only needs
        # the enrollment identity checks above.
        return options
    except (OSError, ValueError, TypeError):
        raise DaemonConnectionError(_IDENTITY_ERROR) from None


def apply_container_tls(config_path: Path, server_dir: Path) -> None:
    """Apply a provisioned overlay to the container's writable config only.

    The caller selects the active container config, never a host-mounted source.
    Validate the complete identity before atomically replacing any settings.
    """
    try:
        overlay = json.loads(
            _mounted_material(server_dir / "listener.json").read_text(encoding="utf-8")
        )
        if not isinstance(overlay, dict) or set(overlay) != {"rest_tls", "auth_token"}:
            raise ValueError("Invalid listener overlay")
        listener = overlay["rest_tls"]
        if (
            not isinstance(listener, dict)
            or set(listener) != {"enabled", "cert_file", "key_file", "client"}
            or listener["enabled"] is not True
            or listener["cert_file"] != f"{CONTAINER_TLS_DIR}/server.pem"
            or listener["key_file"] != f"{CONTAINER_TLS_DIR}/server.key"
            or not isinstance(overlay["auth_token"], str)
            or not re.fullmatch(r"[A-Za-z0-9_-]{43}", overlay["auth_token"])
        ):
            raise ValueError("Invalid listener identity")
        certificate_path = _mounted_material(server_dir / "server.pem")
        key_path = _mounted_material(server_dir / "server.key")
        certificate = x509.load_pem_x509_certificate(certificate_path.read_bytes())
        expected_client = {
            "ca_file": f"{CONTAINER_TLS_DIR}/server.pem",
            "server_name": "localhost",
            "certificate_sha256": certificate.fingerprint(hashes.SHA256()).hex(),
        }
        if listener["client"] != expected_client:
            raise ValueError("Invalid listener trust")
        create_server_context(
            dict(listener, cert_file=str(certificate_path), key_file=str(key_path))
        )
        TLSOptions.from_config(
            dict(expected_client, ca_file=str(certificate_path))
        ).context()
        config = json.loads(_private_material(config_path).read_text(encoding="utf-8"))
        if not isinstance(config, dict) or not isinstance(
            config.get("daemon", {}), dict
        ):
            raise ValueError("Invalid container config")
        config.setdefault("daemon", {}).update(overlay)
        _atomic_private(config_path, json.dumps(config).encode("utf-8"))
        # Engine discovery reads the local token file. Do not leave a token
        # from an earlier failed listener startup ahead of the configured one.
        from ai_guardian.daemon import get_auth_token_path

        token_path = get_auth_token_path()
        _directory(token_path.parent, create=True)
        _atomic_private(token_path, overlay["auth_token"].encode("utf-8"))
    except (OSError, ValueError, TypeError):
        raise DaemonConnectionError(_IDENTITY_ERROR) from None
