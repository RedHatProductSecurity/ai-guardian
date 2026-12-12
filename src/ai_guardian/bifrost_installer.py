"""Secure installation of the optional native Bifrost middleware plugin.

The Bifrost plugin is a separately published native artifact.  This module
only selects and installs a verified release asset; Bifrost configuration,
service lifecycle, and runtime protection verification remain operator-owned.
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import platform
import re
import stat
import tempfile
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Protocol, Tuple, cast
from urllib.parse import quote, urlsplit

import requests

from ai_guardian.bifrost_compatibility import (
    BifrostCompatibilityError,
    artifact_bindings,
    normalize_version,
    select_variant,
    validate_compatibility,
    version_in_range,
)
from ai_guardian.storage import (
    StorageError,
    check_storage_directory,
    check_storage_file,
    make_private_directory,
)
from ai_guardian.scanners.installer import _interprocess_file_lock

logger = logging.getLogger(__name__)

GITHUB_REPOSITORY = "RedHatProductSecurity/ai-guardian"
GITHUB_API_BASE = "https://api.github.com"
PLUGIN_NAME = "ai-guardian-bifrost"
PROVENANCE_ASSET = "bifrost-provenance.json"
RELEASE_TAG_RE = re.compile(r"v\d+\.\d+\.\d+")
SOURCE_SHA_RE = re.compile(r"[0-9a-f]{40}")
ATTEMPT_ID_RE = re.compile(r"[0-9a-f]{32}")
MAX_PLUGIN_BYTES = 512 * 1024 * 1024
MAX_CHECKSUM_BYTES = 8 * 1024
MAX_PROVENANCE_BYTES = 2 * 1024 * 1024
_TRUSTED_DOWNLOAD_HOSTS = frozenset(
    {
        "api.github.com",
        "github.com",
        "release-assets.githubusercontent.com",
        "objects.githubusercontent.com",
    }
)
_USER_CONTENT_ROOTS = frozenset(
    {
        "desktop",
        "documents",
        "downloads",
        "music",
        "pictures",
        "projects",
        "videos",
        "workspaces",
    }
)
_PROJECT_PATH_PARTS = frozenset(
    {".ai-guardian", ".claude", ".cursor", ".git", ".github", ".vscode"}
)


class BifrostInstallError(RuntimeError):
    """A release, compatibility, destination, or installation error."""


class BifrostReleaseClient(Protocol):
    """Minimal release-client contract used by the installer and its tests."""

    def get_release(self, tag: str) -> Dict[str, Any]:
        """Return one validated release record."""
        ...

    def download_asset(self, asset: Mapping[str, Any], *, max_bytes: int) -> bytes:
        """Return one bounded release asset payload."""
        ...


@dataclass(frozen=True)
class BifrostHost:
    """The host tuple used to select one published plugin artifact."""

    os: str
    architecture: str
    libc: str


@dataclass(frozen=True)
class BifrostInstallResult:
    """Machine-readable result of a verified Bifrost installation."""

    release: str
    host: BifrostHost
    artifact: str
    destination: Path
    plugin_path: Path
    checksum_path: Path
    sha256: str
    dry_run: bool
    downloaded: bool
    installed: bool
    already_installed: bool
    registration_snippet: str
    daemon_prerequisites: Tuple[str, ...]
    registered: bool = False
    protection_verified: bool = False
    bifrost_version: str = ""
    bifrost_revision: str = ""
    go_version: str = ""
    compatibility_range: str = ""
    tested_host_versions: Tuple[str, ...] = ()
    bifrost_build_version: str = ""

    @property
    def statuses(self) -> Dict[str, str]:
        """Return explicit lifecycle labels without implying gateway control."""
        return {
            "installed": "planned" if self.dry_run else "installed",
            "registered": "not performed",
            "protection verified": "not verified",
        }

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the result without including downloaded binary content."""
        return {
            "release": self.release,
            "bifrost_version": self.bifrost_version,
            "bifrost_revision": self.bifrost_revision,
            "go_version": self.go_version,
            "compatibility_range": self.compatibility_range,
            "tested_host_versions": list(self.tested_host_versions),
            "bifrost_build_version": self.bifrost_build_version,
            "host": {
                "os": self.host.os,
                "architecture": self.host.architecture,
                "libc": self.host.libc,
            },
            "artifact": self.artifact,
            "destination": str(self.destination),
            "plugin_path": str(self.plugin_path),
            "checksum_path": str(self.checksum_path),
            "sha256": self.sha256,
            "dry_run": self.dry_run,
            "downloaded": self.downloaded,
            "installed": self.installed,
            "already_installed": self.already_installed,
            "registered": self.registered,
            "protection_verified": self.protection_verified,
            "statuses": self.statuses,
            "registration_snippet": json.loads(self.registration_snippet),
            "daemon_prerequisites": list(self.daemon_prerequisites),
        }


def _normalize_release_tag(value: str) -> str:
    """Normalize a stable release version while rejecting moving references."""
    candidate = str(value or "").strip()
    if not candidate.startswith("v"):
        candidate = f"v{candidate}"
    if not RELEASE_TAG_RE.fullmatch(candidate):
        raise BifrostInstallError(
            "an exact stable AI Guardian release is required (for example v1.25.0)"
        )
    return candidate


def _normalize_os(value: Optional[str]) -> str:
    candidate = str(value or platform.system()).strip().lower()
    return {"windows": "windows", "win32": "windows", "darwin": "darwin"}.get(
        candidate, candidate
    )


def _normalize_architecture(value: Optional[str]) -> str:
    candidate = str(value or platform.machine()).strip().lower()
    return {
        "x86_64": "amd64",
        "x64": "amd64",
        "amd64": "amd64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }.get(candidate, candidate)


def _is_relative_to(path: Path, parent: Path) -> bool:
    try:
        path.relative_to(parent)
        return True
    except ValueError:
        return False


def _nearest_existing_parent(path: Path) -> Path:
    current = path
    while not current.exists() and current != current.parent:
        current = current.parent
    return current


def validate_destination(
    destination: Path | str,
    *,
    project_dir: Optional[Path | str] = None,
) -> Path:
    """Validate an operator-owned plugin directory before any network/write work."""
    raw = Path(os.path.expanduser(str(destination)))
    if not raw.is_absolute():
        raise BifrostInstallError(
            "Bifrost plugin destination must be an absolute operator-owned path"
        )
    if "\x00" in str(raw) or "\n" in str(raw) or "\r" in str(raw):
        raise BifrostInstallError(
            "Bifrost plugin destination contains invalid characters"
        )

    resolved = raw.resolve(strict=False)
    project = Path(project_dir or os.getcwd()).expanduser().resolve()
    if _is_relative_to(resolved, project):
        raise BifrostInstallError(
            "refusing to install the Bifrost plugin inside the current project"
        )

    home = Path.home().resolve()
    temporary_root = Path(tempfile.gettempdir()).resolve()
    if _is_relative_to(resolved, home) and not _is_relative_to(
        resolved, temporary_root
    ):
        raise BifrostInstallError(
            "refusing user-home destinations; use a protected operator-owned plugin directory"
        )

    if any(part.casefold() in _PROJECT_PATH_PARTS for part in resolved.parts):
        raise BifrostInstallError(
            "refusing a project or source-control destination for the Bifrost plugin"
        )

    if raw.exists() and raw.is_symlink():
        raise BifrostInstallError(
            "Bifrost plugin destination must not be a symbolic link"
        )
    if resolved.exists() and not resolved.is_dir():
        raise BifrostInstallError(
            f"Bifrost plugin destination is not a directory: {resolved}"
        )

    try:
        check_storage_directory(resolved, missing_ok=True)
    except StorageError as exc:
        raise BifrostInstallError(str(exc)) from exc

    relative_to_home = None
    if _is_relative_to(resolved, home):
        relative_to_home = resolved.relative_to(home)
    if relative_to_home and relative_to_home.parts:
        if relative_to_home.parts[0].casefold() in _USER_CONTENT_ROOTS:
            raise BifrostInstallError(
                "refusing a user-content destination for the Bifrost plugin"
            )

    parent = _nearest_existing_parent(resolved)
    try:
        mode = parent.stat().st_mode
    except OSError as exc:
        raise BifrostInstallError(
            f"cannot inspect Bifrost plugin destination permissions: {parent}"
        ) from exc
    if os.name != "nt" and mode & stat.S_IWOTH and not (mode & stat.S_ISVTX):
        raise BifrostInstallError(
            f"Bifrost plugin destination is under a world-writable directory: {parent}"
        )
    return resolved


def _compatibility_resource() -> Any:
    """Resolve the source-tree or wheel-bundled compatibility matrix."""
    source_path = (
        Path(__file__).resolve().parents[2] / "go/bifrost-middleware/compatibility.json"
    )
    if source_path.is_file():
        return source_path
    try:
        resource = resources.files("ai_guardian").joinpath(
            "middleware", "bifrost", "compatibility.json"
        )
        if resource.is_file():
            return resource
    except (FileNotFoundError, ModuleNotFoundError, TypeError):
        pass
    raise BifrostInstallError("Bifrost compatibility metadata is not installed")


def load_compatibility(path: Optional[Path | str] = None) -> Dict[str, Any]:
    """Load and validate the maintained Bifrost compatibility matrix."""
    source = Path(path) if path is not None else _compatibility_resource()
    try:
        if hasattr(source, "read_text"):
            metadata = json.loads(source.read_text(encoding="utf-8"))
        else:
            metadata = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, TypeError, ValueError) as exc:
        raise BifrostInstallError("Bifrost compatibility metadata is invalid") from exc

    try:
        validate_compatibility(metadata)
    except BifrostCompatibilityError as exc:
        raise BifrostInstallError(str(exc)) from exc
    return metadata


def select_host(
    metadata: Mapping[str, Any],
    *,
    bifrost_version: Optional[str] = None,
    host_os: Optional[str] = None,
    architecture: Optional[str] = None,
    libc: str = "glibc",
) -> Tuple[BifrostHost, Dict[str, Any]]:
    """Select one verified artifact or explain why the tuple is unsupported."""
    try:
        variant = select_variant(metadata, bifrost_version)
    except BifrostCompatibilityError as exc:
        raise BifrostInstallError(str(exc)) from exc
    host = BifrostHost(
        _normalize_os(host_os),
        _normalize_architecture(architecture),
        str(libc or "").strip().lower(),
    )
    for item in variant.get("platforms", []):
        if (
            item.get("os") == host.os
            and item.get("architecture") == host.architecture
            and item.get("libc") == host.libc
        ):
            return host, dict(item)

    for item in variant.get("unsupported", []):
        if (
            isinstance(item, dict)
            and item.get("os") == host.os
            and item.get("architecture") == host.architecture
        ):
            reason = item.get("reason") or "the host tuple is not supported"
            raise BifrostInstallError(
                f"Bifrost host tuple {host.os}/{host.architecture}/{host.libc} is unsupported: {reason}"
            )
    raise BifrostInstallError(
        f"no verified Bifrost artifact is published for {host.os}/{host.architecture}/{host.libc}"
    )


class GitHubReleaseClient:
    """Read-only client for the fixed AI Guardian GitHub release repository."""

    def __init__(
        self,
        *,
        repository: str = GITHUB_REPOSITORY,
        api_base: str = GITHUB_API_BASE,
        session: Optional[Any] = None,
        timeout: float = 30.0,
    ) -> None:
        if repository != GITHUB_REPOSITORY:
            raise ValueError(
                "Bifrost downloads are restricted to the AI Guardian repository"
            )
        parsed = urlsplit(api_base)
        if parsed.scheme != "https" or parsed.netloc != "api.github.com":
            raise ValueError("Bifrost downloads require the GitHub HTTPS API")
        self.repository = repository
        self.api_base = api_base.rstrip("/")
        self.session = session or requests.Session()
        self.timeout = timeout
        self.headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "ai-guardian-bifrost-installer",
        }

    def _url(self, path: str) -> str:
        return f"{self.api_base}/repos/{self.repository}/{path.lstrip('/')}"

    def _get(self, url: str, *, headers: Mapping[str, str], max_bytes: int) -> bytes:
        try:
            response = self.session.get(
                url,
                headers=dict(headers),
                timeout=self.timeout,
                allow_redirects=True,
            )
        except requests.RequestException as exc:
            raise BifrostInstallError(
                "unable to download the Bifrost release asset"
            ) from exc
        final_url = getattr(response, "url", url)
        parsed_final_url = urlsplit(str(final_url))
        if (
            parsed_final_url.scheme.lower() != "https"
            or parsed_final_url.hostname not in _TRUSTED_DOWNLOAD_HOSTS
        ):
            raise BifrostInstallError("GitHub returned an untrusted Bifrost asset host")
        if response.status_code != 200:
            raise BifrostInstallError(
                f"GitHub returned HTTP {response.status_code} for a Bifrost release request"
            )
        content_length = getattr(response, "headers", {}) or {}
        content_length = content_length.get("Content-Length")
        if content_length:
            try:
                declared_length = int(content_length)
            except (TypeError, ValueError) as exc:
                raise BifrostInstallError(
                    "GitHub returned an invalid Bifrost asset size"
                ) from exc
            if declared_length > max_bytes:
                raise BifrostInstallError(
                    "Bifrost release asset is larger than the safety limit"
                )
        chunks = []
        total = 0
        iterator = getattr(response, "iter_content", None)
        if callable(iterator):
            iterator = cast(Any, iterator)
            for chunk in iterator(1024 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total > max_bytes:
                    raise BifrostInstallError(
                        "Bifrost release asset is larger than the safety limit"
                    )
                chunks.append(bytes(chunk))
            return b"".join(chunks)
        payload = bytes(response.content)
        if len(payload) > max_bytes:
            raise BifrostInstallError(
                "Bifrost release asset is larger than the safety limit"
            )
        return payload

    def _json(self, path: str) -> Dict[str, Any]:
        payload = self._get(
            self._url(path), headers=self.headers, max_bytes=MAX_PROVENANCE_BYTES
        )
        try:
            value = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise BifrostInstallError(
                "GitHub returned invalid JSON for a Bifrost release request"
            ) from exc
        if not isinstance(value, dict):
            raise BifrostInstallError(
                "GitHub returned an invalid Bifrost release object"
            )
        return value

    def get_release(self, tag: str) -> Dict[str, Any]:
        """Fetch one completed stable release and validate its asset inventory."""
        tag = _normalize_release_tag(tag)
        release = self._json(f"releases/tags/{quote(tag, safe='')}?per_page=100")
        if (
            release.get("tag_name") != tag
            or release.get("draft") is not False
            or release.get("prerelease") is not False
        ):
            raise BifrostInstallError(
                f"AI Guardian release {tag} is not a completed stable release"
            )
        assets = release.get("assets")
        if not isinstance(assets, list) or not assets:
            raise BifrostInstallError(
                f"AI Guardian release {tag} has no published assets"
            )
        by_name: Dict[str, Dict[str, Any]] = {}
        for asset in assets:
            if not isinstance(asset, dict) or not isinstance(asset.get("name"), str):
                raise BifrostInstallError(
                    "Bifrost release contains an invalid asset entry"
                )
            name = asset["name"]
            if name != Path(name).name or not re.fullmatch(r"[A-Za-z0-9_.+-]+", name):
                raise BifrostInstallError(
                    "Bifrost release contains an unsafe asset name"
                )
            if name in by_name or asset.get("state") != "uploaded":
                raise BifrostInstallError(
                    f"Bifrost release asset {name!r} is duplicate or not fully uploaded"
                )
            by_name[name] = asset
        release["_assets_by_name"] = by_name
        return release

    def download_asset(self, asset: Mapping[str, Any], *, max_bytes: int) -> bytes:
        """Download one GitHub release asset and verify GitHub's digest metadata."""
        asset_id = asset.get("id")
        if not isinstance(asset_id, int) or asset_id <= 0:
            raise BifrostInstallError(
                "Bifrost release asset has no valid GitHub asset ID"
            )
        payload = self._get(
            self._url(f"releases/assets/{asset_id}"),
            headers={**self.headers, "Accept": "application/octet-stream"},
            max_bytes=max_bytes,
        )
        expected_size = asset.get("size")
        if isinstance(expected_size, int) and len(payload) != expected_size:
            raise BifrostInstallError(
                f"Bifrost release asset {asset.get('name', '<unknown>')} size mismatch"
            )
        digest = asset.get("digest")
        if not isinstance(digest, str) or not re.fullmatch(
            r"sha256:[0-9a-f]{64}", digest, re.ASCII
        ):
            raise BifrostInstallError(
                f"Bifrost release asset {asset.get('name', '<unknown>')} has no valid GitHub digest"
            )
        actual = hashlib.sha256(payload).hexdigest()
        if digest != f"sha256:{actual}":
            raise BifrostInstallError(
                f"Bifrost release asset {asset.get('name', '<unknown>')} GitHub digest mismatch"
            )
        return payload

    def verify_tag_source(self, tag: str, source_sha: str) -> None:
        """Resolve an annotated/lightweight tag and compare its commit exactly."""
        target = self._json(f"git/ref/tags/{quote(tag, safe='')}").get("object")
        for _ in range(4):
            if not isinstance(target, dict):
                break
            target_type = target.get("type")
            target_sha = target.get("sha")
            if target_type == "commit":
                if target_sha == source_sha:
                    return
                break
            if target_type != "tag" or not isinstance(target_sha, str):
                break
            target = self._json(f"git/tags/{quote(target_sha, safe='')}").get("object")
        raise BifrostInstallError(
            "Bifrost provenance source commit does not match the selected release tag"
        )

    def verify_workflow_run(
        self,
        tag: str,
        source_sha: str,
        run_id: str,
        run_attempt: str,
        attempt_id: str | None = None,
    ) -> None:
        """Verify the recorded successful Bifrost publication workflow attempt."""
        run = self._json(f"actions/runs/{run_id}/attempts/{run_attempt}")
        if (
            str(run.get("id")) != run_id
            or str(run.get("run_attempt")) != run_attempt
            or run.get("path", "").split("@", 1)[0]
            != ".github/workflows/bifrost-middleware.yml"
            or run.get("head_sha") != source_sha
            or run.get("head_branch") != tag
            or run.get("repository", {}).get("full_name") != GITHUB_REPOSITORY
            or run.get("event") != "workflow_dispatch"
            or (
                attempt_id is not None
                and run.get("display_title") != f"Bifrost Middleware [{attempt_id}]"
            )
            or run.get("status") != "completed"
            or run.get("conclusion") != "success"
        ):
            raise BifrostInstallError(
                "Bifrost provenance publication workflow was not a successful exact-tag run"
            )


def _parse_sidecar(payload: bytes, artifact: str) -> str:
    try:
        text = payload.decode("ascii").strip()
    except UnicodeDecodeError as exc:
        raise BifrostInstallError("Bifrost checksum sidecar is not ASCII text") from exc
    match = re.fullmatch(r"([0-9a-fA-F]{64})\s+(?:\*?)([^\s]+)", text)
    if not match or match.group(2) != artifact:
        raise BifrostInstallError(
            f"Bifrost checksum sidecar does not name the selected artifact {artifact}"
        )
    return match.group(1).lower()


def _validate_provenance(
    payload: bytes,
    *,
    release: str,
    metadata: Mapping[str, Any],
    artifact: str,
    target_version: str,
    plugin_sha256: str,
    checksum_sha256: str,
) -> Dict[str, Any]:
    try:
        record = json.loads(payload.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BifrostInstallError("Bifrost provenance asset is invalid JSON") from exc
    if not isinstance(record, dict):
        raise BifrostInstallError("Bifrost provenance asset is not an object")
    if record.get("repository") != GITHUB_REPOSITORY or record.get("tag") != release:
        raise BifrostInstallError(
            "Bifrost provenance does not match the selected release"
        )
    if not SOURCE_SHA_RE.fullmatch(str(record.get("source_sha", ""))):
        raise BifrostInstallError("Bifrost provenance has no valid source commit SHA")
    if not ATTEMPT_ID_RE.fullmatch(str(record.get("attempt_id", ""))):
        raise BifrostInstallError("Bifrost provenance has no valid release attempt ID")
    for key in ("run_id", "run_attempt"):
        if not re.fullmatch(r"[1-9]\d*", str(record.get(key, ""))):
            raise BifrostInstallError(f"Bifrost provenance has no valid {key}")
    if record.get("compatibility") != dict(metadata):
        raise BifrostInstallError(
            "Bifrost provenance compatibility metadata differs from the installed matrix"
        )
    try:
        expected_bindings = artifact_bindings(metadata)
    except (TypeError, ValueError) as exc:
        raise BifrostInstallError(
            "Bifrost provenance cannot be checked against the installed matrix"
        ) from exc
    if record.get("asset_metadata") != expected_bindings:
        raise BifrostInstallError(
            "Bifrost provenance artifact metadata differs from the installed matrix"
        )
    artifacts = record.get("artifacts")
    if not isinstance(artifacts, dict):
        raise BifrostInstallError("Bifrost provenance has no artifact inventory")
    if set(artifacts) != set(expected_bindings):
        raise BifrostInstallError(
            "Bifrost provenance artifact inventory is incomplete or unexpected"
        )
    binding = expected_bindings.get(artifact)
    if binding is None or not version_in_range(
        target_version, binding["compatibility_range"]
    ):
        raise BifrostInstallError(
            "Bifrost provenance does not cover the selected runtime version"
        )
    expected = {
        artifact: plugin_sha256,
        f"{artifact}.sha256": checksum_sha256,
    }
    if any(artifacts.get(name) != digest for name, digest in expected.items()):
        raise BifrostInstallError(
            "Bifrost provenance does not match the selected asset bytes"
        )
    return record


def _registration_snippet(plugin_path: Path) -> str:
    return json.dumps(
        {
            "plugins": [
                {
                    "path": str(plugin_path),
                    "name": PLUGIN_NAME,
                    "display_name": "AI Guardian Middleware",
                    "enabled": True,
                    "type": "llm",
                }
            ]
        },
        indent=2,
    )


def format_install_result(result: BifrostInstallResult) -> str:
    """Format operator-facing output with explicit lifecycle boundaries."""
    lines = [
        "Bifrost middleware installation",
        f"Release: {result.release}",
        f"Bifrost target: v{result.bifrost_version}",
        f"Compatibility range: {result.compatibility_range}",
        f"Build source: v{result.bifrost_build_version} ({result.bifrost_revision})",
        f"Go toolchain: {result.go_version}",
        "Tested hosts: "
        + ", ".join(f"v{version}" for version in result.tested_host_versions),
        f"Host: {result.host.os}/{result.host.architecture}/{result.host.libc}",
        f"Asset: {result.artifact}",
        f"SHA-256: {result.sha256}",
        "",
        "Status:",
        f"  installed: {result.statuses['installed']}",
        "  registered: not performed",
        "  protection verified: not verified",
        "",
        "Bifrost registration snippet (manual; no gateway config was changed):",
        result.registration_snippet,
        "",
        "Daemon prerequisites:",
    ]
    lines.extend(f"  - {item}" for item in result.daemon_prerequisites)
    if result.dry_run:
        lines.extend(
            [
                "",
                "Dry run: no destination directory or plugin files were written.",
            ]
        )
    return "\n".join(lines)


class BifrostInstaller:
    """Download, verify, and atomically install a Bifrost plugin asset."""

    def __init__(
        self,
        *,
        client: Optional[BifrostReleaseClient] = None,
        compatibility_path: Optional[Path | str] = None,
        project_dir: Optional[Path | str] = None,
        require_provenance: bool = True,
    ) -> None:
        self.client = client or GitHubReleaseClient()
        self.compatibility_path = compatibility_path
        self.project_dir = project_dir
        self.require_provenance = require_provenance

    def _prepare(
        self,
        *,
        release: str,
        destination: Path | str,
        host_os: Optional[str],
        architecture: Optional[str],
        bifrost_version: Optional[str],
        libc: str,
        force: bool,
    ) -> Tuple[
        BifrostHost,
        str,
        Path,
        Path,
        bytes,
        bytes,
        bool,
        str,
        str,
        str,
        str,
        Tuple[str, ...],
        str,
    ]:
        metadata = load_compatibility(self.compatibility_path)
        host, platform_entry = select_host(
            metadata,
            bifrost_version=bifrost_version,
            host_os=host_os,
            architecture=architecture,
            libc=libc,
        )
        artifact = str(platform_entry["artifact"])
        try:
            variant = select_variant(metadata, bifrost_version)
        except BifrostCompatibilityError as exc:
            raise BifrostInstallError(str(exc)) from exc
        bifrost = variant["bifrost"]
        toolchain = variant["toolchain"]
        target = validate_destination(destination, project_dir=self.project_dir)
        plugin_path = target / artifact
        checksum_path = target / f"{artifact}.sha256"
        release_record = self.client.get_release(release)
        release_tag = _normalize_release_tag(release)
        assets = release_record["_assets_by_name"]
        required = (artifact, f"{artifact}.sha256")
        if any(name not in assets for name in required):
            missing = ", ".join(name for name in required if name not in assets)
            raise BifrostInstallError(
                f"AI Guardian release {release_tag} is missing required Bifrost asset(s): {missing}"
            )
        if self.require_provenance and PROVENANCE_ASSET not in assets:
            raise BifrostInstallError(
                f"AI Guardian release {release_tag} is missing {PROVENANCE_ASSET}"
            )

        plugin_payload = self.client.download_asset(
            assets[artifact], max_bytes=MAX_PLUGIN_BYTES
        )
        checksum_payload = self.client.download_asset(
            assets[f"{artifact}.sha256"], max_bytes=MAX_CHECKSUM_BYTES
        )
        if not plugin_payload:
            raise BifrostInstallError("Bifrost plugin asset is empty")
        expected_sha = _parse_sidecar(checksum_payload, artifact)
        actual_sha = hashlib.sha256(plugin_payload).hexdigest()
        if expected_sha != actual_sha:
            raise BifrostInstallError(
                f"Bifrost checksum mismatch for {artifact}; installation stopped"
            )

        if PROVENANCE_ASSET in assets:
            provenance_payload = self.client.download_asset(
                assets[PROVENANCE_ASSET], max_bytes=MAX_PROVENANCE_BYTES
            )
            provenance = _validate_provenance(
                provenance_payload,
                release=release_tag,
                metadata=metadata,
                artifact=artifact,
                target_version=normalize_version(str(bifrost_version)),
                plugin_sha256=actual_sha,
                checksum_sha256=hashlib.sha256(checksum_payload).hexdigest(),
            )
            verify_tag_source = getattr(self.client, "verify_tag_source", None)
            if callable(verify_tag_source):
                verify_tag_source(release_tag, provenance["source_sha"])
            verify_workflow_run = getattr(self.client, "verify_workflow_run", None)
            if callable(verify_workflow_run):
                verify_workflow_run(
                    release_tag,
                    provenance["source_sha"],
                    str(provenance["run_id"]),
                    str(provenance["run_attempt"]),
                    str(provenance["attempt_id"]),
                )

        if plugin_path.is_symlink() or checksum_path.is_symlink():
            raise BifrostInstallError(
                "existing Bifrost plugin files must not be symbolic links"
            )
        existing_plugin = plugin_path.exists()
        existing_checksum = checksum_path.exists()
        if existing_plugin and not plugin_path.is_file():
            raise BifrostInstallError(
                f"Existing Bifrost plugin path is not a file: {plugin_path}"
            )
        if existing_checksum and not checksum_path.is_file():
            raise BifrostInstallError(
                f"Existing Bifrost checksum path is not a file: {checksum_path}"
            )
        try:
            if existing_plugin:
                check_storage_file(plugin_path)
            if existing_checksum:
                check_storage_file(checksum_path)
        except StorageError as exc:
            raise BifrostInstallError(str(exc)) from exc
        try:
            if existing_plugin and plugin_path.stat().st_size > MAX_PLUGIN_BYTES:
                raise BifrostInstallError(
                    "existing Bifrost plugin is larger than the safety limit"
                )
            if existing_checksum and checksum_path.stat().st_size > MAX_CHECKSUM_BYTES:
                raise BifrostInstallError(
                    "existing Bifrost checksum sidecar is larger than the safety limit"
                )
            same_plugin = (
                existing_plugin
                and hashlib.sha256(plugin_path.read_bytes()).hexdigest() == actual_sha
            )
            same_checksum = (
                existing_checksum and checksum_path.read_bytes() == checksum_payload
            )
        except BifrostInstallError:
            raise
        except OSError as exc:
            raise BifrostInstallError(
                "unable to inspect existing Bifrost plugin files"
            ) from exc
        replacement_needed = (existing_plugin and not same_plugin) or (
            existing_checksum and not same_checksum
        )
        if replacement_needed and not force:
            raise BifrostInstallError(
                f"Bifrost plugin already exists with different bytes at {target}; use --force to replace it"
            )
        already_installed = same_plugin and same_checksum
        return (
            host,
            artifact,
            plugin_path,
            checksum_path,
            plugin_payload,
            checksum_payload,
            already_installed,
            normalize_version(str(bifrost_version)),
            str(bifrost["revision"]),
            str(toolchain["go"]),
            str(variant["compatibility_range"]),
            tuple(str(host["version"]) for host in variant["tested_hosts"]),
            str(bifrost["version"]),
        )

    @staticmethod
    def _ensure_destination(destination: Path) -> None:
        try:
            check_storage_directory(destination, missing_ok=True)
            make_private_directory(destination)
            check_storage_directory(destination)
        except BifrostInstallError:
            raise
        except StorageError as exc:
            raise BifrostInstallError(str(exc)) from exc
        except OSError as exc:
            raise BifrostInstallError(
                f"unable to create or access Bifrost plugin destination {destination}: {exc}"
            ) from exc

    @staticmethod
    def _write_atomic(path: Path, payload: bytes, *, mode: int) -> None:
        temporary = None
        try:
            check_storage_directory(path.parent)
            with tempfile.NamedTemporaryFile(
                mode="wb", dir=path.parent, prefix=f".{path.name}.", delete=False
            ) as stream:
                temporary = Path(stream.name)
                stream.write(payload)
                stream.flush()
                os.fsync(stream.fileno())
            os.chmod(temporary, mode)
            check_storage_file(temporary)
            os.replace(temporary, path)
            check_storage_file(path)
            temporary = None
        except StorageError as exc:
            raise BifrostInstallError(str(exc)) from exc
        except OSError as exc:
            raise BifrostInstallError(
                f"unable to install Bifrost file {path}: {exc}"
            ) from exc
        finally:
            if temporary is not None:
                try:
                    temporary.unlink()
                except OSError:
                    logger.debug(
                        "Unable to remove temporary Bifrost file %s", temporary
                    )

    def _publish_pair(
        self,
        plugin_path: Path,
        checksum_path: Path,
        plugin_payload: bytes,
        checksum_payload: bytes,
    ) -> None:
        """Publish both files and restore the previous pair if the second write fails."""
        if plugin_path.is_symlink() or checksum_path.is_symlink():
            raise BifrostInstallError(
                "existing Bifrost plugin files must not be symbolic links"
            )
        for path, limit in (
            (plugin_path, MAX_PLUGIN_BYTES),
            (checksum_path, MAX_CHECKSUM_BYTES),
        ):
            if path.exists() and path.stat().st_size > limit:
                raise BifrostInstallError(
                    f"existing Bifrost file is larger than the safety limit: {path.name}"
                )
        old_plugin = plugin_path.read_bytes() if plugin_path.exists() else None
        old_checksum = checksum_path.read_bytes() if checksum_path.exists() else None
        try:
            self._write_atomic(checksum_path, checksum_payload, mode=0o644)
            self._write_atomic(plugin_path, plugin_payload, mode=0o644)
        except BifrostInstallError:
            try:
                if old_checksum is None:
                    checksum_path.unlink(missing_ok=True)
                else:
                    self._write_atomic(checksum_path, old_checksum, mode=0o644)
                if old_plugin is None:
                    plugin_path.unlink(missing_ok=True)
                else:
                    self._write_atomic(plugin_path, old_plugin, mode=0o644)
            except (BifrostInstallError, OSError):
                logger.critical(
                    "Bifrost plugin pair rollback failed; operator review is required"
                )
            raise

    def install(
        self,
        *,
        release: str,
        destination: Path | str,
        host_os: Optional[str] = None,
        architecture: Optional[str] = None,
        libc: str = "glibc",
        dry_run: bool = False,
        force: bool = False,
        bifrost_version: Optional[str] = None,
    ) -> BifrostInstallResult:
        """Verify the complete asset pair, then install it unless dry-run is set."""
        (
            host,
            artifact,
            plugin_path,
            checksum_path,
            plugin_payload,
            checksum_payload,
            already_installed,
            selected_version,
            bifrost_revision,
            go_version,
            compatibility_range,
            tested_host_versions,
            bifrost_build_version,
        ) = self._prepare(
            release=release,
            destination=destination,
            host_os=host_os,
            architecture=architecture,
            bifrost_version=bifrost_version,
            libc=libc,
            force=force,
        )
        release_tag = _normalize_release_tag(release)
        if not dry_run and not already_installed:
            self._ensure_destination(plugin_path.parent)
            lock_path = plugin_path.parent / ".ai-guardian-bifrost-install.lock"
            if lock_path.is_symlink():
                raise BifrostInstallError(
                    "Bifrost installation lock must not be a symbolic link"
                )
            with _interprocess_file_lock(lock_path):
                self._publish_pair(
                    plugin_path,
                    checksum_path,
                    plugin_payload,
                    checksum_payload,
                )
        return BifrostInstallResult(
            release=release_tag,
            host=host,
            artifact=artifact,
            destination=plugin_path.parent,
            plugin_path=plugin_path,
            checksum_path=checksum_path,
            sha256=hashlib.sha256(plugin_payload).hexdigest(),
            dry_run=dry_run,
            downloaded=True,
            installed=not dry_run,
            already_installed=already_installed,
            bifrost_version=selected_version,
            bifrost_revision=bifrost_revision,
            go_version=go_version,
            compatibility_range=compatibility_range,
            tested_host_versions=tested_host_versions,
            bifrost_build_version=bifrost_build_version,
            registration_snippet=_registration_snippet(plugin_path),
            daemon_prerequisites=(
                "Run `ai-guardian setup --create-config --install-scanner`.",
                "Start and check an AI Guardian daemon before starting Bifrost.",
                "Configure the daemon socket or authenticated HTTPS endpoint in the Bifrost service environment.",
                "Reload Bifrost and independently verify the plugin is loaded; installation alone is not protection verification.",
            ),
        )


__all__ = [
    "BifrostHost",
    "BifrostInstallError",
    "BifrostInstallResult",
    "BifrostInstaller",
    "BifrostReleaseClient",
    "GITHUB_REPOSITORY",
    "GitHubReleaseClient",
    "format_install_result",
    "load_compatibility",
    "select_host",
    "validate_destination",
]
