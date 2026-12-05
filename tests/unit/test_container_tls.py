"""Isolated provisioning, enrollment and real loopback TLS transport proofs."""

from datetime import datetime, timedelta, timezone
import ipaddress
import json
import os
from pathlib import Path
import stat
from unittest import mock
from urllib.request import Request

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import ExtendedKeyUsageOID
import pytest

from ai_guardian.daemon import container_tls
from ai_guardian.daemon.rest_api import DaemonRestAPI
from ai_guardian.daemon.rest_transport import (
    DaemonConnectionError,
    TLSOptions,
    open_daemon_request,
)

CONTAINER_ID = "ab" * 32
POSIX = pytest.mark.skipif(os.name == "nt", reason="POSIX ownership and modes")


@pytest.fixture(autouse=True)
def isolated_state(tmp_path, monkeypatch):
    state = tmp_path / "state"
    monkeypatch.setattr(container_tls, "get_state_dir", lambda: state)
    return state


def _overlay(bundle):
    return json.loads((bundle / "server" / "listener.json").read_text(encoding="utf-8"))


def _record(state):
    return state / "container-tls" / "enrolled" / f"podman-{CONTAINER_ID}.json"


def _save(path, data):
    path.write_text(json.dumps(data), encoding="utf-8")
    path.chmod(0o600)


def test_fresh_identity_without_host_config_or_tls_reads(isolated_state):
    with (
        mock.patch(
            "ai_guardian.config.loaders._load_config_file", side_effect=AssertionError
        ),
        mock.patch.object(Path, "read_bytes", side_effect=AssertionError),
        mock.patch.object(Path, "read_text", side_effect=AssertionError),
    ):
        first = container_tls.prepare_container_tls()
        second = container_tls.prepare_container_tls()
    assert first != second
    assert first.parent == isolated_state / "container-tls"
    assert len(first.name) == 32
    first_overlay, second_overlay = _overlay(first), _overlay(second)
    assert first_overlay["auth_token"] != second_overlay["auth_token"]
    assert len(first_overlay["auth_token"]) == 43
    assert (first / "server/server.key").read_bytes() != (
        second / "server/server.key"
    ).read_bytes()
    assert first_overlay["rest_tls"]["enabled"] is True
    assert first_overlay["rest_tls"]["cert_file"] == (
        f"{container_tls.CONTAINER_TLS_DIR}/server.pem"
    )
    assert first_overlay["rest_tls"]["key_file"] == (
        f"{container_tls.CONTAINER_TLS_DIR}/server.key"
    )
    assert first_overlay["rest_tls"]["client"]["ca_file"] == (
        f"{container_tls.CONTAINER_TLS_DIR}/server.pem"
    )


def test_certificate_and_separate_host_trust():
    bundle = container_tls.prepare_container_tls()
    pem = (bundle / "server/server.pem").read_bytes()
    cert = x509.load_pem_x509_certificate(pem)
    key = serialization.load_pem_private_key(
        (bundle / "server/server.key").read_bytes(), password=None
    )
    assert cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    ) == key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["localhost"]
    assert set(san.get_values_for_type(x509.IPAddress)) == {
        ipaddress.ip_address("127.0.0.1"),
        ipaddress.ip_address("::1"),
    }
    assert (
        ExtendedKeyUsageOID.SERVER_AUTH
        in cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    )
    now = datetime.now(timezone.utc)
    assert cert.not_valid_before_utc < now < cert.not_valid_after_utc
    assert timedelta(days=364) < cert.not_valid_after_utc - now < timedelta(days=366)
    assert (bundle / "trust.pem").read_bytes() == pem
    assert not os.path.samefile(bundle / "trust.pem", bundle / "server/server.pem")
    assert _overlay(bundle)["rest_tls"]["client"]["certificate_sha256"] == (
        cert.fingerprint(hashes.SHA256()).hex()
    )


@POSIX
def test_private_modes(isolated_state):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    for directory in (
        isolated_state,
        bundle.parent,
        bundle,
        bundle / "server",
        _record(isolated_state).parent,
    ):
        assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    for path in (
        bundle / "server/server.pem",
        bundle / "server/server.key",
        bundle / "server/listener.json",
        bundle / "trust.pem",
        _record(isolated_state),
    ):
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_enrollment_is_exact_normalized_host_trust(isolated_state):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "/usr/bin/podman", CONTAINER_ID.upper())
    options = container_tls.container_tls_options("podman", CONTAINER_ID)
    assert options is not None
    assert options == {
        "ca_file": str(bundle / "trust.pem"),
        "server_name": "localhost",
        "certificate_sha256": _overlay(bundle)["rest_tls"]["client"][
            "certificate_sha256"
        ],
    }
    assert json.loads(_record(isolated_state).read_text()) == options
    assert "auth_token" not in options
    TLSOptions.from_config(options).context()
    assert container_tls.container_tls_options("docker", CONTAINER_ID) is None
    assert container_tls.container_tls_options("podman", "cd" * 32) is None


def test_missing_enrollment_is_legacy_without_creating_state(isolated_state):
    assert container_tls.container_tls_options("docker", CONTAINER_ID) is None
    assert not isolated_state.exists()


@pytest.mark.parametrize(
    "engine,identifier",
    [
        ("nerdctl", CONTAINER_ID),
        ("podman", "ab"),
        ("podman", "g" * 64),
        ("podman", "../x"),
    ],
)
def test_invalid_container_identity_cannot_be_enrolled_or_name_a_record(
    engine, identifier
):
    assert container_tls.container_tls_options(engine, identifier) is None
    bundle = container_tls.prepare_container_tls()
    with pytest.raises(DaemonConnectionError):
        container_tls.enroll_container_tls(bundle, engine, identifier)


@pytest.mark.parametrize("contents", ["{", "[]", "null", "{}", '"private-value"'])
def test_malformed_registry_fails_closed(isolated_state, contents):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    _record(isolated_state).write_text(contents)
    with pytest.raises(DaemonConnectionError) as error:
        container_tls.container_tls_options("podman", CONTAINER_ID)
    assert "private-value" not in str(error.value)


@pytest.mark.parametrize(
    "change",
    [
        "outside",
        "traversal",
        "missing-ca",
        "bad-ca",
        "pin",
        "name",
        "extra",
        "empty-pin",
    ],
)
def test_untrusted_registry_material_fails_closed(isolated_state, tmp_path, change):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    record = _record(isolated_state)
    options = json.loads(record.read_text())
    if change == "outside":
        outside = tmp_path / "outside.pem"
        outside.write_bytes((bundle / "trust.pem").read_bytes())
        outside.chmod(0o600)
        options["ca_file"] = str(outside)
    elif change == "traversal":
        options["ca_file"] = str(bundle / "server/../trust.pem")
    elif change == "missing-ca":
        (bundle / "trust.pem").unlink()
    elif change == "bad-ca":
        (bundle / "trust.pem").write_text("invalid private-value")
    elif change == "name":
        options["server_name"] = "untrusted.invalid"
    elif change == "extra":
        options["auth_token"] = "private-value"
    else:
        options["certificate_sha256"] = "" if change == "empty-pin" else "00" * 32
    _save(record, options)
    with pytest.raises(DaemonConnectionError) as error:
        container_tls.container_tls_options("podman", CONTAINER_ID)
    assert "private-value" not in str(error.value)


@POSIX
@pytest.mark.parametrize(
    "target", ["record", "trust", "registry", "bundle", "root", "state"]
)
def test_unsafe_permissions_fail_closed(isolated_state, target):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    path = {
        "record": _record(isolated_state),
        "trust": bundle / "trust.pem",
        "registry": _record(isolated_state).parent,
        "bundle": bundle,
        "root": bundle.parent,
        "state": isolated_state,
    }[target]
    path.chmod(0o666 if path.is_file() else 0o777)
    with pytest.raises(DaemonConnectionError):
        container_tls.container_tls_options("podman", CONTAINER_ID)


@POSIX
@pytest.mark.parametrize(
    "target", ["record", "trust", "registry", "bundle", "root", "state"]
)
def test_symlinks_fail_closed_even_when_target_missing(isolated_state, target):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    path = {
        "record": _record(isolated_state),
        "trust": bundle / "trust.pem",
        "registry": _record(isolated_state).parent,
        "bundle": bundle,
        "root": bundle.parent,
        "state": isolated_state,
    }[target]
    moved = path.with_name(path.name + ".saved")
    path.rename(moved)
    path.symlink_to(moved, target_is_directory=moved.is_dir())
    with pytest.raises(DaemonConnectionError):
        container_tls.container_tls_options("podman", CONTAINER_ID)
    path.unlink()
    path.symlink_to(path.with_name("absent"))
    with pytest.raises(DaemonConnectionError):
        container_tls.container_tls_options("podman", CONTAINER_ID)


@POSIX
@pytest.mark.parametrize("target", ["record", "trust", "registry", "state"])
def test_foreign_ownership_fails_closed(isolated_state, monkeypatch, target):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    path = {
        "record": _record(isolated_state),
        "trust": bundle / "trust.pem",
        "registry": _record(isolated_state).parent,
        "state": isolated_state,
    }[target]
    original = Path.lstat

    def foreign_owner(self, *args, **kwargs):
        info = original(self, *args, **kwargs)
        if self == path:
            values = list(info)
            values[4] = os.geteuid() + 1000
            return os.stat_result(values)
        return info

    monkeypatch.setattr(Path, "lstat", foreign_owner)
    with pytest.raises(DaemonConnectionError):
        container_tls.container_tls_options("podman", CONTAINER_ID)


@POSIX
def test_missing_record_with_unsafe_registry_is_not_legacy(isolated_state):
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    _record(isolated_state).unlink()
    _record(isolated_state).parent.chmod(0o777)
    with pytest.raises(DaemonConnectionError):
        container_tls.container_tls_options("podman", CONTAINER_ID)


def test_enrollment_refuses_bundle_outside_state(tmp_path):
    outside = tmp_path / ("ab" * 16)
    outside.mkdir()
    with pytest.raises(DaemonConnectionError):
        container_tls.enroll_container_tls(outside, "podman", CONTAINER_ID)


@POSIX
def test_provisioning_rejects_symlinked_state_root(isolated_state, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir(mode=0o700)
    isolated_state.symlink_to(outside, target_is_directory=True)
    with pytest.raises(DaemonConnectionError):
        container_tls.prepare_container_tls()
    assert list(outside.iterdir()) == []


def test_server_copy_changes_do_not_change_host_trust():
    bundle = container_tls.prepare_container_tls()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    options = container_tls.container_tls_options("podman", CONTAINER_ID)
    other = container_tls.prepare_container_tls()
    (bundle / "server/server.pem").write_bytes(
        (other / "server/server.pem").read_bytes()
    )
    assert container_tls.container_tls_options("podman", CONTAINER_ID) == options


@pytest.fixture
def provisioned_api():
    bundle = container_tls.prepare_container_tls()
    overlay = _overlay(bundle)
    state = mock.Mock()
    state.get_pause_status.return_value = {}
    listener = dict(
        overlay["rest_tls"],
        cert_file=str(bundle / "server/server.pem"),
        key_file=str(bundle / "server/server.key"),
    )
    api = DaemonRestAPI(state, auth_token=overlay["auth_token"], tls=listener)
    api.start()
    container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    try:
        yield api, state, overlay
    finally:
        api.stop()


def test_real_tls_enrolled_localhost_identity(provisioned_api):
    api, state, overlay = provisioned_api
    options = container_tls.container_tls_options("podman", CONTAINER_ID)
    request = Request(
        f"https://127.0.0.1:{api.port}/api/resume", data=b"", method="POST"
    )
    request.add_header("Authorization", f"Bearer {overlay['auth_token']}")
    with open_daemon_request(request, tls=TLSOptions.from_config(options)) as response:
        assert json.load(response)["status"] == "resumed"
    state.resume.assert_called_once()


def test_wrong_pin_rejected_before_bearer_is_sent(provisioned_api):
    api, state, overlay = provisioned_api
    options = container_tls.container_tls_options("podman", CONTAINER_ID)
    assert options is not None
    options["certificate_sha256"] = "00" * 32
    request = Request(
        f"https://127.0.0.1:{api.port}/api/resume", data=b"", method="POST"
    )
    request.add_header("Authorization", f"Bearer {overlay['auth_token']}")
    with pytest.raises(DaemonConnectionError, match="pin mismatch"):
        open_daemon_request(request, tls=TLSOptions.from_config(options))
    state.resume.assert_not_called()


def test_apply_overlay_preserves_other_settings_and_host_source(tmp_path):
    from ai_guardian.daemon import get_auth_token_path

    token = get_auth_token_path()
    token.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    token.write_text("synthetic-stale-token", encoding="utf-8")
    token.chmod(0o600)
    bundle = container_tls.prepare_container_tls()
    config = {
        "daemon": {
            "rest_tls": {"enabled": True, "key_file": "/host/missing.key"},
            "rest_host": "127.0.0.1",
            "rest_port": 39991,
        },
        "secret_scanning": {"enabled": True},
        "permissions": {"enabled": True},
    }
    host = tmp_path / "host.json"
    active = tmp_path / "active.json"
    _save(host, config)
    _save(active, config)
    original_host = host.read_bytes()
    container_tls.apply_container_tls(active, bundle / "server")
    result = json.loads(active.read_text())
    assert result["daemon"] == dict(config["daemon"], **_overlay(bundle))
    assert result["secret_scanning"] == config["secret_scanning"]
    assert result["permissions"] == config["permissions"]
    assert host.read_bytes() == original_host
    assert token.read_text(encoding="utf-8") == _overlay(bundle)["auth_token"]
    if os.name != "nt":
        assert stat.S_IMODE(active.stat().st_mode) == 0o600


@POSIX
def test_apply_overlay_accepts_root_owned_read_only_mount_for_rootless_docker(
    tmp_path, monkeypatch
):
    from os import stat_result

    bundle = container_tls.prepare_container_tls()
    server = bundle / "server"
    monkeypatch.setattr(container_tls.os, "geteuid", lambda: 4242)
    original_lstat = Path.lstat

    def root_owned_lstat(path):
        info = original_lstat(path)
        if path == server / "listener.json":
            fields = list(info)
            fields[4] = 0
            return stat_result(fields)
        return info

    monkeypatch.setattr(Path, "lstat", root_owned_lstat)
    monkeypatch.setattr(container_tls, "_directory", lambda *args, **kwargs: True)
    monkeypatch.setattr(
        container_tls, "_material_file", lambda value, **kwargs: Path(value)
    )
    assert container_tls._mounted_material(server / "listener.json").is_file()


def test_initialize_container_tls_generates_private_material_in_container(tmp_path):
    config = tmp_path / "config.json"
    config.write_text("{}", encoding="utf-8")
    config.chmod(0o600)
    server = tmp_path / "container-tls"
    container_tls.initialize_container_tls(config, server)
    assert (server / "server.key").is_file()
    settings = json.loads(config.read_text(encoding="utf-8"))
    assert settings["daemon"]["rest_tls"]["key_file"].startswith("/sandbox/")


@pytest.mark.parametrize("contents", ["{", "[]", '{"daemon": null}'])
def test_apply_rejects_invalid_active_config_without_replacement(tmp_path, contents):
    bundle = container_tls.prepare_container_tls()
    active = tmp_path / "active.json"
    active.write_text(contents)
    active.chmod(0o600)
    with pytest.raises(DaemonConnectionError):
        container_tls.apply_container_tls(active, bundle / "server")
    assert active.read_text() == contents


def test_apply_creates_daemon_section_in_active_config(tmp_path):
    bundle = container_tls.prepare_container_tls()
    active = tmp_path / "active.json"
    _save(active, {"secret_scanning": {"enabled": True}})
    container_tls.apply_container_tls(active, bundle / "server")
    assert json.loads(active.read_text())["daemon"] == _overlay(bundle)


@pytest.mark.parametrize("failure", ["enabled", "paths", "token", "pin", "key", "json"])
def test_invalid_overlay_never_changes_active_config(tmp_path, failure):
    bundle = container_tls.prepare_container_tls()
    overlay = _overlay(bundle)
    if failure == "enabled":
        overlay["rest_tls"]["enabled"] = False
    elif failure == "paths":
        overlay["rest_tls"]["key_file"] = "/host/private-value.key"
    elif failure == "token":
        overlay["auth_token"] = "private-value"
    elif failure == "pin":
        overlay["rest_tls"]["client"]["certificate_sha256"] = "00" * 32
    elif failure == "key":
        (bundle / "server/server.key").write_text("private-value")
    _save(bundle / "server/listener.json", overlay)
    if failure == "json":
        (bundle / "server/listener.json").write_text("{")
    active = tmp_path / "active.json"
    _save(active, {"daemon": {}, "security": {"enabled": True}})
    original = active.read_bytes()
    with pytest.raises(DaemonConnectionError) as error:
        container_tls.apply_container_tls(active, bundle / "server")
    assert "private-value" not in str(error.value)
    assert active.read_bytes() == original


def test_atomic_failure_does_not_publish_partial_record(isolated_state, monkeypatch):
    bundle = container_tls.prepare_container_tls()
    monkeypatch.setattr(container_tls.os, "replace", mock.Mock(side_effect=OSError))
    with pytest.raises(DaemonConnectionError):
        container_tls.enroll_container_tls(bundle, "podman", CONTAINER_ID)
    assert not _record(isolated_state).exists()
    assert list(_record(isolated_state).parent.iterdir()) == []


def test_atomic_apply_failure_preserves_existing_config(tmp_path, monkeypatch):
    bundle = container_tls.prepare_container_tls()
    active = tmp_path / "active.json"
    _save(active, {"daemon": {}, "secret_scanning": {"enabled": True}})
    original = active.read_bytes()
    monkeypatch.setattr(container_tls.os, "replace", mock.Mock(side_effect=OSError))
    with pytest.raises(DaemonConnectionError):
        container_tls.apply_container_tls(active, bundle / "server")
    assert active.read_bytes() == original
    assert list(tmp_path.glob(".identity-*")) == []
