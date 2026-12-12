"""Tests for the verified Bifrost native middleware installer."""

import hashlib
import json
import os
from pathlib import Path
from typing import cast
from unittest import mock

import pytest

from ai_guardian.bifrost_compatibility import artifact_bindings, version_in_range
from ai_guardian.bifrost_installer import (
    GITHUB_REPOSITORY,
    BifrostInstallError,
    BifrostInstaller,
    GitHubReleaseClient,
    format_install_result,
    load_compatibility,
    select_host,
    validate_destination,
)


class FakeReleaseClient:
    """Small release client double that retains the real verification path."""

    def __init__(self, metadata, *, include_provenance=True):
        self.plugin = b"synthetic native plugin"
        self.assets = {}
        for variant in metadata["variants"]:
            for platform in variant["platforms"]:
                artifact = platform["artifact"]
                sidecar = (
                    f"{hashlib.sha256(self.plugin).hexdigest()}  {artifact}\n".encode(
                        "ascii"
                    )
                )
                self.assets[artifact] = self.plugin
                self.assets[f"{artifact}.sha256"] = sidecar
        first_artifact = metadata["variants"][0]["platforms"][0]["artifact"]
        self.sidecar = self.assets[f"{first_artifact}.sha256"]
        if include_provenance:
            provenance = {
                "repository": GITHUB_REPOSITORY,
                "tag": "v1.25.0",
                "source_sha": "a" * 40,
                "attempt_id": "b" * 32,
                "run_id": "12345",
                "run_attempt": "1",
                "compatibility": metadata,
                "asset_metadata": artifact_bindings(metadata),
                "artifacts": {
                    name: hashlib.sha256(payload).hexdigest()
                    for name, payload in self.assets.items()
                },
            }
            self.assets["bifrost-provenance.json"] = json.dumps(provenance).encode()

        self.release = {
            "tag_name": "v1.25.0",
            "draft": False,
            "prerelease": False,
            "assets": [
                {
                    "id": index + 1,
                    "name": name,
                    "state": "uploaded",
                    "size": len(payload),
                    "digest": f"sha256:{hashlib.sha256(payload).hexdigest()}",
                }
                for index, (name, payload) in enumerate(self.assets.items())
            ],
        }

    def get_release(self, tag):
        del tag
        record = dict(self.release)
        record["_assets_by_name"] = {asset["name"]: asset for asset in record["assets"]}
        return record

    def download_asset(self, asset, *, max_bytes):
        del max_bytes
        return self.assets[asset["name"]]


def _installer(tmp_path, *, include_provenance=True):
    metadata_path = (
        Path(__file__).resolve().parents[2] / "go/bifrost-middleware/compatibility.json"
    )
    metadata = load_compatibility(metadata_path)
    destination = tmp_path / "bifrost-plugins"
    destination.mkdir(mode=0o750)
    return (
        BifrostInstaller(
            client=FakeReleaseClient(metadata, include_provenance=include_provenance),
            compatibility_path=metadata_path,
            project_dir=tmp_path / "project",
        ),
        destination,
        metadata,
    )


def _fake_client(installer):
    return cast(FakeReleaseClient, installer.client)


def _variant(metadata, version="2.6.0"):
    return next(
        item
        for item in metadata["variants"]
        if version_in_range(version, item["compatibility_range"])
    )


def test_select_host_normalizes_native_names_and_rejects_unsupported():
    metadata = load_compatibility()

    host, item = select_host(
        metadata,
        bifrost_version="2.6.0",
        host_os="Linux",
        architecture="x86_64",
    )

    assert host.os == "linux"
    assert host.architecture == "amd64"
    assert item["artifact"].endswith("linux-amd64.so")
    with pytest.raises(BifrostInstallError, match="unsupported"):
        select_host(
            metadata,
            bifrost_version="2.6.0",
            host_os="windows",
            architecture="amd64",
        )


def test_select_host_requires_explicit_version_and_selects_one_range():
    metadata = load_compatibility()

    with pytest.raises(BifrostInstallError, match="explicit or verified"):
        select_host(metadata, host_os="linux", architecture="amd64")

    with pytest.raises(BifrostInstallError, match="unsupported"):
        select_host(
            metadata,
            bifrost_version="2.9.0",
            host_os="linux",
            architecture="amd64",
        )


@pytest.mark.parametrize("destination", ["relative/plugins", ".", "./plugins"])
def test_destination_must_be_absolute_and_outside_project(tmp_path, destination):
    with pytest.raises(BifrostInstallError):
        validate_destination(destination, project_dir=tmp_path)

    with pytest.raises(BifrostInstallError, match="current project"):
        validate_destination(
            tmp_path / "project" / "plugins", project_dir=tmp_path / "project"
        )


def test_os_temp_root_is_allowed_even_when_nested_under_user_home(
    monkeypatch, tmp_path
):
    simulated_home = tmp_path / "home"
    simulated_temp = simulated_home / "AppData" / "Local" / "Temp"
    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.Path.home", lambda: simulated_home
    )
    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.tempfile.gettempdir",
        lambda: str(simulated_temp),
    )

    assert (
        validate_destination(
            simulated_temp / "private-plugin-dir", project_dir=tmp_path / "project"
        )
        == simulated_temp / "private-plugin-dir"
    )
    with pytest.raises(BifrostInstallError, match="user-home destinations"):
        validate_destination(
            simulated_home / "plugins", project_dir=tmp_path / "project"
        )


def test_dry_run_verifies_assets_without_writing(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)

    result = installer.install(
        release="v1.25.0",
        destination=destination,
        bifrost_version="2.6.0",
        host_os="linux",
        architecture="amd64",
        dry_run=True,
    )

    assert result.dry_run is True
    assert result.downloaded is True
    assert result.installed is False
    assert not list(destination.iterdir())
    assert "not performed" in format_install_result(result)


def test_install_is_idempotent_and_reports_explicit_lifecycle_status(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)

    first = installer.install(
        release="v1.25.0",
        destination=destination,
        bifrost_version="2.6.0",
        host_os="linux",
        architecture="amd64",
    )
    second = installer.install(
        release="1.25.0",
        destination=destination,
        bifrost_version="2.6.0",
        host_os="linux",
        architecture="amd64",
    )

    assert first.installed is True
    assert first.already_installed is False
    assert second.already_installed is True
    assert second.statuses == {
        "installed": "installed",
        "registered": "not performed",
        "protection verified": "not verified",
    }
    assert first.plugin_path.read_bytes() == _fake_client(installer).plugin
    assert first.checksum_path.read_bytes() == _fake_client(installer).sidecar


def test_unsupported_version_does_not_reuse_the_exact_artifact(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)

    first = installer.install(
        release="v1.25.0",
        destination=destination,
        bifrost_version="2.6.0",
        host_os="linux",
        architecture="amd64",
    )

    assert first.bifrost_version == "2.6.0"
    assert first.compatibility_range == ">=2.6.0,<=2.6.0"
    assert first.plugin_path.is_file()

    with pytest.raises(BifrostInstallError, match="unsupported"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.9.0",
            host_os="linux",
            architecture="amd64",
        )


def test_existing_different_plugin_requires_force(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)
    artifact = _variant(load_compatibility())["platforms"][0]["artifact"]
    (destination / artifact).write_bytes(b"old plugin")

    with pytest.raises(BifrostInstallError, match="--force"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )

    result = installer.install(
        release="v1.25.0",
        destination=destination,
        bifrost_version="2.6.0",
        host_os="linux",
        architecture="amd64",
        force=True,
    )
    assert result.installed is True
    assert result.plugin_path.read_bytes() == _fake_client(installer).plugin


def test_checksum_mismatch_stops_before_install(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)
    artifact = _variant(load_compatibility())["platforms"][0]["artifact"]
    _fake_client(installer).assets[f"{artifact}.sha256"] = (
        b"0" * 64 + b"  " + artifact.encode()
    )

    with pytest.raises(BifrostInstallError, match="checksum mismatch"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )
    assert not list(destination.iterdir())


def test_missing_provenance_is_rejected(tmp_path):
    installer, destination, _metadata = _installer(tmp_path, include_provenance=False)

    with pytest.raises(BifrostInstallError, match="bifrost-provenance.json"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )


def test_provenance_mismatch_is_rejected(tmp_path):
    installer, destination, metadata = _installer(tmp_path)
    provenance = json.loads(_fake_client(installer).assets["bifrost-provenance.json"])
    provenance["compatibility"] = {**metadata, "bifrost": {"version": "tampered"}}
    _fake_client(installer).assets["bifrost-provenance.json"] = json.dumps(
        provenance
    ).encode()

    with pytest.raises(BifrostInstallError, match="compatibility metadata"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )


@pytest.mark.parametrize("field", ["asset_metadata", "artifacts"])
def test_provenance_inventory_binding_is_required(tmp_path, field):
    installer, destination, _metadata = _installer(tmp_path)
    client = _fake_client(installer)
    provenance = json.loads(client.assets["bifrost-provenance.json"])
    if field == "asset_metadata":
        provenance[field] = {}
    else:
        provenance[field].pop(next(iter(provenance[field])))
    client.assets["bifrost-provenance.json"] = json.dumps(provenance).encode()

    message = "artifact metadata" if field == "asset_metadata" else "artifact inventory"
    with pytest.raises(BifrostInstallError, match=message):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )
    assert not any(destination.iterdir())


@pytest.mark.parametrize(
    "field,value",
    [
        ("revision", "f" * 40),
        ("go", "1.28.0"),
    ],
)
def test_provenance_revision_and_toolchain_are_verified_before_writes(
    tmp_path, field, value
):
    installer, destination, _metadata = _installer(tmp_path)
    client = _fake_client(installer)
    provenance = json.loads(client.assets["bifrost-provenance.json"])
    if field == "revision":
        provenance["compatibility"]["variants"][0]["bifrost"]["revision"] = value
    else:
        provenance["compatibility"]["variants"][0]["toolchain"]["go"] = value
    client.assets["bifrost-provenance.json"] = json.dumps(provenance).encode()

    with pytest.raises(BifrostInstallError, match="compatibility metadata"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )
    assert not any(destination.iterdir())


class _Response:
    def __init__(self, payload, *, url="https://api.github.com"):
        self.status_code = 200
        self.content = payload
        self.headers = {"Content-Length": str(len(payload))}
        self.url = url

    def iter_content(self, _chunk_size):
        midpoint = max(1, len(self.content) // 2)
        yield self.content[:midpoint]
        yield self.content[midpoint:]


class _Session:
    def __init__(self, response):
        self.response = response
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        return self.response


class _JsonSession:
    def __init__(self, payloads):
        self.payloads = list(payloads)

    def get(self, _url, **_kwargs):
        return _Response(json.dumps(self.payloads.pop(0)).encode("utf-8"))


def test_github_asset_download_streams_and_checks_digest():
    payload = b"verified plugin bytes"
    session = _Session(_Response(payload))
    client = GitHubReleaseClient(session=session)

    assert (
        client.download_asset(
            {
                "id": 42,
                "name": "plugin.so",
                "size": len(payload),
                "digest": f"sha256:{hashlib.sha256(payload).hexdigest()}",
            },
            max_bytes=1024,
        )
        == payload
    )
    assert session.calls[0][0].endswith("/releases/assets/42")


def test_github_asset_download_rejects_untrusted_redirect_host():
    session = _Session(_Response(b"bytes", url="https://example.invalid/plugin.so"))
    client = GitHubReleaseClient(session=session)

    with pytest.raises(BifrostInstallError, match="untrusted"):
        client.download_asset({"id": 42, "name": "plugin.so"}, max_bytes=1024)


def test_github_asset_download_rejects_plaintext_redirect():
    payload = b"bytes"
    session = _Session(_Response(payload, url="http://github.com/plugin.so"))
    client = GitHubReleaseClient(session=session)

    with pytest.raises(BifrostInstallError, match="untrusted"):
        client.download_asset(
            {
                "id": 42,
                "name": "plugin.so",
                "digest": f"sha256:{hashlib.sha256(payload).hexdigest()}",
            },
            max_bytes=1024,
        )


def test_github_asset_download_requires_github_digest():
    client = GitHubReleaseClient(session=_Session(_Response(b"bytes")))

    with pytest.raises(BifrostInstallError, match="no valid GitHub digest"):
        client.download_asset({"id": 42, "name": "plugin.so"}, max_bytes=1024)


def test_github_asset_download_rejects_content_length_limit():
    response = _Response(b"bytes")
    response.headers["Content-Length"] = "1025"
    client = GitHubReleaseClient(session=_Session(response))

    with pytest.raises(BifrostInstallError, match="safety limit"):
        client.download_asset({"id": 42, "name": "plugin.so"}, max_bytes=1024)


def test_github_asset_download_rejects_invalid_content_length():
    response = _Response(b"bytes")
    response.headers["Content-Length"] = "not-a-size"
    client = GitHubReleaseClient(session=_Session(response))

    with pytest.raises(BifrostInstallError, match="invalid Bifrost asset size"):
        client.download_asset({"id": 42, "name": "plugin.so"}, max_bytes=1024)


def test_github_tag_source_resolves_lightweight_and_annotated_tags():
    source_sha = "a" * 40
    client = GitHubReleaseClient(
        session=_JsonSession(
            [
                {"object": {"type": "tag", "sha": "b" * 40}},
                {"object": {"type": "commit", "sha": source_sha}},
            ]
        )
    )

    client.verify_tag_source("v1.25.0", source_sha)

    mismatch = GitHubReleaseClient(
        session=_JsonSession([{"object": {"type": "commit", "sha": "c" * 40}}])
    )
    with pytest.raises(BifrostInstallError, match="source commit"):
        mismatch.verify_tag_source("v1.25.0", source_sha)


def test_github_workflow_attempt_must_be_successful_and_exactly_correlated():
    source_sha = "a" * 40
    run = {
        "id": 12345,
        "run_attempt": 1,
        "path": ".github/workflows/bifrost-middleware.yml@refs/heads/v1.25.0",
        "head_sha": source_sha,
        "head_branch": "v1.25.0",
        "repository": {"full_name": GITHUB_REPOSITORY},
        "event": "workflow_dispatch",
        "display_title": "Bifrost Middleware [" + ("b" * 32) + "]",
        "status": "completed",
        "conclusion": "success",
    }
    client = GitHubReleaseClient(session=_JsonSession([run]))

    client.verify_workflow_run("v1.25.0", source_sha, "12345", "1", "b" * 32)

    run["conclusion"] = "failure"
    failed = GitHubReleaseClient(session=_JsonSession([run]))
    with pytest.raises(BifrostInstallError, match="successful exact-tag"):
        failed.verify_workflow_run("v1.25.0", source_sha, "12345", "1", "b" * 32)

    run["conclusion"] = "success"
    run["display_title"] = "Bifrost Middleware [wrong]"
    wrong_title = GitHubReleaseClient(session=_JsonSession([run]))
    with pytest.raises(BifrostInstallError, match="successful exact-tag"):
        wrong_title.verify_workflow_run("v1.25.0", source_sha, "12345", "1", "b" * 32)


def test_existing_plugin_symlink_is_rejected(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)
    artifact = _variant(load_compatibility())["platforms"][0]["artifact"]
    target = tmp_path / "target.so"
    target.write_bytes(_fake_client(installer).plugin)
    (destination / artifact).symlink_to(target)

    with pytest.raises(BifrostInstallError, match="symbolic links"):
        installer.install(
            release="v1.25.0",
            destination=destination,
            bifrost_version="2.6.0",
            host_os="linux",
            architecture="amd64",
        )


@pytest.mark.skipif(os.name == "nt", reason="POSIX ownership and mode checks")
def test_destination_rejects_group_writable_ancestor(tmp_path):
    parent = tmp_path / "shared"
    parent.mkdir(mode=0o700)
    parent.chmod(0o770)
    try:
        with pytest.raises(BifrostInstallError, match="group/other-writable"):
            validate_destination(parent / "plugins", project_dir=tmp_path / "project")
    finally:
        parent.chmod(0o700)


def test_pair_publication_rolls_back_when_second_replace_fails(tmp_path):
    installer, destination, _metadata = _installer(tmp_path)
    artifact = _variant(load_compatibility())["platforms"][0]["artifact"]
    plugin_path = destination / artifact
    checksum_path = destination / f"{artifact}.sha256"
    old_plugin = b"old plugin"
    old_checksum = b"old checksum\n"
    plugin_path.write_bytes(old_plugin)
    checksum_path.write_bytes(old_checksum)

    with mock.patch.object(
        installer,
        "_write_atomic",
        side_effect=[None, BifrostInstallError("publish failure"), None, None],
    ):
        with pytest.raises(BifrostInstallError, match="publish failure"):
            installer._publish_pair(
                plugin_path,
                checksum_path,
                _fake_client(installer).plugin,
                _fake_client(installer).sidecar,
            )

    assert plugin_path.read_bytes() == old_plugin
    assert checksum_path.read_bytes() == old_checksum
