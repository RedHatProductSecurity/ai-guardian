"""Isolated nightly publication identity and immutable rerun regression tests."""

import hashlib
import io
import json
import tarfile
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import nightly_rc

REPOSITORY = "RedHatProductSecurity/ai-guardian"
VERSION = "1.24.0-dev"
SHA = "a" * 40
BUILD_DATE = "2026-12-01"
TAG = nightly_rc.candidate_tag(VERSION, SHA, BUILD_DATE)
ROOT = f"repos/{REPOSITORY}"


def make_candidate_files(directory, version=VERSION, source_sha=SHA):
    """Minimal real-format artifacts, shared with promotion regression tests."""
    normalized = nightly_rc.artifact_version(version, source_sha)
    package_metadata = (
        f"Metadata-Version: 2.1\nName: ai-guardian\nVersion: {normalized}\n".encode()
    )
    for name, metadata in nightly_rc.expected_artifacts(version, source_sha).items():
        kind = metadata["kind"]
        if kind in {
            "checksums",
            "package-provenance",
            "bifrost-provenance",
            "bifrost-checksum",
        }:
            continue
        buffer = io.BytesIO()
        if kind == "wheel":
            with zipfile.ZipFile(buffer, "w") as archive:
                archive.writestr(
                    f"ai_guardian-{normalized}.dist-info/METADATA", package_metadata
                )
            data = buffer.getvalue()
        elif kind in {"sdist", "openshell"}:
            root = name.removesuffix(".tar.gz")
            contents = (
                {"PKG-INFO": package_metadata}
                if kind == "sdist"
                else {
                    "ai-guardian-openshell-middleware": binary_fixture(metadata),
                    "README.md": b"Middleware usage",
                    "LICENSE": b"Apache-2.0",
                }
            )
            with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
                for filename, content in contents.items():
                    entry = tarfile.TarInfo(f"{root}/{filename}")
                    entry.size = len(content)
                    entry.mode = (
                        0o755
                        if filename == "ai-guardian-openshell-middleware"
                        else 0o644
                    )
                    archive.addfile(entry, io.BytesIO(content))
            data = buffer.getvalue()
        else:
            data = binary_fixture(metadata)
        (directory / name).write_bytes(data)
        if kind == "bifrost":
            (directory / (name + ".sha256")).write_bytes(
                nightly_rc.checksums({name: data})
            )


def binary_fixture(metadata):
    if metadata["platform"] == "linux":
        machine = 62 if metadata["architecture"] == "amd64" else 183
        return (
            b"\x7fELF\x02\x01" + b"\0" * 12 + machine.to_bytes(2, "little") + b"\0" * 44
        )
    machine = 0x01000007 if metadata["architecture"] == "amd64" else 0x0100000C
    return b"\xcf\xfa\xed\xfe" + machine.to_bytes(4, "little") + b"\0" * 24


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    wheel = tmp_path / "ai_guardian-1.24.0.dev0+nightly.aaaaaaaaaaaa-py3-none-any.whl"
    make_candidate_files(tmp_path)
    nightly_rc.write_provenance(
        tmp_path, REPOSITORY, VERSION, SHA, "42", "1", BUILD_DATE
    )
    record = json.loads((tmp_path / "rc-provenance.json").read_text())
    release = {
        "tag_name": TAG,
        "draft": False,
        "prerelease": True,
        "assets": [
            {"name": "rc-provenance.json", "id": 1, "state": "uploaded"},
            {"name": wheel.name, "id": 2, "state": "uploaded"},
            *[
                {"name": name, "id": i, "state": "uploaded"}
                for i, name in enumerate(nightly_rc.expected_artifacts(VERSION, SHA), 3)
                if name != wheel.name
            ],
        ],
    }
    responses = {
        f"{ROOT}/releases/tags/{TAG}": release,
        f"{ROOT}/git/ref/tags/{TAG}": {"object": {"type": "commit", "sha": SHA}},
        f"{ROOT}/actions/runs/42/attempts/1": {
            "id": 42,
            "run_attempt": 1,
            "status": "completed",
            "conclusion": "success",
            "path": ".github/workflows/nightly-release-candidate.yml",
            "repository": {"full_name": REPOSITORY},
            # The caller can validate an older selected SHA; head_sha need not equal it.
            "head_sha": "b" * 40,
        },
        f"{ROOT}/releases/assets/2": wheel.read_bytes(),
        **{
            f"{ROOT}/releases/assets/{asset['id']}": (
                tmp_path / asset["name"]
            ).read_bytes()
            for asset in release["assets"]
            if asset["name"] not in {wheel.name, "rc-provenance.json"}
        },
    }

    def refresh_provenance():
        responses[f"{ROOT}/releases/assets/1"] = json.dumps(record).encode()
        for asset in release["assets"]:
            asset["size"] = len(
                responses.get(f"{ROOT}/releases/assets/{asset['id']}", b"")
            )

    refresh_provenance()
    calls = []

    def api(path, **options):
        calls.append((path, options))
        return responses[path]

    monkeypatch.setattr(nightly_rc, "_api", api)
    return SimpleNamespace(
        wheel=wheel,
        record=record,
        release=release,
        responses=responses,
        calls=calls,
        refresh=refresh_provenance,
    )


def test_new_candidate_requires_both_tag_and_release_to_be_absent(candidate):
    candidate.responses[f"{ROOT}/releases/tags/{TAG}"] = None
    candidate.responses[f"{ROOT}/git/ref/tags/{TAG}"] = None
    assert (
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)
        is False
    )
    assert len(candidate.calls) == 2


@pytest.mark.parametrize("missing", ["releases/tags", "git/ref/tags"])
def test_partial_candidate_is_never_repaired(candidate, missing):
    candidate.responses[f"{ROOT}/{missing}/{TAG}"] = None
    with pytest.raises(ValueError, match="counterpart"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_annotated_tag_is_peeled_and_full_sha_checked(candidate):
    annotation = "c" * 40
    candidate.responses[f"{ROOT}/git/ref/tags/{TAG}"]["object"] = {
        "type": "tag",
        "sha": annotation,
    }
    candidate.responses[f"{ROOT}/git/tags/{annotation}"] = {
        "object": {"type": "commit", "sha": SHA}
    }
    assert (
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)
        is True
    )
    candidate.responses[f"{ROOT}/git/tags/{annotation}"]["object"]["sha"] = (
        SHA[:12] + "d" * 28
    )
    with pytest.raises(ValueError, match="full selected source SHA"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_successful_run_path_can_include_its_ref(candidate):
    candidate.responses[f"{ROOT}/actions/runs/42/attempts/1"]["path"] += "@main"
    assert (
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)
        is True
    )


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_sha", "b" * 40),
        ("repository", "other/repository"),
        ("version", "1.25.0-dev"),
        ("rc_tag", "rc-other"),
        ("build_date", "2026-12-02"),
    ],
)
def test_mismatched_provenance_fails_closed(candidate, field, value):
    candidate.record[field] = value
    candidate.refresh()
    with pytest.raises(ValueError, match="provenance does not match"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


@pytest.mark.parametrize("change", ["missing", "duplicate", "uploading", "draft"])
def test_incomplete_or_unpublished_assets_fail_closed(candidate, change):
    if change == "missing":
        candidate.release["assets"].pop()
    elif change == "duplicate":
        candidate.release["assets"].append(candidate.release["assets"][1])
    elif change == "uploading":
        candidate.release["assets"][1]["state"] = "new"
    else:
        candidate.release["draft"] = True
    with pytest.raises(ValueError):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


@pytest.mark.parametrize(
    "field",
    [
        "artifacts",
        "release_readiness_run_attempt",
        "release_readiness_run_ids",
        "build_date",
    ],
)
def test_legacy_or_unverifiable_provenance_is_not_reused(candidate, field):
    del candidate.record[field]
    candidate.refresh()
    with pytest.raises(ValueError):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


@pytest.mark.parametrize(
    "field,value",
    [
        ("status", "in_progress"),
        ("conclusion", "failure"),
        ("run_attempt", 2),
        ("path", ".github/workflows/test.yml"),
        ("repository", {"full_name": "other/repository"}),
    ],
)
def test_readiness_attempt_must_be_a_completed_matching_success(
    candidate, field, value
):
    candidate.responses[f"{ROOT}/actions/runs/42/attempts/1"][field] = value
    with pytest.raises(ValueError, match="verified success"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_corrupted_wheel_is_not_reused(candidate):
    candidate.responses[f"{ROOT}/releases/assets/2"] = b"x" * len(
        candidate.wheel.read_bytes()
    )
    with pytest.raises(ValueError, match="recorded SHA-256"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_truncated_asset_is_not_reused(candidate):
    candidate.responses[f"{ROOT}/releases/assets/2"] = b"truncated"
    with pytest.raises(ValueError, match="asset size"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_reruns_preserve_original_assets_and_record_original_attempt(
    candidate, tmp_path, monkeypatch
):
    output = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPOSITORY)
    monkeypatch.setenv("GITHUB_RUN_ID", "99")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    original_wheel = candidate.wheel.read_bytes()
    original_provenance = (tmp_path / "rc-provenance.json").read_bytes()
    for _ in range(2):
        assert (
            nightly_rc.main(
                [
                    "check",
                    "--base-version",
                    VERSION,
                    "--source-sha",
                    SHA,
                    "--build-date",
                    BUILD_DATE,
                ]
            )
            == 0
        )
    assert output.read_text().count("reuse=true\n") == 2
    assert output.read_text().count(f"rc_tag={TAG}\n") == 2
    assert candidate.wheel.read_bytes() == original_wheel
    assert (tmp_path / "rc-provenance.json").read_bytes() == original_provenance
    assert any("/actions/runs/42/attempts/1" in path for path, _ in candidate.calls)


def test_failed_verification_produces_no_publish_eligibility(
    candidate, tmp_path, monkeypatch
):
    output = tmp_path / "outputs"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_REPOSITORY", REPOSITORY)
    candidate.responses[f"{ROOT}/git/ref/tags/{TAG}"]["object"]["sha"] = "f" * 40
    with pytest.raises(ValueError):
        nightly_rc.main(
            [
                "check",
                "--base-version",
                VERSION,
                "--source-sha",
                SHA,
                "--build-date",
                BUILD_DATE,
            ]
        )
    assert not output.exists()


def test_provenance_binds_full_source_attempt_and_exact_wheel(candidate):
    assert candidate.record["build_date"] == BUILD_DATE
    assert candidate.record["rc_tag"] == TAG
    assert candidate.record["source_sha"] == SHA
    assert candidate.record["release_readiness_run_attempt"] == "1"
    assert set(candidate.record["artifacts"]) == set(
        nightly_rc.expected_artifacts(VERSION, SHA)
    )
    assert (
        candidate.record["artifacts"][candidate.wheel.name]
        == hashlib.sha256(candidate.wheel.read_bytes()).hexdigest()
    )


@pytest.mark.parametrize(
    "filenames", [[], ["ai_guardian-test.whl", "other-package.whl"]]
)
def test_provenance_refuses_missing_or_extra_distribution_files(tmp_path, filenames):
    for filename in filenames:
        (tmp_path / filename).write_bytes(b"isolated wheel fixture")
    with pytest.raises(ValueError, match="exactly one"):
        nightly_rc.write_provenance(
            tmp_path, REPOSITORY, VERSION, SHA, "42", "1", BUILD_DATE
        )
    assert not (tmp_path / "rc-provenance.json").exists()


@pytest.mark.parametrize("status", [403, 404, 500])
def test_api_only_accepts_explicit_not_found_for_absence(monkeypatch, status):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(
            returncode=1, stdout=b"", stderr=f"gh: error (HTTP {status})".encode()
        )

    monkeypatch.setattr(nightly_rc.subprocess, "run", run)
    if status == 404:
        assert (
            nightly_rc._api("repos/test/test/releases/tags/rc-test", missing_ok=True)
            is None
        )
    else:
        with pytest.raises(RuntimeError, match="refusing publication"):
            nightly_rc._api("repos/test/test/releases/tags/rc-test", missing_ok=True)
    assert calls[0][:2] == ["gh", "api"]
    assert "--method" not in calls[0]


@pytest.mark.parametrize("source_sha", ["a" * 12, "a" * 39, "A" * 40, "a" * 40 + "\n"])
def test_candidate_identity_rejects_non_full_sha(source_sha):
    with pytest.raises(ValueError, match="full source commit"):
        nightly_rc.candidate_tag(VERSION, source_sha, BUILD_DATE)


@pytest.mark.parametrize("build_date", ["2026-12-01", "2028-02-29", "2026-01-01"])
def test_candidate_tag_preserves_version_sha_and_valid_date(build_date):
    assert nightly_rc.candidate_tag(VERSION, SHA, build_date) == (
        f"rc-{VERSION}-nightly-{SHA[:12]}-{build_date}"
    )


@pytest.mark.parametrize(
    "build_date",
    [
        "",
        "20261201",
        "2026-2-01",
        "2026-02-29",
        "2026-04-31",
        "2026-13-01",
        "0000-01-01",
        "2026-12-01\n",
        "2026-12-01T00:00:00Z",
    ],
)
def test_invalid_build_date_fails_before_candidate_lookup(monkeypatch, build_date):
    def unexpected_api(*args, **kwargs):
        pytest.fail("Invalid date must not reach GitHub")

    monkeypatch.setattr(nightly_rc, "_api", unexpected_api)
    with pytest.raises(ValueError, match="valid YYYY-MM-DD UTC date"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, build_date)


def test_different_day_creates_distinct_identity_without_reusing_previous_day(
    candidate,
):
    next_tag = nightly_rc.candidate_tag(VERSION, SHA, "2026-12-02")
    candidate.responses[f"{ROOT}/releases/tags/{next_tag}"] = None
    candidate.responses[f"{ROOT}/git/ref/tags/{next_tag}"] = None
    assert not nightly_rc.verify_existing_candidate(
        REPOSITORY, VERSION, SHA, "2026-12-02"
    )
    assert all(next_tag in path for path, _ in candidate.calls)


def test_provenance_cli_uses_explicit_date(candidate, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    dist = tmp_path / "dist"
    dist.mkdir()
    make_candidate_files(dist)
    monkeypatch.setenv("GITHUB_REPOSITORY", REPOSITORY)
    monkeypatch.setenv("GITHUB_RUN_ID", "42")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    assert (
        nightly_rc.main(
            [
                "provenance",
                "--base-version",
                VERSION,
                "--source-sha",
                SHA,
                "--build-date",
                BUILD_DATE,
            ]
        )
        == 0
    )
    record = json.loads((dist / "rc-provenance.json").read_text())
    assert record["build_date"] == BUILD_DATE
    assert record["rc_tag"] == TAG


def test_complete_inventory_includes_all_supported_platforms(candidate):
    inventory = nightly_rc.expected_artifacts(VERSION, SHA)
    assert len(inventory) == 13
    assert {m["target"] for m in inventory.values() if m["kind"] == "openshell"} == set(
        nightly_rc.OPENSHELL_TARGETS
    )
    assert {
        (m["platform"], m["architecture"])
        for m in inventory.values()
        if m["kind"] == "bifrost"
    } == {
        ("linux", "amd64"),
        ("linux", "arm64"),
    }
    assert set(candidate.record["asset_metadata"]) == set(inventory)
    assert nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_native_inventory_matches_maintained_bifrost_compatibility_contract():
    root = Path(__file__).resolve().parents[2]
    compatibility = json.loads(
        (root / "go/bifrost-middleware/compatibility.json").read_text()
    )
    assert len(compatibility["variants"]) == len(nightly_rc.BIFROST_VARIANTS)
    actual = {
        name: metadata
        for name, metadata in nightly_rc.expected_artifacts(VERSION, SHA).items()
        if metadata["kind"] == "bifrost"
    }
    normalized = nightly_rc.artifact_version(VERSION, SHA)
    assert set(actual) == {
        platform["artifact"].replace(".so", f"-{normalized}.so")
        for variant in compatibility["variants"]
        for platform in variant["platforms"]
    }
    for variant in compatibility["variants"]:
        for platform in variant["platforms"]:
            item = actual[platform["artifact"].replace(".so", f"-{normalized}.so")]
            assert item["architecture"] == platform["architecture"]
            assert item["libc"] == platform["libc"]
            assert item["range_id"] == variant["id"]
            assert item["compatibility_range"] == variant["compatibility_range"]
            assert item["bifrost_build_version"] == variant["bifrost"]["version"]
            assert item["bifrost_build_revision"] == variant["bifrost"]["revision"]
            assert item["tested_hosts"] == variant["tested_hosts"]
            assert item["go"] == variant["toolchain"]["go"]


@pytest.mark.parametrize(
    "kind",
    [
        "wheel",
        "sdist",
        "openshell",
        "bifrost",
        "bifrost-checksum",
        "checksums",
        "package-provenance",
        "bifrost-provenance",
    ],
)
@pytest.mark.parametrize("change", ["missing", "corrupt"])
def test_every_required_asset_is_verified(candidate, kind, change):
    name = next(
        n for n, m in candidate.record["asset_metadata"].items() if m["kind"] == kind
    )
    asset = next(a for a in candidate.release["assets"] if a["name"] == name)
    if change == "missing":
        candidate.release["assets"].remove(asset)
    else:
        candidate.responses[f"{ROOT}/releases/assets/{asset['id']}"] = (
            b"x" * asset["size"]
        )
    with pytest.raises(ValueError):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def _rehash(payloads, record):
    payloads["checksums.txt"] = nightly_rc.checksums(
        {n: data for n, data in payloads.items() if n != "checksums.txt"}
    )
    record["artifacts"] = {
        n: hashlib.sha256(data).hexdigest() for n, data in payloads.items()
    }


def test_manifest_must_cover_all_artifacts_even_if_provenance_hash_matches(candidate):
    payloads = {
        a["name"]: candidate.responses[f"{ROOT}/releases/assets/{a['id']}"]
        for a in candidate.release["assets"]
        if a["name"] != "rc-provenance.json"
    }
    payloads["checksums.txt"] = nightly_rc.checksums(
        {candidate.wheel.name: candidate.wheel.read_bytes()}
    )
    candidate.record["artifacts"]["checksums.txt"] = hashlib.sha256(
        payloads["checksums.txt"]
    ).hexdigest()
    with pytest.raises(ValueError, match="manifest"):
        nightly_rc.validate_artifacts(payloads, candidate.record, VERSION, SHA)


@pytest.mark.parametrize("kind", ["wheel", "sdist", "openshell", "bifrost"])
def test_rehashed_wrong_version_or_architecture_is_rejected(candidate, kind):
    payloads = {
        a["name"]: candidate.responses[f"{ROOT}/releases/assets/{a['id']}"]
        for a in candidate.release["assets"]
        if a["name"] != "rc-provenance.json"
    }
    name = next(
        n for n, m in candidate.record["asset_metadata"].items() if m["kind"] == kind
    )
    if kind == "wheel":
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            normalized = nightly_rc.artifact_version(VERSION, SHA)
            archive.writestr(
                f"ai_guardian-{normalized}.dist-info/METADATA",
                b"Name: ai-guardian\nVersion: 0.0.1\n",
            )
        payloads[name] = buffer.getvalue()
    elif kind == "bifrost":
        payloads[name] = binary_fixture({"platform": "linux", "architecture": "arm64"})
        payloads[name + ".sha256"] = nightly_rc.checksums({name: payloads[name]})
    else:
        buffer = io.BytesIO()
        root = name.removesuffix(".tar.gz")
        contents = (
            {"PKG-INFO": b"Name: ai-guardian\nVersion: 0.0.1\n"}
            if kind == "sdist"
            else {
                "ai-guardian-openshell-middleware": binary_fixture(
                    {"platform": "darwin", "architecture": "arm64"}
                ),
                "README.md": b"usage",
                "LICENSE": b"Apache-2.0",
            }
        )
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            for filename, content in contents.items():
                entry = tarfile.TarInfo(f"{root}/{filename}")
                entry.size = len(content)
                entry.mode = 0o755
                archive.addfile(entry, io.BytesIO(content))
        payloads[name] = buffer.getvalue()
    for build_name, metadata in candidate.record["asset_metadata"].items():
        if metadata["kind"] in {"package-provenance", "bifrost-provenance"}:
            build = json.loads(payloads[build_name])
            build["artifacts"] = {
                n: hashlib.sha256(payloads[n]).hexdigest() for n in build["artifacts"]
            }
            payloads[build_name] = json.dumps(build).encode()
    _rehash(payloads, candidate.record)
    with pytest.raises(ValueError, match="metadata version|platform/architecture"):
        nightly_rc.validate_artifacts(payloads, candidate.record, VERSION, SHA)


@pytest.mark.parametrize(
    "field", ["source_sha", "version", "run_attempt", "asset_metadata", "artifacts"]
)
def test_build_provenance_is_checked_independently(candidate, field):
    payloads = {
        a["name"]: candidate.responses[f"{ROOT}/releases/assets/{a['id']}"]
        for a in candidate.release["assets"]
        if a["name"] != "rc-provenance.json"
    }
    name = next(
        n
        for n, metadata in candidate.record["asset_metadata"].items()
        if metadata["kind"] == "bifrost-provenance"
    )
    build = json.loads(payloads[name])
    build[field] = "wrong"
    payloads[name] = json.dumps(build).encode()
    _rehash(payloads, candidate.record)
    with pytest.raises(ValueError, match="build provenance"):
        nightly_rc.validate_artifacts(payloads, candidate.record, VERSION, SHA)


def test_failed_local_validation_writes_no_provenance_or_manifest(tmp_path):
    make_candidate_files(tmp_path)
    wheel = next(tmp_path.glob("*.whl"))
    wheel.write_bytes(b"not a wheel")
    with pytest.raises(zipfile.BadZipFile):
        nightly_rc.write_provenance(
            tmp_path, REPOSITORY, VERSION, SHA, "42", "1", BUILD_DATE
        )
    assert not (tmp_path / "rc-provenance.json").exists()
    assert not (tmp_path / "checksums.txt").exists()


@pytest.mark.parametrize(
    "version,expected",
    [
        ("1.24.0-dev", "1.24.0.dev0"),
        ("1.24.0.dev3", "1.24.0.dev3"),
        ("1.24.0", "1.24.0"),
    ],
)
def test_consistent_rc_artifact_version(version, expected):
    assert (
        nightly_rc.artifact_version(version, SHA) == expected + "+nightly." + SHA[:12]
    )


@pytest.mark.parametrize("name", list(nightly_rc.expected_artifacts(VERSION, SHA)))
def test_no_platform_or_supporting_asset_may_be_omitted(candidate, name):
    candidate.release["assets"] = [
        asset for asset in candidate.release["assets"] if asset["name"] != name
    ]
    with pytest.raises(ValueError, match="incomplete or unexpected"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA, BUILD_DATE)


def test_shared_builder_plugins_are_qualified_without_changing_binary_bytes(tmp_path):
    make_candidate_files(tmp_path)
    normalized = nightly_rc.artifact_version(VERSION, SHA)
    original_plugins = {}
    for name, metadata in nightly_rc.expected_artifacts(VERSION, SHA).items():
        if metadata["kind"] == "bifrost":
            canonical = name.replace(f"-{normalized}.so", ".so")
            original_plugins[name] = (tmp_path / name).read_bytes()
            (tmp_path / name).rename(tmp_path / canonical)
            (tmp_path / (name + ".sha256")).unlink()
            (tmp_path / (canonical + ".sha256")).write_bytes(
                nightly_rc.checksums({canonical: original_plugins[name]})
            )
    nightly_rc.write_provenance(
        tmp_path, REPOSITORY, VERSION, SHA, "42", "1", BUILD_DATE
    )
    assert {item.name for item in tmp_path.iterdir() if item.is_file()} == set(
        nightly_rc.expected_artifacts(VERSION, SHA)
    ) | {"rc-provenance.json"}
    for name, payload in original_plugins.items():
        assert (tmp_path / name).read_bytes() == payload
        assert (tmp_path / (name + ".sha256")).read_bytes() == nightly_rc.checksums(
            {name: payload}
        )
