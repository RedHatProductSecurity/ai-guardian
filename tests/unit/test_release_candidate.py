"""Immutable RC selection, metadata-only source, and in-place promotion contracts."""

import copy
import hashlib
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from scripts import nightly_rc, release_candidate as rc
from tests.unit.test_nightly_rc import make_candidate_files

BASE = "1.24.0-dev"
VERSION = "1.24.0"
SOURCE = "a" * 40
STABLE = "b" * 40
TAG = nightly_rc.candidate_tag(BASE, SOURCE, "2026-12-01")
WHEEL = "ai_guardian-1.24.0.dev0+nightly.aaaaaaaaaaaa-py3-none-any.whl"


@pytest.fixture
def candidate(monkeypatch, tmp_path_factory):
    directory = tmp_path_factory.mktemp("candidate-assets")
    make_candidate_files(directory, BASE, SOURCE)
    nightly_rc.write_provenance(
        directory, rc.REPOSITORY, BASE, SOURCE, "42", "2", "2026-12-01"
    )
    payloads = {path.name: path.read_bytes() for path in directory.iterdir()}
    entries = [
        {"id": i, "name": name, "state": "uploaded", "size": len(payload)}
        for i, (name, payload) in enumerate(payloads.items(), 1)
    ]
    release = {"id": 123, "tag_name": TAG, "draft": False, "prerelease": True}
    responses = {
        f"git/ref/tags/v{VERSION}": None,
        f"releases/tags/v{VERSION}": None,
        f"git/ref/tags/{TAG}": {"object": {"type": "commit", "sha": SOURCE}},
        f"releases/tags/{TAG}": release,
        "releases/123": release,
        "releases/123/assets?per_page=100&page=1": entries,
        "actions/runs/42/attempts/2": {
            "id": 42,
            "run_attempt": 2,
            "status": "completed",
            "conclusion": "success",
            "path": ".github/workflows/nightly-release-candidate.yml@main",
            "repository": {"full_name": rc.REPOSITORY},
        },
        **{f"releases/assets/{item['id']}": payloads[item["name"]] for item in entries},
    }
    calls = []

    def api(path, **kwargs):
        calls.append((path, kwargs))
        if "patch" in kwargs:
            release.update(kwargs["patch"])
            responses[f"releases/tags/v{VERSION}"] = release
            return release
        result = responses[path]
        if isinstance(result, Exception):
            raise result
        return result

    monkeypatch.setattr(rc, "api", api)
    record = rc.inspect(TAG, VERSION)
    calls.clear()
    return SimpleNamespace(
        record=record,
        responses=responses,
        calls=calls,
        release=release,
        entries=entries,
        api=api,
    )


def test_inspect_records_original_hashes_and_is_read_only(candidate):
    assert rc.inspect(TAG, VERSION) == candidate.record
    assert candidate.record["release_id"] == 123
    assert set(candidate.record["artifacts"]) == set(
        nightly_rc.expected_artifacts(BASE, SOURCE)
    ) | {"rc-provenance.json"}
    assert not any("patch" in kwargs for _, kwargs in candidate.calls)


@pytest.mark.parametrize(
    "path", [f"git/ref/tags/v{VERSION}", f"releases/tags/v{VERSION}"]
)
@pytest.mark.parametrize("value", [{"id": 999}, RuntimeError("HTTP 403")])
def test_inspect_stable_conflict_and_api_error_fail_closed(candidate, path, value):
    candidate.responses[path] = value
    with pytest.raises((ValueError, RuntimeError)):
        rc.inspect(TAG, VERSION)


@pytest.mark.parametrize(
    "tag,version",
    [
        ("rc-1.24.0-dev-nightly-aaaaaaaaaaaa-2026-02-30", VERSION),
        (TAG.replace("aaaaaaaaaaaa", "cccccccccccc"), VERSION),
        (TAG, "1.25.0"),
        ("nightly", VERSION),
        (TAG, "1.24.0-dev"),
    ],
)
def test_invalid_rc_identity(candidate, tag, version):
    if tag not in {TAG, "nightly"}:
        candidate.responses[f"releases/tags/{tag}"] = candidate.release
    with pytest.raises(ValueError):
        rc.inspect(tag, version)


@pytest.mark.parametrize(
    "change", ["sha", "run", "hash", "extra", "missing", "duplicate"]
)
def test_original_candidate_validation(candidate, change):
    if change == "sha":
        candidate.responses[f"git/ref/tags/{TAG}"]["object"]["sha"] = "c" * 40
    elif change == "run":
        candidate.responses["actions/runs/42/attempts/2"]["conclusion"] = "failure"
    elif change == "hash":
        candidate.responses["releases/assets/1"] = b"other"
    elif change == "extra":
        candidate.entries.append(
            {"id": 999, "name": "other.txt", "state": "uploaded", "size": 1}
        )
        candidate.responses["releases/assets/999"] = b"x"
    elif change == "missing":
        candidate.entries.pop()
    else:
        candidate.entries.append(candidate.entries[0])
    with pytest.raises(ValueError):
        rc.inspect(TAG, VERSION)


@pytest.mark.parametrize(
    "field,value",
    [
        ("release_id", True),
        ("release_id", "123"),
        ("version", []),
        ("source_sha", 123),
        ("provenance", []),
        ("artifacts", []),
        ("rc_tag", None),
    ],
)
def test_record_types_are_not_coerced(candidate, field, value):
    candidate.record[field] = value
    with pytest.raises(ValueError):
        rc.validate_record(candidate.record)


@pytest.mark.parametrize("base", ["1.24.0.dev7", "1.24.0"])
def test_supported_candidate_base_versions(candidate, base):
    record = candidate.record
    record["rc_tag"] = nightly_rc.candidate_tag(base, SOURCE, "2026-12-01")
    record["provenance"]["version"] = base
    record["artifacts"] = {
        name: "0" * 64 for name in nightly_rc.expected_artifacts(base, SOURCE)
    } | {"rc-provenance.json": record["artifacts"]["rc-provenance.json"]}
    assert rc.validate_record(record) is record


@pytest.mark.parametrize("change", ["wheel-only", "missing-checksums", "extra"])
def test_record_requires_exact_expanded_inventory(candidate, change):
    hashes = candidate.record["artifacts"]
    if change == "wheel-only":
        candidate.record["artifacts"] = {
            name: hashes[name] for name in (WHEEL, "rc-provenance.json")
        }
    elif change == "missing-checksums":
        del hashes["checksums.txt"]
    else:
        hashes["unexpected.tar.gz"] = "0" * 64
    with pytest.raises(ValueError, match="hash inventory"):
        rc.validate_record(candidate.record)


def test_extra_record_fields_rejected(candidate):
    candidate.record["repository"] = "other/repository"
    with pytest.raises(ValueError, match="record fields"):
        rc.validate_record(candidate.record)


def test_original_provenance_must_equal_record(candidate):
    candidate.record["provenance"]["build_date"] = "2026-11-30"
    with pytest.raises(ValueError, match="provenance changed"):
        rc.verify_original(candidate.record, candidate.release, rc.assets(123), False)


def test_rehashed_invalid_manifest_is_rejected(candidate):
    record = candidate.record
    provenance = record["provenance"]
    for name, payload in (
        ("checksums.txt", b"invalid checksum manifest\n"),
        ("rc-provenance.json", None),
    ):
        if payload is None:
            payload = json.dumps(provenance).encode()
        digest = hashlib.sha256(payload).hexdigest()
        asset = next(item for item in candidate.entries if item["name"] == name)
        candidate.responses[f"releases/assets/{asset['id']}"] = payload
        asset["size"] = len(payload)
        record["artifacts"][name] = digest
        if name != "rc-provenance.json":
            provenance["artifacts"][name] = digest
    with pytest.raises(ValueError):
        rc.verify_original(record, candidate.release, rc.assets(123), False)


def test_annotated_candidate_tag_requires_full_sha(candidate):
    annotation = "c" * 40
    candidate.responses[f"git/ref/tags/{TAG}"]["object"] = {
        "type": "tag",
        "sha": annotation,
    }
    candidate.responses[f"git/tags/{annotation}"] = {
        "object": {"type": "commit", "sha": SOURCE}
    }
    assert rc.inspect(TAG, VERSION) == candidate.record
    candidate.responses[f"git/tags/{annotation}"]["object"]["sha"] = (
        SOURCE[:12] + "d" * 28
    )
    with pytest.raises(ValueError, match="full selected source SHA"):
        rc.inspect(TAG, VERSION)


def test_cli_inspect_and_record_same_json(candidate, tmp_path, capsys):
    assert rc.main(["inspect", "--rc", TAG, "--version", VERSION]) == 0
    assert json.loads(capsys.readouterr().out) == candidate.record
    output = tmp_path / rc.RECORD
    rc.main(["record", "--rc", TAG, "--version", VERSION, "--output", str(output)])
    assert json.loads(output.read_bytes()) == candidate.record


@pytest.fixture
def prepared(candidate, monkeypatch):
    monkeypatch.setattr(
        rc, "command", lambda *args: json.dumps(candidate.record).encode()
    )
    source_calls = []
    monkeypatch.setattr(rc, "validate_source", lambda *args: source_calls.append(args))
    candidate.source_calls = source_calls
    return candidate


def test_validate_prepared_rechecks_original_and_stable_absence(prepared):
    assert rc.validate_prepared(f"v{VERSION}", STABLE) == prepared.record
    assert prepared.source_calls == [(prepared.record, STABLE)]
    assert (f"git/ref/tags/v{VERSION}", {"missing_ok": True}) in prepared.calls
    assert ("actions/runs/42/attempts/2", {}) in prepared.calls
    assert not any("patch" in kwargs for _, kwargs in prepared.calls)


@pytest.mark.parametrize(
    "change", ["record", "release-id", "readiness", "stable-conflict", "assets"]
)
def test_validate_prepared_rejects_changed_original_evidence(prepared, change):
    if change == "record":
        prepared.record["artifacts"][WHEEL] = "0" * 64
    elif change == "release-id":
        prepared.record["release_id"] = 456
    elif change == "readiness":
        prepared.responses["actions/runs/42/attempts/2"]["conclusion"] = "failure"
    elif change == "stable-conflict":
        prepared.responses[f"releases/tags/v{VERSION}"] = {"id": 456}
    else:
        prepared.responses["releases/assets/1"] = b"other"
    with pytest.raises(ValueError):
        rc.validate_prepared(f"v{VERSION}", STABLE)
    assert not any("patch" in kwargs for _, kwargs in prepared.calls)


@pytest.mark.parametrize(
    "tag,sha", [("v1.25.0", STABLE), ("1.24.0", STABLE), (f"v{VERSION}", "short")]
)
def test_validate_prepared_rejects_tag_mismatch_or_invalid_identity(prepared, tag, sha):
    with pytest.raises(ValueError):
        rc.validate_prepared(tag, sha)
    assert not prepared.calls
    assert not prepared.source_calls


def test_validate_cli_outputs_verified_record(prepared, capsys):
    assert rc.main(["validate", "--tag", f"v{VERSION}", "--source-sha", STABLE]) == 0
    assert json.loads(capsys.readouterr().out) == prepared.record


@pytest.fixture
def promotion(candidate, monkeypatch):
    monkeypatch.setattr(rc, "authorize", lambda *args: None)
    monkeypatch.setattr(rc, "validate_source", lambda *args: "## [1.24.0]\nChanges")
    monkeypatch.setattr(
        rc, "command", lambda *args: json.dumps(candidate.record).encode()
    )
    candidate.responses[f"git/ref/tags/v{VERSION}"] = {
        "object": {"type": "commit", "sha": STABLE}
    }
    return candidate


def test_promote_same_id_preserves_assets_and_repeat_allows_stable_extras(promotion):
    original = copy.deepcopy(promotion.entries)
    assert rc.promote(f"v{VERSION}", STABLE)["id"] == 123
    patches = [kwargs["patch"] for _, kwargs in promotion.calls if "patch" in kwargs]
    assert len(patches) == 1
    assert patches[0]["target_commitish"] == STABLE
    assert SOURCE in patches[0]["body"]
    assert "attempt 2" in patches[0]["body"]
    assert promotion.record["artifacts"]["rc-provenance.json"] in patches[0]["body"]
    assert promotion.entries == original
    promotion.entries.append(
        {"id": 99, "name": "stable.tar.gz", "state": "uploaded", "size": 9}
    )
    rc.promote(f"v{VERSION}", STABLE)
    assert len([kwargs for _, kwargs in promotion.calls if "patch" in kwargs]) == 1


def test_uncertain_patch_retry_verifies_same_release(promotion, monkeypatch):
    def uncertain(path, **kwargs):
        value = promotion.api(path, **kwargs)
        if "patch" in kwargs:
            raise subprocess.TimeoutExpired("gh", 120)
        return value

    monkeypatch.setattr(rc, "api", uncertain)
    with pytest.raises(RuntimeError, match="outcome is uncertain.*release ID 123"):
        rc.promote(f"v{VERSION}", STABLE)
    assert rc.promote(f"v{VERSION}", STABLE)["id"] == 123
    assert len([kwargs for _, kwargs in promotion.calls if "patch" in kwargs]) == 1


def test_success_response_without_promotion_fails_without_repeated_patch(
    promotion, monkeypatch
):
    def no_mutation(path, **kwargs):
        if "patch" in kwargs:
            promotion.calls.append((path, kwargs))
            return promotion.release
        return promotion.api(path, **kwargs)

    monkeypatch.setattr(rc, "api", no_mutation)
    with pytest.raises(ValueError, match="identity changed"):
        rc.promote(f"v{VERSION}", STABLE)
    assert len([kwargs for _, kwargs in promotion.calls if "patch" in kwargs]) == 1


@pytest.mark.parametrize("change", ["asset", "target", "draft", "prerelease", "tag"])
def test_repeat_promotion_revalidates_preserved_evidence(promotion, change):
    rc.promote(f"v{VERSION}", STABLE)
    if change == "asset":
        promotion.responses["releases/assets/1"] = b"other"
    elif change == "target":
        promotion.release["target_commitish"] = SOURCE
    elif change == "draft":
        promotion.release["draft"] = True
    elif change == "prerelease":
        promotion.release["prerelease"] = True
    else:
        promotion.release["tag_name"] = "v1.25.0"
    with pytest.raises(ValueError):
        rc.promote(f"v{VERSION}", STABLE)
    assert len([kwargs for _, kwargs in promotion.calls if "patch" in kwargs]) == 1


@pytest.mark.parametrize(
    "change", ["tag", "conflict", "release-id", "source-tag", "assets", "unavailable"]
)
def test_promote_rejects_stale_or_changed_identity(promotion, change):
    if change == "tag":
        promotion.responses[f"git/ref/tags/v{VERSION}"]["object"]["sha"] = SOURCE
    elif change == "conflict":
        promotion.responses[f"releases/tags/v{VERSION}"] = {"id": 456}
    elif change == "release-id":
        promotion.release["id"] = 456
    elif change == "source-tag":
        promotion.responses[f"git/ref/tags/{TAG}"]["object"]["sha"] = STABLE
    elif change == "unavailable":
        promotion.responses["releases/123"] = RuntimeError("HTTP 404")
    else:
        promotion.responses["releases/assets/1"] = b"other"
    with pytest.raises((ValueError, RuntimeError)):
        rc.promote(f"v{VERSION}", STABLE)
    assert not any("patch" in kwargs for _, kwargs in promotion.calls)


def test_asset_pagination(candidate):
    candidate.responses["releases/123/assets?per_page=100&page=1"] = [
        {"id": i, "name": f"asset-{i}", "state": "uploaded", "size": 1}
        for i in range(1, 101)
    ]
    candidate.responses["releases/123/assets?per_page=100&page=2"] = [
        {"id": 101, "name": "asset-101", "state": "uploaded", "size": 1}
    ]
    assert len(rc.assets(123)) == 101


@pytest.fixture
def git_source(candidate, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)

    def git(*args):
        return subprocess.check_output(["git", *args], cwd=tmp_path).decode().strip()

    git("init", "-q")
    git("config", "user.email", "test@example.invalid")
    git("config", "user.name", "Release test")
    files = {
        "pyproject.toml": '[project]\nname = "ai-guardian"\nversion = "1.24.0-dev"\n',
        "src/ai_guardian/__init__.py": '__version__ = "1.24.0-dev"\nVALUE = 1\n',
        "rust/openshell-middleware/Cargo.toml": '[package]\nname = "ai-guardian-openshell-middleware"\nversion = "1.24.0-dev"\n',
        "rust/openshell-middleware/Cargo.lock": '[[package]]\nname = "ai-guardian-openshell-middleware"\nversion = "1.24.0-dev"\n',
        "CHANGELOG.md": "## [Unreleased]\n\nChanges\n",
    }
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    git("add", ".")
    git("commit", "-qm", "Candidate")
    source = git("rev-parse", "HEAD")
    record = copy.deepcopy(candidate.record)
    record["source_sha"] = source
    record["rc_tag"] = nightly_rc.candidate_tag(BASE, source, "2026-12-01")
    record["artifacts"] = {
        name.replace(SOURCE[:12], source[:12]): digest
        for name, digest in record["artifacts"].items()
    }
    record["provenance"]["source_sha"] = source
    record["provenance"]["rc_tag"] = record["rc_tag"]
    for name, text in files.items():
        (tmp_path / name).write_text(text.replace(BASE, VERSION))
    (tmp_path / "CHANGELOG.md").write_text(f"## [{VERSION}] - 2026-12-01\n\nChanges\n")
    (tmp_path / rc.RECORD).write_text(json.dumps(record))
    git("add", ".")
    git("commit", "-qm", "Release metadata")
    return SimpleNamespace(
        record=record, git=git, root=tmp_path, sha=git("rev-parse", "HEAD")
    )


def test_real_git_metadata_commit(git_source):
    assert "Changes" in rc.validate_source(git_source.record, git_source.sha)


def test_validate_prepared_uses_committed_record_and_real_metadata_validation(
    git_source, monkeypatch
):
    inspected = []

    def inspect(tag, version):
        inspected.append((tag, version))
        return copy.deepcopy(git_source.record)

    monkeypatch.setattr(rc, "inspect", inspect)
    assert rc.validate_prepared(f"v{VERSION}", git_source.sha) == git_source.record
    assert inspected == [(git_source.record["rc_tag"], VERSION)]
    (git_source.root / rc.RECORD).write_text(json.dumps(git_source.record) + "\n")
    with pytest.raises(ValueError, match="committed root record bytes"):
        rc.validate_prepared(f"v{VERSION}", git_source.sha)
    assert len(inspected) == 1


def test_release_helpers_produce_compatible_version_only_metadata(
    git_source, monkeypatch
):
    monkeypatch.syspath_prepend(str(Path(rc.__file__).parent))
    from scripts import release_helper, sync_rust_middleware_version

    source = git_source
    source.git("checkout", "--detach", source.record["source_sha"])
    for path, pattern in (
        ("pyproject.toml", 'version = "{version}"'),
        ("src/ai_guardian/__init__.py", '__version__ = "{version}"'),
    ):
        version_file = release_helper.VersionFile(
            source.root / path, pattern, "Version metadata"
        )
        assert version_file.write_version(VERSION)
    assert sync_rust_middleware_version.sync_version(source.root, VERSION)
    (source.root / "CHANGELOG.md").write_text(
        f"## [{VERSION}] - 2026-12-01\n\nChanges\n"
    )
    (source.root / rc.RECORD).write_text(json.dumps(source.record))
    source.git("add", ".")
    source.git("commit", "-qm", "Metadata from release helpers")
    assert "Changes" in rc.validate_source(
        source.record, source.git("rev-parse", "HEAD")
    )


@pytest.mark.parametrize(
    "change", ["code", "new-file", "version", "extra-commit", "record", "mode", "merge"]
)
def test_real_git_rejects_non_metadata_or_uncommitted_record(git_source, change):
    source = git_source
    if change == "record":
        path = source.root / rc.RECORD
        path.write_text(path.read_text() + "\n")
    elif change == "extra-commit":
        source.git("commit", "--allow-empty", "-qm", "Extra")
    elif change == "merge":
        tree = source.git("rev-parse", "HEAD^{tree}")
        other = source.git("rev-parse", "HEAD~1")
        merged = source.git(
            "commit-tree", tree, "-p", source.sha, "-p", other, "-m", "Merge"
        )
        source.git("update-ref", "HEAD", merged)
    else:
        if change == "new-file":
            (source.root / "new.py").write_text("value = 1\n")
        elif change != "mode":
            path = source.root / "src/ai_guardian/__init__.py"
            path.write_text(
                path.read_text().replace("VALUE = 1", "VALUE = 2")
                if change == "code"
                else '__version__ = "1.25.0"\nVALUE = 1\n'
            )
        source.git("add", ".")
        if change == "mode":
            # Windows does not propagate filesystem chmod into Git's index.
            source.git("update-index", "--chmod=+x", rc.RECORD)
            assert source.git("ls-files", "--stage", rc.RECORD).startswith("100755 ")
        source.git("commit", "--amend", "--no-edit", "-q")
    with pytest.raises(ValueError):
        rc.validate_source(source.record, source.git("rev-parse", "HEAD"))


@pytest.mark.parametrize(
    "field,value",
    [
        ("GITHUB_ACTOR", "someone"),
        ("GITHUB_REPOSITORY", "fork/repo"),
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_SHA", SOURCE),
        ("GITHUB_EVENT_NAME", "pull_request"),
    ],
)
def test_workflow_authorization(monkeypatch, field, value):
    for name, item in {
        "GITHUB_ACTIONS": "true",
        "GITHUB_ACTOR": "itdove",
        "GITHUB_REPOSITORY": rc.REPOSITORY,
        "GITHUB_REF": f"refs/tags/v{VERSION}",
        "GITHUB_SHA": STABLE,
        "GITHUB_EVENT_NAME": "push",
    }.items():
        monkeypatch.setenv(name, item)
    rc.authorize(f"v{VERSION}", STABLE)
    monkeypatch.setenv(field, value)
    with pytest.raises(ValueError, match="Unauthorized"):
        rc.authorize(f"v{VERSION}", STABLE)


@pytest.mark.parametrize(
    "login,origin",
    [
        ("itdove", f"git@github.com:{rc.REPOSITORY}.git"),
        ("other", f"https://github.com/{rc.REPOSITORY}.git"),
        ("itdove", "https://github.com/fork/ai-guardian.git"),
    ],
)
def test_local_authorization(monkeypatch, login, origin):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.setattr(
        rc,
        "command",
        lambda *args: (
            json.dumps({"login": login}).encode()
            if args[0] == "gh"
            else origin.encode()
        ),
    )
    if login == "itdove" and origin == f"git@github.com:{rc.REPOSITORY}.git":
        rc.authorize(f"v{VERSION}", STABLE)
    else:
        with pytest.raises(ValueError, match="requires itdove"):
            rc.authorize(f"v{VERSION}", STABLE)


@pytest.mark.parametrize(
    "status,missing,absent",
    [(404, True, True), (403, True, False), (404, False, False)],
)
def test_api_only_explicit_404_is_absent(monkeypatch, status, missing, absent):
    monkeypatch.setattr(
        rc.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=1, stdout=b"", stderr=f"gh: failure (HTTP {status})".encode()
        ),
    )
    if absent:
        assert rc.api("releases/tags/v1.24.0", missing_ok=missing) is None
    else:
        with pytest.raises(RuntimeError):
            rc.api("releases/tags/v1.24.0", missing_ok=missing)
