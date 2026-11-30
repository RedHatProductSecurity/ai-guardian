"""Isolated nightly publication identity and immutable rerun regression tests."""

import hashlib
import json
from types import SimpleNamespace

import pytest

from scripts import nightly_rc

REPOSITORY = "RedHatProductSecurity/ai-guardian"
VERSION = "1.24.0-dev"
SHA = "a" * 40
TAG = nightly_rc.candidate_tag(VERSION, SHA)
ROOT = f"repos/{REPOSITORY}"


@pytest.fixture
def candidate(tmp_path, monkeypatch):
    wheel = tmp_path / "ai_guardian-1.24.0.dev0+nightly.aaaaaaaaaaaa-py3-none-any.whl"
    wheel.write_bytes(b"qualified candidate wheel")
    nightly_rc.write_provenance(tmp_path, REPOSITORY, VERSION, SHA, "42", "1")
    record = json.loads((tmp_path / "rc-provenance.json").read_text())
    release = {
        "tag_name": TAG,
        "draft": False,
        "prerelease": True,
        "assets": [
            {"name": "rc-provenance.json", "id": 1, "state": "uploaded"},
            {"name": wheel.name, "id": 2, "state": "uploaded"},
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
    assert nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA) is False
    assert len(candidate.calls) == 2


@pytest.mark.parametrize("missing", ["releases/tags", "git/ref/tags"])
def test_partial_candidate_is_never_repaired(candidate, missing):
    candidate.responses[f"{ROOT}/{missing}/{TAG}"] = None
    with pytest.raises(ValueError, match="counterpart"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


def test_annotated_tag_is_peeled_and_full_sha_checked(candidate):
    annotation = "c" * 40
    candidate.responses[f"{ROOT}/git/ref/tags/{TAG}"]["object"] = {
        "type": "tag",
        "sha": annotation,
    }
    candidate.responses[f"{ROOT}/git/tags/{annotation}"] = {
        "object": {"type": "commit", "sha": SHA}
    }
    assert nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA) is True
    candidate.responses[f"{ROOT}/git/tags/{annotation}"]["object"]["sha"] = (
        SHA[:12] + "d" * 28
    )
    with pytest.raises(ValueError, match="full selected source SHA"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


def test_successful_run_path_can_include_its_ref(candidate):
    candidate.responses[f"{ROOT}/actions/runs/42/attempts/1"]["path"] += "@main"
    assert nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA) is True


@pytest.mark.parametrize(
    "field,value",
    [
        ("source_sha", "b" * 40),
        ("repository", "other/repository"),
        ("version", "1.25.0-dev"),
        ("rc_tag", "rc-other"),
    ],
)
def test_mismatched_provenance_fails_closed(candidate, field, value):
    candidate.record[field] = value
    candidate.refresh()
    with pytest.raises(ValueError, match="provenance does not match"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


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
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


@pytest.mark.parametrize(
    "field", ["artifacts", "release_readiness_run_attempt", "release_readiness_run_ids"]
)
def test_legacy_or_unverifiable_provenance_is_not_reused(candidate, field):
    del candidate.record[field]
    candidate.refresh()
    with pytest.raises(ValueError):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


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
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


def test_corrupted_wheel_is_not_reused(candidate):
    candidate.responses[f"{ROOT}/releases/assets/2"] = b"x" * len(
        candidate.wheel.read_bytes()
    )
    with pytest.raises(ValueError, match="recorded SHA-256"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


def test_truncated_asset_is_not_reused(candidate):
    candidate.responses[f"{ROOT}/releases/assets/2"] = b"truncated"
    with pytest.raises(ValueError, match="asset size"):
        nightly_rc.verify_existing_candidate(REPOSITORY, VERSION, SHA)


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
            nightly_rc.main(["check", "--base-version", VERSION, "--source-sha", SHA])
            == 0
        )
    assert output.read_text().count("reuse=true\n") == 2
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
        nightly_rc.main(["check", "--base-version", VERSION, "--source-sha", SHA])
    assert not output.exists()


def test_provenance_binds_full_source_attempt_and_exact_wheel(candidate):
    assert candidate.record["source_sha"] == SHA
    assert candidate.record["release_readiness_run_attempt"] == "1"
    assert candidate.record["artifacts"] == {
        candidate.wheel.name: hashlib.sha256(candidate.wheel.read_bytes()).hexdigest()
    }


@pytest.mark.parametrize(
    "filenames", [[], ["ai_guardian-test.whl", "other-package.whl"]]
)
def test_provenance_refuses_missing_or_extra_distribution_files(tmp_path, filenames):
    for filename in filenames:
        (tmp_path / filename).write_bytes(b"isolated wheel fixture")
    with pytest.raises(ValueError, match="exactly one"):
        nightly_rc.write_provenance(tmp_path, REPOSITORY, VERSION, SHA, "42", "1")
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
        nightly_rc.candidate_tag(VERSION, source_sha)
