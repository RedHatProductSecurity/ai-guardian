"""Contract tests for immutable nightly Release Candidate promotion."""

from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/nightly-release-candidate.yml"
READINESS = ROOT / ".github/workflows/release-readiness.yml"
BUILD_WHEEL = ROOT / ".github/workflows/build-wheel.yml"


def _workflow(path):
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    # PyYAML's YAML 1.1 loader interprets the GitHub Actions `on` key as True.
    workflow["on"] = workflow.pop(True, workflow.get("on"))
    return workflow


def test_nightly_workflow_has_schedule_and_safe_manual_revision_input():
    workflow = _workflow(WORKFLOW)

    assert workflow["on"]["schedule"] == [{"cron": "23 2 * * *"}]
    source_sha = workflow["on"]["workflow_dispatch"]["inputs"]["source_sha"]
    assert source_sha["required"] is False
    assert "full" in source_sha["description"].lower()


def test_readiness_is_called_for_selected_sha_before_promotion():
    workflow = _workflow(WORKFLOW)
    readiness = workflow["jobs"]["readiness"]
    promote = workflow["jobs"]["promote"]

    assert readiness["uses"] == "./.github/workflows/release-readiness.yml"
    assert "source_ref" in readiness["with"]
    assert "resolve-source" in readiness["needs"]
    assert promote["needs"] == ["resolve-source", "readiness"]
    assert "needs.readiness.result == 'success'" in promote["if"]


def test_promotion_verifies_sha_and_publishes_provenance():
    workflow = _workflow(WORKFLOW)
    steps = workflow["jobs"]["promote"]["steps"]
    text = "\n".join(step.get("run", "") for step in steps)
    release = next(
        step for step in steps if step.get("uses", "").startswith("softprops/")
    )

    assert 'test "$(git rev-parse HEAD)" = "$SOURCE_SHA"' in text
    assert '"source_sha": source_sha' in text
    assert '"release_readiness_run_ids"' in text
    assert (
        release["with"]["target_commitish"]
        == "${{ needs.resolve-source.outputs.source_sha }}"
    )
    assert "dist/rc-provenance.json" in release["with"]["files"]


def test_failure_report_is_always_run_and_deduplicates_open_issue():
    workflow = _workflow(WORKFLOW)
    job = workflow["jobs"]["report-failure"]
    script = job["steps"][0]["with"]["script"]

    assert "always()" in job["if"]
    assert "needs.readiness.result != 'success'" in job["if"]
    assert "issues.listForRepo" in script
    assert "title === title" in script
    assert "createComment" in script
    assert "No RC was published" in script


def test_release_readiness_accepts_explicit_source_ref_for_every_checkout():
    workflow = _workflow(READINESS)
    checkouts = [
        step
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
        if step.get("uses") == "actions/checkout@v7"
    ]

    assert checkouts
    assert len(checkouts) == 19
    assert all(
        step["with"]["ref"] == "${{ inputs.source_ref || github.sha }}"
        for step in checkouts
    )


def test_main_push_wheel_build_no_longer_publishes_an_unqualified_rc():
    workflow_text = BUILD_WHEEL.read_text(encoding="utf-8")

    assert "softprops/action-gh-release" not in workflow_text
