"""LiteLLM validates immutable installed wheels without a second publisher."""

import json
import fnmatch
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"


def workflow(name):
    value = yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))
    value["on"] = value.pop(True, value.get("on"))
    return value


def test_standalone_validation_covers_integration_and_contract_changes():
    definition = workflow("litellm-middleware.yml")
    assert {"pull_request", "push", "workflow_dispatch"} <= set(definition["on"])
    for event in ("pull_request", "push"):
        paths = definition["on"][event]["paths"]
        assert "src/ai_guardian/middleware/**" in paths
        assert "pyproject.toml" in paths
        for script in (
            "scripts/litellm_compatibility_probe.py",
            "scripts/litellm_ci.py",
        ):
            assert any(fnmatch.fnmatchcase(script, pattern) for pattern in paths)
        assert ".github/workflows/litellm-*.yml" in paths
    calls = [job for job in definition["jobs"].values() if "uses" in job]
    assert len(calls) == 2
    build = next(job for job in calls if job["uses"].endswith("litellm-build.yml"))
    runtime = next(
        job for job in calls if job["uses"].endswith("litellm-runtime-contract.yml")
    )
    assert build["with"]["source_ref"] == "${{ github.sha }}"
    assert build["needs"] == "validation-boundary"
    assert runtime["with"]["source_ref"] == "${{ github.sha }}"
    assert runtime["needs"] == ["validation-boundary", "build"]
    assert (
        runtime["with"]["wheel_artifact"] == "${{ needs.build.outputs.wheel_artifact }}"
    )
    assert (
        definition["jobs"]["validation-boundary"]["environment"] == "litellm-validation"
    )


@pytest.mark.parametrize("name", ["litellm-build.yml", "litellm-runtime-contract.yml"])
def test_reusable_jobs_checkout_exact_input_without_credentials(name):
    definition = workflow(name)
    source = definition["on"]["workflow_call"]["inputs"]["source_ref"]
    assert source["required"] is True and source["type"] == "string"
    for job in definition["jobs"].values():
        for step in job.get("steps", []):
            if step.get("uses", "").startswith("actions/checkout@"):
                assert "ref" not in step["with"]
                assert step["with"]["persist-credentials"] is False


def test_reusable_execution_jobs_use_explicit_validation_trust_boundary():
    for name in ("litellm-build.yml", "litellm-runtime-contract.yml"):
        definition = workflow(name)
        execution_jobs = [
            job
            for job in definition["jobs"].values()
            if "steps" in job and "runs-on" in job
        ]
        assert execution_jobs
        assert all(job["environment"] == "litellm-validation" for job in execution_jobs)


@pytest.mark.parametrize(
    "name",
    ["litellm-middleware.yml", "litellm-build.yml", "litellm-runtime-contract.yml"],
)
def test_validation_has_no_publication_or_privileged_pull_request_path(name):
    definition = workflow(name)
    assert "pull_request_target" not in definition["on"]
    assert definition["permissions"] == {"contents": "read"}
    text = json.dumps(definition)
    assert "pypa/gh-action-pypi-publish" not in text
    assert "gh release" not in text
    assert '"secrets": "inherit"' not in text
    for job in definition["jobs"].values():
        assert "continue-on-error" not in job
        assert all(value == "read" for value in job.get("permissions", {}).values())


def test_stable_publication_waits_for_the_actual_release_wheel():
    jobs = workflow("publish.yml")["jobs"]
    gate = jobs["qualify_litellm"]
    assert set(gate["needs"]) == {"build_python", "litellm-validation-boundary"}
    assert gate["uses"] == "./.github/workflows/litellm-runtime-contract.yml"
    assert gate["with"]["source_ref"] == "${{ github.sha }}"
    assert (
        gate["with"]["wheel_artifact"]
        == "release-python-distributions-${{ github.sha }}-source"
    )
    assert (
        gate["with"]["provenance_artifact"]
        == "release-python-provenance-${{ github.sha }}-source"
    )
    assert "qualify_litellm" in jobs["publish"]["needs"]
    assert "needs.qualify_litellm.result == 'success'" in jobs["publish"]["if"]
    assert "continue-on-error" not in gate


def test_nightly_promotion_waits_for_the_actual_candidate_wheel():
    jobs = workflow("nightly-release-candidate.yml")["jobs"]
    gate = jobs["qualify-litellm"]
    assert set(gate["needs"]) == {
        "resolve-source",
        "prepare",
        "build-python",
        "litellm-validation-boundary",
    }
    assert gate["if"] == "needs.prepare.outputs.reuse == 'false'"
    assert (
        gate["with"]["source_ref"] == "${{ needs.resolve-source.outputs.source_sha }}"
    )
    assert gate["with"]["wheel_artifact"] == (
        "release-python-distributions-${{ needs.resolve-source.outputs.source_sha }}-${{ needs.prepare.outputs.rc_version }}"
    )
    assert gate["with"]["provenance_artifact"] == (
        "release-python-provenance-${{ needs.resolve-source.outputs.source_sha }}-${{ needs.prepare.outputs.rc_version }}"
    )
    assert "qualify-litellm" in jobs["promote"]["needs"]
    assert "needs.qualify-litellm.result == 'success'" in jobs["promote"]["if"]
    assert "continue-on-error" not in gate


def test_release_python_provenance_stays_outside_public_distribution_inventory():
    steps = workflow("python-distributions-build.yml")["jobs"]["build"]["steps"]
    distributions = next(
        step
        for step in steps
        if step.get("name")
        == "Preserve original release distributions for failed-job retries"
    )
    assert distributions["with"]["path"].splitlines() == ["dist/*.whl", "dist/*.tar.gz"]
    provenance = next(
        step for step in steps if step.get("name") == "Upload Python source provenance"
    )
    assert (
        provenance["with"]["name"]
        == "release-python-provenance-${{ inputs.source_ref }}-${{ inputs.version || 'source' }}"
    )
    assert (
        provenance["if"]
        == "steps.restore-distributions.outputs.provenance_restored != 'true'"
    )
    assert "dist/provenance.json" in provenance["with"]["path"]
    restore = next(step for step in steps if step.get("id") == "restore-distributions")
    assert "provenance_restored=true" in restore["run"]
    assert "break" not in restore["run"]
    check_packages = next(
        i
        for i, step in enumerate(steps)
        if step.get("name") == "Check distribution packages"
    )
    restore_provenance = next(
        i
        for i, step in enumerate(steps)
        if step.get("name") == "Restore original source provenance on retry"
    )
    assert check_packages < restore_provenance
    assert (
        steps[restore_provenance]["if"]
        == "steps.restore-distributions.outputs.provenance_restored == 'true'"
    )


def test_failed_exact_candidate_wheel_is_reported_without_treating_reuse_as_failure():
    job = workflow("nightly-release-candidate.yml")["jobs"]["report-failure"]
    assert "qualify-litellm" in job["needs"]
    assert "needs.qualify-litellm.result == 'failure'" in job["if"]
    assert "needs.qualify-litellm.result == 'cancelled'" in job["if"]
    assert "needs.qualify-litellm.result != 'success'" not in job["if"]
    assert "needs.preflight.outputs.skip != 'true'" in job["if"]
    script = job["steps"][0]["with"]["script"]
    assert "Exact candidate LiteLLM wheel" in script
    assert "legacyTitle" in script
    assert "github.paginate(github.rest.issues.listForRepo" in script


def test_early_bird_qualifies_source_and_finalized_wheel_before_publication():
    jobs = workflow("publish.yml")["jobs"]
    source_gate = jobs["qualify-litellm"]
    assert source_gate["uses"] == "./.github/workflows/litellm-runtime-contract.yml"
    assert (
        source_gate["with"]["source_ref"]
        == "${{ needs.resolve-source.outputs.source_sha }}"
    )
    assert source_gate["if"] == "needs.preflight.outputs.skip != 'true'"
    assert "qualify-litellm" in jobs["publish_early_bird"]["needs"]
    steps = jobs["publish_early_bird"]["steps"]
    build = next(
        i
        for i, step in enumerate(steps)
        if step.get("name") == "Build in an isolated tree"
    )
    qualify = next(
        i
        for i, step in enumerate(steps)
        if step.get("name") == "Qualify exact Early Bird wheel for LiteLLM"
    )
    publish = next(
        i
        for i, step in enumerate(steps)
        if step.get("uses", "").startswith("pypa/gh-action-pypi-publish@")
    )
    assert build < qualify < publish
    assert "litellm_ci.py" in steps[qualify]["run"]
    assert "continue-on-error" not in steps[qualify]
    assert "dist/" in steps[qualify]["run"]


def test_distinct_qualification_calls_cannot_collide_in_one_release_run():
    publish = workflow("publish.yml")["jobs"]
    readiness = workflow("release-readiness.yml")["jobs"]["litellm-middleware-runtime"]
    candidate = workflow("nightly-release-candidate.yml")["jobs"]["qualify-litellm"]
    prefixes = [
        job["with"]["artifact_prefix"]
        for job in (
            publish["qualify_litellm"],
            publish["qualify-litellm"],
            readiness,
            candidate,
        )
    ]
    assert len(set(prefixes)) == len(prefixes)
