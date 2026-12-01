"""Contract tests for immutable nightly Release Candidate promotion."""

import os
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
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


def test_one_resolved_date_reaches_lookup_provenance_and_release_title():
    jobs = _workflow(WORKFLOW)["jobs"]
    assert jobs["resolve-source"]["outputs"]["build_date"] == (
        "${{ steps.date.outputs.build_date }}"
    )
    promote = jobs["promote"]
    assert promote["env"]["BUILD_DATE"] == (
        "${{ needs.resolve-source.outputs.build_date }}"
    )
    steps = promote["steps"]
    check = next(step for step in steps if step.get("id") == "candidate")
    provenance = next(step for step in steps if step["name"] == "Write RC provenance")
    release = next(
        step for step in steps if step["name"] == "Publish immutable RC release"
    )
    for step in (check, provenance):
        assert '--build-date "$BUILD_DATE"' in step["run"]
    assert '--title "Nightly RC: $BASE_VERSION ($BUILD_DATE)"' in release["run"]
    assert release["env"]["RC_TAG"] == "${{ steps.candidate.outputs.rc_tag }}"
    assert "gh release upload" not in release["run"]
    assert "--clobber" not in release["run"]


@pytest.mark.skipif(not shutil.which("node"), reason="Workflow date step uses Node.js")
@pytest.mark.parametrize("attempt", [1, 2])
@pytest.mark.parametrize(
    "created_at,expected",
    [
        ("2026-12-01T23:59:59Z", "2026-12-01"),
        ("2028-03-01T00:30:00+02:00", "2028-02-29"),
    ],
)
def test_run_date_is_utc_and_unchanged_on_retry(attempt, created_at, expected):
    step = next(
        step
        for step in _workflow(WORKFLOW)["jobs"]["resolve-source"]["steps"]
        if step.get("id") == "date"
    )
    # Simulate an attempt on a later day: only the original run timestamp counts.
    harness = """
      const assert = require('node:assert/strict');
      const context = {repo: {owner: 'owner', repo: 'repo'}, runId: 42};
      const github = {rest: {actions: {getWorkflowRun: async (args) => {
        assert.deepEqual(args, {owner: 'owner', repo: 'repo', run_id: 42});
        return {data: {created_at: CREATED_AT, run_attempt: ATTEMPT,
                       run_started_at: '2030-01-01T00:00:00Z'}};
      }}}};
      const core = {setOutput: (key, value) => {
        assert.equal(key, 'build_date');
        assert.equal(value, EXPECTED);
        console.log(value);
      }};
    """
    harness = (
        harness.replace("CREATED_AT", json.dumps(created_at))
        .replace("ATTEMPT", str(attempt))
        .replace("EXPECTED", json.dumps(expected))
    )
    result = subprocess.run(
        [
            "node",
            "-e",
            harness
            + "\n(async () => {\n"
            + step["with"]["script"]
            + "\n})().catch(e => {console.error(e); process.exit(1);});",
        ],
        capture_output=True,
        text=True,
        env=os.environ | {"TZ": "Pacific/Honolulu"},
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == expected


def test_promotion_verifies_sha_and_publishes_provenance():
    workflow = _workflow(WORKFLOW)
    steps = workflow["jobs"]["promote"]["steps"]
    text = "\n".join(step.get("run", "") for step in steps)
    release = next(
        step for step in steps if step["name"] == "Publish immutable RC release"
    )
    check = next(step for step in steps if step.get("id") == "candidate")

    assert 'test "$(git rev-parse HEAD)" = "$SOURCE_SHA"' in text
    assert '"$RUNNER_TEMP/nightly_rc.py" check' in check["run"]
    assert "gh release create" in release["run"]
    assert '--target "$SOURCE_SHA"' in release["run"]
    assert "dist/rc-provenance.json" in release["run"]
    assert "softprops/" not in text
    for name in ("Build candidate wheel", "Write RC provenance", release["name"]):
        step = next(step for step in steps if step.get("name") == name)
        assert step["if"] == "steps.candidate.outputs.reuse == 'false'"
        assert steps.index(step) > steps.index(check)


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
    assert len(checkouts) == 20
    assert all(
        step["with"]["ref"] == "${{ inputs.source_ref || github.sha }}"
        for step in checkouts
    )


def test_main_push_wheel_build_no_longer_publishes_an_unqualified_rc():
    workflow_text = BUILD_WHEEL.read_text(encoding="utf-8")

    assert "softprops/action-gh-release" not in workflow_text


@pytest.mark.parametrize(
    ("path", "job", "step_name"),
    [
        (BUILD_WHEEL, "build", "Build wheel with version suffix"),
        (WORKFLOW, "promote", "Build candidate wheel"),
        (
            ROOT / ".github/workflows/publish-early-bird.yml",
            "publish",
            "Build in an isolated tree",
        ),
    ],
)
def test_development_builds_supply_source_context_even_when_detached(
    path, job, step_name
):
    definition = _workflow(path)["jobs"][job]
    steps = definition["steps"]
    env = next(step for step in steps if step.get("name") == step_name)["env"]
    assert "github.repository_owner" in env["AI_GUARDIAN_BUILD_OWNER"]
    assert env["AI_GUARDIAN_BUILD_BRANCH"]
    if path.name in {"nightly-release-candidate.yml", "publish-early-bird.yml"}:
        selected_source = "${{ needs.resolve-source.outputs.source_sha }}"
        assert definition["env"]["SOURCE_SHA"] == selected_source
        assert env["AI_GUARDIAN_BUILD_BRANCH"] == "main"
        assert env["AI_GUARDIAN_BUILD_COMMIT"] == selected_source


def test_readiness_verifies_first_version_line_and_about_metadata_parity():
    steps = _workflow(READINESS)["jobs"]["fresh-install"]["steps"]
    script = next(step for step in steps if step.get("name") == "Verify version")["run"]
    assert "is_development_version(__version__)" in script
    assert "build_info_lines(__version__, info)" in script
    assert 'info.get("wheel_filename", "").endswith(".whl")' in script
    assert "format_about_text(about)" in script


def _assert_selected_source_graph(workflow, selected_sha, caller_sha, visited):
    expressions = {
        "${{ inputs.source_ref || github.sha }}": selected_sha or caller_sha,
        "${{ needs.resolve-source.outputs.source_sha }}": selected_sha,
    }
    for job in workflow["jobs"].values():
        if job.get("uses", "").startswith("./.github/workflows/"):
            child = ROOT / job["uses"][2:]
            reference = expressions.get(
                job.get("with", {}).get("source_ref"), caller_sha
            )
            assert reference == selected_sha, child.name
            definition = _workflow(child)
            assert (
                definition["on"]["workflow_call"]["inputs"]["source_ref"]["type"]
                == "string"
            )
            visited.add(child.name)
            _assert_selected_source_graph(definition, reference, caller_sha, visited)
        for step in job.get("steps", []):
            if not step.get("uses", "").startswith("actions/checkout@"):
                continue
            settings = step.get("with", {})
            if settings.get("repository"):
                assert settings["repository"] == "maximhq/bifrost"
                assert settings["ref"] == "${{ env.BIFROST_REVISION }}"
                continue
            assert expressions.get(settings.get("ref"), caller_sha) == selected_sha


def test_selected_sha_reaches_every_nested_readiness_checkout():
    visited = set()
    _assert_selected_source_graph(_workflow(READINESS), "a" * 40, "b" * 40, visited)
    assert visited == {
        "smoke-tests.yml",
        "scenario-tests.yml",
        "container-build-validation.yml",
        "bifrost-runtime-contract.yml",
        "orphan-recovery.yml",
    }


def test_graph_check_detects_a_missing_nested_source_reference():
    workflow = _workflow(READINESS)
    del workflow["jobs"]["smoke-tests"]["with"]["source_ref"]
    with pytest.raises(AssertionError, match="smoke-tests.yml"):
        _assert_selected_source_graph(workflow, "a" * 40, "b" * 40, set())


def test_early_bird_qualifies_selected_sha_without_historical_check_runs():
    workflow = _workflow(ROOT / ".github/workflows/publish-early-bird.yml")
    jobs = workflow["jobs"]
    qualifications = {
        "qualify-tests": "test.yml",
        "qualify-lint": "lint.yml",
        "qualify-smoke": "smoke-tests.yml",
        "qualify-scenarios": "scenario-tests.yml",
    }
    assert set(jobs["publish"]["needs"]) == {"resolve-source", *qualifications}
    assert jobs["publish"]["environment"] == "early-bird-pypi"
    guard = "github.ref == 'refs/heads/main' && vars.EARLY_BIRD_PAUSED != 'true'"
    assert jobs["resolve-source"]["if"] == guard
    assert jobs["publish"]["if"] == guard
    assert "always()" not in jobs["publish"]["if"]
    assert "continue-on-error" not in jobs["publish"]
    for name, filename in qualifications.items():
        assert jobs[name]["needs"] == "resolve-source"
        assert jobs[name]["uses"] == f"./.github/workflows/{filename}"
        assert "if" not in jobs[name]
        assert "continue-on-error" not in jobs[name]
    qualification_graph = {"jobs": {name: jobs[name] for name in qualifications}}
    visited = set()
    _assert_selected_source_graph(qualification_graph, "a" * 40, "b" * 40, visited)
    assert visited == {*qualifications.values(), "orphan-recovery.yml"}
    publish_steps = jobs["publish"]["steps"]
    assert (
        publish_steps[0]["with"]["ref"]
        == "${{ needs.resolve-source.outputs.source_sha }}"
    )
    assert not any("/check-runs" in step.get("run", "") for step in publish_steps)


def test_early_bird_qualification_keeps_required_checks_and_all_profiles():
    tests = _workflow(ROOT / ".github/workflows/test.yml")["jobs"]
    lint = _workflow(ROOT / ".github/workflows/lint.yml")["jobs"]
    smoke = _workflow(ROOT / ".github/workflows/smoke-tests.yml")["jobs"]
    scenarios = _workflow(ROOT / ".github/workflows/scenario-tests.yml")["jobs"]
    assert "3.12" in tests["test"]["strategy"]["matrix"]["python-version"]
    assert set(lint) == {"pylint", "black", "ruff", "mypy"}
    assert {"detection-scan", "hook-pipeline", "false-positives"} <= set(smoke)
    assert set(scenarios["scenario-tests"]["strategy"]["matrix"]["profile"]) == {
        "standard",
        "strict",
        "minimal",
    }


@pytest.mark.skipif(
    sys.platform == "win32", reason="Early Bird source gate runs in Bash on Linux"
)
@pytest.mark.parametrize(
    "source_sha,head_sha,accepted",
    [
        ("a" * 40, "a" * 40, True),
        ("a" * 40, "b" * 40, False),
        ("a" * 12, "a" * 12, False),
        ("A" * 40, "A" * 40, False),
    ],
)
def test_early_bird_source_gate_only_outputs_the_exact_checkout(
    tmp_path, source_sha, head_sha, accepted
):
    workflow = _workflow(ROOT / ".github/workflows/publish-early-bird.yml")
    step = next(
        step
        for step in workflow["jobs"]["resolve-source"]["steps"]
        if step.get("id") == "source"
    )
    git = tmp_path / "git"
    git.write_text("#!/bin/sh\nprintf '%s\\n' \"$TEST_HEAD_SHA\"\n")
    git.chmod(0o755)
    output = tmp_path / "outputs"
    env = os.environ | {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "TEST_HEAD_SHA": head_sha,
        "SOURCE_SHA": source_sha,
        "GITHUB_OUTPUT": str(output),
    }
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True
    )
    assert (result.returncode == 0) is accepted, result.stderr
    if accepted:
        assert output.read_text() == f"source_sha={source_sha}\n"
    else:
        assert not output.exists()
        if len(source_sha) != 40 or source_sha != source_sha.lower():
            assert (
                "SOURCE_SHA must be a full lowercase 40-character commit SHA"
                in result.stderr
            )


@pytest.mark.skipif(
    sys.platform == "win32", reason="Nightly verifier loading runs in Bash on Linux"
)
def test_historical_source_loads_verifier_from_immutable_workflow_revision(tmp_path):
    steps = _workflow(WORKFLOW)["jobs"]["promote"]["steps"]
    load = next(
        step
        for step in steps
        if step.get("name") == "Load verifier from the executing workflow revision"
    )
    assert load["env"]["WORKFLOW_SHA"] == "${{ github.workflow_sha }}"
    gh = tmp_path / "gh"
    gh.write_text(
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CAPTURE\"\nprintf '# isolated verifier fixture\\n'\n"
    )
    gh.chmod(0o755)
    capture = tmp_path / "api-arguments"
    env = os.environ | {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "WORKFLOW_SHA": "b" * 40,
        "SOURCE_SHA": "a" * 40,
        "GITHUB_REPOSITORY": "RedHatProductSecurity/ai-guardian",
        "RUNNER_TEMP": str(tmp_path),
        "CAPTURE": str(capture),
    }
    result = subprocess.run(
        ["bash", "-e", "-c", load["run"]],
        env=env,
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "nightly_rc.py").read_text() == "# isolated verifier fixture\n"
    arguments = capture.read_text().splitlines()
    assert arguments[0] == "api"
    assert arguments[1].endswith("/contents/scripts/nightly_rc.py?ref=" + "b" * 40)
    assert "--method" not in arguments
    provenance = next(
        step for step in steps if step.get("name") == "Write RC provenance"
    )
    assert '"$RUNNER_TEMP/nightly_rc.py" provenance' in provenance["run"]
