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
PUBLISH = ROOT / ".github/workflows/publish.yml"


def _workflow(path):
    workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
    # PyYAML's YAML 1.1 loader interprets the GitHub Actions `on` key as True.
    workflow["on"] = workflow.pop(True, workflow.get("on"))
    return workflow


def test_nightly_workflow_has_sunday_schedule_and_safe_manual_revision_input():
    workflow = _workflow(WORKFLOW)

    assert workflow["on"]["schedule"] == [{"cron": "23 2 * * 0"}]
    assert "workflow_dispatch" in workflow["on"]
    source_sha = workflow["on"]["workflow_dispatch"]["inputs"]["source_sha"]
    assert source_sha["required"] is False
    assert source_sha["type"] == "string"
    assert source_sha["default"] == ""
    assert "full" in source_sha["description"].lower()


def test_early_bird_and_stable_publish_paths_share_one_workflow_identity():
    workflow = _workflow(PUBLISH)
    triggers = workflow["on"]
    mode = triggers["workflow_dispatch"]["inputs"]["mode"]

    assert triggers["schedule"] == [{"cron": "17 3 * * *"}]
    assert mode["default"] == "early-bird"
    assert mode["options"] == ["early-bird", "release"]
    assert not (ROOT / ".github/workflows/publish-early-bird.yml").exists()
    assert (
        "github.event_name == 'schedule'" not in workflow["jobs"]["build_python"]["if"]
    )
    assert "inputs.mode == 'release'" in workflow["jobs"]["build_python"]["if"]
    assert workflow["jobs"]["publish_early_bird"]["environment"] == "early-bird-pypi"


def test_readiness_is_called_for_selected_sha_before_promotion():
    workflow = _workflow(WORKFLOW)
    preflight = workflow["jobs"]["preflight"]
    readiness = workflow["jobs"]["readiness"]
    promote = workflow["jobs"]["promote"]

    assert preflight["outputs"]["skip"] == "${{ steps.check.outputs.skip }}"
    assert "github.event_name == 'schedule'" in json.dumps(preflight)
    assert any(
        "GITHUB_STEP_SUMMARY" in step.get("run", "") for step in preflight["steps"]
    )
    assert not any(
        step.get("uses") == "actions/checkout@v7" for step in preflight["steps"]
    )
    assert "contents/pyproject.toml?ref=$SOURCE_SHA" in json.dumps(preflight)
    assert readiness["uses"] == "./.github/workflows/release-readiness.yml"
    assert "source_ref" in readiness["with"]
    assert set(readiness["needs"]) == {"resolve-source", "preflight"}
    assert readiness["if"] == "needs.preflight.outputs.skip != 'true'"
    assert set(promote["needs"]) == {
        "resolve-source",
        "prepare",
        "readiness",
        "build-python",
        "build-openshell",
        "build-bifrost",
        "qualify-litellm",
    }
    assert "needs.readiness.result == 'success'" in promote["if"]


def test_nightly_preflight_skips_only_verified_scheduled_candidates():
    preflight = _workflow(WORKFLOW)["jobs"]["preflight"]
    script = next(step for step in preflight["steps"] if step.get("id") == "check")[
        "run"
    ]

    assert 'EVENT_NAME" != "schedule"' in script
    assert 'nightly_rc.py" check' in script
    assert "set -euo pipefail" in script
    assert "No skip decision was made" in preflight["steps"][-1]["run"]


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
    check = next(
        step for step in jobs["prepare"]["steps"] if step.get("id") == "candidate"
    )
    provenance = next(step for step in steps if step["name"] == "Write RC provenance")
    release = next(
        step for step in steps if step["name"] == "Publish immutable RC release"
    )
    for step in (check, provenance):
        assert '--build-date "$BUILD_DATE"' in step["run"]
    assert '--title "Nightly RC: $BASE_VERSION ($BUILD_DATE)"' in release["run"]
    assert promote["env"]["RC_TAG"] == "${{ needs.prepare.outputs.rc_tag }}"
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
    check = next(
        step
        for step in workflow["jobs"]["prepare"]["steps"]
        if step.get("id") == "candidate"
    )

    assert 'test "$(git rev-parse HEAD)" = "$SOURCE_SHA"' in text
    assert '"$RUNNER_TEMP/nightly_rc.py" check' in check["run"]
    assert "gh release create" in release["run"]
    assert '--target "$SOURCE_SHA"' in release["run"]
    assert 'gh release create "$RC_TAG" dist/*' in release["run"]
    assert "softprops/" not in text
    for name in ("build-python", "build-openshell", "build-bifrost"):
        job = workflow["jobs"][name]
        assert job["if"] == "needs.prepare.outputs.reuse == 'false'"
        assert set(job["needs"]) == {"resolve-source", "prepare", "readiness"}
        assert f"needs.{name}.result == 'success'" in workflow["jobs"]["promote"]["if"]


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
    assert len(checkouts) == 22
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
        (
            ROOT / ".github/workflows/python-distributions-build.yml",
            "build",
            "Build distribution packages",
        ),
        (
            PUBLISH,
            "publish_early_bird",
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
    if job in {"promote", "publish_early_bird"}:
        selected_source = "${{ needs.resolve-source.outputs.source_sha }}"
        assert definition["env"]["SOURCE_SHA"] == selected_source
        assert env["AI_GUARDIAN_BUILD_BRANCH"] == "main"
        assert env["AI_GUARDIAN_BUILD_COMMIT"] == selected_source
    if path.name == "python-distributions-build.yml":
        assert (
            env["AI_GUARDIAN_BUILD_BRANCH"]
            == "${{ inputs.development && 'main' || github.ref_name }}"
        )
        assert env["AI_GUARDIAN_BUILD_COMMIT"] == "${{ inputs.source_ref }}"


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
        "${{ inputs.source_ref }}": selected_sha,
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
                assert settings["ref"] in {
                    "${{ env.BIFROST_REVISION }}",
                    "${{ matrix.bifrost_revision }}",
                    "${{ matrix.bifrost_build_revision }}",
                    "${{ matrix.host_revision }}",
                }
                continue
            if "ref" not in settings:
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
        "litellm-runtime-contract.yml",
        "python-distributions-build.yml",
    }


def test_graph_check_detects_a_missing_nested_source_reference():
    workflow = _workflow(READINESS)
    del workflow["jobs"]["smoke-tests"]["with"]["source_ref"]
    with pytest.raises(AssertionError, match="smoke-tests.yml"):
        _assert_selected_source_graph(workflow, "a" * 40, "b" * 40, set())


def test_early_bird_qualifies_selected_sha_without_historical_check_runs():
    workflow = _workflow(PUBLISH)
    jobs = workflow["jobs"]
    qualifications = {
        "qualify-tests": "test.yml",
        "qualify-lint": "lint.yml",
        "qualify-smoke": "smoke-tests.yml",
        "qualify-scenarios": "scenario-tests.yml",
        "qualify-litellm": "litellm-runtime-contract.yml",
    }
    assert set(jobs["publish_early_bird"]["needs"]) == {
        "resolve-source",
        "preflight",
        *qualifications,
    }
    assert jobs["publish_early_bird"]["environment"] == "early-bird-pypi"
    publish_guard = (
        "(github.event_name == 'schedule' || (github.event_name == 'workflow_dispatch' && inputs.mode == 'early-bird')) && "
        "github.ref == 'refs/heads/main' && vars.EARLY_BIRD_PAUSED != 'true' && "
        "needs.preflight.outputs.skip != 'true'"
    )
    assert "github.ref == 'refs/heads/main'" in jobs["resolve-source"]["if"]
    assert "inputs.mode == 'early-bird'" in jobs["resolve-source"]["if"]
    assert jobs["publish_early_bird"]["if"] == publish_guard
    assert "always()" not in jobs["publish_early_bird"]["if"]
    assert "continue-on-error" not in jobs["publish_early_bird"]
    assert jobs["preflight"]["outputs"]["skip"] == "${{ steps.check.outputs.skip }}"
    assert not any(
        step.get("uses") == "actions/checkout@v7" for step in jobs["preflight"]["steps"]
    )
    assert "contents/pyproject.toml?ref=$SOURCE_SHA" in json.dumps(jobs["preflight"])
    preflight_script = next(
        step for step in jobs["preflight"]["steps"] if step.get("id") == "check"
    )["run"]
    assert 'EVENT_NAME" != "schedule"' in preflight_script
    assert 'early_bird.py" check' in preflight_script
    assert "No skip decision was made" in jobs["preflight"]["steps"][-1]["run"]
    source_input = workflow["on"]["workflow_dispatch"]["inputs"]["source_sha"]
    assert source_input["required"] is False
    assert "full" in source_input["description"].lower()
    for name, filename in qualifications.items():
        expected_needs = {"resolve-source", "preflight"}
        if name == "qualify-litellm":
            expected_needs.update({"litellm-validation-boundary", "build-litellm"})
        assert set(jobs[name]["needs"]) == expected_needs
        assert jobs[name]["if"] == "needs.preflight.outputs.skip != 'true'"
        assert jobs[name]["uses"] == f"./.github/workflows/{filename}"
        assert "continue-on-error" not in jobs[name]
    qualification_graph = {"jobs": {name: jobs[name] for name in qualifications}}
    visited = set()
    _assert_selected_source_graph(qualification_graph, "a" * 40, "b" * 40, visited)
    assert visited == {
        *qualifications.values(),
        "orphan-recovery.yml",
    }
    publish_steps = jobs["publish_early_bird"]["steps"]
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


def test_daily_integration_scanner_health_cadence_remains_independent():
    workflow = _workflow(ROOT / ".github/workflows/integration-tests.yml")

    assert workflow["on"]["schedule"] == [{"cron": "0 2 * * *"}]
    condition = workflow["jobs"]["version-health-check"]["if"]
    assert "github.event_name == 'schedule'" in condition
    assert "release_validation" in condition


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
    workflow = _workflow(PUBLISH)
    step = next(
        step
        for step in workflow["jobs"]["resolve-source"]["steps"]
        if step.get("id") == "source"
    )
    git = tmp_path / "git"
    git.write_text("""#!/bin/sh
case "$1 $2" in
  "fetch "*) exit 0 ;;
  "rev-parse origin/main") printf '%s\\n' "$TEST_MAIN_SHA" ;;
  "rev-parse HEAD") printf '%s\\n' "$TEST_HEAD_SHA" ;;
  "cat-file -e") exit 0 ;;
  "merge-base --is-ancestor") exit 0 ;;
  *) exit 1 ;;
esac
""")
    git.chmod(0o755)
    output = tmp_path / "outputs"
    env = os.environ | {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "TEST_HEAD_SHA": head_sha,
        "TEST_MAIN_SHA": "c" * 40,
        "REQUESTED_SHA": source_sha,
        "TRIGGER_SHA": head_sha,
        "GITHUB_REF": "refs/heads/main",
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
                "source_sha must be a full lowercase 40-character commit SHA"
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
        "#!/bin/sh\nprintf '%s\\n' \"$@\" >> \"$CAPTURE\"\nprintf '# isolated verifier fixture\\n'\n"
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
        "GITHUB_ENV": str(tmp_path / "github-env"),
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
    arguments = capture.read_text()
    assert "api\n" in arguments
    assert "/contents/scripts/nightly_rc.py?ref=" + "b" * 40 in arguments
    assert (
        "/contents/src/ai_guardian/bifrost_compatibility.py?ref=" + "b" * 40
        in arguments
    )
    assert (
        "/contents/go/bifrost-middleware/compatibility.json?ref=" + "b" * 40
        in arguments
    )
    assert "--method" not in arguments
    assert (tmp_path / "github-env").read_text() == (
        f"AI_GUARDIAN_NIGHTLY_RC_ROOT={tmp_path / 'nightly-rc-source'}\n"
    )
    provenance = next(
        step for step in steps if step.get("name") == "Write RC provenance"
    )
    assert '"$RUNNER_TEMP/nightly_rc.py" provenance' in provenance["run"]


def test_full_candidate_build_graph_is_read_only_and_exact_sha():
    jobs = _workflow(WORKFLOW)["jobs"]
    selected = "${{ needs.resolve-source.outputs.source_sha }}"
    for name in ("build-python", "build-openshell", "build-bifrost"):
        job = jobs[name]
        assert job["permissions"] == {"contents": "read", "actions": "read"}
        assert job["with"]["source_ref"] == selected
        child = _workflow(ROOT / job["uses"][2:])
        assert child["permissions"] == {"contents": "read", "actions": "read"}
        for definition in child["jobs"].values():
            assert "continue-on-error" not in definition
            for step in definition["steps"]:
                if step.get("uses", "").startswith("actions/checkout@"):
                    settings = step["with"]
                    if "repository" not in settings:
                        if name == "build-bifrost":
                            assert settings["ref"] == "${{ inputs.source_ref }}"
                        else:
                            assert "ref" not in settings
                            assert settings["persist-credentials"] is False
                            guard = next(
                                s
                                for s in definition["steps"]
                                if s.get("name") == "Verify exact build source"
                            )
                            assert 'git checkout --detach "$SOURCE_SHA"' in guard["run"]
                text = step.get("run", "")
                assert "release_bifrost.py" not in text
                assert "gh release" not in text
        assert "pypa/gh-action-pypi-publish" not in json.dumps(child)
    assert jobs["build-python"]["with"]["development"] is True
    assert (
        jobs["build-python"]["with"]["version"]
        == jobs["build-openshell"]["with"]["archive_version"]
    )
    assert (
        jobs["build-openshell"]["with"]["rust_version"]
        == "${{ needs.prepare.outputs.base_version }}"
    )


def test_candidate_and_stable_use_identical_builders_and_openshell_matrix():
    nightly = _workflow(WORKFLOW)["jobs"]
    stable = _workflow(ROOT / ".github/workflows/publish.yml")["jobs"]
    assert (
        nightly["build-openshell"]["strategy"]
        == stable["build_openshell_middleware"]["strategy"]
    )
    assert (
        nightly["build-openshell"]["uses"]
        == stable["build_openshell_middleware"]["uses"]
    )
    assert nightly["build-python"]["uses"] == stable["build_python"]["uses"]
    bifrost = _workflow(ROOT / ".github/workflows/bifrost-middleware.yml")["jobs"]
    assert nightly["build-bifrost"]["uses"] == bifrost["build"]["uses"]


@pytest.mark.parametrize(
    "base, expected", [("1.24.0-dev", "1.24.0.dev0"), ("1.24.0", "1.24.0")]
)
def test_archive_version_is_normalized_python_version_not_rust_semver(
    tmp_path, base, expected
):
    step = next(
        s
        for s in _workflow(WORKFLOW)["jobs"]["prepare"]["steps"]
        if s.get("id") == "version"
    )
    program = step["run"].split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    output = tmp_path / "outputs"
    result = subprocess.run(
        [sys.executable, "-c", program],
        env=os.environ
        | {"BASE_VERSION": base, "SOURCE_SHA": "a" * 40, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert output.read_text() == f"rc_version={expected}+nightly.aaaaaaaaaaaa\n"


def test_candidate_downloads_all_builder_payloads_before_pinned_provenance():
    steps = _workflow(WORKFLOW)["jobs"]["promote"]["steps"]
    downloads = [
        s for s in steps if s.get("uses", "").startswith("actions/download-artifact@")
    ]
    assert len(downloads) == 3
    assert all(s["with"]["path"] == "dist" for s in downloads)
    assert {s["with"].get("pattern", s["with"].get("name")) for s in downloads} == {
        "release-python-distributions-${{ needs.resolve-source.outputs.source_sha }}-${{ needs.prepare.outputs.rc_version }}",
        "openshell-middleware-${{ needs.resolve-source.outputs.source_sha }}-${{ needs.prepare.outputs.rc_version }}-*",
        "ai-guardian-bifrost-range-*-r*-go*-linux-*-${{ needs.resolve-source.outputs.source_sha }}",
    }
    provenance = next(s for s in steps if s.get("name") == "Write RC provenance")
    release = next(s for s in steps if s.get("name") == "Publish immutable RC release")
    assert all(
        steps.index(s) < steps.index(provenance) < steps.index(release)
        for s in downloads
    )
    assert '"$RUNNER_TEMP/nightly_rc.py" provenance' in provenance["run"]
    assert "gh release upload" not in release["run"]
    assert "--clobber" not in release["run"]


@pytest.mark.parametrize(
    "filename, job",
    [
        ("python-distributions-build.yml", "build"),
        ("openshell-build.yml", "build"),
        ("bifrost-build.yml", "build"),
    ],
)
def test_shared_builders_restore_only_exact_source_artifacts_without_overwrite(
    filename, job
):
    steps = _workflow(ROOT / ".github/workflows" / filename)["jobs"][job]["steps"]
    restore = next(s for s in steps if s.get("id", "").startswith("restore"))
    upload = next(
        s for s in steps if s.get("uses", "").startswith("actions/upload-artifact@")
    )
    assert restore["if"] == "github.run_attempt > 1"
    assert "continue-on-error" not in restore
    assert restore["env"]["ARTIFACT_NAME"] == upload["with"]["name"]
    assert "inputs.source_ref" in restore["env"]["ARTIFACT_NAME"]
    assert upload["if"] == f"steps.{restore['id']}.outputs.restored != 'true'"
    assert upload["with"].get("overwrite", False) is False
    if filename != "bifrost-build.yml":
        assert (
            "inputs.version" in restore["env"]["ARTIFACT_NAME"]
            or "inputs.archive_version" in restore["env"]["ARTIFACT_NAME"]
        )


@pytest.mark.skipif(
    sys.platform == "win32", reason="Nightly source resolution uses Bash"
)
@pytest.mark.parametrize(
    "ref,requested,accepted",
    [
        ("refs/heads/main", "", True),
        ("refs/heads/feature", "", False),
        ("refs/tags/v1.24.0", "", False),
        ("refs/heads/feature", "a" * 40, True),
    ],
)
def test_default_source_remains_original_trigger_sha_when_main_advances_on_retry(
    tmp_path,
    ref,
    requested,
    accepted,
):
    step = next(
        s
        for s in _workflow(WORKFLOW)["jobs"]["resolve-source"]["steps"]
        if s.get("id") == "source"
    )
    git = tmp_path / "git"
    git.write_text(
        '#!/bin/sh\nif [ "$1" = rev-parse ]; then printf "%s\\n" "$CURRENT_MAIN"; fi\n'
    )
    git.chmod(0o755)
    output = tmp_path / "outputs"
    env = os.environ | {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "REQUESTED_SHA": requested,
        "GITHUB_SHA": "a" * 40,
        "GITHUB_REF": ref,
        "CURRENT_MAIN": "b" * 40,
        "GITHUB_OUTPUT": str(output),
        "GITHUB_RUN_ATTEMPT": "2",
    }
    result = subprocess.run(
        ["bash", "-e", "-c", step["run"]], env=env, capture_output=True, text=True
    )
    assert (result.returncode == 0) is accepted, result.stderr
    if accepted:
        assert output.read_text() == "source_sha=" + "a" * 40 + "\n"
    else:
        assert "blank source_sha requires the main workflow ref" in result.stderr
        assert not output.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="Artifact restore uses Bash and gh")
@pytest.mark.parametrize(
    "filename",
    ["python-distributions-build.yml", "openshell-build.yml", "bifrost-build.yml"],
)
@pytest.mark.parametrize(
    "mode,accepted,restored",
    [
        ("missing", True, False),
        ("found", True, True),
        ("found-with-provenance", True, True),
        ("api-failed", False, False),
        ("download-failed", False, False),
    ],
)
def test_retry_restore_distinguishes_absence_from_api_and_download_failures(
    tmp_path, filename, mode, accepted, restored
):
    steps = _workflow(ROOT / ".github/workflows" / filename)["jobs"]["build"]["steps"]
    restore = next(s for s in steps if s.get("id", "").startswith("restore"))
    gh = tmp_path / "gh"
    gh.write_text("""#!/bin/bash
if [[ "$1" == api ]]; then
  [[ "$MODE" != api-failed ]] || exit 1
  if [[ "$MODE" != missing ]]; then printf '%s\\n' "$ARTIFACT_NAME"; fi
  if [[ "$MODE" == found-with-provenance ]]; then printf '%s\\n' "$PROVENANCE_ARTIFACT_NAME"; fi
else
  printf '%s\\n' "$*" >> "$CAPTURE"
  [[ "$MODE" != download-failed ]] || exit 1
fi
""")
    gh.chmod(0o755)
    output = tmp_path / "outputs"
    capture = tmp_path / "download"
    env = os.environ | {
        "PATH": str(tmp_path) + os.pathsep + os.environ["PATH"],
        "MODE": mode,
        "ARTIFACT_NAME": "exact-source-artifact",
        "PROVENANCE_ARTIFACT_NAME": "exact-source-provenance",
        "GITHUB_OUTPUT": str(output),
        "GITHUB_REPOSITORY": "owner/repo",
        "GITHUB_RUN_ID": "42",
        "MODULE_DIR": "go/bifrost-middleware",
        "CAPTURE": str(capture),
    }
    result = subprocess.run(
        ["bash", "-e", "-c", restore["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
    )
    if filename != "bifrost-build.yml" and mode in {
        "found",
        "found-with-provenance",
        "download-failed",
    }:
        assert result.returncode == 0, result.stderr
        assert not capture.exists()
        download = next(s for s in steps if "gh run download" in s.get("run", ""))
        result = subprocess.run(
            ["bash", "-e", "-c", download["run"]],
            cwd=tmp_path,
            env=env,
            capture_output=True,
            text=True,
        )
    assert (result.returncode == 0) is accepted, result.stderr
    assert output.exists() is (
        restored or (filename != "bifrost-build.yml" and mode == "download-failed")
    )
    if output.exists():
        expected = "restored=true\n"
        if (
            filename == "python-distributions-build.yml"
            and mode == "found-with-provenance"
        ):
            expected += "provenance_restored=true\n"
        assert output.read_text() == expected
    if mode in {"found", "found-with-provenance", "download-failed"}:
        assert (
            "run download 42 --repo owner/repo --name exact-source-artifact"
            in capture.read_text()
        )
    else:
        assert not capture.exists()


@pytest.mark.parametrize(
    "filename", ["python-distributions-build.yml", "openshell-build.yml"]
)
def test_builders_authorize_source_before_execution_and_download_only_afterward(
    filename,
):
    steps = _workflow(ROOT / ".github/workflows" / filename)["jobs"]["build"]["steps"]
    checkout = next(
        s for s in steps if s.get("uses", "").startswith("actions/checkout@")
    )
    guard = next(s for s in steps if s.get("name") == "Verify exact build source")
    assert "ref" not in checkout["with"]
    assert checkout["with"]["fetch-depth"] == 0
    assert checkout["with"]["persist-credentials"] is False
    assert steps.index(checkout) < steps.index(guard)
    assert guard["run"].index("git merge-base --is-ancestor") < guard["run"].index(
        "git checkout --detach"
    )
    download = next(s for s in steps if "gh run download" in s.get("run", ""))
    for step in steps:
        script = step.get("run", "")
        if any(
            command in script
            for command in (
                "python3 scripts/",
                "python -m build",
                "cargo test",
                "cargo build",
                "pip install",
            )
        ):
            assert steps.index(guard) < steps.index(step) < steps.index(download)
    assert "restored == 'true'" in download["if"]


@pytest.mark.skipif(sys.platform == "win32", reason="Builder source guard uses Bash")
@pytest.mark.parametrize(
    "filename", ["python-distributions-build.yml", "openshell-build.yml"]
)
@pytest.mark.parametrize(
    "case",
    [
        "main",
        "unmerged",
        "stable",
        "test-tag",
        "wrong-tag-source",
        "malformed",
        "unknown",
    ],
)
def test_builder_source_guard_rejects_untrusted_history_before_checkout(
    tmp_path, filename, case
):
    def git(*args):
        return subprocess.run(
            ["git", *args],
            cwd=tmp_path,
            env=os.environ
            | {
                "GIT_AUTHOR_NAME": "Fixture",
                "GIT_AUTHOR_EMAIL": "fixture@example.com",
                "GIT_COMMITTER_NAME": "Fixture",
                "GIT_COMMITTER_EMAIL": "fixture@example.com",
            },
            capture_output=True,
            text=True,
            check=True,
        ).stdout.strip()

    git("init", "--initial-branch=main")
    (tmp_path / "source").write_text("trusted main")
    git("add", "source")
    git("commit", "-m", "trusted main")
    main = git("rev-parse", "HEAD")
    git("update-ref", "refs/remotes/origin/main", main)
    git("checkout", "-b", "unmerged")
    (tmp_path / "source").write_text("untrusted branch")
    git("commit", "-am", "unmerged source")
    unmerged = git("rev-parse", "HEAD")
    ref = (
        "refs/tags/v1.24.0"
        if case == "stable"
        else (
            "refs/tags/v1.24.0-test1"
            if case == "test-tag"
            else (
                "refs/tags/v1.24.0" if case == "wrong-tag-source" else "refs/heads/main"
            )
        )
    )
    initial = unmerged if ref.startswith("refs/tags/") else main
    git("checkout", "--detach", initial)
    selected = {
        "main": main,
        "unmerged": unmerged,
        "stable": unmerged,
        "test-tag": unmerged,
        "wrong-tag-source": main,
        "malformed": "main",
        "unknown": "0" * 40,
    }[case]
    steps = _workflow(ROOT / ".github/workflows" / filename)["jobs"]["build"]["steps"]
    guard = next(s for s in steps if s.get("name") == "Verify exact build source")
    result = subprocess.run(
        ["bash", "-e", "-c", guard["run"]],
        cwd=tmp_path,
        env=os.environ
        | {"SOURCE_SHA": selected, "GITHUB_REF": ref, "GITHUB_SHA": initial},
        capture_output=True,
        text=True,
    )
    accepted = case in {"main", "stable", "test-tag"}
    assert (result.returncode == 0) is accepted, result.stderr
    assert git("rev-parse", "HEAD") == (selected if accepted else initial)


@pytest.mark.skipif(
    sys.platform == "win32", reason="Rust build version stamping uses Bash"
)
def test_rust_candidate_stamps_semver_metadata_only_after_base_version_check(tmp_path):
    steps = _workflow(ROOT / ".github/workflows/openshell-build.yml")["jobs"]["build"][
        "steps"
    ]
    check = next(
        s for s in steps if s.get("name") == "Verify release and middleware versions"
    )
    stamp = next(
        s for s in steps if s.get("name") == "Stamp candidate Rust build metadata"
    )
    build = next(s for s in steps if s.get("name") == "Build release binary")
    assert steps.index(check) < steps.index(stamp) < steps.index(build)
    assert '--version "$VERSION" --check' in check["run"]
    assert "inputs.archive_version != ''" in stamp["if"]
    rust = tmp_path / "rust/openshell-middleware"
    rust.mkdir(parents=True)
    (rust / "Cargo.toml").write_text(
        '[package]\nname = "ai-guardian-openshell-middleware"\nversion = "1.24.0-dev"\n'
    )
    (rust / "Cargo.lock").write_text(
        '[[package]]\nname = "ai-guardian-openshell-middleware"\nversion = "1.24.0-dev"\n'
    )
    script = stamp["run"].replace(
        "scripts/sync_rust_middleware_version.py",
        str(ROOT / "scripts/sync_rust_middleware_version.py"),
    )
    result = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        env=os.environ | {"RUST_VERSION": "1.24.0-dev", "SOURCE_SHA": "a" * 40},
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    for name in ("Cargo.toml", "Cargo.lock"):
        assert (
            'version = "1.24.0-dev+nightly.aaaaaaaaaaaa"' in (rust / name).read_text()
        )
