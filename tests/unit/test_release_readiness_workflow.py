"""Execute readiness workflow validators without running readiness operations."""

import json
import os
import re
import shlex
import subprocess
import sys
from importlib import resources
from pathlib import Path
from unittest.mock import Mock

import pytest
import yaml

from ai_guardian.bifrost_compatibility import BifrostCompatibilityError

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/release-readiness.yml"


def _step(job, name):
    workflow = yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))
    return next(
        step["run"]
        for step in workflow["jobs"][job]["steps"]
        if step.get("name") == name
    )


def _python_command(name):
    script = _step("config-validation", name)
    match = re.search(r'python -c "\n.*?\n\s*"', script, re.DOTALL)
    assert match is not None
    command = match.group()
    # POSIX shell unquoting must preserve valid Python, not merely valid YAML.
    arguments = shlex.split(command)
    assert arguments[:2] == ["python", "-c"]
    assert len(arguments) == 3
    compile(arguments[2], str(WORKFLOW), "exec")
    return shlex.quote(sys.executable) + command[len("python") :]


@pytest.mark.skipif(sys.platform == "win32", reason="Workflow uses POSIX Bash")
@pytest.mark.parametrize("profile", ["minimal", "standard", "strict"])
@pytest.mark.parametrize(
    "invalid_field",
    [None, "by_type", "email", "minimum_severity", "mirror_remote_violations"],
)
def test_config_profile_validator_executes_with_synthetic_config(
    tmp_path, profile, invalid_field
):
    cfg = {
        "violation_logging": {"mirror_remote_violations": False},
        "violation_notifications": {
            "by_type": {},
            "email": {"recipient": ""},
            "minimum_severity": "critical",
        },
    }
    if invalid_field == "mirror_remote_violations":
        cfg["violation_logging"][invalid_field] = True
    elif invalid_field is not None:
        cfg["violation_notifications"][invalid_field] = None
    config_path = tmp_path / f"{profile}.json"
    config_path.write_text(json.dumps(cfg), encoding="utf-8")

    result = subprocess.run(
        ["bash", "-c", _python_command("Test all config profiles")],
        cwd=tmp_path,
        env={"CFG_PATH": str(config_path), "PATH": os.environ["PATH"]},
        capture_output=True,
        text=True,
        timeout=10,
    )
    if invalid_field is None:
        assert result.returncode == 0, result.stderr
        assert "Valid JSON: yes" in result.stdout
    else:
        assert result.returncode != 0


@pytest.mark.skipif(sys.platform == "win32", reason="Workflow uses POSIX Bash")
@pytest.mark.parametrize("project_name", ["test-project-overlay", "other-project"])
def test_config_merge_validator_preserves_shell_quoting(tmp_path, project_name):
    result = subprocess.run(
        ["bash", "-c", _python_command("Test project-level + user-level config merge")],
        cwd=tmp_path,
        env={"PATH": os.environ["PATH"]},
        input=json.dumps({"name": project_name}),
        capture_output=True,
        text=True,
        timeout=10,
    )
    if project_name == "test-project-overlay":
        assert result.returncode == 0, result.stderr
        assert "Config merge test: OK" in result.stdout
    else:
        assert result.returncode != 0
        assert "AssertionError" in result.stderr


def test_config_merge_validator_uses_full_merged_config_command():
    script = _step("config-validation", "Test project-level + user-level config merge")

    assert "ai-guardian config show --json" in script
    assert "ai-guardian show-config --json" not in script
    assert "data['name'] == 'test-project-overlay'" in script


@pytest.mark.parametrize(
    "invalid_metadata, error",
    [
        (None, None),
        ("missing_hosts", "at least one tested host"),
        ("non_exact_range", "at least two tested hosts"),
        ("wrong_revision", "exact.*build source"),
    ],
)
def test_bifrost_validator_accepts_single_exact_host_and_rejects_incomplete_proof(
    tmp_path, monkeypatch, invalid_metadata, error
):
    metadata = json.loads(
        (ROOT / "go/bifrost-middleware/compatibility.json").read_text(encoding="utf-8")
    )
    assert len(metadata["variants"]) == 1
    variant = metadata["variants"][0]
    assert len(variant["tested_hosts"]) == 1
    if invalid_metadata == "missing_hosts":
        variant["tested_hosts"] = []
    elif invalid_metadata == "non_exact_range":
        variant["compatibility_range"] = ">=2.6.0,<=2.9.0"
    elif invalid_metadata == "wrong_revision":
        variant["tested_hosts"][0]["revision"] = "a" * 40

    resource_path = tmp_path / "middleware/bifrost/compatibility.json"
    resource_path.parent.mkdir(parents=True)
    resource_path.write_text(json.dumps(metadata), encoding="utf-8")
    monkeypatch.setattr(resources, "files", lambda package: tmp_path)
    check_output = Mock(return_value="protected middleware plugin directory")
    monkeypatch.setattr(subprocess, "check_output", check_output)

    lines = _step(
        "fresh-install", "Verify Bifrost compatibility resource and CLI boundary"
    ).splitlines()
    assert lines[0] == "python - <<'PY'"
    assert lines[-1] == "PY"
    code = compile("\n".join(lines[1:-1]), str(WORKFLOW), "exec")
    if error is not None:
        with pytest.raises(BifrostCompatibilityError, match=error):
            exec(code, {})
        check_output.assert_not_called()
    else:
        exec(code, {})
        check_output.assert_called_once_with(
            ["ai-guardian", "setup", "--middleware", "bifrost", "install", "--help"],
            text=True,
        )
