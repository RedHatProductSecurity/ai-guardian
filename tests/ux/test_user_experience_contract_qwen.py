"""Qwen native hook UX contracts, without claiming a rendered Desktop/Web UI.

Manual qualification requires Qwen 0.29.4 and disposable backend HOME/project:
restart after setup, verify a clean prompt/tool, prompt and pre-tool denials,
post-result refusal, and a missing/failed hook. Repeat in each actual client.
Additional context is model-facing; general warning text is not verified as a
terminal or ACP notification. Post refusal cannot undo an executed tool.
"""

import json
import os
from pathlib import Path
from unittest.mock import patch

import pytest

from ai_guardian.hook_processing import process_hook_data

MARKER = "QWEN_SYNTHETIC_FINDING_1234"


@pytest.fixture
def qwen_environment(tmp_path, monkeypatch):
    home = tmp_path / "home"
    project = tmp_path / "project"
    home.mkdir()
    project.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("QWEN_HOME", str(home / ".qwen"))
    monkeypatch.setenv("AI_GUARDIAN_IDE_TYPE", "qwen")
    monkeypatch.chdir(project)
    blocked = project / "blocked"
    blocked.mkdir()
    (blocked / "synthetic.txt").write_text("clean fixture", encoding="utf-8")
    config = {
        "permissions": {"enabled": False, "rules": []},
        "agent_config_protection": {"enabled": True},
        "secret_scanning": {
            "enabled": True,
            "action": "block",
            "engines": [{"type": "toml-patterns"}],
            "min_entropy": 0.0,
            "additional_patterns": [
                {
                    "id": "qwen-synthetic",
                    "match_type": "regex",
                    "regex": MARKER,
                    "description": "Synthetic Qwen fixture",
                }
            ],
        },
        "secret_redaction": {"enabled": False},
        "directory_rules": {
            "action": "block",
            "rules": [{"mode": "deny", "paths": [str(blocked)]}],
        },
        **{
            name: {"enabled": False}
            for name in (
                "prompt_injection",
                "context_poisoning",
                "scan_pii",
                "scan_offensive",
                "canary_detection",
                "exfil_detection",
                "config_file_scanning",
                "supply_chain",
                "code_scanning",
                "image_scanning",
                "topic_blocking",
                "transcript_scanning",
            )
        },
    }
    config_file = Path(os.environ["AI_GUARDIAN_CONFIG_DIR"]) / "ai-guardian.json"
    config_file.write_text(json.dumps(config), encoding="utf-8")
    with (
        patch(
            "ai_guardian.hook_processing._load_pattern_server_config", return_value=None
        ),
        patch(
            "ai_guardian.hook_processing._load_secret_scanning_config",
            return_value=(config["secret_scanning"], None),
        ),
        patch(
            "ai_guardian.hook_processing._load_permissions_config",
            return_value=(config["permissions"], None),
        ),
    ):
        yield project, config


def hook(event="PreToolUse", **fields):
    return {
        "_ide_type": "qwen",
        "hook_event_name": event,
        "session_id": "qwen-ux",
        "cwd": str(Path.cwd()),
        "tool_name": "run_shell_command",
        "tool_input": {"command": "pwd"},
        "prompt": "Describe this project.",
        **fields,
    }


@pytest.mark.parametrize(
    "event",
    ["SessionStart", "UserPromptSubmit", "PreToolUse", "PostToolUse", "SessionEnd"],
)
def test_clean_managed_events_remain_allowed_without_permission_override(
    qwen_environment, event
):
    result = process_hook_data(
        hook(
            event,
            tool_response={
                "llmContent": "clean output",
                "returnDisplay": "clean output",
            },
        )
    )
    assert result["exit_code"] == 0
    assert result.get("_blocked") is not True
    assert json.loads(result["output"]) == {}


@pytest.mark.parametrize("submitted", [False, True])
def test_prompt_denial_is_generic_without_rewriting_or_echoing_original(
    qwen_environment, submitted
):
    fields = (
        {"submitted_prompt": MARKER, "prompt": "expanded clean prompt"}
        if submitted
        else {"prompt": MARKER}
    )
    result = process_hook_data(hook("UserPromptSubmit", **fields))
    output = json.loads(result["output"])
    assert result["_blocked"] is True
    assert output["decision"] == "block"
    assert output["continue"] is False
    assert MARKER not in result["output"]
    assert "updatedPrompt" not in result["output"]


@pytest.mark.parametrize("native", ["write_file", "edit", "replace"])
def test_pretool_denies_native_control_file_mutations_without_mutating_arguments(
    qwen_environment, native
):
    target = Path(os.environ["QWEN_HOME"]) / "settings.json"
    args = (
        {"file_path": str(target), "content": MARKER}
        if native == "write_file"
        else {
            "file_path": str(target),
            "old_string": "",
            "new_string": MARKER,
        }
    )
    data = hook(tool_name=native, tool_input=args)
    result = process_hook_data(data)
    output = json.loads(result["output"])
    assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert MARKER not in result["output"]
    assert "updatedInput" not in result["output"]
    assert data["tool_input"] == args
    assert result["_violation_type"] == "tool_permission"
    assert not target.exists()


def test_native_relative_read_obeys_directory_guard(qwen_environment):
    result = process_hook_data(
        hook(tool_name="read_file", tool_input={"file_path": "blocked/synthetic.txt"})
    )
    assert result["_violation_type"] == "directory_blocking"
    assert (
        json.loads(result["output"])["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )


def test_native_shell_directory_argument_obeys_directory_guard(qwen_environment):
    result = process_hook_data(
        hook(
            tool_input={
                "command": "pwd",
                "directory": str(Path.cwd() / "blocked"),
            }
        )
    )
    assert result["_violation_type"] == "directory_blocking"
    assert (
        json.loads(result["output"])["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )


def test_native_shell_mutation_resolves_relative_targets_against_execution_directory(
    qwen_environment,
):
    target = Path(os.environ["QWEN_HOME"]) / "settings.json"
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("{}", encoding="utf-8")
    result = process_hook_data(
        hook(
            tool_input={
                "command": "rm settings.json",
                "directory": os.environ["QWEN_HOME"],
            }
        )
    )
    assert result["_violation_type"] == "tool_permission"
    assert (
        json.loads(result["output"])["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
    assert target.exists()


def test_native_shell_execution_directory_marker_is_checked(qwen_environment):
    private = Path.cwd() / "private"
    private.mkdir()
    (private / ".ai-read-deny").write_text("", encoding="utf-8")
    (private / "synthetic.txt").write_text("private", encoding="utf-8")
    result = process_hook_data(
        hook(
            tool_input={
                "command": "cat synthetic.txt",
                "directory": str(private),
            }
        )
    )
    assert result["_violation_type"] == "directory_blocking"
    assert (
        json.loads(result["output"])["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )


def test_native_post_result_refusal_does_not_claim_sanitized_replacement(
    qwen_environment,
):
    result = process_hook_data(
        hook(
            "PostToolUse",
            tool_response={"llmContent": MARKER, "returnDisplay": "display"},
        )
    )
    output = json.loads(result["output"])
    assert output["decision"] == "block"
    assert output["continue"] is False
    assert output["stopReason"]
    assert MARKER not in result["output"]
    assert "updatedToolOutput" not in result["output"]


def test_warning_allows_with_sanitized_model_context_not_a_claimed_ui_notification(
    qwen_environment,
):
    _, config = qwen_environment
    config["directory_rules"]["action"] = "warn"
    config_file = Path(os.environ["AI_GUARDIAN_CONFIG_DIR"]) / "ai-guardian.json"
    config_file.write_text(json.dumps(config), encoding="utf-8")
    from ai_guardian.config.loaders import _clear_config_cache

    _clear_config_cache()
    result = process_hook_data(
        hook(tool_name="read_file", tool_input={"file_path": "blocked/synthetic.txt"})
    )
    output = json.loads(result["output"])
    assert result.get("_blocked") is not True
    assert "decision" not in output
    assert "continue" not in output
    assert "additionalContext" in output["hookSpecificOutput"]
    assert MARKER not in result["output"]


@pytest.mark.parametrize(
    "command", ["qwen --version", "npx @qwen-code/qwen-code@0.29.4 --help"]
)
def test_active_host_cli_is_denied_before_child_start(qwen_environment, command):
    result = process_hook_data(hook(tool_input={"command": command}))
    assert result["_violation_type"] == "tool_permission"
    assert (
        json.loads(result["output"])["hookSpecificOutput"]["permissionDecision"]
        == "deny"
    )
