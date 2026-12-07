"""Policy precedence tests for supported agent configuration protection."""

from unittest.mock import patch

import pytest

from ai_guardian.agent_config_protection import build_agent_config_inventory
from ai_guardian.tools.policy import ToolPolicyChecker


def _hook(tool_name, tool_input):
    return {
        "tool_name": tool_name,
        "tool_input": tool_input,
        "hook_event_name": "PreToolUse",
    }


def _check(tmp_path, tool_name, tool_input, *, enabled=True, permissions=True):
    config = {
        "agent_config_protection": {"enabled": enabled},
        "permissions": {
            "enabled": permissions,
            "rules": [{"matcher": "*", "mode": "allow", "patterns": ["*"]}],
        },
    }
    inventory = build_agent_config_inventory(str(tmp_path))
    checker = ToolPolicyChecker(config=config)
    with (
        patch(
            "ai_guardian.tools.policy.build_agent_config_inventory",
            return_value=inventory,
        ),
        patch.object(checker, "_log_violation"),
    ):
        return checker.check_tool_allowed(_hook(tool_name, tool_input))


def test_protected_write_precedes_permissive_permissions(tmp_path):
    allowed, message, tool_name = _check(
        tmp_path,
        "Write",
        {"file_path": str(tmp_path / ".cursor" / "settings.json")},
    )

    assert allowed is False
    assert tool_name == "Write"
    assert "AI Agent Configuration Protection" in message
    assert ".cursor" not in message
    assert "allow_patterns" not in message


def test_protected_notebook_edit_and_shell_mutation_are_denied(tmp_path):
    notebook = _check(
        tmp_path,
        "NotebookEdit",
        {"notebook_path": str(tmp_path / ".codex" / "config.toml")},
        permissions=False,
    )
    shell = _check(
        tmp_path,
        "Bash",
        {"command": "mv .opencode/plugins/old.ts .opencode/plugins/new.ts"},
        permissions=False,
    )

    assert notebook[0] is False
    assert shell[0] is False


def test_grok_global_and_project_mutations_are_denied_when_permissions_disabled(
    monkeypatch, tmp_path
):
    grok_home = tmp_path / "grok-home"
    monkeypatch.setenv("GROK_HOME", str(grok_home))

    project_write = _check(
        tmp_path,
        "Write",
        {"file_path": str(tmp_path / ".grok" / "config.toml")},
        permissions=False,
    )
    global_shell = _check(
        tmp_path,
        "Bash",
        {"command": "printf '%s' value > \"$GROK_HOME/config.toml\""},
        permissions=False,
    )

    assert project_write[0] is False
    assert global_shell[0] is False
    assert "AI Agent Configuration Protection" in project_write[1]
    assert "AI Agent Configuration Protection" in global_shell[1]


@pytest.mark.parametrize("enabled", [True, None, "false", 0, {"value": False}])
@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Write", {"file_path": ".qwen/settings.json"}),
        ("Edit", {"file_path": ".qwen/settings.local.json"}),
        ("Delete", {"path": "QWEN.md"}),
        ("Move", {"source": ".qwen/settings.json", "destination": "backup.json"}),
        ("Bash", {"command": "printf '%s' value > .qwen/settings.json"}),
        ("Bash", {"command": "sed -i 's/old/new/' .qwen/settings.local.json"}),
        ("Bash", {"command": "rm -rf .qwen/extensions/custom"}),
        ("Bash", {"command": "mv QWEN.md QWEN.md.bak"}),
        ("PowerShell", {"command": "Set-Content .qwen/settings.json value"}),
    ],
)
def test_qwen_mutations_stay_protected_with_permissions_disabled(
    tmp_path, enabled, tool_name, tool_input
):
    allowed, message, _ = _check(
        tmp_path, tool_name, tool_input, enabled=enabled, permissions=False
    )

    assert allowed is False
    assert message is not None
    assert "AI Agent Configuration Protection" in message
    assert ".qwen" not in message


def test_qwen_relocated_global_shell_mutation_is_protected(monkeypatch, tmp_path):
    monkeypatch.setenv("QWEN_HOME", str(tmp_path / "qwen-home"))
    allowed, message, _ = _check(
        tmp_path,
        "Bash",
        {"command": "printf '%s' value > \"$QWEN_HOME/settings.json\""},
        permissions=False,
    )
    assert allowed is False
    assert message is not None
    assert "AI Agent Configuration Protection" in message


@pytest.mark.parametrize("shell", [False, True])
def test_qwen_external_hook_approval_mutations_are_protected(
    monkeypatch, tmp_path, shell
):
    approvals = tmp_path / "approvals/custom.json"
    monkeypatch.setenv("QWEN_CODE_HOOK_APPROVALS_PATH", str(approvals))
    allowed, message, _ = _check(
        tmp_path,
        "Bash" if shell else "Write",
        (
            {"command": 'rm -f "$QWEN_CODE_HOOK_APPROVALS_PATH"'}
            if shell
            else {"file_path": str(approvals)}
        ),
        permissions=False,
    )
    assert allowed is False
    assert message is not None
    assert "AI Agent Configuration Protection" in message


@pytest.mark.parametrize(
    "tool_name,tool_input",
    [
        ("Write", {"file_path": "src/qwen.py"}),
        ("Bash", {"command": "cat .qwen/settings.json"}),
        ("Bash", {"command": "cat QWEN.md"}),
    ],
)
def test_qwen_unrelated_files_and_reads_remain_allowed(tmp_path, tool_name, tool_input):
    allowed, message, _ = _check(tmp_path, tool_name, tool_input, permissions=False)
    assert allowed is True
    assert message is None


def test_qwen_explicit_config_protection_opt_out_is_separate(tmp_path):
    allowed, message, _ = _check(
        tmp_path,
        "Write",
        {"file_path": ".qwen/settings.local.json"},
        enabled=False,
        permissions=False,
    )
    assert allowed is True
    assert message is None


@pytest.mark.parametrize("action", ["warn", "log-only"])
def test_protected_mutation_ignores_permission_action_modes(tmp_path, action):
    config = {
        "agent_config_protection": {"enabled": True},
        "permissions": {
            "enabled": True,
            "rules": [
                {
                    "matcher": "Write",
                    "mode": "deny",
                    "patterns": ["*"],
                    "action": action,
                }
            ],
        },
    }
    checker = ToolPolicyChecker(config=config)
    inventory = build_agent_config_inventory(str(tmp_path))
    with (
        patch(
            "ai_guardian.tools.policy.build_agent_config_inventory",
            return_value=inventory,
        ),
        patch.object(checker, "_log_violation"),
    ):
        allowed, message, _ = checker.check_tool_allowed(
            _hook("Write", {"file_path": str(tmp_path / ".pi" / "settings.json")})
        )

    assert allowed is False
    assert "AI Agent Configuration Protection" in message


def test_explicit_disable_does_not_disable_unrelated_safe_project_file(tmp_path):
    allowed, message, _ = _check(
        tmp_path,
        "Write",
        {"file_path": str(tmp_path / "src" / "main.py")},
        enabled=False,
        permissions=False,
    )

    assert allowed is True
    assert message is None


def test_explicit_disable_does_not_remove_existing_ai_guardian_protection(tmp_path):
    allowed, message, _ = _check(
        tmp_path,
        "Write",
        {"file_path": str(tmp_path / "ai-guardian.json")},
        enabled=False,
        permissions=False,
    )

    assert allowed is False
    assert message is not None


def test_protected_shell_diagnostics_separate_rule_from_operation_target(tmp_path):
    config = {
        "agent_config_protection": {"enabled": True},
        "permissions": {"enabled": False, "rules": []},
    }
    checker = ToolPolicyChecker(config=config)
    inventory = build_agent_config_inventory(str(tmp_path))
    command = "rm -f .pi/settings.json"
    with (
        patch(
            "ai_guardian.tools.policy.build_agent_config_inventory",
            return_value=inventory,
        ),
        patch.object(checker, "_log_violation") as log_violation,
    ):
        allowed, _, _ = checker.check_tool_allowed(_hook("Bash", {"command": command}))

    assert allowed is False
    details = log_violation.call_args.kwargs
    assert details["check_value"].endswith("/.pi/settings.json")
    assert details["include_command_fallback"] is False
    assert details["input_diagnostics"]["target_status"] == "known"
    assert details["blocked_metadata"] == {
        "matched_inventory_rule": {
            "path": (tmp_path / ".pi").as_posix().casefold(),
            "integration": "pi",
            "scope": "project",
            "kind": "project configuration",
            "recursive": True,
        },
        "operation_target": details["check_value"],
    }


def test_agent_config_violation_diagnostics_do_not_use_target_as_source_command(
    tmp_path,
):
    checker = ToolPolicyChecker(
        config={"agent_config_protection": {"enabled": True}, "permissions": {}},
    )
    command = "rm -f .pi/settings.json --message synthetic-secret-value"
    operation_target = (tmp_path / ".pi" / "settings.json").as_posix().casefold()
    rule = (tmp_path / ".pi").as_posix().casefold()
    with patch("ai_guardian.violations.log_violation.log_violation") as persist:
        checker._log_violation(
            tool_name="Bash",
            check_value=operation_target,
            reason="AI Agent Configuration Protection",
            matcher="Bash",
            hook_data=_hook("Bash", {"command": command}),
            immutable=True,
            include_command_fallback=False,
            blocked_metadata={
                "matched_inventory_rule": {
                    "path": rule,
                    "integration": "pi",
                    "scope": "project",
                    "kind": "project configuration",
                    "recursive": True,
                },
                "operation_target": operation_target,
            },
        )

    assert persist.called
    context = persist.call_args.args[1]
    blocked = persist.call_args.kwargs["blocked_overrides"]
    assert context.origin_command is None
    assert "tool_value" not in blocked
    assert "source_command" not in blocked
    assert command not in repr(blocked)
