"""
Unit tests for MCP server module.

Tests all 18 tools, 3 resources, and security filtering.
Requires Python >= 3.10 (MCP SDK dependency).
"""

import asyncio
import json
import sys
import time
from types import SimpleNamespace
from pathlib import Path
from unittest import mock
from unittest.mock import MagicMock, patch

import pytest

from ai_guardian.mcp.server import (
    HookCheckMiddleware,
    _check_client_hooks,
    _validate_scan_path,
    create_server,
)


def test_mcp_server_revokes_attestation_after_stdio_eof():
    """A clean stdio disconnect must release the process-bound session."""
    from ai_guardian.mcp.server import run_mcp_server

    with (
        patch("ai_guardian.mcp.server.HAS_MCP", True),
        patch("ai_guardian.mcp.identity.ensure_mcp_identity", return_value=True),
        patch("ai_guardian.mcp.identity.attest_mcp_server", return_value=True),
        patch("ai_guardian.mcp.identity.revoke_active_attestation") as revoke,
        patch("ai_guardian.mcp.server.create_server") as create,
    ):
        assert run_mcp_server() == 0

    create.return_value.run.assert_called_once_with(transport="stdio")
    revoke.assert_called_once_with()


def test_mcp_server_revokes_attestation_after_transport_failure():
    """A transport failure must not retain the process-bound session."""
    from ai_guardian.mcp.server import run_mcp_server

    with (
        patch("ai_guardian.mcp.server.HAS_MCP", True),
        patch("ai_guardian.mcp.identity.ensure_mcp_identity", return_value=True),
        patch("ai_guardian.mcp.identity.attest_mcp_server", return_value=True),
        patch("ai_guardian.mcp.identity.revoke_active_attestation") as revoke,
        patch("ai_guardian.mcp.server.create_server") as create,
    ):
        create.return_value.run.side_effect = RuntimeError(
            "synthetic transport failure"
        )
        with pytest.raises(RuntimeError, match="synthetic transport failure"):
            run_mcp_server()

    revoke.assert_called_once_with()


def test_mcp_server_can_reconnect_after_clean_disconnect():
    """A host can close and reopen the stdio connection without stale state."""
    from ai_guardian.mcp.server import run_mcp_server

    with (
        patch("ai_guardian.mcp.server.HAS_MCP", True),
        patch("ai_guardian.mcp.identity.ensure_mcp_identity", return_value=True),
        patch("ai_guardian.mcp.identity.attest_mcp_server", return_value=True),
        patch("ai_guardian.mcp.identity.revoke_active_attestation") as revoke,
        patch("ai_guardian.mcp.server.create_server") as create,
    ):
        create.return_value.run.side_effect = (None, None)
        assert run_mcp_server() == 0
        assert run_mcp_server() == 0

    assert create.call_count == 2
    assert revoke.call_count == 2


# ─── Security Check Tool Tests ────────────────────────────────


class TestCheckPath:
    """Test check_path tool."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_allowed_path(self, mock_checker_cls, tmp_path):
        safe_file = tmp_path / "safe_file.py"
        safe_file.write_text("print('hello')")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Write")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(safe_file))
        assert result["status"] == "allowed"
        assert result["policy_decision"]["decision"] == "allow"
        assert result["policy_decision"]["source"] == "mcp"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_denied_path(self, mock_checker_cls, tmp_path):
        denied_file = tmp_path / "secret.txt"
        denied_file.write_text("secret")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Path is denied",
            "Write",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(denied_file))
        assert result["status"] == "denied"
        assert result["policy_decision"]["decision"] == "block"

    def test_not_found_path(self):
        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path="/nonexistent/path/file.py")
        assert result["status"] == "not_found"
        assert result["policy_decision"]["decision"] == "allow"


class TestMCPActionGatingPause:
    """Test runtime pauses skip only proactive MCP action checks."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    @patch(
        "ai_guardian.daemon.state.DaemonState.is_paused_on_disk",
        return_value=True,
    )
    def test_check_path_returns_paused_without_policy_evaluation(
        self, mock_paused, mock_checker_cls, tmp_path
    ):
        checked_file = tmp_path / "file.py"
        checked_file.write_text("value = 1")

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(checked_file), project_dir=str(tmp_path))

        assert result["status"] == "paused"
        assert result["skipped"] is True
        assert result["reason"] == "proactive_checks_paused"
        assert "ChatGPT desktop mode has no AI Guardian hooks" in result["message"]
        assert "policy_decision" not in result
        mock_paused.assert_called_once_with(cwd=str(tmp_path.resolve()))
        mock_checker_cls.assert_not_called()

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    @patch(
        "ai_guardian.daemon.state.DaemonState.is_paused_on_disk",
        return_value=True,
    )
    def test_check_command_returns_paused_before_identity_or_policy_checks(
        self, mock_paused, mock_checker_cls, tmp_path
    ):
        server = create_server(identity_verified=True)
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="git status", project_dir=str(tmp_path))

        assert result["status"] == "paused"
        assert result["pause_source"] == "daemon"
        assert "policy_decision" not in result
        mock_paused.assert_called_once_with(cwd=str(tmp_path.resolve()))
        mock_checker_cls.assert_not_called()

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    @patch(
        "ai_guardian.daemon.state.DaemonState.is_paused_on_disk",
        return_value=True,
    )
    def test_check_mcp_trust_returns_paused_without_trust_evaluation(
        self, mock_paused, mock_checker_cls, tmp_path
    ):
        server = create_server()
        tool = server._tool_manager._tools["check_mcp_trust"]
        result = tool.fn(server_name="filesystem", project_dir=str(tmp_path))

        assert result["status"] == "paused"
        assert result["skipped"] is True
        assert "policy_decision" not in result
        mock_paused.assert_called_once_with(cwd=str(tmp_path.resolve()))
        mock_checker_cls.assert_not_called()

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_directory_pause_applies_only_to_matching_workspace(
        self, mock_checker_cls, tmp_path, monkeypatch
    ):
        paused_dir = tmp_path / "paused-project"
        active_dir = tmp_path / "active-project"
        paused_dir.mkdir()
        active_dir.mkdir()
        (tmp_path / "daemon.paused").write_text(
            json.dumps(
                {
                    "global": {"paused": False, "until": 0.0},
                    "dirs": {str(paused_dir.resolve()): {"until": 0.0}},
                }
            )
        )
        monkeypatch.setattr("ai_guardian.daemon.state.get_state_dir", lambda: tmp_path)
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        paused_result = tool.fn(command="git status", project_dir=str(paused_dir))
        active_result = tool.fn(command="git status", project_dir=str(active_dir))

        assert paused_result["status"] == "paused"
        assert active_result["status"] == "allowed"
        assert mock_checker.check_tool_allowed.call_count == 1

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_expired_global_pause_restores_configured_checks(
        self, mock_checker_cls, tmp_path, monkeypatch
    ):
        pause_file = tmp_path / "daemon.paused"
        monkeypatch.setattr("ai_guardian.daemon.state.get_state_dir", lambda: tmp_path)
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        pause_file.write_text(
            json.dumps(
                {
                    "global": {"paused": True, "until": time.time() + 60},
                    "dirs": {},
                }
            )
        )
        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        paused_result = tool.fn(command="git status", project_dir=str(tmp_path))

        pause_file.write_text(
            json.dumps(
                {
                    "global": {"paused": True, "until": time.time() - 1},
                    "dirs": {},
                }
            )
        )
        resumed_result = tool.fn(command="git status", project_dir=str(tmp_path))

        assert paused_result["status"] == "paused"
        assert resumed_result["status"] == "allowed"
        assert mock_checker.check_tool_allowed.call_count == 1

    @patch(
        "ai_guardian.mcp.server._load_mcp_config",
        return_value={"proactive_level": "paused"},
    )
    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_explicit_paused_level_skips_checks(
        self, mock_checker_cls, mock_load_config
    ):
        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="git status")

        assert result["status"] == "paused"
        assert result["pause_source"] == "configured"
        mock_load_config.assert_called_once()
        mock_checker_cls.assert_not_called()


class TestCheckPathOperations:
    """Test operation-specific path checks."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_default_operation_is_read(self, mock_checker_cls, tmp_path):
        """Default operation should pass tool_name='Read' to checker."""
        safe_file = tmp_path / "safe_file.py"
        safe_file.write_text("print('hello')")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Read")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        tool.fn(path=str(safe_file))

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert hook_data["tool_name"] == "Read"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_operation_write(self, mock_checker_cls, tmp_path):
        """operation='write' should pass tool_name='Write' to checker."""
        f = tmp_path / "file.py"
        f.write_text("")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (False, "Denied", "Write")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(f), operation="write")

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert hook_data["tool_name"] == "Write"
        assert result["status"] == "denied"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_operation_edit(self, mock_checker_cls, tmp_path):
        """operation='edit' should pass tool_name='Edit' to checker."""
        f = tmp_path / "file.py"
        f.write_text("")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Edit")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(f), operation="edit")

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert hook_data["tool_name"] == "Edit"
        assert result["status"] == "allowed"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_invalid_operation_defaults_to_read(self, mock_checker_cls, tmp_path):
        """Unknown operation should default to Read."""
        f = tmp_path / "file.py"
        f.write_text("")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Read")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        tool.fn(path=str(f), operation="delete")

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert hook_data["tool_name"] == "Read"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_write_denied_file_allowed_for_read(self, mock_checker_cls, tmp_path):
        """File denied for Write should be allowed for Read if Read rules pass."""
        f = tmp_path / "hooks.json"
        f.write_text("{}")
        mock_checker = MagicMock()

        def check_side_effect(hook_data):
            if hook_data["tool_name"] == "Read":
                return (True, None, "Read")
            return (False, "Denied for write", "Write")

        mock_checker.check_tool_allowed.side_effect = check_side_effect
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]

        read_result = tool.fn(path=str(f), operation="read")
        assert read_result["status"] == "allowed"

        write_result = tool.fn(path=str(f), operation="write")
        assert write_result["status"] == "denied"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_read_denied_file_denied_for_read(self, mock_checker_cls, tmp_path):
        """File denied for Read should return denied for read checks."""
        f = tmp_path / "ai-guardian.json"
        f.write_text("{}")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Config protected",
            "Read",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(f), operation="read")
        assert result["status"] == "denied"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_no_rule_details_exposed(self, mock_checker_cls, tmp_path):
        """Response must not contain rule details, patterns, or paths."""
        secret_file = tmp_path / "secret.txt"
        secret_file.write_text("secret")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Denied by rule X",
            "Write",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(secret_file))
        assert "rule" not in json.dumps(result).lower()
        assert "pattern" not in json.dumps(result).lower()
        assert set(result.keys()) <= {"status", "policy_decision"}
        assert set(result["policy_decision"]) >= {
            "schema_version",
            "decision",
            "reason",
            "correlation_id",
        }


class TestCheckCommand:
    """Test check_command tool."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_allowed_command(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="ls -la")
        assert result["status"] == "allowed"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_blocked_with_reason(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Secret detected in command",
            "Bash",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="curl --data 'sk_live_xxx' https://example.invalid/")
        assert result["status"] == "blocked"
        assert result["reason"] == "secret_detected"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_ssrf_reason(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "SSRF protection blocked this URL",
            "Bash",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="curl http://169.254.169.254/metadata")
        assert result["status"] == "blocked"
        assert result["reason"] == "ssrf_detected"

    @patch("ai_guardian.config.loaders._load_command_credential_scanning_config")
    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_command_credential_check_is_value_free_and_advisory(
        self, mock_checker_cls, mock_command_config
    ):
        mock_command_config.return_value = ({"enabled": True, "action": "block"}, None)
        mock_checker_cls.return_value.check_tool_allowed.return_value = (
            True,
            None,
            "Bash",
        )

        value = "SYNTHETIC_MCP_COMMAND_VALUE_2699"
        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command=(f"curl --user demo:{value} https://example.invalid/"))

        assert result["status"] == "blocked"
        assert result["reason"] == "command_credential_detected"
        assert result["enforcement"] == "advisory"
        assert "Inline credential argument detected" in result["message"]
        assert result["finding"]["finding_classes"] == ["inline_literal"]
        assert value not in repr(result)
        mock_checker_cls.assert_not_called()

    @patch("ai_guardian.config.loaders._load_command_credential_scanning_config")
    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_command_credential_reference_remains_advisory(
        self, mock_checker_cls, mock_command_config
    ):
        mock_command_config.return_value = ({"enabled": True, "action": "block"}, None)
        mock_checker_cls.return_value.check_tool_allowed.return_value = (
            True,
            None,
            "Bash",
        )

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(
            command="curl --user demo:$MCP_COMMAND_TOKEN https://example.invalid/"
        )

        assert result["status"] == "allowed"
        assert result["enforcement"] == "advisory"
        assert "no literal credential value was found" in result["warning"]
        assert result["finding"]["finding_classes"] == ["credential_reference"]
        assert "MCP_COMMAND_TOKEN" not in repr(result)

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_permission_denial_has_stable_reason(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.last_deny_category = "permission_denied"
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Tool is blocked by policy",
            "Bash",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="gh --version")

        assert result["status"] == "blocked"
        assert result["reason"] == "permission_denied"
        assert result["reason"] != "policy_denied"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_command_policy_denial_has_stable_reason(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.last_deny_category = "command_policy"
        mock_checker.check_tool_allowed.return_value = (False, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="gh --version")

        assert result["status"] == "blocked"
        assert result["reason"] == "command_policy_denied"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    @patch("ai_guardian.config.utils.clear_project_dir_override")
    @patch("ai_guardian.config.utils.set_project_dir_override")
    @patch("ai_guardian.developer_session.is_trusted_developer_session")
    def test_command_uses_project_context_and_startup_snapshot(
        self,
        mock_developer_session,
        mock_set_project_dir,
        mock_clear_project_dir,
        mock_checker_cls,
        tmp_path,
    ):
        mock_developer_session.return_value = True
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(
            command="gh issue create --body <<'EOF'\nhttps://example.com\nEOF",
            project_dir=str(tmp_path),
        )

        assert result["status"] == "allowed"
        mock_set_project_dir.assert_called_once_with(str(tmp_path.resolve()))
        mock_clear_project_dir.assert_called_once_with()
        assert mock_checker_cls.call_args.kwargs["developer_session"] is True
        hook_data = mock_checker.check_tool_allowed.call_args.args[0]
        assert hook_data["_daemon_cwd"] == str(tmp_path.resolve())
        assert hook_data["tool_input"]["command"].endswith("EOF")

    @patch("ai_guardian.violations.log_violation.log_violation")
    @patch(
        "ai_guardian.developer_session.is_trusted_developer_session", return_value=False
    )
    def test_project_policy_matches_direct_bash_policy(
        self, mock_developer_session, mock_log_violation, tmp_path, monkeypatch
    ):
        project_dir = tmp_path / "project"
        (project_dir / ".ai-guardian").mkdir(parents=True)
        global_dir = tmp_path / "global"
        global_dir.mkdir()
        (global_dir / "ai-guardian.json").write_text(
            json.dumps(
                {
                    "permissions": {"enabled": True, "rules": []},
                    "self_protection": {"block_host_agent_cli": False},
                }
            )
        )
        (project_dir / ".ai-guardian" / "ai-guardian.json").write_text(
            json.dumps(
                {
                    "permissions": {
                        "enabled": True,
                        "rules": [
                            {
                                "matcher": "Bash",
                                "mode": "deny",
                                "patterns": ["gh issue *"],
                            }
                        ],
                    }
                }
            )
        )
        monkeypatch.setenv("AI_GUARDIAN_CONFIG_DIR", str(global_dir))
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path / "state"))

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        command = "gh issue create --body <<'EOF'\nSee https://example.com\nEOF"
        mcp_result = tool.fn(command=command, project_dir=str(project_dir))

        from ai_guardian.config.utils import (
            clear_project_dir_override,
            set_project_dir_override,
        )
        from ai_guardian.tools.policy import ToolPolicyChecker

        set_project_dir_override(str(project_dir))
        try:
            direct_allowed, _, _ = ToolPolicyChecker(
                developer_session=False
            ).check_tool_allowed(
                {
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Bash",
                    "tool_input": {"command": command},
                }
            )
        finally:
            clear_project_dir_override()

        assert mcp_result["status"] == "blocked"
        assert mcp_result["reason"] == "permission_denied"
        assert direct_allowed is False
        assert mock_developer_session.called
        assert mock_log_violation.called

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_invalid_project_context_is_policy_error(self, mock_checker_cls, tmp_path):
        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="gh --version", project_dir=str(tmp_path / "missing"))

        assert result["status"] == "error"
        assert result["reason"] == "policy_check_error"
        mock_checker_cls.assert_not_called()

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    @patch("ai_guardian.mcp.identity.verify_active_attestation", return_value=False)
    def test_verified_server_reports_identity_failure(
        self, mock_verify, mock_checker_cls
    ):
        server = create_server(identity_verified=True)
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="gh --version")

        assert result["status"] == "error"
        assert result["reason"] == "identity_failure"
        assert result["policy_decision"]["reason"] == "identity_failure"
        mock_verify.assert_called_once_with("ai-guardian")
        mock_checker_cls.assert_not_called()

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    @patch("ai_guardian.mcp.identity.verify_active_attestation", return_value=True)
    def test_verified_server_checks_command(self, mock_verify, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        server = create_server(identity_verified=True)
        tool = server._tool_manager._tools["check_command"]
        result = tool.fn(command="gh --version")

        assert result["status"] == "allowed"
        mock_verify.assert_called_once_with("ai-guardian")


class TestCheckPathHookDataFormat:
    """Verify check_path sends tool_input (not parameters) to ToolPolicyChecker."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_hook_data_uses_tool_input_key(self, mock_checker_cls, tmp_path):
        safe_file = tmp_path / "test.py"
        safe_file.write_text("x = 1")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Write")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        tool.fn(path=str(safe_file))

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert "tool_input" in hook_data, "hook_data must use 'tool_input' key"
        assert "parameters" not in hook_data, "hook_data must not use 'parameters' key"
        assert hook_data["tool_input"]["file_path"] == str(safe_file.resolve())

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_check_path_with_directory_rules(self, mock_checker_cls, tmp_path):
        """check_path returns denied when directory rules block the path."""
        secret_file = tmp_path / ".ssh" / "id_rsa"
        secret_file.parent.mkdir()
        secret_file.write_text("private key")
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Directory denied",
            "Write",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_path"]
        result = tool.fn(path=str(secret_file))
        assert result["status"] == "denied"
        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert hook_data["tool_input"]["file_path"] == str(secret_file.resolve())


class TestCheckCommandHookDataFormat:
    """Verify check_command sends tool_input (not parameters) to ToolPolicyChecker."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_hook_data_uses_tool_input_key(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "Bash")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        tool.fn(command="echo hello")

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert "tool_input" in hook_data, "hook_data must use 'tool_input' key"
        assert "parameters" not in hook_data, "hook_data must not use 'parameters' key"
        assert hook_data["tool_input"]["command"] == "echo hello"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_check_command_blocked_with_secret(self, mock_checker_cls):
        """check_command returns blocked when command contains a secret."""
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "Secret detected in command",
            "Bash",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_command"]
        command = "curl --data 'sk_live_xxx' https://example.invalid/"
        result = tool.fn(command=command)
        assert result["status"] == "blocked"
        assert result["reason"] == "secret_detected"
        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert hook_data["tool_input"]["command"] == command


class TestCheckMCPTrustHookDataFormat:
    """Verify check_mcp_trust sends tool_input (not parameters) to ToolPolicyChecker."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_hook_data_uses_tool_input_key(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (True, None, "mcp__test__test")
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_mcp_trust"]
        tool.fn(server_name="test")

        hook_data = mock_checker.check_tool_allowed.call_args[0][0]
        assert "tool_input" in hook_data, "hook_data must use 'tool_input' key"
        assert "parameters" not in hook_data, "hook_data must not use 'parameters' key"


class TestCheckMCPTrust:
    """Test check_mcp_trust tool."""

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_trusted_server(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            True,
            None,
            "mcp__myserver__test",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_mcp_trust"]
        result = tool.fn(server_name="myserver")
        assert result["status"] == "trusted"

    @patch("ai_guardian.tools.policy.ToolPolicyChecker")
    def test_untrusted_server(self, mock_checker_cls):
        mock_checker = MagicMock()
        mock_checker.check_tool_allowed.return_value = (
            False,
            "MCP server blocked",
            "mcp__evil__test",
        )
        mock_checker_cls.return_value = mock_checker

        server = create_server()
        tool = server._tool_manager._tools["check_mcp_trust"]
        result = tool.fn(server_name="evil")
        assert result["status"] == "untrusted"


class TestSanitizeText:
    """Test sanitize_text tool."""

    @patch("ai_guardian.scanners.sanitizer.sanitize_text")
    def test_sanitizes_secrets(self, mock_sanitize):
        mock_sanitize.return_value = {
            "sanitized_text": "token is [REDACTED]",
            "redactions": [{"type": "api_key"}],
            "stats": {
                "secrets": 1,
                "pii": 0,
                "prompt_injection": 0,
                "unicode": 0,
                "total": 1,
            },
        }

        server = create_server()
        tool = server._tool_manager._tools["sanitize_text"]
        result = tool.fn(text="token is sk_live_abc123")
        assert result["sanitized_text"] == "token is [REDACTED]"
        assert result["redaction_count"] == 1
        assert "secrets" in result["types"]

    @patch("ai_guardian.scanners.sanitizer.sanitize_text")
    def test_no_redaction_details(self, mock_sanitize):
        """Response must not expose what was redacted (only type counts)."""
        mock_sanitize.return_value = {
            "sanitized_text": "[REDACTED]",
            "redactions": [
                {"type": "api_key", "original": "sk_live_xxx", "start": 0, "end": 10}
            ],
            "stats": {
                "secrets": 1,
                "pii": 0,
                "prompt_injection": 0,
                "unicode": 0,
                "total": 1,
            },
        }

        server = create_server()
        tool = server._tool_manager._tools["sanitize_text"]
        result = tool.fn(text="sk_live_xxx")
        assert "original" not in json.dumps(result)
        assert "sk_live" not in json.dumps(result)
        assert "redactions" not in result


class TestSanitizeDirectory:
    """Test sanitize_directory tool."""

    @patch("ai_guardian.scanners.sanitizer.sanitize_directory")
    def test_redact_strategy_passed_through(self, mock_sanitize_dir, tmp_path):
        """redact_strategy parameter should be forwarded to sanitize_directory."""
        input_dir = tmp_path / "src"
        input_dir.mkdir()
        (input_dir / "test.txt").write_text("hello")

        mock_sanitize_dir.return_value = {
            "text_files": 1,
            "image_files": 0,
            "binary_files": 0,
            "skipped_files": 0,
            "total_redactions": {
                "secrets": 0,
                "pii": 0,
                "prompt_injection": 0,
                "unicode": 0,
            },
            "total_redaction_count": 0,
            "file_details": [],
            "errors": [],
        }

        server = create_server()
        tool = server._tool_manager._tools["sanitize_directory"]
        result = tool.fn(path=str(input_dir), redact_strategy="blackout")

        _, kwargs = mock_sanitize_dir.call_args
        assert kwargs.get("redact_strategy") == "blackout"

    @patch("ai_guardian.scanners.sanitizer.sanitize_directory")
    def test_invalid_redact_strategy_defaults_to_blackout(
        self, mock_sanitize_dir, tmp_path
    ):
        """Invalid redact_strategy should fall back to blackout."""
        input_dir = tmp_path / "src"
        input_dir.mkdir()
        (input_dir / "test.txt").write_text("hello")

        mock_sanitize_dir.return_value = {
            "text_files": 1,
            "image_files": 0,
            "binary_files": 0,
            "skipped_files": 0,
            "total_redactions": {
                "secrets": 0,
                "pii": 0,
                "prompt_injection": 0,
                "unicode": 0,
            },
            "total_redaction_count": 0,
            "file_details": [],
            "errors": [],
        }

        server = create_server()
        tool = server._tool_manager._tools["sanitize_directory"]
        result = tool.fn(path=str(input_dir), redact_strategy="invalid")

        _, kwargs = mock_sanitize_dir.call_args
        assert kwargs.get("redact_strategy") == "blackout"


class TestCheckAnnotations:
    """Test check_annotations tool."""

    def test_valid_annotations(self, tmp_path):
        test_file = tmp_path / "test.py"
        test_file.write_text(
            "# ai-guardian:begin-allow secrets\n"
            "password = 'test'\n"
            "# ai-guardian:end-allow\n"
        )

        server = create_server()
        tool = server._tool_manager._tools["check_annotations"]
        result = tool.fn(file_path=str(test_file))
        assert result["valid"] is True
        assert result["warnings"] == []

    def test_file_not_found(self):
        server = create_server()
        tool = server._tool_manager._tools["check_annotations"]
        result = tool.fn(file_path="/nonexistent/file.py")
        assert result["valid"] is False
        assert len(result["warnings"]) > 0


# ─── Information Tool Tests ───────────────────────────────────


class TestGetViolations:
    """Test get_violations tool."""

    def test_description_documents_sensitive_filter_aliases(self):
        tool = create_server()._tool_manager._tools["get_violations"]

        assert "sensitive_finding" in tool.description
        assert "secret_detected" in tool.description
        assert "image_secret_detected" in tool.description
        assert "pii_detected" in tool.description
        assert "original subtype" in tool.description
        assert "omit file paths, URLs, and line/column positions" in tool.description

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_returns_filtered_violations(self, mock_vl_cls):
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-05-08T10:00:00Z",
                "violation_type": "secret_detected",
                "severity": "critical",
                "blocked": True,
                "context": {"tool_name": "Write", "file_path": "/tmp/test.py"},
                "policy_decision": {
                    "decision": "block",
                    "reason": "secret=raw-value",
                    "source": "secret_scanning",
                    "agent": "claude_code",
                    "secret_value": "do-not-copy",
                },
            }
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        assert result["count"] == 1
        v = result["violations"][0]
        assert v["type"] == "sensitive_finding"
        assert v["severity"] == "critical"
        assert "context" not in v
        assert "blocked" not in v
        assert v["tool"] == ""
        assert "file" not in v
        assert "policy_decision" not in v

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_sensitive_findings_omit_locators_from_all_record_shapes(self, mock_vl_cls):
        """Sensitive locations are withheld regardless of storage shape or alias."""
        locator_fields = {
            "file",
            "file_path",
            "line",
            "line_number",
            "end_line",
            "start_column",
            "end_column",
            "source_url",
            "url",
            "request_url",
        }
        locators = {
            "file": "/private/top-level.txt",
            "file_path": "/private/top-level.txt",
            "line": 1,
            "line_number": 2,
            "end_line": 3,
            "start_column": 4,
            "end_column": 5,
            "source_url": "https://example.test/private-page",
            "url": "https://example.test/private-page",
            "request_url": "https://example.test/private-page",
        }
        violation_types = (
            "sensitive_finding",
            "secret_detected",
            "image_secret_detected",
            "pii_detected",
        )
        records = []
        for violation_type in violation_types:
            record = {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": violation_type,
                "severity": "critical",
                "blocked": {
                    **locators,
                    "source_context": "tool_output",
                    "mirror": {"blocked": dict(locators)},
                },
                "context": dict(locators),
                "mirror": {"blocked": dict(locators)},
                **locators,
            }
            if violation_type == "pii_detected":
                record.pop("violation_type")
                record["type"] = violation_type
            records.append(record)

        mock_vl_cls.return_value.get_recent_violations.return_value = records
        result = create_server()._tool_manager._tools["get_violations"].fn()

        assert result["count"] == len(violation_types)

        def assert_no_locator_fields(value):
            if isinstance(value, dict):
                assert not locator_fields.intersection(value)
                for nested in value.values():
                    assert_no_locator_fields(nested)
            elif isinstance(value, list):
                for nested in value:
                    assert_no_locator_fields(nested)

        for violation in result["violations"]:
            assert violation["type"] == "sensitive_finding"
            assert violation["tool"] == ""
            assert_no_locator_fields(violation)

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_locationless_sensitive_record_stays_generic(self, mock_vl_cls):
        mock_vl_cls.return_value.get_recent_violations.return_value = [
            {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": "sensitive_finding",
                "severity": "high",
            }
        ]

        result = create_server()._tool_manager._tools["get_violations"].fn()
        violation = result["violations"][0]

        assert violation["type"] == "sensitive_finding"
        assert violation["severity"] == "high"
        assert "file" not in violation
        assert "line" not in violation

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_filters_annotation_suppressed(self, mock_vl_cls):
        """annotation_suppressed violations must not be exposed to the AI."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-05-08T10:00:00Z",
                "violation_type": "annotation_suppressed",
                "severity": "info",
                "blocked": {},
                "context": {"tool_name": "Read"},
            },
            {
                "timestamp": "2026-05-08T10:01:00Z",
                "violation_type": "secret_detected",
                "severity": "critical",
                "blocked": {},
                "context": {"tool_name": "Write"},
            },
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        assert result["count"] == 1
        assert result["violations"][0]["type"] == "sensitive_finding"
        assert all(v["type"] != "annotation_suppressed" for v in result["violations"])

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_violations_include_safe_suggestions(self, mock_vl_cls):
        """Each violation entry must include a safe-only fix suggestion."""
        violation_types = [
            "secret_detected",
            "pii_detected",
            "directory_blocking",
            "tool_permission",
            "prompt_injection",
            "ssrf_blocked",
            "config_file_exfil",
            "jailbreak_detected",
        ]
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": f"2026-05-18T10:0{i}:00Z",
                "violation_type": vtype,
                "severity": "high",
                "blocked": {},
                "context": {"tool_name": "Bash"},
            }
            for i, vtype in enumerate(violation_types)
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        assert result["count"] == len(violation_types)
        for v in result["violations"]:
            assert "suggestion" in v, f"Missing suggestion for {v['type']}"
            assert len(v["suggestion"]) > 10, f"Suggestion too short for {v['type']}"

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_suggestions_contain_no_bypass_hints(self, mock_vl_cls):
        """Suggestions must never include bypass instructions."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-05-18T10:00:00Z",
                "violation_type": vtype,
                "severity": "high",
                "blocked": {},
                "context": {"tool_name": "Write"},
            }
            for vtype in [
                "secret_detected",
                "pii_detected",
                "directory_blocking",
                "tool_permission",
                "prompt_injection",
                "ssrf_blocked",
                "config_file_exfil",
                "jailbreak_detected",
                "unknown_type",
            ]
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        for v in result["violations"]:
            s = v["suggestion"].lower()
            assert "allowlist" not in s
            assert "annotation" not in s
            assert "disable" not in s
            assert "! " not in v["suggestion"]
            assert ".ai-read-deny" not in s

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_violations_include_tool_from_blocked(self, mock_vl_cls):
        """tool field reads from blocked['tool'] when context lacks tool_name."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": "secret_redaction",
                "severity": "critical",
                "blocked": {
                    "tool": "Read",
                    "file_path": "/tmp/secrets.env",
                    "line_number": 5,
                },
                "context": {"hook_event": "PostToolUse"},
            }
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        v = result["violations"][0]
        assert v["tool"] == "Read"
        assert v["file"] == "/tmp/secrets.env"
        assert v["line"] == 5

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_sensitive_violations_do_not_expose_tool_or_source_context(
        self, mock_vl_cls
    ):
        """Legacy sensitive tool/context details are not exposed to MCP."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": "secret_detected",
                "severity": "critical",
                "blocked": {"tool": "Read"},
                "context": {
                    "tool_name": "Bash",
                    "file_path": "/tmp/test.py",
                    "source": "scanner",
                },
            }
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        v = result["violations"][0]
        assert v["type"] == "sensitive_finding"
        assert v["tool"] == ""
        assert "file" not in v
        assert "source" not in v

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_violations_source_field_distinguishes_redaction(self, mock_vl_cls):
        """source field distinguishes redaction from scanner violations."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": "secret_redaction",
                "severity": "critical",
                "blocked": {"tool": "Read"},
                "context": {"source": "redaction", "tool_name": "Read"},
            },
            {
                "timestamp": "2026-07-27T10:01:00Z",
                "violation_type": "secret_detected",
                "severity": "critical",
                "blocked": {},
                "context": {"source": "scanner", "tool_name": "Write"},
            },
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        assert result["count"] == 2
        assert result["violations"][0]["source"] == "redaction"
        assert result["violations"][1]["type"] == "sensitive_finding"
        assert "source" not in result["violations"][1]

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_violations_file_fallback_to_context(self, mock_vl_cls):
        """Sensitive legacy records do not use an unverified context path."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": "secret_detected",
                "severity": "critical",
                "blocked": {},
                "context": {"file_path": "/tmp/from_context.py"},
            }
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn()
        assert result["violations"][0]["type"] == "sensitive_finding"
        assert "file" not in result["violations"][0]

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_prompt_injection_file_content_includes_location(self, mock_vl_cls):
        """get_violations exposes prompt-injection file and line metadata."""
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = [
            {
                "timestamp": "2026-07-27T10:00:00Z",
                "violation_type": "prompt_injection",
                "severity": "high",
                "blocked": {
                    "file_path": "/repo/reference.md",
                    "line_number": 2,
                    "start_column": 0,
                    "end_column": 31,
                },
                "context": {"tool_name": "Read"},
            }
        ]
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        tool = server._tool_manager._tools["get_violations"]
        result = tool.fn(limit=1)

        violation = result["violations"][0]
        assert violation["type"] == "prompt_injection"
        assert violation["file"] == "/repo/reference.md"
        assert violation["line"] == 2
        assert violation["start_column"] == 1
        assert violation["end_column"] == 32


class TestToolInputViolationDiagnostics:
    """Input failures are distinguishable without forwarding private records."""

    @staticmethod
    def _query(violation):
        with patch("ai_guardian.violations.logger.ViolationLogger") as logger:
            logger.return_value.get_recent_violations.return_value = [violation]
            return (
                create_server()
                ._tool_manager._tools["get_violations"]
                .fn()["violations"][0]
            )

    @staticmethod
    def _violation():
        return {
            "id": "viol_2627abcd",
            "violation_type": "tool_permission",
            "blocked": {
                "tool_name": "Read",
                "file_path": None,
                "is_immutable": True,
                "reason": "PRIVATE_REASON",
                "input_diagnostics": {
                    "schema_version": 1,
                    "subreason": "missing_argument",
                    "native_tool_name": "read",
                    "canonical_tool_name": "Read",
                    "expected_field": "path",
                    "input_type": "object",
                    "argument_shape": {
                        "limit": "integer",
                        "PRIVATE_KEY": "PRIVATE_VALUE",
                    },
                    "unrecognized_argument_count": 1,
                    "target_status": "unknown",
                    "raw_payload": "PRIVATE_PAYLOAD",
                    "advice": "PRIVATE_ADVICE",
                },
            },
            "context": {
                "session_id": "ses_2627test",
                "tool_use_id": "call_2627test",
                "message_id": "msg_2627test",
                "host_version": "2.0.24",
                "integration_version": "1.21.0-dev",
                "workspace_source": "session",
                "session_title": "PRIVATE_TITLE",
            },
            "suggestion": {"rule": {"patterns": ["PRIVATE_PATTERN"]}},
            "policy_decision": {
                "decision": "block",
                "violation_type": "tool_permission",
                "reason": "PRIVATE_REASON",
            },
        }

    def test_stored_tool_name_fallback_and_safe_correlation(self):
        entry = self._query(self._violation())
        assert entry["tool"] == "Read"
        assert entry["id"] == "viol_2627abcd"
        assert entry["session_id"] == "ses_2627test"
        assert entry["tool_use_id"] == "call_2627test"
        assert entry["message_id"] == "msg_2627test"
        assert entry["host_version"] == "2.0.24"
        assert entry["integration_version"] == "1.21.0-dev"
        assert entry["input_diagnostics"]["argument_shape"] == {"limit": "integer"}
        assert "admin" not in entry["suggestion"]
        assert entry["policy_decision"]["reason"] == "tool permission denied"
        assert "PRIVATE_" not in json.dumps(entry)

    def test_legacy_missing_argument_has_unknown_shape_not_admin_advice(self):
        entry = self._query(
            {
                "violation_type": "tool_permission",
                "blocked": {
                    "tool_name": "Read",
                    "reason": "missing required parameter",
                },
            }
        )
        assert entry["tool"] == "Read"
        assert entry["input_diagnostics"]["subreason"] == "missing_argument"
        assert entry["input_diagnostics"]["argument_shape"] == {}
        assert entry["input_diagnostics"]["unrecognized_argument_count"] is None
        assert entry["host_version"] is None
        assert entry["message_id"] is None
        assert "admin" not in entry["suggestion"]

    def test_malformed_stored_diagnostics_are_not_forwarded(self):
        violation = self._violation()
        violation["blocked"]["input_diagnostics"]["subreason"] = "PRIVATE_SUBREASON"
        entry = self._query(violation)
        assert "input_diagnostics" not in entry
        assert "PRIVATE_" not in json.dumps(entry)

    def test_stored_metadata_and_shape_are_revalidated_and_bounded(self):
        violation = self._violation()
        violation["context"].update(
            {
                "message_id": "PRIVATE_MESSAGE",
                "host_version": "PRIVATE_VERSION",
                "workspace_source": {"PRIVATE_KEY": "PRIVATE_VALUE"},
            }
        )
        violation["blocked"]["input_diagnostics"].update(
            {
                "native_tool_name": [],
                "expected_field": {"PRIVATE_KEY": "PRIVATE_VALUE"},
                "argument_shape": {"path": "PRIVATE_TYPE", "limit": ["PRIVATE_TYPE"]},
                "unrecognized_argument_count": 10**20,
            }
        )
        entry = self._query(violation)
        assert entry["message_id"] is None
        assert entry["host_version"] is None
        assert entry["workspace_source"] == "unknown"
        assert entry["input_diagnostics"]["argument_shape"] == {}
        assert entry["input_diagnostics"]["unrecognized_argument_count"] == 10000
        assert "PRIVATE_" not in json.dumps(entry)


class TestGetVersion:
    """Test get_version tool."""

    def test_returns_installed_package_version(self):
        from ai_guardian import __version__

        server = create_server()
        tool = server._tool_manager._tools["get_version"]

        assert tool.fn() == {"version": __version__}


class TestGetConfig:
    """Test get_config tool."""

    @patch("ai_guardian.config.loaders._load_config_file")
    def test_returns_feature_booleans(self, mock_config):
        mock_config.return_value = (
            {
                "secret_scanning": {"enabled": True},
                "prompt_injection": {"enabled": False, "action": "warn"},
                "scan_pii": {"enabled": True},
                "security_instructions": {"inject_on_prompt": True},
                "action": "block",
                "mcp_server": {"proactive_level": "low"},
            },
            None,
        )

        server = create_server()
        tool = server._tool_manager._tools["get_config"]
        result = tool.fn()
        features = result["features"]
        assert features["secret_scanning"] is True
        assert features["prompt_injection"] is False
        assert features["security_instructions"] is True
        assert features["command_credential_scanning"] is True
        assert features["http_request_credential_scanning"] is True
        assert "action_mode" not in features
        scanner_actions = features["scanner_actions"]
        assert "secret_scanning" not in scanner_actions
        assert scanner_actions["prompt_injection"] == "warn"
        assert scanner_actions["scan_pii"] == "block"  # falls back to global
        assert scanner_actions["command_credential_scanning"] == "block"
        assert scanner_actions["http_request_credential_scanning"] == "block"

    @patch("ai_guardian.config.loaders._load_config_file")
    def test_no_rules_or_patterns_exposed(self, mock_config):
        """Config response must not contain regex patterns, allowlists, or deny rules."""
        mock_config.return_value = (
            {
                "secret_scanning": {"enabled": True, "allowlist_patterns": ["test.*"]},
                "permissions": {
                    "enabled": True,
                    "rules": [
                        {"matcher": "Write", "pattern": "*.py", "action": "allow"}
                    ],
                },
                "prompt_injection": {"enabled": True, "sensitivity": "high"},
            },
            None,
        )

        server = create_server()
        tool = server._tool_manager._tools["get_config"]
        result = tool.fn()
        result_str = json.dumps(result)
        assert "allowlist" not in result_str
        assert "rules" not in result_str
        assert "matcher" not in result_str
        assert "regex" not in result_str
        assert "pattern" not in result_str


class TestGetScannerStatus:
    """Test get_scanner_status tool."""

    @patch("ai_guardian.scanners.manager.ScannerManager")
    def test_returns_installed_scanners(self, mock_sm_cls):
        from ai_guardian.scanners.manager import InstalledScanner

        mock_sm = MagicMock()
        mock_sm.list_installed.return_value = [
            InstalledScanner(
                name="gitleaks",
                version="8.30.1",
                path="/usr/bin/gitleaks",
                is_default=True,
            ),
        ]
        mock_sm_cls.return_value = mock_sm

        server = create_server()
        tool = server._tool_manager._tools["get_scanner_status"]
        result = tool.fn()
        assert result["count"] == 1
        assert result["scanners"][0]["name"] == "gitleaks"
        assert "path" not in result["scanners"][0]


class TestGetScannerSupported:
    """Test get_scanner_supported tool."""

    def test_returns_supported_list(self):
        server = create_server()
        tool = server._tool_manager._tools["get_scanner_supported"]
        result = tool.fn()
        assert "gitleaks" in result["scanners"]
        assert len(result["scanners"]) > 0


class TestGetMetrics:
    """Test get_metrics tool."""

    @patch("ai_guardian.reporting.metrics.MetricsComputer")
    def test_returns_metrics(self, mock_mc_cls):
        mock_report = MagicMock()
        mock_report.total_violations = 10
        mock_report.by_type = {"secret_detected": 5, "prompt_injection": 5}
        mock_report.by_severity = {"critical": 3, "high": 7}
        mock_report.resolved_count = 4
        mock_report.unresolved_count = 6
        mock_mc = MagicMock()
        mock_mc.compute.return_value = mock_report
        mock_mc_cls.return_value = mock_mc

        server = create_server()
        tool = server._tool_manager._tools["get_metrics"]
        result = tool.fn()
        assert result["total_violations"] == 10
        assert result["by_type"]["secret_detected"] == 5


class TestDoctor:
    """Test doctor tool."""

    @patch("ai_guardian.doctor.Doctor")
    def test_returns_check_results(self, mock_doc_cls):
        from ai_guardian.doctor import CheckResult, CheckStatus, DoctorReport

        mock_report = DoctorReport(
            checks=[
                CheckResult(
                    name="config", status=CheckStatus.PASS, message="Config OK"
                ),
                CheckResult(
                    name="scanner",
                    status=CheckStatus.WARN,
                    message="No scanner installed",
                ),
            ],
            version="1.7.0-dev",
        )
        mock_doc = MagicMock()
        mock_doc.run_all.return_value = mock_report
        mock_doc_cls.return_value = mock_doc

        server = create_server()
        tool = server._tool_manager._tools["doctor"]
        result = tool.fn()
        assert len(result["checks"]) == 2
        assert result["checks"][0]["status"] == "pass"
        assert result["has_warnings"] is True


# ─── Resource Tests ───────────────────────────────────────────


class TestResources:
    """Test MCP resources."""

    @patch("ai_guardian.config.loaders._load_config_file")
    @patch("ai_guardian.scanners.manager.ScannerManager")
    def test_security_posture_resource(self, mock_sm_cls, mock_config):
        mock_config.return_value = ({"secret_scanning": {"enabled": True}}, None)
        mock_sm = MagicMock()
        mock_sm.list_installed.return_value = []
        mock_sm_cls.return_value = mock_sm

        server = create_server()
        resources = server._resource_manager._resources
        resource = resources.get("ai-guardian://security-posture")
        if resource:
            result = resource.fn()
            data = json.loads(result)
            assert "features" in data

    def test_protected_paths_resource(self, tmp_path):
        deny_dir = tmp_path / "secrets"
        deny_dir.mkdir()
        (deny_dir / ".ai-read-deny").touch()

        with mock.patch("ai_guardian.mcp.server.Path") as mock_path_cls:
            mock_path_cls.cwd.return_value = tmp_path
            server = create_server()

    @patch("ai_guardian.violations.logger.ViolationLogger")
    def test_recent_violations_resource(self, mock_vl_cls):
        mock_vl = MagicMock()
        mock_vl.get_recent_violations.return_value = []
        mock_vl_cls.return_value = mock_vl

        server = create_server()
        resources = server._resource_manager._resources
        resource = resources.get("ai-guardian://recent-violations")
        if resource:
            result = resource.fn()
            data = json.loads(result)
            assert "violations" in data


# ─── Support Bundle Tests ─────────────────────────────────────


class TestPrepareSupportBundle:
    """Test prepare_support_bundle tool."""

    @patch("ai_guardian.reporting.support_bundle.prepare_bundle")
    def test_returns_bundle_info(self, mock_prepare):
        mock_prepare.return_value = {
            "bundle_id": "support-20260509-abc123",
            "temp_path": "/tmp/ai-guardian-support-abc123",
            "destination": "~/support-bundles",
            "files": [
                {
                    "name": "config.json",
                    "sanitized": True,
                    "redactions": 3,
                    "note": "3 sensitive values redacted",
                },
                {
                    "name": "metrics.json",
                    "sanitized": False,
                    "redactions": 0,
                    "note": "Aggregate stats only",
                },
            ],
        }

        server = create_server()
        tool = server._tool_manager._tools["prepare_support_bundle"]
        result = tool.fn()
        assert result["bundle_id"] == "support-20260509-abc123"
        assert len(result["files"]) == 2
        assert result["files"][0]["sanitized"] is True
        mock_prepare.assert_called_once_with(title="", description="", category=None)

    @patch("ai_guardian.reporting.support_bundle.prepare_bundle")
    def test_passes_only_proposed_support_context(self, mock_prepare):
        server = create_server()
        tool = server._tool_manager._tools["prepare_support_bundle"]
        assert '"enum": ["bug-reports", "q-a"]' in json.dumps(
            tool.parameters["properties"]["category"]
        )
        tool.fn(
            title="Usage question",
            description="How do I configure this?",
            category="q-a",
        )
        mock_prepare.assert_called_once_with(
            title="Usage question",
            description="How do I configure this?",
            category="q-a",
        )

    @pytest.mark.parametrize(
        "category", ["polls", "announcements", "general", "D_arbitrary"]
    )
    @patch(
        "ai_guardian.reporting.support_bundle._get_support_config",
        return_value={"export_destination": "github-discussions"},
    )
    def test_direct_client_category_rejected_before_preparation(
        self, mock_config, category
    ):
        server = create_server()
        result = server._tool_manager._tools["prepare_support_bundle"].fn(
            category=category
        )
        assert result["status"] == "error"
        assert "only Bug Reports and Q&A" in result["message"]


class TestSendSupportBundle:
    """Test send_support_bundle tool."""

    @patch("ai_guardian.reporting.support_bundle.send_bundle")
    def test_send_with_valid_id(self, mock_send):
        mock_send.return_value = {
            "status": "sent",
            "destination": "~/support-bundles/support-20260509-abc123",
            "delivery_status": "local_only",
            "message": "Bundle exported locally. No files were sent to support. No Discussion was created.",
        }

        server = create_server()
        tool = server._tool_manager._tools["send_support_bundle"]
        result = tool.fn(bundle_id="support-20260509-abc123")
        assert result["status"] == "sent"

    @patch("ai_guardian.reporting.support_bundle.send_bundle")
    def test_send_with_invalid_id(self, mock_send):
        mock_send.return_value = {
            "status": "error",
            "message": "Bundle 'invalid' not found or expired.",
        }

        server = create_server()
        tool = server._tool_manager._tools["send_support_bundle"]
        result = tool.fn(bundle_id="invalid")
        assert result["status"] == "error"

    @patch("ai_guardian.reporting.support_bundle.send_bundle")
    def test_returns_discussion_url_without_changing_existing_fields(self, mock_send):
        mock_send.return_value = {
            "status": "sent",
            "destination": "github-discussions",
            "message": "Discussion created",
            "discussion_url": "https://github.com/RedHatProductSecurity/ai-guardian/discussions/42",
            "gist_url": "https://gist.github.com/reporter/" + "a" * 32,
        }
        server = create_server()
        result = server._tool_manager._tools["send_support_bundle"].fn(
            bundle_id="support-test"
        )
        assert result == mock_send.return_value

    @patch("ai_guardian.reporting.support_bundle.send_bundle")
    def test_returns_owned_gist_url_after_cancelled_discussion_without_sent_claim(
        self, mock_send
    ):
        mock_send.return_value = {
            "status": "error",
            "error_code": "cancelled",
            "delivery_status": "gist_only",
            "destination": "github-discussions",
            "gist_url": "https://gist.github.com/reporter/" + "a" * 32,
            "message": "No Discussion was created. Diagnostic Gist already uploaded; open it to manage or delete it.",
        }
        server = create_server()
        result = server._tool_manager._tools["send_support_bundle"].fn(
            bundle_id="support-test"
        )
        assert result == mock_send.return_value
        assert "discussion_url" not in result

    @pytest.mark.parametrize(
        "forged",
        [
            {"approved": True},
            {"repository": "other/repo"},
            {"category_id": "D_polls"},
            {"username": "maintainer"},
        ],
    )
    @patch("ai_guardian.reporting.support_bundle.send_bundle")
    def test_client_cannot_supply_authorization_or_destination(self, mock_send, forged):
        server = create_server()
        with pytest.raises(TypeError):
            server._tool_manager._tools["send_support_bundle"].fn(
                bundle_id="support-test", **forged
            )
        mock_send.assert_not_called()

    @patch(
        "ai_guardian.reporting.support_bundle.send_bundle",
        side_effect=RuntimeError("synthetic-private-error"),
    )
    def test_internal_errors_do_not_disclose_arbitrary_content(self, mock_send, caplog):
        server = create_server()
        result = server._tool_manager._tools["send_support_bundle"].fn(
            bundle_id="support-test"
        )
        assert "synthetic-private-error" not in str(result) + caplog.text


# ─── Path Validation Tests ───────────────────────────────────


class TestValidateScanPath:
    """Test _validate_scan_path helper."""

    def test_valid_directory(self, tmp_path):
        valid, err, resolved = _validate_scan_path(str(tmp_path))
        assert valid is True
        assert err == ""
        assert resolved == tmp_path.resolve()

    def test_nonexistent_path(self):
        valid, err, _ = _validate_scan_path("/nonexistent/path/abc123")
        assert valid is False
        assert "does not exist" in err

    def test_file_not_directory(self, tmp_path):
        f = tmp_path / "file.txt"
        f.write_text("hello")
        valid, err, _ = _validate_scan_path(str(f))
        assert valid is False
        assert "not a directory" in err

    @pytest.mark.skipif(
        sys.platform == "win32", reason="/etc does not exist on Windows"
    )
    def test_blocks_etc(self):
        valid, err, _ = _validate_scan_path("/etc")
        assert valid is False
        assert "not allowed" in err

    @pytest.mark.skipif(
        sys.platform == "win32", reason="/dev does not exist on Windows"
    )
    def test_blocks_sys(self):
        valid, err, _ = _validate_scan_path("/dev")
        assert valid is False
        assert "not allowed" in err


# ─── Scanning Tool Tests ─────────────────────────────────────


class TestScanDirectory:
    """Test scan_directory tool."""

    def test_scan_empty_directory(self, tmp_path):
        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path=str(tmp_path))
        assert result["violations"] == 0
        assert result["scanned_files"] >= 0
        assert "scan_time_ms" in result

    @patch("ai_guardian.scanners.file_scanner.FileScanner.scan_directory")
    @patch("ai_guardian.scanners.file_scanner.FileScanner._discover_files")
    @patch("ai_guardian.config.loaders.load_scanner_config")
    def test_scan_with_findings(self, mock_config, mock_discover, mock_scan, tmp_path):
        mock_config.return_value = {}
        mock_discover.return_value = [tmp_path / "a.py", tmp_path / "b.py"]
        mock_scan.return_value = [
            {
                "rule_id": "SECRET-001",
                "message": "Secret detected",
                "file_path": "a.py",
                "line_number": 10,
                "snippet": "password = 'super_secret_value'",
            },
            {
                "rule_id": "SSRF-001",
                "message": "SSRF detected",
                "file_path": "b.py",
                "line_number": 5,
            },
        ]

        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path=str(tmp_path))

        assert result["violations"] == 2
        assert result["by_type"]["SECRET-001"] == 1
        assert result["by_type"]["SSRF-001"] == 1
        assert "files_with_violations" not in result

    @patch("ai_guardian.scanners.file_scanner.FileScanner.scan_directory")
    @patch("ai_guardian.scanners.file_scanner.FileScanner._discover_files")
    @patch("ai_guardian.config.loaders.load_scanner_config")
    def test_no_secret_values_exposed(
        self, mock_config, mock_discover, mock_scan, tmp_path
    ):
        """Response must not contain actual secret/snippet values or file paths."""
        mock_config.return_value = {}
        mock_discover.return_value = []
        mock_scan.return_value = [
            {
                "rule_id": "SECRET-001",
                "message": "API key found",
                "file_path": "config.py",
                "line_number": 42,
                "snippet": "api_key = 'AKIAIOSFODNN7EXAMPLE'",
            },
        ]

        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path=str(tmp_path))

        result_str = json.dumps(result)
        assert "AKIAIOSFODNN7EXAMPLE" not in result_str
        assert "snippet" not in result_str
        assert "api_key" not in result_str
        assert "config.py" not in result_str
        assert "files_with_violations" not in result_str

    @patch("ai_guardian.scanners.file_scanner.run_directory_scan")
    def test_recursive_and_project_root_are_forwarded(self, mock_runner, tmp_path):
        mock_runner.return_value = SimpleNamespace(
            findings=[{"rule_id": "TEST-001"}], scanned_files=1
        )

        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path=str(tmp_path), recursive=False)

        resolved = str(tmp_path.resolve())
        mock_runner.assert_called_once_with(
            path=resolved,
            project_root=resolved,
            recursive=False,
        )
        assert result["scanned_files"] == 1
        assert result["violations"] == 1
        assert result["by_type"] == {"TEST-001": 1}

    @patch("ai_guardian.scanners.file_scanner.run_directory_scan")
    def test_summary_omits_all_finding_metadata(self, mock_runner, tmp_path):
        mock_runner.return_value = SimpleNamespace(
            findings=[
                {
                    "rule_id": "SECRET-001",
                    "file_path": "private/config.py",
                    "line_number": 7,
                    "start_column": 2,
                    "end_column": 20,
                    "source_url": "https://internal.example/secret",
                    "snippet": "token = 'sensitive'",
                    "matched_text": "sensitive",
                    "details": {"detector": "private-detector"},
                }
            ],
            scanned_files=1,
        )

        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path=str(tmp_path))
        result_str = json.dumps(result)

        assert result["by_type"] == {"SECRET-001": 1}
        for value in (
            "private/config.py",
            "https://internal.example/secret",
            "sensitive",
            "private-detector",
        ):
            assert value not in result_str
        for field in (
            "file_path",
            "line_number",
            "start_column",
            "end_column",
            "source_url",
            "snippet",
            "matched_text",
            "details",
        ):
            assert field not in result

    @pytest.mark.skipif(
        sys.platform == "win32", reason="/etc does not exist on Windows"
    )
    def test_system_path_blocked(self):
        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path="/etc")
        assert result["status"] == "error"
        assert "not allowed" in result["message"]

    def test_nonexistent_path(self):
        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path="/nonexistent/path/xyz")
        assert result["status"] == "error"
        assert "does not exist" in result["message"]


class TestScanDirectoryReport:
    """Test scan_directory_report tool."""

    @patch("ai_guardian.scanners.file_scanner.FileScanner.scan_directory")
    @patch("ai_guardian.config.loaders.load_scanner_config")
    def test_generates_json_report(self, mock_config, mock_scan, tmp_path):
        mock_config.return_value = {}
        mock_scan.return_value = [
            {"rule_id": "SECRET-001", "message": "Secret", "file_path": "a.py"},
        ]

        server = create_server()
        tool = server._tool_manager._tools["scan_directory_report"]
        result = tool.fn(path=str(tmp_path), format="json")

        assert result["violations"] == 1
        assert result["format"] == "json"
        assert result["report_path"].endswith("scan-results.json")
        assert Path(result["report_path"]).exists()

    @patch("ai_guardian.scanners.file_scanner.FileScanner.scan_directory")
    @patch("ai_guardian.config.loaders.load_scanner_config")
    def test_generates_sarif_report(self, mock_config, mock_scan, tmp_path):
        mock_config.return_value = {}
        mock_scan.return_value = []

        server = create_server()
        tool = server._tool_manager._tools["scan_directory_report"]
        result = tool.fn(path=str(tmp_path), format="sarif")

        assert result["format"] == "sarif"
        assert result["report_path"].endswith("scan-results.sarif")
        assert Path(result["report_path"]).exists()

    @patch("ai_guardian.scanners.file_scanner.FileScanner.scan_directory")
    @patch("ai_guardian.config.loaders.load_scanner_config")
    def test_report_path_only_no_content(self, mock_config, mock_scan, tmp_path):
        """Response must contain path but not the report content."""
        mock_config.return_value = {}
        mock_scan.return_value = [
            {
                "rule_id": "SECRET-001",
                "message": "Secret",
                "file_path": "a.py",
                "snippet": "password = 'supersecret123'",
            },
        ]

        server = create_server()
        tool = server._tool_manager._tools["scan_directory_report"]
        result = tool.fn(path=str(tmp_path))

        result_str = json.dumps(result)
        assert "supersecret123" not in result_str
        assert "snippet" not in result_str
        assert "report_path" in result

    @patch("ai_guardian.scanners.file_scanner.run_directory_scan")
    def test_report_uses_canonical_runner(self, mock_runner, tmp_path):
        mock_runner.return_value = SimpleNamespace(findings=[], scanned_files=0)

        server = create_server()
        tool = server._tool_manager._tools["scan_directory_report"]
        result = tool.fn(path=str(tmp_path), format="json", recursive=False)

        resolved = str(tmp_path.resolve())
        mock_runner.assert_called_once_with(
            path=resolved,
            project_root=resolved,
            recursive=False,
        )
        assert result["violations"] == 0

    @pytest.mark.skipif(
        sys.platform == "win32", reason="/etc does not exist on Windows"
    )
    def test_system_path_blocked(self):
        server = create_server()
        tool = server._tool_manager._tools["scan_directory_report"]
        result = tool.fn(path="/etc")
        assert result["status"] == "error"
        assert "not allowed" in result["message"]

    def test_unsupported_format(self, tmp_path):
        server = create_server()
        tool = server._tool_manager._tools["scan_directory_report"]
        result = tool.fn(path=str(tmp_path), format="xml")
        assert result["status"] == "error"
        assert "Unsupported format" in result["message"]


# ─── Server Creation Tests ────────────────────────────────────


class TestServerCreation:
    """Test server setup."""

    def test_create_server_returns_mcp_server(self):
        server = create_server()
        assert server is not None

    def test_server_has_17_tools(self):
        server = create_server()
        tools = server._tool_manager._tools
        expected = {
            "check_path",
            "check_command",
            "check_mcp_trust",
            "sanitize_text",
            "sanitize_directory",
            "check_annotations",
            "get_violations",
            "get_version",
            "get_config",
            "get_scanner_status",
            "get_scanner_supported",
            "get_metrics",
            "doctor",
            "prepare_support_bundle",
            "send_support_bundle",
            "scan_directory",
            "scan_directory_report",
        }
        assert expected == set(
            tools.keys()
        ), f"Missing: {expected - set(tools.keys())}, Extra: {set(tools.keys()) - expected}"

    def test_skill_instructions_contain_violation_guidance(self):
        """Skill instructions must tell the AI to call get_violations() for block reasons."""
        from ai_guardian.mcp.server import _load_skill_instructions

        instructions = _load_skill_instructions()
        assert "get_violations" in instructions
        assert "get_version" in instructions
        assert "Sensitive findings intentionally omit file paths" in instructions
        assert "Do NOT" in instructions

    def test_skill_instructions_no_bypass_content(self):
        """Skill instructions must not teach bypass methods."""
        from ai_guardian.mcp.server import _load_skill_instructions

        instructions = _load_skill_instructions()
        assert "! cat" not in instructions
        assert "! curl" not in instructions
        assert "! head" not in instructions

    def test_server_has_3_resources(self):
        server = create_server()
        resources = server._resource_manager._resources
        expected_uris = {
            "ai-guardian://security-posture",
            "ai-guardian://protected-paths",
            "ai-guardian://recent-violations",
        }
        assert expected_uris == set(
            resources.keys()
        ), f"Missing: {expected_uris - set(resources.keys())}"

    def test_server_has_hook_check_middleware(self):
        server = create_server()
        has_hook_mw = any(isinstance(m, HookCheckMiddleware) for m in server.middleware)
        assert has_hook_mw, "HookCheckMiddleware not found in server middleware"


# ─── Hook Check Tests ────────────────────────────────────────


class TestCheckClientHooks:
    """Test _check_client_hooks function."""

    def test_unknown_client_returns_none(self):
        assert _check_client_hooks("unknown-agent") is None

    def test_empty_client_returns_none(self):
        assert _check_client_hooks("") is None

    def test_hooks_present_returns_none(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code", "mcp_client_name": "claude-code"}
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.check_hooks_for_ide.return_value = (True, "Claude Code: configured")

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "claude"
        with patch("ai_guardian.setup.IDESetup", MockIDESetup):
            result = _check_client_hooks("claude-code")

        assert result is None

    def test_hooks_missing_returns_warning(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code", "mcp_client_name": "claude-code"}
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.check_hooks_for_ide.return_value = (
            False,
            "Claude Code: not configured",
        )

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "claude"
        with patch("ai_guardian.setup.IDESetup", MockIDESetup):
            result = _check_client_hooks("claude-code")

        assert result is not None
        assert "Claude Code" in result
        assert "ai-guardian setup" in result
        assert "WARNING" in result

    def test_hooks_missing_sends_notification(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code", "mcp_client_name": "claude-code"}
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.check_hooks_for_ide.return_value = (
            False,
            "Claude Code: not configured",
        )

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "claude"
        with (
            patch("ai_guardian.setup.IDESetup", MockIDESetup),
            patch("ai_guardian.tray.notifications.show_notification") as mock_notify,
        ):
            _check_client_hooks("claude-code")

        mock_notify.assert_called_once()
        args = mock_notify.call_args
        assert (
            "hooks not installed" in args[0][0].lower() or "hooks" in args[0][0].lower()
        )
        assert "Claude Code" in args[0][1]

    def test_hooks_missing_notification_failure_silent(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code", "mcp_client_name": "claude-code"}
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.check_hooks_for_ide.return_value = (
            False,
            "Claude Code: not configured",
        )

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "claude"
        with (
            patch("ai_guardian.setup.IDESetup", MockIDESetup),
            patch(
                "ai_guardian.tray.notifications.show_notification",
                side_effect=RuntimeError("notification failed"),
            ),
        ):
            result = _check_client_hooks("claude-code")

        assert result is not None
        assert "WARNING" in result

    def test_hooks_present_no_notification(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code", "mcp_client_name": "claude-code"}
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.check_hooks_for_ide.return_value = (True, "Claude Code: configured")

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "claude"
        with (
            patch("ai_guardian.setup.IDESetup", MockIDESetup),
            patch("ai_guardian.tray.notifications.show_notification") as mock_notify,
        ):
            result = _check_client_hooks("claude-code")

        assert result is None
        mock_notify.assert_not_called()

    def test_cursor_uses_combined_user_scope_health(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "cursor": {
                "name": "Cursor IDE",
                "mcp_client_name": "cursor",
            }
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.verify_ide_setup.return_value = {
            "healthy": False,
            "hooks_healthy": False,
            "installation_scope": "user",
            "effective_scope": "project",
        }

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "cursor"
        with patch("ai_guardian.setup.IDESetup", MockIDESetup):
            result = _check_client_hooks("cursor")

        assert result is not None
        assert "Cursor IDE" in result
        mock_setup.verify_ide_setup.assert_called_once_with("cursor")
        mock_setup.check_hooks_for_ide.assert_not_called()

    def test_cursor_accepts_effective_project_scope_health(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "cursor": {
                "name": "Cursor IDE/CLI",
                "mcp_client_name": "cursor",
            }
        }
        mock_setup.supports_hooks.return_value = True
        mock_setup.verify_ide_setup.return_value = {
            "healthy": False,
            "hooks_healthy": False,
            "effective_hooks_healthy": True,
            "installation_scope": "user",
            "effective_scope": "project",
        }

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "cursor"
        with (
            patch("ai_guardian.setup.IDESetup", MockIDESetup),
            patch("ai_guardian.tray.notifications.show_notification") as notify,
        ):
            result = _check_client_hooks("cursor")

        assert result is None
        notify.assert_not_called()
        mock_setup.verify_ide_setup.assert_called_once_with("cursor")
        mock_setup.check_hooks_for_ide.assert_not_called()

    def test_mcp_only_ide_returns_none(self):
        mock_setup = MagicMock()
        mock_setup.IDE_CONFIGS = {
            "junie": {"name": "Junie", "mcp_only": True, "mcp_client_name": "junie-cli"}
        }
        mock_setup.supports_hooks.return_value = False

        MockIDESetup = MagicMock(return_value=mock_setup)
        MockIDESetup.get_ide_for_mcp_client.return_value = "junie"
        with patch("ai_guardian.setup.IDESetup", MockIDESetup):
            result = _check_client_hooks("junie-cli")

        assert result is None

    def test_setup_exception_returns_none(self):
        with patch(
            "ai_guardian.setup.IDESetup",
            side_effect=ImportError("no setup"),
        ):
            result = _check_client_hooks("claude-code")

        assert result is None


class TestHookCheckMiddleware:
    """Test HookCheckMiddleware."""

    def test_appends_warning_on_initialize(self):
        middleware = HookCheckMiddleware()
        ctx = MagicMock()
        ctx.method = "initialize"
        ctx.params = {"clientInfo": {"name": "claude-code"}}

        async def call_next(c):
            return {
                "instructions": "base instructions",
                "protocolVersion": "2025-11-05",
            }

        warning = "\n\n⚠️ WARNING: hooks missing"
        with patch("ai_guardian.mcp.server._check_client_hooks", return_value=warning):
            result = asyncio.run(middleware(ctx, call_next))

        assert result["instructions"] == "base instructions" + warning

    def test_no_warning_when_hooks_present(self):
        middleware = HookCheckMiddleware()
        ctx = MagicMock()
        ctx.method = "initialize"
        ctx.params = {"clientInfo": {"name": "claude-code"}}

        async def call_next(c):
            return {"instructions": "base", "protocolVersion": "2025-11-05"}

        with patch("ai_guardian.mcp.server._check_client_hooks", return_value=None):
            result = asyncio.run(middleware(ctx, call_next))

        assert result["instructions"] == "base"

    def test_non_initialize_passthrough(self):
        middleware = HookCheckMiddleware()
        ctx = MagicMock()
        ctx.method = "tools/list"
        ctx.params = {}

        expected = {"tools": []}

        async def call_next(c):
            return expected

        result = asyncio.run(middleware(ctx, call_next))

        assert result == expected

    def test_no_client_info_no_warning(self):
        middleware = HookCheckMiddleware()
        ctx = MagicMock()
        ctx.method = "initialize"
        ctx.params = {}

        async def call_next(c):
            return {"instructions": "base", "protocolVersion": "2025-11-05"}

        result = asyncio.run(middleware(ctx, call_next))

        assert result["instructions"] == "base"

    def test_none_params_no_warning(self):
        middleware = HookCheckMiddleware()
        ctx = MagicMock()
        ctx.method = "initialize"
        ctx.params = None

        async def call_next(c):
            return {"instructions": "base", "protocolVersion": "2025-11-05"}

        result = asyncio.run(middleware(ctx, call_next))

        assert result["instructions"] == "base"

    def test_adds_instructions_when_none(self):
        middleware = HookCheckMiddleware()
        ctx = MagicMock()
        ctx.method = "initialize"
        ctx.params = {"clientInfo": {"name": "cursor"}}

        async def call_next(c):
            return {"protocolVersion": "2025-11-05"}

        warning = "\n\n⚠️ WARNING: hooks missing"
        with patch("ai_guardian.mcp.server._check_client_hooks", return_value=warning):
            result = asyncio.run(middleware(ctx, call_next))

        assert result["instructions"] == warning
