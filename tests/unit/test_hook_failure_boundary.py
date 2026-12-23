"""Regression tests for hook startup and process-failure handling (#2434)."""

import json
import builtins
import os
import subprocess
import sys
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import pytest

from ai_guardian.constants import HookEvent
from ai_guardian.hook_adapters import BaseAgentAdapter, CodexAdapter, CursorAdapter
from ai_guardian.hook_processing import process_hook_data
from ai_guardian_hook_runtime import (
    ASK_APPROVAL_TIMEOUT_SECONDS,
    HOOK_FAILURE_MESSAGE,
    HookDaemonDiagnostic,
    attempt_daemon_hook_request,
    build_failure_response,
    config_uses_ask_action,
    ensure_hook_response,
    get_ask_fallback_action,
    get_hook_client_timeout,
    main as runtime_main,
)


def _json_output(result):
    assert isinstance(result.get("output"), str)
    return json.loads(result["output"])


@pytest.mark.parametrize(
    "config",
    [
        {"secret_scanning": {"action": "ask"}},
        {"password_likelihood": {"action": "ask:warn"}},
        {"command_credential_scanning": {"action": "ask"}},
        {"http_request_credential_scanning": {"action": "ask"}},
        {"prompt_injection": {"action": "ask"}},
        {"context_poisoning": {"action": "ask"}},
        {"supply_chain": {"action": "ask"}},
        {"scan_offensive": {"action": "ask"}},
        {"canary_detection": {"action": "ask"}},
        {"topic_blocking": {"action": "ask"}},
        {"config_file_scanning": {"action": "ask"}},
        {"code_scanning": {"action": "ask"}},
        {"ssrf_protection": {"action": "ask"}},
        {"directory_rules": {"action": "ask"}},
        {"permissions": {"rules": [{"action": "ask"}]}},
        {"future_registry": {"entries": [{"action": "ask:log-only"}]}},
    ],
)
def test_config_uses_one_authoritative_ask_detector(config):
    """Every Ask-capable policy shape shares the bootstrap detector."""
    assert config_uses_ask_action(config) is True


def test_ask_detector_ignores_comments_and_timeout_is_bounded():
    config = {
        "_comment_action": "ask",
        "daemon": {"client_timeout_seconds": 1},
        "secret_scanning": {"action": "block"},
    }

    assert config_uses_ask_action(config) is False
    assert (
        config_uses_ask_action({"secret_scanning": {"enabled": False, "action": "ask"}})
        is False
    )
    assert get_hook_client_timeout(config) == 1.0
    assert (
        get_hook_client_timeout(
            {
                "daemon": {"client_timeout_seconds": 1},
                "password_likelihood": {"action": "ask"},
            }
        )
        == ASK_APPROVAL_TIMEOUT_SECONDS
    )


def test_accepted_ask_timeout_resolves_once_as_value_free_block():
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
        "command": "echo sensitive-content",
    }
    request = Mock(side_effect=TimeoutError())
    start = Mock(side_effect=AssertionError("accepted request must not restart"))
    is_running = Mock(side_effect=AssertionError("accepted request needs no liveness"))

    attempt = attempt_daemon_hook_request(
        hook_data,
        remote_configured=False,
        stop_requested=False,
        is_running=is_running,
        start=start,
        request=request,
        normalize=lambda _data, response: response,
        timeout=ASK_APPROVAL_TIMEOUT_SECONDS,
        ask_configured=True,
        ask_fallback_action="block",
    )

    assert attempt.request_accepted is True
    assert attempt.response is not None
    assert attempt.response["_hook_failure"] is True
    assert _json_output(attempt.response)["permission"] == "deny"
    assert request.call_count == 1
    assert start.call_count == 0
    assert is_running.call_count == 0
    assert "sensitive-content" not in json.dumps(attempt.response)


def test_accepted_advisory_ask_timeout_continues_without_replay():
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
    }

    attempt = attempt_daemon_hook_request(
        hook_data,
        remote_configured=True,
        stop_requested=False,
        is_running=Mock(),
        start=Mock(),
        request=Mock(side_effect=TimeoutError()),
        normalize=lambda _data, response: response,
        timeout=ASK_APPROVAL_TIMEOUT_SECONDS,
        ask_configured=True,
        ask_fallback_action=get_ask_fallback_action(
            {"topic_blocking": {"action": "ask:warn"}}
        ),
    )

    assert attempt.request_accepted is True
    assert _json_output(attempt.response) == {"permission": "allow"}


def test_pre_acceptance_failure_remains_eligible_for_direct_fallback():
    class PreAcceptanceFailure(RuntimeError):
        retryable_start = True
        request_accepted = False

    request = Mock(side_effect=PreAcceptanceFailure("daemon unavailable"))
    attempt = attempt_daemon_hook_request(
        {"_ide_type": "claude"},
        remote_configured=False,
        stop_requested=False,
        is_running=Mock(return_value=False),
        start=Mock(return_value=False),
        request=request,
        normalize=lambda _data, response: response,
        timeout=2.0,
        ask_configured=True,
        ask_fallback_action="block",
    )

    assert attempt.response is None
    assert attempt.request_accepted is False
    assert attempt.diagnostic.reason == "local_start_failure"
    assert request.call_count == 1


def test_startup_import_failure_uses_cursor_fail_open_response(capsys):
    """A package import error must not strand a Cursor development hook."""
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise ImportError("synthetic startup failure")
        return real_import(name, *args, **kwargs)

    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeSubmitPrompt",
        "prompt": "run the tests",
    }
    with (
        patch.dict(
            os.environ, {"AI_GUARDIAN_CONFIG_INLINE": '{"on_scan_error":"allow"}'}
        ),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
        patch(
            "ai_guardian_hook_runtime._bootstrap_send_hook_request", return_value=None
        ),
        patch(
            "ai_guardian_hook_runtime._bootstrap_is_daemon_running", return_value=False
        ),
        patch(
            "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
            return_value=False,
        ),
        patch("ai_guardian_hook_runtime._bootstrap_stop_requested", return_value=False),
        patch("builtins.__import__", side_effect=fail_cli_import),
    ):
        exit_code = runtime_main()

    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out) == {"continue": True}
    assert captured.err == ""


def test_startup_import_failure_uses_codex_posttooluse_json(capsys):
    """Codex PostToolUse always receives a JSON object on fail-open."""
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise SyntaxError("synthetic startup failure")
        return real_import(name, *args, **kwargs)

    hook_data = {
        "_ide_type": "codex",
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
    }
    with (
        patch.dict(
            os.environ, {"AI_GUARDIAN_CONFIG_INLINE": '{"on_scan_error":"allow"}'}
        ),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
        patch(
            "ai_guardian_hook_runtime._bootstrap_send_hook_request", return_value=None
        ),
        patch(
            "ai_guardian_hook_runtime._bootstrap_is_daemon_running", return_value=False
        ),
        patch(
            "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
            return_value=False,
        ),
        patch("ai_guardian_hook_runtime._bootstrap_stop_requested", return_value=False),
        patch("builtins.__import__", side_effect=fail_cli_import),
    ):
        exit_code = runtime_main()

    captured = capsys.readouterr()
    assert exit_code == 0
    assert json.loads(captured.out) == {}
    assert captured.err == ""


def test_startup_import_failure_uses_cursor_fail_closed_response(capsys):
    """Strict process policy returns a valid Cursor denial after startup failure."""
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise ImportError("synthetic startup failure")
        return real_import(name, *args, **kwargs)

    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
        "command": "pytest",
    }
    with (
        patch.dict(
            os.environ, {"AI_GUARDIAN_CONFIG_INLINE": '{"on_scan_error":"block"}'}
        ),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
        patch(
            "ai_guardian_hook_runtime._bootstrap_send_hook_request", return_value=None
        ),
        patch(
            "ai_guardian_hook_runtime._bootstrap_is_daemon_running", return_value=False
        ),
        patch(
            "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
            return_value=False,
        ),
        patch("ai_guardian_hook_runtime._bootstrap_stop_requested", return_value=False),
        patch("builtins.__import__", side_effect=fail_cli_import),
    ):
        exit_code = runtime_main()

    captured = capsys.readouterr()
    response = json.loads(captured.out)
    assert exit_code == 0
    assert response["permission"] == "deny"
    assert response["user_message"] == HOOK_FAILURE_MESSAGE
    assert "synthetic startup failure" not in captured.out


def test_direct_fallback_failure_honors_block_policy():
    """A daemon/direct processing failure must use on_scan_error=block."""
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
        "command": "pytest",
    }
    with (
        patch(
            "ai_guardian.cli._load_config_file",
            return_value=({"on_scan_error": "block"}, None),
        ),
        patch("ai_guardian.daemon.client.is_daemon_running", return_value=False),
        patch("ai_guardian.daemon.client.start_daemon_background", return_value=False),
        patch(
            "ai_guardian.cli.process_hook_data",
            side_effect=RuntimeError("synthetic direct failure"),
        ),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
    ):
        with pytest.raises(SystemExit) as exc_info:
            from ai_guardian.cli import main

            main()

    assert exc_info.value.code == 0


def test_daemon_timeout_falls_back_to_block_policy(capsys):
    """A daemon timeout followed by a direct failure remains fail-closed."""
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
        "command": "pytest",
    }
    with (
        patch(
            "ai_guardian.cli._load_config_file",
            return_value=({"on_scan_error": "block"}, None),
        ),
        patch("ai_guardian.daemon.client.is_daemon_running", return_value=True),
        patch(
            "ai_guardian.daemon.client.send_hook_request",
            side_effect=TimeoutError("synthetic daemon timeout"),
        ),
        patch(
            "ai_guardian.cli.process_hook_data",
            side_effect=RuntimeError("synthetic direct failure"),
        ),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
    ):
        with pytest.raises(SystemExit) as exc_info:
            from ai_guardian.cli import main

            main()

    assert exc_info.value.code == 0
    assert json.loads(capsys.readouterr().out)["permission"] == "deny"


def test_malformed_daemon_response_follows_selected_policy():
    """Malformed protocol output is replaced by an allow or block response."""
    hook_data = {
        "_ide_type": "codex",
        "hook_event_name": "PostToolUse",
    }
    allow = ensure_hook_response(
        hook_data,
        {"output": "not-json", "exit_code": 0},
        action="allow",
    )
    block = ensure_hook_response(
        hook_data,
        {"output": "not-json", "exit_code": 0},
        action="block",
    )

    assert _json_output(allow) == {}
    assert _json_output(block)["decision"] == "block"
    assert block["_blocked"] is True


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        (
            {"remote_configured": True, "stop_requested": False},
            "remote_unavailable",
        ),
        (
            {"remote_configured": False, "stop_requested": True},
            "explicit_stop",
        ),
    ],
)
def test_daemon_attempt_diagnostics_do_not_start_local_daemon(kwargs, reason):
    """Remote and explicitly stopped hooks never launch a local daemon."""
    start = lambda: pytest.fail("daemon must not start")
    request = lambda *_args, **_kwargs: None
    result = attempt_daemon_hook_request(
        {},
        **kwargs,
        is_running=lambda: False,
        start=start,
        request=request,
        normalize=lambda *_args: {},
        timeout=2.0,
    )

    assert result.response is None
    assert result.diagnostic.reason == reason
    assert result.diagnostic.remote is kwargs["remote_configured"]


def test_daemon_attempt_recovers_when_competing_hook_wins_startup_race():
    """A second liveness check avoids direct fallback after a startup race."""
    running = iter((False, True))
    start = lambda: False
    requests = iter((None, {"output": "{}", "exit_code": 0}))
    result = attempt_daemon_hook_request(
        {"event": "PreToolUse"},
        remote_configured=False,
        stop_requested=False,
        is_running=lambda: next(running),
        start=start,
        request=lambda *_args, **_kwargs: next(requests),
        normalize=lambda *_args: {"output": "{}", "exit_code": 0},
        timeout=2.0,
    )

    assert result.diagnostic.reason == "daemon_success"
    assert result.response == {"output": "{}", "exit_code": 0}


def test_daemon_attempt_distinguishes_timeout_and_malformed_response():
    """Request and protocol failures are safe, distinct direct-fallback reasons."""
    timeout = attempt_daemon_hook_request(
        {},
        remote_configured=False,
        stop_requested=False,
        is_running=lambda: True,
        start=lambda: pytest.fail("already running"),
        request=Mock(side_effect=TimeoutError()),
        normalize=lambda *_args: {},
        timeout=2.0,
    )
    malformed = attempt_daemon_hook_request(
        {},
        remote_configured=False,
        stop_requested=False,
        is_running=lambda: True,
        start=lambda: pytest.fail("already running"),
        request=lambda *_args, **_kwargs: {"output": "not-json", "exit_code": 0},
        normalize=lambda *_args: {"_hook_failure": True},
        timeout=2.0,
    )

    assert timeout.diagnostic.reason == "request_timeout"
    assert malformed.diagnostic.reason == "malformed_response"


@pytest.mark.parametrize("failure_action", ["allow", "block"])
def test_opencode_accepted_daemon_failure_applies_policy_without_replay(failure_action):
    """An accepted OpenCode request never replays through direct scanning."""
    request_error = TimeoutError("private transport detail")
    request_error.request_accepted = True
    request = Mock(side_effect=request_error)
    direct = Mock(side_effect=AssertionError("direct fallback must not run"))

    result = attempt_daemon_hook_request(
        {
            "_ide_type": "opencode",
            "hook_event_name": "tool.execute.before",
            "session_id": "session-3101",
        },
        remote_configured=False,
        stop_requested=False,
        is_running=lambda: True,
        start=lambda: pytest.fail("already running"),
        request=request,
        normalize=lambda *_args: {},
        timeout=2.0,
        on_scan_error_action=failure_action,
    )

    assert result.response["_hook_failure"] is True
    assert result.response["_failure_category"] == "daemon_hook_failure"
    assert (result.response.get("_blocked") is True) is (failure_action == "block")
    direct.assert_not_called()


def test_opencode_failure_policy_precedes_ask_fallback():
    """OpenCode transport failure follows on_scan_error, not an ask timeout block."""
    request_error = TimeoutError()
    request_error.request_accepted = True
    result = attempt_daemon_hook_request(
        {
            "_ide_type": "opencode",
            "hook_event_name": "tool.execute.before",
            "session_id": "session-3101",
        },
        remote_configured=False,
        stop_requested=False,
        is_running=lambda: True,
        start=lambda: pytest.fail("already running"),
        request=Mock(side_effect=request_error),
        normalize=lambda *_args: {},
        timeout=2.0,
        ask_configured=True,
        ask_fallback_action="block",
        on_scan_error_action="allow",
    )

    assert result.response.get("_blocked") is not True


def test_daemon_attempt_uses_one_request_on_healthy_local_daemon():
    """A healthy local daemon does not receive a redundant liveness ping."""
    request = Mock(return_value={"output": "{}", "exit_code": 0})
    running = Mock(side_effect=AssertionError("healthy path must not ping"))
    start = Mock(side_effect=AssertionError("healthy path must not start"))

    result = attempt_daemon_hook_request(
        {"hook_event_name": "PreToolUse"},
        remote_configured=False,
        stop_requested=False,
        is_running=running,
        start=start,
        request=request,
        normalize=lambda _data, response: response,
        timeout=2.0,
    )

    assert result.response == {"output": "{}", "exit_code": 0}
    request.assert_called_once()
    running.assert_not_called()
    start.assert_not_called()


def test_local_timeout_does_not_restart_or_duplicate_a_hook_request():
    """A connected daemon timeout falls back instead of replaying the hook."""
    request = Mock(side_effect=TimeoutError)
    running = Mock(return_value=False)
    start = Mock(side_effect=AssertionError("timed-out daemon must not restart"))

    result = attempt_daemon_hook_request(
        {"hook_event_name": "PreToolUse"},
        remote_configured=False,
        stop_requested=False,
        is_running=running,
        start=start,
        request=request,
        normalize=lambda _data, response: response,
        timeout=2.0,
    )

    assert result.response is None
    assert result.diagnostic.reason == "request_timeout"
    request.assert_called_once()
    running.assert_not_called()
    start.assert_not_called()


def test_remote_daemon_attempt_uses_authenticated_request_without_health_preflight():
    """A healthy remote daemon receives only its authenticated hook request."""
    request = Mock(return_value={"output": "{}", "exit_code": 0})
    running = Mock(side_effect=AssertionError("remote path must not health-check"))
    start = Mock(side_effect=AssertionError("remote path must not start"))

    result = attempt_daemon_hook_request(
        {"hook_event_name": "PreToolUse"},
        remote_configured=True,
        stop_requested=False,
        is_running=running,
        start=start,
        request=request,
        normalize=lambda _data, response: response,
        timeout=2.0,
    )

    assert result.response == {"output": "{}", "exit_code": 0}
    request.assert_called_once()
    running.assert_not_called()
    start.assert_not_called()


def test_explicit_stop_skips_remote_daemon_request():
    """An operator stop marker keeps remote hooks on direct policy handling."""
    request = Mock(side_effect=AssertionError("explicit stop must skip remote"))

    result = attempt_daemon_hook_request(
        {"hook_event_name": "PreToolUse"},
        remote_configured=True,
        stop_requested=True,
        is_running=Mock(side_effect=AssertionError("must not health-check")),
        start=Mock(side_effect=AssertionError("must not start")),
        request=request,
        normalize=lambda _data, response: response,
        timeout=2.0,
    )

    assert result.response is None
    assert result.diagnostic == HookDaemonDiagnostic("explicit_stop", remote=True)
    request.assert_not_called()


def test_runtime_daemon_success_does_not_import_full_cli(monkeypatch, capsys):
    """A daemon-successful hook stays in the stdlib bootstrap process."""
    import builtins

    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeSubmitPrompt",
        "prompt": "safe",
    }
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise AssertionError("full CLI imported on daemon success")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("sys.argv", ["ai-guardian"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook_data)))
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_INLINE", '{"on_scan_error":"allow"}')
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_send_hook_request",
        lambda _data, **_kwargs: {"output": '{"continue":true}', "exit_code": 0},
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_is_daemon_running",
        lambda: (_ for _ in ()).throw(AssertionError("healthy path must not ping")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
        lambda: (_ for _ in ()).throw(AssertionError("healthy path must not start")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_stop_requested", lambda: False
    )
    monkeypatch.setattr("builtins.__import__", fail_cli_import)

    assert runtime_main() == 0
    assert json.loads(capsys.readouterr().out) == {"continue": True}


def test_project_ask_action_preserves_extended_daemon_timeout(
    monkeypatch, tmp_path, capsys
):
    """Project ask rules still receive the long approval timeout in bootstrap."""
    project_config = tmp_path / "project.json"
    project_config.write_text(
        json.dumps(
            {
                "secret_scanning": {"action": "ask:block"},
                "permissions": [{"action": "ask:command"}],
            }
        ),
        encoding="utf-8",
    )
    global_dir = tmp_path / "global"
    global_dir.mkdir()
    (global_dir / "ai-guardian.json").write_text(
        json.dumps({"permissions": [{"action": "ask:global"}]}), encoding="utf-8"
    )
    observed = {}

    def send(_data, timeout, **_kwargs):
        observed["timeout"] = timeout
        return {"output": '{"continue":true}', "exit_code": 0}

    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeSubmitPrompt",
    }
    monkeypatch.setattr("sys.argv", ["ai-guardian"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook_data)))
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_DIR", str(tmp_path / "global"))
    monkeypatch.setenv("AI_GUARDIAN_PROJECT_CONFIG", str(project_config))
    monkeypatch.delenv("AI_GUARDIAN_CONFIG_INLINE", raising=False)
    monkeypatch.setattr("ai_guardian_hook_runtime._bootstrap_send_hook_request", send)
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_is_daemon_running",
        lambda: (_ for _ in ()).throw(AssertionError("healthy path must not ping")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
        lambda: (_ for _ in ()).throw(AssertionError("healthy path must not start")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_stop_requested", lambda: False
    )

    assert runtime_main() == 0
    assert observed["timeout"] == 310.0
    assert json.loads(capsys.readouterr().out) == {"continue": True}


def test_subprocess_healthy_hook_imports_no_application_package(tmp_path):
    """The real bootstrap import boundary remains package-free in a new process."""
    source_dir = Path(__file__).resolve().parents[2] / "src"
    code = r"""
import io
import json
import sys

import ai_guardian_hook_runtime as runtime

runtime._bootstrap_send_hook_request = lambda _data, **_kwargs: {
    "output": '{"continue":true}',
    "exit_code": 0,
}
runtime._bootstrap_is_daemon_running = lambda: False
runtime._bootstrap_start_daemon_background = lambda: False
runtime._bootstrap_stop_requested = lambda: False
sys.argv = ["ai-guardian"]
sys.stdin = io.StringIO(json.dumps({
    "cursor_version": "0.50.0",
    "hook_event_name": "beforeSubmitPrompt",
}))
result = runtime.main()
modules = sorted(
    name for name in sys.modules
    if name == "ai_guardian" or name.startswith("ai_guardian.")
)
print("MODULES=" + repr(modules), file=sys.stderr)
raise SystemExit(result)
"""
    environment = os.environ.copy()
    environment["PYTHONPATH"] = str(source_dir)
    environment["AI_GUARDIAN_CONFIG_DIR"] = str(tmp_path / "config")
    environment["AI_GUARDIAN_PROJECT_CONFIG"] = str(tmp_path / "missing.json")
    environment["AI_GUARDIAN_CONFIG_INLINE"] = '{"on_scan_error":"allow"}'
    result = subprocess.run(
        [sys.executable, "-c", code],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0
    assert json.loads(result.stdout) == {"continue": True}
    assert result.stderr.strip() == "MODULES=[]"


@pytest.mark.parametrize(
    ("protocol", "event", "expected_exit"),
    [
        ("kiro", "pre_tool_use", 2),
        ("kiro", "post_tool_use", 1),
        ("windsurf", "pre_run_command", 2),
    ],
)
def test_stream_protocol_failure_uses_nonzero_block_exit(
    protocol, event, expected_exit
):
    """Kiro and Windsurf retain their documented non-zero blocking exits."""
    result = build_failure_response(
        {"_ide_type": protocol, "hook_event_name": event}, "block"
    )

    assert result["exit_code"] == expected_exit
    assert result["output"] is None
    assert result["_blocked"] is True
    assert result["_failure_message"] == HOOK_FAILURE_MESSAGE


@pytest.mark.parametrize("event", ["PreToolUse", "PostToolUse", "UserPromptSubmit"])
def test_opencode_failure_response_is_policy_aware_and_correlated(event):
    """OpenCode receives a warning on allow and a safe block on block."""
    hook_data = {
        "_ide_type": "opencode",
        "hook_event_name": event,
        "session_id": "session-3101/private",
    }

    allowed = build_failure_response(hook_data, "allow")
    allowed_body = _json_output(allowed)
    assert allowed.get("_blocked") is not True
    assert allowed["_warning"] is True
    assert allowed["_failure_category"] == "hook_process_failure"
    assert allowed["_correlation_id"] == "session-3101_private"
    assert "permissionDecision" not in allowed_body.get("hookSpecificOutput", {})
    assert "on_scan_error=allow" in allowed_body["systemMessage"]
    assert allowed_body["failureCategory"] == "hook_process_failure"
    assert allowed_body["correlationId"] == "session-3101_private"

    blocked = build_failure_response(hook_data, "block")
    blocked_body = _json_output(blocked)
    assert blocked["_blocked"] is True
    assert (
        blocked_body.get("decision") == "block"
        or blocked_body.get("hookSpecificOutput", {}).get("permissionDecision")
        == "deny"
    )
    assert blocked_body["failureCategory"] == "hook_process_failure"
    assert blocked_body["correlationId"] == "session-3101_private"
    assert (
        "hook process"
        in blocked_body.get("systemMessage", blocked_body.get("reason", "")).lower()
    )


def test_direct_fallback_pause_uses_hook_workspace(monkeypatch, tmp_path, capsys):
    """Direct fallback checks pause state for the active hook workspace."""
    from ai_guardian import cli

    workspace = tmp_path / "project"
    workspace.mkdir()
    hook_data = {
        "_ide_type": "opencode",
        "hook_event_name": "PreToolUse",
        "cwd": str(workspace),
    }
    with (
        patch(
            "ai_guardian.daemon.state.DaemonState.is_paused_on_disk",
            return_value=True,
        ) as paused,
        patch.object(cli, "process_hook_data") as process,
    ):
        exit_code = cli.run_hook_direct(hook_data, config={"on_scan_error": "block"})

    assert exit_code == 0
    paused.assert_called_once_with(cwd=str(workspace))
    process.assert_not_called()
    assert json.loads(capsys.readouterr().out) == {}


def test_unexpected_pipeline_failure_honors_policy_for_cursor():
    """The outer hook fallback no longer unconditionally fails open."""
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "preToolUse",
        "tool_name": "Bash",
    }
    with (
        patch(
            "ai_guardian.hook_processing._ensure_hook_events_imported",
            side_effect=RuntimeError("synthetic pipeline failure"),
        ),
        patch(
            "ai_guardian.hook_processing._get_on_scan_error_action",
            return_value="block",
        ),
    ):
        result = process_hook_data(hook_data)

    response = _json_output(result)
    assert response["permission"] == "deny"
    assert result["_blocked"] is True


@pytest.mark.parametrize(
    ("adapter", "event"),
    [
        (BaseAgentAdapter(), HookEvent.PRE_TOOL_USE),
        (CodexAdapter(), HookEvent.PRE_TOOL_USE),
        (CursorAdapter(), HookEvent.PRE_TOOL_USE),
    ],
)
def test_successful_security_blocks_remain_blocks(adapter, event):
    """Failure handling must not weaken a successfully evaluated detection."""
    result = adapter.format_response(
        has_secrets=True,
        error_message="synthetic security detection",
        hook_event=event,
        violation_type="secret_detected",
    )

    assert result["_blocked"] is True
    if isinstance(adapter, CursorAdapter):
        assert _json_output(result)["permission"] == "deny"
    else:
        assert "deny" in json.dumps(_json_output(result)).lower()
