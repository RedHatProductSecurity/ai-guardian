"""UX contracts for hook startup and process failures (#2434)."""

import json
import logging
import sys
from io import StringIO
from unittest.mock import Mock, patch

import pytest

from ai_guardian_hook_runtime import main as runtime_main


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX launcher symlink boundary")
def test_hook_auto_start_uses_active_interpreter_for_foreign_launcher(
    monkeypatch, tmp_path
):
    """USER EXPERIENCE: A foreign launcher cannot change hook daemon installations."""
    import ai_guardian_hook_client as client

    scripts = tmp_path / "venv" / "bin"
    scripts.mkdir(parents=True)
    outside = tmp_path / "other" / "ai-guardian"
    outside.parent.mkdir()
    outside.write_text("#!/bin/sh\n", encoding="utf-8")
    outside.chmod(0o700)
    (scripts / "ai-guardian").symlink_to(outside)
    runtime = str(scripts / "python")
    socket_path = tmp_path / "daemon.sock"
    socket_path.touch()
    launched = Mock()
    monkeypatch.setattr(client.sys, "executable", runtime)
    monkeypatch.setattr(client.platform, "system", lambda: "Linux")
    monkeypatch.setattr(client.sysconfig, "get_path", lambda _name: str(scripts))
    monkeypatch.setattr(client, "_remote_url_configured", lambda: False)
    monkeypatch.setattr(client, "_stop_marker", lambda: tmp_path / "daemon.stop")
    monkeypatch.setattr(client, "_startup_gate", lambda: tmp_path / "daemon.starting")
    monkeypatch.setattr(client, "_socket_path", lambda: socket_path)
    monkeypatch.setattr(client, "is_daemon_running", Mock(side_effect=[False, True]))
    monkeypatch.setattr(client.time, "sleep", lambda _seconds: None)
    monkeypatch.setattr(client.subprocess, "Popen", launched)

    assert client.start_daemon_background() is True
    assert launched.call_args.args[0] == [
        runtime,
        "-m",
        "ai_guardian",
        "daemon",
        "start",
    ]


def test_startup_failure_fail_open_is_a_cursor_noop(capsys):
    """
    USER EXPERIENCE: Temporary hook import failure in development -> allow.

    Expected User Experience:
    - Cursor receives a valid allow response on stdout.
    - The operation is not blocked solely because AI Guardian could not start.
    - Startup exception details are not copied into the host protocol.
    """
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeSubmitPrompt",
    }
    real_import = __import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise ImportError("temporary source error")
        return real_import(name, *args, **kwargs)

    with (
        patch.dict(
            "os.environ", {"AI_GUARDIAN_CONFIG_INLINE": '{"on_scan_error":"allow"}'}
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
    assert "temporary source error" not in captured.out


def test_startup_failure_fail_closed_is_a_cursor_deny(capsys):
    """
    USER EXPERIENCE: Strict hook process policy -> Cursor denial.

    Expected User Experience:
    - Cursor receives valid JSON with permission=deny.
    - The host operation is blocked without exposing a traceback or source text.
    """
    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
        "command": "echo sensitive-content",
    }
    real_import = __import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise ImportError("temporary source error")
        return real_import(name, *args, **kwargs)

    with (
        patch.dict(
            "os.environ", {"AI_GUARDIAN_CONFIG_INLINE": '{"on_scan_error":"block"}'}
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
    assert "temporary source error" not in captured.out


def test_accepted_ask_timeout_blocks_without_direct_replay(monkeypatch, capsys):
    """
    USER EXPERIENCE: An accepted daemon Ask request times out -> deny once.

    Expected User Experience:
    - Cursor receives a valid deny response rather than an early allow.
    - The short-lived hook does not import or invoke direct processing.
    - The response contains no request content or approval details.
    """
    import builtins

    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeShellExecution",
    }
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise AssertionError("accepted Ask requests must not replay directly")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr("sys.argv", ["ai-guardian"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook_data)))
    monkeypatch.setenv(
        "AI_GUARDIAN_CONFIG_INLINE",
        '{"on_scan_error":"allow","prompt_injection":{"action":"ask"}}',
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_send_hook_request",
        Mock(side_effect=TimeoutError()),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_is_daemon_running",
        lambda: (_ for _ in ()).throw(AssertionError("no liveness retry")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
        lambda: (_ for _ in ()).throw(AssertionError("no daemon restart")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_stop_requested", lambda: False
    )
    monkeypatch.setattr("builtins.__import__", fail_cli_import)

    assert runtime_main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["permission"] == "deny"
    assert "sensitive-content" not in json.dumps(response)


@pytest.mark.parametrize("action,blocked", [("allow", False), ("block", True)])
def test_opencode_accepted_failure_uses_policy_without_direct_replay(
    monkeypatch, capsys, action, blocked
):
    """USER EXPERIENCE: accepted OpenCode failure is warned or safely refused once."""
    import builtins

    hook_data = {
        "_ide_type": "opencode",
        "hook_event_name": "tool.execute.before",
        "session_id": "session-3101",
    }
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise AssertionError("accepted OpenCode failures must not replay directly")
        return real_import(name, *args, **kwargs)

    error = TimeoutError("private transport detail")
    error.request_accepted = True
    monkeypatch.setattr("sys.argv", ["ai-guardian"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook_data)))
    monkeypatch.setenv(
        "AI_GUARDIAN_CONFIG_INLINE",
        json.dumps({"on_scan_error": action}),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_send_hook_request",
        Mock(side_effect=error),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_is_daemon_running",
        lambda: (_ for _ in ()).throw(AssertionError("no liveness retry")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
        lambda: (_ for _ in ()).throw(AssertionError("no daemon restart")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_stop_requested", lambda: False
    )
    monkeypatch.setattr("builtins.__import__", fail_cli_import)

    assert runtime_main() == 0
    response = json.loads(capsys.readouterr().out)
    assert response["failureCategory"] == "daemon_hook_failure"
    assert response["correlationId"] == "session-3101"
    assert (response.get("decision") == "block") is blocked
    assert "private transport detail" not in json.dumps(response)


def test_cli_preserves_accepted_ask_failure_when_global_policy_allows(
    monkeypatch, capsys
):
    """
    USER EXPERIENCE: Qwen Ask transport failure -> preserve fail-closed result.

    The package CLI must not reapply ``on_scan_error=allow`` to the bootstrap
    response after the daemon request has already been resolved.
    """
    from ai_guardian import cli

    hook_data = {"_ide_type": "qwen", "hook_event_name": "PreToolUse"}
    monkeypatch.setattr("sys.argv", ["ai-guardian"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook_data)))
    monkeypatch.setattr(
        "ai_guardian.cli._load_config_file",
        lambda: (
            {"on_scan_error": "allow", "prompt_injection": {"action": "ask"}},
            None,
        ),
    )
    monkeypatch.setattr(
        "ai_guardian.daemon.client.send_hook_request",
        Mock(side_effect=TimeoutError()),
    )
    monkeypatch.setattr(
        "ai_guardian.daemon.client._remote_url_configured", lambda: False
    )
    monkeypatch.setattr("ai_guardian.cli._is_stop_requested", lambda: False)
    monkeypatch.setattr(
        "ai_guardian.cli.run_hook_direct",
        Mock(side_effect=AssertionError("accepted Ask requests must not replay")),
    )

    with pytest.raises(SystemExit) as caught:
        cli.main()

    assert caught.value.code == 1
    assert capsys.readouterr().out == ""


def test_remote_daemon_failure_uses_direct_hook_without_local_start(capsys, caplog):
    """
    USER EXPERIENCE: Remote daemon outage -> direct processing, no local launch.

    Expected User Experience:
    - A configured remote endpoint is never replaced with a local daemon.
    - The hook still returns the direct processing result.
    - Logs identify the remote outage without exposing endpoint or hook content.
    """
    from ai_guardian import cli

    caplog.set_level(logging.WARNING, logger="ai_guardian.cli")
    hook_data = {"_ide_type": "codex", "hook_event_name": "PostToolUse"}
    direct = {"output": "{}", "exit_code": 0}
    start = Mock(side_effect=AssertionError("remote hooks must not start locally"))
    with (
        patch.dict("os.environ", {"AI_GUARDIAN_DAEMON_URL": "https://daemon.test"}),
        patch("ai_guardian.cli._load_config_file", return_value=({}, None)),
        patch("ai_guardian.daemon.client.send_hook_request", return_value=None),
        patch("ai_guardian.daemon.client.start_daemon_background", start),
        patch("ai_guardian.cli.process_hook_data", return_value=direct),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
    ):
        with patch.object(cli, "_is_stop_requested", return_value=False):
            try:
                cli.main()
            except SystemExit as exc_info:
                assert exc_info.code == 0

    assert json.loads(capsys.readouterr().out) == {}
    start.assert_not_called()
    diagnostic = [
        record.hook_daemon_diagnostic
        for record in caplog.records
        if hasattr(record, "hook_daemon_diagnostic")
    ][-1]
    assert diagnostic == {"reason": "remote_unavailable", "remote": True}


def test_malformed_daemon_response_retries_direct_processing(capsys, caplog):
    """USER EXPERIENCE: Invalid daemon response -> direct result and diagnosis."""
    from ai_guardian import cli

    caplog.set_level(logging.WARNING, logger="ai_guardian.cli")
    hook_data = {"_ide_type": "codex", "hook_event_name": "PostToolUse"}
    direct = {"output": "{}", "exit_code": 0}
    with (
        patch("ai_guardian.cli._load_config_file", return_value=({}, None)),
        patch("ai_guardian.daemon.client.is_daemon_running", return_value=True),
        patch(
            "ai_guardian.daemon.client.send_hook_request",
            return_value={"output": "not-json", "exit_code": 0},
        ),
        patch("ai_guardian.cli.process_hook_data", return_value=direct) as process,
        patch("ai_guardian.cli._is_stop_requested", return_value=False),
        patch("sys.argv", ["ai-guardian"]),
        patch("sys.stdin", StringIO(json.dumps(hook_data))),
    ):
        try:
            cli.main()
        except SystemExit as exc_info:
            assert exc_info.code == 0

    assert json.loads(capsys.readouterr().out) == {}
    process.assert_called_once_with(hook_data)
    diagnostic = [
        record.hook_daemon_diagnostic
        for record in caplog.records
        if hasattr(record, "hook_daemon_diagnostic")
    ][-1]
    assert diagnostic == {"reason": "malformed_response", "remote": False}


def test_healthy_daemon_hook_does_not_load_full_cli(monkeypatch, capsys):
    """USER EXPERIENCE: Healthy daemon -> one request and the normal host response."""
    import builtins

    hook_data = {
        "cursor_version": "0.50.0",
        "hook_event_name": "beforeSubmitPrompt",
    }
    real_import = builtins.__import__

    def fail_cli_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise AssertionError("healthy daemon hooks must not import the CLI")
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
        lambda: (_ for _ in ()).throw(AssertionError("no health preflight")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_start_daemon_background",
        lambda: (_ for _ in ()).throw(AssertionError("no startup on healthy path")),
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_stop_requested", lambda: False
    )
    monkeypatch.setattr("builtins.__import__", fail_cli_import)

    assert runtime_main() == 0
    assert json.loads(capsys.readouterr().out) == {"continue": True}


def test_unavailable_daemon_uses_direct_fallback_once(monkeypatch, caplog):
    """USER EXPERIENCE: Daemon outage -> direct policy path, without a retry loop."""
    from ai_guardian import cli

    hook_data = {"_ide_type": "codex", "hook_event_name": "PostToolUse"}
    caplog.set_level(logging.WARNING, logger="ai_guardian.cli")
    direct = Mock(return_value=0)
    daemon_request = Mock(return_value=None)
    monkeypatch.setattr("sys.argv", ["ai-guardian"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook_data)))
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_INLINE", '{"on_scan_error":"allow"}')
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_send_hook_request",
        daemon_request,
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_is_daemon_running", lambda: False
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_start_daemon_background", lambda: False
    )
    monkeypatch.setattr(
        "ai_guardian_hook_runtime._bootstrap_stop_requested", lambda: False
    )
    monkeypatch.setattr(cli, "run_hook_direct", direct)

    assert runtime_main() == 0
    daemon_request.assert_called_once()
    direct.assert_called_once()
    assert (
        direct.call_args.kwargs["daemon_diagnostic"]["reason"] == "local_start_failure"
    )
