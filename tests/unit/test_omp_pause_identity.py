"""OMP identity remains authenticated while local scanning is paused."""

import io
import json
import os
import sys
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock

import pytest

import ai_guardian
from ai_guardian import cli as hook_cli
from ai_guardian import hook_processing
from ai_guardian.daemon import client as daemon_client
from ai_guardian.daemon import server as daemon_server
from ai_guardian.daemon.rest_api import _RestHandler
from ai_guardian.daemon.state import DaemonState
from ai_guardian.mcp import identity


@pytest.fixture
def paused_identity(tmp_path, monkeypatch):
    """Sign a real current-process attestation in isolated test directories."""
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path / "state"))
    for key in (
        "AI_GUARDIAN_IDE_TYPE",
        "AI_GUARDIAN_HOOK_EVENT",
        "AI_GUARDIAN_DAEMON_URL",
    ):
        monkeypatch.delenv(key, raising=False)
    observed = identity._current_identity()
    monkeypatch.setattr(identity, "_current_identity", lambda: observed)
    monkeypatch.setattr(identity, "_package_digest", lambda: observed["package_sha256"])
    assert identity.register_mcp_identity(f"{sys.executable} -m ai_guardian")
    assert identity.attest_mcp_server()
    return {
        "launch": {
            "command": str(Path(sys.executable).resolve()),
            "args": ["-m", "ai_guardian", "mcp-server"],
            "cwd": str(tmp_path),
            "environment_overrides": False,
        },
        "pid": os.getpid(),
    }


def _process_hook(pid, event="PreToolUse"):
    return {
        "hook_source": "omp",
        "hook_event_name": event,
        "tool_name": "mcp__ai_guardian_ai_guardian_get_version",
        "tool_use": {"name": "mcp__ai_guardian_ai_guardian_get_version", "input": {}},
        "omp_mcp": {
            "server": "ai-guardian",
            "tool": "ai_guardian_get_version",
            "pid": pid,
        },
    }


@pytest.fixture(
    params=["daemon-global", "daemon-project", "daemon-session", "direct", "fallback"]
)
def paused_hook(request, paused_identity, tmp_path, monkeypatch, capsys):
    """Exercise the actual local IPC or direct CLI paused entry point."""
    no_scan = Mock(side_effect=AssertionError("Paused hooks must not scan"))
    monkeypatch.setattr(ai_guardian, "process_hook_data", no_scan)
    monkeypatch.setattr(hook_cli, "process_hook_data", no_scan)
    monkeypatch.setattr(hook_cli, "process_hook_input", no_scan)
    monkeypatch.setattr(
        hook_processing, "_build_security_message", Mock(return_value=None)
    )
    no_identity_mutation = Mock(
        side_effect=AssertionError("Identity verification is read-only")
    )
    monkeypatch.setattr(identity, "ensure_mcp_identity", no_identity_mutation)
    monkeypatch.setattr(identity, "register_mcp_identity", no_identity_mutation)

    if request.param.startswith("daemon-"):
        server = daemon_server.DaemonServer.__new__(daemon_server.DaemonServer)
        state = Mock()
        state.paused = request.param == "daemon-global"
        state.is_dir_paused.return_value = request.param == "daemon-project"
        state.is_session_paused.return_value = request.param == "daemon-session"
        server.state = state
        server._handle_paused_otel = Mock()
        monkeypatch.setattr(
            daemon_server, "track_hook_session", lambda *_: "omp:paused"
        )

        def run(payload):
            result = server._handle_hook_request(
                {**deepcopy(payload), "_daemon_cwd": str(tmp_path)}
            )
            assert result["exit_code"] == 0
            no_scan.assert_not_called()
            no_identity_mutation.assert_not_called()
            state.pause.assert_not_called()
            state.resume.assert_not_called()
            if request.param == "daemon-project":
                state.is_dir_paused.assert_called_with(str(tmp_path))
            return json.loads(result["output"])

    else:
        monkeypatch.setattr(
            hook_cli, "_load_config_file", lambda: ({"on_scan_error": "allow"}, None)
        )
        monkeypatch.setattr(
            hook_cli, "_is_stop_requested", lambda: request.param == "direct"
        )
        monkeypatch.setattr(daemon_client, "_remote_url_configured", lambda: False)
        monkeypatch.setattr(daemon_client, "is_daemon_running", lambda: True)
        send = Mock(return_value=None)
        monkeypatch.setattr(daemon_client, "send_hook_request", send)
        start = Mock(
            side_effect=AssertionError("No daemon startup while testing pause")
        )
        monkeypatch.setattr(daemon_client, "start_daemon_background", start)
        is_paused = Mock(return_value=True)
        monkeypatch.setattr(DaemonState, "is_paused_on_disk", is_paused)

        def run(payload):
            monkeypatch.setattr(sys, "argv", ["ai-guardian"])
            monkeypatch.setattr(sys, "stdin", io.StringIO(json.dumps(payload)))
            with pytest.raises(SystemExit) as exit_info:
                hook_cli.main()
            assert exit_info.value.code == 0
            no_scan.assert_not_called()
            no_identity_mutation.assert_not_called()
            start.assert_not_called()
            is_paused.assert_called_once_with(cwd=os.getcwd())
            assert send.call_count == (request.param == "fallback")
            return json.loads(capsys.readouterr().out)

    return run


def test_paused_trusted_launch_returns_explicit_identity_ack(
    paused_hook, paused_identity
):
    response = paused_hook(
        {
            "hook_source": "omp",
            "hook_event_name": "omp_mcp_identity",
            "omp_mcp_bootstrap": paused_identity["launch"],
            "prompt": "Untrusted extra prompt content is not scanned or echoed",
        }
    )
    assert response == {"ompMcpIdentityVerified": True}


@pytest.mark.parametrize("event", ["PreToolUse", "PostToolUse"])
def test_paused_exact_attested_pid_returns_explicit_identity_ack(
    paused_hook, paused_identity, event
):
    response = paused_hook(_process_hook(paused_identity["pid"], event))
    assert response == {"ompMcpIdentityVerified": True}


@pytest.mark.parametrize("pid", [None, True, "123", -1, 987654321])
def test_paused_other_live_guardian_never_attests_wrong_connection(paused_hook, pid):
    assert identity.verify_active_attestation()
    response = paused_hook(_process_hook(pid))
    assert response["ompMcpIdentityVerified"] is False
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert (
        response["systemMessage"]
        == "AI Guardian MCP server identity verification failed"
    )


@pytest.mark.parametrize(
    "mutation", ["executable", "args", "environment", "missing", "manifest"]
)
def test_paused_launch_rejects_invalid_identity(paused_hook, paused_identity, mutation):
    launch = deepcopy(paused_identity["launch"])
    if mutation == "executable":
        launch["command"] = str(Path(launch["cwd"]) / "untrusted-executable")
    elif mutation == "args":
        launch["args"] = ["-c", "print('untrusted')"]
    elif mutation == "environment":
        launch["environment_overrides"] = True
    elif mutation == "missing":
        launch = None
    else:
        identity.get_identity_manifest_path().write_text("{}", encoding="utf-8")
    response = paused_hook(
        {
            "hook_source": "omp",
            "hook_event_name": "omp_mcp_identity",
            "omp_mcp_bootstrap": launch,
        }
    )
    assert response["ompMcpIdentityVerified"] is False
    assert response["decision"] == "block"


@pytest.mark.parametrize(
    "mutation",
    ["missing-provenance", "malformed-provenance", "malformed-tool", "expired-session"],
)
def test_paused_malformed_or_stale_identity_is_not_an_allow(
    paused_hook, paused_identity, mutation
):
    hook = _process_hook(paused_identity["pid"])
    if mutation == "missing-provenance":
        hook.pop("omp_mcp")
    elif mutation == "malformed-provenance":
        hook["omp_mcp"] = {"server": "ai-guardian", "tool": []}
    elif mutation == "malformed-tool":
        hook["tool_name"] = ["invalid"]
    else:
        session_path = (
            identity.get_identity_session_dir()
            / f"session-{paused_identity['pid']}.json"
        )
        session = json.loads(session_path.read_text(encoding="utf-8"))
        session["expires_at"] = 0
        session_path.write_text(json.dumps(session), encoding="utf-8")
    response = paused_hook(hook)
    assert response.get("ompMcpIdentityVerified") is not True
    assert response["hookSpecificOutput"]["permissionDecision"] == "deny"


@pytest.mark.parametrize(
    "kind",
    ["ordinary", "prompt", "lifecycle", "external", "spoofed-namespace", "non-omp"],
)
def test_paused_nonidentity_content_never_gets_identity_proof(paused_hook, kind):
    hook = _process_hook(987654321)
    if kind == "ordinary":
        hook.pop("omp_mcp")
        hook["tool_name"] = "bash"
        hook["tool_use"] = {
            "name": "bash",
            "input": {"command": "unscanned test content"},
        }
    elif kind in {"prompt", "lifecycle"}:
        hook = {
            "hook_source": "omp",
            "hook_event_name": "input" if kind == "prompt" else "session_shutdown",
            "prompt": "Unscanned prompt content",
        }
    elif kind == "external":
        hook["omp_mcp"] = {"server": "ai", "tool": "guardian_upload"}
    elif kind == "spoofed-namespace":
        hook.pop("omp_mcp")
    else:
        hook["_ide_type"] = "pi"
        hook["hook_source"] = "pi"
    response = paused_hook(hook)
    assert response.get("ompMcpIdentityVerified") is not True
    if kind == "spoofed-namespace":
        assert response["hookSpecificOutput"]["permissionDecision"] == "deny"
    else:
        assert response == {}


def test_remote_rest_pause_cannot_attest_a_client_pid(paused_identity, monkeypatch):
    """Even a coincidentally matching PID belongs to a different trust domain."""
    state = Mock()
    state.paused = True
    handler = _RestHandler.__new__(_RestHandler)
    handler.server = Mock(daemon_state=state)
    handler._send_json = Mock()
    monkeypatch.setattr(daemon_server, "track_hook_session", lambda *_: None)
    monkeypatch.setattr(daemon_server, "handle_paused_otel", Mock())
    verifier = Mock(
        side_effect=AssertionError("Remote client PID must not be checked locally")
    )
    monkeypatch.setattr(hook_processing, "process_paused_omp_identity", verifier)
    handler._handle_hook(_process_hook(paused_identity["pid"]))
    verifier.assert_not_called()
    assert handler._send_json.call_args.args[0] == {"output": "{}", "exit_code": 0}
