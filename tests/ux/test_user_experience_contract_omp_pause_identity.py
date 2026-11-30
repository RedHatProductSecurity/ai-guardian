"""Pausing scans never substitutes an empty allow for OMP identity proof."""

import json
from unittest.mock import Mock

import pytest

from ai_guardian import hook_processing
from ai_guardian.daemon.server import DaemonServer
from ai_guardian.hook_adapters import omp


@pytest.mark.parametrize("phase", ["launch", "process"])
@pytest.mark.parametrize("trusted", [False, True])
def test_paused_omp_identity_is_still_verified_without_scanning(
    monkeypatch, phase, trusted
):
    """
    USER EXPERIENCE: pausing scans keeps trusted Guardian MCP tools available.

    A trusted launch/current connection receives the explicit identity ack.
    An untrusted launch or PID still shows the existing identity failure, not
    an empty successful verdict. No prompt/tool content is scanned or executed.
    """
    monkeypatch.delenv("AI_GUARDIAN_IDE_TYPE", raising=False)
    launch_check = Mock(return_value=trusted)
    pid_check = Mock(return_value=trusted)
    monkeypatch.setattr(omp, "_verify_mcp_launch", launch_check)
    monkeypatch.setattr(omp, "_verify_mcp_pid", pid_check)
    no_scan = Mock(side_effect=AssertionError("Paused requests cannot run scanners"))
    monkeypatch.setattr(hook_processing, "process_hook_data", no_scan)
    monkeypatch.setattr(hook_processing, "_build_security_message", no_scan)
    launch = {"command": "/synthetic/guardian", "args": ["mcp-server"]}
    hook: dict = {"hook_source": "omp"}
    if phase == "launch":
        hook.update(hook_event_name="omp_mcp_identity", omp_mcp_bootstrap=launch)
    else:
        hook.update(
            hook_event_name="PreToolUse",
            tool_name="mcp__ai_guardian_ai_guardian_get_version",
            tool_use={"name": "mcp__ai_guardian_ai_guardian_get_version", "input": {}},
            omp_mcp={
                "server": "ai-guardian",
                "tool": "ai_guardian_get_version",
                "pid": 4242,
            },
        )
    server = DaemonServer.__new__(DaemonServer)
    server.state = Mock()
    server._handle_paused_otel = Mock()
    result = server._paused_hook_response(hook)
    response = json.loads(result["output"])
    no_scan.assert_not_called()
    if phase == "launch":
        launch_check.assert_called_once_with(launch)
        pid_check.assert_not_called()
    else:
        pid_check.assert_called_once_with(4242)
        launch_check.assert_not_called()
    assert response["ompMcpIdentityVerified"] is trusted
    if trusted:
        assert response == {"ompMcpIdentityVerified": True}
    else:
        assert result["_blocked"] is True
        assert (
            response["systemMessage"]
            == "AI Guardian MCP server identity verification failed"
        )
        assert not response.get("hookSpecificOutput", {}).get("updatedToolOutput")
    server.state.pause.assert_not_called()
    server.state.resume.assert_not_called()
