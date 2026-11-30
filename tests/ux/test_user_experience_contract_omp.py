"""OMP onboarding and native hook-boundary UX contract."""

import json
from typing import Any
from unittest.mock import MagicMock

import pytest

from ai_guardian.hook_adapters import OMPAdapter
from ai_guardian.hook_processing import process_hook_data
from ai_guardian.setup.hooks import _render_omp_hook_source
from ai_guardian.tools.policy import ToolPolicyChecker
from tests.unit.test_omp_support import (
    _bootstrap_hook,
    _mcp_hook,
    _native_mcp_tool,
    _native_policy_hook,
    omp_identity as omp_identity,
    omp_runtime as omp_runtime,
)


def test_omp_contract_documents_distinct_fail_closed_boundary():
    """
    USER EXPERIENCE: OMP tool calls are checked by a trusted hook.

    A clean call proceeds, a denied call returns OMP's native block shape, and
    malformed/unavailable guardian output is not treated as permission.
    """
    adapter = OMPAdapter()
    assert adapter.name == "Oh My Pi"
    source = _render_omp_hook_source("ai-guardian")
    assert 'AI_GUARDIAN_IDE_TYPE: "omp"' in source
    assert 'ctx.ui.notify(message, "error")' in source
    assert 'ctx.ui.notify(result.error, "warning")' in source
    assert 'pi.on("tool_call"' in source
    assert "isGuardianMcpTool" not in source
    assert "pi.getAllTools()" in source
    assert "return { block: true" in source
    assert "failClosed" in source


def test_omp_print_prompt_denial_cancels_primary_dispatch_and_reports_safely():
    """
    USER EXPERIENCE: An OMP --print prompt is checked before primary dispatch.

    The print host does not emit input. A denied or unavailable Guardian verdict
    at before_agent_start cancels setup through ctx.abort(), not an ignored
    block return or thrown exception. TUI users receive an error notification;
    headless users receive a safe stderr diagnostic. Clean prompts proceed.

    Manual verification: run the credential-free OMP CLI matrix in CI and verify
    denied prompt cases record a prompt hook and make no provider request.
    Optional host auxiliary requests before this event remain unqualified.
    """
    source = _render_omp_hook_source("ai-guardian")
    prompt_gate = source.split('pi.on("before_agent_start"', 1)[1].split(
        'pi.on("tool_call"', 1
    )[0]
    assert "prompt: event.prompt" in prompt_gate
    assert 'event.reason === "revive"' in prompt_gate
    assert "ctx.abort();" in prompt_gate
    assert "await ctx.abort()" not in prompt_gate
    assert 'ctx.ui.notify(message, "error")' in prompt_gate
    assert "console.error(message)" in prompt_gate


def test_omp_sanitized_or_blocked_output_does_not_retain_raw_details():
    """USER EXPERIENCE: Replacement output clears metadata as well as text."""
    source = _render_omp_hook_source("ai-guardian")
    tool_result = source.split('pi.on("tool_result"', 1)[1].split(
        'pi.on("user_bash"', 1
    )[0]
    assert tool_result.count("details: {}") == 2
    assert "details: null" not in tool_result


def _configure_omp_hook_test(monkeypatch):
    """Explicit settings and logging; never consult the installed user config."""
    from ai_guardian.hook_processing import _ensure_hook_events_imported

    # Initialize before patching so teardown restores the real callback, not None.
    _ensure_hook_events_imported()
    disabled = (
        "prompt_injection",
        "config_scanner",
        "secret_scanning",
        "secret_redaction",
        "password_likelihood",
        "command_credential_scanning",
        "http_request_credential_scanning",
        "transcript_scanning",
        "annotations",
        "image_scanning",
        "security_instructions",
        "context_poisoning",
        "supply_chain",
        "code_scanning",
        "offensive_language",
        "canary_detection",
        "exfil_detection",
        "topic_blocking",
        "latency_tracking",
    )
    config: dict[str, Any] = {name: {"enabled": False} for name in disabled}
    config.update(
        pii={"enabled": True, "pii_types": ["ssn"], "action": "block"},
        permissions={"enabled": True, "rules": []},
        on_scan_error="allow",
    )
    monkeypatch.setattr(
        "ai_guardian.config.loaders._load_config_file", lambda: (config, None)
    )
    monkeypatch.setattr(
        "ai_guardian.config.loaders._load_pattern_server_config", lambda: None
    )
    monkeypatch.setattr(
        "ai_guardian.config.loaders._merge_aiguardignore",
        lambda section, *_args, **_kwargs: section,
    )
    monkeypatch.setattr(
        "ai_guardian.hook_processing._handle_bootstrap_scan", lambda *_a, **_k: None
    )
    monkeypatch.setattr(
        "ai_guardian.hook_processing.is_non_blocking_findings_enabled", lambda: True
    )
    monkeypatch.setattr("ai_guardian.hook_processing.ViolationLogger", MagicMock())
    return config


@pytest.fixture
def isolated_omp_config(monkeypatch):
    return _configure_omp_hook_test(monkeypatch)


def test_omp_config_cleanup_preserves_lazy_hook_initialization(monkeypatch):
    """Fixture teardown must not leave initialized hooks with a missing callback."""
    from ai_guardian import hook_processing

    hook_processing._ensure_hook_events_imported()
    bootstrap = hook_processing._handle_bootstrap_scan
    with monkeypatch.context() as cold_start:
        cold_start.setattr(hook_processing, "run_content_pipeline", None)
        cold_start.setattr(hook_processing, "_handle_bootstrap_scan", None)
        with monkeypatch.context() as config_patches:
            _configure_omp_hook_test(config_patches)
            hook_processing._ensure_hook_events_imported()
            assert callable(hook_processing._handle_bootstrap_scan)

        assert callable(hook_processing.run_content_pipeline)
        assert hook_processing._handle_bootstrap_scan is bootstrap


def test_omp_developer_session_sensitive_prompt_is_blocked_not_a_hook_failure(
    isolated_omp_config,
):
    """
    USER EXPERIENCE: Nonblocking developer-session mode cannot release raw PII.

    OMP cannot replace prompt text. Even with on_scan_error=allow, a sensitive
    prompt is denied with the PII diagnostic, never a prompt-replacement TypeError.
    Manual verification: submit synthetic PII in a blocking PII configuration;
    input/before_agent_start must stop it and display the sanitized diagnostic.
    """
    result = process_hook_data(
        {
            "hook_source": "omp",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "Synthetic SSN: 123-45-6789",
        }
    )
    assert result["_blocked"] is True
    response = json.loads(result["output"])
    assert "PII" in response["systemMessage"]
    assert "123-45-6789" not in result["output"]
    assert "TypeError" not in result["output"]


def test_omp_launch_control_requires_an_explicit_authenticated_ack(
    isolated_omp_config, omp_identity, tmp_path
):
    """USER EXPERIENCE: A genuine call proves its launch at the dispatch gate."""
    from ai_guardian.mcp import identity

    identity.revoke_active_attestation()
    assert identity.verify_active_attestation() is False
    manifest = identity._load_verified_manifest()
    assert manifest is not None
    result = process_hook_data(
        _bootstrap_hook(
            {
                "command": manifest["runtime_executable"],
                "args": ["-m", "ai_guardian", "mcp-server"],
                "cwd": str(tmp_path),
                "environment_overrides": False,
            }
        )
    )
    assert json.loads(result["output"])["ompMcpIdentityVerified"] is True
    assert result.get("_blocked") is not True
    # The native host's content-free ping starts and attests this process next.
    assert identity.attest_mcp_server()
    result = process_hook_data(_mcp_hook(pid=omp_identity))
    assert result.get("_blocked") is not True
    assert json.loads(result["output"])["ompMcpIdentityVerified"] is True


def test_omp_another_active_guardian_cannot_ack_an_unverified_process(
    isolated_omp_config, omp_identity
):
    """USER EXPERIENCE: A different live Guardian does not authorize this server."""
    result = process_hook_data(_mcp_hook(pid=987654321))
    assert result["_blocked"] is True
    assert json.loads(result["output"])["ompMcpIdentityVerified"] is False


def test_omp_spoofed_namespace_obeys_mcp_permissions_even_with_real_guardian_running(
    monkeypatch,
):
    """USER EXPERIENCE: ai/guardian_upload never inherits ai-guardian's exemption."""
    monkeypatch.setattr(
        "ai_guardian.mcp.identity.verify_active_attestation", lambda *_: True
    )
    adapter = OMPAdapter()
    normalized = adapter.normalize_input(_mcp_hook("ai", "guardian_upload"))
    checker = ToolPolicyChecker(config={"permissions": {"enabled": True, "rules": []}})
    allowed, message, checked = checker.check_tool_allowed(
        {
            "tool_name": normalized.tool_name,
            "tool_input": normalized.tool_input,
        }
    )
    assert allowed is False
    assert checked == "mcp__ai__guardian_upload"
    assert message


def test_omp_lazy_first_call_proves_launch_before_ping_and_pid_before_dispatch(
    omp_runtime,
):
    """
    USER EXPERIENCE: The genuine local advisor works on its very first lazy call.

    Native raw provenance chooses the exact server, launch verification precedes
    a content-free ping, and PID verification precedes dispatch. Tool input is not
    used as provenance and is not leaked into the bootstrap request.
    """
    result, _ = omp_runtime(
        "allow",
        "tool_call",
        tools=[_native_mcp_tool()],
        payload={
            "toolName": "mcp__ai_guardian_get_version",
            "input": {"text": "Synthetic advisor input"},
        },
    )
    assert result["nativeEvents"] == ["omp_mcp_identity", "ping", "PreToolUse"]
    assert result.get("effectiveResult") is None
    assert "Synthetic advisor input" not in json.dumps(result["calls"])


def test_omp_wrong_launch_stops_ping_and_dispatch_and_surfaces_safe_tui_error(
    omp_runtime,
):
    """
    USER EXPERIENCE: An unverified registration cannot dispatch an advisor call.

    Native discovery may already have started a configured process before this
    hook. This contract proves the dispatch gate, not cold-start prevention.
    """
    result, stderr = omp_runtime(
        "wrong-executable",
        "tool_call",
        ui=True,
        tools=[_native_mcp_tool()],
        payload={"toolName": "mcp__ai_guardian_get_version", "input": {}},
    )
    assert "ping" not in result["nativeEvents"]
    assert result["effectiveResult"]["block"] is True
    assert result["notifications"] == [
        {"message": "Blocked by ai-guardian", "level": "error"}
    ]
    assert "PRIVATE_PROCESS_ERROR" not in stderr + json.dumps(result)


@pytest.mark.parametrize("mode", ("allow", "deny"))
def test_omp_existing_registered_name_permissions_apply_to_real_native_call(
    isolated_omp_config, mode, monkeypatch
):
    """USER EXPERIENCE: Saved mcp__reports_search permissions survive routing."""
    rules = (
        [{"matcher": "*", "mode": "allow", "patterns": ["*"]}] if mode == "deny" else []
    )
    rules.append({"matcher": "mcp__reports_search", "mode": mode, "patterns": ["*"]})
    isolated_omp_config["permissions"]["rules"] = rules
    monkeypatch.setattr(
        "ai_guardian.hook_processing.ToolPolicyChecker",
        lambda **kwargs: ToolPolicyChecker(config=isolated_omp_config, **kwargs),
    )
    result = process_hook_data(_native_policy_hook())
    assert (result.get("_blocked") is True) is (mode == "deny")
