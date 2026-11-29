"""OMP onboarding and native hook-boundary UX contract."""

from ai_guardian.hook_adapters import OMPAdapter
from ai_guardian.setup.hooks import _render_omp_hook_source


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
    assert "isGuardianMcpTool(event.toolName)" in source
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
