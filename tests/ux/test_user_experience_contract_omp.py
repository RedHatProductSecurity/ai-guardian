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
