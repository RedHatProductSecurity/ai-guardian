"""Cross-agent user-visible error and warning notification contracts."""

from pathlib import Path

from ai_guardian.hook_adapters import get_adapter_by_ide_type
from ai_guardian.constants import HookEvent
from ai_guardian.response_format import IDEType

TEMPLATES = Path("src/ai_guardian/setup/templates")


def test_plugin_agents_have_native_warning_notification_paths():
    omp = (TEMPLATES / "omp-hook.ts").read_text()
    pi = (TEMPLATES / "pi-extension.ts").read_text()
    opencode_v1 = (TEMPLATES / "opencode-plugin-v1.ts").read_text()
    opencode_v2 = (TEMPLATES / "opencode-plugin-v2.ts").read_text()
    aiderdesk = (TEMPLATES / "aiderdesk-extension.ts").read_text()

    assert 'ctx.ui.notify(result.error, "warning")' in omp
    assert 'ctx.ui?.notify?.(result.error, "warning")' in pi
    assert "showToast" in opencode_v1
    assert "showToast" in opencode_v2
    assert "AI Guardian warning" in aiderdesk


def test_hook_agents_receive_host_native_warning_and_error_fields():
    cases = (
        (IDEType.CLAUDE_CODE, "systemMessage", "systemMessage"),
        (IDEType.CURSOR, "user_message", "user_message"),
        (IDEType.GEMINI_CLI, "systemMessage", "reason"),
        (IDEType.GITHUB_COPILOT, "additionalContext", "permissionDecisionReason"),
    )
    for ide_type, warning_field, error_field in cases:
        adapter = get_adapter_by_ide_type(ide_type)
        warning = adapter.format_response(
            has_secrets=False,
            warning_message="[ai-guardian] warning",
            hook_event=HookEvent.PROMPT,
            violation_type="secret_detected",
        )
        blocked = adapter.format_response(
            has_secrets=True,
            error_message="Blocked by ai-guardian",
            hook_event=HookEvent.PROMPT,
            violation_type="secret_detected",
        )
        assert warning_field in warning or "output" in warning
        assert error_field in blocked or "output" in blocked
