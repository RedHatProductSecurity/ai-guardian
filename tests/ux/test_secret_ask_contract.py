"""User-experience contract for opt-in secret-scanning Ask behavior."""

from unittest.mock import MagicMock, patch

from ai_guardian.ask_mode import _format_ask_info_message, _handle_ask_mode_auto
from ai_guardian.constants import HookEvent
from ai_guardian.scanners.post_scan_filters import (
    PostScanContext,
    apply_post_scan_pipeline,
)
from ai_guardian.scanners.scan_result import ScanResult
from ai_guardian.scanners.scanner_registry import ScannerName, get_default_registry
from ai_guardian.ui.ask_dialog import AskDecision, AskResult


def _secret_result():
    return ScanResult.from_secret_scan(
        has_secrets=True,
        error_message="Secret Type: synthetic credential",
        matched_text="SYNTHETIC_SECRET_VALUE_3018",
        findings=[{"rule_id": "synthetic-secret"}],
    )


def _context(hook_event, audit):
    return PostScanContext(
        handle_ask_mode_auto=_handle_ask_mode_auto,
        log_ask_decision=MagicMock(),
        format_ask_info_message=_format_ask_info_message,
        hook_event=hook_event,
        violation_logger=audit,
    )


def test_user_sees_operation_scoped_secret_ask_before_exposure():
    result = _secret_result()
    result.extra["action"] = "ask:block"
    audit = MagicMock()

    with patch(
        "ai_guardian.ui.ask_dialog.show_ask_dialog",
        return_value=AskResult(AskDecision.ALLOW_ONCE),
    ) as dialog:
        decision = apply_post_scan_pipeline(
            get_default_registry().get(ScannerName.SECRET),
            result,
            _context(HookEvent.PRE_TOOL_USE.value, audit),
        )

    assert not decision.should_block
    info = dialog.call_args.args[0]
    assert info.decision_only
    assert info.matched_text == ""
    assert "SYNTHETIC_SECRET_VALUE_3018" not in repr(info)
    assert "SYNTHETIC_SECRET_VALUE_3018" not in repr(
        audit.log_sensitive_finding.call_args
    )


def test_user_sees_no_ask_after_post_tool_exposure():
    result = _secret_result()
    result.extra["action"] = "ask:block"
    ctx = _context(HookEvent.POST_TOOL_USE.value, MagicMock())

    with patch("ai_guardian.ui.ask_dialog.show_ask_dialog") as dialog:
        decision = apply_post_scan_pipeline(
            get_default_registry().get(ScannerName.SECRET), result, ctx
        )

    assert decision.should_block
    dialog.assert_not_called()
