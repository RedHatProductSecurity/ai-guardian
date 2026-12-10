"""Tests for secret-scanning action propagation."""

import json
from unittest.mock import MagicMock, patch
from pathlib import Path

from ai_guardian.ask_mode import _format_ask_info_message, _handle_ask_mode_auto
from ai_guardian.constants import HookEvent
from ai_guardian.hook_events import scanners
from ai_guardian.scanners.post_scan_filters import (
    PostScanContext,
    apply_post_scan_pipeline,
)
from ai_guardian.scanners.scanner_registry import ScannerName, get_default_registry
from ai_guardian.ui.ask_dialog import AskDecision, AskResult


def _secret_result(action, matched_text="FAKE"):
    with (
        patch.object(
            scanners._secret_scanning_mod,
            "check_secrets",
            return_value=(True, "Secret detected"),
        ),
        patch.object(
            scanners._secret_scanning_mod,
            "_last_secret_matched_text",
            matched_text,
        ),
        patch.object(scanners._secret_scanning_mod, "_last_secret_line_number", 1),
        patch.object(scanners._secret_scanning_mod, "_last_secret_start_column", 1),
        patch.object(scanners._secret_scanning_mod, "_last_secret_findings", None),
    ):
        return scanners.run_secret_scan(
            "FAKE_TOKEN=placeholder",
            config={"enabled": True, "action": action},
        )


def test_secret_scan_propagates_opt_in_ask_block_action():
    result = _secret_result("ask:block")

    assert result is not None
    assert result.detected
    assert result.should_block
    assert result.extra["action"] == "ask:block"


def test_secret_scan_defaults_and_fails_closed_to_block():
    default_result = _secret_result(None)
    invalid_result = _secret_result("ask:warn")

    assert default_result.extra["action"] == "block"
    assert invalid_result.extra["action"] == "block"


def test_generated_secret_scanning_configs_default_to_block():
    from ai_guardian.setup.config import _get_default_config_template

    root = Path(__file__).resolve().parents[2]
    template = _get_default_config_template()["secret_scanning"]
    assert template["action"] == "block"

    example = json.loads((root / "ai-guardian-example.json").read_text())
    assert example["secret_scanning"]["action"] == "block"
    for profile in ("minimal", "standard", "strict", "moderator"):
        profile_config = json.loads(
            (
                root / "src/ai_guardian/templates/profiles" / f"{profile}.json"
            ).read_text()
        )
        assert profile_config["secret_scanning"]["action"] == "block"


def test_secret_ask_is_private_operation_scoped_and_non_persistent():
    value = "SYNTHETIC_SECRET_VALUE_3018"
    result = _secret_result("ask:block", matched_text=value)
    audit = MagicMock()

    with patch(
        "ai_guardian.ui.ask_dialog.show_ask_dialog",
        return_value=AskResult(AskDecision.ALLOW_ONCE),
    ) as dialog:
        decision = apply_post_scan_pipeline(
            get_default_registry().get(ScannerName.SECRET),
            result,
            PostScanContext(
                handle_ask_mode_auto=_handle_ask_mode_auto,
                log_ask_decision=MagicMock(),
                format_ask_info_message=_format_ask_info_message,
                hook_event=HookEvent.PRE_TOOL_USE.value,
                violation_logger=audit,
            ),
        )

    assert not decision.should_block
    info = dialog.call_args.args[0]
    assert info.decision_only
    assert info.config_section == "secret_scanning"
    assert info.matched_text == ""
    assert value not in repr(info)
    assert value not in repr(audit.log_sensitive_finding.call_args)
