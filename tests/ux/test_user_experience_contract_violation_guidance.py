"""UX contracts for actionable violation resolution guidance.

These contracts describe what a user should see in the Web Console:
specific review steps for each finding, a copyable config snippet when safe,
and explicit investigation-only guidance for findings that must not be
suppressed.
"""

import inspect

import pytest

from ai_guardian.constants import ALL_VIOLATION_TYPES, VIOLATION_FILTER_TYPES
from ai_guardian.violations.guidance import (
    IMMUTABLE_VIOLATION_NOTICE,
    get_resolution_instructions,
)


@pytest.mark.parametrize("violation_type", ALL_VIOLATION_TYPES)
def test_every_violation_type_has_user_facing_resolution_guidance(violation_type):
    """
    USER EXPERIENCE: every logged violation → actionable Details guidance.

    The Web Console and CLI both call the shared resolver. Enum-backed types
    must not fall through to an empty or generic-only resolution section.
    """
    violation = {
        "violation_type": violation_type,
        "blocked": {
            "file_path": "example.py",
            "pattern": "safe-example",
            "matched_text": "safe-example",
            "rule_id": "EXAMPLE-001",
            "tool_value": "https://example.com",
            "pii_types": ["email"],
            "redacted_types": ["api-key"],
            "secret_type": "api-key",
            "denied_directory": "example-dir",
        },
        "suggestion": {
            "rule": {"matcher": "Read", "mode": "allow", "patterns": ["docs/*"]}
        },
    }

    instructions, snippet = get_resolution_instructions(violation)

    assert instructions
    if violation_type not in {
        "canary_detected",
        "suspected_password",
        "command_credential_detected",
        "http_request_credential_detected",
        "sensitive_finding",
    }:
        assert snippet
    else:
        assert snippet == ""


def test_sensitive_history_maps_to_source_policies_without_revealing_subtype():
    """
    USER EXPERIENCE: consolidated sensitive history → safe policy guidance.

    The record must explain both possible configuration locations without
    guessing whether the privacy-safe event originated from secrets or PII.
    """
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.web.pages.violations import _sensitive_policy_guidance

    guidance = _sensitive_policy_guidance({"violation_type": "sensitive_finding"})
    assert guidance is not None
    assert "secret_scanning.action" in guidance
    assert "scan_pii.action" in guidance
    assert "secret_redaction.action" in guidance
    assert "subtype" not in guidance.lower()


def test_http_request_credential_guidance_is_private_and_non_persistent():
    """USER EXPERIENCE: private source finding → review without a reusable exception."""
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "http_request_credential_detected",
            "blocked": {"matched_text": "SYNTHETIC_VALUE", "file_path": "client.py"},
            "suggestion": {"pattern": "SYNTHETIC_VALUE"},
        }
    )

    assert (
        "credential values and source snippets are intentionally withheld"
        in instructions.casefold()
    )
    assert "persistent exception" in instructions
    assert "SYNTHETIC_VALUE" not in instructions
    assert snippet == ""


def test_heuristic_details_offer_private_review_not_candidate_enrollment():
    """USER EXPERIENCE: suspected content → private review, not a confirmed secret.

    No raw value, source pattern, or persistent exception snippet is displayed.
    This guidance is only for the trusted Details view, never an agent protocol.
    """
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "suspected_password",
            "blocked": {
                "matched_text": "SYNTHETIC_CANDIDATE",
                "file_path": "SYNTHETIC_CANDIDATE",
            },
            "suggestion": {"pattern": "SYNTHETIC_CANDIDATE"},
        }
    )
    assert instructions == (
        "Review the reported location privately. This is suspected password-like "
        "content, not a confirmed secret; candidate values are withheld. "
        "Use the trusted Console for policy review. No source or persistent "
        "exception is generated for this finding."
    )
    assert snippet == ""
    assert "SYNTHETIC_CANDIDATE" not in instructions


def test_sensitive_history_entry_explains_safe_location_retention():
    """USER EXPERIENCE: sensitive event → safe locator when available, no content."""
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "sensitive_finding",
            "blocked": {},
            "suggestion": {"rule": {"pattern": "must not appear"}},
        }
    )

    assert instructions == (
        "A secret or personal-data finding was recorded. No safe source location "
        "or origin context was available, so the precise location was not retained. "
        "Matched values and snippets are not retained."
    )
    assert snippet == ""
    assert any(
        label == "Sensitive Finding" and value == "sensitive_finding"
        for label, value, _ in VIOLATION_FILTER_TYPES
    )


def test_sensitive_history_guidance_reports_a_safe_location_without_subtype():
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "sensitive_finding",
            "blocked": {"file_path": "/repo/data.csv", "line_number": 12},
        }
    )

    assert "sanitized file path and any available position are retained" in instructions
    assert "Matched values and snippets are not retained" in instructions
    assert "secret" not in instructions.lower().replace("secret or personal-data", "")
    assert snippet == ""


def test_console_violation_details_show_effective_action_and_redaction_status():
    """USER EXPERIENCE: outcomes appear as badges in Console and Markdown copy.

    Manual verification: run ``ai-guardian console`` or its ``tui`` alias, then
    open Violations and Details for a redacted finding. The list and detail view
    show rounded, non-interactive outcome badges; Copy as Markdown retains the
    readable outcome labels without exposing scanner content.
    """
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.web.pages.violations import (
        _format_violation_markdown,
        _render_violation_card,
        _violation_outcome_items,
    )
    from ai_guardian.web.pages.violation_detail import _render_violation_detail

    violation = {
        "violation_type": "sensitive_finding",
        "action_taken": "allow",
        "redaction_status": "redacted",
        "blocked": {},
    }

    assert _violation_outcome_items(violation) == [
        ("Protection", "Applied (content redacted)"),
        ("Action Taken", "Allowed"),
        ("Redaction Status", "Redacted"),
        ("Allow Reason", "Redacted before allowing"),
    ]
    assert "_render_violation_outcome_badges(v)" in inspect.getsource(
        _render_violation_card
    )
    assert "_render_violation_outcome_badges(v)" in inspect.getsource(
        _render_violation_detail
    )
    markdown = _format_violation_markdown(violation)
    assert "**Protection:** Applied (content redacted)" in markdown
    assert "**Action Taken:** Allowed" in markdown
    assert "**Redaction Status:** Redacted" in markdown
    assert "**Allow Reason:** Redacted before allowing" in markdown


def test_terminal_violation_history_shows_safe_outcome_badges(capsys):
    """USER EXPERIENCE: terminal history uses safe bracketed outcome badges.

    When stdout is not a terminal (including redirected output), badges remain
    readable plain text. Invalid or missing metadata is never echoed verbatim.
    """
    from argparse import Namespace
    from unittest.mock import MagicMock, patch

    from ai_guardian.cli_handlers import _handle_violations_command

    history = MagicMock()
    history.get_recent_violations.return_value = [
        {
            "violation_type": "tool_permission",
            "severity": "warning",
            "timestamp": "2026-05-13T10:00:00Z",
            "action_taken": "warn",
            "redaction_status": "not_applicable",
            "blocked": {},
            "suggestion": {},
        },
        {
            "violation_type": "sensitive_finding",
            "severity": "high",
            "timestamp": "2026-05-13T10:01:00Z",
            "action_taken": "private-value-must-not-appear",
            "redaction_status": "private-value-must-not-appear-either",
            "blocked": {},
            "suggestion": {},
        },
        {
            "violation_type": "annotation_suppressed",
            "severity": "info",
            "timestamp": "2026-05-13T10:02:00Z",
            "action_taken": "log",
            "redaction_status": "not_applicable",
            "blocked": {},
            "suggestion": {},
        },
    ]
    args = Namespace(clear=False, yes=False, export=None, limit=10, type=None)

    with patch("ai_guardian.violations.logger.ViolationLogger", return_value=history):
        assert _handle_violations_command(args) == 0

    output = capsys.readouterr().out
    assert "[Protection: Not applied (warning only)]" in output
    assert "[Protection: Unknown]" in output
    assert "[Action Taken: Warned]" in output
    assert "[Redaction Status: Not applicable]" in output
    assert "[Protection: Not applied (logged only)]" in output
    assert "[Action Taken: Logged]" in output
    assert "[Action Taken: Unknown]" in output
    assert "[Redaction Status: Unknown]" in output
    assert "private-value-must-not-appear" not in output


def test_terminal_outcome_badges_use_color_only_for_interactive_output(monkeypatch):
    """USER EXPERIENCE: terminal badges are colored only when appropriate."""
    from unittest.mock import MagicMock, patch

    from ai_guardian.cli_handlers import _format_violation_outcome_badges

    monkeypatch.delenv("NO_COLOR", raising=False)
    monkeypatch.setenv("TERM", "xterm")
    terminal = MagicMock()
    terminal.isatty.return_value = True
    violation = {"action_taken": "allow", "redaction_status": "redacted"}

    with patch("ai_guardian.cli_handlers.sys.stdout", terminal):
        colored = _format_violation_outcome_badges(violation)
    assert colored == [
        "\033[1;37;42m[Protection: Applied (content redacted)]\033[0m",
        "\033[1;37;42m[Action Taken: Allowed]\033[0m",
        "\033[1;37;42m[Redaction Status: Redacted]\033[0m",
        "\033[1;37;42m[Allow Reason: Redacted before allowing]\033[0m",
    ]

    monkeypatch.setenv("NO_COLOR", "")
    with patch("ai_guardian.cli_handlers.sys.stdout", terminal):
        plain = _format_violation_outcome_badges(violation)
    assert plain == [
        "[Protection: Applied (content redacted)]",
        "[Action Taken: Allowed]",
        "[Redaction Status: Redacted]",
        "[Allow Reason: Redacted before allowing]",
    ]


def test_fetched_history_guidance_distinguishes_response_from_remote_document():
    """USER EXPERIENCE: URL-backed finding → URL and response-position explanation.

    Review a fetched finding in history: the request locator is a sanitized URL,
    not a local file, and line/column coordinates describe the scanned response.
    Private URL components must not be reconstructed for the user or agent.
    """
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "sensitive_finding",
            "blocked": {
                "source_url": "https://example.test/docs/page",
                "source_context": "tool_output",
            },
        }
    )
    assert instructions == (
        "A secret or personal-data finding was recorded. A sanitized request URL "
        "and any available response position are retained below. Positions refer "
        "to the scanned tool response, not the original remote document. "
        "Matched values and snippets are not retained."
    )
    assert snippet == ""


def test_legacy_sensitive_cli_history_shows_generic_safe_location(capsys, monkeypatch):
    """USER EXPERIENCE: CLI history → generic category and safe location only."""
    from argparse import Namespace
    from unittest.mock import MagicMock, patch

    from ai_guardian.cli_handlers import _handle_violations_command
    from ai_guardian.violations import command_context

    monkeypatch.setattr(
        command_context, "_source_path_is_verified_safe", lambda _value: True
    )

    private_marker = "synthetic-private-cli-value"
    history = MagicMock()
    history.get_recent_violations.return_value = [
        {
            "violation_type": "secret_detected",
            "severity": "high",
            "timestamp": "2026-05-13T10:00:00Z",
            "blocked": {
                "file_path": "/repo/data.csv",
                "line_number": 8,
                "matched_text": private_marker,
                "secret_type": "legacy-secret-kind",
                "source": "legacy-source-detail",
            },
            "suggestion": {"action": private_marker},
        }
    ]
    args = Namespace(clear=False, yes=False, export=None, limit=10, type=None)

    with patch("ai_guardian.violations.logger.ViolationLogger", return_value=history):
        assert _handle_violations_command(args) == 0

    output = capsys.readouterr().out
    assert "SENSITIVE FINDING" in output
    assert "File: /repo/data.csv (line 8)" in output
    assert private_marker not in output
    assert "legacy-secret-kind" not in output
    assert "legacy-source-detail" not in output


def test_secret_statistics_disclose_aggregate_only_history():
    """USER EXPERIENCE: statistics show aggregate counts, not lost details.

    Manual check: open Console → Secret Redaction → Redaction Statistics.
    The page must explain that only aggregate counts remain in history.
    """
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.web.pages.secret_redaction import create_secret_redaction_page

    source = inspect.getsource(create_secret_redaction_page)
    assert "Only aggregate counts are retained; per-finding details and " in source
    assert "secret types are omitted from violation history for privacy." in source


def test_tool_permission_details_show_rule_instruction_and_snippet():
    """
    USER EXPERIENCE: tool permission violation → permissions.rules guidance.

    The Details view must tell users where the rule belongs and provide the
    suggested JSON rule without changing hook or MCP response payloads.
    """
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "tool_permission",
            "blocked": {},
            "suggestion": {
                "rule": {
                    "matcher": "Bash",
                    "mode": "allow",
                    "patterns": ["safe-command"],
                }
            },
        }
    )

    assert "permissions.rules" in instructions
    assert '"matcher": "Bash"' in snippet
    assert '"safe-command"' in snippet


def test_immutable_violation_shows_notice_without_override_guidance():
    """
    USER EXPERIENCE: immutable protection → investigation details only.

    Immutable findings keep their reason and location in the Details view, but
    must not expose remediation snippets or override actions.
    """
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "tool_permission",
            "blocked": {
                "is_immutable": True,
                "file_path": "/protected/config.json",
                "reason": "immutable deny: protected path",
            },
            "suggestion": {
                "rule": {"matcher": "Read", "mode": "allow", "patterns": ["*"]}
            },
        }
    )

    assert instructions == IMMUTABLE_VIOLATION_NOTICE
    assert snippet == ""


def test_canary_details_are_investigation_only():
    """
    USER EXPERIENCE: canary finding → investigate, never allowlist.

    Canary detections indicate possible data exposure and must not expose an
    Always Allow or copyable suppression snippet.
    """
    instructions, snippet = get_resolution_instructions(
        {
            "violation_type": "canary_detected",
            "blocked": {"matched_text": "CANARY_VALUE"},
        }
    )

    assert "Do not suppress" in instructions
    assert "canary_detection.tokens" in instructions
    assert snippet == ""


@pytest.mark.parametrize(
    "violation_type",
    ["prompt_injection_in_transcript", "annotation_suppressed"],
)
def test_audit_filter_types_explain_their_status_without_suppression(
    violation_type,
):
    """
    USER EXPERIENCE: audit-only filter → explain status, no misleading action.
    """
    instructions, snippet = get_resolution_instructions(
        {"violation_type": violation_type, "blocked": {}}
    )

    assert instructions
    assert snippet == ""


def test_resolution_guidance_stays_out_of_agent_protocols():
    """Remediation text remains limited to user-facing console surfaces."""
    import ai_guardian.hook_processing as hook_processing
    import ai_guardian.mcp.server as mcp_server

    assert "get_resolution_instructions" not in inspect.getsource(hook_processing)
    assert "get_resolution_instructions" not in inspect.getsource(mcp_server)


@pytest.mark.parametrize(
    "subreason",
    [
        "missing_argument",
        "empty_argument",
        "invalid_argument",
        "conflicting_arguments",
        "normalization_failure",
        "workspace_unavailable",
    ],
)
def test_input_failure_mcp_guidance_explains_validation_not_admin_permission(subreason):
    """USER EXPERIENCE: input failure -> safe cause, not misleading admin advice.

    Manual verification: inspect an isolated malformed-input fixture in Console,
    then query its exact violation ID through MCP. Both must show the same vetted
    classification. OpenCode's model-facing refusal stays fixed and stage-specific;
    it must not forward the bridge's private error or suggest another attempt.
    """
    from unittest.mock import patch

    pytest.importorskip("mcp")
    from ai_guardian.mcp.server import create_server
    from ai_guardian.violations.tool_diagnostics import INPUT_FAILURE_GUIDANCE

    violation = {
        "violation_type": "tool_permission",
        "blocked": {
            "tool_name": "Read",
            "is_immutable": True,
            "reason": "PRIVATE_REASON",
            "input_diagnostics": {
                "schema_version": 1,
                "subreason": subreason,
                "native_tool_name": "read",
                "canonical_tool_name": "Read",
                "expected_field": "path",
                "argument_shape": {"limit": "integer"},
                "raw_payload": "PRIVATE_PAYLOAD",
            },
        },
    }
    with patch("ai_guardian.violations.logger.ViolationLogger") as logger:
        logger.return_value.get_recent_violations.return_value = [violation]
        entry = (
            create_server()._tool_manager._tools["get_violations"].fn()["violations"][0]
        )
    assert entry["tool"] == "Read"
    assert entry["input_diagnostics"]["subreason"] == subreason
    assert entry["suggestion"] == INPUT_FAILURE_GUIDANCE
    assert "admin" not in entry["suggestion"]
    assert "PRIVATE_" not in str(entry)


def test_input_diagnostic_console_copy_keeps_correlation_and_unknown_metadata():
    """USER EXPERIENCE: Details/copy -> useful safe shape and explicit unknowns.

    Legacy records stay readable. Immutable input failures never gain permission
    override actions or a copyable suppression rule from these diagnostics.
    """
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.web.pages.violations import _format_violation_markdown

    text = _format_violation_markdown(
        {
            "id": "viol_2627abcd",
            "violation_type": "tool_permission",
            "blocked": {
                "tool_name": "Read",
                "reason": "missing required parameter",
                "is_immutable": True,
            },
            "context": {"tool_use_id": "call_2627test", "session_id": "ses_2627test"},
        }
    )
    assert "**Input Subreason:** missing_argument" in text
    assert "**Argument Shape:** unknown" in text
    assert "**Host Version:** unknown" in text
    assert "call_2627test" in text
    assert "ses_2627test" in text
    assert "Suggested Rule" not in text


def test_locationless_command_fallback_is_available_in_violation_history():
    """USER EXPERIENCE: locationless command finding → safe detail/copy context.

    The history keeps file/line data when available, and older entries without an
    optional command remain readable. Sensitive-finding records remain separate.
    """
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.web.pages.violations import _format_violation_markdown

    text = _format_violation_markdown(
        {
            "violation_type": "exfil_detection",
            "blocked": {
                "source_command": "printf safe-command",
                "line_number": 7,
                "start_column": 2,
            },
        }
    )
    assert "**Source Command:** printf safe-command" in text
    assert "**Line:** 7" in text

    legacy = _format_violation_markdown(
        {"violation_type": "exfil_detection", "blocked": {"line_number": 7}}
    )
    assert "**Line:** 7" in legacy
    assert "Source Command" not in legacy


def test_unverified_command_is_omitted_from_violation_history(tmp_path, monkeypatch):
    """USER EXPERIENCE: incomplete PII rules → no command fallback in history.

    A command is shown only when secret scanning and the complete expected PII
    matcher set successfully verify it; unavailable coverage fails closed.
    """
    from types import SimpleNamespace

    from ai_guardian.scanners import secret_scanning
    from ai_guardian.violations import command_context
    from ai_guardian.violations.logger import ViolationLogger

    monkeypatch.setattr(
        secret_scanning, "check_secrets", lambda *_a, **_kw: (False, None)
    )
    monkeypatch.setattr(
        command_context,
        "_origin_command_redactor",
        lambda: SimpleNamespace(compiled_pii_types=set(), redact=lambda text: {}),
    )
    logger = ViolationLogger(
        log_path=tmp_path / "violations.jsonl", config={"enabled": True}
    )

    logger.log_violation(
        "exfil_detection",
        blocked={},
        context={},
        origin_command="printf safe",
    )

    entry = logger.get_recent_violations(limit=1)[0]
    assert "source_command" not in entry["blocked"]


def test_copy_markdown_keeps_annotation_and_future_location_details_safe():
    """
    USER EXPERIENCE: Copy as Markdown → actionable safe review details.

    Annotation findings show the affected file, suppression lines, and count.
    A future violation type still shows validated location metadata without
    copying arbitrary matched payloads.
    """
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from unittest.mock import patch

    from ai_guardian.web.pages.violations import _format_violation_markdown

    with patch(
        "ai_guardian.violations.command_context._source_path_is_verified_safe",
        return_value=True,
    ):
        annotation = _format_violation_markdown(
            {
                "violation_type": "annotation_suppressed",
                "action_taken": "log",
                "redaction_status": "not_applicable",
                "blocked": {
                    "file_path": "src/example.py",
                    "suppressions": [{"type": "block", "lines": [10, 11]}],
                    "total_lines_suppressed": 2,
                },
            }
        )
        future = _format_violation_markdown(
            {
                "violation_type": "future_scanner_type",
                "blocked": {
                    "file_path": "src/future.py",
                    "line_number": 5,
                    "start_column": 0,
                    "matched_text": "PRIVATE_MATCHED_VALUE",
                },
            }
        )

    assert "**Suppressions:** block: lines 10, 11" in annotation
    assert "**Total Lines Suppressed:** 2" in annotation
    assert "**Protection:** Not applied (logged only)" in annotation
    assert "**Action Taken:** Logged" in annotation
    assert "**File:** src/future.py" in future
    assert "**Line:** 5" in future
    assert "**Column:** 1" in future
    assert "PRIVATE_MATCHED_VALUE" not in future
