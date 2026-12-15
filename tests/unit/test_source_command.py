"""Tests for source_command field in tool_result violations (Issue #1903)."""

from unittest.mock import MagicMock, patch

import pytest

from ai_guardian.scanners.secret_scanning import _build_secret_extras


class TestBuildSecretExtrasSourceCommand:
    """Test _build_secret_extras source_command injection."""

    def test_adds_source_command_for_tool_result_file_path(self):
        details = {"rule_id": "test"}
        context = {"source_command": "grep -rn 'pattern' src/"}
        extras = _build_secret_extras(details, context, file_path="tool_result:grep")
        assert extras["source_command"] == "grep -rn 'pattern' src/"

    def test_skips_source_command_for_regular_file_path(self):
        details = {"rule_id": "test"}
        context = {"source_command": "grep -rn 'pattern' src/"}
        extras = _build_secret_extras(details, context, file_path="/home/user/code.py")
        assert "source_command" not in extras

    def test_skips_when_no_context(self):
        details = {"rule_id": "test"}
        extras = _build_secret_extras(details, None)
        assert "source_command" not in extras

    def test_skips_when_no_source_command_in_context(self):
        details = {"rule_id": "test"}
        context = {"ide_type": "claude_code"}
        extras = _build_secret_extras(details, context)
        assert "source_command" not in extras


class TestSanitizeSourceCommand:
    """Test _sanitize_source_command in post_tool_use.py."""

    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        return_value=(False, None),
    )
    def test_safe_command_passes_through(self, _mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        result = _sanitize_source_command("grep -rn 'pattern' src/")
        assert result == "grep -rn 'pattern' src/"

    def test_truncates_long_commands(self):
        from unittest.mock import patch

        with (
            patch(
                "ai_guardian.scanners.secret_scanning.check_secrets",
                return_value=(False, None),
            ),
            patch(
                "ai_guardian.violations.command_context._origin_command_redactor"
            ) as mock_redactor,
        ):
            from ai_guardian.violations.command_context import _ORIGIN_COMMAND_PII_TYPES

            mock_redactor.return_value.redact.side_effect = lambda command: {
                "redacted_text": command,
                "redactions": [],
            }
            mock_redactor.return_value.compiled_pii_types = set(
                _ORIGIN_COMMAND_PII_TYPES
            )
            from ai_guardian.hook_events.post_tool_use import (
                _MAX_SOURCE_COMMAND_LEN,
                _sanitize_source_command,
            )

            long_cmd = "x" * 1000
            result = _sanitize_source_command(long_cmd)
            assert len(result) == _MAX_SOURCE_COMMAND_LEN

    @patch("ai_guardian.scanners.secret_scanning.check_secrets")
    def test_command_with_secret_is_redacted(self, mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        mock_check.return_value = (True, "Secret detected")
        result = _sanitize_source_command(
            'curl -H "Authorization: Bearer sk-secret123" https://api.example.com'
        )
        assert result is None

    @patch("ai_guardian.scanners.secret_scanning.check_secrets")
    def test_safe_command_not_redacted(self, mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        mock_check.return_value = (False, None)
        result = _sanitize_source_command("ls -la /tmp")
        assert result == "ls -la /tmp"

    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        side_effect=Exception("scanner unavailable"),
    )
    def test_scanner_exception_fails_closed(self, mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        result = _sanitize_source_command("some command")
        assert result is None

    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        return_value=(False, "scanner unavailable"),
    )
    def test_reported_scanner_error_fails_closed(self, _mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        assert _sanitize_source_command("some command") is None

    def test_oversized_command_is_not_partially_scanned_or_stored(self):
        from ai_guardian.violations.command_context import sanitize_origin_command

        assert sanitize_origin_command("x" * 65_537) is None

    @pytest.mark.parametrize("compiled_pii_types", [None, set(), {"ssn"}])
    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        return_value=(False, None),
    )
    @patch("ai_guardian.violations.command_context._origin_command_redactor")
    def test_unavailable_or_incomplete_pii_rules_fail_closed(
        self, mock_redactor, _mock_check, compiled_pii_types
    ):
        from ai_guardian.violations.command_context import sanitize_origin_command

        mock_redactor.return_value.compiled_pii_types = compiled_pii_types
        assert sanitize_origin_command("printf safe") is None
        mock_redactor.return_value.redact.assert_not_called()

    @pytest.mark.parametrize("pii_toml_content", [None, "invalid = ["])
    def test_missing_or_invalid_bundled_pii_rules_fail_closed(
        self, tmp_path, monkeypatch, pii_toml_content
    ):
        from ai_guardian.patterns import BUNDLED_FILES
        from ai_guardian.scanners import secret_scanning
        from ai_guardian.violations import command_context

        pii_path = tmp_path / "pii.toml"
        if pii_toml_content is None:
            pii_path = tmp_path / "missing-pii.toml"
        else:
            pii_path.write_text(pii_toml_content, encoding="utf-8")

        monkeypatch.setitem(BUNDLED_FILES, "pii", pii_path)
        monkeypatch.setattr(
            secret_scanning, "check_secrets", lambda *_a, **_kw: (False, None)
        )
        command_context._origin_command_redactor.cache_clear()
        try:
            assert command_context.sanitize_origin_command("echo 123-45-6789") is None
        finally:
            command_context._origin_command_redactor.cache_clear()

    def test_command_with_control_character_is_omitted(self):
        from ai_guardian.violations.command_context import sanitize_origin_command

        assert sanitize_origin_command("echo safe\x1b[31m") is None

    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        return_value=(False, None),
    )
    def test_command_with_pii_is_omitted(self, _mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        assert _sanitize_source_command("echo contact user@example.com") is None

    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        return_value=(False, None),
    )
    def test_bundled_secret_redactor_fails_closed_independently(self, _mock_check):
        from ai_guardian.hook_events.post_tool_use import _sanitize_source_command

        assert _sanitize_source_command("printf 'API_KEY=synthetic-test-value'") is None

    @patch(
        "ai_guardian.scanners.secret_scanning.check_secrets",
        return_value=(False, None),
    )
    @patch("ai_guardian.violations.command_context._origin_command_redactor")
    def test_inconsistent_redactor_result_fails_closed(
        self, mock_redactor, _mock_check
    ):
        from ai_guardian.violations.command_context import (
            _ORIGIN_COMMAND_PII_TYPES,
            sanitize_origin_command,
        )

        mock_redactor.return_value.compiled_pii_types = set(_ORIGIN_COMMAND_PII_TYPES)
        mock_redactor.return_value.redact.return_value = {
            "redacted_text": "[REDACTED]",
            "redactions": [],
        }

        assert sanitize_origin_command("printf secret-value") is None


class TestSourceCommandInViolationDicts:
    """Sensitive tool-result violations do not persist command details."""

    def test_pii_violation_omits_source_command(self):
        from ai_guardian.scanners.scan_result import ScanResult, generate_violation_id
        from ai_guardian.violations.log_violation import ScanContext, log_violation

        mock_logger = MagicMock()
        result = ScanResult(
            detected=True,
            violation_type="pii_detected",
            id=generate_violation_id(),
            file_path="tool_result:grep",
            line_number=1,
        )
        log_violation(
            result,
            ScanContext(),
            violation_logger=mock_logger,
            blocked_overrides={
                "source_command": "grep -rn 'pattern' src/",
                "command": "grep -rn 'pattern' src/",
            },
        )
        mock_logger.log_sensitive_finding.assert_called_once()
        assert mock_logger.log_sensitive_finding.call_args.kwargs == {
            "violation_type": "pii_detected",
            "severity": result.severity,
            "violation_id": result.id,
            "file_path": "tool_result:grep",
            "line_number": 1,
            "end_line": None,
            "start_column": None,
            "end_column": None,
            "source_context": None,
            "action_taken": "block",
            "redaction_status": "not_redacted",
            "allow_reason": None,
        }
        mock_logger.log_violation.assert_not_called()

    def test_pii_violation_omits_source_command_for_regular_files(self):
        from ai_guardian.scanners.scan_result import ScanResult, generate_violation_id
        from ai_guardian.violations.log_violation import ScanContext, log_violation

        mock_logger = MagicMock()
        result = ScanResult(
            detected=True,
            violation_type="pii_detected",
            id=generate_violation_id(),
            file_path="/home/user/data.txt",
            line_number=1,
        )
        log_violation(
            result,
            ScanContext(),
            violation_logger=mock_logger,
        )
        mock_logger.log_sensitive_finding.assert_called_once()
        mock_logger.log_violation.assert_not_called()
