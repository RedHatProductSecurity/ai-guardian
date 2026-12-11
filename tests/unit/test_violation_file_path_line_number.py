"""Tests that all violation log entries include file_path and line_number fields (Issue #349)."""

import json
import os
import stat
import tempfile
from types import SimpleNamespace
from unittest import mock

import pytest


class TestToolPermissionViolationFilePath:
    """Test that tool_permission violations include file_path for file-path tools."""

    @mock.patch("ai_guardian.violations.logger.ViolationLogger")
    @mock.patch("ai_guardian.tools.policy.HAS_VIOLATION_LOGGER", True)
    def test_file_path_present_for_read_tool(self, mock_vl_class):
        from ai_guardian.tools.policy import ToolPolicyChecker

        mock_logger = mock.MagicMock()
        mock_vl_class.return_value = mock_logger

        checker = ToolPolicyChecker(
            config={"permissions": {"enabled": True, "rules": []}}
        )
        checker._log_violation(
            tool_name="Read",
            check_value="/home/user/secret.txt",
            reason="blocked by policy",
            matcher="Read",
            hook_data={},
        )
        mock_logger.log_violation.assert_called_once()
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert blocked["file_path"] == "/home/user/secret.txt"

    @mock.patch("ai_guardian.violations.logger.ViolationLogger")
    @mock.patch("ai_guardian.tools.policy.HAS_VIOLATION_LOGGER", True)
    def test_file_path_present_for_write_tool(self, mock_vl_class):
        from ai_guardian.tools.policy import ToolPolicyChecker

        mock_logger = mock.MagicMock()
        mock_vl_class.return_value = mock_logger

        checker = ToolPolicyChecker(
            config={"permissions": {"enabled": True, "rules": []}}
        )
        checker._log_violation(
            tool_name="Write",
            check_value="/home/user/config.json",
            reason="blocked by policy",
            matcher="Write",
            hook_data={},
        )
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert blocked["file_path"] == "/home/user/config.json"

    @mock.patch("ai_guardian.violations.logger.ViolationLogger")
    @mock.patch("ai_guardian.tools.policy.HAS_VIOLATION_LOGGER", True)
    def test_file_path_present_for_edit_tool(self, mock_vl_class):
        from ai_guardian.tools.policy import ToolPolicyChecker

        mock_logger = mock.MagicMock()
        mock_vl_class.return_value = mock_logger

        checker = ToolPolicyChecker(
            config={"permissions": {"enabled": True, "rules": []}}
        )
        checker._log_violation(
            tool_name="Edit",
            check_value="/home/user/main.py",
            reason="blocked by policy",
            matcher="Edit",
            hook_data={},
        )
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert blocked["file_path"] == "/home/user/main.py"

    @mock.patch("ai_guardian.violations.logger.ViolationLogger")
    @mock.patch("ai_guardian.tools.policy.HAS_VIOLATION_LOGGER", True)
    def test_file_path_present_for_notebook_edit_tool(self, mock_vl_class):
        from ai_guardian.tools.policy import ToolPolicyChecker

        mock_logger = mock.MagicMock()
        mock_vl_class.return_value = mock_logger

        checker = ToolPolicyChecker(
            config={"permissions": {"enabled": True, "rules": []}}
        )
        checker._log_violation(
            tool_name="NotebookEdit",
            check_value="/home/user/notebook.ipynb",
            reason="blocked by policy",
            matcher="NotebookEdit",
            hook_data={},
        )
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert blocked["file_path"] == "/home/user/notebook.ipynb"

    @mock.patch("ai_guardian.violations.logger.ViolationLogger")
    @mock.patch("ai_guardian.tools.policy.HAS_VIOLATION_LOGGER", True)
    def test_file_path_none_for_bash_tool(self, mock_vl_class):
        from ai_guardian.tools.policy import ToolPolicyChecker

        mock_logger = mock.MagicMock()
        mock_vl_class.return_value = mock_logger

        checker = ToolPolicyChecker(
            config={"permissions": {"enabled": True, "rules": []}}
        )
        checker._log_violation(
            tool_name="Bash",
            check_value="rm -rf /",
            reason="blocked by policy",
            matcher="Bash",
            hook_data={},
        )
        call_kwargs = mock_logger.log_violation.call_args[1]
        blocked = call_kwargs["blocked"]
        assert blocked.get("file_path") is None
        assert "tool_value" not in blocked
        assert call_kwargs["origin_command"] == "rm -rf /"

    @mock.patch("ai_guardian.violations.logger.ViolationLogger")
    @mock.patch("ai_guardian.tools.policy.HAS_VIOLATION_LOGGER", True)
    def test_file_path_none_for_skill_tool(self, mock_vl_class):
        from ai_guardian.tools.policy import ToolPolicyChecker

        mock_logger = mock.MagicMock()
        mock_vl_class.return_value = mock_logger

        checker = ToolPolicyChecker(
            config={"permissions": {"enabled": True, "rules": []}}
        )
        checker._log_violation(
            tool_name="Skill",
            check_value="some-skill",
            reason="blocked by policy",
            matcher="Skill",
            hook_data={},
        )
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert blocked.get("file_path") is None


class TestViolationFilePath:
    """Test that violations include file_path via log_violation() + ScanResult."""

    def test_file_path_in_blocked(self):
        from ai_guardian.scanners.scan_result import ScanResult, generate_violation_id
        from ai_guardian.violations.log_violation import ScanContext, log_violation

        mock_logger = mock.MagicMock()
        result = ScanResult(
            detected=True,
            violation_type="prompt_injection",
            id=generate_violation_id(),
            severity="high",
            file_path="/full/path/malicious.md",
        )
        log_violation(result, ScanContext(), violation_logger=mock_logger)
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert blocked["file_path"] == "/full/path/malicious.md"

    def test_file_path_none_when_not_set(self):
        from ai_guardian.scanners.scan_result import ScanResult, generate_violation_id
        from ai_guardian.violations.log_violation import ScanContext, log_violation

        mock_logger = mock.MagicMock()
        result = ScanResult(
            detected=True,
            violation_type="prompt_injection",
            id=generate_violation_id(),
            severity="high",
        )
        log_violation(result, ScanContext(), violation_logger=mock_logger)
        blocked = mock_logger.log_violation.call_args[1]["blocked"]
        assert "file_path" not in blocked

    def test_jailbreak_violation_type_and_file_path(self):
        from ai_guardian.scanners.scan_result import ScanResult, generate_violation_id
        from ai_guardian.violations.log_violation import ScanContext, log_violation

        mock_logger = mock.MagicMock()
        result = ScanResult(
            detected=True,
            violation_type="jailbreak_detected",
            id=generate_violation_id(),
            severity="high",
            file_path="/repo/evil.py",
        )
        log_violation(result, ScanContext(), violation_logger=mock_logger)
        call_kwargs = mock_logger.log_violation.call_args[1]
        assert call_kwargs["violation_type"] == "jailbreak_detected"
        assert call_kwargs["blocked"]["file_path"] == "/repo/evil.py"


class TestSecretRedactionViolationFields:
    """Test that secret_redaction violations include file_path and line_number."""

    def test_fields_present(self):
        from ai_guardian.violations.logger import ViolationLogger

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": tmp}):
                vl = ViolationLogger()
                vl.log_violation(
                    violation_type="secret_redaction",
                    blocked={
                        "tool": "Read",
                        "file_path": None,
                        "line_number": None,
                        "redaction_count": 2,
                        "redacted_types": ["api_key", "password"],
                    },
                    context={"action": "redacted", "mode": "redact"},
                )
                violations = vl.get_recent_violations(limit=10)
                assert len(violations) == 1
                blocked = violations[0]["blocked"]
                assert "file_path" in blocked
                assert "line_number" in blocked


class TestSensitiveViolationHistory:
    """Sensitive detections retain safe locators, never finding content."""

    @staticmethod
    def _allow_synthetic_paths(monkeypatch):
        from ai_guardian.violations import command_context

        monkeypatch.setattr(
            command_context, "_source_path_is_verified_safe", lambda _value: True
        )

    def test_path_validation_uses_bundled_checks_without_external_scanner(self):
        from ai_guardian.violations.command_context import sanitize_sensitive_file_path

        with mock.patch(
            "ai_guardian.scanners.secret_scanning.check_secrets",
            side_effect=AssertionError("path validation must not spawn a scanner"),
        ):
            assert sanitize_sensitive_file_path("/repo/src/data.csv") == (
                "/repo/src/data.csv"
            )
            assert (
                sanitize_sensitive_file_path("/repo/person@example.test/data.csv")
                is None
            )

    def test_path_validation_rejects_known_directories_but_keeps_files_and_remote_paths(
        self, monkeypatch, tmp_path
    ):
        self._allow_synthetic_paths(monkeypatch)
        from ai_guardian.violations.command_context import sanitize_sensitive_file_path

        source_file = tmp_path / "source.txt"
        source_file.write_text("safe", encoding="utf-8")
        source_directory = tmp_path / "project"
        source_directory.mkdir()
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(tmp_path)
        )

        assert sanitize_sensitive_file_path(str(source_file)) == str(source_file)
        assert sanitize_sensitive_file_path(str(source_directory)) is None
        assert (
            sanitize_sensitive_file_path("/remote/runtime/project/source.txt")
            == "/remote/runtime/project/source.txt"
        )

    def test_directory_probe_uses_active_project_for_relative_paths(
        self, monkeypatch, tmp_path
    ):
        from ai_guardian.violations.command_context import has_usable_source_file

        project = tmp_path / "project"
        project.mkdir()
        (project / "directory").mkdir()
        (project / "file.txt").write_text("safe", encoding="utf-8")
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(project)
        )

        assert not has_usable_source_file(str(project))
        assert not has_usable_source_file("directory")
        assert has_usable_source_file("file.txt")
        assert has_usable_source_file("missing.txt")

    def test_outside_paths_are_not_probed(self, monkeypatch, tmp_path):
        from ai_guardian.violations.command_context import has_usable_source_file

        project = tmp_path / "project"
        project.mkdir()
        sibling = tmp_path / "project-sibling"
        sibling.mkdir()
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(project)
        )
        paths = [
            str(sibling),
            "../project-sibling",
            str(tmp_path / "remote" / "file.txt"),
            r"\\server\share\directory",
            "//server/share/directory",
        ]
        if os.name != "nt":
            paths.extend([r"C:\remote\file.txt", r"\remote\file.txt"])
        with (
            mock.patch(
                "os.stat", side_effect=AssertionError("unexpected metadata probe")
            ),
            mock.patch(
                "os.lstat", side_effect=AssertionError("unexpected metadata probe")
            ),
        ):
            for path in paths:
                assert has_usable_source_file(path)

    def test_directory_probe_preserves_workspace_case(self, monkeypatch, tmp_path):
        from ai_guardian.violations.command_context import has_usable_source_file

        project = tmp_path / "CaseSensitiveProject"
        project.mkdir()
        directory = project / "Directory"
        directory.mkdir()
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(project)
        )
        with (
            mock.patch("os.path.normcase", side_effect=lambda value: value.lower()),
            mock.patch("os.lstat", wraps=os.lstat) as probe,
        ):
            assert not has_usable_source_file(str(directory))
        assert [call.args[0] for call in probe.call_args_list] == [
            str(project),
            str(directory),
        ]

    def test_directory_probe_stops_at_symlink(self, monkeypatch, tmp_path):
        from ai_guardian.violations.command_context import has_usable_source_file

        project = tmp_path / "project"
        project.mkdir()
        outside = tmp_path / "outside"
        outside.mkdir()
        (outside / "directory").mkdir()
        link = project / "link"
        try:
            link.symlink_to(outside, target_is_directory=True)
        except (OSError, NotImplementedError):
            pytest.skip("directory symlinks are unavailable")
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(project)
        )
        with mock.patch("os.lstat", wraps=os.lstat) as probe:
            assert has_usable_source_file(str(link / "directory"))
            assert has_usable_source_file(str(link / ".." / "directory"))
        assert str(link / "directory") not in [
            str(call.args[0]) for call in probe.call_args_list
        ]

    def test_directory_probe_stops_at_reparse_point(self, monkeypatch, tmp_path):
        from ai_guardian.violations.command_context import has_usable_source_file

        project = tmp_path / "project"
        project.mkdir()
        junction = project / "junction"
        junction.mkdir()
        (junction / "directory").mkdir()
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(project)
        )
        real_lstat = os.lstat

        def fake_lstat(path):
            if os.path.normcase(str(path)) == os.path.normcase(str(junction)):
                return SimpleNamespace(
                    st_mode=stat.S_IFDIR,
                    st_file_attributes=stat.FILE_ATTRIBUTE_REPARSE_POINT,
                )
            assert os.path.normcase(str(path)) == os.path.normcase(str(project))
            return real_lstat(path)

        with mock.patch("os.lstat", side_effect=fake_lstat):
            assert has_usable_source_file(str(junction / "directory"))

    def test_filesystem_root_does_not_grant_unbounded_probe_scope(self, monkeypatch):
        from ai_guardian.violations.command_context import has_usable_source_file

        root = os.path.abspath(os.sep)
        monkeypatch.setattr("ai_guardian.config.utils.get_project_dir", lambda: root)
        with (
            mock.patch(
                "os.stat", side_effect=AssertionError("unexpected metadata probe")
            ),
            mock.patch(
                "os.lstat", side_effect=AssertionError("unexpected metadata probe")
            ),
        ):
            assert has_usable_source_file(os.path.join(root, "directory"))

    def test_foreign_project_root_does_not_authorize_local_probes(self, monkeypatch):
        from ai_guardian.violations.command_context import has_usable_source_file

        roots = [r"\\server\share\project", "//server/share/project"]
        if os.name != "nt":
            roots.append(r"C:\remote\project")
        for root in roots:
            monkeypatch.setattr(
                "ai_guardian.config.utils.get_project_dir", lambda: root
            )
            with (
                mock.patch(
                    "os.stat", side_effect=AssertionError("unexpected metadata probe")
                ),
                mock.patch(
                    "os.lstat", side_effect=AssertionError("unexpected metadata probe")
                ),
            ):
                assert has_usable_source_file("file.txt")

    def test_inaccessible_source_stays_unresolved(self, monkeypatch, tmp_path):
        from ai_guardian.violations.command_context import has_usable_source_file

        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(tmp_path)
        )
        with mock.patch("os.lstat", side_effect=PermissionError("unavailable")):
            assert has_usable_source_file("file.txt")

    def test_sensitive_history_uses_tool_output_for_directory_coordinates(
        self, monkeypatch, tmp_path
    ):
        self._allow_synthetic_paths(monkeypatch)
        from ai_guardian.violations.logger import ViolationLogger

        source_directory = tmp_path / "project"
        source_directory.mkdir()
        monkeypatch.setattr(
            "ai_guardian.config.utils.get_project_dir", lambda: str(tmp_path)
        )
        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            vl = ViolationLogger()
            vl.log_violation(
                violation_type="pii_detected",
                blocked={
                    "tool": "Read",
                    "hook": "PostToolUse",
                    "file_path": str(source_directory),
                    "line_number": 857,
                    "start_column": 24,
                    "end_column": 66,
                    "pii_count": 1,
                    "pii_types": ["email"],
                },
                context={"action": "allow", "hook_event": "posttooluse"},
            )
            violations = vl.get_recent_violations(limit=10)

        assert len(violations) == 1
        assert violations[0]["blocked"] == {
            "source_context": "tool_output",
            "line_number": 857,
            "start_column": 24,
            "end_column": 66,
        }

    def test_pretooluse_pii_retains_safe_path(self, monkeypatch):
        self._allow_synthetic_paths(monkeypatch)
        from ai_guardian.violations.logger import ViolationLogger

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": tmp}):
                vl = ViolationLogger()
                vl.log_violation(
                    violation_type="pii_detected",
                    blocked={
                        "tool": "Read",
                        "hook": "PreToolUse",
                        "file_path": "/home/user/data.csv",
                        "line_number": None,
                        "pii_count": 3,
                        "pii_types": ["email", "phone"],
                    },
                    context={"action": "block", "hook_event": "pretooluse"},
                )
                violations = vl.get_recent_violations(limit=10)
                assert len(violations) == 1
                assert violations[0]["violation_type"] == "sensitive_finding"
                assert violations[0]["blocked"] == {"file_path": "/home/user/data.csv"}
                assert "context" not in violations[0]

    def test_posttooluse_pii_retains_fixed_source_context(self, monkeypatch):
        self._allow_synthetic_paths(monkeypatch)
        from ai_guardian.violations.logger import ViolationLogger

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": tmp}):
                vl = ViolationLogger()
                vl.log_violation(
                    violation_type="pii_detected",
                    blocked={
                        "tool": "Bash",
                        "hook": "PostToolUse",
                        "file_path": None,
                        "line_number": None,
                        "pii_count": 1,
                        "pii_types": ["ssn"],
                    },
                    context={"action": "block", "hook_event": "posttooluse"},
                )
                violations = vl.get_recent_violations(limit=10)
                assert len(violations) == 1
                assert violations[0]["violation_type"] == "sensitive_finding"
                assert violations[0]["blocked"] == {"source_context": "tool_output"}
                assert "context" not in violations[0]


class TestConfigFileExfilViolationFields:
    """Test that config_file_exfil violations include line_number field."""

    def test_line_number_present(self):
        from ai_guardian.violations.logger import ViolationLogger

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": tmp}):
                vl = ViolationLogger()
                vl.log_violation(
                    violation_type="config_file_exfil",
                    blocked={
                        "file_path": "/etc/shadow",
                        "line_number": None,
                        "reason": "config exfiltration",
                        "details": "sensitive config file",
                    },
                    context={"hook_event": "pretooluse"},
                    severity="critical",
                )
                violations = vl.get_recent_violations(limit=10)
                assert len(violations) == 1
                blocked = violations[0]["blocked"]
                assert blocked["file_path"] == "/etc/shadow"
                assert "line_number" in blocked


class TestSecretDetectedViolationFields:
    """Verify secret history keeps safe locations but omits finding details."""

    def test_secret_retains_safe_path_and_position_only(self, monkeypatch):
        TestSensitiveViolationHistory._allow_synthetic_paths(monkeypatch)
        from ai_guardian.violations.logger import ViolationLogger

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": tmp}):
                vl = ViolationLogger()
                vl.log_violation(
                    violation_type="secret_detected",
                    blocked={
                        "file_path": "/repo/config.py",
                        "source": "file",
                        "secret_type": "aws-access-key",
                        "reason": "Gitleaks detected sensitive information",
                        "line_number": 42,
                        "end_line": 42,
                    },
                    context={
                        "ide_type": "claude_code",
                        "hook_event": "pretooluse",
                        "project_path": "/repo",
                    },
                    severity="critical",
                )
                violations = vl.get_recent_violations(limit=10)
                assert len(violations) == 1
                assert violations[0]["violation_type"] == "sensitive_finding"
                assert violations[0]["blocked"] == {
                    "file_path": "/repo/config.py",
                    "line_number": 42,
                    "end_line": 42,
                }
                assert "context" not in violations[0]


class TestViolationHistoryFilePathFields:
    """Non-sensitive violation entries preserve their file-path metadata."""

    def _log_and_get_entry(
        self, violation_type, blocked, context=None, severity="warning"
    ):
        from ai_guardian.violations.logger import ViolationLogger

        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": tmp}):
                vl = ViolationLogger()
                vl.log_violation(
                    violation_type=violation_type,
                    blocked=blocked,
                    context=context or {},
                    severity=severity,
                )
                violations = vl.get_recent_violations(limit=10)
                assert len(violations) == 1
                return violations[0]

    def _log_and_get(self, violation_type, blocked, context=None, severity="warning"):
        return self._log_and_get_entry(
            violation_type, blocked, context=context, severity=severity
        )["blocked"]

    def test_tool_permission_has_file_path_key(self):
        blocked = self._log_and_get(
            "tool_permission",
            {
                "tool_name": "Read",
                "tool_value": "/etc/passwd",
                "file_path": "/etc/passwd",
                "matcher": "Read",
                "reason": "denied",
            },
        )
        assert "file_path" in blocked

    def test_directory_blocking_has_file_path_key(self):
        blocked = self._log_and_get(
            "directory_blocking",
            {
                "file_path": "/repo/.secrets/key",
                "denied_directory": "/repo/.secrets",
                "reason": ".ai-read-deny marker found",
                "exclusion_overridden": False,
            },
        )
        assert "file_path" in blocked

    def test_secret_detected_retains_safe_location(self, monkeypatch):
        TestSensitiveViolationHistory._allow_synthetic_paths(monkeypatch)
        entry = self._log_and_get_entry(
            "secret_detected",
            {
                "file_path": "/repo/config.py",
                "source": "file",
                "secret_type": "generic",
                "reason": "detected",
                "line_number": 10,
            },
            severity="critical",
        )
        assert entry["violation_type"] == "sensitive_finding"
        assert entry["blocked"] == {
            "file_path": "/repo/config.py",
            "line_number": 10,
        }

    def test_prompt_injection_has_file_path_key(self):
        blocked = self._log_and_get(
            "prompt_injection",
            {
                "file_path": "/repo/readme.md",
                "source": "file",
                "pattern": "test",
                "confidence": 0.95,
                "method": "heuristic",
                "reason": "detected",
            },
            severity="high",
        )
        assert "file_path" in blocked

    def test_jailbreak_detected_has_file_path_key(self):
        blocked = self._log_and_get(
            "jailbreak_detected",
            {
                "file_path": "/repo/evil.py",
                "source": "file",
                "pattern": "test",
                "confidence": 0.95,
                "method": "heuristic",
                "reason": "detected",
            },
            severity="high",
        )
        assert "file_path" in blocked

    def test_secret_redaction_has_file_path_key(self):
        blocked = self._log_and_get(
            "secret_redaction",
            {
                "tool": "Read",
                "file_path": None,
                "line_number": None,
                "redaction_count": 1,
                "redacted_types": ["api_key"],
            },
        )
        assert "file_path" in blocked
        assert "line_number" in blocked

    def test_pii_detected_retains_safe_location(self, monkeypatch):
        TestSensitiveViolationHistory._allow_synthetic_paths(monkeypatch)
        entry = self._log_and_get_entry(
            "pii_detected",
            {
                "tool": "Read",
                "hook": "PreToolUse",
                "file_path": "/repo/data.csv",
                "line_number": None,
                "pii_count": 1,
                "pii_types": ["email"],
            },
        )
        assert entry["violation_type"] == "sensitive_finding"
        assert entry["blocked"] == {"file_path": "/repo/data.csv"}

    def test_config_file_exfil_has_file_path_key(self):
        blocked = self._log_and_get(
            "config_file_exfil",
            {
                "file_path": "/etc/shadow",
                "line_number": None,
                "reason": "exfil",
                "details": "sensitive",
            },
            severity="critical",
        )
        assert "file_path" in blocked
        assert "line_number" in blocked

    def test_ssrf_blocked_has_file_path_key_via_tool_policy(self):
        blocked = self._log_and_get(
            "ssrf_blocked",
            {
                "tool_name": "Bash",
                "tool_value": "curl http://169.254.169.254",
                "file_path": None,
                "matcher": "Bash",
                "reason": "SSRF",
            },
        )
        assert "file_path" in blocked


class TestSecretRedactorLineNumber:
    """Test that SecretRedactor.redact() includes line_number in redaction entries (Issue #359)."""

    def test_line_number_on_first_line(self):
        """PII on line 1 should return line_number=1."""
        from ai_guardian.scanners.secret_redactor import SecretRedactor

        redactor = SecretRedactor(
            config={"enabled": True},
            pii_config={"enabled": True, "pii_types": ["email"]},
            pii_only=True,
        )
        result = redactor.redact("contact: user@example.com")
        redactions = result.get("redactions", [])
        assert len(redactions) >= 1
        assert redactions[0]["line_number"] == 1
        assert "column" in redactions[0]

    def test_line_number_on_third_line(self):
        """PII on line 3 should return line_number=3."""
        from ai_guardian.scanners.secret_redactor import SecretRedactor

        redactor = SecretRedactor(
            config={"enabled": True},
            pii_config={"enabled": True, "pii_types": ["email"]},
            pii_only=True,
        )
        text = "line one\nline two\ncontact: user@example.com\nline four"
        result = redactor.redact(text)
        redactions = result.get("redactions", [])
        assert len(redactions) >= 1
        assert redactions[0]["line_number"] == 3
        assert redactions[0]["column"] == len("contact: ") + 1

    def test_line_number_multiple_redactions(self):
        """Multiple PII items on different lines should each have correct line_number."""
        from ai_guardian.scanners.secret_redactor import SecretRedactor

        redactor = SecretRedactor(
            config={"enabled": True},
            pii_config={"enabled": True, "pii_types": ["email"]},
            pii_only=True,
        )
        text = "email: alice@example.com\nno pii here\nemail: bob@example.com"
        result = redactor.redact(text)
        redactions = result.get("redactions", [])
        assert len(redactions) >= 2
        line_numbers = [r["line_number"] for r in redactions]
        assert 1 in line_numbers
        assert 3 in line_numbers

    def test_column_position_correct(self):
        """Column should be the 1-based position within the line."""
        from ai_guardian.scanners.secret_redactor import SecretRedactor

        redactor = SecretRedactor(
            config={"enabled": True},
            pii_config={"enabled": True, "pii_types": ["email"]},
            pii_only=True,
        )
        text = "first line\nsecond: user@example.com"
        result = redactor.redact(text)
        redactions = result.get("redactions", [])
        assert len(redactions) >= 1
        r = redactions[0]
        assert r["line_number"] == 2
        assert r["column"] == len("second: ") + 1


class TestPIIWarningMessageFilePathLineNumber:
    """Test that _scan_for_pii warning message includes file_path and line numbers (#1010)."""

    def test_warning_includes_file_path(self):
        from ai_guardian.hook_processing import _scan_for_pii

        text = "My SSN is 123-45-6789"
        pii_config = {"enabled": True, "pii_types": ["ssn"], "action": "block"}
        has_pii, _, _, warning = _scan_for_pii(
            text, pii_config, file_path="/repo/data.csv"
        )
        assert has_pii
        assert "File: /repo/data.csv" in warning

    def test_warning_includes_line_numbers(self):
        from ai_guardian.hook_processing import _scan_for_pii

        text = "line one\nline two\nMy email is user@example.com\nline four"
        pii_config = {"enabled": True, "pii_types": ["email"], "action": "block"}
        has_pii, _, _, warning = _scan_for_pii(
            text, pii_config, file_path="/repo/data.txt"
        )
        assert has_pii
        assert "(line " in warning

    def test_warning_no_file_path_omits_file_line(self):
        from ai_guardian.hook_processing import _scan_for_pii

        text = "My SSN is 123-45-6789"
        pii_config = {"enabled": True, "pii_types": ["ssn"], "action": "block"}
        has_pii, _, _, warning = _scan_for_pii(text, pii_config)
        assert has_pii
        assert "File:" not in warning
        assert "PII DETECTED" in warning

    def test_warning_long_path_truncated(self):
        from ai_guardian.hook_processing import _scan_for_pii

        long_path = "/very/long/" + "x" * 150 + "/data.csv"
        text = "My SSN is 123-45-6789"
        pii_config = {"enabled": True, "pii_types": ["ssn"], "action": "block"}
        has_pii, _, _, warning = _scan_for_pii(text, pii_config, file_path=long_path)
        assert has_pii
        assert "..." in warning
        assert long_path not in warning

    def test_warning_multiple_types_on_different_lines(self):
        from ai_guardian.hook_processing import _scan_for_pii

        text = "SSN: 123-45-6789\nno pii\nemail: user@example.com"
        pii_config = {"enabled": True, "pii_types": ["ssn", "email"], "action": "block"}
        has_pii, _, redactions, warning = _scan_for_pii(
            text, pii_config, file_path="/repo/data.txt"
        )
        assert has_pii
        assert "File: /repo/data.txt" in warning
        assert "(line " in warning


class TestPIIViolationLineNumberPopulated:
    """Test that PII violation logging populates line_number from redactions (Issue #359)."""

    @mock.patch("ai_guardian.config.loaders._load_pii_config")
    @mock.patch("ai_guardian.scanners.secret_scanning.check_secrets")
    @mock.patch("ai_guardian.config.loaders._load_secret_scanning_config")
    @mock.patch("ai_guardian.config.loaders._load_prompt_injection_config")
    def test_pretooluse_pii_line_number_populated(
        self, mock_pi, mock_ss, mock_gitleaks, mock_pii
    ):
        """PreToolUse PII violations should have actual line_number, not None."""
        from io import StringIO

        mock_pi.return_value = (None, None)
        mock_ss.return_value = (None, None)
        mock_gitleaks.return_value = (False, None)
        mock_pii.return_value = (
            {
                "enabled": True,
                "pii_types": ["email"],
                "action": "block",
                "ignore_files": [],
                "ignore_tools": [],
            },
            None,
        )

        file_content = "line one\nline two\ncontact: user@example.com\nline four"
        hook_data = {
            "hook_event_name": "PreToolUse",
            "tool_name": "Read",
            "tool_input": {"file_path": "/tmp/test_data.txt", "content": file_content},
        }

        with mock.patch(
            "ai_guardian.hook_events.post_tool_use.ViolationLogger"
        ) as mock_vl_class:
            mock_logger = mock.MagicMock()
            mock_vl_class.return_value = mock_logger

            with mock.patch(
                "ai_guardian.hook_processing.extract_file_content_from_tool"
            ) as mock_extract:
                mock_extract.return_value = (
                    file_content,
                    "test_data.txt",
                    "/tmp/test_data.txt",
                    False,
                    None,
                    None,
                )

                with mock.patch("sys.stdin", StringIO(json.dumps(hook_data))):
                    import ai_guardian

                    ai_guardian.process_hook_input()

            if mock_logger.log_violation.called:
                for call in mock_logger.log_violation.call_args_list:
                    kwargs = call[1] if call[1] else {}
                    if kwargs.get("violation_type") == "pii_detected":
                        blocked = kwargs["blocked"]
                        assert (
                            blocked["line_number"] is not None
                        ), f"Expected line_number to be populated, got None. blocked={blocked}"
                        assert (
                            blocked["line_number"] == 3
                        ), f"Expected line_number=3, got {blocked['line_number']}"
                        break
