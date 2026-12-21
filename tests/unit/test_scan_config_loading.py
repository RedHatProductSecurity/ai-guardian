"""Tests for load_scanner_config and scan endpoint config loading (#1797).

Verifies that scan CLI, Web Console, MCP, and daemon scan endpoints all load
merged global + project config with .aiguardignore.toml paths merged
into scanner sections.
"""

from unittest.mock import patch, MagicMock
import json
from types import SimpleNamespace

from ai_guardian.config.loaders import load_scanner_config


def _mock_config_file(config_dict):
    return patch(
        "ai_guardian.config.loaders._load_config_file",
        return_value=(config_dict, None),
    )


def _mock_config_file_error(error_msg):
    return patch(
        "ai_guardian.config.loaders._load_config_file",
        return_value=(None, error_msg),
    )


def _mock_aiguardignore(ignore_map):
    """Mock .aiguardignore.toml to return ignore paths per scanner type."""

    def fake_get_ignore_paths(scanner_type, project_root=None):
        return ignore_map.get(scanner_type, [])

    return patch(
        "ai_guardian.config.loaders._aiguardignore_cfg.get_ignore_paths",
        side_effect=fake_get_ignore_paths,
    )


class TestLoadScannerConfig:
    """Tests for the load_scanner_config() function."""

    def test_returns_empty_dict_when_no_config(self):
        with _mock_config_file(None):
            config = load_scanner_config(project_root="/tmp/test")
            assert config == {}

    def test_returns_empty_dict_on_error(self):
        with _mock_config_file_error("File not found"):
            config = load_scanner_config(project_root="/tmp/test")
            assert config == {}

    def test_returns_merged_config(self):
        base = {
            "secret_scanning": {"enabled": True, "allowlist_patterns": ["test.*"]},
            "scan_pii": {"enabled": False},
        }
        with _mock_config_file(base):
            with patch("ai_guardian.config.loaders.HAS_AIGUARDIGNORE", False):
                config = load_scanner_config(project_root="/tmp/test")
                assert config["secret_scanning"]["enabled"] is True
                assert config["secret_scanning"]["allowlist_patterns"] == ["test.*"]
                assert config["scan_pii"]["enabled"] is False

    def test_aiguardignore_merged_into_sections(self):
        base = {
            "secret_scanning": {"enabled": True, "ignore_files": ["existing.txt"]},
        }
        ignore_map = {
            "secret_scanning": ["*.log", "vendor/**"],
            "scan_pii": ["data/**"],
        }
        with _mock_config_file(base):
            with _mock_aiguardignore(ignore_map):
                with patch("ai_guardian.config.loaders.HAS_AIGUARDIGNORE", True):
                    config = load_scanner_config(project_root="/tmp/test")

        assert config["secret_scanning"]["ignore_files"] == [
            "existing.txt",
            "*.log",
            "vendor/**",
        ]
        assert config["scan_pii"]["ignore_files"] == ["data/**"]

    def test_aiguardignore_creates_section_when_missing(self):
        base = {}
        ignore_map = {"prompt_injection": ["prompts/**"]}
        with _mock_config_file(base):
            with _mock_aiguardignore(ignore_map):
                with patch("ai_guardian.config.loaders.HAS_AIGUARDIGNORE", True):
                    config = load_scanner_config(project_root="/tmp/test")

        assert config["prompt_injection"]["ignore_files"] == ["prompts/**"]

    def test_no_aiguardignore_leaves_config_unchanged(self):
        base = {"secret_scanning": {"enabled": True}}
        with _mock_config_file(base):
            with patch("ai_guardian.config.loaders.HAS_AIGUARDIGNORE", False):
                config = load_scanner_config(project_root="/tmp/test")

        assert config == {"secret_scanning": {"enabled": True}}

    def test_project_root_passed_to_aiguardignore(self):
        base = {}
        with _mock_config_file(base):
            with patch("ai_guardian.config.loaders.HAS_AIGUARDIGNORE", True):
                with patch(
                    "ai_guardian.config.loaders._aiguardignore_cfg.get_ignore_paths",
                    return_value=[],
                ) as mock_get:
                    load_scanner_config(project_root="/my/project")
                    calls = mock_get.call_args_list
                    for call in calls:
                        from pathlib import Path

                        assert call.kwargs.get("project_root") == Path("/my/project")


class TestScanCommandConfigLoading:
    """Tests that scan_command uses load_scanner_config."""

    @staticmethod
    def _make_scan_args(tmp_path, **overrides):
        args = MagicMock()
        args.verbose = False
        args.config = None
        args.path = str(tmp_path)
        args.text = None
        args.output = None
        args.format = "text"
        args.diff = False
        args.diff_range = None
        args.pr = None
        args.mr = None
        args.stdin_diff = False
        args.changed_lines_only = False
        args.base = None
        args.staged = False
        args.agent_configs = False
        args.include = None
        args.exclude = None
        args.config_only = False
        args.sarif_output = None
        args.json_output = None
        args.exit_code = False
        args.log_violations = False
        for k, v in overrides.items():
            setattr(args, k, v)
        return args

    def test_scan_command_loads_merged_config(self, tmp_path):
        from ai_guardian.scanners.file_scanner import scan_command

        args = self._make_scan_args(tmp_path)

        test_config = {"secret_scanning": {"enabled": False}}
        with patch(
            "ai_guardian.config.loaders.load_scanner_config",
            return_value=test_config,
        ) as mock_load:
            with patch(
                "ai_guardian.scanners.file_scanner.FileScanner"
            ) as mock_scanner_cls:
                mock_scanner_cls.return_value.scan_directory.return_value = []
                scan_command(args)

        mock_load.assert_called_once_with(project_root=tmp_path)
        mock_scanner_cls.assert_called_once_with(config=test_config, verbose=False)

    def test_scan_command_config_flag_uses_user_file(self, tmp_path):
        from ai_guardian.scanners.file_scanner import scan_command

        user_config_file = tmp_path / "custom.json"
        user_config_file.write_text(json.dumps({"scan_pii": {"enabled": True}}))

        args = self._make_scan_args(tmp_path, config=str(user_config_file))

        with patch("ai_guardian.scanners.file_scanner.FileScanner") as mock_scanner_cls:
            mock_scanner_cls.return_value.scan_directory.return_value = []
            scan_command(args)

        actual_config = mock_scanner_cls.call_args.kwargs["config"]
        assert actual_config["scan_pii"]["enabled"] is True

    def test_scan_command_uses_canonical_directory_runner(self, tmp_path):
        from ai_guardian.scanners.file_scanner import scan_command

        args = self._make_scan_args(tmp_path)
        scanner = MagicMock()
        with patch(
            "ai_guardian.scanners.file_scanner.run_directory_scan",
            return_value=SimpleNamespace(findings=[], scanner=scanner),
        ) as mock_runner:
            assert scan_command(args) == 0

        mock_runner.assert_called_once_with(
            path=str(tmp_path),
            config=None,
            include_patterns=None,
            exclude_patterns=None,
            config_only=False,
            verbose=False,
        )

    def test_cli_and_mcp_share_target_config_and_ignore_rules(
        self, tmp_path, monkeypatch
    ):
        from ai_guardian.mcp.server import create_server
        from ai_guardian.scanners.file_scanner import FileScanner, scan_command
        from ai_guardian.config.loaders import _clear_config_cache

        project = tmp_path / "target"
        other = tmp_path / "other"
        project.mkdir()
        other.mkdir()
        config_path = project / ".ai-guardian" / "ai-guardian.json"
        config_path.parent.mkdir()
        config_path.write_text('{"secret_scanning": {"enabled": true}}')
        (project / ".aiguardignore.toml").write_text(
            '[allowlist]\npaths = ["ignored.py"]\n'
        )
        (project / "hit.py").write_text("hit")
        (project / "ignored.py").write_text("ignored")

        def fake_scan_file(scanner, file_path, _base_path):
            assert scanner.config["secret_scanning"]["enabled"] is True
            assert "ignored.py" in scanner.config["secret_scanning"]["ignore_files"]
            if file_path.name == "hit.py":
                scanner.findings.append(
                    {"rule_id": "TEST-001", "file_path": str(file_path)}
                )

        monkeypatch.chdir(other)
        output_path = project / "cli-results.json"
        args = self._make_scan_args(project, json_output=str(output_path))
        with (
            patch(
                "ai_guardian.config.loaders.get_config_dir",
                return_value=tmp_path / "global",
            ),
            patch.object(
                FileScanner, "_scan_file", autospec=True, side_effect=fake_scan_file
            ),
        ):
            _clear_config_cache()
            assert scan_command(args) == 0
            cli_findings = json.loads(output_path.read_text())

            server = create_server()
            tool = server._tool_manager._tools["scan_directory"]
            mcp_result = tool.fn(path=str(project))
            _clear_config_cache()

        assert len(cli_findings) == 1
        assert cli_findings[0]["rule_id"] == "TEST-001"
        assert mcp_result["violations"] == 1
        assert mcp_result["by_type"] == {"TEST-001": 1}
