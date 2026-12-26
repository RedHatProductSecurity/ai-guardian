#!/usr/bin/env python3
"""
Tests for setup command functionality.
"""

import json
import os
import plistlib
import sys
from copy import deepcopy
from pathlib import Path
from unittest import mock

import pytest
from packaging.requirements import Requirement

try:
    import tomllib
except ImportError:
    import tomli as tomllib  # type: ignore

from ai_guardian.config.utils import get_config_dir
from ai_guardian.constants import CODEX_COVERAGE_NOTE, MANAGED_HOOK_EVENTS_BY_IDE
from ai_guardian.setup import (
    IDESetup,
    setup_hooks,
    _create_vbs_wrapper,
    _is_ai_guardian_command,
    _resolve_binary_path,
    _substitute_command,
    _upgrade_ide_flag,
    _walk_commands,
)


def test_onnxruntime_markers_select_available_wheels():
    """Select an ONNX Runtime pin only where its published wheel is usable."""
    project = Path(__file__).resolve().parents[2] / "pyproject.toml"
    dependencies = tomllib.loads(project.read_text(encoding="utf-8"))["project"][
        "dependencies"
    ]
    requirements = [
        Requirement(dependency)
        for dependency in dependencies
        if dependency.startswith("onnxruntime")
    ]

    cases = [
        (
            {
                "python_version": "3.10",
                "sys_platform": "linux",
                "platform_machine": "x86_64",
                "platform_release": "6.17.0-1022-azure",
            },
            "==1.23.2",
        ),
        (
            {
                "python_version": "3.12",
                "sys_platform": "linux",
                "platform_machine": "x86_64",
                "platform_release": "6.17.0-1022-azure",
            },
            "==1.29.0",
        ),
        (
            {
                "python_version": "3.13",
                "sys_platform": "darwin",
                "platform_machine": "x86_64",
                "platform_release": "23.6.0",
            },
            "==1.23.2",
        ),
        (
            {
                "python_version": "3.13",
                "sys_platform": "darwin",
                "platform_machine": "arm64",
                "platform_release": "22.6.0",
            },
            "==1.23.2",
        ),
        (
            {
                "python_version": "3.14",
                "sys_platform": "darwin",
                "platform_machine": "arm64",
                "platform_release": "23.6.0",
            },
            "==1.29.0",
        ),
        (
            {
                "python_version": "3.14",
                "sys_platform": "darwin",
                "platform_machine": "x86_64",
                "platform_release": "23.6.0",
            },
            None,
        ),
        (
            {
                "python_version": "3.13",
                "sys_platform": "darwin",
                "platform_machine": "arm64",
                "platform_release": "21.6.0",
            },
            None,
        ),
    ]

    for environment, expected in cases:
        selected = [
            str(requirement.specifier)
            for requirement in requirements
            if requirement.marker is None or requirement.marker.evaluate(environment)
        ]
        assert selected == ([] if expected is None else [expected])


def test_package_metadata_requires_python_310():
    """The package metadata and classifiers agree on the supported floor."""
    project = Path(__file__).resolve().parents[2] / "pyproject.toml"
    metadata = tomllib.loads(project.read_text(encoding="utf-8"))["project"]

    assert metadata["requires-python"] == ">=3.10"
    assert "Programming Language :: Python :: 3.9" not in metadata["classifiers"]
    assert "Programming Language :: Python :: 3.10" in metadata["classifiers"]


def test_mypy_uses_strict_soundness_checks():
    """The repository Mypy policy keeps strict body and reachability checks enabled."""
    project = Path(__file__).resolve().parents[2] / "pyproject.toml"
    mypy_config = tomllib.loads(project.read_text(encoding="utf-8"))["tool"]["mypy"]

    assert mypy_config["strict"] is True
    assert mypy_config["check_untyped_defs"] is True
    assert mypy_config["warn_unreachable"] is True
    assert mypy_config["warn_unused_ignores"] is True


class TestIDESetup:
    """Test cases for IDESetup class."""

    def test_detect_ide_none(self, tmp_path, monkeypatch):
        """Test IDE detection when no IDE is installed."""
        monkeypatch.chdir(tmp_path)
        monkeypatch.setattr("ai_guardian.setup.hooks.shutil.which", lambda _: None)
        (tmp_path / ".cursor" / "rules").mkdir(parents=True)
        setup = IDESetup()

        # Mock config paths to non-existent directories
        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    "config_path": str(
                        tmp_path / "nonexistent" / ".claude" / "settings.json"
                    )
                },
                "cursor": {
                    "config_path": str(
                        tmp_path / "nonexistent" / ".cursor" / "hooks.json"
                    )
                },
            },
        ):
            detected = setup.detect_ide()
            assert detected is None

    def test_detect_ide_single(self, tmp_path, monkeypatch):
        """Test IDE detection when only one IDE is installed."""
        monkeypatch.chdir(tmp_path)
        setup = IDESetup()

        # Create Claude Code directory
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir(parents=True)
        (claude_dir / "settings.json").write_text("{}")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {"config_path": str(claude_dir / "settings.json")},
                "cursor": {
                    "config_path": str(
                        tmp_path / "nonexistent" / ".cursor" / "hooks.json"
                    )
                },
            },
        ):
            detected = setup.detect_ide()
            assert detected == "claude"

    def test_detect_ide_multiple(self, tmp_path, monkeypatch):
        """Test IDE detection when multiple IDEs are installed."""
        monkeypatch.chdir(tmp_path)
        setup = IDESetup()

        # Create both IDE directories
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir(parents=True)
        (claude_dir / "settings.json").write_text("{}")
        cursor_dir = tmp_path / ".cursor"
        cursor_dir.mkdir(parents=True)
        (cursor_dir / "hooks.json").write_text("{}")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {"config_path": str(claude_dir / "settings.json")},
                "cursor": {"config_path": str(cursor_dir / "hooks.json")},
            },
        ):
            detected = setup.detect_ide()
            assert detected is None  # Returns None when multiple detected

    def test_list_detected_ides(self, tmp_path, monkeypatch):
        """Test listing all detected IDEs."""
        monkeypatch.chdir(tmp_path)
        setup = IDESetup()

        # Create both IDE directories
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir(parents=True)
        (claude_dir / "settings.json").write_text("{}")
        cursor_dir = tmp_path / ".cursor"
        cursor_dir.mkdir(parents=True)
        (cursor_dir / "hooks.json").write_text("{}")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {"config_path": str(claude_dir / "settings.json")},
                "cursor": {"config_path": str(cursor_dir / "hooks.json")},
            },
        ):
            detected = setup.list_detected_ides()
            assert set(detected) == {"claude", "cursor"}

    def test_unprotected_cursor_config_is_detected_but_not_configured(
        self, tmp_path, monkeypatch
    ):
        """Installed and AI Guardian-protected are separate detection states."""
        monkeypatch.chdir(tmp_path)
        cursor_hooks = tmp_path / ".cursor" / "hooks.json"
        cursor_hooks.parent.mkdir()
        cursor_hooks.write_text(
            json.dumps({"hooks": {"beforeSubmitPrompt": [{"command": "other"}]}})
        )
        setup = IDESetup()

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "cursor": {
                    **IDESetup.IDE_CONFIGS["cursor"],
                    "config_path": str(tmp_path / "user" / "hooks.json"),
                }
            },
        ):
            assert setup.list_detected_ides() == ["cursor"]
            configured, detail = setup.check_hooks_for_ide(
                "cursor", scope="project", project_dir=str(tmp_path)
            )

        assert configured is False
        assert "not configured" in detail

    def test_list_installed_ides_uses_config_directories(self, tmp_path, monkeypatch):
        """User-facing detection uses IDE config directories, not project root."""
        setup = IDESetup()
        claude_dir = tmp_path / ".claude"
        claude_dir.mkdir()
        (claude_dir / "settings.json").write_text("{}")
        cursor_dir = tmp_path / ".cursor"
        cursor_dir.mkdir()
        (cursor_dir / "mcp.json").write_text("{}")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    "config_path": str(claude_dir / "settings.json"),
                    "config_filename": "settings.json",
                },
                "cursor": {
                    "config_path": str(cursor_dir / "hooks.json"),
                    "config_filename": "hooks.json",
                },
                "crush": {
                    "config_path": ".crush.json",
                    "config_filename": "crush.json",
                },
            },
        ):
            monkeypatch.chdir(tmp_path)
            installed = setup.list_installed_ides()

        assert installed == ["claude", "cursor"]

    def test_list_installed_ides_accepts_cursor_config_directory(self, tmp_path):
        """Cursor is installed when its canonical config directory exists."""
        setup = IDESetup()
        cursor_dir = tmp_path / ".cursor"
        cursor_dir.mkdir()
        (cursor_dir / "mcp.json").write_text(
            json.dumps({"mcpServers": {"ai-guardian": {"command": "ai-guardian"}}})
        )

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "cursor": {
                    "config_path": str(cursor_dir / "hooks.json"),
                    "config_filename": "hooks.json",
                }
            },
        ):
            assert setup.list_installed_ides() == ["cursor"]

    def test_list_installed_ides_rejects_cli_config_directories_without_evidence(
        self, tmp_path
    ):
        """CLI config directories alone do not prove Gemini or Antigravity exists."""
        setup = IDESetup()
        gemini_dir = tmp_path / ".gemini"
        (gemini_dir / "config").mkdir(parents=True)

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "gemini": {
                    "config_path": str(gemini_dir / "settings.json"),
                },
                "antigravity": {
                    "config_path": str(gemini_dir / "config" / "hooks.json"),
                },
            },
        ):
            with mock.patch("ai_guardian.setup.hooks.shutil.which", return_value=None):
                assert setup.list_installed_ides() == []
                assert setup.list_detected_ides() == []

    def test_list_installed_ides_accepts_cli_executable_or_config_file(self, tmp_path):
        """CLI detection accepts a binary or an agent-specific config file."""
        setup = IDESetup()
        gemini_dir = tmp_path / ".gemini"
        antigravity_dir = gemini_dir / "config"
        antigravity_dir.mkdir(parents=True)
        antigravity_config = antigravity_dir / "hooks.json"
        antigravity_config.write_text("{}")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "gemini": {
                    "config_path": str(gemini_dir / "settings.json"),
                },
                "antigravity": {
                    "config_path": str(antigravity_config),
                },
            },
        ):
            with mock.patch(
                "ai_guardian.setup.hooks.shutil.which",
                side_effect=lambda executable: (
                    f"/usr/local/bin/{executable}" if executable == "gemini" else None
                ),
            ):
                assert setup.list_installed_ides() == ["gemini", "antigravity"]

    def test_list_installed_ides_detects_pi_cli_without_guardian_extension(
        self, monkeypatch
    ):
        """Pi's executable proves installation before its extension is set up."""
        setup = IDESetup()
        monkeypatch.delenv("PI_CODING_AGENT_DIR", raising=False)
        with (
            mock.patch.object(setup, "IDE_CONFIGS", {"pi": setup.IDE_CONFIGS["pi"]}),
            mock.patch(
                "ai_guardian.setup.hooks.shutil.which",
                side_effect=lambda executable: (
                    "/usr/local/bin/pi" if executable == "pi" else None
                ),
            ),
        ):
            assert setup.list_installed_ides() == ["pi"]

    def test_list_installed_ides_detects_binary_only_kilo(self, monkeypatch):
        """Kilo's CLI proves installation before its plugin is configured."""
        setup = IDESetup()
        monkeypatch.delenv("KILO_CONFIG_DIR", raising=False)
        with mock.patch(
            "ai_guardian.setup.hooks.shutil.which",
            side_effect=lambda executable: (
                "/usr/local/bin/kilo" if executable == "kilo" else None
            ),
        ):
            assert "kilo" in setup.list_installed_ides()

    @pytest.mark.parametrize("executable", ("/tools/omp", r"C:\Tools\omp.exe"))
    def test_omp_cli_is_detected_before_guardian_configuration(
        self, tmp_path, executable
    ):
        setup = IDESetup()
        hook_dir = tmp_path / ".omp" / "agent" / "hooks" / "pre"
        with (
            mock.patch.object(setup, "_mcp_config_exists", return_value=False),
            mock.patch.object(
                setup,
                "IDE_CONFIGS",
                {
                    "omp": {
                        **setup.IDE_CONFIGS["omp"],
                        "config_path": str(hook_dir),
                    }
                },
            ),
            mock.patch(
                "ai_guardian.setup.hooks.shutil.which",
                side_effect=lambda name: executable if name == "omp" else None,
            ),
        ):
            assert setup.list_detected_ides() == ["omp"]
            assert setup.list_installed_ides() == ["omp"]
            assert not hook_dir.exists()

    @pytest.mark.parametrize("filename", ("config.yml", "models.yml", "mcp.json", None))
    def test_omp_native_profile_evidence_is_distinct_from_an_empty_directory(
        self, tmp_path, filename
    ):
        setup = IDESetup()
        agent_dir = tmp_path / ".omp" / "agent"
        agent_dir.mkdir(parents=True)
        if filename:
            (agent_dir / filename).write_text("{}", encoding="utf-8")
        with (
            mock.patch.object(setup, "_mcp_config_exists", return_value=False),
            mock.patch.object(
                setup,
                "IDE_CONFIGS",
                {
                    "omp": {
                        **setup.IDE_CONFIGS["omp"],
                        "config_path": str(agent_dir / "hooks" / "pre"),
                    }
                },
            ),
            mock.patch("ai_guardian.setup.hooks.shutil.which", return_value=None),
        ):
            expected = ["omp"] if filename else []
            assert setup.list_detected_ides() == expected
            assert setup.list_installed_ides() == expected

    def test_list_installed_ides_detects_pi_agent_config_in_relocated_home(
        self, tmp_path, monkeypatch
    ):
        """Pi settings in PI_CODING_AGENT_DIR prove use without a CLI on PATH."""
        agent_dir = tmp_path / "custom-pi-home"
        agent_dir.mkdir()
        (agent_dir / "settings.json").write_text("{}", encoding="utf-8")
        monkeypatch.setenv("PI_CODING_AGENT_DIR", str(agent_dir))
        setup = IDESetup()

        with (
            mock.patch.object(setup, "IDE_CONFIGS", {"pi": setup.IDE_CONFIGS["pi"]}),
            mock.patch("ai_guardian.setup.hooks.shutil.which", return_value=None),
        ):
            assert setup.list_installed_ides() == ["pi"]

    def test_list_installed_ides_does_not_treat_empty_pi_home_as_installed(
        self, tmp_path, monkeypatch
    ):
        """An empty relocated Pi directory is not installation evidence."""
        agent_dir = tmp_path / "custom-pi-home"
        (agent_dir / "extensions").mkdir(parents=True)
        monkeypatch.setenv("PI_CODING_AGENT_DIR", str(agent_dir))
        setup = IDESetup()

        with (
            mock.patch.object(setup, "IDE_CONFIGS", {"pi": setup.IDE_CONFIGS["pi"]}),
            mock.patch("ai_guardian.setup.hooks.shutil.which", return_value=None),
        ):
            assert setup.list_installed_ides() == []

    def test_backup_config(self, tmp_path):
        """Test creating backup of config file."""
        setup = IDESetup()

        # Create test config file
        config_file = tmp_path / "test.json"
        config_file.write_text('{"test": "data"}')

        # Create backup
        backup_path = setup.backup_config(config_file)

        assert backup_path is not None
        assert backup_path.exists()
        assert backup_path.name == "test.json.backup"
        assert backup_path.read_text() == '{"test": "data"}'

    def test_backup_config_nonexistent(self, tmp_path):
        """Test backup creation when file doesn't exist."""
        setup = IDESetup()

        config_file = tmp_path / "nonexistent.json"
        backup_path = setup.backup_config(config_file)

        assert backup_path is None

    def test_backup_config_preserves_bytes_and_existing_snapshots(self, tmp_path):
        """Backups retain exact bytes and never replace an older snapshot."""
        setup = IDESetup()
        config_file = tmp_path / "config.jsonc"
        original = b'// keep this comment\n{"enabled": true,}\n'
        config_file.write_bytes(original)

        first_backup = setup.backup_config(config_file)
        config_file.write_bytes(b'{"enabled": false}\n')
        second_backup = setup.backup_config(config_file)

        assert first_backup == tmp_path / "config.jsonc.backup"
        assert second_backup == tmp_path / "config.jsonc.backup.1"
        assert first_backup.read_bytes() == original
        assert second_backup.read_bytes() == b'{"enabled": false}\n'

    def test_merge_hooks_claude_existing(self):
        """Test merging Claude Code hooks into existing config."""
        setup = IDESetup()

        existing_config = {
            "hooks": {"OtherHook": [{"existing": "hook"}]},
            "other_setting": "value",
        }
        ai_guardian_hooks = {"UserPromptSubmit": [{"test": "hook"}]}

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "claude"
        )

        assert "hooks" in merged
        assert "OtherHook" in merged["hooks"]  # Preserved
        assert "UserPromptSubmit" in merged["hooks"]  # Added
        assert merged["other_setting"] == "value"  # Preserved

    def test_merge_hooks_claude_includes_session_start(self):
        """SessionStart must be written when merging Claude Code hooks."""
        setup = IDESetup()
        existing_config = {}
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["claude"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "claude"
        )

        assert (
            "SessionStart" in merged["hooks"]
        ), "SessionStart hook missing from merged Claude config"
        session_start = merged["hooks"]["SessionStart"]
        assert isinstance(session_start, list)
        assert len(session_start) >= 1

    def test_setup_ide_hooks_already_configured(self, tmp_path):
        """Test setup repairs a partial configuration without force."""
        setup = IDESetup()

        config_file = tmp_path / "settings.json"
        config = {
            "hooks": {
                "UserPromptSubmit": [
                    {"matcher": "*", "hooks": [{"command": "ai-guardian"}]}
                ]
            }
        }
        config_file.write_text(json.dumps(config))

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    "name": "Claude Code",
                    "config_path": str(config_file),
                    "config_dir_env_var": None,  # Disable env var for test
                    "hooks": IDESetup.IDE_CONFIGS["claude"]["hooks"],
                }
            },
        ):
            success, message = setup.setup_ide_hooks(
                "claude", dry_run=False, force=False
            )

            assert success is True
            assert "already configured" not in message
            updated = json.loads(config_file.read_text())
            assert "UserPromptSubmit" in updated["hooks"]

    def test_setup_ide_hooks_invalid_json(self, tmp_path):
        """Test setup with invalid JSON in existing config."""
        setup = IDESetup()

        config_file = tmp_path / "settings.json"
        config_file.write_text("invalid json {")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    "name": "Claude Code",
                    "config_path": str(config_file),
                    "config_dir_env_var": None,  # Disable env var for test
                    "hooks": {},
                }
            },
        ):
            success, message = setup.setup_ide_hooks(
                "claude", dry_run=False, force=False
            )

            assert success is False
            assert "Invalid JSON" in message

    def test_merge_hooks_windsurf_new(self):
        """Test merging Windsurf hooks into new config."""
        setup = IDESetup()

        existing_config = {}
        ai_guardian_hooks = {
            "hooks": {
                "pre_user_prompt": [{"command": "ai-guardian"}],
                "pre_run_command": [{"command": "ai-guardian"}],
                "post_run_command": [{"command": "ai-guardian"}],
            }
        }

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "windsurf"
        )

        assert "hooks" in merged
        assert "pre_user_prompt" in merged["hooks"]
        assert "pre_run_command" in merged["hooks"]
        assert "post_run_command" in merged["hooks"]
        assert len(warnings) == 0

    def test_merge_hooks_windsurf_existing(self):
        """Test merging Windsurf hooks preserves other events."""
        setup = IDESetup()

        existing_config = {
            "hooks": {
                "post_cascade_response": [{"command": "custom-logger"}],
            }
        }
        ai_guardian_hooks = {
            "hooks": {
                "pre_user_prompt": [{"command": "ai-guardian"}],
                "pre_run_command": [{"command": "ai-guardian"}],
            }
        }

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "windsurf"
        )

        assert "post_cascade_response" in merged["hooks"]
        assert "pre_user_prompt" in merged["hooks"]
        assert "pre_run_command" in merged["hooks"]

    def test_setup_ide_hooks_windsurf_new(self, tmp_path):
        """Test setting up Windsurf hooks in new config."""
        setup = IDESetup()

        config_file = tmp_path / "hooks.json"

        with (
            mock.patch.object(
                setup,
                "IDE_CONFIGS",
                {
                    "windsurf": {
                        "name": "Windsurf",
                        "config_path": str(config_file),
                        "config_dir_env_var": None,
                        "config_filename": "hooks.json",
                        "hooks": {
                            "hooks": {
                                "pre_user_prompt": [{"command": "ai-guardian"}],
                                "pre_run_command": [{"command": "ai-guardian"}],
                                "post_run_command": [{"command": "ai-guardian"}],
                                "pre_read_code": [{"command": "ai-guardian"}],
                                "pre_write_code": [{"command": "ai-guardian"}],
                                "pre_mcp_tool_use": [{"command": "ai-guardian"}],
                            }
                        },
                    }
                },
            ),
            mock.patch.object(
                setup, "verify_gitleaks_installed", return_value=(True, "ok")
            ),
        ):
            success, message = setup.setup_ide_hooks(
                "windsurf", dry_run=False, force=False
            )

            assert success is True
            assert "Windsurf" in message

            with open(config_file) as f:
                written = json.load(f)
            assert "hooks" in written
            assert "pre_user_prompt" in written["hooks"]
            assert "pre_run_command" in written["hooks"]
            assert "pre_read_code" in written["hooks"]
            assert "pre_write_code" in written["hooks"]
            assert "pre_mcp_tool_use" in written["hooks"]

    def test_setup_remote_config_new_file(self, tmp_path):
        """Test setting up remote config in new file."""
        setup = IDESetup()

        config_file = tmp_path / "ai-guardian" / "ai-guardian.json"

        with mock.patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(tmp_path), "AI_GUARDIAN_CONFIG_DIR": ""}
        ):
            success, message = setup.setup_remote_config(
                "https://example.com/policy.json", dry_run=False
            )

            assert success is True
            assert config_file.exists()

            # Verify config content
            with open(config_file) as f:
                config = json.load(f)

            assert "remote_configs" in config
            assert "urls" in config["remote_configs"]
            assert len(config["remote_configs"]["urls"]) == 1
            assert (
                config["remote_configs"]["urls"][0]["url"]
                == "https://example.com/policy.json"
            )
            assert config["remote_configs"]["urls"][0]["enabled"] is True

    def test_setup_remote_config_existing_file_no_section(self, tmp_path):
        """Test adding remote config section to existing file."""
        setup = IDESetup()

        config_file = tmp_path / "ai-guardian" / "ai-guardian.json"
        config_file.parent.mkdir(parents=True, exist_ok=True)

        # Create existing config without remote_configs
        existing_config = {"permissions": []}
        config_file.write_text(json.dumps(existing_config))

        with mock.patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(tmp_path), "AI_GUARDIAN_CONFIG_DIR": ""}
        ):
            success, message = setup.setup_remote_config(
                "https://example.com/policy.json", dry_run=False
            )

            assert success is True

            # Verify config content
            with open(config_file) as f:
                config = json.load(f)

            assert "permissions" in config  # Preserved
            assert "remote_configs" in config
            assert len(config["remote_configs"]["urls"]) == 1

    def test_setup_remote_config_append_to_existing(self, tmp_path):
        """Test appending URL to existing remote_configs."""
        setup = IDESetup()

        config_file = tmp_path / "ai-guardian" / "ai-guardian.json"
        config_file.parent.mkdir(parents=True, exist_ok=True)

        # Create config with existing remote_configs
        existing_config = {
            "remote_configs": {
                "urls": [{"url": "https://example.com/policy1.json", "enabled": True}]
            }
        }
        config_file.write_text(json.dumps(existing_config))

        with mock.patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(tmp_path), "AI_GUARDIAN_CONFIG_DIR": ""}
        ):
            success, message = setup.setup_remote_config(
                "https://example.com/policy2.json", dry_run=False
            )

            assert success is True

            # Verify config content
            with open(config_file) as f:
                config = json.load(f)

            assert len(config["remote_configs"]["urls"]) == 2
            assert (
                config["remote_configs"]["urls"][0]["url"]
                == "https://example.com/policy1.json"
            )
            assert (
                config["remote_configs"]["urls"][1]["url"]
                == "https://example.com/policy2.json"
            )

    def test_setup_remote_config_duplicate_url(self, tmp_path):
        """Test adding duplicate URL fails."""
        setup = IDESetup()

        config_file = tmp_path / "ai-guardian" / "ai-guardian.json"
        config_file.parent.mkdir(parents=True, exist_ok=True)

        # Create config with existing URL
        existing_config = {
            "remote_configs": {
                "urls": [{"url": "https://example.com/policy.json", "enabled": True}]
            }
        }
        config_file.write_text(json.dumps(existing_config))

        with mock.patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(tmp_path), "AI_GUARDIAN_CONFIG_DIR": ""}
        ):
            success, message = setup.setup_remote_config(
                "https://example.com/policy.json", dry_run=False
            )

            assert success is False
            assert "already exists" in message

    def test_setup_remote_config_dry_run(self, tmp_path):
        """Test dry-run mode for remote config."""
        setup = IDESetup()

        config_file = tmp_path / "ai-guardian" / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(tmp_path)}):
            success, message = setup.setup_remote_config(
                "https://example.com/policy.json", dry_run=True
            )

            assert success is True
            assert "[DRY RUN]" in message
            assert not config_file.exists()

    def test_verify_gitleaks_installed_success(self):
        """Test Gitleaks verification when installed."""
        setup = IDESetup()

        with mock.patch("subprocess.run") as mock_run:
            # Mock successful gitleaks version check
            mock_result = mock.MagicMock()
            mock_result.returncode = 0
            mock_result.stdout = "gitleaks version 8.18.0\n"
            mock_run.return_value = mock_result

            success, message = setup.verify_gitleaks_installed()

            assert success is True
            assert "✓ Gitleaks is installed" in message
            assert "gitleaks version" in message
            mock_run.assert_called_once_with(
                ["gitleaks", "version"], capture_output=True, text=True, timeout=5
            )

    def test_verify_gitleaks_not_found(self):
        """Test Gitleaks verification when not installed."""
        setup = IDESetup()

        with mock.patch("subprocess.run") as mock_run:
            # Mock FileNotFoundError (gitleaks not installed)
            mock_run.side_effect = FileNotFoundError("gitleaks command not found")

            success, message = setup.verify_gitleaks_installed()

            assert success is False
            assert "❌ Gitleaks not found" in message
            assert "https://github.com/gitleaks/gitleaks#installing" in message
            assert "brew install gitleaks" in message

    def test_verify_gitleaks_timeout(self):
        """Test Gitleaks verification when command times out."""
        import subprocess

        setup = IDESetup()

        with mock.patch("subprocess.run") as mock_run:
            # Mock timeout
            mock_run.side_effect = subprocess.TimeoutExpired("gitleaks", 5)

            success, message = setup.verify_gitleaks_installed()

            assert success is False
            assert "❌ Gitleaks check timed out" in message

    def test_verify_gitleaks_command_failed(self):
        """Test Gitleaks verification when command returns non-zero."""
        setup = IDESetup()

        with mock.patch("subprocess.run") as mock_run:
            # Mock failed command
            mock_result = mock.MagicMock()
            mock_result.returncode = 1
            mock_run.return_value = mock_result

            success, message = setup.verify_gitleaks_installed()

            assert success is False
            assert "❌ Gitleaks command failed" in message

    def test_setup_ide_hooks_reports_builtin_scanner_without_gitleaks(self, tmp_path):
        """Missing Gitleaks must not imply that the default scanner is unavailable."""
        setup = IDESetup()

        config_file = tmp_path / "settings.json"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    "name": "Claude Code",
                    "config_path": str(config_file),
                    "hooks": {"UserPromptSubmit": [{"test": "hook"}]},
                }
            },
        ):
            with (
                mock.patch.object(
                    setup,
                    "verify_gitleaks_installed",
                    return_value=(False, "❌ Gitleaks not found"),
                ),
                mock.patch("ai_guardian.setup.hooks.get_config", return_value={}),
            ):
                success, message = setup.setup_ide_hooks(
                    "claude", dry_run=False, force=False
                )

        assert success is True
        assert "❌ Gitleaks not found" in message
        assert "built-in `toml-patterns` engine" in message
        assert "Gitleaks is optional" in message
        assert "Secret scanning will be disabled" not in message

    def test_setup_ide_hooks_warns_when_no_configured_scanner_is_available(
        self, tmp_path
    ):
        """A Gitleaks-only configuration must warn when Gitleaks is absent."""
        setup = IDESetup()
        config_file = tmp_path / "settings.json"

        with (
            mock.patch.object(
                setup,
                "IDE_CONFIGS",
                {
                    "claude": {
                        "name": "Claude Code",
                        "config_path": str(config_file),
                        "hooks": {"UserPromptSubmit": [{"test": "hook"}]},
                    }
                },
            ),
            mock.patch.object(
                setup,
                "verify_gitleaks_installed",
                return_value=(False, "❌ Gitleaks not found"),
            ),
            mock.patch(
                "ai_guardian.setup.hooks.get_config",
                return_value={"secret_scanning": {"engines": ["gitleaks"]}},
            ),
        ):
            success, message = setup.setup_ide_hooks(
                "claude", dry_run=False, force=False
            )

        assert success is True
        assert "No configured secret-scanning engine is available" in message
        assert "Secret scanning will not run" in message
        assert "Install a configured scanner" in message
        assert "Gitleaks is optional" not in message

    def test_setup_gitleaks_notice_recognizes_an_available_alternate_engine(self):
        """Configured external engines remain available when Gitleaks is absent."""
        setup = IDESetup()

        with (
            mock.patch(
                "ai_guardian.setup.hooks.get_config",
                return_value={
                    "secret_scanning": {"engines": ["gitleaks", "betterleaks"]}
                },
            ),
            mock.patch(
                "ai_guardian.setup.hooks.shutil.which",
                return_value="/usr/bin/betterleaks",
            ),
        ):
            notice, no_scanner_available = setup._secret_scanning_setup_notice(False)

        assert no_scanner_available is False
        assert "at least one configured engine" in notice
        assert "betterleaks" not in notice
        assert "Gitleaks is optional" in notice

    def test_setup_gitleaks_notice_respects_disabled_secret_scanning(self):
        """An explicit secret-scanning opt-out is not reported as a missing engine."""
        setup = IDESetup()

        with mock.patch(
            "ai_guardian.setup.hooks.get_config",
            return_value={"secret_scanning": {"enabled": False}},
        ):
            notice, no_scanner_available = setup._secret_scanning_setup_notice(False)

        assert no_scanner_available is False
        assert "Secret scanning is disabled in the effective configuration" in notice
        assert "No configured secret-scanning engine is available" not in notice

    def test_all_setup_paths_use_shared_secret_scanning_notice(self, tmp_path):
        """Every setup path that checks Gitleaks reports the same availability notice."""
        setup = IDESetup()
        marker = "\n  ⚠️  TEST: configured scanner availability\n"
        config_path = tmp_path / "claude-settings.json"

        def setup_standard_hooks():
            with mock.patch.object(
                setup,
                "IDE_CONFIGS",
                {
                    "claude": {
                        "name": "Claude Code",
                        "config_path": str(config_path),
                        "hooks": {"UserPromptSubmit": [{"test": "hook"}]},
                    }
                },
            ):
                return setup.setup_ide_hooks("claude", force=True)

        setup_paths = [
            lambda: setup._setup_script_based_hooks(
                "cline", IDESetup.IDE_CONFIGS["cline"], tmp_path / "cline-hooks"
            ),
            lambda: setup._setup_plugin_file(
                "opencode", IDESetup.IDE_CONFIGS["opencode"], tmp_path / "plugins"
            ),
            lambda: setup._setup_extension_based_hooks(
                "aiderdesk",
                IDESetup.IDE_CONFIGS["aiderdesk"],
                tmp_path / "aiderdesk",
            ),
            lambda: setup._setup_pi_extension(tmp_path / "pi", enable_mcp=False),
            lambda: setup._setup_single_file_extension(
                "cline",
                {"name": "Cline", "extension_file": "ai-guardian.ts"},
                tmp_path / "single-file",
            ),
            setup_standard_hooks,
        ]

        with (
            mock.patch.object(
                setup,
                "verify_gitleaks_installed",
                return_value=(False, "❌ Gitleaks not found"),
            ),
            mock.patch.object(
                setup,
                "_secret_scanning_setup_notice",
                return_value=(marker, True),
            ),
            mock.patch("ai_guardian.setup.hooks.detect_opencode_runtime") as runtime,
            mock.patch(
                "ai_guardian.setup.hooks._opencode_setup_diagnostic",
                return_value=None,
            ),
            mock.patch.object(setup, "_register_opencode_plugin", return_value=None),
        ):
            runtime.return_value = {"generation": "v2", "version": "2.0.22"}
            for setup_path in setup_paths:
                success, message = setup_path()
                assert success is True
                assert marker in message

    @pytest.mark.parametrize(
        ("version", "expected_warning"),
        [("0.67.0", True), ("1.0.0", False), (None, False), ("unknown", False)],
    )
    def test_setup_ide_hooks_only_warns_for_detected_pre_1_0_cli(
        self, version, expected_warning
    ):
        setup = IDESetup()
        with (
            mock.patch.object(
                setup, "_setup_ide_hooks", return_value=(True, "Hooks configured")
            ),
            mock.patch(
                "ai_guardian.setup.hooks.detect_cli_runtime",
                return_value={"executable": "gemini", "version": version},
            ),
        ):
            success, message = setup.setup_ide_hooks("gemini")

        assert success is True
        assert ("pre-1.0.0" in message) is expected_warning
        assert (setup._last_cli_stability_warning is not None) is expected_warning
        if expected_warning:
            assert "Google Gemini CLI version 0.67.0 is pre-1.0.0" in message
            assert "upstream interface may change" in message
            assert "integration coverage, not upstream CLI stability" in message
            assert setup._last_cli_stability_warning["version"] == version

    def test_setup_ide_hooks_dry_run_does_not_report_pre_1_0_advisory(self):
        setup = IDESetup()
        with (
            mock.patch.object(
                setup,
                "_setup_ide_hooks",
                return_value=(True, "[DRY RUN] Would configure hooks"),
            ),
            mock.patch("ai_guardian.setup.hooks.detect_cli_runtime") as detect_runtime,
        ):
            success, message = setup.setup_ide_hooks("gemini", dry_run=True)

        assert success is True
        assert "pre-1.0" not in message
        assert setup._last_cli_stability_warning is None
        detect_runtime.assert_not_called()

    # ── supports_hooks ──────────────────────────────────────────────────

    def test_supports_hooks_true_for_claude(self):
        setup = IDESetup()
        assert setup.supports_hooks("claude") is True

    def test_supports_hooks_false_for_mcp_only(self):
        setup = IDESetup()
        assert setup.supports_hooks("junie") is False

    def test_supports_hooks_false_for_unknown(self):
        setup = IDESetup()
        assert setup.supports_hooks("nonexistent-ide") is False

    # ── check_hooks_for_ide ─────────────────────────────────────────────

    def test_check_hooks_for_ide_unknown(self):
        setup = IDESetup()
        configured, detail = setup.check_hooks_for_ide("nonexistent")
        assert configured is False
        assert "Unknown" in detail

    def test_check_hooks_for_ide_mcp_only(self):
        setup = IDESetup()
        configured, detail = setup.check_hooks_for_ide("junie")
        assert configured is True
        assert "MCP-only" in detail

    def test_check_hooks_for_ide_configured(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "settings.json"
        hooks = {
            "hooks": {
                "UserPromptSubmit": [
                    {
                        "matcher": "*",
                        "hooks": [{"type": "command", "command": "ai-guardian"}],
                    }
                ]
            }
        }
        config_file.write_text(json.dumps(hooks))
        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            configured, detail = setup.check_hooks_for_ide("claude", integrity=True)
        assert configured is False
        assert "UserPromptSubmit" in detail

    def test_check_hooks_for_ide_not_configured(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "settings.json"
        config_file.write_text("{}")
        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            configured, detail = setup.check_hooks_for_ide("claude")
        assert configured is False
        assert "not configured" in detail

    def test_typescript_source_fingerprint_detects_same_version_template_drift(
        self, tmp_path, monkeypatch
    ):
        from ai_guardian.setup.hooks import (
            _AI_GUARDIAN_BRIDGE_TS,
            _OPENCODE_PLUGIN_V2_TS,
            _render_typescript_source,
        )

        setup = IDESetup()
        plugins = tmp_path / "plugins"
        plugins.mkdir()
        bridge_dir = tmp_path / "ai-guardian"
        bridge_dir.mkdir()
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v2"},
        )
        monkeypatch.setattr(
            setup,
            "get_config_path",
            lambda *_args, **_kwargs: str(plugins),
        )
        plugin_path = plugins / "ai-guardian.ts"
        bridge_path = bridge_dir / "ai-guardian-bridge.ts"
        plugin_path.write_text(
            _render_typescript_source(_OPENCODE_PLUGIN_V2_TS), encoding="utf-8"
        )
        bridge_path.write_text(
            setup._render_guardian_bridge(_resolve_binary_path()), encoding="utf-8"
        )

        assert setup._typescript_integration_needs_upgrade("opencode") is False

        plugin_path.write_text(
            plugin_path.read_text(encoding="utf-8").replace(
                "ai-guardian-generated-source-hash:",
                "ai-guardian-generated-source-hash: stale-",
            ),
            encoding="utf-8",
        )
        assert setup._typescript_integration_needs_upgrade("opencode") is True

    def test_verification_marks_stale_typescript_integration_for_upgrade(
        self, tmp_path, monkeypatch
    ):
        setup = IDESetup()
        plugins = tmp_path / "plugins"
        plugins.mkdir()
        (plugins / "ai-guardian.ts").write_text(
            "// ai-guardian-generated-version: 1.25.0-dev\n" "export default {}\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            setup,
            "get_config_path",
            lambda *_args, **_kwargs: str(plugins),
        )
        monkeypatch.setattr(
            setup,
            "_typescript_integration_needs_upgrade",
            lambda _ide: True,
        )

        result = setup.verify_hooks_for_ide("opencode")

        assert result["healthy"] is False
        assert result["upgrade_required"] is True
        assert result["diagnostics"] == []

    # ── get_ide_for_mcp_client ──────────────────────────────────────────

    def test_get_ide_for_mcp_client_known(self):
        assert IDESetup.get_ide_for_mcp_client("claude-code") == "claude"
        assert IDESetup.get_ide_for_mcp_client("cursor") == "cursor"
        assert IDESetup.get_ide_for_mcp_client("github-copilot") == "copilot"
        assert IDESetup.get_ide_for_mcp_client("codex-cli") == "codex"
        assert IDESetup.get_ide_for_mcp_client("gemini-cli") == "gemini"
        assert IDESetup.get_ide_for_mcp_client("windsurf") == "windsurf"
        assert IDESetup.get_ide_for_mcp_client("opencode") == "opencode"
        assert IDESetup.get_ide_for_mcp_client("augment") == "augment"
        assert IDESetup.get_ide_for_mcp_client("kiro") == "kiro"

    def test_get_ide_for_mcp_client_unknown(self):
        assert IDESetup.get_ide_for_mcp_client("unknown-agent") is None
        assert IDESetup.get_ide_for_mcp_client("") is None


class TestIDESetupParametrized:
    """Parametrized tests covering common IDE setup patterns across all adapters."""

    # ── Helpers ──────────────────────────────────────────────────────────

    @staticmethod
    def _complete_managed_config(ide_name):
        """Build a config containing every event in the central manifest."""
        setup = IDESetup()
        template = deepcopy(setup.IDE_CONFIGS[ide_name]["hooks"])
        if ide_name == "copilot":
            return template
        return setup.merge_hooks({}, template, ide_name)[0]

    # Partial config data used by overwrite/reconciliation tests. Complete
    # managed manifests are generated by _complete_managed_config below.
    _CONFIGURED_CONFIGS = {
        "claude": {
            "hooks": {
                "UserPromptSubmit": [
                    {"matcher": "*", "hooks": [{"command": "ai-guardian"}]}
                ]
            }
        },
        "cursor": {"hooks": {"beforeSubmitPrompt": [{"command": "ai-guardian"}]}},
        "windsurf": {"hooks": {"pre_user_prompt": [{"command": "ai-guardian"}]}},
        "codex": {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "ai-guardian"}],
                    }
                ]
            }
        },
        "gemini": {
            "hooks": [
                {"event": "BeforeTool", "matcher": ".*", "command": "ai-guardian"}
            ]
        },
        "augment": {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "launch-process|str-replace-editor|save-file|view",
                        "hooks": [{"type": "command", "command": "ai-guardian"}],
                    }
                ]
            }
        },
    }

    # Config data where ai-guardian is NOT present (uses other-tool)
    _NOT_CONFIGURED_CONFIGS = {
        "claude": {"hooks": {}},
        "cursor": {"hooks": {}},
        "windsurf": {"hooks": {"pre_user_prompt": [{"command": "other-tool"}]}},
        "codex": {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "other-tool"}],
                    }
                ]
            }
        },
        "gemini": {
            "hooks": [{"event": "BeforeTool", "matcher": ".*", "command": "other-tool"}]
        },
        "augment": {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "launch-process",
                        "hooks": [{"type": "command", "command": "other-tool"}],
                    }
                ]
            }
        },
    }

    @staticmethod
    def _make_ide_config_override(setup, ide_name, config_path, **extra):
        """Build a minimal IDE_CONFIGS override for a single IDE."""
        real_cfg = IDESetup.IDE_CONFIGS[ide_name]
        override = {
            "name": real_cfg["name"],
            "config_path": str(config_path),
            "config_dir_env_var": None,
            "config_filename": real_cfg.get("config_filename"),
        }
        if real_cfg.get("script_based"):
            override["script_based"] = True
            override["hook_scripts"] = real_cfg["hook_scripts"]
            override["script_content"] = real_cfg["script_content"]
        else:
            override["hooks"] = real_cfg["hooks"]
        override.update(extra)
        return {ide_name: override}

    # ── IDE registration ─────────────────────────────────────────────────

    @pytest.mark.parametrize(
        "ide_name",
        ["codex", "gemini", "cline", "zoocode", "augment", "kiro", "antigravity"],
        ids=["codex", "gemini", "cline", "zoocode", "augment", "kiro", "antigravity"],
    )
    def test_ide_in_ide_configs(self, ide_name):
        """Verify IDE entry exists in IDE_CONFIGS with a name and hooks/scripts."""
        assert ide_name in IDESetup.IDE_CONFIGS
        cfg = IDESetup.IDE_CONFIGS[ide_name]
        assert "name" in cfg
        assert cfg["name"]  # non-empty
        if cfg.get("script_based"):
            assert "hook_scripts" in cfg
        else:
            assert "hooks" in cfg

    def test_managed_manifest_matches_every_setup_template(self):
        """Every integration's setup template follows the central manifest."""
        setup = IDESetup()

        for ide_name, expected_events in MANAGED_HOOK_EVENTS_BY_IDE.items():
            config = setup.IDE_CONFIGS[ide_name]
            assert tuple(setup.expected_hook_manifest(ide_name)) == (
                ("plugin",)
                if config.get("plugin_file")
                else (
                    ("extension",) if config.get("extension_based") else expected_events
                )
            )

            if (
                config.get("mcp_only")
                or config.get("plugin_file")
                or config.get("extension_based")
            ):
                continue
            if config.get("script_based"):
                configured_events = tuple(config["hook_scripts"])
            elif ide_name == "gemini":
                configured_events = tuple(config["hooks"]["hooks"])
            elif ide_name == "goose":
                from ai_guardian.setup.goose import expected_hooks

                configured_events = tuple(expected_hooks())
            else:
                hooks = config["hooks"]
                if ide_name == "antigravity":
                    hooks = hooks["ai-guardian"]
                elif ide_name in ("windsurf", "augment", "crush"):
                    hooks = hooks.get("hooks", hooks)
                configured_events = tuple(name for name in hooks if name != "version")
            assert set(configured_events) == set(expected_events)

    # ── check_hooks_configured (JSON-based IDEs) ─────────────────────────

    @pytest.mark.parametrize(
        "ide_name",
        ["claude", "cursor", "windsurf", "codex", "gemini", "augment"],
        ids=["claude", "cursor", "windsurf", "codex", "gemini", "augment"],
    )
    def test_check_hooks_configured_json(self, tmp_path, ide_name):
        """Verify check_hooks_configured returns True when ai-guardian is present."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(self._complete_managed_config(ide_name)))
        assert setup.check_hooks_configured(config_file, ide_name) is True

    @pytest.mark.parametrize(
        "ide_name",
        ["claude", "cursor", "windsurf", "codex", "gemini", "augment"],
        ids=["claude", "cursor", "windsurf", "codex", "gemini", "augment"],
    )
    def test_check_hooks_not_configured_json(self, tmp_path, ide_name):
        """Verify check_hooks_configured returns False when ai-guardian is absent."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(self._NOT_CONFIGURED_CONFIGS[ide_name]))
        assert setup.check_hooks_configured(config_file, ide_name) is False

    def test_verify_hooks_detects_partial_and_changed_events(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "hooks.json"
        config_file.write_text(
            json.dumps(
                {
                    "hooks": {
                        "beforeSubmitPrompt": [{"command": "ai-guardian --ide cursor"}],
                        "preToolUse": [{"command": "ai-guardian --ide claude"}],
                    }
                }
            )
        )
        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            result = setup.verify_hooks_for_ide("cursor")
        assert result["events"]["beforeSubmitPrompt"] == "healthy"
        assert result["events"]["beforeReadFile"] == "missing"
        assert result["healthy"] is False

    @pytest.mark.parametrize(
        "contents, expected",
        [
            ("{", "Invalid JSON"),
            ('{"hooks": []}', "Invalid JSON schema"),
        ],
        ids=["malformed", "schema-invalid"],
    )
    def test_verify_hooks_surfaces_config_errors(self, tmp_path, contents, expected):
        """Hook health must distinguish an invalid file from missing hooks."""
        setup = IDESetup()
        config_file = tmp_path / "hooks.json"
        config_file.write_text(contents, encoding="utf-8")

        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            result = setup.verify_hooks_for_ide("claude")
            configured, detail = setup.check_hooks_for_ide("claude")

        assert result["healthy"] is False
        assert any(expected in diagnostic for diagnostic in result["diagnostics"])
        assert configured is False
        assert expected in detail

    @pytest.mark.parametrize(
        "ide_type, contents, expected",
        [
            (
                "copilot",
                '{"preToolUse": {}}',
                "'preToolUse' must be a list",
            ),
            (
                "gemini",
                '{"hooks": [{"command": "ai-guardian"}]}',
                "'hooks' legacy entries must be objects with an event",
            ),
            (
                "gemini",
                '{"hooks": {"BeforeTool": [{"matcher": ".*"}]}}',
                "'hooks.BeforeTool' entries must contain a hooks list",
            ),
            (
                "antigravity",
                '{"ai-guardian": {"PreToolUse": {}}}',
                "'ai-guardian.PreToolUse' must be a list",
            ),
        ],
        ids=["copilot", "gemini-legacy-entry", "gemini-entry", "antigravity"],
    )
    def test_verify_hooks_surfaces_adapter_schema_errors(
        self, tmp_path, ide_type, contents, expected
    ):
        """Adapter-specific hook containers report structural errors."""
        setup = IDESetup()
        config_file = tmp_path / f"{ide_type}.json"
        config_file.write_text(contents, encoding="utf-8")

        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            result = setup.verify_hooks_for_ide(ide_type)

        assert result["healthy"] is False
        assert any(expected in diagnostic for diagnostic in result["diagnostics"])

    @pytest.mark.parametrize(
        "ide_name, expected_events",
        [
            ("augment", {"PreToolUse", "PostToolUse"}),
            ("crush", {"PreToolUse"}),
        ],
        ids=["augment", "crush"],
    )
    def test_verify_hooks_flattens_nested_hook_templates(
        self, tmp_path, ide_name, expected_events
    ):
        setup = IDESetup()
        config_file = tmp_path / f"{ide_name}.json"
        config_file.write_text(
            json.dumps(
                {
                    "hooks": {
                        event_name: [{"command": f"ai-guardian --ide {ide_name}"}]
                        for event_name in expected_events
                    }
                }
            )
        )

        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            result = setup.verify_hooks_for_ide(ide_name)

        assert set(result["events"]) == expected_events
        assert result["healthy"] is True

    def test_verify_hooks_handles_copilot_root_events(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "hooks.json"
        config_file.write_text(
            json.dumps(
                {
                    "userPromptSubmitted": [{"command": "ai-guardian --ide copilot"}],
                    "preToolUse": [{"command": "ai-guardian --ide copilot"}],
                }
            )
        )
        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            result = setup.verify_hooks_for_ide("copilot")
            configured_basic = setup.check_hooks_configured(config_file, "copilot")
            configured, detail = setup.check_hooks_for_ide("copilot", integrity=True)

        assert result["healthy"] is True
        assert result["events"] == {
            "userPromptSubmitted": "healthy",
            "preToolUse": "healthy",
        }
        assert configured_basic is True
        assert configured is True, detail

    def test_verify_hooks_finds_windows_script_variants(self, tmp_path):
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        for script_name in IDESetup.IDE_CONFIGS["cline"]["hook_scripts"]:
            (hooks_dir / f"{script_name}.bat").write_text(
                "@echo off\nai-guardian --ide cline\n"
            )

        with (
            mock.patch.object(setup, "get_config_path", return_value=str(hooks_dir)),
            mock.patch(
                "ai_guardian.setup.hooks.platform.system", return_value="Windows"
            ),
        ):
            result = setup.verify_hooks_for_ide("cline")

        assert result["healthy"] is True
        assert all(status == "healthy" for status in result["events"].values())

    def test_verify_hooks_reports_obsolete_owned_event(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "hooks.json"
        config_file.write_text(
            json.dumps(
                {
                    "hooks": {
                        "beforeSubmitPrompt": [{"command": "ai-guardian --ide cursor"}],
                        "removedEvent": [{"command": "ai-guardian --ide cursor"}],
                    }
                }
            )
        )
        with mock.patch.object(setup, "get_config_path", return_value=str(config_file)):
            result = setup.verify_hooks_for_ide("cursor")
        assert "removedEvent" in result["obsolete"]

    # ── check_hooks_configured (script-based IDEs) ───────────────────────

    @pytest.mark.parametrize("ide_name", ["cline", "kiro"], ids=["cline", "kiro"])
    def test_check_hooks_configured_script(self, tmp_path, ide_name):
        """Verify check_hooks_configured returns True when script contains ai-guardian."""
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir(parents=True)
        for script_name in setup.expected_hook_manifest(ide_name):
            (hooks_dir / script_name).write_text("#!/bin/sh\nai-guardian\n")
        assert setup.check_hooks_configured(hooks_dir, ide_name) is True

    @pytest.mark.parametrize("ide_name", ["cline", "kiro"], ids=["cline", "kiro"])
    def test_check_hooks_not_configured_script(self, tmp_path, ide_name):
        """Verify check_hooks_configured returns False when script has other-tool."""
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir(parents=True)
        script = hooks_dir / "PreToolUse"
        script.write_text("#!/bin/sh\nother-tool\n")
        assert setup.check_hooks_configured(hooks_dir, ide_name) is False

    @pytest.mark.parametrize("ide_name", ["cline", "kiro"], ids=["cline", "kiro"])
    def test_check_hooks_not_configured_script_empty(self, tmp_path, ide_name):
        """Verify check_hooks_configured returns False when hooks dir is absent."""
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"
        assert setup.check_hooks_configured(hooks_dir, ide_name) is False

    # ── setup_ide_hooks new (JSON-based) ─────────────────────────────────

    @pytest.mark.parametrize(
        "ide_name",
        ["claude", "windsurf", "codex", "augment"],
        ids=["claude", "windsurf", "codex", "augment"],
    )
    def test_setup_ide_hooks_json_new(self, tmp_path, ide_name):
        """Setting up hooks in an empty directory creates valid JSON config."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        ide_override = self._make_ide_config_override(setup, ide_name, config_file)

        with mock.patch.object(setup, "IDE_CONFIGS", ide_override):
            success, message = setup.setup_ide_hooks(
                ide_name, dry_run=False, force=False
            )

        assert success is True
        assert config_file.exists()
        with open(config_file) as f:
            config = json.load(f)
        assert "hooks" in config

    # ── setup_ide_hooks new (script-based) ───────────────────────────────

    @pytest.mark.skipif(sys.platform == "win32", reason="Unix script hooks test")
    @pytest.mark.parametrize("ide_name", ["cline", "kiro"], ids=["cline", "kiro"])
    def test_setup_ide_hooks_script_new(self, tmp_path, ide_name):
        """Setting up script-based hooks creates executable scripts."""
        import stat

        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"
        ide_override = self._make_ide_config_override(setup, ide_name, hooks_dir)

        with mock.patch.object(setup, "IDE_CONFIGS", ide_override):
            success, message = setup.setup_ide_hooks(
                ide_name, dry_run=False, force=False
            )

        assert success is True
        assert hooks_dir.exists()
        expected_scripts = IDESetup.IDE_CONFIGS[ide_name]["hook_scripts"]
        for script_name in expected_scripts:
            script_path = hooks_dir / script_name
            assert script_path.exists(), f"Missing script: {script_name}"
            content = script_path.read_text()
            assert "ai-guardian" in content
            assert script_path.stat().st_mode & stat.S_IXUSR

    # ── setup_ide_hooks dry-run ──────────────────────────────────────────

    @pytest.mark.parametrize(
        "ide_name",
        [
            "claude",
            "windsurf",
            "codex",
            "gemini",
            "augment",
            "cline",
            "kiro",
            "antigravity",
        ],
        ids=[
            "claude",
            "windsurf",
            "codex",
            "gemini",
            "augment",
            "cline",
            "kiro",
            "antigravity",
        ],
    )
    def test_setup_ide_hooks_dry_run(self, tmp_path, ide_name):
        """Dry-run mode returns success with DRY RUN and creates no files."""
        setup = IDESetup()
        config_path = tmp_path / "config_or_hooks"
        ide_override = self._make_ide_config_override(setup, ide_name, config_path)

        with mock.patch.object(setup, "IDE_CONFIGS", ide_override):
            success, message = setup.setup_ide_hooks(
                ide_name, dry_run=True, force=False
            )

        assert success is True
        assert "[DRY RUN]" in message
        assert not config_path.exists()

    # ── setup_ide_hooks force overwrite (JSON-based) ─────────────────────

    @pytest.mark.parametrize(
        "ide_name",
        ["claude", "codex", "augment"],
        ids=["claude", "codex", "augment"],
    )
    def test_setup_ide_hooks_json_force_overwrite(self, tmp_path, ide_name):
        """Force overwrite of existing JSON hooks creates backup."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        # Write existing config with ai-guardian present
        config_file.write_text(
            json.dumps(
                self._CONFIGURED_CONFIGS.get(
                    ide_name,
                    {
                        "hooks": {
                            "PreToolUse": [{"hooks": [{"command": "ai-guardian"}]}]
                        }
                    },
                )
            )
        )
        ide_override = self._make_ide_config_override(setup, ide_name, config_file)

        with mock.patch.object(setup, "IDE_CONFIGS", ide_override):
            success, message = setup.setup_ide_hooks(
                ide_name, dry_run=False, force=True
            )

        assert success is True
        backup_file = config_file.with_suffix(".json.backup")
        assert backup_file.exists()

    def test_setup_ide_hooks_stops_when_existing_config_backup_fails(self, tmp_path):
        """A failed hook backup leaves the existing host config unchanged."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        original = b'{"userSetting": true}\n'
        config_file.write_bytes(original)
        ide_override = self._make_ide_config_override(setup, "claude", config_file)

        with (
            mock.patch.object(setup, "IDE_CONFIGS", ide_override),
            mock.patch.object(setup, "backup_config", return_value=None),
        ):
            success, message = setup.setup_ide_hooks("claude", force=True)

        assert success is False
        assert str(config_file) in message
        assert "backup" in message.lower()
        assert config_file.read_bytes() == original

    def test_setup_ide_hooks_noop_does_not_create_backup(self, tmp_path):
        """A repeated identical hook merge does not rewrite or back up."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        ide_override = self._make_ide_config_override(setup, "claude", config_file)

        with (
            mock.patch.object(setup, "IDE_CONFIGS", ide_override),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="ai-guardian",
            ),
            mock.patch.object(
                setup, "verify_gitleaks_installed", return_value=(True, "available")
            ),
        ):
            assert setup.setup_ide_hooks("claude", force=True)[0] is True
            original = config_file.read_bytes()
            assert setup.setup_ide_hooks("claude", force=True)[0] is True

        assert config_file.read_bytes() == original
        assert not (tmp_path / "config.json.backup").exists()

    # ── setup_ide_hooks already-configured (JSON-based) ──────────────────

    @pytest.mark.parametrize(
        "ide_name",
        ["codex"],
        ids=["codex"],
    )
    def test_setup_ide_hooks_json_already_configured(self, tmp_path, ide_name):
        """Setup repairs a partial hook set without force."""
        setup = IDESetup()
        config_file = tmp_path / "config.json"
        config_file.write_text(json.dumps(self._CONFIGURED_CONFIGS[ide_name]))
        ide_override = self._make_ide_config_override(setup, ide_name, config_file)

        with mock.patch.object(setup, "IDE_CONFIGS", ide_override):
            success, message = setup.setup_ide_hooks(
                ide_name, dry_run=False, force=False
            )

        assert success is True
        assert "already configured" not in message

    # ── merge_hooks new (basic IDEs) ─────────────────────────────────────

    @pytest.mark.parametrize(
        "ide_name",
        ["claude", "cursor"],
        ids=["claude", "cursor"],
    )
    def test_merge_hooks_new(self, ide_name):
        """Merging hooks into empty config creates hooks section."""
        setup = IDESetup()
        ai_guardian_hooks = IDESetup.IDE_CONFIGS[ide_name]["hooks"]
        merged, warnings = setup.merge_hooks({}, ai_guardian_hooks, ide_name)
        assert "hooks" in merged or "version" in merged


class TestConfigDirEnvironmentVariable:
    """Test cases for AI_GUARDIAN_CONFIG_DIR environment variable."""

    def test_ai_guardian_config_dir_env_var(self, tmp_path):
        """Test that AI_GUARDIAN_CONFIG_DIR environment variable is respected."""
        from ai_guardian.config.manager import ConfigManager

        custom_dir = tmp_path / "custom-config"
        custom_dir.mkdir()

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(custom_dir)}):
            config_mgr = ConfigManager()
            assert config_mgr.config_dir == custom_dir

    def test_ai_guardian_config_dir_takes_priority_over_xdg(self, tmp_path):
        """Test that AI_GUARDIAN_CONFIG_DIR takes priority over XDG_CONFIG_HOME."""
        from ai_guardian.config.manager import ConfigManager

        ai_guardian_dir = tmp_path / "ai-guardian-custom"
        xdg_dir = tmp_path / "xdg-home"
        ai_guardian_dir.mkdir()
        xdg_dir.mkdir()

        env = {
            "AI_GUARDIAN_CONFIG_DIR": str(ai_guardian_dir),
            "XDG_CONFIG_HOME": str(xdg_dir),
        }

        with mock.patch.dict(os.environ, env, clear=True):
            config_mgr = ConfigManager()
            # Should use AI_GUARDIAN_CONFIG_DIR, not XDG_CONFIG_HOME/ai-guardian
            assert config_mgr.config_dir == ai_guardian_dir
            assert config_mgr.config_dir != xdg_dir / "ai-guardian"

    def test_xdg_config_home_fallback(self, tmp_path):
        """Test XDG_CONFIG_HOME is used when AI_GUARDIAN_CONFIG_DIR is not set."""
        from ai_guardian.config.manager import ConfigManager

        xdg_dir = tmp_path / "xdg-home"
        xdg_dir.mkdir()

        # Only set XDG_CONFIG_HOME, not AI_GUARDIAN_CONFIG_DIR
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_dir)}, clear=True):
            config_mgr = ConfigManager()
            assert config_mgr.config_dir == xdg_dir / "ai-guardian"

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows uses APPDATA")
    def test_default_config_dir_when_no_env_vars(self):
        """Test default config directory when no environment variables are set."""
        from ai_guardian.config.manager import ConfigManager

        # Clear both environment variables
        env_backup = os.environ.copy()
        try:
            if "AI_GUARDIAN_CONFIG_DIR" in os.environ:
                del os.environ["AI_GUARDIAN_CONFIG_DIR"]
            if "AI_GUARDIAN_HOME" in os.environ:
                del os.environ["AI_GUARDIAN_HOME"]
            if "XDG_CONFIG_HOME" in os.environ:
                del os.environ["XDG_CONFIG_HOME"]

            config_mgr = ConfigManager()
            expected = Path("~/.config/ai-guardian").expanduser()
            assert config_mgr.config_dir == expected
        finally:
            os.environ.clear()
            os.environ.update(env_backup)

    def test_config_dir_with_tilde_expansion(self, tmp_path):
        """Test that tilde in AI_GUARDIAN_CONFIG_DIR is expanded."""
        from ai_guardian.config.manager import ConfigManager

        # Use a path with tilde (will be expanded)
        with mock.patch.dict(
            os.environ, {"AI_GUARDIAN_CONFIG_DIR": "~/my-ai-guardian"}
        ):
            config_mgr = ConfigManager()
            # Should be expanded, not contain literal ~
            assert "~" not in str(config_mgr.config_dir)
            assert config_mgr.config_dir == Path("~/my-ai-guardian").expanduser()

    @pytest.mark.skipif(sys.platform == "win32", reason="Windows uses APPDATA")
    def test_get_config_dir_utility_function(self, tmp_path):
        """Test the get_config_dir utility function directly."""
        custom_dir = tmp_path / "test-config"
        custom_dir.mkdir()

        # Test with AI_GUARDIAN_CONFIG_DIR
        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(custom_dir)}):
            result = get_config_dir()
            assert result == custom_dir

        # Test with XDG_CONFIG_HOME only
        xdg_dir = tmp_path / "xdg"
        xdg_dir.mkdir()
        with mock.patch.dict(os.environ, {"XDG_CONFIG_HOME": str(xdg_dir)}, clear=True):
            result = get_config_dir()
            assert result == xdg_dir / "ai-guardian"

        # Test default (no env vars)
        with mock.patch.dict(os.environ, {}, clear=True):
            result = get_config_dir()
            assert result == Path("~/.config/ai-guardian").expanduser()

    def test_setup_remote_config_with_custom_config_dir(self, tmp_path):
        """Test that setup_remote_config respects AI_GUARDIAN_CONFIG_DIR."""
        setup = IDESetup()

        custom_dir = tmp_path / "custom-ai-guardian"
        custom_dir.mkdir()
        config_file = custom_dir / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(custom_dir)}):
            success, message = setup.setup_remote_config(
                "https://example.com/policy.json", dry_run=False
            )

            assert success is True
            assert config_file.exists()

            # Verify the URL was added to config
            with open(config_file) as f:
                config = json.load(f)
            assert "remote_configs" in config
            assert any(
                "example.com" in str(entry)
                for entry in config["remote_configs"]["urls"]
            )

    def test_tool_policy_uses_custom_config_dir(self, tmp_path):
        """Test that ToolPolicyChecker respects AI_GUARDIAN_CONFIG_DIR."""
        from ai_guardian.tools.policy import ToolPolicyChecker

        custom_dir = tmp_path / "custom-config"
        custom_dir.mkdir()

        # Create a test config file
        config_file = custom_dir / "ai-guardian.json"
        test_config = {"builtin_tools": {"deny": ["Bash"], "allow": ["Read"]}}
        config_file.write_text(json.dumps(test_config))

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(custom_dir)}):
            checker = ToolPolicyChecker()
            # Verify it loaded from the custom directory
            assert checker.config is not None


class TestCursorSetup:
    """Test cases for Cursor IDE setup."""

    def test_cursor_setup_writes_explicit_project_scope(self, tmp_path):
        """Explicit Cursor project setup writes only the selected workspace."""
        setup = IDESetup()
        user_hooks = tmp_path / "user" / "hooks.json"
        project_hooks = tmp_path / "project" / ".cursor" / "hooks.json"
        project_hooks.parent.mkdir(parents=True)

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "cursor": {
                    **IDESetup.IDE_CONFIGS["cursor"],
                    "config_path": str(user_hooks),
                }
            },
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/mock/bin/ai-guardian",
            ):
                success, _ = setup.setup_ide_hooks(
                    "cursor",
                    force=True,
                    scope="project",
                    project_dir=str(project_hooks.parent.parent),
                )

        assert success is True
        assert not user_hooks.exists()
        assert project_hooks.exists()

    def test_cursor_cloud_mcp_setup_is_external_and_preserves_project_file(
        self, tmp_path, capsys
    ):
        """Cursor Cloud MCP is external and local project MCP is untouched."""
        from ai_guardian.setup import _install_mcp_config

        project_mcp = tmp_path / "project" / ".cursor" / "mcp.json"
        project_mcp.parent.mkdir(parents=True)
        original_config = {
            "mcpServers": {
                "other": {},
                "ai-guardian": {"command": "existing"},
            }
        }
        project_mcp.write_text(json.dumps(original_config))

        _install_mcp_config(
            IDESetup(),
            "cursor",
            scope="project",
            project_dir=str(project_mcp.parent.parent),
        )

        project_config = json.loads(project_mcp.read_text())
        assert project_config == original_config
        assert project_config["mcpServers"]["other"] == {}
        assert "Cursor Cloud MCP" in capsys.readouterr().out

    def test_cursor_cloud_project_health_uses_hooks_not_project_mcp(self, tmp_path):
        """Cloud project health does not infer MCP from .cursor/mcp.json."""
        setup = IDESetup()
        project_root = tmp_path / "project"
        project_hooks = project_root / ".cursor" / "hooks.json"
        project_hooks.parent.mkdir(parents=True)
        project_mcp = project_root / ".cursor" / "mcp.json"
        project_mcp.write_text(
            json.dumps({"mcpServers": {"ai-guardian": {"command": "local"}}})
        )
        manifest = setup.expected_hook_manifest("cursor")
        project_hooks.write_text(
            json.dumps(
                {
                    "version": 1,
                    "hooks": {
                        event: [{"command": "ai-guardian --ide cursor"}]
                        for event in manifest
                    },
                }
            )
        )

        with mock.patch.object(
            setup, "get_config_path", return_value=str(project_hooks)
        ):
            verification = setup.verify_ide_setup(
                "cursor", scope="project", project_dir=str(project_root)
            )

        assert verification["healthy"] is True
        assert verification["hooks_healthy"] is True
        assert verification["mcp_installed"] is None
        assert verification["mcp_status"] == "external"
        assert verification["mcp_registration"] == "cursor-cloud"
        assert verification["mcp_config_path"] is None

    def test_cursor_effective_health_still_requires_user_scope(self, tmp_path):
        """A project-only config is reported, but is incomplete for setup."""
        setup = IDESetup()
        user_hooks = tmp_path / "user-hooks.json"
        project_hooks = tmp_path / "project" / ".cursor" / "hooks.json"
        project_hooks.parent.mkdir(parents=True)
        manifest = setup.expected_hook_manifest("cursor")
        project_hooks.write_text(
            json.dumps(
                {
                    "version": 1,
                    "hooks": {
                        event: [{"command": "ai-guardian --ide cursor"}]
                        for event in manifest
                    },
                }
            )
        )
        user_mcp = tmp_path / "user-mcp.json"
        project_mcp = tmp_path / "project" / ".cursor" / "mcp.json"
        project_mcp.write_text(
            json.dumps({"mcpServers": {"ai-guardian": {"command": "other"}}})
        )

        def hook_path(_ide, scope="user", project_dir=None):
            return str(user_hooks if scope == "user" else project_hooks)

        def mcp_path(_ide, scope="user", project_dir=None):
            return user_mcp if scope == "user" else project_mcp

        with (
            mock.patch.object(setup, "get_config_path", side_effect=hook_path),
            mock.patch(
                "ai_guardian.setup.mcp.get_mcp_config_path", side_effect=mcp_path
            ),
            mock.patch.object(
                setup, "_cursor_project_root", return_value=project_hooks.parent.parent
            ),
        ):
            verification = setup.verify_ide_setup("cursor")

        assert verification["healthy"] is False
        assert verification["installation_scope"] == "user"
        assert verification["effective_scope"] == "project"
        assert verification["mcp_installed"] is False
        assert verification["effective_mcp_installed"] is True

    def test_merge_hooks_cursor_preserves_other_hooks(self):
        """Merging Cursor hooks preserves existing non-ai-guardian hooks."""
        setup = IDESetup()
        existing_config = {
            "version": 1,
            "hooks": {
                "preToolUse": [{"command": "other-extension"}],
            },
        }
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["cursor"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "cursor"
        )

        pre_tool = merged["hooks"]["preToolUse"]
        commands = [h["command"] for h in pre_tool]
        assert commands[0] == "ai-guardian"
        assert "other-extension" in commands
        assert len(warnings) > 0

    def test_merge_hooks_cursor_no_duplicate_on_rerun(self):
        """Re-running setup doesn't duplicate ai-guardian entries."""
        setup = IDESetup()
        existing_config = {
            "version": 1,
            "hooks": {
                "preToolUse": [
                    {"command": "ai-guardian"},
                    {"command": "other-extension"},
                ],
            },
        }
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["cursor"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "cursor"
        )

        pre_tool = merged["hooks"]["preToolUse"]
        ag_count = sum(1 for h in pre_tool if h.get("command") == "ai-guardian")
        assert ag_count == 1
        assert len(pre_tool) == 2

    def test_merge_hooks_cursor_no_warning_when_alone(self):
        """No warning when ai-guardian is the only hook."""
        setup = IDESetup()
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["cursor"]["hooks"]

        merged, warnings = setup.merge_hooks({}, ai_guardian_hooks, "cursor")

        assert len(warnings) == 0
        assert "hooks" in merged
        assert "preToolUse" in merged["hooks"]


class TestCodexSetup:
    """Test cases for Codex IDE setup."""

    def test_codex_hooks_use_regex_matcher(self):
        """Verify Codex PreToolUse/PostToolUse use regex matcher '.*'."""
        hooks = IDESetup.IDE_CONFIGS["codex"]["hooks"]
        assert hooks["PreToolUse"][0]["matcher"] == ".*"
        assert hooks["PostToolUse"][0]["matcher"] == ".*"
        assert "matcher" not in hooks["UserPromptSubmit"][0]

    def test_codex_hooks_have_timeout(self):
        """Verify Codex hooks include timeout field with event-appropriate values."""
        hooks = IDESetup.IDE_CONFIGS["codex"]["hooks"]
        assert hooks["UserPromptSubmit"][0]["hooks"][0]["timeout"] == 300
        assert hooks["PreToolUse"][0]["hooks"][0]["timeout"] == 300
        assert hooks["PostToolUse"][0]["hooks"][0]["timeout"] == 60

    def test_codex_hooks_include_session_end_and_post_compact(self):
        """Verify Codex config includes SessionEnd and PostCompact hooks."""
        hooks = IDESetup.IDE_CONFIGS["codex"]["hooks"]
        assert "SessionEnd" in hooks
        assert "PostCompact" in hooks
        assert hooks["SessionEnd"][0]["hooks"][0]["command"] == "ai-guardian"
        assert hooks["PostCompact"][0]["hooks"][0]["command"] == "ai-guardian"

    def test_codex_has_only_managed_hook_events(self):
        """Verify Codex setup installs only AI Guardian's managed events."""
        hooks = IDESetup.IDE_CONFIGS["codex"]["hooks"]
        expected = {
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "PostCompact",
            "SessionEnd",
        }
        assert set(hooks.keys()) == expected
        assert set(IDESetup().expected_hook_manifest("codex")) == expected

    def test_codex_excludes_unmanaged_lifecycle_events(self):
        """Verify lifecycle-only events are not installed by setup."""
        hooks = IDESetup.IDE_CONFIGS["codex"]["hooks"]
        for event_name in (
            "SessionStart",
            "PermissionRequest",
            "PreCompact",
            "SubagentStart",
            "SubagentStop",
            "Stop",
            "Interrupt",
        ):
            assert event_name not in hooks

    def test_merge_hooks_codex_preserves_other_hooks(self, tmp_path):
        """Test that merging Codex hooks preserves existing non-ai-guardian hooks."""
        setup = IDESetup()
        existing_config = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "other-tool"}],
                    }
                ]
            }
        }
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["codex"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "codex"
        )

        pre_tool_hooks = merged["hooks"]["PreToolUse"][0]["hooks"]
        assert pre_tool_hooks[0]["command"] == "ai-guardian"
        assert pre_tool_hooks[1]["command"] == "other-tool"
        assert len(warnings) > 0

    def test_merge_hooks_codex_preserves_other_matcher_groups(self):
        """Codex setup keeps custom matcher groups and their order."""
        setup = IDESetup()
        existing_config = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "Bash",
                        "hooks": [
                            {"type": "command", "command": "custom-a"},
                        ],
                    },
                    {
                        "matcher": ".*",
                        "hooks": [
                            {"type": "command", "command": "custom-b"},
                        ],
                    },
                ]
            }
        }

        merged, _ = setup.merge_hooks(
            existing_config,
            IDESetup.IDE_CONFIGS["codex"]["hooks"],
            "codex",
        )

        entries = merged["hooks"]["PreToolUse"]
        assert entries[0]["matcher"] == "Bash"
        assert entries[0]["hooks"][0]["command"] == "custom-a"
        assert entries[1]["matcher"] == ".*"
        assert entries[1]["hooks"][0]["command"] == "ai-guardian"
        assert entries[1]["hooks"][1]["command"] == "custom-b"

    def test_codex_config_path_honors_code_home(self, monkeypatch, tmp_path):
        monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex"))
        assert IDESetup().get_config_path("codex") == str(
            tmp_path / "codex" / "hooks.json"
        )

    def test_list_installed_ides_detects_codex_home(self, monkeypatch, tmp_path):
        """A Codex hook configuration file is installation evidence."""
        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        (codex_home / "hooks.json").write_text('{"hooks": {}}')
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        setup = IDESetup()
        setup.IDE_CONFIGS = {"codex": IDESetup.IDE_CONFIGS["codex"]}

        assert setup.list_installed_ides() == ["codex"]

    def test_codex_config_layers_report_user_and_project(self, monkeypatch, tmp_path):
        codex_home = tmp_path / "codex"
        project = tmp_path / "project"
        (project / ".git").mkdir(parents=True)
        (project / ".codex").mkdir()
        (codex_home / "config.toml").parent.mkdir(parents=True)
        (codex_home / "config.toml").write_text("[hooks]\n", encoding="utf-8")
        (project / ".codex" / "hooks.json").write_text(
            '{"hooks": {}}\n', encoding="utf-8"
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))
        monkeypatch.chdir(project)

        layers = IDESetup().get_codex_config_layers()

        assert [layer["scope"] for layer in layers] == ["user", "project"]
        assert layers[0]["inline_hooks"] is True
        assert layers[1]["hooks_json_exists"] is True

    def test_codex_config_layers_ignore_hooks_state_metadata(
        self, monkeypatch, tmp_path
    ):
        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        (codex_home / "config.toml").write_text(
            '[hooks.state]\n[hooks.state."hooks.json:pre_tool_use:0:0"]\n'
            'trusted_hash = "sha256:example"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        layers = IDESetup().get_codex_config_layers()

        assert layers[0]["config_toml_exists"] is True
        assert layers[0]["inline_hooks"] is False

    def test_codex_setup_reports_inline_hooks_conflict(self, monkeypatch, tmp_path):
        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        (codex_home / "config.toml").write_text("[hooks]\n", encoding="utf-8")
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        success, message = IDESetup().setup_ide_hooks("codex")

        assert success is False
        assert "inline hooks are already defined" in message
        assert not (codex_home / "hooks.json").exists()

    def test_codex_setup_reports_malformed_active_config(self, monkeypatch, tmp_path):
        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        (codex_home / "config.toml").write_text("[hooks\n", encoding="utf-8")
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        success, message = IDESetup().setup_ide_hooks("codex")

        assert success is False
        assert "cannot be parsed" in message
        assert "Fix that file" in message
        assert not (codex_home / "hooks.json").exists()

    def test_codex_setup_writes_user_layer_and_preserves_project_layer(
        self, monkeypatch, tmp_path
    ):
        codex_home = tmp_path / "codex"
        project = tmp_path / "project"
        project_hooks = project / ".codex" / "hooks.json"
        project_hooks.parent.mkdir(parents=True)
        project_hooks.write_text(
            '{"hooks": {"UserPromptSubmit": [{"hooks": '
            '[{"type": "command", "command": "project-hook"}]}]}}\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))
        monkeypatch.chdir(project)

        setup = IDESetup()
        with (
            mock.patch.object(
                setup,
                "verify_gitleaks_installed",
                return_value=(True, "Gitleaks available"),
            ),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/usr/local/bin/ai-guardian",
            ),
        ):
            success, message = setup.setup_ide_hooks("codex")

        assert success is True
        assert (codex_home / "hooks.json").is_file()
        installed_hooks = json.loads(
            (codex_home / "hooks.json").read_text(encoding="utf-8")
        )["hooks"]
        assert set(installed_hooks) == set(setup.expected_hook_manifest("codex"))
        assert json.loads(project_hooks.read_text(encoding="utf-8")) == {
            "hooks": {
                "UserPromptSubmit": [
                    {"hooks": [{"type": "command", "command": "project-hook"}]}
                ]
            }
        }
        assert "preserved active Codex layers" in message
        assert CODEX_COVERAGE_NOTE in message

    def test_codex_mcp_config_path_honors_codex_home(self, monkeypatch, tmp_path):
        """Codex MCP registration follows the same CODEX_HOME as Codex itself."""
        from ai_guardian.setup.mcp import get_codex_mcp_config_path

        codex_home = tmp_path / "codex"
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        assert get_codex_mcp_config_path() == codex_home / "config.toml"

    def test_codex_mcp_install_preserves_toml_and_project_config(
        self, monkeypatch, tmp_path
    ):
        """Global MCP setup preserves unrelated user and project Codex config."""
        from ai_guardian.setup.mcp import _install_mcp_config

        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        project = tmp_path / "project"
        project_config = project / ".codex" / "config.toml"
        project_config.parent.mkdir(parents=True)
        project_config.write_text(
            'model = "project-model"\n\n[mcp_servers.project]\ncommand = "project"\n',
            encoding="utf-8",
        )
        global_config = codex_home / "config.toml"
        global_config.write_text(
            'model = "user-model"\n\n[mcp_servers.other]\ncommand = "other"\n',
            encoding="utf-8",
        )
        project_before = project_config.read_text(encoding="utf-8")
        monkeypatch.setenv("CODEX_HOME", str(codex_home))
        monkeypatch.chdir(project)

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_binary_path",
            return_value="/usr/local/bin/ai-guardian",
        ):
            _install_mcp_config(IDESetup(), "codex")

        installed = tomllib.loads(global_config.read_text(encoding="utf-8"))
        assert installed["model"] == "user-model"
        assert installed["mcp_servers"]["other"]["command"] == "other"
        assert installed["mcp_servers"]["ai-guardian"] == {
            "command": "/usr/local/bin/ai-guardian",
            "args": ["mcp-server"],
            "enabled": True,
        }
        assert project_config.read_text(encoding="utf-8") == project_before
        assert (codex_home / "config.toml.backup").read_text(encoding="utf-8") == (
            'model = "user-model"\n\n[mcp_servers.other]\ncommand = "other"\n'
        )

    def test_codex_mcp_install_reenables_existing_disabled_entry(
        self, monkeypatch, tmp_path
    ):
        """Re-running setup explicitly enables a previously disabled server."""
        from ai_guardian.setup.mcp import _install_mcp_config

        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        global_config = codex_home / "config.toml"
        global_config.write_text(
            'model = "user-model"\n\n'
            "[mcp_servers.ai-guardian]\n"
            'command = "/old/ai-guardian"\n'
            'args = ["mcp-server"]\n'
            "enabled = false\n\n"
            "[mcp_servers.other]\n"
            'command = "other"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_binary_path",
            return_value="/usr/local/bin/ai-guardian",
        ):
            _install_mcp_config(IDESetup(), "codex")

        installed = tomllib.loads(global_config.read_text(encoding="utf-8"))
        assert installed["mcp_servers"]["ai-guardian"]["enabled"] is True
        assert installed["mcp_servers"]["other"]["command"] == "other"

    def test_codex_mcp_install_stops_when_backup_fails(self, monkeypatch, tmp_path):
        """Codex MCP setup does not modify an existing TOML file without backup."""
        from ai_guardian.setup.mcp import _install_mcp_config

        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        global_config = codex_home / "config.toml"
        original = b'model = "user-model"\n\n[mcp_servers.other]\ncommand = "other"\n'
        global_config.write_bytes(original)
        monkeypatch.setenv("CODEX_HOME", str(codex_home))
        setup = IDESetup()

        with (
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/local/bin/ai-guardian",
            ),
            mock.patch.object(setup, "backup_config", return_value=None),
        ):
            _install_mcp_config(setup, "codex")

        assert global_config.read_bytes() == original

    def test_codex_mcp_verification_rejects_disabled_entry(self, tmp_path):
        """Codex health reports an explicitly disabled server as inactive."""
        from ai_guardian.setup.mcp import is_codex_mcp_configured

        config_path = tmp_path / "config.toml"
        config_path.write_text(
            "[mcp_servers.ai-guardian]\n"
            'command = "/usr/local/bin/ai-guardian"\n'
            'args = ["mcp-server"]\n'
            "enabled = false\n",
            encoding="utf-8",
        )

        assert is_codex_mcp_configured(config_path) is False

    def test_codex_mcp_verification_accepts_omitted_enabled(self, tmp_path):
        """Codex health preserves the default-enabled behavior when omitted."""
        from ai_guardian.setup.mcp import is_codex_mcp_configured

        config_path = tmp_path / "config.toml"
        config_path.write_text(
            "[mcp_servers.ai-guardian]\n"
            'command = "/usr/local/bin/ai-guardian"\n'
            'args = ["mcp-server"]\n',
            encoding="utf-8",
        )

        assert is_codex_mcp_configured(config_path) is True

    def test_generic_mcp_verification_reads_json_registration(
        self, monkeypatch, tmp_path
    ):
        """Generic local MCP integrations report a configured JSON entry."""
        from ai_guardian.setup.mcp import verify_mcp_config

        claude_home = tmp_path / "claude"
        claude_home.mkdir()
        config_path = claude_home / ".claude.json"
        config_path.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ai-guardian": {
                            "command": "/usr/local/bin/ai-guardian",
                            "args": ["mcp-server"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(claude_home))

        result = verify_mcp_config("claude")

        assert result["mcp_installed"] is True
        assert result["mcp_status"] == "healthy"
        assert result["mcp_registration"] == "local"
        assert result["mcp_config_path"] == str(config_path)

    def test_generic_mcp_verification_reports_disabled_json_registration(
        self, monkeypatch, tmp_path
    ):
        """An explicitly disabled generic MCP entry is not reported healthy."""
        from ai_guardian.setup.mcp import verify_mcp_config

        config_path = tmp_path / "opencode.jsonc"
        config_path.write_text(
            "// OpenCode config\n" '{"mcp": {"ai-guardian": {"enabled": false,},},}\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENCODE_CONFIG", str(config_path))

        with mock.patch(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            return_value={"generation": "v1"},
        ):
            result = verify_mcp_config("opencode")

        assert result["mcp_installed"] is False
        assert result["mcp_status"] == "disabled"
        assert result["mcp_config_path"] == str(config_path)

    def test_generic_mcp_verification_reports_invalid_json(self, monkeypatch, tmp_path):
        """Malformed local MCP configuration is surfaced as invalid."""
        from ai_guardian.setup.mcp import verify_mcp_config

        config_path = tmp_path / "opencode.json"
        config_path.write_text("not-json", encoding="utf-8")
        monkeypatch.setenv("OPENCODE_CONFIG", str(config_path))

        result = verify_mcp_config("opencode")

        assert result["mcp_installed"] is False
        assert result["mcp_status"] == "invalid"

    def test_generic_mcp_verification_reports_json_schema_error(
        self, monkeypatch, tmp_path
    ):
        """MCP health exposes a wrong server-container shape, not just invalid."""
        from ai_guardian.setup.mcp import verify_mcp_config

        config_path = tmp_path / "opencode.json"
        config_path.write_text('{"mcp": []}', encoding="utf-8")
        monkeypatch.setenv("OPENCODE_CONFIG", str(config_path))

        result = verify_mcp_config("opencode")

        assert result["mcp_installed"] is False
        assert result["mcp_status"] == "invalid"
        assert "Invalid JSON schema" in result["mcp_diagnostic"]
        assert str(config_path) in result["mcp_diagnostic"]

    def test_codex_mcp_verification_reports_toml_parse_error(
        self, monkeypatch, tmp_path
    ):
        """Codex health preserves the TOML parse diagnostic for doctor/tray."""
        from ai_guardian.setup.mcp import verify_mcp_config

        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        config_path = codex_home / "config.toml"
        config_path.write_text("[mcp_servers", encoding="utf-8")
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        result = verify_mcp_config("codex")

        assert result["mcp_status"] == "invalid"
        assert "Invalid TOML" in result["mcp_diagnostic"]
        assert str(config_path) in result["mcp_diagnostic"]

    def test_generic_ide_setup_includes_mcp_health(self, monkeypatch, tmp_path):
        """Combined setup health includes MCP for MCP-only integrations."""
        from ai_guardian.setup.mcp import verify_mcp_config

        junie_home = tmp_path / "junie"
        junie_home.mkdir()
        (junie_home / "mcp.json").write_text(
            json.dumps({"mcpServers": {"ai-guardian": {"command": "ai-guardian"}}}),
            encoding="utf-8",
        )
        monkeypatch.setenv("JUNIE_HOME", str(junie_home))

        result = IDESetup().verify_ide_setup("junie")

        assert result["mcp_installed"] is True
        assert result["mcp_status"] == "healthy"
        assert result["healthy"] is True

    def test_codex_mcp_remove_preserves_unrelated_toml(self, monkeypatch, tmp_path):
        """MCP removal deletes only AI Guardian from the global Codex table."""
        from ai_guardian.setup.mcp import _remove_mcp_config

        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        global_config = codex_home / "config.toml"
        global_config.write_text(
            'model = "user-model"\n\n'
            "[mcp_servers.ai-guardian]\n"
            'command = "/usr/local/bin/ai-guardian"\n'
            'args = ["mcp-server"]\n\n'
            "[mcp_servers.other]\n"
            'command = "other"\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        _remove_mcp_config(IDESetup(), "codex")

        remaining = tomllib.loads(global_config.read_text(encoding="utf-8"))
        assert remaining["model"] == "user-model"
        assert "ai-guardian" not in remaining["mcp_servers"]
        assert remaining["mcp_servers"]["other"]["command"] == "other"
        assert (codex_home / "config.toml.backup").read_text(encoding="utf-8") == (
            'model = "user-model"\n\n'
            "[mcp_servers.ai-guardian]\n"
            'command = "/usr/local/bin/ai-guardian"\n'
            'args = ["mcp-server"]\n\n'
            "[mcp_servers.other]\n"
            'command = "other"\n'
        )

    def test_native_toml_mcp_setup_and_removal_keep_numbered_backups(self, tmp_path):
        """Native TOML setup/removal retains the original and intermediate bytes."""
        from ai_guardian.setup.mcp import (
            _install_toml_mcp_config,
            _remove_toml_mcp_config,
        )

        config_file = tmp_path / "config.toml"
        original = b'model = "user-model"\n\n[mcp_servers.other]\ncommand = "other"\n'
        config_file.write_bytes(original)
        setup = IDESetup()

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_binary_path",
            return_value="/usr/bin/ai-guardian",
        ):
            _install_toml_mcp_config(config_file, "mcp_servers", setup=setup)
            after_install = config_file.read_bytes()
            _remove_toml_mcp_config(config_file, "mcp_servers", setup=setup)

        assert (tmp_path / "config.toml.backup").read_bytes() == original
        assert (tmp_path / "config.toml.backup.1").read_bytes() == after_install
        assert config_file.read_bytes() != after_install

    def test_native_toml_mcp_setup_stops_when_backup_fails(self, tmp_path):
        """Native TOML setup leaves an existing file unchanged on backup failure."""
        from ai_guardian.setup.mcp import _install_toml_mcp_config

        config_file = tmp_path / "config.toml"
        original = b'model = "user-model"\n'
        config_file.write_bytes(original)
        setup = IDESetup()

        with (
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
            mock.patch.object(setup, "backup_config", return_value=None),
        ):
            _install_toml_mcp_config(config_file, "mcp_servers", setup=setup)

        assert config_file.read_bytes() == original

    def test_codex_mcp_install_migrates_stale_project_root_json(
        self, monkeypatch, tmp_path
    ):
        """Setup moves the old project-root entry into the current global layer."""
        from ai_guardian.setup.mcp import _install_mcp_config

        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        legacy = tmp_path / "codex.json"
        legacy.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ai-guardian": {"command": "old"},
                        "other": {"command": "other"},
                    },
                    "unrelated": True,
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))
        monkeypatch.chdir(tmp_path)

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_binary_path",
            return_value="/usr/local/bin/ai-guardian",
        ):
            _install_mcp_config(IDESetup(), "codex")

        migrated = json.loads(legacy.read_text(encoding="utf-8"))
        assert "ai-guardian" not in migrated["mcpServers"]
        assert migrated["mcpServers"]["other"] == {"command": "other"}
        assert migrated["unrelated"] is True
        assert (
            "ai-guardian"
            in tomllib.loads((codex_home / "config.toml").read_text(encoding="utf-8"))[
                "mcp_servers"
            ]
        )

    def test_codex_combined_setup_verification_reports_missing_mcp(
        self, monkeypatch, tmp_path
    ):
        """Hook health remains visible while missing global MCP is reported."""
        codex_home = tmp_path / "codex"
        codex_home.mkdir()
        hooks_config = codex_home / "hooks.json"
        hooks_config.write_text(
            json.dumps(
                {
                    "hooks": {
                        event: [
                            {
                                "hooks": [
                                    {
                                        "type": "command",
                                        "command": (
                                            "/usr/local/bin/ai-guardian " "--ide codex"
                                        ),
                                    }
                                ]
                            }
                        ]
                        for event in IDESetup().expected_hook_manifest("codex")
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        status = IDESetup().verify_ide_setup("codex")

        assert status["hooks_healthy"] is True
        assert status["mcp_installed"] is False
        assert status["healthy"] is False
        assert status["mcp_config_path"] == str(codex_home / "config.toml")


class TestGeminiSetup:
    """Test cases for Gemini CLI setup."""

    def test_gemini_hooks_use_grouped_event_format(self):
        """Gemini settings use event maps with grouped command handlers."""
        hooks_config = IDESetup.IDE_CONFIGS["gemini"]["hooks"]
        hooks = hooks_config["hooks"]
        assert isinstance(hooks, dict)
        assert len(hooks) == 4

        events = set(hooks)
        assert "SessionStart" in events
        assert "BeforeAgent" in events
        assert "BeforeTool" in events
        assert "AfterTool" in events

        for event, definitions in hooks.items():
            assert len(definitions) == 1
            handlers = definitions[0]["hooks"]
            assert len(handlers) == 1
            assert handlers[0]["command"] == "ai-guardian"
            assert handlers[0]["type"] == "command"
            if event in ("BeforeTool", "AfterTool"):
                assert definitions[0]["matcher"] == ".*"

    def test_gemini_tool_hooks_have_matcher(self):
        """Verify tool event groups filter Gemini tools with a matcher."""
        hooks = IDESetup.IDE_CONFIGS["gemini"]["hooks"]["hooks"]
        for event in ("BeforeTool", "AfterTool"):
            assert hooks[event][0]["matcher"] == ".*"

    def test_merge_hooks_gemini_new(self):
        """Test merging Gemini hooks into empty config."""
        setup = IDESetup()
        existing_config = {}
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["gemini"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "gemini"
        )

        assert "hooks" in merged
        assert isinstance(merged["hooks"], dict)
        assert len(merged["hooks"]) == 4
        assert len(warnings) == 0

    def test_merge_hooks_gemini_existing(self):
        """Test merging Gemini hooks preserves other hooks."""
        setup = IDESetup()
        existing_config = {
            "hooks": {
                "BeforeTool": [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "other-tool"}],
                    }
                ]
            }
        }
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["gemini"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "gemini"
        )

        before_tool = merged["hooks"]["BeforeTool"]
        assert before_tool[0]["hooks"][0]["command"] == "ai-guardian"
        assert before_tool[1]["hooks"][0]["command"] == "other-tool"
        assert len(warnings) > 0

    def test_merge_hooks_gemini_migrates_legacy_entries_and_replaces_owned_hooks(
        self,
    ):
        """Upgrade old flat hooks without losing unrelated command handlers."""
        setup = IDESetup()
        existing_config = {
            "hooks": [
                {"event": "BeforeTool", "matcher": ".*", "command": "ai-guardian"},
                {"event": "BeforeTool", "matcher": ".*", "command": "other-tool"},
            ]
        }
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["gemini"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "gemini"
        )

        before_tool = merged["hooks"]["BeforeTool"]
        commands = [entry["hooks"][0]["command"] for entry in before_tool]
        assert commands == ["ai-guardian", "other-tool"]
        assert before_tool[1]["hooks"][0]["type"] == "command"
        assert warnings


class TestClineSetup:
    """Test cases for Cline/ZooCode setup."""

    def test_cline_hooks_are_script_based(self):
        """Verify Cline uses script-based hooks with correct event names."""
        cline_cfg = IDESetup.IDE_CONFIGS["cline"]
        assert cline_cfg["script_based"] is True
        scripts = cline_cfg["hook_scripts"]
        assert "PreToolUse" in scripts
        assert "PostToolUse" in scripts
        assert "UserPromptSubmit" in scripts

    def test_cline_script_content(self):
        """Verify script content calls ai-guardian."""
        cline_cfg = IDESetup.IDE_CONFIGS["cline"]
        content = cline_cfg["script_content"]
        assert content.startswith("#!/bin/sh")
        assert "ai-guardian" in content

    @pytest.mark.skipif(sys.platform == "win32", reason="Unix script hooks test")
    def test_setup_ide_hooks_cline_force(self, tmp_path):
        """Test force flag overwrites existing Cline scripts."""
        setup = IDESetup()
        hooks_dir = tmp_path / ".clinerules" / "hooks"
        hooks_dir.mkdir(parents=True)
        old_script = hooks_dir / "PreToolUse"
        old_script.write_text("#!/bin/sh\nai-guardian\n")

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "cline": {
                    "name": "Cline",
                    "config_path": str(hooks_dir),
                    "config_dir_env_var": None,
                    "config_filename": None,
                    "script_based": True,
                    "hook_scripts": IDESetup.IDE_CONFIGS["cline"]["hook_scripts"],
                    "script_content": IDESetup.IDE_CONFIGS["cline"]["script_content"],
                }
            },
        ):
            success, message = setup.setup_ide_hooks("cline", dry_run=False, force=True)
            assert success is True

            for script_name in ["PreToolUse", "PostToolUse", "UserPromptSubmit"]:
                assert (hooks_dir / script_name).exists()


class TestAugmentSetup:
    """Test cases for Augment Code setup."""

    def test_augment_hook_structure(self):
        """Verify Augment hooks use nested hooks.hooks structure."""
        hooks = IDESetup.IDE_CONFIGS["augment"]["hooks"]
        assert "hooks" in hooks
        inner = hooks["hooks"]
        assert "PreToolUse" in inner
        assert "PostToolUse" in inner

    def test_augment_hooks_use_pipe_matcher(self):
        """Verify Augment hooks use pipe-separated tool matcher."""
        inner = IDESetup.IDE_CONFIGS["augment"]["hooks"]["hooks"]
        matcher = inner["PreToolUse"][0]["matcher"]
        assert "launch-process" in matcher
        assert "str-replace-editor" in matcher
        assert "save-file" in matcher
        assert "view" in matcher

    def test_augment_hooks_have_timeout(self):
        """Verify Augment hooks include timeout field."""
        inner = IDESetup.IDE_CONFIGS["augment"]["hooks"]["hooks"]
        for event in ["PreToolUse", "PostToolUse"]:
            hook_entry = inner[event][0]["hooks"][0]
            assert hook_entry["timeout"] == 5000

    def test_merge_hooks_augment_preserves_other_hooks(self):
        """Test that merging Augment hooks preserves existing non-ai-guardian hooks."""
        setup = IDESetup()
        existing_config = {
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "launch-process|str-replace-editor|save-file|view|remove-files",
                        "hooks": [{"type": "command", "command": "other-tool"}],
                    }
                ]
            }
        }
        ai_guardian_hooks = IDESetup.IDE_CONFIGS["augment"]["hooks"]

        merged, warnings = setup.merge_hooks(
            existing_config, ai_guardian_hooks, "augment"
        )

        pre_tool_hooks = merged["hooks"]["PreToolUse"][0]["hooks"]
        assert pre_tool_hooks[0]["command"] == "ai-guardian"
        assert pre_tool_hooks[1]["command"] == "other-tool"
        assert len(warnings) > 0


class TestSetupHooks:
    """Test cases for setup_hooks function."""

    def test_setup_hooks_no_ide_detected(self, tmp_path):
        """Test setup when no IDE is detected."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = []

            success = setup_hooks()

            assert success is False

    def test_setup_hooks_auto_detect_single(self, tmp_path):
        """Test auto-detection with single IDE."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            success = setup_hooks(interactive=False)

            assert success is True
            mock_instance.setup_ide_hooks.assert_called_once()

    def test_setup_hooks_auto_detect_excludes_healthy_integrations(self, capsys):
        """Automatic setup must not rewrite integrations that are healthy."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
        ):
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.check_hooks_for_ide.side_effect = [
                (True, "Claude Code: configured"),
                (False, "Cursor IDE/CLI: not configured"),
            ]
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(interactive=False) is True

        mock_instance.setup_ide_hooks.assert_called_once_with(
            "cursor", dry_run=False, force=False
        )
        assert "Claude Code" not in capsys.readouterr().out.split("Success", 1)[-1]

    def test_setup_hooks_auto_detect_no_unconfigured_is_successful_noop(self, capsys):
        """Healthy installed integrations produce an informative no-op."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.check_hooks_for_ide.return_value = (
                True,
                "Claude Code: configured",
            )

            assert setup_hooks(interactive=False) is True

        mock_instance.setup_ide_hooks.assert_not_called()
        assert "already configured" in capsys.readouterr().out

    def test_setup_hooks_auto_detect_interactive_selects_subset(self):
        """Interactive multi-setup accepts a targeted selection."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch("builtins.input", return_value="1"),
        ):
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.check_hooks_for_ide.return_value = (
                False,
                "needs setup",
            )
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(interactive=True) is True

        mock_instance.setup_ide_hooks.assert_called_once_with(
            "claude", dry_run=False, force=False
        )

    def test_setup_hooks_auto_detect_yes_configures_all_pending(self):
        """Non-interactive setup configures every pending integration."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
        ):
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.check_hooks_for_ide.return_value = (
                False,
                "needs setup",
            )
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(interactive=False) is True

        assert [
            call.args[0] for call in mock_instance.setup_ide_hooks.call_args_list
        ] == [
            "claude",
            "cursor",
        ]

    def test_setup_hooks_auto_detect_skip_does_not_write_hooks(self):
        """The multi-integration skip choice leaves all hooks untouched."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("builtins.input", return_value="s"),
        ):
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.check_hooks_for_ide.return_value = (
                False,
                "needs setup",
            )

            assert setup_hooks(interactive=True) is False

        mock_instance.setup_ide_hooks.assert_not_called()

    def test_setup_hooks_force_keeps_multi_selection_interactive(self):
        """Force permits overwrites without changing target selection UX."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch("builtins.input", return_value="2"),
        ):
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.check_hooks_for_ide.return_value = (False, "needs setup")
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(interactive=True, force=True) is True

        mock_instance.setup_ide_hooks.assert_called_once_with(
            "cursor", dry_run=False, force=True
        )

    def test_setup_hooks_explicit_ide(self, tmp_path):
        """Test explicit IDE specification."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"cursor": {"name": "Cursor IDE"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            success = setup_hooks(ide_type="cursor", interactive=False)

            assert success is True
            mock_instance.setup_ide_hooks.assert_called_once_with(
                "cursor", dry_run=False, force=False
            )

    def test_setup_hooks_unconfigured_target_keeps_generic_confirmation(self):
        """First-time targeted setup retains its existing confirmation flow."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
            mock.patch("builtins.input", return_value="y") as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.get_config_path.return_value = "/tmp/claude/settings.json"
            mock_instance._is_setup_already_configured.return_value = False
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(ide_type="claude", interactive=True) is True

        prompt.assert_called_once_with("\nContinue? [y/N]: ")
        mock_instance.setup_ide_hooks.assert_called_once_with(
            "claude", dry_run=False, force=False
        )

    def test_setup_hooks_real_configuration_check_selects_overwrite_prompt(self):
        """The real setup preflight recognizes a healthy managed hook set."""
        setup = IDESetup()
        config_path = Path("/tmp/claude/settings.json")
        with (
            mock.patch("ai_guardian.setup.IDESetup", return_value=setup),
            mock.patch.object(setup, "get_config_path", return_value=str(config_path)),
            mock.patch.object(
                setup,
                "verify_hooks_for_ide",
                return_value={"diagnostics": [], "healthy": True},
            ) as verify_hooks,
            mock.patch.object(setup, "setup_ide_hooks") as setup_ide_hooks,
            mock.patch("builtins.input", return_value="") as prompt,
        ):
            assert setup_hooks(ide_type="claude", interactive=True) is False

        verify_hooks.assert_called_once_with("claude", scope="user", project_dir=None)
        prompt.assert_called_once_with(
            "\nForce setup and overwrite the existing configuration? [y/N]: "
        )
        setup_ide_hooks.assert_not_called()

    @pytest.mark.parametrize("response", ["", "n"])
    def test_setup_hooks_existing_configuration_defaults_to_no(self, response, capsys):
        """Declining the overwrite prompt leaves the existing setup untouched."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("builtins.input", return_value=response) as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.get_config_path.return_value = "/tmp/claude/settings.json"
            mock_instance._is_setup_already_configured.return_value = True

            assert setup_hooks(ide_type="claude", interactive=True) is False

        prompt.assert_called_once_with(
            "\nForce setup and overwrite the existing configuration? [y/N]: "
        )
        mock_instance.setup_ide_hooks.assert_not_called()
        output = capsys.readouterr().out
        assert "AI Guardian hooks are already configured for Claude Code." in output
        assert "Setup skipped; existing configuration was not changed." in output
        assert "This will configure ai-guardian hooks" not in output

    @pytest.mark.parametrize("cancel", [KeyboardInterrupt, EOFError])
    def test_setup_hooks_cancelled_overwrite_prompt_skips_setup(self, cancel, capsys):
        """Interrupting or closing the prompt does not overwrite the config."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("builtins.input", side_effect=cancel) as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.get_config_path.return_value = "/tmp/claude/settings.json"
            mock_instance._is_setup_already_configured.return_value = True

            assert setup_hooks(ide_type="claude", interactive=True) is False

        prompt.assert_called_once()
        mock_instance.setup_ide_hooks.assert_not_called()
        assert "Setup skipped; existing configuration was not changed." in (
            capsys.readouterr().out
        )

    def test_setup_hooks_confirming_overwrite_runs_force_setup(self):
        """Confirming the contextual prompt retries the target with force."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
            mock.patch("builtins.input", return_value="yes") as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.get_config_path.return_value = "/tmp/claude/settings.json"
            mock_instance._is_setup_already_configured.return_value = True
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(ide_type="claude", interactive=True) is True

        prompt.assert_called_once_with(
            "\nForce setup and overwrite the existing configuration? [y/N]: "
        )
        mock_instance.setup_ide_hooks.assert_called_once_with(
            "claude", dry_run=False, force=True
        )

    def test_setup_hooks_explicit_force_skips_overwrite_prompt(self):
        """An explicit --force overwrites without another confirmation."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
            mock.patch("builtins.input") as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            assert setup_hooks(ide_type="claude", interactive=True, force=True) is True

        prompt.assert_not_called()
        mock_instance._is_setup_already_configured.assert_not_called()
        mock_instance.setup_ide_hooks.assert_called_once_with(
            "claude", dry_run=False, force=True
        )

    def test_setup_hooks_noninteractive_existing_configuration_does_not_force(
        self, capsys
    ):
        """Non-interactive setup retains its safe no-overwrite behavior."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("builtins.input") as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (
                False,
                "ai-guardian hooks already configured for Claude Code. Use --force to overwrite.",
            )

            assert setup_hooks(ide_type="claude", interactive=False) is False

        prompt.assert_not_called()
        mock_instance._is_setup_already_configured.assert_not_called()
        mock_instance.setup_ide_hooks.assert_called_once_with(
            "claude", dry_run=False, force=False
        )
        assert "Use --force to overwrite" in capsys.readouterr().out

    def test_setup_hooks_cursor_project_target(self, tmp_path):
        """Project setup forwards the selected workspace to hooks and MCP."""
        project_dir = tmp_path / "cloud-project"
        project_dir.mkdir()
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"cursor": {"name": "Cursor IDE"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            success = setup_hooks(
                ide_type="cursor",
                scope="project",
                project_dir=str(project_dir),
                interactive=False,
            )

        assert success is True
        expected_project = str(project_dir.resolve())
        mock_instance.setup_ide_hooks.assert_called_once_with(
            "cursor",
            dry_run=False,
            force=False,
            scope="project",
            project_dir=expected_project,
        )
        mock_mcp.assert_called_once_with(
            mock_instance,
            "cursor",
            dry_run=False,
            scope="project",
            project_dir=expected_project,
        )

    def test_setup_hooks_with_remote_config(self, tmp_path):
        """Test setup with remote config URL."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_remote_config.return_value = (
                True,
                "Remote config added",
            )
            mock_instance.setup_ide_hooks.return_value = (True, "Hooks configured")

            success = setup_hooks(
                ide_type="claude",
                remote_config_url="https://example.com/policy.json",
                interactive=False,
            )

            assert success is True
            mock_instance.setup_remote_config.assert_called_once()
            mock_instance.setup_ide_hooks.assert_called_once()

    def test_setup_hooks_remote_config_only(self, tmp_path):
        """Test setup with only remote config, no IDE."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.setup_remote_config.return_value = (
                True,
                "Remote config added",
            )

            success = setup_hooks(
                remote_config_url="https://example.com/policy.json", interactive=False
            )

            # Should fail because no IDE detected after remote config
            mock_instance.setup_remote_config.assert_called_once()

    def test_setup_hooks_invalid_ide_type(self):
        """Test setup with invalid IDE type."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {}, "cursor": {}}

            success = setup_hooks(ide_type="invalid", interactive=False)

            assert success is False

    def test_setup_hooks_dry_run(self):
        """Test setup in dry-run mode."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "[DRY RUN] Success")

            success = setup_hooks(ide_type="claude", dry_run=True, interactive=False)

            assert success is True
            mock_instance.setup_ide_hooks.assert_called_once_with(
                "claude", dry_run=True, force=False
            )

    def test_setup_hooks_force_mode(self):
        """Test setup with force flag."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            success = setup_hooks(ide_type="claude", force=True, interactive=False)

            assert success is True
            mock_instance.setup_ide_hooks.assert_called_once_with(
                "claude", dry_run=False, force=True
            )

    def test_setup_remote_config_invalid_json(self, tmp_path):
        """Test setup with invalid JSON in existing config."""
        setup = IDESetup()

        config_file = tmp_path / "ai-guardian" / "ai-guardian.json"
        config_file.parent.mkdir(parents=True, exist_ok=True)
        config_file.write_text("invalid json {")

        with mock.patch.dict(
            os.environ, {"XDG_CONFIG_HOME": str(tmp_path), "AI_GUARDIAN_CONFIG_DIR": ""}
        ):
            success, message = setup.setup_remote_config(
                "https://example.com/policy.json", dry_run=False
            )

            assert success is False
            assert "Invalid JSON" in message

    def test_setup_ide_hooks_unknown_ide(self):
        """Test setup with unknown IDE type."""
        setup = IDESetup()

        success, message = setup.setup_ide_hooks(
            "unknown_ide", dry_run=False, force=False
        )

        assert success is False
        assert "Unknown IDE type" in message

    def test_claude_config_dir_env_var(self, tmp_path):
        """Test that CLAUDE_CONFIG_DIR environment variable is respected."""
        setup = IDESetup()

        custom_dir = tmp_path / "custom-claude"
        custom_dir.mkdir(parents=True)

        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(custom_dir)}):
            config_path = setup.get_claude_config_path()
            assert config_path == str(custom_dir / "settings.json")

    def test_claude_config_dir_default(self):
        """Test default Claude config path when env var not set."""
        setup = IDESetup()

        with mock.patch.dict(os.environ, {}, clear=True):
            if "CLAUDE_CONFIG_DIR" in os.environ:
                del os.environ["CLAUDE_CONFIG_DIR"]
            config_path = setup.get_claude_config_path()
            assert config_path == "~/.claude/settings.json"

    def test_setup_claude_with_custom_config_dir(self, tmp_path):
        """Test setup with custom CLAUDE_CONFIG_DIR."""
        setup = IDESetup()

        custom_dir = tmp_path / "custom-claude"
        custom_dir.mkdir(parents=True)
        config_file = custom_dir / "settings.json"

        with mock.patch.dict(os.environ, {"CLAUDE_CONFIG_DIR": str(custom_dir)}):
            success, message = setup.setup_ide_hooks(
                "claude", dry_run=False, force=False
            )

            assert success is True
            assert config_file.exists()

            # Verify config content
            with open(config_file) as f:
                config = json.load(f)

            assert "hooks" in config
            assert "UserPromptSubmit" in config["hooks"]

    def test_setup_hooks_interactive_shows_correct_path(self, tmp_path, capsys):
        """Test that interactive confirmation shows correct path with CLAUDE_CONFIG_DIR."""
        custom_dir = tmp_path / "custom-claude"
        custom_dir.mkdir(parents=True)

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {
                    "name": "Claude Code",
                    "config_path": "~/.claude/settings.json",
                }
            }
            mock_instance.get_config_path.return_value = str(
                custom_dir / "settings.json"
            )
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            # Mock user saying "no" to abort
            with mock.patch("builtins.input", return_value="n"):
                with mock.patch.dict(
                    os.environ, {"CLAUDE_CONFIG_DIR": str(custom_dir)}
                ):
                    success = setup_hooks(
                        ide_type="claude", interactive=True, dry_run=False
                    )

            # Should have aborted
            assert success is False

            # Check that the correct path was shown in output
            captured = capsys.readouterr()
            assert str(custom_dir / "settings.json") in captured.out

    def test_setup_hooks_aborts_when_config_fails_with_ide(self, tmp_path):
        """setup_hooks returns False when create_default_config fails, even with ide_type set."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.setup.create_default_config",
                return_value=(False, "Profile not found: badprofile"),
            ):
                success = setup_hooks(
                    ide_type="claude",
                    create_config=True,
                    profile="badprofile",
                    interactive=False,
                )

            assert success is False
            mock_instance.setup_ide_hooks.assert_not_called()


class TestInstallScannerMultiple:
    """Test cases for --install-scanner accepting multiple scanners."""

    def test_install_single_scanner(self):
        """Single scanner installs successfully."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.return_value = True
                mock_inst.verify_installation.return_value = True

                success = setup_hooks(install_scanner=["gitleaks"], interactive=False)

                assert success is True
                mock_inst.install.assert_called_once_with(
                    "gitleaks", use_pinned=False, ensure_only=True
                )
                mock_inst.verify_installation.assert_called_once_with("gitleaks")

    def test_install_multiple_scanners(self):
        """Multiple scanners install in sequence."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.return_value = True
                mock_inst.verify_installation.return_value = True

                success = setup_hooks(
                    install_scanner=["gitleaks", "betterleaks"], interactive=False
                )

                assert success is True
                assert mock_inst.install.call_count == 2
                mock_inst.install.assert_any_call(
                    "gitleaks", use_pinned=False, ensure_only=True
                )
                mock_inst.install.assert_any_call(
                    "betterleaks", use_pinned=False, ensure_only=True
                )

    def test_install_no_scanner_when_none(self):
        """No scanner installation when install_scanner is None."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                success = setup_hooks(install_scanner=None, interactive=False)

                assert success is True
                MockInstaller.assert_not_called()

    def test_install_scanner_dry_run(self, capsys):
        """Dry run prints scanner names without installing."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            success = setup_hooks(
                install_scanner=["gitleaks", "betterleaks"],
                dry_run=True,
                interactive=False,
            )

            assert success is True
            captured = capsys.readouterr()
            assert "gitleaks" in captured.out
            assert "betterleaks" in captured.out

    def test_install_scanner_failure_continues_with_yes(self):
        """When a scanner fails and not interactive, setup continues."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.side_effect = [False, True]
                mock_inst.verify_installation.return_value = True

                success = setup_hooks(
                    install_scanner=["gitleaks", "betterleaks"], interactive=False
                )

                assert success is True
                assert mock_inst.install.call_count == 2

    def test_install_scanner_verification_failure(self, capsys):
        """Verification failure prints warning."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.return_value = True
                mock_inst.verify_installation.return_value = False

                success = setup_hooks(install_scanner=["gitleaks"], interactive=False)

                assert success is True
                captured = capsys.readouterr()
                assert "verification failed" in captured.out

    def test_install_all_three_scanners(self):
        """All three scanners install in sequence."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.return_value = True
                mock_inst.verify_installation.return_value = True

                success = setup_hooks(
                    install_scanner=["gitleaks", "betterleaks", "leaktk"],
                    interactive=False,
                )

                assert success is True
                assert mock_inst.install.call_count == 3
                mock_inst.install.assert_any_call(
                    "leaktk", use_pinned=False, ensure_only=True
                )

    def test_install_scanner_with_use_pinned(self):
        """--use-pinned passes use_pinned=True and ensure_only=False to installer."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.return_value = True
                mock_inst.verify_installation.return_value = True

                success = setup_hooks(
                    install_scanner=["gitleaks"], use_pinned=True, interactive=False
                )

                assert success is True
                mock_inst.install.assert_called_once_with(
                    "gitleaks", use_pinned=True, ensure_only=False
                )

    def test_install_scanner_without_use_pinned_default(self):
        """Without --use-pinned, ensure_only=True and use_pinned=False (default)."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch(
                "ai_guardian.scanners.installer.ScannerInstaller"
            ) as MockInstaller:
                mock_inst = MockInstaller.return_value
                mock_inst.install.return_value = True
                mock_inst.verify_installation.return_value = True

                success = setup_hooks(install_scanner=["gitleaks"], interactive=False)

                assert success is True
                mock_inst.install.assert_called_once_with(
                    "gitleaks", use_pinned=False, ensure_only=True
                )

    def test_install_scanner_use_pinned_dry_run(self, capsys):
        """Dry run with --use-pinned prints 'pinned' in output."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            success = setup_hooks(
                install_scanner=["gitleaks"],
                use_pinned=True,
                dry_run=True,
                interactive=False,
            )

            assert success is True
            captured = capsys.readouterr()
            assert "pinned" in captured.out
            assert "gitleaks" in captured.out


class TestCreateDefaultConfig:
    """Test cases for create_default_config functionality."""

    def test_create_default_config_success(self, tmp_path):
        """Test creating default config successfully."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=False, dry_run=False)

            assert success is True
            assert "✓ Created default config" in message
            assert "Secret scanning: Enabled" in message
            assert "Prompt injection: Enabled" in message
            assert "Permissions: Enabled" in message
            assert config_file.exists()

            # Verify config content
            with open(config_file) as f:
                config = json.load(f)

            assert "secret_scanning" in config
            assert config["secret_scanning"]["enabled"] is True
            assert "prompt_injection" in config
            assert config["prompt_injection"]["enabled"] is True
            assert "permissions" in config
            assert config["permissions"]["enabled"] is True
            assert (
                len(config["permissions"]["rules"]) == 4
            )  # catch-all allow + MCP deny(warn) + ai-guardian allow + Skill deny(warn)

    def test_create_default_config_permissive(self, tmp_path):
        """Test creating permissive config."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=True, dry_run=False)

            assert success is True
            assert "✓ Created default config" in message
            assert "Permissions: Disabled" in message
            assert config_file.exists()

            # Verify config content
            with open(config_file) as f:
                config = json.load(f)

            assert config["permissions"]["enabled"] is False
            assert (
                len(config["permissions"]["rules"]) == 1
            )  # catch-all allow rule in permissive mode

    def test_create_default_config_already_exists_preserves(self, tmp_path):
        """Test creating config when file already exists preserves it."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text('{"existing": "config"}')

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=False, dry_run=False)

            assert success is True
            assert "preserving" in message

            with open(config_file) as f:
                config = json.load(f)
            assert config == {"existing": "config"}

    def test_create_default_config_force_overwrite(self, tmp_path):
        """Test --force overwrites existing config."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text('{"existing": "config"}')

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(
                permissive=False, dry_run=False, force=True
            )

            assert success is True
            assert "✓ Created default config" in message

            with open(config_file) as f:
                config = json.load(f)
            assert "secret_scanning" in config
            assert "existing" not in config

    def test_force_strips_deprecated_pattern_server(self, tmp_path):
        """Issue #914: --force must not preserve deprecated secret_scanning.pattern_server."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"
        old_config = {
            "secret_scanning": {
                "enabled": True,
                "pattern_server": {
                    "url": "https://example.com",
                    "patterns_endpoint": "/patterns/gitleaks/8.27.0",
                },
                "engines": [{"type": "toml-patterns"}],
            },
            "prompt_injection": {"enabled": True},
        }
        config_file.write_text(json.dumps(old_config))

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(force=True)

            assert success is True
            with open(config_file) as f:
                config = json.load(f)
            assert "pattern_server" not in config.get("secret_scanning", {})
            assert "pattern_server" not in config

    def test_force_with_profile_strips_deprecated_pattern_server(self, tmp_path):
        """Issue #914: --force --profile @standard must produce clean config."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"
        old_config = {
            "secret_scanning": {
                "pattern_server": {"url": "https://old.example.com"},
            },
        }
        config_file.write_text(json.dumps(old_config))

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(profile="@standard", force=True)

            assert success is True
            with open(config_file) as f:
                config = json.load(f)
            ss = config.get("secret_scanning", {})
            assert "pattern_server" not in ss
            assert "engines" in ss

    def test_force_creates_config_that_passes_doctor(self, tmp_path):
        """Issue #914: config from --force must pass doctor check_global_pattern_server."""
        from ai_guardian.setup import create_default_config
        from ai_guardian.doctor import Doctor, CheckStatus

        config_file = tmp_path / "ai-guardian.json"
        old_config = {
            "secret_scanning": {
                "pattern_server": {"url": "https://stale.example.com"},
            },
        }
        config_file.write_text(json.dumps(old_config))

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, _ = create_default_config(force=True)
            assert success is True

            with open(config_file) as f:
                config = json.load(f)

            doctor = Doctor(fix=False)
            doctor._config = config
            doctor._config_loaded = True
            result = doctor.check_global_pattern_server()
            assert result.status == CheckStatus.PASS

    def test_custom_profile_deprecated_key_stripped(self, tmp_path):
        """Issue #914: even custom profiles with deprecated keys get stripped."""
        from ai_guardian.setup import create_default_config

        profile_file = tmp_path / "custom.json"
        profile_config = {
            "secret_scanning": {
                "enabled": True,
                "pattern_server": {"url": "https://custom.example.com"},
                "engines": [{"type": "toml-patterns"}],
            },
            "prompt_injection": {"enabled": True, "sensitivity": "low"},
        }
        profile_file.write_text(json.dumps(profile_config))

        config_dir = tmp_path / "config"
        config_dir.mkdir()

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(config_dir)}):
            success, message = create_default_config(profile=str(profile_file))

            assert success is True
            config_file = config_dir / "ai-guardian.json"
            with open(config_file) as f:
                config = json.load(f)
            assert "pattern_server" not in config.get("secret_scanning", {})

    def test_create_default_config_dry_run(self, tmp_path):
        """Test dry-run mode for config creation."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=False, dry_run=True)

            assert success is True
            assert "[DRY RUN]" in message
            assert "Would create" in message
            assert not config_file.exists()  # File should not be created

            # Verify JSON is in the message
            assert '"secret_scanning"' in message
            assert '"prompt_injection"' in message
            assert '"permissions"' in message

    def test_create_default_config_dry_run_permissive(self, tmp_path):
        """Test dry-run mode with permissive config."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=True, dry_run=True)

            assert success is True
            assert "[DRY RUN]" in message
            assert not config_file.exists()

            # Verify permissive settings in dry-run output
            assert (
                '"enabled": false' in message or '"enabled":false' in message
            )  # permissions disabled

    def test_setup_hooks_with_create_config(self, tmp_path):
        """Test setup with --create-config flag."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(
                ide_type=None,
                create_config=True,
                permissive=False,
                dry_run=False,
                interactive=False,
            )

            assert success is True
            assert config_file.exists()

    def test_setup_hooks_with_create_config_and_ide(self, tmp_path):
        """Test setup with both --create-config and IDE setup."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
                success = setup_hooks(
                    ide_type="claude",
                    create_config=True,
                    permissive=False,
                    dry_run=False,
                    interactive=False,
                )

                assert success is True
                assert config_file.exists()
                mock_instance.setup_ide_hooks.assert_called_once()

    def test_setup_hooks_auto_detect_create_config_profile_before_all_hooks(self):
        """Create one selected profile before configuring every pending IDE."""
        calls = []

        def create_config(**kwargs):
            calls.append(("config", kwargs))
            return True, "Profile created"

        def setup_ide_hooks(ide_type, **kwargs):
            calls.append(("hooks", ide_type, kwargs))
            return True, "Success"

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch(
                "ai_guardian.setup.create_default_config",
                side_effect=create_config,
            ),
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
        ):
            mock_instance = MockSetup.return_value
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.check_hooks_for_ide.return_value = (False, "needs setup")
            mock_instance.setup_ide_hooks.side_effect = setup_ide_hooks

            assert (
                setup_hooks(
                    create_config=True,
                    profile="@strict",
                    interactive=False,
                )
                is True
            )

        assert calls[0] == (
            "config",
            {
                "permissive": False,
                "dry_run": False,
                "json_output": False,
                "profile": "@strict",
                "force": False,
            },
        )
        assert [call[1] for call in calls[1:]] == ["claude", "cursor"]

    def test_setup_multiple_ides_preserves_config(self, tmp_path):
        """Test setting up multiple IDEs sequentially preserves config (Issue #668)."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)},
                "cursor": {
                    "name": "Cursor",
                    "config_path": str(tmp_path / "hooks.json"),
                },
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
                # First IDE: creates config
                success1 = setup_hooks(
                    ide_type="claude",
                    create_config=True,
                    dry_run=False,
                    interactive=False,
                )
                assert success1 is True
                assert config_file.exists()

                with open(config_file) as f:
                    original_config = json.load(f)

                # Second IDE: should preserve config
                success2 = setup_hooks(
                    ide_type="cursor",
                    create_config=True,
                    dry_run=False,
                    interactive=False,
                )
                assert success2 is True

                with open(config_file) as f:
                    preserved_config = json.load(f)
                assert preserved_config == original_config

    def test_setup_hooks_create_config_only(self, tmp_path):
        """Test setup with only --create-config (no IDE or remote config)."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(
                ide_type=None,
                remote_config_url=None,
                create_config=True,
                permissive=False,
                dry_run=False,
                interactive=False,
            )

            assert success is True
            assert config_file.exists()

    def test_setup_hooks_creates_cache_dir(self, tmp_path):
        """setup --create-config creates cache dir proactively (Issue #1499)."""
        from ai_guardian.setup import setup_hooks

        cache_dir = tmp_path / "cache" / "ai-guardian"

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(
                os.environ,
                {
                    "AI_GUARDIAN_CONFIG_DIR": str(tmp_path),
                    "AI_GUARDIAN_CACHE_DIR": str(cache_dir),
                },
            ),
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            setup_hooks(
                ide_type=None,
                remote_config_url=None,
                create_config=True,
                permissive=False,
                dry_run=False,
                interactive=False,
            )

        assert (
            cache_dir.exists()
        ), "cache dir should be created proactively during setup"

    def test_create_config_exists_does_not_block_ide_hooks(self, tmp_path):
        """Test --create-config failure (config exists) does not block --ide hook setup (Issue #561)."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text("{}")
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")

            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
                success = setup_hooks(
                    ide_type="claude",
                    create_config=True,
                    permissive=False,
                    dry_run=False,
                    interactive=False,
                )

                assert success is True
                mock_instance.setup_ide_hooks.assert_called_once()

    def test_create_config_exists_does_not_block_mcp(self, tmp_path):
        """Test --create-config failure (config exists) does not block MCP installation (Issue #561)."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text("{}")
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance.get_config_path.return_value = str(ide_config_file)

            with mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp:
                with mock.patch.dict(
                    os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}
                ):
                    success = setup_hooks(
                        ide_type="claude",
                        create_config=True,
                        permissive=False,
                        dry_run=False,
                        interactive=False,
                    )

                    assert success is True
                    mock_instance.setup_ide_hooks.assert_called_once()
                    mock_mcp.assert_called_once()

    def test_create_config_only_preserves_when_exists(self, tmp_path):
        """Test --create-config alone succeeds with preserving message when config exists (Issue #668)."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text('{"custom": "value"}')

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(
                ide_type=None,
                remote_config_url=None,
                create_config=True,
                permissive=False,
                dry_run=False,
                interactive=False,
            )

            assert success is True
            with open(config_file) as f:
                config = json.load(f)
            assert config == {"custom": "value"}

    def test_create_config_force_overwrites_when_exists(self, tmp_path):
        """Test --create-config --force overwrites existing config (Issue #668)."""
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text('{"custom": "value"}')

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(
                ide_type=None,
                remote_config_url=None,
                create_config=True,
                force=True,
                permissive=False,
                dry_run=False,
                interactive=False,
            )

            assert success is True
            with open(config_file) as f:
                config = json.load(f)
            assert "secret_scanning" in config
            assert "custom" not in config

    def test_get_default_config_template_secure(self):
        """Test _get_default_config_template returns secure config by default."""
        from ai_guardian.setup import _get_default_config_template

        config = _get_default_config_template(permissive=False)

        assert config["secret_scanning"]["enabled"] is True
        assert config["secret_scanning"]["additional_patterns"] == []
        assert config["prompt_injection"]["enabled"] is True
        assert config["permissions"]["enabled"] is True
        assert len(config["permissions"]["rules"]) == 4
        assert config["permissions"]["rules"][0]["matcher"] == "*"
        assert config["permissions"]["rules"][0]["mode"] == "allow"
        assert config["permissions"]["rules"][1]["matcher"] == "mcp__*"
        assert config["permissions"]["rules"][1]["mode"] == "deny"
        assert config["permissions"]["rules"][2]["matcher"] == "mcp__ai-guardian__*"
        assert config["permissions"]["rules"][2]["mode"] == "allow"
        assert config["permissions"]["rules"][3]["matcher"] == "Skill"
        assert config["permissions"]["rules"][3]["mode"] == "deny"

    def test_get_default_config_template_permissive(self):
        """Test _get_default_config_template returns permissive config."""
        from ai_guardian.setup import _get_default_config_template

        config = _get_default_config_template(permissive=True)

        assert config["secret_scanning"]["enabled"] is True
        assert config["prompt_injection"]["enabled"] is True
        assert config["permissions"]["enabled"] is False
        assert len(config["permissions"]["rules"]) == 1
        assert config["permissions"]["rules"][0]["matcher"] == "*"
        assert config["permissions"]["rules"][0]["mode"] == "allow"

    def test_default_config_omits_absolute_cache_path(self, tmp_path):
        """Test that generated config does not contain absolute cache paths (issue #492)."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=False, dry_run=False)

            assert success is True

            with open(config_file) as f:
                config = json.load(f)

            engines = config["secret_scanning"]["engines"]
            gitleaks = next(
                e
                for e in engines
                if isinstance(e, dict) and e.get("type") == "gitleaks"
            )
            cache = gitleaks["pattern_server"]["cache"]
            assert "path" not in cache, (
                "cache.path should not be in default config; "
                "let get_cache_dir() resolve it at runtime"
            )
            assert (
                "pattern_server" not in config["secret_scanning"]
            ), "Top-level pattern_server is deprecated; must use per-engine format"

    def test_default_config_template_no_absolute_paths(self):
        """Test that _get_default_config_template has no absolute paths in cache."""
        from ai_guardian.setup import _get_default_config_template

        config = _get_default_config_template(permissive=False)
        engines = config["secret_scanning"]["engines"]
        gitleaks = next(
            e for e in engines if isinstance(e, dict) and e.get("type") == "gitleaks"
        )
        cache = gitleaks["pattern_server"]["cache"]
        assert "path" not in cache

    def test_default_config_uses_per_engine_pattern_server(self):
        """Test that default config uses per-engine pattern_server, not legacy format (issue #558)."""
        from ai_guardian.setup import _get_default_config_template

        config = _get_default_config_template(permissive=False)
        ss = config["secret_scanning"]

        assert "pattern_server" not in ss, (
            "Top-level secret_scanning.pattern_server is deprecated; "
            "use per-engine format instead"
        )

        engines = ss["engines"]
        assert len(engines) == 2
        assert engines[0]["type"] == "toml-patterns"
        assert "default" in ss["_comment_engines"].lower()
        assert "explicit list replaces this default" in ss["_comment_engines"]
        assert "omit toml-patterns to opt out" in ss["_comment_engines"]
        engine = engines[1]
        assert isinstance(engine, dict)
        assert engine["type"] == "gitleaks"
        assert "pattern_server" in engine
        ps = engine["pattern_server"]
        assert (
            ps["url"] == "https://raw.githubusercontent.com/leaktk/patterns/main/target"
        )
        assert ps["patterns_endpoint"] == "/patterns/gitleaks/8.27.0"
        assert ps["warn_on_failure"] is True
        assert ps["cache"]["refresh_interval_hours"] == 12
        assert ps["cache"]["expire_after_hours"] == 168

    def test_existing_config_with_absolute_cache_path_still_works(self, tmp_path):
        """Test backward compat: existing configs with absolute cache.path still load."""
        from ai_guardian.config.utils import get_cache_dir

        abs_path = str(get_cache_dir() / "patterns.toml")
        cache_config = {"path": abs_path, "refresh_interval_hours": 12}
        from pathlib import Path

        resolved = Path(
            cache_config.get("path", str(get_cache_dir() / "patterns.toml"))
        ).expanduser()
        assert resolved == Path(abs_path).expanduser()

    def test_create_default_config_with_schema(self, tmp_path):
        """Test that default config includes schema reference."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=False, dry_run=False)

            assert success is True

            # Verify schema is included
            with open(config_file) as f:
                config = json.load(f)

            assert "$schema" in config
            assert "ai-guardian-config.schema.json" in config["$schema"]

    @pytest.mark.skipif(
        sys.platform == "win32", reason="Windows file:// URI format differs"
    )
    def test_schema_uses_bundled_file_uri(self):
        """Test that $schema uses a file:// URI pointing to the bundled schema."""
        from ai_guardian.setup import _get_default_config_template

        config = _get_default_config_template(permissive=False)

        assert config["$schema"].startswith("file://")
        assert config["$schema"].endswith("ai-guardian-config.schema.json")
        # Verify the file actually exists at the resolved path
        from urllib.parse import urlparse, unquote

        parsed = urlparse(config["$schema"])
        schema_file = Path(unquote(parsed.path))
        assert schema_file.is_file(), f"Schema file does not exist: {schema_file}"

    def test_json_output_returns_valid_json(self, tmp_path):
        """Test that --json flag outputs only valid JSON."""
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(
                permissive=False, dry_run=False, json_output=True
            )

            assert success is True
            # Message should be parseable as valid JSON
            config = json.loads(message)
            assert "$schema" in config
            assert "secret_scanning" in config
            # Should not contain non-JSON text
            assert "[DRY RUN]" not in message
            assert "✓" not in message

    def test_json_output_with_permissive(self):
        """Test that --json with --permissive outputs permissive config."""
        from ai_guardian.setup import create_default_config

        success, message = create_default_config(
            permissive=True, dry_run=False, json_output=True
        )

        assert success is True
        config = json.loads(message)
        assert config["permissions"]["enabled"] is False

    def test_json_output_skips_exists_check(self, tmp_path):
        """Test that --json doesn't fail when config already exists."""
        from ai_guardian.setup import create_default_config

        config_file = tmp_path / "ai-guardian.json"
        config_file.write_text("{}")

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(
                permissive=False, dry_run=False, json_output=True
            )

            assert success is True
            config = json.loads(message)


class TestCreateConfigWithProfile:
    """Test create_default_config() with profile parameter."""

    def test_create_config_with_profile_minimal(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(profile="@minimal")
            assert success is True
            assert "profile" in message.lower()

            config_file = tmp_path / "ai-guardian.json"
            with open(config_file) as f:
                config = json.load(f)
            assert config["permissions"]["enabled"] is False
            assert config["prompt_injection"]["sensitivity"] == "low"

    def test_create_config_with_profile_standard(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(profile="@standard")
            assert success is True

            config_file = tmp_path / "ai-guardian.json"
            with open(config_file) as f:
                config = json.load(f)
            assert config["permissions"]["enabled"] is True
            assert config["prompt_injection"]["sensitivity"] == "medium"

    def test_create_config_with_profile_strict(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(profile="@strict")
            assert success is True

            config_file = tmp_path / "ai-guardian.json"
            with open(config_file) as f:
                config = json.load(f)
            assert config["on_scan_error"] == "block"
            assert config["prompt_injection"]["sensitivity"] == "high"
            assert config["annotations"]["enabled"] is False

    def test_create_config_profile_not_found(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(profile="@nonexistent")
            assert success is False
            assert "Unknown built-in profile" in message

    def test_create_config_profile_dry_run(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(profile="@strict", dry_run=True)
            assert success is True
            assert "[DRY RUN]" in message
            assert not (tmp_path / "ai-guardian.json").exists()

    def test_create_config_profile_json_output(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(
                profile="@minimal", json_output=True
            )
            assert success is True
            config = json.loads(message)
            assert config["permissions"]["enabled"] is False

    def test_profile_does_not_break_permissive(self, tmp_path):
        from ai_guardian.setup import create_default_config

        with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
            success, message = create_default_config(permissive=True)
            assert success is True
            config_file = tmp_path / "ai-guardian.json"
            with open(config_file) as f:
                config = json.load(f)
            assert config["permissions"]["enabled"] is False


class TestSetupHooksProfiles:
    """Test setup_hooks() with profile-related parameters."""

    def test_list_profiles(self, capsys):
        from ai_guardian.setup import setup_hooks

        success = setup_hooks(list_profiles=True)
        assert success is True
        captured = capsys.readouterr()
        assert "@minimal" in captured.out
        assert "@standard" in captured.out
        assert "@strict" in captured.out

    def test_save_profile(self, tmp_path):
        from ai_guardian.setup import setup_hooks

        config_file = tmp_path / "auto_config" / "ai-guardian.json"
        config_file.parent.mkdir(parents=True, exist_ok=True)
        config_file.write_text(json.dumps({"test": True}))

        success = setup_hooks(save_profile="my-team")
        assert success is True

        profiles_dir = tmp_path / "auto_config" / "profiles"
        saved = json.loads((profiles_dir / "my-team.json").read_text())
        assert saved["test"] is True

    def test_save_profile_no_config(self, tmp_path, capsys):
        from ai_guardian.setup import setup_hooks

        success = setup_hooks(save_profile="my-team")
        assert success is False

    def test_profile_without_create_config(self, capsys):
        from ai_guardian.setup import setup_hooks

        success = setup_hooks(profile="@strict")
        assert success is False
        captured = capsys.readouterr()
        assert "--profile requires --create-config" in captured.err


class TestSetupJsonOutput:
    """Test that setup --json outputs clean JSON with no log text (Issue #518)."""

    def test_json_profile_without_create_config_is_machine_readable(self, capsys):
        """JSON mode preserves incompatible profile validation without prompting."""
        from ai_guardian.setup import setup_hooks

        assert setup_hooks(profile="@strict", json_output=True) is False

        captured = capsys.readouterr()
        assert json.loads(captured.out) == {
            "success": False,
            "error": "--profile requires --create-config",
        }
        assert captured.err == ""

    def test_json_output_ide_explicit(self, tmp_path, capsys):
        """setup --ide claude --json outputs parseable JSON only."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {"PreToolUse": []}}

            success = setup_hooks(
                ide_type="claude",
                json_output=True,
                interactive=False,
            )

        assert success is True
        captured = capsys.readouterr()
        # stdout must be valid JSON
        result = json.loads(captured.out)
        assert result["success"] is True
        assert result["ide"] == "claude"
        assert "hooks" in result
        # No log text on stderr
        assert "AI Guardian" not in captured.err
        assert "initialized" not in captured.err

    def test_json_existing_configuration_does_not_prompt_or_overwrite(
        self, tmp_path, capsys
    ):
        """JSON setup preserves the existing no-overwrite contract."""
        ide_config_file = tmp_path / "settings.json"

        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("builtins.input") as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (
                False,
                "ai-guardian hooks already configured for Claude Code. Use --force to overwrite.",
            )

            assert (
                setup_hooks(ide_type="claude", json_output=True, interactive=True)
                is False
            )

        prompt.assert_not_called()
        mock_instance.setup_ide_hooks.assert_called_once_with(
            "claude", dry_run=False, force=False
        )
        result = json.loads(capsys.readouterr().out)
        assert result["success"] is False
        assert "Use --force to overwrite" in result["error"]

    def test_json_output_ide_dry_run(self, tmp_path, capsys):
        """setup --ide claude --json --dry-run outputs clean JSON."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (
                True,
                "[DRY RUN] Would configure...",
            )
            mock_instance._last_merged_config = {
                "hooks": {"PreToolUse": [{"type": "command", "command": "ai-guardian"}]}
            }

            success = setup_hooks(
                ide_type="claude",
                json_output=True,
                dry_run=True,
            )

        assert success is True
        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["success"] is True
        assert result["dry_run"] is True
        assert "hooks" in result
        # No human-readable messages mixed in
        assert "[DRY RUN]" not in captured.out.split("{", 1)[0]

    def test_json_output_no_log_text(self, tmp_path, capsys):
        """stdout contains only JSON — no version banner, no progress messages."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            setup_hooks(
                ide_type="claude",
                json_output=True,
                interactive=False,
            )

        captured = capsys.readouterr()
        # First non-whitespace char must be '{'
        stripped = captured.out.strip()
        assert stripped.startswith("{"), f"Output starts with non-JSON: {stripped[:80]}"
        assert stripped.endswith("}")
        # Must be valid JSON
        json.loads(stripped)

    def test_json_output_auto_detects_and_configures_all_pending(
        self, tmp_path, capsys
    ):
        """JSON setup configures pending integrations without prompting."""
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch("ai_guardian.setup._handle_mcp_setup"),
            mock.patch(
                "ai_guardian.setup._resolve_binary_path",
                return_value="/usr/local/bin/ai-guardian",
            ),
            mock.patch("builtins.input") as prompt,
        ):
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code"},
                "cursor": {"name": "Cursor IDE/CLI"},
            }
            mock_instance.list_installed_ides.return_value = ["claude", "cursor"]
            mock_instance.check_hooks_for_ide.return_value = (False, "needs setup")
            mock_instance.get_config_path.return_value = str(tmp_path / "hooks.json")
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            assert setup_hooks(json_output=True) is True

        result = json.loads(capsys.readouterr().out)
        assert result["ides"] == ["claude", "cursor"]
        assert [item["ide"] for item in result["results"]] == ["claude", "cursor"]
        assert all(item["success"] is True for item in result["results"])
        prompt.assert_not_called()

    def test_json_output_auto_detects_healthy_integrations_as_noop(self, capsys):
        """JSON setup reports a successful no-op when everything is healthy."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}
            mock_instance.list_installed_ides.return_value = ["claude"]
            mock_instance.check_hooks_for_ide.return_value = (
                True,
                "Claude Code: configured",
            )

            assert setup_hooks(json_output=True) is True

        result = json.loads(capsys.readouterr().out)
        assert result["success"] is True
        assert result["configured"] == ["claude"]
        assert "already configured" in result["message"]
        mock_instance.setup_ide_hooks.assert_not_called()

    def test_json_output_includes_mcp(self, tmp_path, capsys):
        """setup --ide claude --json always includes MCP server config."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            setup_hooks(
                ide_type="claude",
                json_output=True,
                interactive=False,
            )

        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert "mcp_servers" in result
        assert "ai-guardian" in result["mcp_servers"]
        mcp_entry = result["mcp_servers"]["ai-guardian"]
        assert _is_ai_guardian_command(
            " ".join([mcp_entry["command"], *mcp_entry["args"]])
        )
        assert mcp_entry["args"][-1] == "mcp-server"

    def test_json_output_codex_mcp_is_enabled(self, monkeypatch, tmp_path, capsys):
        """Codex JSON setup reports an explicitly enabled MCP server."""
        codex_home = tmp_path / "codex"
        ide_config_file = codex_home / "hooks.json"
        monkeypatch.setenv("CODEX_HOME", str(codex_home))

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "codex": {"name": "Codex", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            with (
                mock.patch("ai_guardian.setup._handle_mcp_setup"),
                mock.patch(
                    "ai_guardian.setup._resolve_binary_path",
                    return_value="/usr/local/bin/ai-guardian",
                ),
            ):
                setup_hooks(
                    ide_type="codex",
                    json_output=True,
                    interactive=False,
                )

        result = json.loads(capsys.readouterr().out)
        assert result["mcp_servers"]["ai-guardian"]["enabled"] is True

    def test_json_output_cursor_project_reports_external_mcp(self, tmp_path, capsys):
        """Cursor Cloud JSON setup reports external MCP registration."""
        project_dir = tmp_path / "cloud-project"
        project_dir.mkdir()
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "cursor": {
                    "name": "Cursor IDE/CLI",
                    "config_path": str(ide_config_file),
                }
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            setup_hooks(
                ide_type="cursor",
                json_output=True,
                interactive=False,
                scope="project",
                project_dir=str(project_dir),
            )

        result = json.loads(capsys.readouterr().out)
        assert result["mcp_status"] == "external"
        assert result["mcp_registration"] == "cursor-cloud"
        assert result["mcp_config_path"] is None
        assert "mcp_servers" not in result

    def test_json_output_no_mcp_excludes_mcp(self, tmp_path, capsys):
        """setup --ide claude --no-mcp --json excludes MCP server config."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            with mock.patch("ai_guardian.setup._handle_mcp_setup"):
                setup_hooks(
                    ide_type="claude",
                    json_output=True,
                    interactive=False,
                    no_mcp=True,
                )

        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert "mcp_servers" not in result

    def test_json_output_with_create_config(self, tmp_path, capsys):
        """setup --ide claude --create-config --json includes ai_guardian_config."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.get_config_path.return_value = str(ide_config_file)
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance._last_merged_config = {"hooks": {}}

            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
                setup_hooks(
                    ide_type="claude",
                    json_output=True,
                    interactive=False,
                    create_config=True,
                )

        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["success"] is True
        assert "ai_guardian_config" in result
        assert "hooks" in result

    def test_json_output_error_invalid_ide(self, capsys):
        """setup --ide invalid --json outputs JSON error."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {"claude": {"name": "Claude Code"}}

            success = setup_hooks(
                ide_type="invalid",
                json_output=True,
                interactive=False,
            )

        assert success is False
        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["success"] is False
        assert "error" in result

    def test_json_output_error_no_ide_detected(self, capsys):
        """setup --json with no IDE detected outputs JSON error."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = []

            success = setup_hooks(json_output=True, interactive=False)

        assert success is False
        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["success"] is False
        assert "No IDE detected" in result["error"]

    def test_json_output_create_config_only(self, tmp_path, capsys):
        """--json --create-config (without --ide) uses consistent JSON format."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = []

            with mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}):
                success = setup_hooks(
                    create_config=True,
                    json_output=True,
                    interactive=False,
                )

        assert success is True
        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["success"] is True
        assert "ai_guardian_config" in result
        assert "$schema" in result["ai_guardian_config"]


class TestSetupDaemonReload:
    """Test daemon reload notification after setup operations (Issue #680)."""

    def test_create_config_calls_daemon_reload(self, tmp_path, capsys):
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
            mock.patch(
                "ai_guardian.daemon.client.send_reload_config", return_value=True
            ) as mock_reload,
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(create_config=True, interactive=False)

        assert success is True
        mock_reload.assert_called_once()
        assert "Daemon reloaded" in capsys.readouterr().out

    def test_create_config_no_reload_when_daemon_not_running(self, tmp_path, capsys):
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
            mock.patch(
                "ai_guardian.daemon.client.send_reload_config", return_value=False
            ) as mock_reload,
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(create_config=True, interactive=False)

        assert success is True
        mock_reload.assert_called_once()
        assert "Daemon reloaded" not in capsys.readouterr().out

    def test_reload_silences_exceptions(self, tmp_path, capsys):
        with (
            mock.patch("ai_guardian.setup.IDESetup") as MockSetup,
            mock.patch.dict(os.environ, {"AI_GUARDIAN_CONFIG_DIR": str(tmp_path)}),
            mock.patch(
                "ai_guardian.daemon.client.send_reload_config",
                side_effect=Exception("fail"),
            ),
        ):
            MockSetup.return_value.list_installed_ides.return_value = []
            success = setup_hooks(create_config=True, interactive=False)

        assert success is True


class TestKiroSetup:
    """Test cases for Kiro (AWS) setup."""

    def test_kiro_hooks_are_script_based(self):
        """Verify Kiro uses script-based hooks with correct event names."""
        kiro_cfg = IDESetup.IDE_CONFIGS["kiro"]
        assert kiro_cfg["script_based"] is True
        scripts = kiro_cfg["hook_scripts"]
        assert "PreToolUse" in scripts
        assert "PostToolUse" in scripts
        assert "PromptSubmit" in scripts

    def test_kiro_script_content(self):
        """Verify script content calls ai-guardian."""
        kiro_cfg = IDESetup.IDE_CONFIGS["kiro"]
        content = kiro_cfg["script_content"]
        assert content.startswith("#!/bin/sh")
        assert "ai-guardian" in content

    def test_kiro_in_mcp_ide_configs(self):
        """Verify Kiro MCP config entry."""
        from ai_guardian.setup import _MCP_IDE_CONFIGS

        assert "kiro" in _MCP_IDE_CONFIGS
        kiro_mcp = _MCP_IDE_CONFIGS["kiro"]
        assert kiro_mcp["config_file"] == "~/.kiro/settings.json"
        assert kiro_mcp["config_key"] == "mcpServers"
        assert kiro_mcp["skill_dir"] == ".kiro/skills"


class TestMcpMigrationWarning:
    """Tests for MCP migration warning when MCP entry found in settings.json (#756)."""

    def test_warn_when_mcp_in_settings_json(self, tmp_path, capsys):
        """Warns when ai-guardian MCP entry found in ~/.claude/settings.json."""
        from ai_guardian.setup import _install_mcp_config, _MCP_IDE_CONFIGS, IDESetup

        claude_json = tmp_path / ".claude.json"
        settings_dir = tmp_path / ".claude"
        settings_dir.mkdir()
        settings_json = settings_dir / "settings.json"
        settings_json.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ai-guardian": {
                            "command": "ai-guardian",
                            "args": ["mcp-server"],
                        }
                    }
                }
            )
        )

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"claude": {**_MCP_IDE_CONFIGS["claude"], "config_file": str(claude_json)}},
        ):
            with mock.patch(
                "ai_guardian.setup.mcp.Path",
                side_effect=lambda p: Path(
                    str(p).replace("~/.claude/settings.json", str(settings_json))
                ),
            ):
                setup = IDESetup()
                _install_mcp_config(setup, "claude", dry_run=False)

        captured = capsys.readouterr()
        assert "Warning" in captured.out
        assert "settings.json" in captured.out

    def test_no_warn_when_mcp_only_in_claude_json(self, tmp_path, capsys):
        """No warning when MCP only in ~/.claude.json (correct location)."""
        from ai_guardian.setup import _install_mcp_config, _MCP_IDE_CONFIGS, IDESetup

        claude_json = tmp_path / ".claude.json"
        settings_dir = tmp_path / ".claude"
        settings_dir.mkdir()
        settings_json = settings_dir / "settings.json"
        settings_json.write_text(json.dumps({"hooks": {}}))

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"claude": {**_MCP_IDE_CONFIGS["claude"], "config_file": str(claude_json)}},
        ):
            with mock.patch(
                "ai_guardian.setup.mcp.Path",
                side_effect=lambda p: Path(
                    str(p).replace("~/.claude/settings.json", str(settings_json))
                ),
            ):
                setup = IDESetup()
                _install_mcp_config(setup, "claude", dry_run=False)

        captured = capsys.readouterr()
        assert "Warning" not in captured.out

    def test_no_warn_for_non_claude_ide(self, tmp_path, capsys):
        """No migration check runs for non-claude IDEs."""
        from ai_guardian.setup import _install_mcp_config, _MCP_IDE_CONFIGS, IDESetup

        cursor_json = tmp_path / "mcp.json"

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"cursor": {**_MCP_IDE_CONFIGS["cursor"], "config_file": str(cursor_json)}},
        ):
            setup = IDESetup()
            _install_mcp_config(setup, "cursor", dry_run=False)

        captured = capsys.readouterr()
        assert "Warning" not in captured.out


class TestMcpDefaultOn:
    """Tests for MCP server always installed by default (Issue #808, #1377)."""

    def test_mcp_installed_by_default(self, tmp_path):
        """MCP server is always installed by default."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance.get_config_path.return_value = str(ide_config_file)

            with mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp:
                success = setup_hooks(
                    ide_type="claude",
                    interactive=False,
                )

                assert success is True
                mock_mcp.assert_called_once_with(
                    mock_instance,
                    "claude",
                    dry_run=False,
                )

    def test_no_mcp_skips_installation(self, tmp_path):
        """--no-mcp removes MCP server instead of installing it."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance.get_config_path.return_value = str(ide_config_file)

            with mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp:
                success = setup_hooks(
                    ide_type="claude",
                    interactive=False,
                    no_mcp=True,
                )

                assert success is True
                mock_mcp.assert_called_once_with(
                    mock_instance,
                    "claude",
                    no_mcp=True,
                    dry_run=False,
                )

    @pytest.mark.parametrize("ide_type", ["claude", "cursor", "windsurf", "gemini"])
    def test_mcp_default_for_multiple_ides(self, tmp_path, ide_type):
        """MCP is installed by default for all supported IDEs."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = [ide_type]
            mock_instance.IDE_CONFIGS = {
                ide_type: {
                    "name": ide_type.title(),
                    "config_path": str(ide_config_file),
                }
            }
            mock_instance.setup_ide_hooks.return_value = (True, "Success")
            mock_instance.get_config_path.return_value = str(ide_config_file)

            with mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp:
                success = setup_hooks(
                    ide_type=ide_type,
                    interactive=False,
                )

                assert success is True
                mock_mcp.assert_called_once()

    def test_mcp_not_installed_when_hooks_fail(self, tmp_path):
        """MCP setup is skipped when hook setup fails."""
        ide_config_file = tmp_path / "settings.json"

        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.list_detected_ides.return_value = ["claude"]
            mock_instance.IDE_CONFIGS = {
                "claude": {"name": "Claude Code", "config_path": str(ide_config_file)}
            }
            mock_instance.setup_ide_hooks.return_value = (False, "Failed")
            mock_instance.get_config_path.return_value = str(ide_config_file)

            with mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp:
                setup_hooks(
                    ide_type="claude",
                    interactive=False,
                )

                mock_mcp.assert_not_called()

    @pytest.mark.parametrize("ide_type", ["codex", "opencode"])
    def test_setup_repairs_missing_mcp_when_hooks_are_healthy(self, tmp_path, ide_type):
        """A second setup run repairs MCP without forcing healthy hook replacement."""
        with mock.patch("ai_guardian.setup.IDESetup") as MockSetup:
            mock_instance = MockSetup.return_value
            mock_instance.IDE_CONFIGS = {ide_type: {"name": ide_type}}
            mock_instance.setup_ide_hooks.return_value = (
                False,
                "ai-guardian hooks already configured for OpenAI Codex (CLI + Desktop).",
            )
            mock_instance.verify_hooks_for_ide.return_value = {"healthy": True}

            with (
                mock.patch("ai_guardian.setup._handle_mcp_setup") as mock_mcp,
                mock.patch("ai_guardian.setup._notify_daemon_reload"),
            ):
                success = setup_hooks(ide_type=ide_type, interactive=False)

        assert success is True
        mock_mcp.assert_called_once_with(
            mock_instance,
            ide_type,
            dry_run=False,
        )
        mock_instance.setup_ide_hooks.assert_called_once_with(
            ide_type, dry_run=False, force=False
        )

    @pytest.mark.parametrize(
        "verification", [None, {}, {"healthy": False}, {"healthy": "true"}]
    )
    def test_opencode_mcp_repair_requires_verified_healthy_hooks(self, verification):
        with (
            mock.patch("ai_guardian.setup.IDESetup") as setup_class,
            mock.patch("ai_guardian.setup._handle_mcp_setup") as mcp,
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
        ):
            setup = setup_class.return_value
            setup.IDE_CONFIGS = {"opencode": {"name": "OpenCode"}}
            setup.setup_ide_hooks.return_value = (False, "Existing plugin not replaced")
            setup.verify_hooks_for_ide.return_value = verification
            assert setup_hooks(ide_type="opencode", interactive=False) is False
        mcp.assert_not_called()

    def test_opencode_hook_only_setup_does_not_trigger_mcp_repair(self):
        with (
            mock.patch("ai_guardian.setup.IDESetup") as setup_class,
            mock.patch("ai_guardian.setup._handle_mcp_setup") as mcp,
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
        ):
            setup = setup_class.return_value
            setup.IDE_CONFIGS = {"opencode": {"name": "OpenCode"}}
            setup.setup_ide_hooks.return_value = (False, "Already configured")
            setup.verify_hooks_for_ide.return_value = {"healthy": True}
            assert (
                setup_hooks(ide_type="opencode", interactive=False, no_mcp=True)
                is False
            )
        mcp.assert_not_called()


class TestOpenCodeMcpConfig:
    """Tests for OpenCode MCP config handling (#1377)."""

    @pytest.fixture(autouse=True)
    def _v1_mcp_runtime(self, monkeypatch):
        """Keep legacy-shape tests independent of the installed OpenCode CLI."""
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v1"},
        )

    @pytest.fixture(autouse=True)
    def _isolate_opencode_configs(self, monkeypatch, tmp_path):
        """Do not let a developer's machine-wide OpenCode config affect tests."""
        monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(tmp_path / "global"))
        monkeypatch.delenv("OPENCODE_CONFIG", raising=False)
        monkeypatch.setattr(
            "ai_guardian.ide_paths._opencode_system_config_directories",
            lambda: [],
        )
        monkeypatch.setattr(
            "ai_guardian.ide_paths._opencode_managed_preference_files", lambda: []
        )

    @pytest.mark.parametrize(
        "contents, expected",
        [
            ("{", "Invalid JSON"),
            ('{"plugin": "not-a-list"}', "Invalid JSON schema"),
        ],
        ids=["malformed", "schema-invalid"],
    )
    def test_opencode_setup_reports_config_error_without_writing(
        self, tmp_path, contents, expected
    ):
        """OpenCode setup must not replace an unreadable host config."""
        from ai_guardian.setup.hooks import IDESetup

        plugins_dir = tmp_path / "plugins"
        config_file = tmp_path / "opencode.json"
        config_file.write_text(contents, encoding="utf-8")
        before = config_file.read_bytes()
        setup = IDESetup()

        with (
            mock.patch.object(setup, "get_config_path", return_value=str(plugins_dir)),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_opencode_config",
                return_value=config_file,
            ),
        ):
            success, message = setup.setup_ide_hooks("opencode")

        assert success is False
        assert expected in message
        assert str(config_file) in message
        assert config_file.read_bytes() == before
        assert not plugins_dir.exists()

    def test_opencode_plugin_backup_preserves_jsonc_before_write(self, tmp_path):
        """OpenCode plugin registration backs up the exact JSONC source."""
        plugins_dir = tmp_path / "plugins"
        config_file = tmp_path / "opencode.jsonc"
        original = b'// providers remain\n{"provider": {"local": {},},}\n'
        config_file.write_bytes(original)
        setup = IDESetup()

        with (
            mock.patch.object(setup, "get_config_path", return_value=str(plugins_dir)),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.hooks.detect_opencode_runtime",
                return_value={"generation": "v1", "version": "1.18.34"},
            ),
            mock.patch.object(
                setup, "verify_gitleaks_installed", return_value=(True, "available")
            ),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
        ):
            success, message = setup.setup_ide_hooks("opencode", force=True)

        assert success is True
        assert "Successfully configured OpenCode" in message
        assert (tmp_path / "opencode.jsonc.backup").read_bytes() == original
        updated = json.loads(config_file.read_text(encoding="utf-8"))
        assert updated["provider"] == {"local": {}}
        assert updated["plugin"] == [str(plugins_dir / "ai-guardian.ts")]

    def test_opencode_plugin_stops_when_backup_fails(self, tmp_path):
        """OpenCode plugin registration leaves the host config untouched."""
        plugins_dir = tmp_path / "plugins"
        config_file = tmp_path / "opencode.json"
        original = b'{"provider": {"local": {}}}\n'
        config_file.write_bytes(original)
        setup = IDESetup()

        with (
            mock.patch.object(setup, "get_config_path", return_value=str(plugins_dir)),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.hooks.detect_opencode_runtime",
                return_value={"generation": "v1", "version": "1.18.34"},
            ),
            mock.patch.object(setup, "backup_config", return_value=None),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
        ):
            success, message = setup.setup_ide_hooks("opencode", force=True)

        assert success is False
        assert str(config_file) in message
        assert "backup" in message.lower()
        assert config_file.read_bytes() == original

    def test_opencode_setup_keeps_original_backup_across_plugin_and_mcp_writes(
        self, tmp_path
    ):
        """A combined setup keeps the pre-flow bytes in the first backup."""
        plugins_dir = tmp_path / "plugins"
        config_file = tmp_path / "opencode.jsonc"
        original = b'// preserve before setup\n{"provider": {"local": {},},}\n'
        config_file.write_bytes(original)

        with (
            mock.patch.object(
                IDESetup, "get_config_path", return_value=str(plugins_dir)
            ),
            mock.patch.object(
                IDESetup, "verify_gitleaks_installed", return_value=(True, "available")
            ),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.mcp._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.hooks.detect_opencode_runtime",
                return_value={"generation": "v1", "version": "1.18.34"},
            ),
            mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
            mock.patch("ai_guardian.setup._notify_daemon_reload"),
        ):
            assert setup_hooks(ide_type="opencode", interactive=False, force=True)

        intermediate = (tmp_path / "opencode.jsonc.backup.1").read_bytes()
        assert (tmp_path / "opencode.jsonc.backup").read_bytes() == original
        assert b'"plugin"' in intermediate
        assert b'"mcp"' in config_file.read_bytes()

    @pytest.mark.parametrize(
        "suffix, contents, expected",
        [
            (".json", "{", "Invalid JSON"),
            (".jsonc", "{", "Invalid JSONC"),
            (".yaml", "[unclosed", "Invalid YAML"),
            (".toml", "[section", "Invalid TOML"),
        ],
        ids=["json", "jsonc", "yaml", "toml"],
    )
    def test_cli_config_loader_reports_format_errors(
        self, tmp_path, suffix, contents, expected
    ):
        """Host config parsing errors retain their format and file location."""
        from ai_guardian.setup.utils import _load_cli_config

        config_file = tmp_path / f"cli-config{suffix}"
        config_file.write_text(contents, encoding="utf-8")

        config, error = _load_cli_config(config_file)

        assert config is None
        assert expected in error
        assert str(config_file) in error

    def test_cli_config_loader_reports_root_schema_error(self, tmp_path):
        """Host configs must be mappings before setup can merge them."""
        from ai_guardian.setup.utils import _load_cli_config

        config_file = tmp_path / "cli-config.json"
        config_file.write_text("[]", encoding="utf-8")

        config, error = _load_cli_config(config_file)

        assert config is None
        assert "Invalid JSON schema" in error
        assert "top-level object/mapping" in error

    def test_writes_to_existing_json_not_jsonc(self, tmp_path):
        """When opencode.json exists but .jsonc does not, write to .json."""
        from ai_guardian.setup import _install_mcp_config

        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)
        legacy = opencode_dir / "opencode.json"
        legacy.write_text('{"mcp": {}}')

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_opencode_config",
            return_value=legacy,
        ):
            with mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ):
                _install_mcp_config(mock.MagicMock(), "opencode")

        assert legacy.exists()
        jsonc_path = opencode_dir / "opencode.jsonc"
        assert not jsonc_path.exists()
        config = json.loads(legacy.read_text())
        assert "ai-guardian" in config["mcp"]

    def test_opencode_jsonc_mcp_backup_preserves_original_bytes(self, tmp_path):
        """OpenCode MCP setup backs up JSONC before normalizing its write."""
        from ai_guardian.setup import _install_mcp_config

        config_file = tmp_path / "opencode.jsonc"
        original = b'// user comment\n{"mcp": {"other": {"enabled": true,},},}\n'
        config_file.write_bytes(original)

        setup = IDESetup()
        with (
            mock.patch(
                "ai_guardian.setup.mcp._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
        ):
            _install_mcp_config(setup, "opencode")

        assert (tmp_path / "opencode.jsonc.backup").read_bytes() == original
        updated = json.loads(config_file.read_text(encoding="utf-8"))
        assert updated["mcp"]["other"] == {"enabled": True}
        assert updated["mcp"]["ai-guardian"]["command"] == [
            "/usr/bin/ai-guardian",
            "mcp-server",
        ]

    def test_opencode_mcp_stops_when_backup_fails(self, tmp_path):
        """OpenCode MCP setup does not rewrite a file without a backup."""
        from ai_guardian.setup import _install_mcp_config

        config_file = tmp_path / "opencode.json"
        original = b'{"mcp": {"other": {}}}\n'
        config_file.write_bytes(original)
        setup = IDESetup()

        with (
            mock.patch(
                "ai_guardian.setup.mcp._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
            mock.patch.object(setup, "backup_config", return_value=None),
        ):
            _install_mcp_config(setup, "opencode")

        assert config_file.read_bytes() == original

    def test_opencode_mcp_noop_does_not_create_backup(self, tmp_path):
        """An idempotent OpenCode MCP setup preserves formatting and backups."""
        from ai_guardian.setup import _install_mcp_config

        config_file = tmp_path / "opencode.jsonc"
        config_file.write_bytes(
            b'// preserve\n{"mcp": {"ai-guardian": {'
            b'"type": "local", "command": ["/usr/bin/ai-guardian", '
            b'"mcp-server"], "enabled": true,},},}\n'
        )
        setup = IDESetup()

        with (
            mock.patch(
                "ai_guardian.setup.mcp._resolve_opencode_config",
                return_value=config_file,
            ),
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
        ):
            _install_mcp_config(setup, "opencode")

        assert not (tmp_path / "opencode.jsonc.backup").exists()
        assert config_file.read_bytes().startswith(b"// preserve")

    def test_generic_mcp_removal_creates_backup(self, tmp_path):
        """Removing a generic MCP entry backs up the complete source first."""
        from ai_guardian.setup import _remove_mcp_config
        from ai_guardian.setup.mcp import _MCP_IDE_CONFIGS

        config_file = tmp_path / "mcp.json"
        original = (
            b'{"mcpServers": {"ai-guardian": {"command": "old"}, '
            b'"other": {"command": "other"}}}\n'
        )
        config_file.write_bytes(original)
        setup = IDESetup()

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"claude": {"config_file": str(config_file), "config_key": "mcpServers"}},
            clear=True,
        ):
            _remove_mcp_config(setup, "claude")

        assert (tmp_path / "mcp.json.backup").read_bytes() == original
        updated = json.loads(config_file.read_text(encoding="utf-8"))
        assert "ai-guardian" not in updated["mcpServers"]
        assert updated["mcpServers"]["other"] == {"command": "other"}

    def test_generic_mcp_removal_stops_when_backup_fails(self, tmp_path):
        """Generic MCP removal leaves the host file unchanged on backup failure."""
        from ai_guardian.setup import _remove_mcp_config
        from ai_guardian.setup.mcp import _MCP_IDE_CONFIGS

        config_file = tmp_path / "mcp.json"
        original = b'{"mcpServers": {"ai-guardian": {"command": "old"}}}\n'
        config_file.write_bytes(original)
        setup = IDESetup()

        with (
            mock.patch.dict(
                _MCP_IDE_CONFIGS,
                {
                    "claude": {
                        "config_file": str(config_file),
                        "config_key": "mcpServers",
                    }
                },
                clear=True,
            ),
            mock.patch.object(setup, "backup_config", return_value=None),
        ):
            _remove_mcp_config(setup, "claude")

        assert config_file.read_bytes() == original

    def test_prefers_json_when_both_exist(self, tmp_path):
        """When both .json and .jsonc exist, write to .json."""
        from ai_guardian.setup import _install_mcp_config

        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)
        json_file = opencode_dir / "opencode.json"
        json_file.write_text('{"mcp": {}}')
        jsonc = opencode_dir / "opencode.jsonc"
        jsonc.write_text('{"old": true}')

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_opencode_config",
            return_value=json_file,
        ):
            with mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ):
                _install_mcp_config(mock.MagicMock(), "opencode")

        config = json.loads(json_file.read_text())
        assert "ai-guardian" in config["mcp"]
        # jsonc untouched
        assert json.loads(jsonc.read_text()) == {"old": True}

    def test_creates_jsonc_when_neither_exists(self, tmp_path):
        """When no config exists, create opencode.jsonc."""
        from ai_guardian.setup import _install_mcp_config

        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)
        jsonc_path = opencode_dir / "opencode.jsonc"

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_opencode_config",
            return_value=jsonc_path,
        ):
            with mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ):
                _install_mcp_config(mock.MagicMock(), "opencode")

        assert jsonc_path.exists()
        config = json.loads(jsonc_path.read_text())
        assert "ai-guardian" in config["mcp"]

    @pytest.mark.parametrize("generation", ["v1", "v2"])
    @pytest.mark.parametrize("suffix", [".json", ".jsonc"])
    @pytest.mark.parametrize("config_env", ["OPENCODE_CONFIG_DIR", "OPENCODE_CONFIG"])
    def test_setup_selects_generation_and_shared_relocated_config(
        self, tmp_path, monkeypatch, generation, suffix, config_env
    ):
        """Plugin and MCP paths agree for either OpenCode config override."""
        from ai_guardian.setup.mcp import _install_mcp_config, get_mcp_config_path

        monkeypatch.delenv("OPENCODE_CONFIG_DIR", raising=False)
        monkeypatch.delenv("OPENCODE_CONFIG", raising=False)
        if config_env == "OPENCODE_CONFIG_DIR":
            config_dir = tmp_path / "relocated-opencode"
            config_path = config_dir / f"opencode{suffix}"
            monkeypatch.setenv(config_env, str(config_dir))
        else:
            config_path = tmp_path / "profile" / f"settings{suffix}"
            config_dir = config_path.parent
            monkeypatch.setenv(config_env, str(config_path))

        config_path.parent.mkdir(parents=True)
        original = {
            "provider": {"local": {"options": {"keep": True}}},
            "mcp": {
                "timeout": {"startup": 1200},
                "servers": {"other": {"type": "local", "command": ["other"]}},
                "ai-guardian": {"type": "local", "command": ["old"]},
            },
        }
        raw = json.dumps(original, indent=2).encode("utf-8")
        if suffix == ".jsonc":
            raw = b"// Keep this profile comment.\n" + raw
        config_path.write_bytes(raw)

        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": generation},
        )
        monkeypatch.setattr(
            "ai_guardian.setup.mcp._resolve_binary_path",
            lambda: "/usr/bin/ai-guardian",
        )
        setup = IDESetup()

        assert Path(setup.get_config_path("opencode")) == config_dir / "plugins"
        assert get_mcp_config_path("opencode") == config_path

        _install_mcp_config(setup, "opencode")

        assert (
            config_path.with_suffix(config_path.suffix + ".backup").read_bytes() == raw
        )
        updated = json.loads(config_path.read_text(encoding="utf-8"))
        assert updated["provider"] == original["provider"]
        assert updated["mcp"]["timeout"] == {"startup": 1200}
        assert updated["mcp"]["servers"]["other"] == original["mcp"]["servers"]["other"]
        if generation == "v1":
            assert updated["mcp"]["ai-guardian"] == {
                "type": "local",
                "command": ["/usr/bin/ai-guardian", "mcp-server"],
                "enabled": True,
            }
            assert "ai-guardian" not in updated["mcp"]["servers"]
        else:
            assert updated["mcp"]["servers"]["ai-guardian"] == {
                "type": "local",
                "command": ["/usr/bin/ai-guardian", "mcp-server"],
            }
            assert "ai-guardian" not in updated["mcp"]

    @pytest.mark.parametrize(
        "generation, config_fragment, expected_status",
        [
            (
                "v1",
                {"ai-guardian": {"type": "local", "enabled": False}},
                "disabled",
            ),
            (
                "v2",
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    }
                },
                "healthy",
            ),
            (
                "v2",
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                            "disabled": True,
                        }
                    }
                },
                "disabled",
            ),
        ],
    )
    def test_verification_recognizes_generation_specific_registration(
        self, tmp_path, monkeypatch, generation, config_fragment, expected_status
    ):
        """Doctor's MCP verifier reads the active V1 or V2 server location."""
        from ai_guardian.setup.mcp import verify_mcp_config

        config_path = tmp_path / "opencode.jsonc"
        config_path.write_text(
            "// isolated test profile\n" + json.dumps({"mcp": config_fragment}),
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENCODE_CONFIG", str(config_path))
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": generation},
        )

        result = verify_mcp_config("opencode")

        assert result["mcp_status"] == expected_status
        assert result["mcp_installed"] is (expected_status == "healthy")
        assert result["mcp_config_path"] == str(config_path)

    @pytest.mark.parametrize("suffix", [".json", ".jsonc"])
    @pytest.mark.parametrize(
        "generation, mcp, expected_status, expected_layout",
        [
            (
                "v1",
                {
                    "ai-guardian": {
                        "type": "local",
                        "command": ["ai-guardian", "mcp-server"],
                    }
                },
                "healthy",
                "v1",
            ),
            (
                "v2",
                {
                    "ai-guardian": {
                        "type": "local",
                        "command": ["ai-guardian", "mcp-server"],
                    }
                },
                "healthy",
                "legacy-v1",
            ),
            (
                "v2",
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    }
                },
                "healthy",
                "native-v2",
            ),
            (
                "v2",
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "remote",
                            "url": "https://mcp.example.test/mcp",
                        }
                    }
                },
                "healthy",
                "native-v2",
            ),
            (
                "v2",
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "remote",
                            "url": "http://[",
                        }
                    }
                },
                "invalid",
                "native-v2",
            ),
            (
                "v2",
                {
                    "ai-guardian": {
                        "type": "local",
                        "command": ["legacy", "mcp-server"],
                        "enabled": False,
                    },
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    },
                },
                "healthy",
                "native-v2",
            ),
            (
                "v2",
                {
                    "ai-guardian": {
                        "type": "local",
                        "command": ["legacy", "mcp-server"],
                    },
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                            "disabled": True,
                        }
                    },
                },
                "disabled",
                "native-v2",
            ),
            ("v2", {"servers": {}}, "missing", None),
            (
                "v2",
                {"ai-guardian": "not-an-object"},
                "invalid",
                "legacy-v1",
            ),
            (
                "v2",
                {
                    "servers": {
                        "ai-guardian": {"type": "local"},
                    }
                },
                "invalid",
                "native-v2",
            ),
        ],
        ids=[
            "v1-native-runtime",
            "v2-legacy-fallback",
            "v2-native",
            "v2-remote",
            "v2-malformed-remote-url",
            "native-over-legacy",
            "native-disabled-over-legacy",
            "missing",
            "invalid-legacy",
            "invalid-native",
        ],
    )
    def test_v1_and_v2_mcp_layouts_and_precedence(
        self,
        tmp_path,
        monkeypatch,
        suffix,
        generation,
        mcp,
        expected_status,
        expected_layout,
    ):
        """V2 accepts legacy layout, with native entries taking precedence."""
        from ai_guardian.setup.mcp import verify_mcp_config

        config_path = tmp_path / f"opencode{suffix}"
        prefix = "// isolated config\n" if suffix == ".jsonc" else ""
        config_path.write_text(prefix + json.dumps({"mcp": mcp}), encoding="utf-8")
        monkeypatch.setenv("OPENCODE_CONFIG", str(config_path))
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": generation},
        )

        result = verify_mcp_config("opencode")

        assert result["mcp_status"] == expected_status
        assert result["mcp_installed"] is (expected_status == "healthy")
        assert result["mcp_registration_layout"] == expected_layout
        assert result["mcp_config_scope"] == "user"
        assert result["mcp_config_source"] == "OPENCODE_CONFIG"
        assert result["mcp_config_path"] == str(config_path)

    @pytest.mark.parametrize(
        "user_mcp, system_mcp, expected_status, expected_target_status",
        [
            (
                None,
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    }
                },
                "healthy",
                "missing",
            ),
            (
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    }
                },
                {
                    "servers": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                            "disabled": True,
                        }
                    }
                },
                "disabled",
                "healthy",
            ),
        ],
    )
    def test_effective_system_registration_is_distinct_from_user_setup_target(
        self,
        tmp_path,
        monkeypatch,
        user_mcp,
        system_mcp,
        expected_status,
        expected_target_status,
    ):
        """Doctor can distinguish the configured target from higher layers."""
        from ai_guardian.setup.mcp import verify_mcp_config

        user_dir = tmp_path / "user"
        user_dir.mkdir()
        target_path = user_dir / "opencode.jsonc"
        if user_mcp is not None:
            target_path.write_text(json.dumps({"mcp": user_mcp}), encoding="utf-8")
        system_dir = tmp_path / "system"
        system_dir.mkdir()
        system_path = system_dir / "opencode.json"
        system_path.write_text(json.dumps({"mcp": system_mcp}), encoding="utf-8")
        monkeypatch.setenv("OPENCODE_CONFIG", str(target_path))
        monkeypatch.setattr(
            "ai_guardian.ide_paths._opencode_system_config_directories",
            lambda: [system_dir],
        )
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v2"},
        )

        result = verify_mcp_config("opencode")

        assert result["mcp_status"] == expected_status
        assert result["mcp_target_status"] == expected_target_status
        assert result["mcp_config_path"] == str(target_path)
        assert result["mcp_config_scope"] == "user"
        assert result["mcp_config_source"] == "OPENCODE_CONFIG"
        assert result["effective_mcp_scope"] == "system"
        assert result["effective_mcp_source"] == "system"
        assert result["effective_mcp_config_path"] == str(system_path)

    def test_explicit_config_overrides_global_registration(self, tmp_path, monkeypatch):
        """The custom config layer wins over the global registration."""
        from ai_guardian.setup.mcp import verify_mcp_config

        global_dir = tmp_path / "global"
        global_dir.mkdir()
        global_path = global_dir / "opencode.json"
        global_path.write_text(
            json.dumps(
                {
                    "mcp": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["global", "mcp-server"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        explicit_path = tmp_path / "profile" / "settings.jsonc"
        explicit_path.parent.mkdir()
        explicit_path.write_text(
            json.dumps(
                {
                    "mcp": {
                        "servers": {
                            "ai-guardian": {
                                "type": "local",
                                "command": ["custom", "mcp-server"],
                                "disabled": True,
                            }
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENCODE_CONFIG", str(explicit_path))
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v2"},
        )

        result = verify_mcp_config("opencode")

        assert result["mcp_status"] == "disabled"
        assert result["mcp_config_path"] == str(explicit_path)
        assert result["mcp_config_source"] == "OPENCODE_CONFIG"
        assert result["mcp_target_status"] == "disabled"
        assert result["effective_mcp_source"] == "OPENCODE_CONFIG"
        assert result["effective_mcp_config_path"] == str(explicit_path)

    def test_combined_setup_health_uses_effective_registration(
        self, tmp_path, monkeypatch
    ):
        """Healthy effective MCP state keeps combined/tray setup healthy."""
        user_dir = tmp_path / "user"
        user_dir.mkdir()
        target_path = user_dir / "opencode.jsonc"
        system_dir = tmp_path / "system"
        system_dir.mkdir()
        (system_dir / "opencode.json").write_text(
            json.dumps(
                {
                    "mcp": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENCODE_CONFIG", str(target_path))
        monkeypatch.setattr(
            "ai_guardian.ide_paths._opencode_system_config_directories",
            lambda: [system_dir],
        )
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v2"},
        )
        setup = IDESetup()

        with mock.patch.object(
            setup,
            "verify_hooks_for_ide",
            return_value={
                "ide": "opencode",
                "healthy": True,
                "events": {"plugin": "healthy"},
                "obsolete": [],
                "diagnostics": [],
            },
        ):
            result = setup.verify_ide_setup("opencode")

        assert result["hooks_healthy"] is True
        assert result["mcp_status"] == "healthy"
        assert result["mcp_installed"] is True
        assert result["mcp_target_status"] == "missing"
        assert result["healthy"] is True
        assert result["effective_mcp_scope"] == "system"
        assert result["effective_mcp_source"] == "system"

    def test_managed_preference_registration_is_inspected_without_exposing_values(
        self, tmp_path, monkeypatch
    ):
        """Managed config is reported as a source, not as its contents."""
        from ai_guardian.setup.mcp import verify_mcp_config

        target_path = tmp_path / "user" / "opencode.jsonc"
        managed_path = tmp_path / "managed" / "ai.opencode.managed.plist"
        managed_path.parent.mkdir()
        with managed_path.open("wb") as config_file:
            plistlib.dump(
                {
                    "mcp": {
                        "servers": {
                            "ai-guardian": {
                                "type": "local",
                                "command": ["ai-guardian", "mcp-server"],
                            }
                        }
                    }
                },
                config_file,
            )
        monkeypatch.setenv("OPENCODE_CONFIG", str(target_path))
        monkeypatch.setattr(
            "ai_guardian.ide_paths._opencode_managed_preference_files",
            lambda: [managed_path],
        )
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v2"},
        )

        result = verify_mcp_config("opencode")

        assert result["mcp_status"] == "healthy"
        assert result["effective_mcp_scope"] == "managed"
        assert result["effective_mcp_source"] == "managed-preferences"
        assert result["effective_mcp_config_path"] == str(managed_path)
        assert "command" not in json.dumps(result)

    def test_explicit_project_layer_can_supply_effective_registration(
        self, tmp_path, monkeypatch
    ):
        """Project config is checked only for an explicitly supplied workspace."""
        from ai_guardian.setup.mcp import verify_mcp_config

        user_dir = tmp_path / "user"
        user_dir.mkdir()
        project_dir = tmp_path / "project"
        project_config_dir = project_dir / ".opencode"
        project_config_dir.mkdir(parents=True)
        project_path = project_config_dir / "opencode.jsonc"
        project_path.write_text(
            "// project MCP config\n"
            + json.dumps(
                {
                    "mcp": {
                        "ai-guardian": {
                            "type": "local",
                            "command": ["ai-guardian", "mcp-server"],
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(user_dir))
        monkeypatch.setattr(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            lambda: {"generation": "v2"},
        )

        result = verify_mcp_config(
            "opencode", scope="auto", project_dir=str(project_dir)
        )

        assert result["mcp_status"] == "healthy"
        assert result["mcp_target_status"] == "missing"
        assert result["mcp_config_path"] == str(user_dir / "opencode.jsonc")
        assert result["effective_mcp_scope"] == "project"
        assert result["effective_mcp_source"] == "project-opencode-dir"
        assert result["effective_mcp_config_path"] == str(project_path)

    @pytest.mark.parametrize("layout", ["legacy", "v2", "both"])
    def test_removal_cleans_both_shapes_and_preserves_other_servers(
        self, tmp_path, monkeypatch, layout
    ):
        """Uninstall removes owned entries from both OpenCode config generations."""
        from ai_guardian.setup.mcp import _remove_mcp_config

        config_dir = tmp_path / "relocated-opencode"
        config_dir.mkdir()
        config_path = config_dir / "opencode.jsonc"
        mcp = {
            "timeout": {"startup": 1200},
            "servers": {
                "other": {"type": "local", "command": ["other"]},
            },
        }
        if layout in {"legacy", "both"}:
            mcp["ai-guardian"] = {"type": "local", "command": ["legacy"]}
        if layout in {"v2", "both"}:
            mcp["servers"]["ai-guardian"] = {
                "type": "local",
                "command": ["/usr/bin/ai-guardian", "mcp-server"],
            }
        raw = b"// Keep profile comment.\n" + json.dumps(
            {"provider": {"local": {}}, "mcp": mcp}, indent=2
        ).encode("utf-8")
        config_path.write_bytes(raw)
        monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(config_dir))
        setup = IDESetup()

        _remove_mcp_config(setup, "opencode")

        assert config_path.with_suffix(".jsonc.backup").read_bytes() == raw
        updated = json.loads(config_path.read_text(encoding="utf-8"))
        assert updated["provider"] == {"local": {}}
        assert updated["mcp"] == {
            "timeout": {"startup": 1200},
            "servers": {"other": {"type": "local", "command": ["other"]}},
        }

    def test_skip_silently_when_no_config_path(self):
        """IDEs without MCP config path skip silently (no output)."""
        from ai_guardian.setup import _install_mcp_config

        with mock.patch(
            "ai_guardian.setup.mcp._MCP_IDE_CONFIGS",
            {
                "copilot": {"config_key": "mcpServers"},
            },
        ):
            _install_mcp_config(mock.MagicMock(), "copilot")

    def test_skip_silently_when_unknown_ide(self):
        """Unknown IDE types skip silently."""
        from ai_guardian.setup import _install_mcp_config

        _install_mcp_config(mock.MagicMock(), "unknown_ide")


class TestKiloMcpConfig:
    """Tests for Kilo CLI v7.8.27's native ``mcp`` config shape."""

    def test_setup_registers_native_local_entry_and_preserves_other_servers(
        self, tmp_path, monkeypatch
    ):
        from ai_guardian.setup.hooks import IDESetup
        from ai_guardian.setup.mcp import _install_mcp_config, verify_mcp_config

        config_root = tmp_path / "kilo-profile"
        config_root.mkdir()
        config_path = config_root / "kilo.jsonc"
        config_path.write_text(
            '{"provider": {"local": {}}, "mcp": {"other": {"type": "remote", '
            '"url": "https://example.test/mcp"}}}\n',
            encoding="utf-8",
        )
        monkeypatch.setenv("KILO_CONFIG_DIR", str(config_root))
        setup = IDESetup()

        with (
            mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/usr/bin/ai-guardian",
            ),
            mock.patch("ai_guardian.setup.mcp._register_mcp_identity"),
        ):
            _install_mcp_config(setup, "kilo")

        config = json.loads(config_path.read_text(encoding="utf-8"))
        assert config["provider"] == {"local": {}}
        assert config["mcp"]["other"] == {
            "type": "remote",
            "url": "https://example.test/mcp",
        }
        assert config["mcp"]["ai-guardian"] == {
            "type": "local",
            "command": ["/usr/bin/ai-guardian", "mcp-server"],
            "enabled": True,
        }
        status = verify_mcp_config("kilo")
        assert status["mcp_status"] == "healthy"
        assert status["mcp_config_path"] == str(config_path)

    def test_project_setup_refuses_symlinked_kilo_config(self, tmp_path):
        from ai_guardian.setup.hooks import IDESetup
        from ai_guardian.setup.mcp import _install_mcp_config

        project = tmp_path / "project"
        project.mkdir()
        outside = tmp_path / "outside.json"
        outside.write_text('{"mcp": {"other": {}}}\n', encoding="utf-8")
        (project / "kilo.json").symlink_to(outside)

        _install_mcp_config(
            IDESetup(),
            "kilo",
            scope="project",
            project_dir=str(project),
        )

        assert json.loads(outside.read_text(encoding="utf-8")) == {"mcp": {"other": {}}}

    def test_invalid_mcp_container_stops_without_rewriting_kilo_config(
        self, tmp_path, monkeypatch, capsys
    ):
        from ai_guardian.setup.hooks import IDESetup
        from ai_guardian.setup.mcp import _install_mcp_config

        config_root = tmp_path / "kilo-config"
        config_root.mkdir()
        config_path = config_root / "kilo.json"
        original = b'{"mcp": []}\n'
        config_path.write_bytes(original)
        monkeypatch.setenv("KILO_CONFIG_DIR", str(config_root))

        with mock.patch("ai_guardian.setup.mcp._register_mcp_identity"):
            _install_mcp_config(IDESetup(), "kilo")

        assert "'mcp' must be an object/mapping" in capsys.readouterr().err
        assert config_path.read_bytes() == original

    def test_windows_python_module_command_is_serialized_as_argv(self):
        from ai_guardian.setup.mcp import _resolved_mcp_command

        with mock.patch(
            "ai_guardian.setup.mcp._resolve_binary_path",
            return_value=r"C:\Python\pythonw.exe -m ai_guardian",
        ):
            assert _resolved_mcp_command() == [
                r"C:\Python\pythonw.exe",
                "-m",
                "ai_guardian",
                "mcp-server",
            ]

    def test_health_rejects_compound_windows_command(self, tmp_path, monkeypatch):
        from ai_guardian.setup.mcp import verify_mcp_config

        config_root = tmp_path / "kilo-config"
        config_root.mkdir()
        config_path = config_root / "kilo.json"
        config_path.write_text(
            json.dumps(
                {
                    "mcp": {
                        "ai-guardian": {
                            "type": "local",
                            "command": [
                                r"C:\Python\pythonw.exe -m ai_guardian",
                                "mcp-server",
                            ],
                            "enabled": True,
                        }
                    }
                }
            ),
            encoding="utf-8",
        )
        monkeypatch.setenv("KILO_CONFIG_DIR", str(config_root))

        status = verify_mcp_config("kilo")

        assert status["mcp_status"] == "invalid"
        assert "separate" in status["mcp_diagnostic"]


class TestKiloPluginVerification:
    def test_missing_declared_callback_marks_plugin_unhealthy(
        self, tmp_path, monkeypatch
    ):
        setup = IDESetup()
        plugin_dir = tmp_path / "kilo" / "plugin"
        plugin_dir.mkdir(parents=True)
        bridge_dir = tmp_path / "kilo" / "ai-guardian"
        bridge_dir.mkdir()
        (bridge_dir / "ai-guardian-bridge.ts").write_text("bridge\n", encoding="utf-8")
        plugin_file = plugin_dir / "ai-guardian.ts"
        plugin_file.write_text(
            "// ai-guardian-kilo-generation: v1\n"
            "export const plugin = { ideType: 'kilo' };\n"
            "async 'chat.message'(input, output) {}\n"
            "async 'tool.execute.before'(input, output) {}\n",
            encoding="utf-8",
        )
        monkeypatch.setattr(
            setup,
            "get_config_path",
            lambda *args, **kwargs: str(plugin_dir),
        )

        verification = setup.verify_hooks_for_ide("kilo")

        assert verification["healthy"] is False
        assert verification["events"]["plugin"] == "changed"
        assert verification["diagnostics"] == [
            "Kilo plugin callbacks missing: tool.execute.after"
        ]

        with plugin_file.open("a", encoding="utf-8") as plugin_source:
            plugin_source.write("async 'tool.execute.after'(input, output) {}\n")
        verification = setup.verify_hooks_for_ide("kilo")

        assert verification["healthy"] is True
        assert verification["events"]["plugin"] == "healthy"
        assert verification["diagnostics"] == []


class TestResolveBinaryPath:
    """Tests for _resolve_binary_path helper."""

    def test_uses_shared_console_script_resolution(self):
        with mock.patch(
            "ai_guardian.daemon._resolve_executable_command",
            return_value=["/usr/local/bin/ai-guardian"],
        ):
            assert _resolve_binary_path() == "/usr/local/bin/ai-guardian"

    def test_uses_current_interpreter_module_fallback(self):
        with mock.patch(
            "ai_guardian.daemon._resolve_executable_command",
            return_value=["/venv/bin/python", "-m", "ai_guardian"],
        ):
            assert _resolve_binary_path() == "/venv/bin/python -m ai_guardian"

    def test_uses_shared_windows_module_fallback(self):
        with (
            mock.patch(
                "ai_guardian.setup.utils.platform.system", return_value="Windows"
            ),
            mock.patch(
                "ai_guardian.daemon._resolve_executable_command",
                return_value=[r"C:\Python\pythonw.exe", "-m", "ai_guardian"],
            ),
        ):
            assert _resolve_binary_path() == r"C:\Python\pythonw.exe -m ai_guardian"


class TestIsAiGuardianCommand:
    """Tests for _is_ai_guardian_command helper."""

    def test_bare_command(self):
        assert _is_ai_guardian_command("ai-guardian") is True

    def test_absolute_path(self):
        assert _is_ai_guardian_command("/usr/local/bin/ai-guardian") is True

    def test_quoted_path_with_spaces(self):
        assert _is_ai_guardian_command("'/opt/guardian tools/ai-guardian' --ide goose")

    def test_venv_path(self):
        assert _is_ai_guardian_command("/home/user/.venv/bin/ai-guardian") is True

    def test_other_command(self):
        assert _is_ai_guardian_command("other-tool") is False

    def test_empty_string(self):
        assert _is_ai_guardian_command("") is False

    def test_none_like(self):
        assert _is_ai_guardian_command(None) is False

    def test_bare_command_with_ide_flag(self):
        assert _is_ai_guardian_command("ai-guardian --ide cursor") is True

    def test_absolute_path_with_ide_flag(self):
        assert (
            _is_ai_guardian_command("/usr/local/bin/ai-guardian --ide claude") is True
        )

    def test_venv_path_with_ide_flag(self):
        assert (
            _is_ai_guardian_command("/home/user/.venv/bin/ai-guardian --ide gemini")
            is True
        )


class TestWalkCommands:
    """Tests for _walk_commands generalized tree walker."""

    def test_copy_preserves_original(self):
        original = {"command": "ai-guardian"}
        result = _walk_commands(
            original, lambda v: v == "ai-guardian", lambda _: "/new", copy=True
        )
        assert result == {"command": "/new"}
        assert original == {"command": "ai-guardian"}

    def test_mutate_changes_in_place(self):
        obj = {"command": "ai-guardian"}
        _walk_commands(obj, lambda v: v == "ai-guardian", lambda _: "/new", copy=False)
        assert obj == {"command": "/new"}

    def test_predicate_filters(self):
        obj = {"command": "other-tool"}
        result = _walk_commands(
            obj, lambda v: v == "ai-guardian", lambda _: "/new", copy=True
        )
        assert result == {"command": "other-tool"}

    def test_nested_dict_and_list(self):
        obj = {"hooks": [{"command": "ai-guardian"}, {"command": "other"}]}
        result = _walk_commands(
            obj, lambda v: v == "ai-guardian", lambda _: "/new", copy=True
        )
        assert result == {"hooks": [{"command": "/new"}, {"command": "other"}]}

    def test_scalar_passthrough(self):
        assert _walk_commands(42, lambda v: True, lambda _: 0, copy=True) == 42
        assert _walk_commands("text", lambda v: True, lambda _: "", copy=True) == "text"

    def test_mutate_nested(self):
        obj = {"hooks": {"pre": [{"command": "ai-guardian"}]}}
        _walk_commands(
            obj, lambda v: v == "ai-guardian", lambda v: f"{v} --ide test", copy=False
        )
        assert obj["hooks"]["pre"][0]["command"] == "ai-guardian --ide test"


class TestSubstituteCommand:
    """Tests for _substitute_command helper."""

    def test_replaces_command_in_dict(self):
        result = _substitute_command({"command": "ai-guardian"}, "/abs/ai-guardian")
        assert result == {"command": "/abs/ai-guardian"}

    def test_leaves_other_keys(self):
        result = _substitute_command(
            {"command": "ai-guardian", "timeout": 30},
            "/abs/ai-guardian",
        )
        assert result == {"command": "/abs/ai-guardian", "timeout": 30}

    def test_nested_dict(self):
        result = _substitute_command(
            {"hooks": [{"command": "ai-guardian"}]},
            "/abs/ai-guardian",
        )
        assert result == {"hooks": [{"command": "/abs/ai-guardian"}]}

    def test_does_not_replace_non_ai_guardian(self):
        result = _substitute_command({"command": "other-tool"}, "/abs/ai-guardian")
        assert result == {"command": "other-tool"}

    def test_does_not_mutate_original(self):
        original = {"command": "ai-guardian"}
        _substitute_command(original, "/abs/ai-guardian")
        assert original["command"] == "ai-guardian"

    def test_ide_type_appended(self):
        result = _substitute_command(
            {"command": "ai-guardian"}, "/abs/ai-guardian", ide_type="cursor"
        )
        assert result == {"command": "/abs/ai-guardian --ide cursor"}

    def test_ide_type_nested(self):
        result = _substitute_command(
            {"hooks": [{"command": "ai-guardian"}]},
            "/abs/ai-guardian",
            ide_type="gemini",
        )
        assert result == {"hooks": [{"command": "/abs/ai-guardian --ide gemini"}]}

    def test_ide_type_none_omitted(self):
        result = _substitute_command(
            {"command": "ai-guardian"}, "/abs/ai-guardian", ide_type=None
        )
        assert result == {"command": "/abs/ai-guardian"}


class TestUpgradeIdeFlag:
    """Tests for _upgrade_ide_flag helper."""

    def test_adds_ide_flag_to_bare_command(self):
        config = {"command": "ai-guardian"}
        _upgrade_ide_flag(config, "cursor")
        assert config["command"] == "ai-guardian --ide cursor"

    def test_adds_ide_flag_to_absolute_path(self):
        config = {"command": "/usr/bin/ai-guardian"}
        _upgrade_ide_flag(config, "claude")
        assert config["command"] == "/usr/bin/ai-guardian --ide claude"

    def test_skips_command_already_having_ide(self):
        config = {"command": "/usr/bin/ai-guardian --ide cursor"}
        _upgrade_ide_flag(config, "cursor")
        assert config["command"] == "/usr/bin/ai-guardian --ide cursor"

    def test_nested_in_hooks(self):
        config = {"hooks": {"preToolUse": [{"command": "/usr/bin/ai-guardian"}]}}
        _upgrade_ide_flag(config, "cursor")
        assert (
            config["hooks"]["preToolUse"][0]["command"]
            == "/usr/bin/ai-guardian --ide cursor"
        )

    def test_leaves_non_ai_guardian_command(self):
        config = {"command": "other-tool"}
        _upgrade_ide_flag(config, "cursor")
        assert config["command"] == "other-tool"


class TestAbsolutePathWritten:
    """Tests that setup writes absolute paths to hook configs."""

    def test_claude_hooks_use_absolute_path(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "settings.json"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    **IDESetup.IDE_CONFIGS["claude"],
                    "config_path": str(config_file),
                }
            },
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/mock/bin/ai-guardian",
            ):
                success, _ = setup.setup_ide_hooks("claude", dry_run=False, force=False)

        assert success
        config = json.loads(config_file.read_text())
        cmd = config["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        assert cmd == "/mock/bin/ai-guardian --ide claude"

    def test_cursor_hooks_use_absolute_path(self, tmp_path):
        """Cursor hooks installed in ~/.cursor/hooks.json with --ide cursor."""
        setup = IDESetup()
        config_file = tmp_path / "hooks.json"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "cursor": {
                    **IDESetup.IDE_CONFIGS["cursor"],
                    "config_path": str(config_file),
                }
            },
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/mock/bin/ai-guardian",
            ):
                success, _ = setup.setup_ide_hooks("cursor", dry_run=False, force=False)

        assert success
        config = json.loads(config_file.read_text())
        hooks = config["hooks"]["beforeSubmitPrompt"]
        assert hooks[0]["command"] == "/mock/bin/ai-guardian --ide cursor"

    @pytest.mark.skipif(sys.platform == "win32", reason="Unix shebang test")
    def test_script_based_hooks_use_absolute_path(self, tmp_path):
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {"cline": {**IDESetup.IDE_CONFIGS["cline"], "config_path": str(hooks_dir)}},
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/mock/bin/ai-guardian",
            ):
                success, _ = setup.setup_ide_hooks("cline", dry_run=False, force=False)

        assert success
        script = (hooks_dir / "PreToolUse").read_text()
        assert "/mock/bin/ai-guardian --ide cline" in script
        assert script.startswith("#!/bin/sh")

    def test_check_hooks_configured_recognizes_absolute_path(self, tmp_path):
        setup = IDESetup()
        config_file = tmp_path / "settings.json"
        managed_hooks = {
            event_name: [
                {
                    "matcher": "*",
                    "hooks": [
                        {
                            "type": "command",
                            "command": "/usr/bin/ai-guardian",
                        }
                    ],
                }
            ]
            for event_name in setup.expected_hook_manifest("claude")
        }
        config_file.write_text(json.dumps({"hooks": managed_hooks}))

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                "claude": {
                    **IDESetup.IDE_CONFIGS["claude"],
                    "config_path": str(config_file),
                }
            },
        ):
            assert setup.check_hooks_configured(config_file, "claude") is True

    def test_mcp_config_uses_absolute_path(self, tmp_path):
        from ai_guardian.setup import _install_mcp_config, _MCP_IDE_CONFIGS

        mcp_file = tmp_path / "claude.json"
        setup = IDESetup()

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"claude": {**_MCP_IDE_CONFIGS["claude"], "config_file": str(mcp_file)}},
        ):
            with mock.patch(
                "ai_guardian.setup.mcp._resolve_binary_path",
                return_value="/mock/bin/ai-guardian",
            ):
                _install_mcp_config(setup, "claude", dry_run=False)

        config = json.loads(mcp_file.read_text())
        assert config["mcpServers"]["ai-guardian"]["command"] == "/mock/bin/ai-guardian"

    def test_mcp_config_splits_quoted_launcher_path_once(self, tmp_path):
        from ai_guardian.setup import _install_mcp_config, _MCP_IDE_CONFIGS

        mcp_file = tmp_path / "claude.json"
        setup = IDESetup()

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"claude": {**_MCP_IDE_CONFIGS["claude"], "config_file": str(mcp_file)}},
        ):
            with (
                mock.patch(
                    "ai_guardian.setup.mcp._resolve_binary_path",
                    return_value="'/mock/bin with spaces/ai-guardian'",
                ),
                mock.patch("ai_guardian.setup.mcp._register_mcp_identity"),
            ):
                _install_mcp_config(setup, "claude", dry_run=False)

        config = json.loads(mcp_file.read_text())
        assert config["mcpServers"]["ai-guardian"] == {
            "command": "/mock/bin with spaces/ai-guardian",
            "args": ["mcp-server"],
        }

    def test_mcp_config_splits_windows_module_fallback(self, tmp_path):
        from ai_guardian.setup import _install_mcp_config, _MCP_IDE_CONFIGS

        mcp_file = tmp_path / "claude.json"
        setup = IDESetup()

        with mock.patch.dict(
            _MCP_IDE_CONFIGS,
            {"claude": {**_MCP_IDE_CONFIGS["claude"], "config_file": str(mcp_file)}},
        ):
            with (
                mock.patch(
                    "ai_guardian.setup.mcp._resolve_binary_path",
                    return_value=r'"C:\Program Files\pythonw.exe" -m ai_guardian',
                ),
                mock.patch("ai_guardian.setup.mcp._register_mcp_identity"),
            ):
                _install_mcp_config(setup, "claude", dry_run=False)

        config = json.loads(mcp_file.read_text())
        assert config["mcpServers"]["ai-guardian"] == {
            "command": r"C:\Program Files\pythonw.exe",
            "args": ["-m", "ai_guardian", "mcp-server"],
        }


class TestWindowsSetup:
    """Tests for Windows-specific setup behavior (issue #902)."""

    # -- _resolve_binary_path on Windows --

    def test_resolve_binary_path_uses_pythonw_on_windows(self, tmp_path):
        """On Windows, preserve the pythonw module launch form."""
        fake_pythonw = str(tmp_path / "pythonw.exe")

        with mock.patch(
            "ai_guardian.setup.utils.platform.system", return_value="Windows"
        ):
            with mock.patch(
                "ai_guardian.daemon._resolve_executable_command",
                return_value=[fake_pythonw, "-m", "ai_guardian"],
            ):
                result = _resolve_binary_path()

        assert result == f"{fake_pythonw} -m ai_guardian"

    def test_resolve_binary_path_fallback_when_no_pythonw(self, tmp_path):
        """On Windows without pythonw.exe, use the verified script."""

        with mock.patch(
            "ai_guardian.setup.utils.platform.system", return_value="Windows"
        ):
            with mock.patch(
                "ai_guardian.daemon._resolve_executable_command",
                return_value=[r"C:\bin\ai-guardian.exe"],
            ):
                result = _resolve_binary_path()

        assert result == "C:\\bin\\ai-guardian.exe"

    def test_resolve_binary_path_unchanged_on_macos(self):
        """macOS uses the shared console-script resolution."""
        with mock.patch(
            "ai_guardian.setup.utils.platform.system", return_value="Darwin"
        ):
            with mock.patch(
                "ai_guardian.daemon._resolve_executable_command",
                return_value=["/usr/local/bin/ai-guardian"],
            ):
                assert _resolve_binary_path() == "/usr/local/bin/ai-guardian"

    def test_resolve_binary_path_unchanged_on_linux(self):
        """Linux uses the shared console-script resolution."""
        with mock.patch(
            "ai_guardian.setup.utils.platform.system", return_value="Linux"
        ):
            with mock.patch(
                "ai_guardian.daemon._resolve_executable_command",
                return_value=["/usr/bin/ai-guardian"],
            ):
                assert _resolve_binary_path() == "/usr/bin/ai-guardian"

    # -- _is_ai_guardian_command with Windows paths --

    def test_windows_backslash_path(self):
        assert _is_ai_guardian_command("C:\\Python312\\Scripts\\ai-guardian") is True

    def test_windows_exe_suffix(self):
        assert (
            _is_ai_guardian_command("C:\\Python312\\Scripts\\ai-guardian.exe") is True
        )

    def test_windows_backslash_with_ide_flag(self):
        assert (
            _is_ai_guardian_command("C:\\Python312\\Scripts\\ai-guardian --ide claude")
            is True
        )

    def test_pythonw_module_invocation(self):
        assert (
            _is_ai_guardian_command(
                "C:\\Python312\\pythonw.exe -m ai_guardian --ide claude"
            )
            is True
        )

    def test_pythonw_module_bare(self):
        assert _is_ai_guardian_command("pythonw.exe -m ai_guardian") is True

    # -- _substitute_command with Windows values --

    def test_substitute_replaces_exe_variant(self):
        result = _substitute_command(
            {"command": "ai-guardian.exe"}, "C:\\Python312\\pythonw.exe -m ai_guardian"
        )
        assert result == {"command": "C:\\Python312\\pythonw.exe -m ai_guardian"}

    def test_substitute_exe_with_ide_type(self):
        result = _substitute_command(
            {"command": "ai-guardian.exe"},
            "C:\\Python312\\pythonw.exe -m ai_guardian",
            ide_type="cursor",
        )
        assert result == {
            "command": "C:\\Python312\\pythonw.exe -m ai_guardian --ide cursor"
        }

    # -- VBS wrapper --

    def test_vbs_wrapper_created_on_windows(self, tmp_path):
        with mock.patch(
            "ai_guardian.setup.hooks.platform.system", return_value="Windows"
        ):
            vbs_path = _create_vbs_wrapper(
                "C:\\Python312\\pythonw.exe -m ai_guardian --ide claude", tmp_path
            )

        assert vbs_path is not None
        assert vbs_path.exists()
        content = vbs_path.read_text()
        assert "WScript.Shell" in content
        assert "pythonw.exe -m ai_guardian --ide claude" in content
        assert ", 0, True" in content

    def test_vbs_wrapper_rejects_symlinked_directory_on_windows(self, tmp_path):
        target = tmp_path / "target"
        target.mkdir()
        link = tmp_path / "config"
        try:
            link.symlink_to(target, target_is_directory=True)
        except OSError as exc:
            pytest.skip(f"symlink privileges unavailable: {exc}")
        with mock.patch(
            "ai_guardian.setup.hooks.platform.system", return_value="Windows"
        ):
            with pytest.raises(ValueError, match="symlinked directory"):
                _create_vbs_wrapper("ai-guardian", link)

    def test_vbs_wrapper_not_created_on_macos(self, tmp_path):
        with mock.patch(
            "ai_guardian.setup.hooks.platform.system", return_value="Darwin"
        ):
            result = _create_vbs_wrapper("ai-guardian", tmp_path)

        assert result is None

    def test_vbs_wrapper_not_created_on_linux(self, tmp_path):
        with mock.patch(
            "ai_guardian.setup.hooks.platform.system", return_value="Linux"
        ):
            result = _create_vbs_wrapper("ai-guardian", tmp_path)

        assert result is None

    # -- _upgrade_ide_flag with Windows paths --

    def test_upgrade_ide_flag_windows_exe_path(self):
        config = {"command": "C:\\Python312\\Scripts\\ai-guardian.exe"}
        _upgrade_ide_flag(config, "claude")
        assert (
            config["command"] == "C:\\Python312\\Scripts\\ai-guardian.exe --ide claude"
        )

    def test_upgrade_ide_flag_pythonw_command(self):
        config = {"command": "C:\\Python312\\pythonw.exe -m ai_guardian"}
        _upgrade_ide_flag(config, "cursor")
        assert (
            config["command"]
            == "C:\\Python312\\pythonw.exe -m ai_guardian --ide cursor"
        )

    # -- End-to-end: setup_ide_hooks uses pythonw on Windows --

    @pytest.mark.parametrize(
        "ide_type",
        [
            "claude",
            "cursor",
            "copilot",
            "codex",
            "windsurf",
            "gemini",
            "augment",
            "antigravity",
        ],
    )
    def test_hooks_use_pythonw_on_windows(self, tmp_path, ide_type):
        """All agent adapters use pythonw.exe on Windows."""
        setup = IDESetup()
        config_file = tmp_path / "settings.json"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                ide_type: {
                    **IDESetup.IDE_CONFIGS[ide_type],
                    "config_path": str(config_file),
                }
            },
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="C:\\Python312\\pythonw.exe -m ai_guardian",
            ):
                with mock.patch(
                    "ai_guardian.setup.hooks.platform.system", return_value="Windows"
                ):
                    with mock.patch.object(
                        setup, "verify_gitleaks_installed", return_value=(True, "ok")
                    ):
                        success, msg = setup.setup_ide_hooks(ide_type)

        assert success, msg
        config = json.loads(config_file.read_text())
        config_str = json.dumps(config)
        assert "pythonw.exe -m ai_guardian" in config_str

    # -- Script-based hooks generate .bat on Windows --

    @pytest.mark.parametrize("ide_type", ["cline", "zoocode", "kiro"])
    def test_script_hooks_create_bat_on_windows(self, tmp_path, ide_type):
        """Script-based IDEs create .bat files on Windows."""
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {
                ide_type: {
                    **IDESetup.IDE_CONFIGS[ide_type],
                    "config_path": str(hooks_dir),
                }
            },
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value=r"C:\Python312\pythonw.exe -m ai_guardian",
            ):
                with mock.patch(
                    "ai_guardian.setup.hooks.platform.system", return_value="Windows"
                ):
                    with mock.patch.object(
                        setup, "verify_gitleaks_installed", return_value=(True, "ok")
                    ):
                        success, msg = setup.setup_ide_hooks(
                            ide_type, dry_run=False, force=False
                        )

        assert success, msg
        for script_name in IDESetup.IDE_CONFIGS[ide_type]["hook_scripts"]:
            bat_path = hooks_dir / f"{script_name}.bat"
            assert bat_path.exists(), f"{bat_path} not created"
            content = bat_path.read_text()
            assert content.startswith("@echo off")
            assert "ai_guardian" in content

    def test_script_hooks_no_bat_on_unix(self, tmp_path):
        """Script-based IDEs create shebang scripts on Unix."""
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {"cline": {**IDESetup.IDE_CONFIGS["cline"], "config_path": str(hooks_dir)}},
        ):
            with mock.patch(
                "ai_guardian.setup.hooks._resolve_binary_path",
                return_value="/mock/bin/ai-guardian",
            ):
                with mock.patch(
                    "ai_guardian.setup.hooks.platform.system", return_value="Linux"
                ):
                    with mock.patch.object(
                        setup, "verify_gitleaks_installed", return_value=(True, "ok")
                    ):
                        success, _ = setup.setup_ide_hooks(
                            "cline", dry_run=False, force=False
                        )

        assert success
        script = (hooks_dir / "PreToolUse").read_text()
        assert script.startswith("#!/bin/sh")

    def test_is_already_configured_detects_bat(self, tmp_path):
        """check_hooks_configured finds .bat hooks on Windows."""
        setup = IDESetup()
        hooks_dir = tmp_path / "hooks"
        hooks_dir.mkdir()
        for script_name in setup.expected_hook_manifest("cline"):
            (hooks_dir / f"{script_name}.bat").write_text(
                "@echo off\r\nai-guardian --ide cline\r\n"
            )

        with mock.patch.object(
            setup,
            "IDE_CONFIGS",
            {"cline": {**IDESetup.IDE_CONFIGS["cline"], "config_path": str(hooks_dir)}},
        ):
            with mock.patch(
                "ai_guardian.setup.hooks.platform.system", return_value="Windows"
            ):
                result = setup.check_hooks_configured(hooks_dir, "cline")

        assert result is True


class TestOpenCodePluginRegistration:
    """Tests for OpenCode plugin registration in opencode.json (#2139)."""

    def _mock_resolve(self, config_file):
        return mock.patch(
            "ai_guardian.setup.hooks._resolve_opencode_config",
            return_value=config_file,
        )

    def test_registers_plugin_in_existing_json(self, tmp_path):
        """V1 plugin path is added to the singular key in opencode.json."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.json"
        config_file.write_text('{"mcp": {}}')

        plugin_file = plugins_dir / "ai-guardian.ts"
        plugin_file.write_text("// plugin")

        setup = IDESetup()
        with self._mock_resolve(config_file):
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")

        config = json.loads(config_file.read_text())
        assert str(plugin_file) in config["plugin"]

    def test_registers_plugin_in_jsonc(self, tmp_path):
        """When only opencode.jsonc exists, register plugin there."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.jsonc"
        config_file.write_text('{"mcp": {}}')

        plugin_file = plugins_dir / "ai-guardian.ts"
        plugin_file.write_text("// plugin")

        setup = IDESetup()
        with self._mock_resolve(config_file):
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")

        config = json.loads(config_file.read_text())
        assert str(plugin_file) in config["plugin"]

    def test_creates_jsonc_when_neither_exists(self, tmp_path):
        """When no config exists, create opencode.jsonc with a plugin entry."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.jsonc"

        plugin_file = plugins_dir / "ai-guardian.ts"
        plugin_file.write_text("// plugin")

        setup = IDESetup()
        with self._mock_resolve(config_file):
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")

        assert config_file.exists()
        config = json.loads(config_file.read_text())
        assert str(plugin_file) in config["plugin"]

    def test_idempotent_no_duplicates(self, tmp_path):
        """Running setup twice does not duplicate plugin entry."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.json"
        config_file.write_text("{}")

        plugin_file = plugins_dir / "ai-guardian.ts"
        plugin_file.write_text("// plugin")

        setup = IDESetup()
        with self._mock_resolve(config_file):
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")

        config = json.loads(config_file.read_text())
        assert config["plugin"].count(str(plugin_file)) == 1

    def test_preserves_existing_plugins(self, tmp_path):
        """Legacy plugins entries are preserved while migrating to plugin."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.json"
        config_file.write_text(json.dumps({"plugins": ["/some/other-plugin.ts"]}))

        plugin_file = plugins_dir / "ai-guardian.ts"
        plugin_file.write_text("// plugin")

        setup = IDESetup()
        with self._mock_resolve(config_file):
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")

        config = json.loads(config_file.read_text())
        assert "plugins" not in config
        assert "/some/other-plugin.ts" in config["plugin"]
        assert str(plugin_file) in config["plugin"]

    def test_dry_run_returns_message(self, tmp_path):
        """Dry run returns registration message without modifying config."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.json"
        config_file.write_text("{}")

        plugin_file = plugins_dir / "ai-guardian.ts"

        setup = IDESetup()
        with self._mock_resolve(config_file):
            msg = setup._register_opencode_plugin(
                plugin_file, plugins_dir, dry_run=True, generation="v1"
            )

        assert "Register plugin in" in msg
        assert json.loads(config_file.read_text()) == {}

    def test_preserves_existing_config_keys(self, tmp_path):
        """Existing config keys (mcp, theme, etc.) preserved."""
        opencode_dir = tmp_path / ".config" / "opencode"
        plugins_dir = opencode_dir / "plugins"
        plugins_dir.mkdir(parents=True)
        config_file = opencode_dir / "opencode.json"
        config_file.write_text(
            json.dumps({"mcp": {"some-server": {}}, "theme": "dark"})
        )

        plugin_file = plugins_dir / "ai-guardian.ts"
        plugin_file.write_text("// plugin")

        setup = IDESetup()
        with self._mock_resolve(config_file):
            setup._register_opencode_plugin(plugin_file, plugins_dir, generation="v1")

        config = json.loads(config_file.read_text())
        assert config["mcp"] == {"some-server": {}}
        assert config["theme"] == "dark"
        assert str(plugin_file) in config["plugin"]


class TestResolveOpenCodeConfig:
    """Tests for _resolve_opencode_config shared helper (#2139)."""

    def _with_home(self, monkeypatch, tmp_path):
        """Set HOME/USERPROFILE to tmp_path for cross-platform expanduser."""
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))

    def test_prefers_json_when_both_exist(self, tmp_path, monkeypatch):
        """When both .json and .jsonc exist, prefer .json."""
        from ai_guardian.setup.utils import _resolve_opencode_config

        self._with_home(monkeypatch, tmp_path)
        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)
        json_file = opencode_dir / "opencode.json"
        json_file.write_text("{}")
        (opencode_dir / "opencode.jsonc").write_text("{}")

        result = _resolve_opencode_config()
        assert result == json_file

    def test_falls_back_to_jsonc(self, tmp_path, monkeypatch):
        """When only .jsonc exists, use it."""
        from ai_guardian.setup.utils import _resolve_opencode_config

        self._with_home(monkeypatch, tmp_path)
        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)
        jsonc_file = opencode_dir / "opencode.jsonc"
        jsonc_file.write_text("{}")

        result = _resolve_opencode_config()
        assert result == jsonc_file

    def test_creates_jsonc_path_when_none_exist(self, tmp_path, monkeypatch):
        """When neither exists, return .jsonc path."""
        from ai_guardian.setup.utils import _resolve_opencode_config

        self._with_home(monkeypatch, tmp_path)
        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)

        result = _resolve_opencode_config()
        assert result == opencode_dir / "opencode.jsonc"
        assert not result.exists()

    def test_prefers_json_over_jsonc(self, tmp_path, monkeypatch):
        """Only .json exists — returns .json, not .jsonc."""
        from ai_guardian.setup.utils import _resolve_opencode_config

        self._with_home(monkeypatch, tmp_path)
        opencode_dir = tmp_path / ".config" / "opencode"
        opencode_dir.mkdir(parents=True)
        json_file = opencode_dir / "opencode.json"
        json_file.write_text("{}")

        result = _resolve_opencode_config()
        assert result == json_file
