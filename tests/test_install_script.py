"""Tests for install.sh and install.ps1 installers."""

import os
import json
import shutil
import subprocess
import pathlib
import sys

import pytest

from ai_guardian.ide_registry import SUPPORTED_IDE_TYPES

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "install.sh"
UNINSTALL_SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "uninstall.sh"
PS1_SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "install.ps1"

_skip_no_bash = pytest.mark.skipif(
    sys.platform == "win32",
    reason="bash install script tests not applicable on Windows",
)


@_skip_no_bash
class TestInstallScriptSyntax:
    """Validate the install script is well-formed bash."""

    def test_script_exists(self):
        assert SCRIPT.exists(), f"{SCRIPT} not found"

    @pytest.mark.skipif(
        sys.platform == "win32", reason="executable bit not meaningful on Windows"
    )
    def test_script_is_executable(self):
        assert os.access(SCRIPT, os.X_OK), f"{SCRIPT} is not executable"

    def test_bash_syntax_check(self):
        result = subprocess.run(
            ["bash", "-n", str(SCRIPT)],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, f"Syntax error: {result.stderr}"


@_skip_no_bash
class TestInstallScriptHelp:
    """Verify --help output contains expected information."""

    @pytest.fixture()
    def help_output(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0
        return result.stdout

    def test_help_mentions_venv(self, help_output):
        assert "--venv" in help_output

    def test_help_mentions_ide(self, help_output):
        assert "--ide" in help_output

    def test_help_mentions_profile(self, help_output):
        assert "--profile" in help_output

    def test_help_mentions_version(self, help_output):
        assert "--version" in help_output

    def test_help_lists_ide_choices(self, help_output):
        for ide in SUPPORTED_IDE_TYPES:
            assert ide in help_output

    def test_help_shows_usage(self, help_output):
        assert "curl" in help_output

    def test_help_mentions_pip(self, help_output):
        assert "--pip" in help_output

    def test_help_mentions_uv(self, help_output):
        assert "--uv" in help_output

    def test_help_mentions_whl(self, help_output):
        assert ".whl" in help_output

    def test_help_mentions_passthrough(self, help_output):
        assert "passed through" in help_output

    def test_help_mentions_no_mcp(self, help_output):
        assert "--no-mcp" in help_output

    def test_help_mentions_no_setup(self, help_output):
        assert "--no-setup" in help_output


class TestInstallScriptContent:
    """Verify the script body contains expected post-install content."""

    @pytest.fixture()
    def script_content(self):
        return SCRIPT.read_text()

    def test_doctor_verification_step(self, script_content):
        assert "ai_guardian" in script_content
        assert "doctor" in script_content

    def test_next_steps_daemon_start(self, script_content):
        assert "ai-guardian daemon start" in script_content

    def test_next_steps_tray_start(self, script_content):
        assert "ai-guardian tray start" in script_content

    def test_has_detect_installed_agents(self, script_content):
        assert "detect_installed_agents" in script_content

    def test_has_no_setup_flag(self, script_content):
        assert "NO_SETUP" in script_content

    def test_requires_python_310(self, script_content):
        assert "sys.version_info >= (3, 10)" in script_content
        assert "Python 3.10+ is required" in script_content
        assert "Python 3.9+" not in script_content

    def test_bootc_runtime_skips_runtime_package_managers(self, script_content):
        assert "is_bootc_runtime" in script_content
        assert "/run/ostree-booted" in script_content
        assert "Runtime OS packages will not be installed." in script_content
        assert (
            "Provide required OS dependencies in the image or deployment."
            in script_content
        )

    def test_bootc_runtime_guidance_does_not_recommend_sudo(self, script_content):
        start = script_content.index("if is_bootc_runtime; then")
        end = script_content.index("# --- Step 1:", start)
        detection = script_content[start:end]
        assert "sudo" not in detection


@_skip_no_bash
class TestInstallScriptModes:
    """Verify install mode flags work correctly."""

    def test_mutually_exclusive_pip_uv(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--pip", "--uv"],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "mutually exclusive" in result.stderr

    def test_mutually_exclusive_pip_venv(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--pip", "--venv"],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "mutually exclusive" in result.stderr

    def test_mutually_exclusive_venv_uv(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--venv", "--uv"],
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert "mutually exclusive" in result.stderr

    def test_script_has_auto_detect(self):
        content = SCRIPT.read_text()
        assert "Auto-detect" in content or "auto-detect" in content

    def test_script_has_uv_tool_install(self):
        content = SCRIPT.read_text()
        assert "uv tool install" in content

    def test_uv_gi_probe_is_optional_under_set_e(self):
        content = SCRIPT.read_text()
        start = content.index("# --- Step 3a: Make GObject Introspection available")
        end = content.index("# --- Step 3b:", start)
        step = content[start:end]
        assert (
            'if ! GI_PATH=$("$PYTHON" -c "import gi; print(gi.__path__[0])" '
            "2>/dev/null); then"
        ) in step
        assert '\n        GI_PATH=$("$PYTHON" -c "import gi;' not in step

    def test_script_has_has_uv_helper(self):
        content = SCRIPT.read_text()
        assert "has_uv" in content

    def test_no_setup_flag_accepted(self):
        result = subprocess.run(
            ["bash", str(SCRIPT), "--no-setup", "--help"],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0


@_skip_no_bash
class TestInstallScriptAgentDetection:
    """Verify agent detection covers all expected agents."""

    @pytest.fixture()
    def script_content(self):
        return SCRIPT.read_text()

    @staticmethod
    def _detection_function(script_content):
        """Extract the self-contained Bash detection function for a behavior test."""
        start = script_content.index("detect_installed_agents()")
        end = script_content.index("\n}\n\n# --- Parse arguments ---", start) + 2
        return script_content[start:end]

    @pytest.mark.parametrize(
        "agent_path",
        [
            "CLAUDE_CONFIG_DIR",
            ".cursor",
            ".github/hooks",
            ".grok",
            ".codex",
            ".codeium/windsurf",
            ".gemini",
            ".augment",
            ".clinerules",
            ".kiro",
            ".junie",
            ".crush.json",
            ".config/opencode",
            ".aider-desk/extensions",
            ".openclaw/plugins",
            "PI_CODING_AGENT_DIR",
            "GOOSE_PATH_ROOT",
        ],
    )
    def test_detection_checks_agent_path(self, script_content, agent_path):
        assert agent_path in script_content, f"Detection missing path: {agent_path}"

    def test_detects_unconfigured_ide_directory(self, tmp_path, script_content):
        """Fresh IDE directories are detected before they contain our hooks."""
        home = tmp_path / "home"
        (home / ".cursor").mkdir(parents=True)
        env = dict(
            os.environ,
            HOME=str(home),
            CLAUDE_CONFIG_DIR="",
            PI_CODING_AGENT_DIR="",
            KILO_CONFIG_DIR="",
            KILO_CONFIG="",
            XDG_CONFIG_HOME=str(tmp_path / "xdg"),
        )
        isolated_path = tmp_path / "path"
        isolated_path.mkdir()
        isolated_path.joinpath("uname").symlink_to(shutil.which("uname"))
        env["PATH"] = str(isolated_path)

        result = subprocess.run(
            [
                shutil.which("bash"),
                "-c",
                self._detection_function(script_content) + "\ndetect_installed_agents",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=tmp_path,
        )

        assert result.returncode == 0
        assert result.stdout.strip() == "cursor"

    def test_detects_pi_binary_without_agent_directory(self, tmp_path, script_content):
        """A PATH-only Pi installation is detected in a clean home."""
        home = tmp_path / "home"
        home.mkdir()
        isolated_path = tmp_path / "path"
        isolated_path.mkdir()
        isolated_path.joinpath("uname").symlink_to(shutil.which("uname"))
        pi = isolated_path / "pi"
        pi.write_text("#!/bin/sh\nexit 0\n")
        pi.chmod(0o755)
        env = dict(
            os.environ,
            HOME=str(home),
            CLAUDE_CONFIG_DIR="",
            PI_CODING_AGENT_DIR="",
            KILO_CONFIG_DIR="",
            KILO_CONFIG="",
            XDG_CONFIG_HOME=str(tmp_path / "xdg"),
            PATH=str(isolated_path),
        )

        result = subprocess.run(
            [
                shutil.which("bash"),
                "-c",
                self._detection_function(script_content) + "\ndetect_installed_agents",
            ],
            capture_output=True,
            text=True,
            env=env,
            cwd=tmp_path,
        )

        assert result.returncode == 0
        assert result.stdout.strip() == "pi"

    def test_detection_includes_setup_for_unconfigured_agents(self, script_content):
        assert "Detected installed IDEs, setting up hooks" in script_content
        assert "--install-scanner --force --yes" in script_content

    @pytest.mark.parametrize(
        "system,relocated", [("Linux", False), ("Darwin", False), ("Linux", True)]
    )
    def test_goose_detection_uses_native_or_relocated_config(
        self, tmp_path, script_content, system, relocated
    ):
        home = tmp_path / "home"
        xdg = tmp_path / "xdg"
        root = tmp_path / "goose-root"
        target = (
            root / "config"
            if relocated
            else (
                home / "Library/Application Support/Block/goose"
                if system == "Darwin"
                else xdg / "goose"
            )
        )
        target.mkdir(parents=True)
        (target / "config.yaml").write_text("{}")
        environment = {
            "HOME": str(home),
            "PATH": str(tmp_path / "empty-path"),
            "XDG_CONFIG_HOME": str(xdg),
            "GOOSE_PATH_ROOT": str(root) if relocated else "",
        }
        result = subprocess.run(
            [
                shutil.which("bash"),
                "-c",
                f'uname() {{ printf "%s" "{system}"; }}\n'
                + self._detection_function(script_content)
                + "\ndetect_installed_agents",
            ],
            env=environment,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip() == "goose"


@_skip_no_bash
@pytest.mark.skipif(
    sys.version_info < (3, 11), reason="Standalone uninstaller requires Python 3.11+"
)
class TestUninstallScript:
    """Verify uninstall cleanup honors relocated IDE configuration paths."""

    @pytest.fixture(autouse=True)
    def isolated_relocation_variables(self, monkeypatch):
        for name in (
            "CLAUDE_CONFIG_DIR CURSOR_CONFIG_DIR COPILOT_HOME GROK_HOME CODEX_HOME "
            "GEMINI_CLI_HOME CLINE_DATA_DIR KIRO_HOME JUNIE_HOME AIDER_DESK_DIR "
            "AIDER_DESK_HOME_DIR OPENCLAW_STATE_DIR OPENCLAW_HOME OPENCLAW_CONFIG_PATH "
            "OPENCODE_CONFIG_DIR OPENCODE_CONFIG CRUSH_GLOBAL_CONFIG PI_CODING_AGENT_DIR GOOSE_PATH_ROOT"
        ).split():
            monkeypatch.delenv(name, raising=False)

    def test_claude_mcp_cleanup_honors_config_dir(self, tmp_path):
        home = tmp_path / "home"
        claude_dir = home / "claude"
        claude_dir.mkdir(parents=True)
        opencode_plugins = home / ".config" / "opencode" / "plugins"
        opencode_plugins.mkdir(parents=True)
        opencode_plugin = opencode_plugins / "ai-guardian.ts"
        opencode_plugin.write_text(
            "// ai-guardian-generated-version: 1.20.0\n", encoding="utf-8"
        )
        opencode_bridge_dir = home / ".config" / "opencode" / "ai-guardian"
        opencode_bridge_dir.mkdir(parents=True)
        opencode_bridge = opencode_bridge_dir / "ai-guardian-bridge.ts"
        opencode_bridge.write_text(
            "// ai-guardian-generated-version: 1.20.0\n", encoding="utf-8"
        )
        legacy_bridge = opencode_plugins / "ai-guardian-bridge.ts"
        legacy_bridge.write_text(
            "// ai-guardian-generated-version: 1.20.0\n", encoding="utf-8"
        )
        mcp_config = claude_dir / ".claude.json"
        mcp_config.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ai-guardian": {"command": "/tmp/ai-guardian"},
                        "other-server": {"command": "/tmp/other"},
                    }
                }
            ),
            encoding="utf-8",
        )

        env = dict(os.environ)
        env.update(
            {
                "HOME": str(home),
                "CLAUDE_CONFIG_DIR": str(claude_dir),
                "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "config"),
                "AI_GUARDIAN_STATE_DIR": str(tmp_path / "state"),
                "AI_GUARDIAN_CACHE_DIR": str(tmp_path / "cache"),
                "PI_CODING_AGENT_DIR": str(tmp_path / "pi"),
                "PATH": "/usr/bin:/bin",
            }
        )

        result = subprocess.run(
            ["bash", str(UNINSTALL_SCRIPT), "--keep-config", "--yes"],
            capture_output=True,
            text=True,
            env=env,
            cwd=tmp_path,
        )

        assert result.returncode == 0, result.stderr + result.stdout
        remaining = json.loads(mcp_config.read_text(encoding="utf-8"))
        assert "ai-guardian" not in remaining["mcpServers"]
        assert remaining["mcpServers"]["other-server"] == {"command": "/tmp/other"}
        assert not opencode_plugin.exists()
        assert not opencode_bridge.exists()
        assert not legacy_bridge.exists()

    def test_claude_mcp_cleanup_uses_default_global_config(self, tmp_path):
        home = tmp_path / "home"
        home.mkdir()
        mcp_config = home / ".claude.json"
        mcp_config.write_text(
            json.dumps(
                {
                    "mcpServers": {
                        "ai-guardian": {"command": "/tmp/ai-guardian"},
                        "other-server": {"command": "/tmp/other"},
                    }
                }
            ),
            encoding="utf-8",
        )

        env = dict(os.environ)
        env.update(
            {
                "HOME": str(home),
                "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "config"),
                "AI_GUARDIAN_STATE_DIR": str(tmp_path / "state"),
                "AI_GUARDIAN_CACHE_DIR": str(tmp_path / "cache"),
                "PI_CODING_AGENT_DIR": str(tmp_path / "pi"),
                "PATH": "/usr/bin:/bin",
            }
        )
        env.pop("CLAUDE_CONFIG_DIR", None)

        result = subprocess.run(
            ["bash", str(UNINSTALL_SCRIPT), "--keep-config", "--yes"],
            capture_output=True,
            text=True,
            env=env,
            cwd=tmp_path,
        )

        assert result.returncode == 0, result.stderr + result.stdout
        remaining = json.loads(mcp_config.read_text(encoding="utf-8"))
        assert "ai-guardian" not in remaining["mcpServers"]
        assert remaining["mcpServers"]["other-server"] == {"command": "/tmp/other"}


class TestInstallPs1:
    """Tests for install.ps1 PowerShell installer."""

    def test_ps1_script_exists(self):
        assert PS1_SCRIPT.exists(), f"{PS1_SCRIPT} not found"

    def test_ps1_contains_doctor(self):
        content = PS1_SCRIPT.read_text()
        assert "ai_guardian doctor" in content

    def test_ps1_contains_daemon_start(self):
        content = PS1_SCRIPT.read_text()
        assert "ai-guardian daemon start" in content

    def test_ps1_contains_tray_start(self):
        content = PS1_SCRIPT.read_text()
        assert "ai-guardian tray start" in content

    def test_ps1_contains_appdata(self):
        content = PS1_SCRIPT.read_text()
        assert "APPDATA" in content

    def test_ps1_contains_venv_option(self):
        content = PS1_SCRIPT.read_text()
        assert "Venv" in content

    def test_ps1_contains_ide_option(self):
        content = PS1_SCRIPT.read_text()
        assert "IDE" in content

    def test_ps1_contains_no_setup(self):
        content = PS1_SCRIPT.read_text()
        assert "NoSetup" in content

    def test_ps1_requires_python_310(self):
        content = PS1_SCRIPT.read_text()
        assert "sys.version_info >= (3, 10)" in content
        assert "Python 3.10+ is required" in content
        assert "Python 3.9+" not in content

    def test_ps1_contains_detect_function(self):
        content = PS1_SCRIPT.read_text()
        assert "Detect-InstalledAgents" in content

    def test_ps1_detects_pi_binary(self):
        assert "Get-Command pi -ErrorAction SilentlyContinue" in PS1_SCRIPT.read_text()

    def test_ps1_detection_honors_ide_home_variables(self):
        content = PS1_SCRIPT.read_text()
        for env_var in (
            "CLAUDE_CONFIG_DIR",
            "CURSOR_CONFIG_DIR",
            "COPILOT_HOME",
            "GROK_HOME",
            "CODEX_HOME",
            "GEMINI_CLI_HOME",
            "CLINE_DATA_DIR",
            "CLINE_STORAGE_DIR",
            "KIRO_HOME",
            "JUNIE_HOME",
            "OPENCODE_CONFIG_DIR",
            "OPENCODE_CONFIG",
            "KILO_CONFIG_DIR",
            "KILO_CONFIG",
            "AIDER_DESK_DIR",
            "AIDER_DESK_HOME_DIR",
            "OPENCLAW_STATE_DIR",
            "OPENCLAW_HOME",
            "OPENCLAW_CONFIG_PATH",
            "CRUSH_GLOBAL_CONFIG",
            "PI_CODING_AGENT_DIR",
        ):
            assert f"$env:{env_var}" in content

    def test_ps1_detects_unconfigured_ide_directories(self):
        content = PS1_SCRIPT.read_text()
        for config_dir in (
            "$claudeDir",
            "$cursorDir",
            "$copilotDir",
            "$grokDir",
            "$codexDir",
            "$windsurfDir",
            "$geminiDir",
            "$augmentDir",
            "$clineDir",
            "$kiroProjectDir",
            "$junieProjectDir",
            "$opencodeDir",
            "$kiloDir",
            "$aiderdeskDir",
            "$openclawDir",
            "$piAgentDir",
        ):
            assert f"Test-Path {config_dir} -PathType Container" in content
        assert "Test-Path $crushProjectFile -PathType Leaf" in content

    @pytest.mark.skipif(
        shutil.which("pwsh") is None,
        reason="pwsh not available",
    )
    def test_ps1_syntax_check(self):
        result = subprocess.run(
            [
                "pwsh",
                "-NoProfile",
                "-Command",
                f"$null = [System.Management.Automation.Language.Parser]::ParseFile('{PS1_SCRIPT}', [ref]$null, [ref]$errors); $errors.Count",
            ],
            capture_output=True,
            text=True,
        )
        assert (
            result.stdout.strip() == "0"
        ), f"PowerShell syntax errors: {result.stdout}"
