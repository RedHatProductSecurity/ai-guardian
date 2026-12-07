"""
Tests for tool_patterns module — pattern data integrity and heredoc stripping.

Split from tool_policy tests (Issue #1494) to validate the extracted
pattern constants and _strip_bash_heredoc_content utility independently.
"""

import base64

import pytest

from ai_guardian.ide_registry import SUPPORTED_IDE_REGISTRY
from ai_guardian.tools.patterns import (
    IMMUTABLE_DENY_PATTERNS,
    MIXED_SETTINGS_PATTERNS,
    HOOK_INDICATOR_KEYS,
    _HOOK_KEY_PATTERN,
    _strip_bash_heredoc_content,
    is_ai_guardian_cli_command,
    is_ai_guardian_recovery_command,
    is_host_agent_cli_command,
)


@pytest.mark.parametrize(
    "command",
    [
        "qwen --help",
        "/usr/local/bin/qwen --help",
        '"C:/Program Files/Qwen/qwen.cmd" --help',
        "env TEST=1 qwen --help",
        "bash -lc 'qwen --help'",
        "pwsh -Command 'qwen --help'",
        "npx -y @qwen-code/qwen-code",
        "npx @qwen-code/qwen-code@0.29.4 --help",
        "npm exec -- @qwen-code/qwen-code@latest --help",
        "pnpm dlx @qwen-code/qwen-code@0.29.4 --help",
        "yarn dlx @qwen-code/qwen-code --help",
        "bunx @qwen-code/qwen-code --help",
        "bash -lc 'npx -y @qwen-code/qwen-code@0.29.4 --help'",
        "npm exec --package=@qwen-code/qwen-code -- qwen --help",
        "npx --package @qwen-code/qwen-code qwen --help",
        "npx.cmd -y @qwen-code/qwen-code@0.29.4 --help",
        "npm.cmd exec -- @qwen-code/qwen-code --help",
        "pwsh -Command 'npx.cmd -y @qwen-code/qwen-code --help'",
    ],
)
def test_qwen_cli_and_official_package_launches_match(command):
    assert is_host_agent_cli_command(command, ("qwen",))


@pytest.mark.parametrize(
    "command",
    [
        "echo qwen --help",
        "cat QWEN.md",
        "cat src/qwen.py",
        "git -C /repos/qwen status",
        "python script.py qwen",
        "echo npx @qwen-code/qwen-code",
        "npm view @qwen-code/qwen-code",
        "npm install @qwen-code/qwen-code",
        "npm run @qwen-code/qwen-code",
        "npx @other/qwen-code",
        "npx @qwen-code/qwen-code-example",
        "npx ./@qwen-code/qwen-code",
        "npx --package @qwen-code/qwen-code unrelated-command",
        "npm exec --package @qwen-code/qwen-code -- unrelated-command",
        "qwen-example --help",
        "bash -lc 'echo qwen'",
    ],
)
def test_qwen_cli_mentions_and_unrelated_packages_do_not_match(command):
    assert not is_host_agent_cli_command(command, ("qwen",))


def test_qwen_package_is_only_protected_for_the_active_qwen_host():
    assert not is_host_agent_cli_command("npx @qwen-code/qwen-code", ("gemini",))


class TestImmutableDenyPatterns:
    def test_recovery_execution_detection(self):
        for command in (
            "python -I -S scripts/ai_guardian_recovery.py --yes",
            'python "C:\\code\\ai-guardian\\scripts\\ai_guardian_recovery.py"',
            "bash /code/ai-guardian/uninstall.sh --integrations-only --yes",
            "pwsh -NoProfile -File C:/code/ai-guardian/uninstall.ps1 -Yes",
            "bash uninstall.sh --yes",
            "env TEST=1 python scripts/ai_guardian_recovery.py --yes",
            "bash -c 'python scripts/ai_guardian_recovery.py --yes'",
        ):
            assert is_ai_guardian_recovery_command(
                command, "/code/ai-guardian"
            ), command

    def test_recovery_mentions_and_unrelated_uninstallers_are_not_execution(self):
        assert not is_ai_guardian_recovery_command(
            "bash /code/other/uninstall.sh --yes", "/code/ai-guardian"
        )
        for command in (
            "echo scripts/ai_guardian_recovery.py",
            "cat scripts/ai_guardian_recovery.py",
            "python unrelated.py scripts/ai_guardian_recovery.py",
            "bash /code/other/uninstall.sh --yes",
            "grep uninstall.sh README.md",
        ):
            assert not is_ai_guardian_recovery_command(command, "/code/other"), command

    def test_has_expected_tool_keys(self):
        expected = {"Write", "Edit", "Read", "Bash", "PowerShell"}
        assert set(IMMUTABLE_DENY_PATTERNS.keys()) == expected

    def test_all_values_are_lists(self):
        for tool, patterns in IMMUTABLE_DENY_PATTERNS.items():
            assert isinstance(patterns, list), f"{tool} patterns not a list"

    def test_all_patterns_are_strings(self):
        for tool, patterns in IMMUTABLE_DENY_PATTERNS.items():
            for p in patterns:
                assert isinstance(p, str), f"{tool} has non-string pattern: {p!r}"

    def test_write_protects_config(self):
        patterns = IMMUTABLE_DENY_PATTERNS["Write"]
        assert any("ai-guardian.json" in p for p in patterns)

    def test_edit_protects_config(self):
        patterns = IMMUTABLE_DENY_PATTERNS["Edit"]
        assert any("ai-guardian.json" in p for p in patterns)

    def test_read_protects_config(self):
        patterns = IMMUTABLE_DENY_PATTERNS["Read"]
        assert any("ai-guardian.json" in p for p in patterns)

    def test_bash_protects_self(self):
        assert is_ai_guardian_cli_command("ai-guardian pause")
        assert is_ai_guardian_cli_command("ai-guardian status")

    def test_cli_detection_is_command_position_aware(self):
        assert is_ai_guardian_cli_command("/usr/local/bin/ai-guardian --help")
        assert is_ai_guardian_cli_command("python -m ai_guardian")
        assert is_ai_guardian_cli_command("python -m ai_guardian.cli.main")
        assert is_ai_guardian_cli_command(
            'python3 -c "from ai_guardian.__main__ import main; main()"'
        )
        assert is_ai_guardian_cli_command(
            "python3 -c \"import subprocess; subprocess.run(['ai-guardian', 'status'])\""
        )
        assert is_ai_guardian_cli_command(
            "python3 -c \"import subprocess; subprocess.run(['/usr/local/bin/ai-guardian', 'status'])\""
        )
        assert is_ai_guardian_cli_command("uv run ai-guardian doctor")
        assert is_ai_guardian_cli_command("npx ai-guardian status")
        assert is_ai_guardian_cli_command("su -c 'ai-guardian status'")
        assert is_ai_guardian_cli_command("bash -lc 'ai-guardian status'")
        assert is_ai_guardian_cli_command("DEV_SESSION=1 ai-guardian status")
        assert not is_ai_guardian_cli_command("printf '%s\\n' 'ai-guardian status'")
        assert not is_ai_guardian_cli_command("grep ai-guardian README.md")
        assert not is_ai_guardian_cli_command("git -C ai-guardian status")
        assert not is_ai_guardian_cli_command("python3 -c \"print('ai_guardian')\"")

    def test_cli_detection_ignores_heredoc_content(self):
        command = "cat <<'EOF'\nai-guardian status\nEOF"
        assert not is_ai_guardian_cli_command(command)

    def test_cli_detection_fails_closed_for_opaque_powershell_payloads(self):
        encoded_cli = base64.b64encode("ai-guardian status".encode("utf-16le")).decode(
            "ascii"
        )
        commands = (
            f"powershell.exe -NoProfile -EncodedCommand {encoded_cli}",
            f"pwsh -e {encoded_cli}",
            f"pwsh -EC {encoded_cli}",
            f"bash -lc 'pwsh -EncodedCommand {encoded_cli}'",
        )

        for command in commands:
            assert is_ai_guardian_cli_command(command), command

    def test_cli_detection_allows_unrelated_powershell_and_documentation(self):
        commands = (
            'pwsh -NoProfile -Command "Write-Output safe"',
            "pwsh -Command \"Write-Output 'ai-guardian status'\"",
            "powershell -Command \"Write-Output '-EncodedCommand payload'\"",
            "printf '%s\\n' 'pwsh -EncodedCommand payload'",
        )

        for command in commands:
            assert not is_ai_guardian_cli_command(command), command

    def test_host_cli_detection_covers_wrappers_and_paths(self):
        blocked = [
            "opencode --help",
            "/usr/local/bin/opencode run",
            "opencode.cmd --help",
            "npx opencode --help",
            "uvx opencode",
            "npm exec -- opencode",
            "env HOST=1 opencode",
            "bash -lc 'opencode --help'",
            "powershell -Command 'opencode --help'",
        ]
        for command in blocked:
            assert is_host_agent_cli_command(command, ("opencode",)), command

    def test_host_cli_detection_ignores_mentions_and_paths(self):
        allowed = [
            "printf '%s\\n' 'opencode status'",
            "grep -n opencode README.md",
            "git -C opencode status",
            "touch /tmp/opencode-notes.txt",
            "cat docs/opencode.md",
        ]
        for command in allowed:
            assert not is_host_agent_cli_command(command, ("opencode",)), command

    def test_host_cli_detection_supports_alias_executables(self):
        assert is_host_agent_cli_command("agy --help", ("agy", "antigravity"))
        assert is_host_agent_cli_command("kiro-cli chat", ("kiro-cli", "kiro"))

    @pytest.mark.parametrize(
        "integration",
        [
            integration
            for integration in SUPPORTED_IDE_REGISTRY
            if integration.cli_capable
        ],
        ids=lambda integration: integration.key,
    )
    def test_all_registered_host_clis_keep_boundary_aware_detection(self, integration):
        for executable in integration.cli_executables:
            assert is_host_agent_cli_command(
                f"{executable} --help", integration.cli_executables
            ), executable
            for command in (
                f"python -c \"print('{executable}.pid')\"",
                f"printf '%s\\n' '{executable} --help'",
                f"touch /tmp/{executable}.notes",
                f"git -C {executable} status",
            ):
                assert not is_host_agent_cli_command(
                    command, integration.cli_executables
                ), command

    def test_write_protects_hooks(self):
        patterns = IMMUTABLE_DENY_PATTERNS["Write"]
        assert any(".claude/hooks.json" in p for p in patterns)
        assert any(".cursor/hooks.json" in p for p in patterns)

    def test_write_and_edit_share_same_list(self):
        assert IMMUTABLE_DENY_PATTERNS["Write"] is IMMUTABLE_DENY_PATTERNS["Edit"]

    def test_bash_protects_cache(self):
        patterns = IMMUTABLE_DENY_PATTERNS["Bash"]
        assert any(".cache/ai-guardian" in p for p in patterns)

    def test_powershell_protects_config(self):
        patterns = IMMUTABLE_DENY_PATTERNS["PowerShell"]
        assert any("ai-guardian.json" in p for p in patterns)


class TestMixedSettingsPatterns:
    def test_is_list(self):
        assert isinstance(MIXED_SETTINGS_PATTERNS, list)

    def test_contains_claude_settings(self):
        assert any(".claude/settings.json" in p for p in MIXED_SETTINGS_PATTERNS)

    def test_contains_gemini_settings(self):
        assert any(".gemini/settings.json" in p for p in MIXED_SETTINGS_PATTERNS)

    def test_contains_augment_settings(self):
        assert any(".augment/settings.json" in p for p in MIXED_SETTINGS_PATTERNS)

    def test_contains_windows_claude(self):
        assert any("Claude/settings.json" in p for p in MIXED_SETTINGS_PATTERNS)


class TestHookIndicatorKeys:
    def test_is_set(self):
        assert isinstance(HOOK_INDICATOR_KEYS, set)

    def test_contains_hooks(self):
        assert "hooks" in HOOK_INDICATOR_KEYS

    def test_contains_hook_events(self):
        for event in ("PreToolUse", "PostToolUse", "UserPromptSubmit"):
            assert event in HOOK_INDICATOR_KEYS


class TestHookKeyPattern:
    def test_matches_double_quoted_hooks(self):
        assert _HOOK_KEY_PATTERN.search('"hooks": {}')

    def test_matches_single_quoted_pretooluse(self):
        assert _HOOK_KEY_PATTERN.search("'PreToolUse': []")

    def test_no_match_on_unrelated_key(self):
        assert not _HOOK_KEY_PATTERN.search('"permissions": {}')

    def test_matches_with_whitespace(self):
        assert _HOOK_KEY_PATTERN.search('"hooks"  :  {}')


class TestStripBashHeredocContent:
    def test_no_heredoc_passthrough(self):
        cmd = "echo hello world"
        assert _strip_bash_heredoc_content(cmd) == cmd

    def test_empty_string(self):
        assert _strip_bash_heredoc_content("") == ""

    def test_none_passthrough(self):
        assert _strip_bash_heredoc_content(None) is None

    def test_simple_heredoc(self):
        cmd = "cat <<EOF\nrm ai-guardian.json\nEOF"
        result = _strip_bash_heredoc_content(cmd)
        assert "rm ai-guardian.json" not in result
        assert "EOF" in result

    def test_quoted_heredoc(self):
        cmd = "cat <<'EOF'\nrm ai-guardian.json\nEOF"
        result = _strip_bash_heredoc_content(cmd)
        assert "rm ai-guardian.json" not in result

    def test_double_quoted_heredoc(self):
        cmd = 'cat <<"EOF"\nrm ai-guardian.json\nEOF'
        result = _strip_bash_heredoc_content(cmd)
        assert "rm ai-guardian.json" not in result

    def test_dash_heredoc(self):
        cmd = "cat <<-EOF\n\trm ai-guardian.json\n\tEOF"
        result = _strip_bash_heredoc_content(cmd)
        assert "rm ai-guardian.json" not in result

    def test_hyphenated_delimiter(self):
        cmd = "cat <<END-OF-FILE\nrm ai-guardian.json\nEND-OF-FILE"
        result = _strip_bash_heredoc_content(cmd)
        assert "rm ai-guardian.json" not in result

    def test_preserves_command_before_heredoc(self):
        cmd = "some-command | cat <<EOF\ndangerous content\nEOF"
        result = _strip_bash_heredoc_content(cmd)
        assert "some-command" in result
        assert "dangerous content" not in result

    def test_no_newline_after_delimiter(self):
        cmd = "cat <<EOF"
        assert _strip_bash_heredoc_content(cmd) == cmd
