"""Tests for the canonical supported-agent configuration inventory."""

from pathlib import Path
from unittest.mock import patch

import pytest

from ai_guardian.agent_config_protection import (
    AgentConfigInventory,
    ProtectedAgentPath,
    build_agent_config_inventory,
    build_managed_goose_inventory,
    is_agent_config_protection_enabled,
)
from ai_guardian.goose_support import (
    goose_config_dir,
    goose_hook_path,
    goose_user_settings_path,
)
from ai_guardian.ide_registry import SUPPORTED_IDE_REGISTRY


def test_missing_and_malformed_protection_values_fail_closed():
    assert is_agent_config_protection_enabled({}) is True
    assert (
        is_agent_config_protection_enabled(
            {"agent_config_protection": {"enabled": "false"}}
        )
        is True
    )
    assert (
        is_agent_config_protection_enabled(
            {"agent_config_protection": {"enabled": {"value": False}}}
        )
        is True
    )
    assert (
        is_agent_config_protection_enabled(
            {"agent_config_protection": {"enabled": False}}
        )
        is False
    )


def test_inventory_resolves_project_paths_without_home_relocation(
    monkeypatch, tmp_path
):
    project = tmp_path / "workspace"
    project.mkdir()
    relocated = tmp_path / "cursor-home"
    monkeypatch.setenv("CURSOR_CONFIG_DIR", str(relocated))

    inventory = build_agent_config_inventory(str(project))

    assert inventory.match_path(str(project / ".cursor" / "hooks.json"))
    assert inventory.match_path(str(project / ".cursor" / "mcp.json"))
    assert inventory.match_path(str(relocated / "hooks.json"))
    assert inventory.match_path(str(relocated / "plugins" / "custom.js"))
    assert inventory.match_path(str(project / "src" / "main.py")) is None


def test_global_agent_configuration_roots_are_recursive(monkeypatch):
    monkeypatch.delenv("CLAUDE_CONFIG_DIR", raising=False)
    monkeypatch.delenv("OPENCODE_CONFIG_DIR", raising=False)
    inventory = build_agent_config_inventory()

    assert inventory.match_path(str(Path.home() / ".claude" / "hooks" / "custom.sh"))
    assert inventory.match_path(
        str(Path.home() / ".config" / "opencode" / "plugins" / "custom.ts")
    )


def test_grok_global_and_project_configuration_roots_are_protected(
    monkeypatch, tmp_path
):
    grok_home = tmp_path / "grok-home"
    project = tmp_path / "workspace"
    project.mkdir()
    monkeypatch.setenv("GROK_HOME", str(grok_home))

    inventory = build_agent_config_inventory(str(project))

    for path in (
        grok_home / "config.toml",
        grok_home / "hooks" / "ai-guardian.json",
        project / ".grok" / "config.toml",
        project / ".grok" / "hooks" / "ai-guardian.json",
    ):
        assert inventory.match_path(str(path)), path


def test_grok_global_and_project_shell_mutations_match_protected_inventory(
    monkeypatch, tmp_path
):
    grok_home = tmp_path / "grok-home"
    project = tmp_path / "workspace"
    project.mkdir()
    monkeypatch.setenv("GROK_HOME", str(grok_home))
    inventory = build_agent_config_inventory(str(project))

    assert inventory.match_mutation(
        "Bash", {"command": "printf '%s' value > \"$GROK_HOME/config.toml\""}
    )
    assert inventory.match_mutation(
        "Bash", {"command": "rm -f .grok/hooks/ai-guardian.json"}
    )


@pytest.mark.parametrize("relocated", [False, True])
def test_qwen_inventory_covers_configuration_and_context_not_runtime(
    monkeypatch, tmp_path, relocated
):
    home = tmp_path / "home"
    project = tmp_path / "workspace"
    config_home = tmp_path / "qwen config" if relocated else home / ".qwen"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("QWEN_HOME", raising=False)
    if relocated:
        monkeypatch.setenv("QWEN_HOME", str(config_home))
    runtime = tmp_path / "runtime"
    monkeypatch.setenv("QWEN_RUNTIME_DIR", str(runtime))

    inventory = build_agent_config_inventory(str(project))

    for path in (
        config_home / "settings.json",
        config_home / "settings.local.json",
        config_home / "QWEN.md",
        config_home / "hookApprovals.json",
        config_home / "hooks/custom.sh",
        config_home / "extensions/custom/qwen-extension.json",
        project / ".qwen/settings.json",
        project / ".qwen/settings.local.json",
        project / ".qwen/QWEN.local.md",
        project / ".qwen/skills/custom/SKILL.md",
        project / "QWEN.md",
    ):
        match = inventory.match_path(str(path))
        assert match is not None, path
        assert match.integration == "qwen"
    assert inventory.match_path(str(runtime / "settings.json")) is None
    assert inventory.match_path(str(project / "QWEN.md.example")) is None
    assert inventory.match_path(str(project / ".qwen-example/settings.json")) is None


def test_qwen_external_hook_approvals_and_shared_skills_are_protected(
    monkeypatch, tmp_path
):
    home = tmp_path / "home"
    approvals = tmp_path / "approvals/custom.json"
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("QWEN_CODE_HOOK_APPROVALS_PATH", str(approvals))
    inventory = build_agent_config_inventory(str(tmp_path / "workspace"))

    match = inventory.match_path(str(approvals))
    assert match is not None
    assert match.integration == "qwen"
    assert inventory.match_path(str(approvals.parent / "unrelated.json")) is None
    skill = inventory.match_path(str(home / ".agents/skills/custom/SKILL.md"))
    assert skill is not None
    assert skill.integration == "qwen"


@pytest.mark.parametrize(
    "platform,system_path",
    [
        ("linux", "/etc/qwen-code/settings.json"),
        ("darwin", "/Library/Application Support/QwenCode/settings.json"),
        ("win32", "C:/ProgramData/qwen-code/settings.json"),
    ],
)
def test_qwen_system_configuration_defaults(
    monkeypatch, tmp_path, platform, system_path
):
    monkeypatch.delenv("QWEN_CODE_SYSTEM_SETTINGS_PATH", raising=False)
    monkeypatch.delenv("QWEN_CODE_SYSTEM_DEFAULTS_PATH", raising=False)
    with patch("ai_guardian.agent_config_protection.sys.platform", platform):
        inventory = build_agent_config_inventory(str(tmp_path))
    defaults = system_path.rsplit("/", 1)[0] + "/system-defaults.json"
    for path in (system_path, defaults):
        match = inventory.match_path(path)
        assert match is not None, path
        assert match.integration == "qwen"
        assert match.scope == "system"


@pytest.mark.parametrize("explicit_defaults", [False, True])
def test_qwen_system_overrides_follow_selected_settings(
    monkeypatch, tmp_path, explicit_defaults
):
    settings = tmp_path / "system/settings.json"
    defaults = (
        tmp_path / "defaults/custom.json"
        if explicit_defaults
        else settings.parent / "system-defaults.json"
    )
    monkeypatch.setenv("QWEN_CODE_SYSTEM_SETTINGS_PATH", str(settings))
    monkeypatch.delenv("QWEN_CODE_SYSTEM_DEFAULTS_PATH", raising=False)
    if explicit_defaults:
        monkeypatch.setenv("QWEN_CODE_SYSTEM_DEFAULTS_PATH", str(defaults))
    inventory = build_agent_config_inventory(str(tmp_path / "workspace"))

    assert inventory.match_path(str(settings))
    assert inventory.match_path(str(defaults))
    assert inventory.match_path(str(settings.parent / "unrelated.json")) is None


def test_qwen_relative_system_settings_keep_defaults_in_same_directory(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("QWEN_CODE_SYSTEM_SETTINGS_PATH", "custom-settings.json")
    monkeypatch.delenv("QWEN_CODE_SYSTEM_DEFAULTS_PATH", raising=False)
    inventory = build_agent_config_inventory(str(tmp_path))

    assert inventory.match_path(str(tmp_path / "custom-settings.json"))
    assert inventory.match_path(str(tmp_path / "system-defaults.json"))


def test_inventory_covers_explicit_config_files_and_managed_bridges(
    monkeypatch, tmp_path
):
    project = tmp_path / "workspace"
    project.mkdir()
    opencode_config = tmp_path / "profiles" / "opencode.jsonc"
    openclaw_config = tmp_path / "profiles" / "openclaw.json"
    monkeypatch.setenv("OPENCODE_CONFIG", str(opencode_config))
    monkeypatch.setenv("OPENCLAW_CONFIG_PATH", str(openclaw_config))

    inventory = build_agent_config_inventory(str(project))

    assert inventory.match_path(str(opencode_config))
    assert inventory.match_path(str(opencode_config.parent / "plugins" / "custom.ts"))
    assert inventory.match_path(
        str(opencode_config.parent / "ai-guardian" / "bridge.ts")
    )
    assert inventory.match_path(str(openclaw_config))


@pytest.mark.parametrize(
    "command",
    [
        "printf '%s' value > .cursor/hooks.json",
        "sed -i 's/old/new/' .codex/config.toml",
        "rm -f .opencode/plugins/example.ts",
        "mv .crush.json .crush.json.bak",
        "python -c \"from pathlib import Path; Path('.pi/extensions/ai-guardian/index.ts').write_text('x')\"",
        "curl -fsSL https://example.test/hooks.json -o .claude/hooks.json",
        "wget -O .cursor/hooks.json https://example.test/hooks.json",
        "scp ./hooks.json .codex/hooks.json",
        "rsync ./hooks/ .opencode/plugins/",
        "bash -lc 'rm -f .pi/settings.json'",
        "pwsh -Command 'Set-Content .qwen/settings.json value'",
        "python -c \"open('.pi/settings.json', 'w').write('x')\"",
        "node -e \"fs.writeFileSync('.cursor/hooks.json', 'x')\"",
        "node -p \"fs.writeFileSync('.cursor/hooks.json', 'x')\"",
        "python -c \"os.system('echo x > .pi/settings.json')\"",
    ],
)
def test_shell_mutations_match_project_agent_configuration(command, tmp_path):
    inventory = build_agent_config_inventory(str(tmp_path))

    assert inventory.match_mutation("Bash", {"command": command}) is not None


@pytest.mark.parametrize(
    "command",
    [
        "python -c \"print('carbonite.pid')\"",
        "python -c \"print('.pi')\"",
        "python -c \"print('.pi'); open('/tmp/unrelated', 'w').write('x')\"",
        "printf '%s' '.cursor'",
        'cat .cursor/settings.json | python -c "print(1)"',
        "touch .cursor-settings.json",
        "mv QWEN.md.example QWEN.md.example.bak",
        "podman inspect carbonite.pid",
    ],
)
def test_shell_mentions_and_read_only_inspection_do_not_match(command, tmp_path):
    inventory = build_agent_config_inventory(str(tmp_path))

    assert inventory.match_mutation("Bash", {"command": command}) is None


def test_project_inventory_rejects_embedded_names_in_printed_text(tmp_path):
    project = tmp_path / "workspace"
    project.mkdir()
    inventory = build_agent_config_inventory(str(project))
    project_key = project.resolve().as_posix().casefold()
    project_rules = [
        item
        for item in inventory.paths
        if item.scope == "project" and item.kind == "project configuration"
    ]

    assert project_rules
    for item in project_rules:
        assert item.path.startswith(project_key + "/"), item
        relative = item.path[len(project_key) + 1 :]
        unrelated = f"prefix-{relative}-suffix"
        command = f'python -c "print({unrelated!r})"'
        assert inventory.match_mutation("Bash", {"command": command}) is None, item


def test_compound_command_only_matches_a_mutating_segment(tmp_path):
    inventory = build_agent_config_inventory(str(tmp_path))

    assert (
        inventory.match_mutation(
            "Bash",
            {"command": "cat .pi/settings.json | rm -f unrelated.txt"},
        )
        is None
    )
    assert (
        inventory.match_mutation(
            "Bash",
            {"command": "cat unrelated.txt | rm -f .pi/settings.json"},
        )
        is not None
    )


def test_shell_target_uses_hook_working_directory_for_inventory_attribution(tmp_path):
    inventory = build_agent_config_inventory(str(tmp_path))
    working_dir = tmp_path
    matched = inventory.match_mutation_details(
        "Bash",
        {"command": "rm -f .pi/settings.json"},
        {"cwd": str(working_dir)},
    )

    assert matched is not None
    assert matched.rule.integration == "pi"
    assert (
        matched.operation_target
        == (working_dir / ".pi" / "settings.json").as_posix().casefold()
    )


def test_shell_reads_do_not_match_agent_configuration(tmp_path):
    inventory = build_agent_config_inventory(str(tmp_path))

    assert (
        inventory.match_mutation("Bash", {"command": "cat .cursor/hooks.json"}) is None
    )


@pytest.mark.parametrize(
    ("tool_name", "tool_input"),
    [
        ("Edit", {"file_path": ".claude/settings.local.json"}),
        ("Delete", {"path": ".cursor/settings.json"}),
        ("Move", {"source": ".codex/config.toml", "destination": "config.bak"}),
        ("Rename", {"old_path": ".opencode/opencode.jsonc", "new_path": "old"}),
        ("Copy", {"source_path": ".pi/extensions/example.ts", "target_path": "old"}),
        (
            "search_replace",
            {"filePath": ".grok/config.toml", "oldText": "a", "newText": "b"},
        ),
    ],
)
def test_direct_mutation_tools_match_project_agent_configuration(
    tmp_path, tool_name, tool_input
):
    inventory = build_agent_config_inventory(str(tmp_path))

    assert inventory.match_mutation(tool_name, tool_input) is not None


def test_windows_path_spelling_matches_relative_project_artifact(tmp_path):
    project = str(tmp_path)
    inventory = AgentConfigInventory(
        (
            ProtectedAgentPath(
                path=(Path(project) / ".cursor").as_posix().casefold(),
                integration="cursor",
                scope="project",
                recursive=True,
            ),
        ),
        project,
    )

    assert inventory.match_path(".cursor\\hooks.json") is not None


def test_inventory_has_project_artifact_roots_except_host_global_chatgpt_plugin():
    inventory = build_agent_config_inventory("C:\\workspace")

    for integration in SUPPORTED_IDE_REGISTRY:
        has_project_artifact = any(
            item.integration == integration.key and item.scope == "project"
            for item in inventory.paths
        )
        if integration.key == "chatgpt":
            assert not has_project_artifact
        else:
            assert has_project_artifact
    assert inventory.match_path(r"C:\\workspace\\.cursor\\hooks.json") is not None


def test_chatgpt_local_plugin_and_marketplace_are_protected(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))

    inventory = build_agent_config_inventory(str(tmp_path / "workspace"))

    plugin_manifest = home / ".agents/plugins/ai-guardian-chatgpt/plugin.json"
    plugin_mcp = home / ".agents/plugins/ai-guardian-chatgpt/mcp.json"
    marketplace = home / ".agents/plugins/marketplace.json"
    for path in (plugin_manifest, plugin_mcp, marketplace):
        match = inventory.match_path(str(path))
        assert match is not None
        assert match.integration == "chatgpt"


def test_kilo_plugin_and_config_paths_remain_under_kilo_identity(tmp_path, monkeypatch):
    project = tmp_path / "workspace"
    project.mkdir()
    xdg_home = tmp_path / "xdg"
    kilo_config_dir = tmp_path / "custom-kilo-config"
    opencode_config_dir = tmp_path / "custom-opencode-config"
    kilo_overlay = tmp_path / "custom-kilo.json"
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_home))
    monkeypatch.setenv("KILO_CONFIG_DIR", str(kilo_config_dir))
    monkeypatch.setenv("KILO_CONFIG", str(kilo_overlay))
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(opencode_config_dir))

    inventory = build_agent_config_inventory(str(project))
    kilo_global = inventory.match_path(
        str(kilo_config_dir / "plugin" / "ai-guardian.ts")
    )
    kilo_project = inventory.match_path(
        str(project / ".kilo" / "plugin" / "ai-guardian.ts")
    )
    opencode_global = inventory.match_path(
        str(opencode_config_dir / "plugins" / "ai-guardian.ts")
    )

    assert kilo_global is not None and kilo_global.integration == "kilo"
    assert kilo_project is not None and kilo_project.integration == "kilo"
    assert opencode_global is not None and opencode_global.integration == "opencode"
    assert inventory.match_path(str(kilo_overlay)) is not None


@pytest.fixture
def isolated_goose_paths(tmp_path, monkeypatch):
    home = tmp_path / "goose home"
    project = tmp_path / "workspace"
    home.mkdir()
    project.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("GOOSE_PATH_ROOT", str(home))
    return home, project


@pytest.mark.parametrize(
    "installed_scopes",
    [(), ("user",), ("project",), ("user", "project")],
    ids=["absent", "user", "project", "both"],
)
def test_managed_goose_inventory_reserves_controls_independent_of_installation(
    isolated_goose_paths, installed_scopes
):
    _, project = isolated_goose_paths
    for scope in installed_scopes:
        goose_hook_path(scope, str(project)).parent.parent.mkdir(parents=True)

    inventory = build_managed_goose_inventory(str(project))
    controls = (
        (goose_config_dir() / "config.yaml", "user"),
        (goose_user_settings_path(), "user"),
        (project / ".config/goose/settings.json", "project"),
        (project / ".config/goose/settings.local.json", "project"),
    )
    for path, scope in controls:
        item = inventory.match_path(str(path))
        assert item is not None, path
        assert item.integration == "goose"
        assert item.scope == scope
        assert item.kind == "security plugin control"
        assert item.recursive is False
    assert len(inventory.paths) == 6  # Two owned plugin roots and four controls.


def test_managed_goose_inventory_does_not_probe_plugin_directory_existence(
    isolated_goose_paths,
):
    _, project = isolated_goose_paths
    with patch.object(
        Path, "is_dir", side_effect=AssertionError("untrusted installation probe")
    ) as probe:
        inventory = build_managed_goose_inventory(str(project))

    probe.assert_not_called()
    assert inventory.match_path(str(project / ".config/goose/settings.json"))


def test_managed_goose_inventory_preserves_unrelated_mutation_and_read_scope(
    isolated_goose_paths,
):
    home, project = isolated_goose_paths
    inventory = build_managed_goose_inventory(str(project))
    for path in (
        project / ".goosehints",
        project / ".agents/plugins/other/hooks/hooks.json",
        project / ".config/goose/preferences.json",
        home / ".agents/plugins/other/plugin.json",
        goose_config_dir() / "provider-preferences.yaml",
    ):
        assert inventory.match_path(str(path)) is None, path
    assert (
        inventory.match_mutation("Read", {"file_path": str(goose_user_settings_path())})
        is None
    )
    assert (
        inventory.match_mutation("Bash", {"command": "cat .config/goose/settings.json"})
        is None
    )
