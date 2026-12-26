"""User experience contract for tray IDE/CLI setup flows (#2257)."""

import json
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from ai_guardian.constants import CODEX_COVERAGE_NOTE
from ai_guardian.daemon.discovery import DaemonTarget
from ai_guardian.daemon.multi_client import MultiDaemonClient
from ai_guardian.doctor import (
    CheckStatus,
    Doctor,
    DoctorReport,
    format_human,
    format_json,
)
from ai_guardian.ide_registry import SUPPORTED_IDE_REGISTRY
from ai_guardian.setup import _discover_unconfigured_ides, setup_hooks
from ai_guardian.setup.hooks import IDESetup
from ai_guardian.tray.health import TrayHealthMonitor
from ai_guardian.tray.menu_builder import TrayMenuBuilder
from ai_guardian.tray.proactive_prompt import (
    ProactivePromptDialog,
    ProactivePromptState,
    sync_ide_setup_state,
)
from ai_guardian.ui.modal import UIUnavailable


def _setup_claude_hooks_with_missing_gitleaks(tmp_path, ai_config):
    setup = IDESetup()
    config_file = tmp_path / "settings.json"
    with (
        patch.object(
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
        patch.object(
            setup,
            "verify_gitleaks_installed",
            return_value=(False, "❌ Gitleaks not found"),
        ),
        patch("ai_guardian.setup.hooks.get_config", return_value=ai_config),
    ):
        return setup.setup_ide_hooks("claude", dry_run=False, force=False)


def test_setup_without_gitleaks_reports_builtin_scanning_as_available(tmp_path):
    """
    USER EXPERIENCE: Default engine configuration without Gitleaks → scanning remains available.

    Scenario:
    1. Gitleaks is not installed.
    2. The default AI Guardian secret-scanning configuration is active.
    3. The user configures Claude Code hooks.

    Expected User Experience:
    - Setup reports that Gitleaks is missing without calling it mandatory.
    - Setup explains that the built-in toml-patterns engine remains available.
    - Setup does not claim that all secret scanning is disabled.
    """
    success, message = _setup_claude_hooks_with_missing_gitleaks(tmp_path, {})

    assert success is True
    assert "❌ Gitleaks not found" in message
    assert "built-in `toml-patterns` engine" in message
    assert "Gitleaks is optional" in message
    assert "Secret scanning will be disabled" not in message


def test_setup_warns_when_gitleaks_is_the_only_unavailable_engine(tmp_path):
    """
    USER EXPERIENCE: Gitleaks-only configuration without Gitleaks → scanning unavailable.

    Scenario:
    1. The effective configuration explicitly selects only Gitleaks.
    2. Gitleaks is not installed.
    3. The user configures Claude Code hooks.

    Expected User Experience:
    - Setup identifies that no configured secret-scanning engine is available.
    - Setup says secret scanning will not run and gives a configuration/install action.
    - Setup does not imply that Gitleaks is required under the default configuration.
    """
    success, message = _setup_claude_hooks_with_missing_gitleaks(
        tmp_path, {"secret_scanning": {"engines": ["gitleaks"]}}
    )

    assert success is True
    assert "No configured secret-scanning engine is available" in message
    assert "Secret scanning will not run" in message
    assert "Install a configured scanner" in message
    assert "Gitleaks is optional" not in message


def test_setup_does_not_echo_configured_external_engine_names(tmp_path):
    """
    USER EXPERIENCE: An available external scanner is reported without echoing its configured name.

    Scenario:
    1. Gitleaks is not installed, but Betterleaks is selected and available.
    2. The user configures Claude Code hooks.

    Expected User Experience:
    - Setup reports that secret scanning remains available through a configured engine.
    - Setup does not echo the configuration-derived engine identifier.
    - Setup says Gitleaks is optional.
    """
    with patch(
        "ai_guardian.setup.hooks.shutil.which", return_value="/usr/bin/betterleaks"
    ):
        success, message = _setup_claude_hooks_with_missing_gitleaks(
            tmp_path, {"secret_scanning": {"engines": ["gitleaks", "betterleaks"]}}
        )

    assert success is True
    assert "at least one configured engine" in message
    assert "betterleaks" not in message
    assert "Gitleaks is optional" in message


def test_doctor_lists_complete_hook_inventory_without_false_failures():
    """
    USER EXPERIENCE: Doctor shows every supported integration independently.

    Scenario:
    1. The user runs ``ai-guardian doctor`` on a machine with no supported
       IDE/CLI installation evidence.
    2. Doctor checks the canonical supported integration registry.

    Expected User Experience:
    - Every public integration appears exactly once, alphabetically by display name.
    - Each absent integration says ``Not installed`` and is neutral to the
      overall Hooks warning.
    - Human output has one integration per line, while JSON keeps structured
      machine-readable integration records.
    """
    with patch("ai_guardian.setup.IDESetup.list_detected_ides", return_value=[]):
        result = Doctor().check_hooks()

    expected = [
        integration.key
        for integration in sorted(
            SUPPORTED_IDE_REGISTRY, key=lambda item: item.display_name.casefold()
        )
    ]
    assert result.status == CheckStatus.WARN
    assert [item["ide"] for item in result.integrations] == expected
    assert all(item["message"] == "Not installed" for item in result.integrations)

    report = DoctorReport(checks=[result])
    human = format_human(report)
    structured = json.loads(format_json(report))["checks"][0]["integrations"]

    assert human.count("Claude Code") == 1
    assert human.count("OpenCode") == 1
    assert ";" not in human
    assert [item["ide"] for item in structured] == expected
    positions = [
        human.index(f"[SKIP] {item['display_name']:<32s} Not installed")
        for item in structured
    ]
    assert positions == sorted(positions)
    assert "Runtime activation: Unverified" not in human


@pytest.mark.parametrize("relocated_home", [False, True])
def test_stale_kiro_settings_do_not_prompt_or_claim_runtime_activation(
    tmp_path, monkeypatch, relocated_home
):
    """
    USER EXPERIENCE: Kiro settings without Kiro -> no setup prompt or activation caveat.

    Manual verification:
    1. On a machine without Kiro or either CLI alias, retain its user settings.
    2. Start the tray and open IDE/CLI Setup.
    3. Run ``ai-guardian doctor`` and inspect the Kiro row.

    Expected User Experience:
    - Kiro's settings alone do not enable its setup action or automatic prompt.
    - Doctor says ``Not installed`` without ``Runtime activation: Unverified``.
    - Runtime activation stays separate from installation and configuration.
    - The same behavior applies when KIRO_HOME relocates the MCP settings.
    """
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.chdir(tmp_path)
    if relocated_home:
        kiro_home = home / "custom-kiro"
        monkeypatch.setenv("KIRO_HOME", str(kiro_home))
        settings = kiro_home / "settings" / "mcp.json"
    else:
        monkeypatch.delenv("KIRO_HOME", raising=False)
        settings = home / ".kiro" / "settings.json"
    settings.parent.mkdir(parents=True)
    settings.write_text("{}", encoding="utf-8")
    monkeypatch.setattr(IDESetup, "IDE_CONFIGS", {"kiro": IDESetup.IDE_CONFIGS["kiro"]})
    monkeypatch.setattr("ai_guardian.setup.hooks.shutil.which", lambda _: None)
    state = ProactivePromptState(tmp_path / "proactive_prompts.json")
    setup = IDESetup()
    with patch.object(setup, "verify_ide_setup") as verify:
        snapshot = sync_ide_setup_state(state=state, setup=setup)
    result = Doctor().check_hooks()
    kiro = next(item for item in result.integrations if item["ide"] == "kiro")

    assert setup.list_installed_ides() == []
    assert snapshot["installed"] == snapshot["needs_setup"] == []
    assert snapshot["tray_status"]["kiro"]["setup"] == "not_detected"
    assert (
        snapshot["tray_status"]["kiro"]["runtime_activation"]["status"]
        == "not_detected"
    )
    verify.assert_not_called()
    assert kiro["status"] == CheckStatus.SKIP.value
    assert kiro["message"] == "Not installed"
    assert kiro["installed"] is False
    assert kiro["runtime_activation"]["status"] == "not_detected"
    human = format_human(DoctorReport(checks=[result]))
    assert "Not installed" in human
    assert "Runtime activation: Unverified" not in human

    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    tray._health = monitor
    monitor._ide_setup_snapshot = snapshot
    assert monitor._get_unconfigured_ides() == []
    with (
        patch.object(monitor, "_refresh_ide_setup_state"),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
    ):
        monitor._check_ide_setup_notification()
    dialog.assert_not_called()

    with patch("ai_guardian.tray.menu_builder.pystray") as pystray:
        TrayMenuBuilder(tray)._build_ide_setup_menu_items()
        row = next(
            call
            for call in pystray.MenuItem.call_args_list
            if callable(call.args[0]) and call.args[0](None).strip() == "Kiro"
        )
        assert row.kwargs["enabled"](None) is False


def test_doctor_reports_mcp_status_for_generic_local_clients(tmp_path):
    """
    USER EXPERIENCE: Generic local MCP client -> doctor shows registration state.

    Claude Code and OpenCode use the same local MCP server lifecycle as Codex,
    so their doctor output must distinguish configured hooks from missing MCP.
    """
    plugin_dir = tmp_path / "opencode" / "plugins"
    plugin_dir.mkdir(parents=True)
    verification = {
        "mcp_installed": False,
        "mcp_status": "missing",
        "mcp_registration": "local",
        "mcp_config_path": str(tmp_path / "opencode.json"),
    }

    with (
        patch(
            "ai_guardian.setup.IDESetup.list_detected_ides",
            return_value=["opencode"],
        ),
        patch(
            "ai_guardian.setup.IDESetup.get_config_path",
            return_value=str(plugin_dir),
        ),
        patch(
            "ai_guardian.setup.IDESetup.check_hooks_for_ide",
            return_value=(True, "OpenCode: configured"),
        ),
        patch("ai_guardian.setup.mcp.verify_mcp_config", return_value=verification),
    ):
        result = Doctor().check_hooks()

    assert result.status == CheckStatus.WARN
    assert "OpenCode: configured; MCP: missing" in result.message
    opencode = next(item for item in result.integrations if item["ide"] == "opencode")
    assert opencode["status"] == CheckStatus.WARN.value


def test_doctor_reports_chatgpt_plugin_health_without_claiming_hook_enforcement(
    tmp_path,
):
    """
    USER EXPERIENCE: Regular ChatGPT desktop -> report plugin config separately.

    Scenario:
    1. The user configures the personal desktop-only AI Guardian plugin source.
    2. Doctor verifies the local marketplace and bundled MCP configuration.
    3. The ChatGPT app itself has not been inspected for install/load state.

    Expected User Experience:
    - Doctor reports local MCP advisor plugin configuration health.
    - ChatGPT installation/load is explicitly unverified.
    - No Codex hooks or automatic enforcement are attributed to regular ChatGPT.
    """
    plugin_dir = tmp_path / ".agents" / "plugins" / "ai-guardian-chatgpt"
    verification = {
        "mcp_installed": True,
        "mcp_status": "healthy",
        "mcp_registration": "local-plugin",
        "mcp_config_path": str(plugin_dir / "mcp.json"),
        "mcp_plugin_path": str(plugin_dir),
        "mcp_marketplace_path": str(
            tmp_path / ".agents" / "plugins" / "marketplace.json"
        ),
        "mcp_host_installation_status": "unverified",
    }

    with (
        patch(
            "ai_guardian.setup.IDESetup.list_detected_ides",
            return_value=["chatgpt"],
        ),
        patch(
            "ai_guardian.setup.IDESetup.get_config_path",
            return_value=str(plugin_dir),
        ),
        patch("ai_guardian.setup.mcp.verify_mcp_config", return_value=verification),
    ):
        result = Doctor().check_hooks()

    assert result.status == CheckStatus.PASS
    assert "MCP advisor plugin configuration: healthy" in result.message
    assert "ChatGPT desktop installation/load: unverified" in result.message
    assert "no automatic hook enforcement" in result.message
    chatgpt = next(item for item in result.integrations if item["ide"] == "chatgpt")
    assert chatgpt["status"] == CheckStatus.PASS.value
    assert chatgpt["verification"]["mcp_registration"] == "local-plugin"

    report = DoctorReport(checks=[result])
    assert "MCP advisor plugin configuration: healthy" in format_human(report)
    structured = json.loads(format_json(report))["checks"][0]["integrations"]
    structured_chatgpt = next(item for item in structured if item["ide"] == "chatgpt")
    assert "installation/load: unverified" in structured_chatgpt["message"]


@pytest.mark.parametrize(
    ("no_mcp", "expected_action"),
    [(None, "configure"), (True, "remove")],
)
def test_chatgpt_setup_confirmation_describes_plugin_not_hooks(
    tmp_path, capsys, no_mcp, expected_action
):
    """
    USER EXPERIENCE: Regular ChatGPT setup -> describe the advisory plugin only.

    Scenario:
    1. The user explicitly selects regular ChatGPT desktop setup or `--no-mcp`.
    2. The CLI asks for confirmation before changing the local plugin source.

    Expected User Experience:
    - Setup identifies the MCP advisor plugin and its source directory.
    - Setup never says that ChatGPT hooks will be installed or configured.
    - The install and removal choices are explicit and distinct.
    """
    setup = IDESetup()
    plugin_dir = tmp_path / ".agents" / "plugins" / "ai-guardian-chatgpt"
    with (
        patch("ai_guardian.setup.IDESetup", return_value=setup),
        patch.object(setup, "get_config_path", return_value=str(plugin_dir)),
        patch.object(setup, "_is_setup_already_configured", return_value=False),
        patch.object(
            setup,
            "setup_ide_hooks",
            return_value=(True, "ChatGPT desktop does not support hooks."),
        ),
        patch("ai_guardian.setup._handle_mcp_setup", return_value=True),
        patch("ai_guardian.setup._notify_daemon_reload"),
        patch("builtins.input", return_value="yes"),
    ):
        assert setup_hooks(ide_type="chatgpt", no_mcp=no_mcp, interactive=True) is True

    output = capsys.readouterr().out
    assert (
        f"This will {expected_action} the AI Guardian ChatGPT MCP advisor plugin."
        in output
    )
    assert f"Plugin source: {plugin_dir}" in output
    assert "configure ai-guardian hooks for ChatGPT" not in output
    assert "Config file:" not in output


def test_chatgpt_mcp_skill_does_not_claim_automatic_hook_enforcement():
    """
    USER EXPERIENCE: ChatGPT MCP skill -> state the advisory-only boundary.

    The same bundled MCP instructions reach clients without hook support, so
    they must not tell regular ChatGPT users that hooks enforce skipped checks.
    """
    skill_path = (
        Path(__file__).resolve().parents[2]
        / "src"
        / "ai_guardian"
        / "skills"
        / "ai-guardian-security"
        / "SKILL.md"
    )
    skill = skill_path.read_text(encoding="utf-8")

    assert "Regular ChatGPT desktop mode has no AI Guardian hooks" in skill
    assert (
        "does not automatically monitor or block prompts, tool calls, or results"
        in skill
    )
    assert (
        "do not treat it as approval or assume another enforcement layer exists"
        in skill
    )
    assert "Hooks always enforce regardless of level" not in skill


def test_doctor_shows_detected_cli_version_in_all_health_views(tmp_path):
    """
    USER EXPERIENCE: OpenCode V2 -> doctor reports its version and load status.

    The Console renders the same structured integration message returned by the
    local health endpoint, so the detected CLI version remains separate from
    unverified runtime activation.
    """
    plugin_dir = tmp_path / "opencode" / "plugins"
    plugin_dir.mkdir(parents=True)
    verification = {"mcp_status": "healthy"}

    with (
        patch(
            "ai_guardian.setup.IDESetup.list_detected_ides",
            return_value=["opencode"],
        ),
        patch(
            "ai_guardian.setup.IDESetup.get_config_path",
            return_value=str(plugin_dir),
        ),
        patch(
            "ai_guardian.setup.IDESetup.check_hooks_for_ide",
            return_value=(
                True,
                "OpenCode: plugin files configured; runtime load not verified",
            ),
        ),
        patch("ai_guardian.setup.mcp.verify_mcp_config", return_value=verification),
        patch.object(
            Doctor,
            "_detect_cli_runtime",
            return_value={
                "executable": "opencode",
                "version": "2.0.22",
                "generation": "v2",
            },
        ),
    ):
        result = Doctor().check_hooks()

    assert result.status == CheckStatus.PASS
    assert "CLI: opencode 2.0.22 (v2)" in result.message
    assert "runtime load not verified" in result.message
    opencode = next(item for item in result.integrations if item["ide"] == "opencode")
    assert opencode["runtime_activation"]["status"] == "unverified"
    assert "version checks are not proof" in opencode["runtime_activation"]["reason"]
    assert opencode["cli"] == {
        "executable": "opencode",
        "version": "2.0.22",
        "generation": "v2",
    }

    report = DoctorReport(checks=[result])
    assert "CLI: opencode 2.0.22 (v2)" in format_human(report)
    assert "runtime load not verified" in format_human(report)
    assert "Runtime activation: Unverified" in format_human(report)
    structured = json.loads(format_json(report))["checks"][0]["integrations"]
    structured_opencode = next(item for item in structured if item["ide"] == "opencode")
    assert structured_opencode["cli"]["version"] == "2.0.22"
    assert "runtime load not verified" in structured_opencode["message"]
    assert structured_opencode["runtime_activation"]["status"] == "unverified"


def test_doctor_kilo_row_explains_plugin_artifact_and_runtime_limits(tmp_path):
    """
    USER EXPERIENCE: Kilo health row -> distinguish the plugin from MCP/config.

    Scenario:
    1. Doctor verifies one Kilo plugin artifact and the separate MCP entry.
    2. The user reads the integration summary with the Kilo CLI version.

    Expected User Experience:
    - The 1/1 count identifies a plugin artifact, not callback coverage.
    - The plugin directory and separate MCP config path are shown.
    - Native synthetic prompt-to-refusal replacement and Bash post-tool redaction have been manually confirmed.
    - Pre-tool enforcement, post-tool fixed-refusal delivery, and broader results remain unverified.
    - Runtime activation is shown as a separate UNVERIFIED status; healthy configuration remains PASS.
    - A CLI version newer than the validation baseline gets an explicit revalidation note.
    """
    plugin_dir = tmp_path / "kilo" / "plugin"
    plugin_dir.mkdir(parents=True)
    mcp_config = tmp_path / "kilo" / "kilo.json"
    verification = {
        "healthy": True,
        "hooks_healthy": True,
        "events": {"plugin": "healthy"},
        "obsolete": [],
        "diagnostics": [],
        "scope": "auto",
        "config_path": str(plugin_dir),
        "mcp_status": "healthy",
        "mcp_installed": True,
        "mcp_config_path": str(mcp_config),
        "plugin_runtime_status": "unverified",
    }

    with (
        patch(
            "ai_guardian.setup.IDESetup.list_detected_ides",
            return_value=["kilo"],
        ),
        patch(
            "ai_guardian.setup.IDESetup.get_config_path",
            return_value=str(plugin_dir),
        ),
        patch(
            "ai_guardian.setup.IDESetup.verify_ide_setup",
            return_value=verification,
        ),
        patch.object(
            Doctor,
            "_detect_cli_runtime",
            return_value={"executable": "kilo", "version": "7.8.32"},
        ),
    ):
        result = Doctor().check_hooks()

    assert result.status == CheckStatus.PASS
    message = result.message
    assert "1/1 plugin artifacts configured (not callback coverage)" in message
    assert f"plugin directory (user scope): {plugin_dir}" in message
    assert "hook entries are not stored in JSON/JSONC config" in message
    assert f"MCP: healthy; separate mcp entry in {mcp_config}" in message
    assert "chat.message (prompt scanning)" in message
    assert "tool.execute.before" in message
    assert "tool.execute.after" in message
    assert "complete callback coverage not verified" in message
    assert "plugin runtime activation remains unverified" not in message
    assert (
        "Kilo 7.8.27 native synthetic prompt-to-refusal replacement and Bash "
        "post-tool redaction manually confirmed; pre-tool enforcement, "
        "post-tool fixed-refusal delivery and broader results remain unverified"
        in message
    )
    assert "CLI: kilo 7.8.32" in message
    assert (
        "revalidate callback behavior: installed Kilo CLI 7.8.32 differs from "
        "the validated version 7.8.27"
    ) in message

    report = DoctorReport(checks=[result])
    human = format_human(report)
    assert "1/1 plugin artifacts configured (not callback coverage)" in human
    assert str(plugin_dir) in human
    assert (
        "Kilo 7.8.27 native synthetic prompt-to-refusal replacement and Bash "
        "post-tool redaction manually confirmed; pre-tool enforcement, "
        "post-tool fixed-refusal delivery and broader results remain unverified"
        in human
    )
    structured = json.loads(format_json(report))["checks"][0]["integrations"]
    kilo = next(item for item in structured if item["ide"] == "kilo")
    assert kilo["message"] in message
    assert kilo["runtime_activation"]["status"] == "unverified"
    assert (
        "cannot observe Kilo loading the plugin" in kilo["runtime_activation"]["reason"]
    )
    assert "Runtime activation: Unverified" in human


@pytest.mark.parametrize(
    ("version", "expected_advisory"),
    [
        ("0.67.0", True),
        ("1.0.0", False),
        (None, False),
        ("unparseable", False),
    ],
)
def test_doctor_surfaces_pre_1_0_advisory_without_changing_hook_health(
    tmp_path, version, expected_advisory
):
    config_path = tmp_path / "gemini" / "settings.json"
    config_path.parent.mkdir()
    config_path.write_text("{}", encoding="utf-8")

    with (
        patch(
            "ai_guardian.setup.IDESetup.list_detected_ides",
            return_value=["gemini"],
        ),
        patch(
            "ai_guardian.setup.IDESetup.get_config_path",
            return_value=str(config_path),
        ),
        patch(
            "ai_guardian.setup.IDESetup.check_hooks_for_ide",
            return_value=(True, "Google Gemini CLI: configured"),
        ),
        patch.object(
            Doctor,
            "_detect_cli_runtime",
            return_value={"executable": "gemini", "version": version},
        ),
    ):
        result = Doctor().check_hooks()

    gemini = next(item for item in result.integrations if item["ide"] == "gemini")
    report = DoctorReport(checks=[result])
    human = format_human(report)
    structured = json.loads(format_json(report))["checks"][0]["integrations"]
    structured_gemini = next(item for item in structured if item["ide"] == "gemini")

    assert result.status == CheckStatus.PASS
    assert gemini["status"] == CheckStatus.PASS.value
    assert report.exit_code == 0
    if expected_advisory:
        assert "pre-1.0.0" in gemini["message"]
        assert gemini["cli"]["stability"] == "pre-1.0"
        assert "upstream interface may change" in human
        assert "integration coverage, not upstream CLI stability" in human
        assert structured_gemini["cli"]["advisory"] in structured_gemini["message"]
        assert structured_gemini["cli"]["version"] == version
    else:
        assert "pre-1.0" not in gemini["message"]
        assert "stability" not in gemini["cli"]
        assert "pre-1.0" not in human
        assert "advisory" not in structured_gemini["cli"]


@pytest.mark.parametrize(
    "mcp_config, expected_layout",
    [
        (
            {
                "servers": {
                    "ai-guardian": {
                        "type": "local",
                        "command": ["/usr/bin/ai-guardian", "mcp-server"],
                    },
                    "other": {"type": "local", "command": ["other-mcp"]},
                }
            },
            "native-v2",
        ),
        (
            {
                "ai-guardian": {
                    "type": "local",
                    "command": ["/usr/bin/ai-guardian", "mcp-server"],
                    "enabled": True,
                }
            },
            "legacy-v1",
        ),
    ],
    ids=["native-v2", "supported-v1-compatibility"],
)
def test_doctor_recognizes_v2_opencode_mcp_registration(
    tmp_path, monkeypatch, mcp_config, expected_layout
):
    """
    USER EXPERIENCE: OpenCode V2 MCP registration -> Doctor reports healthy.

    V2's native server lives under ``mcp.servers``; a supported V1 flat entry
    remains compatible. Doctor must recognize both without reporting a
    successful setup as missing MCP.
    """
    config_dir = tmp_path / "relocated-opencode"
    config_dir.mkdir()
    config_path = config_dir / "opencode.jsonc"
    config_path.write_text(
        "// Isolated V2 profile\n" + json.dumps({"mcp": mcp_config}),
        encoding="utf-8",
    )
    monkeypatch.setenv("OPENCODE_CONFIG_DIR", str(config_dir))
    monkeypatch.delenv("OPENCODE_CONFIG", raising=False)
    monkeypatch.setattr(
        "ai_guardian.ide_paths._opencode_system_config_directories", lambda: []
    )
    monkeypatch.setattr(
        "ai_guardian.ide_paths._opencode_managed_preference_files", lambda: []
    )

    with (
        patch(
            "ai_guardian.setup.IDESetup.list_detected_ides",
            return_value=["opencode"],
        ),
        patch(
            "ai_guardian.setup.IDESetup.get_config_path",
            return_value=str(config_dir / "plugins"),
        ),
        patch(
            "ai_guardian.setup.IDESetup.check_hooks_for_ide",
            return_value=(True, "OpenCode: plugin files configured"),
        ),
        patch(
            "ai_guardian.setup.mcp.detect_opencode_runtime",
            return_value={"version": "2.0.22", "generation": "v2"},
        ),
        patch.object(
            Doctor,
            "_detect_cli_runtime",
            return_value={
                "executable": "opencode",
                "version": "2.0.22",
                "generation": "v2",
            },
        ),
    ):
        result = Doctor().check_hooks()

    assert result.status == CheckStatus.PASS
    assert "OpenCode: plugin files configured; MCP: healthy" in result.message
    assert "scope: user; source: OPENCODE_CONFIG_DIR" in result.message
    opencode = next(item for item in result.integrations if item["ide"] == "opencode")
    assert opencode["verification"]["mcp_status"] == "healthy"
    assert opencode["verification"]["mcp_config_path"] == str(config_path)
    assert opencode["verification"]["mcp_config_scope"] == "user"
    assert opencode["verification"]["mcp_config_source"] == "OPENCODE_CONFIG_DIR"
    assert opencode["verification"]["effective_mcp_scope"] == "user"
    assert opencode["verification"]["mcp_registration_layout"] == expected_layout


def test_console_health_uses_the_running_local_daemon_runtime():
    """
    USER EXPERIENCE: Tray Console -> health reflects the selected daemon.

    A Web Console process can outlive a tray restart and retain an older PATH.
    Local health must therefore come from the running daemon whenever its REST
    endpoint is available, rather than from the Console process itself.
    """
    report = {
        "checks": [
            {
                "name": "hooks",
                "integrations": [
                    {
                        "ide": "opencode",
                        "message": "CLI: opencode 2.0.22 (v2)",
                    }
                ],
            }
        ],
        "version": "1.20.0-dev",
    }
    target = DaemonTarget(name="local", runtime="local", port=63152)

    with patch.object(MultiDaemonClient, "_rest_request", return_value=report):
        result = MultiDaemonClient().get_health_check(target)

    assert result["checks"][0]["integrations"][0]["message"] == (
        "CLI: opencode 2.0.22 (v2)"
    )


def test_local_daemon_prompts_for_installed_unconfigured_ide():
    """
    USER EXPERIENCE: Installed local IDE without hooks -> offer setup choices.

    Scenario:
    1. User runs a local AI Guardian daemon.
    2. AI Guardian finds an IDE configuration directory without configured hooks.
    3. Tray health monitoring checks setup status.

    Expected User Experience:
    - User sees "Set Up AI Guardian".
    - User can choose "Set Up Now", choose "Later" and then select 1h, 6h,
      1d, or 1w, or choose "Don't Ask Again".
    - Remote-only daemon targets do not show this prompt.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)

    with (
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["cursor"]),
        patch.object(
            monitor,
            "_verify_ide_setup",
            return_value={
                "healthy": False,
                "events": {
                    "beforeSubmitPrompt": "missing",
                    "beforeReadFile": "missing",
                    "beforeShellExecution": "missing",
                    "preToolUse": "missing",
                    "afterShellExecution": "missing",
                    "postToolUse": "missing",
                },
                "obsolete": [],
            },
        ),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    dialog.assert_called_once_with(
        title="Set Up AI Guardian",
        message=(
            "Cursor IDE/CLI is installed but is not protected by AI Guardian.\n\n"
            "Current hook status: beforeSubmitPrompt (missing), "
            "beforeReadFile (missing), beforeShellExecution (missing), "
            "preToolUse (missing), afterShellExecution (missing), "
            "postToolUse (missing)\n\n"
            "Set up its security hooks now?"
        ),
        action_label="Set Up Now",
        dismiss_label="Don't Ask Again",
        snooze_options=("1h", "6h", "1d", "1w"),
        two_step_snooze=True,
    )


def test_tray_suggests_upgrade_for_stale_generated_integration():
    """
    USER EXPERIENCE: Generated plugin revision is stale -> offer upgrade.

    The tray must distinguish an outdated generated artifact from a first-time
    setup and force regeneration when the user accepts the upgrade.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": False,
        "upgrade_required": True,
        "events": {"plugin": "healthy"},
        "obsolete": [],
        "diagnostics": ["generated plugin or hook is out of date; upgrade required"],
    }

    with (
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["opencode"]),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch.object(monitor, "_refresh_ide_setup_state"),
        patch.object(monitor, "_notify_ide_setup_result"),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
        patch("ai_guardian.setup.setup_hooks", return_value=True) as setup_hooks,
    ):
        dialog.return_value.show.return_value = "action"
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification(manual=True)

    assert dialog.call_args.kwargs["action_label"] == "Upgrade Now"
    assert "outdated AI Guardian plugin or hook" in dialog.call_args.kwargs["message"]
    setup_hooks.assert_called_once_with(
        ide_type="opencode", interactive=False, force=True
    )


def test_setup_modal_shows_cli_config_parse_error():
    """
    USER EXPERIENCE: Invalid CLI config -> setup modal shows the real error.

    Scenario:
    1. The tray finds an installed CLI whose host configuration is malformed.
    2. Verification records the parser diagnostic instead of treating the file
       as an empty configuration.
    3. The tray asks whether to install AI Guardian hooks.

    Expected User Experience:
    - The setup modal includes the affected file and the parse error.
    - The user can fix the CLI configuration before rerunning setup.
    """
    config_path = "/tmp/cli/settings.json"
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": False,
        "events": {"userPromptSubmitted": "missing"},
        "obsolete": [],
        "diagnostics": [f"Invalid JSON in {config_path}: unterminated object"],
    }

    with (
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["copilot"]),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    message = dialog.call_args.kwargs["message"]
    assert "Current hook status:" in message
    assert "Invalid JSON" in message
    assert config_path in message


def test_tray_setup_result_shows_backup_failure_path_and_reason():
    """
    USER EXPERIENCE: Existing host config cannot be backed up -> no write.

    Scenario:
    1. The tray offers setup for an installed integration.
    2. The shared setup flow reports that its existing host configuration could
       not be backed up.
    3. The tray performs its normal post-setup health verification.

    Expected User Experience:
    - The tray result includes the affected configuration path.
    - The tray result explains that setup stopped before modifying the file.
    """
    config_path = "/tmp/cli/settings.json"
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": False,
        "events": {"userPromptSubmitted": "missing"},
        "obsolete": [],
    }

    def failed_setup(**_kwargs):
        print(
            "Setup stopped before modifying "
            f"{config_path}: Unable to create backup for {config_path}: denied"
        )
        return False

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["copilot"]),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.setup.setup_hooks", side_effect=failed_setup),
        patch.object(monitor, "_notify_ide_setup_result") as notify_result,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        dialog.return_value.show.return_value = "action"
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    results = notify_result.call_args.args[0]
    diagnostics = results[0]["verification"]["diagnostics"]
    assert config_path in diagnostics[0]
    assert "stopped before modifying" in diagnostics[0]


def test_cli_setup_prompts_for_only_unconfigured_integrations():
    """
    USER EXPERIENCE: Plain CLI setup -> choose among pending integrations.

    Scenario:
    1. The user runs ``ai-guardian setup`` without ``--ide``.
    2. Two supported local integrations are installed, but only one lacks
       healthy AI Guardian hooks.
    3. The CLI checks integrity before writing and offers the pending target.

    Expected User Experience:
    - Healthy integrations are not rewritten.
    - The pending integration is configured after confirmation.
    - The command does not require repeated ``--ide`` invocations.
    """
    with (
        patch("ai_guardian.setup.IDESetup") as setup_class,
        patch("ai_guardian.setup._handle_mcp_setup"),
        patch("ai_guardian.setup._notify_daemon_reload"),
        patch("builtins.input", return_value="y") as prompt,
    ):
        setup = setup_class.return_value
        setup.list_installed_ides.return_value = ["claude", "cursor"]
        setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code"},
            "cursor": {"name": "Cursor IDE/CLI"},
        }
        setup.check_hooks_for_ide.side_effect = [
            (True, "Claude Code: configured"),
            (False, "Cursor IDE/CLI: not configured"),
        ]
        setup.get_config_path.return_value = "/tmp/cursor/hooks.json"
        setup.setup_ide_hooks.return_value = (True, "configured")

        assert setup_hooks(interactive=True) is True

    setup.setup_ide_hooks.assert_called_once_with("cursor", dry_run=False, force=False)
    prompt.assert_any_call("\nContinue? [y/N]: ")


def test_cli_targeted_setup_confirms_before_overwriting_existing_hooks(capsys):
    """
    USER EXPERIENCE: Targeted setup for a configured integration -> force prompt.

    Scenario:
    1. The user selects an integration from the tray's Manual setup menu, which
       launches ``ai-guardian setup --ide cursor``.
    2. AI Guardian detects that its hooks are already configured.
    3. The user confirms the contextual overwrite prompt.

    Expected User Experience:
    - The generic first-time setup confirmation is replaced with an overwrite
      question whose default is No.
    - Confirming runs the existing forced setup path.
    - The configuration path is shown before the user approves the overwrite.
    """
    config_path = "/tmp/cursor/settings.json"
    with (
        patch("ai_guardian.setup.IDESetup") as setup_class,
        patch("ai_guardian.setup._handle_mcp_setup"),
        patch("ai_guardian.setup._notify_daemon_reload"),
        patch("builtins.input", return_value="yes") as prompt,
    ):
        setup = setup_class.return_value
        setup.IDE_CONFIGS = {"cursor": {"name": "Cursor IDE/CLI"}}
        setup.get_config_path.return_value = config_path
        setup._is_setup_already_configured.return_value = True
        setup.setup_ide_hooks.return_value = (True, "configured")

        assert setup_hooks(ide_type="cursor", interactive=True) is True

    prompt.assert_called_once_with(
        "\nForce setup and overwrite the existing configuration? [y/N]: "
    )
    setup.setup_ide_hooks.assert_called_once_with("cursor", dry_run=False, force=True)
    output = capsys.readouterr().out
    assert "AI Guardian hooks are already configured for Cursor IDE/CLI." in output
    assert f"Config file: {config_path}" in output
    assert "This will configure ai-guardian hooks" not in output


def test_cli_targeted_setup_default_no_preserves_existing_hooks(capsys):
    """
    USER EXPERIENCE: Existing setup -> Enter keeps the current configuration.

    Expected User Experience:
    - Pressing Enter uses the safe No default.
    - Setup reports that it was skipped and does not call the installer.
    """
    with (
        patch("ai_guardian.setup.IDESetup") as setup_class,
        patch("builtins.input", return_value="") as prompt,
    ):
        setup = setup_class.return_value
        setup.IDE_CONFIGS = {"cursor": {"name": "Cursor IDE/CLI"}}
        setup.get_config_path.return_value = "/tmp/cursor/settings.json"
        setup._is_setup_already_configured.return_value = True

        assert setup_hooks(ide_type="cursor", interactive=True) is False

    prompt.assert_called_once_with(
        "\nForce setup and overwrite the existing configuration? [y/N]: "
    )
    setup.setup_ide_hooks.assert_not_called()
    output = capsys.readouterr().out
    assert "Setup skipped; existing configuration was not changed." in output


def test_cli_setup_yes_configures_all_pending_integrations():
    """
    USER EXPERIENCE: ``setup --yes`` -> configure every pending integration.

    Machine-oriented and explicitly non-interactive invocations must not stop
    merely because more than one installed integration needs setup.
    """
    with (
        patch("ai_guardian.setup.IDESetup") as setup_class,
        patch("ai_guardian.setup._handle_mcp_setup"),
        patch("ai_guardian.setup._notify_daemon_reload"),
    ):
        setup = setup_class.return_value
        setup.list_installed_ides.return_value = ["claude", "cursor"]
        setup.IDE_CONFIGS = {
            "claude": {"name": "Claude Code"},
            "cursor": {"name": "Cursor IDE/CLI"},
        }
        setup.check_hooks_for_ide.return_value = (False, "needs setup")
        setup.setup_ide_hooks.return_value = (True, "configured")

        assert setup_hooks(interactive=False) is True

    assert [call.args[0] for call in setup.setup_ide_hooks.call_args_list] == [
        "claude",
        "cursor",
    ]


def test_noninteractive_setup_shows_pre_1_0_cli_warning(capsys):
    with (
        patch(
            "ai_guardian.setup._discover_unconfigured_ides",
            return_value=(["gemini"], ["gemini"]),
        ),
        patch.object(
            IDESetup,
            "_setup_ide_hooks",
            return_value=(True, "Hooks configured"),
        ),
        patch(
            "ai_guardian.setup.hooks.detect_cli_runtime",
            return_value={"executable": "gemini", "version": "0.67.0"},
        ),
        patch("ai_guardian.setup._handle_mcp_setup"),
        patch("ai_guardian.setup._notify_daemon_reload"),
    ):
        assert setup_hooks(interactive=False) is True

    output = capsys.readouterr().out
    assert "WARNING: Google Gemini CLI version 0.67.0 is pre-1.0.0" in output
    assert "integration coverage, not upstream CLI stability" in output


def test_json_setup_exposes_pre_1_0_cli_warning_as_advisory(tmp_path, capsys):
    config_path = tmp_path / "gemini" / "settings.json"
    with (
        patch.object(IDESetup, "get_config_path", return_value=str(config_path)),
        patch.object(
            IDESetup,
            "_setup_ide_hooks",
            return_value=(True, "Hooks configured"),
        ),
        patch(
            "ai_guardian.setup.hooks.detect_cli_runtime",
            return_value={"executable": "gemini", "version": "0.67.0"},
        ),
        patch("ai_guardian.setup._handle_mcp_setup"),
        patch(
            "ai_guardian.setup.get_mcp_config_path",
            return_value=tmp_path / "mcp.json",
        ),
    ):
        assert setup_hooks(ide_type="gemini", json_output=True) is True

    result = json.loads(capsys.readouterr().out)
    assert result["success"] is True
    assert result["warnings"] == [
        {
            "code": "pre_1_0_cli",
            "ide": "gemini",
            "executable": "gemini",
            "version": "0.67.0",
            "message": (
                "Google Gemini CLI version 0.67.0 is pre-1.0.0. Its upstream "
                "interface may change; AI Guardian's support status describes "
                "integration coverage, not upstream CLI stability."
            ),
        }
    ]


def test_cursor_cloud_setup_requires_explicit_project_selection():
    """
    USER EXPERIENCE: Cursor Cloud setup -> choose a project before writing files.

    Scenario:
    1. User opens the tray's Manual setup (specific IDE) submenu.
    2. User selects Cursor Cloud (project setup)....
    3. The tray opens a directory picker and launches project-scoped setup only
       after a directory is selected.

    Expected User Experience:
    - Local Cursor IDE/CLI setup remains user-scoped by default.
    - The cloud flow passes the selected directory to ``--project``.
    - Cancelling the picker would launch nothing.
    """
    tray = SimpleNamespace(
        _targets=[SimpleNamespace(working_dir="/tmp/current-project")]
    )
    builder = TrayMenuBuilder(tray)

    with (
        patch(
            "ai_guardian.daemon.working_dir.choose_directory",
            return_value="/tmp/cloud-project",
        ) as choose,
        patch("ai_guardian.tray.menu_builder.tray_menu.launch_ide_setup") as launch,
    ):
        builder._pick_cursor_cloud_project("/tmp/current-project")

    choose.assert_called_once_with(
        "/tmp/current-project", title="Choose Cursor Cloud project directory"
    )
    launch.assert_called_once_with(
        "cursor", scope="project", project_dir="/tmp/cloud-project"
    )


def test_setup_submenu_distinguishes_configuration_and_runtime_activation_status():
    """
    USER EXPERIENCE: Setup submenu -> see CLI availability and AI Guardian
    health independently without delaying menu opening.

    Scenario:
    1. The tray has a cached health snapshot from its background check.
    2. The user opens IDE/CLI Setup while some integrations are healthy,
       incomplete, not detected, or have an unavailable check.
    3. A missing CLI disables only that CLI integration's setup entry.

    Expected User Experience:
    - CLI availability, configuration health, and runtime activation use separate indicators.
    - A configured indicator means required hooks and applicable MCP are healthy.
    - Only detected installations have enabled setup entries; a leading install
      checkmark is not used.
    - Configured entries add (Cfg ✓) only after verified hook/MCP health.
    - Detected CLI integrations add (Act ?) when runtime activation is not observed.
    - Undetected or unknown installations are disabled; the legend explains why.
    - Opening the submenu checks CLI availability against the current PATH but
      does not run hook/MCP verification or IDE discovery.
    - OpenCode and Pi stay enabled when their installation is detected from
      IDE/config evidence even if the tray's PATH lacks their executable.
    """
    health = SimpleNamespace(
        _ide_setup_snapshot={
            "tray_status": {
                "claude": {"cli": "installed", "setup": "configured"},
                "codex": {"cli": "installed", "setup": "needs_setup"},
                "gemini": {"cli": "not_installed", "setup": "not_detected"},
                "opencode": {
                    "cli": "not_installed",
                    "ide_detected": True,
                    "setup": "needs_setup",
                },
                "pi": {
                    "cli": "not_installed",
                    "ide_detected": True,
                    "setup": "needs_setup",
                },
                "cursor": {
                    "cli": "not_applicable",
                    "ide_detected": True,
                    "setup": "unknown",
                },
                "copilot": {"cli": "unknown", "setup": "unknown"},
                "cline": {
                    "cli": "not_applicable",
                    "ide_detected": False,
                    "setup": "not_detected",
                },
                "kilo": {
                    "cli": "installed",
                    "ide_detected": True,
                    "setup": "configured",
                    "runtime_activation": {"status": "verified"},
                },
            }
        },
        _on_check_ide_setup=lambda *_: None,
        _refresh_ide_setup_state=MagicMock(
            side_effect=AssertionError("opening the menu must not run checks")
        ),
    )
    builder = TrayMenuBuilder(SimpleNamespace(_health=health, _targets=[]))

    with (
        patch("ai_guardian.tray.app.pystray", create=True) as pystray,
        patch("ai_guardian.tray.menu_builder.pystray", new=pystray),
        patch("ai_guardian.tray.plugin_runner.pystray", new=pystray),
        patch("ai_guardian.tray.menu_builder.shutil.which", return_value=None),
    ):
        pystray.MenuItem = MagicMock()
        pystray.Menu = MagicMock()
        pystray.Menu.SEPARATOR = MagicMock()
        builder._build_ide_setup_menu_items()
        calls = pystray.MenuItem.call_args_list

    dynamic_rows = {
        call.args[0](None): call for call in calls if callable(call.args[0])
    }
    assert "  Claude Code (Cfg ✓) (Act ?)" in dynamic_rows
    assert "  OpenAI Codex (CLI + Desktop) (Act ?)" in dynamic_rows
    assert "  Google Gemini CLI" in dynamic_rows
    assert "  OpenCode (Act ?)" in dynamic_rows
    assert "  Pi (Act ?)" in dynamic_rows
    assert "  Kilo Code (Cfg ✓) (Act ✓)" in dynamic_rows
    assert "  Cursor IDE/CLI (Cfg ?)" in dynamic_rows
    assert "  GitHub Copilot (Cfg ?)" in dynamic_rows
    assert "  Cline" in dynamic_rows
    assert all(callable(call.args[1]) for call in dynamic_rows.values())
    with patch(
        "ai_guardian.tray.menu_builder.shutil.which",
        side_effect=lambda executable: (
            f"/usr/bin/{executable}" if executable in {"claude", "codex"} else None
        ),
    ):
        assert dynamic_rows["  Google Gemini CLI"].kwargs["enabled"](None) is False
        assert (
            dynamic_rows["  Claude Code (Cfg ✓) (Act ?)"].kwargs["enabled"](None)
            is True
        )
        assert dynamic_rows["  OpenCode (Act ?)"].kwargs["enabled"](None) is True
        assert dynamic_rows["  Pi (Act ?)"].kwargs["enabled"](None) is True
        assert dynamic_rows["  Cursor IDE/CLI (Cfg ?)"].kwargs["enabled"](None) is True
        assert dynamic_rows["  GitHub Copilot (Cfg ?)"].kwargs["enabled"](None) is False
        assert dynamic_rows["  Cline"].kwargs["enabled"](None) is False

    labels = [call.args[0] for call in calls if not callable(call.args[0])]
    assert "Status legend" in labels
    assert (
        "Enabled = installation detected · disabled = not detected or check unavailable"
        in labels
    )
    assert (
        "(Cfg ✓) = hooks/MCP healthy · (Cfg ?) = check failed · no Cfg = not verified healthy"
        in labels
    )
    assert (
        "(Act ✓) = activation observed · (Act ?) = unverified/unknown · (Act !) = activation failed"
        in labels
    )
    assert (
        "Act ? is not a configuration fault; CLI version/config is not activation proof"
        in labels
    )
    assert "Check hooks/MCP installation..." in labels

    # Replacing the cache updates the already-built item's next rendered label.
    claude_label = next(
        call.args[0]
        for call in calls
        if callable(call.args[0]) and call.args[0](None).startswith("  Claude Code")
    )
    health._ide_setup_snapshot = {
        "tray_status": {"claude": {"cli": "installed", "setup": "needs_setup"}}
    }
    assert claude_label(None) == "  Claude Code (Act ?)"
    health._refresh_ide_setup_state.assert_not_called()


def test_proactive_prompts_console_shows_configuration_and_runtime_separately():
    """USER EXPERIENCE: Console distinguishes setup health from live activation."""
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.web.pages.proactive_prompts import _current_ide_status_rows

    reason = (
        "AI Guardian has no runtime signal confirming a live hook invocation "
        "or plugin load. Unverified is not a configuration fault, and CLI version "
        "checks are not proof."
    )
    rows = _current_ide_status_rows(
        {
            "integrations": {
                "claude": {"name": "Claude Code", "healthy": True, "events": {}}
            },
            "tray_status": {
                "claude": {
                    "cli": "installed",
                    "ide_detected": True,
                    "setup": "configured",
                    "runtime_activation": {
                        "status": "unverified",
                        "reason": reason,
                    },
                }
            },
        }
    )

    claude = next(row for row in rows if row["ide"] == "claude")
    assert claude["configuration_status"] == "Configured"
    assert claude["runtime_activation"] == "Unverified"
    assert reason in claude["details"]


def test_remote_only_tray_refreshes_local_setup_status_without_auto_prompting():
    """
    USER EXPERIENCE: Remote-only tray -> refresh workstation setup indicators
    without showing automatic local setup prompts.

    Scenario:
    1. The tray controls a container daemon but no local daemon.
    2. Its background health worker refreshes IDE/CLI status for the workstation.
    3. Automatic setup prompts remain restricted to local-daemon trays.

    Expected User Experience:
    - The global IDE/CLI Setup submenu can show current local status.
    - Refresh runs in the existing background check, not while opening the menu.
    - No automatic setup prompt is opened for a remote-only tray.
    """
    tray = SimpleNamespace(
        _standalone=False,
        _targets=[SimpleNamespace(runtime="container")],
    )
    monitor = TrayHealthMonitor(tray)

    with (
        patch.object(monitor, "_refresh_ide_setup_state") as refresh,
        patch.object(
            monitor,
            "_get_installed_ides",
            side_effect=AssertionError("remote-only tray must not prompt"),
        ),
        patch.object(
            monitor,
            "_get_unconfigured_ides",
            side_effect=AssertionError("remote-only tray must not prompt"),
        ),
    ):
        monitor._check_ide_setup_notification()

    refresh.assert_called_once_with(include_excluded=False)


def test_first_run_setup_offers_profile_and_configures_before_hooks():
    """
    USER EXPERIENCE: First-run setup -> choose a profile before hook setup.

    Scenario:
    1. The local tray finds an installed IDE without healthy AI Guardian hooks.
    2. No global ``ai-guardian.json`` exists; project-local config is not used
       as first-run evidence.
    3. The user selects the strict built-in profile and confirms hook setup.

    Expected User Experience:
    - The setup prompt explains that @standard is recommended.
    - All built-in profiles and an explicit skip option are available.
    - The selected profile is created first, then the IDE hooks are installed.
    - The existing configuration is never overwritten by this flow.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    calls = []

    def create_config(**kwargs):
        calls.append(("config", kwargs))
        return True, "created"

    def setup_hooks(**kwargs):
        calls.append(("hooks", kwargs))
        return True

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_has_user_config", return_value=False),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["cursor"]),
        patch.object(
            monitor,
            "_verify_ide_setup",
            return_value={
                "healthy": True,
                "events": {"preToolUse": "healthy"},
                "obsolete": [],
            },
        ),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.setup.create_default_config", side_effect=create_config),
        patch("ai_guardian.setup.setup_hooks", side_effect=setup_hooks),
        patch("ai_guardian.tray.plugins.send_notification"),
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        dialog.return_value.show.return_value = {
            "result": "action",
            "profile": "@strict",
        }
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    prompt = dialog.call_args.kwargs
    assert "@standard is recommended" in prompt["message"]
    assert [choice["profile"] for choice in prompt["profile_choices"]] == [
        "@minimal",
        "@standard",
        "@strict",
        "@moderator",
    ]
    assert calls == [
        ("config", {"profile": "@strict", "force": False}),
        ("hooks", {"ide_type": "cursor", "interactive": False}),
    ]


def test_codex_hooks_healthy_but_global_mcp_missing_gets_targeted_prompt(tmp_path):
    """
    USER EXPERIENCE: Codex hooks healthy + MCP missing -> explain the gap.

    Scenario:
    1. The local tray finds OpenAI Codex (CLI + Desktop) with all AI Guardian hooks healthy.
    2. The global Codex MCP configuration does not contain AI Guardian.
    3. The tray asks whether to register the missing MCP server.

    Expected User Experience:
    - The prompt distinguishes missing MCP registration from missing hooks.
    - The user sees the effective Codex configuration path.
    - The action is labeled for MCP setup.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    mcp_path = tmp_path / "codex" / "config.toml"
    verification = {
        "healthy": False,
        "hooks_healthy": True,
        "mcp_installed": False,
        "mcp_status": "missing",
        "mcp_config_path": str(mcp_path),
        "events": {
            event: "healthy" for event in IDESetup().expected_hook_manifest("codex")
        },
        "obsolete": [],
    }

    with (
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["codex"]),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    dialog.assert_called_once_with(
        title="Set Up AI Guardian",
        message=(
            "OpenAI Codex (CLI + Desktop) hooks are configured, but the AI Guardian MCP server is "
            "missing.\n\n"
            f"{CODEX_COVERAGE_NOTE}\n\n"
            f"Codex MCP configuration: {mcp_path}\n\n"
            "Register the AI Guardian MCP server now?"
        ),
        action_label="Set Up MCP",
        dismiss_label="Don't Ask Again",
        snooze_options=("1h", "6h", "1d", "1w"),
        two_step_snooze=True,
    )


def test_opencode_plugins_healthy_but_mcp_missing_gets_targeted_prompt(tmp_path):
    """
    USER EXPERIENCE: OpenCode plugin configured + MCP missing -> explain only MCP.

    Scenario:
    1. OpenCode's AI Guardian plugin artifacts are configured.
    2. Runtime plugin loading remains unverified and the checked user config has
       no AI Guardian MCP registration.
    3. The tray offers MCP setup without claiming that hooks are absent.

    Expected User Experience:
    - The prompt distinguishes configured plugin files from unknown runtime load.
    - The checked MCP source/scope and config path are visible.
    - The action only offers MCP setup, without a security-profile selector.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    mcp_path = tmp_path / "opencode" / "opencode.jsonc"
    verification = {
        "ide": "opencode",
        "healthy": False,
        "hooks_healthy": True,
        "mcp_installed": False,
        "mcp_status": "missing",
        "mcp_config_scope": "user",
        "mcp_config_source": "OPENCODE_CONFIG",
        "mcp_config_path": str(mcp_path),
        "effective_mcp_scope": "not-found",
        "events": {"plugin": "healthy"},
        "obsolete": [],
    }

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["opencode"]),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    dialog.assert_called_once_with(
        title="Set Up AI Guardian",
        message=(
            "OpenCode plugin files are configured; runtime load is not verified.\n\n"
            f"AI Guardian MCP registration status: missing (scope: user; "
            f"source: OPENCODE_CONFIG; config: {mcp_path}).\n\n"
            "Register the AI Guardian MCP server now?"
        ),
        action_label="Set Up MCP",
        dismiss_label="Don't Ask Again",
        snooze_options=("1h", "6h", "1d", "1w"),
        two_step_snooze=True,
    )


def test_opencode_setup_action_repairs_missing_mcp_without_forcing_healthy_hooks(
    tmp_path,
):
    """USER EXPERIENCE: healthy plugin + missing MCP -> setup repairs MCP only.

    Scenario:
    1. Check hooks/MCP reports OpenCode's plugin healthy but registration missing.
    2. The user explicitly selects the tray's setup action.
    3. Non-interactive setup preserves the healthy plugin and registers MCP.
    4. Final health verification succeeds; repeating Check does not request repair.

    No blanket force or overwrite approval is inferred from MCP repair. Cancel
    still makes no changes. Manual verification uses an isolated OpenCode profile;
    configured files are not proof of activation in an already running host.
    """
    monitor = TrayHealthMonitor(SimpleNamespace(_standalone=True, _targets=[]))
    registered = False
    hooks = MagicMock()
    hooks.IDE_CONFIGS = {"opencode": {"name": "OpenCode"}}
    hooks.setup_ide_hooks.return_value = (False, "OpenCode hooks already configured")
    hooks.verify_hooks_for_ide.return_value = {"healthy": True}

    def verify(_ide):
        return {
            "healthy": registered,
            "hooks_healthy": True,
            "mcp_installed": registered,
            "events": {"plugin": "healthy"},
            "obsolete": [],
        }

    def register(*_args, **_kwargs):
        nonlocal registered
        registered = True

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(
            monitor,
            "_get_unconfigured_ides",
            side_effect=lambda **_kwargs: [] if registered else ["opencode"],
        ),
        patch.object(monitor, "_verify_ide_setup", side_effect=verify),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
        patch("ai_guardian.setup.IDESetup", return_value=hooks),
        patch("ai_guardian.setup._handle_mcp_setup", side_effect=register) as mcp,
        patch("ai_guardian.setup._notify_daemon_reload"),
        patch.object(monitor, "_notify_ide_setup_result") as notify,
    ):
        dialog.return_value.show.return_value = "action"
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()
        monitor._check_ide_setup_notification()
    assert registered is True
    hooks.setup_ide_hooks.assert_called_once_with(
        "opencode", dry_run=False, force=False
    )
    mcp.assert_called_once_with(hooks, "opencode", dry_run=False)
    assert notify.call_args.args[0][0]["success"] is True
    assert dialog.call_count == 1


def test_manual_health_check_works_without_daemon_for_multiple_ides():
    """
    USER EXPERIENCE: Manual health check -> inspect and optionally set up
    multiple IDEs without a daemon.

    Scenario:
    1. The tray has no local daemon target (for example, it is a standalone
       tray waiting for discovery).
    2. The user opens IDE/CLI Setup and chooses Check hooks/MCP installation.
    3. Claude Code and Cursor are installed but both need hooks.

    Expected User Experience:
    - The on-demand check is still available without a daemon.
    - One dialog lists each incomplete integration separately.
    - The user can choose targeted setup actions for each IDE.
    """
    tray = SimpleNamespace(_standalone=False, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": False,
        "events": {"PreToolUse": "missing"},
        "obsolete": [],
    }

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_get_installed_ides", return_value=["claude", "cursor"]),
        patch.object(
            monitor,
            "_get_unconfigured_ides",
            return_value=["claude", "cursor"],
        ),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        dialog.return_value.show.return_value = "dismiss"
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification(manual=True)

    dialog.assert_called_once_with(
        title="Set Up AI Guardian",
        message=(
            "These installed IDEs have incomplete AI Guardian hooks:\n"
            "• Claude Code: PreToolUse (missing)\n"
            "• Cursor IDE/CLI: PreToolUse (missing)\n\n"
            "Set up their security hooks now?"
        ),
        action_label="Submit",
        dismiss_label=None,
        snooze_options=("1h", "6h", "1d", "1w"),
        two_step_snooze=True,
        ide_choices=[
            {
                "ide": "claude",
                "name": "Claude Code",
                "detail": "PreToolUse (missing)",
            },
            {
                "ide": "cursor",
                "name": "Cursor IDE/CLI",
                "detail": "PreToolUse (missing)",
            },
        ],
    )


def test_manual_health_check_lists_codex_only_in_notification():
    """
    USER EXPERIENCE: Unconfigured Codex-only health check -> warn about Codex.

    Scenario:
    1. The tray discovers only OpenAI Codex (CLI + Desktop).
    2. The user selects Check hooks/MCP installation.
    3. Codex needs AI Guardian setup.

    Expected User Experience:
    - The warning explicitly names the Codex integration.
    - Healthy integrations do not make the warning longer.
    """
    tray = SimpleNamespace(_standalone=False, _targets=[])
    monitor = TrayHealthMonitor(tray)

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_get_installed_ides", return_value=["codex"]),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["codex"]),
        patch("ai_guardian.tray.plugins.send_notification") as notify,
    ):
        monitor._check_ide_setup_notification(manual=True)

    notify.assert_called_once_with(
        "AI Guardian warning",
        "IDE/CLI integrations need setup: OpenAI Codex (CLI + Desktop)",
    )


def test_manual_health_check_lists_mixed_claude_cursor_and_codex():
    """
    USER EXPERIENCE: Mixed manual health check -> warn only about pending setup.

    Scenario:
    1. Claude Code, Cursor, and OpenAI Codex are installed.
    2. Cursor needs setup while Claude Code and Codex are configured.
    3. The user runs the manual health check.

    Expected User Experience:
    - The warning names only the integration that needs setup.
    - Healthy integrations are omitted to keep the notification short.
    """
    tray = SimpleNamespace(_standalone=False, _targets=[])
    monitor = TrayHealthMonitor(tray)

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(
            monitor,
            "_get_installed_ides",
            return_value=["claude", "cursor", "codex"],
        ),
        patch.object(monitor, "_get_unconfigured_ides", return_value=["cursor"]),
        patch("ai_guardian.tray.plugins.send_notification") as notify,
    ):
        monitor._check_ide_setup_notification(manual=True)

    notify.assert_called_once_with(
        "AI Guardian warning",
        "IDE/CLI integrations need setup: Cursor IDE/CLI",
    )


def test_manual_health_check_falls_back_to_visible_dialog_when_notification_fails():
    """
    USER EXPERIENCE: macOS notification failure -> visible health result.

    Scenario:
    1. User selects Check hooks/MCP installation from the tray.
    2. Every installed integration is healthy.
    3. macOS notification delivery reports a failure.

    Expected User Experience:
    - The result is not silently discarded.
    - The tray presents the same health result in a modal dialog fallback.
    """
    tray = SimpleNamespace(_standalone=False, _targets=[])
    monitor = TrayHealthMonitor(tray)
    message = "All installed IDE/CLI integrations are configured."

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_get_installed_ides", return_value=["claude"]),
        patch.object(monitor, "_get_unconfigured_ides", return_value=[]),
        patch("ai_guardian.tray.plugins.send_notification", return_value=False),
        patch("ai_guardian.tray.plugins.show_dialog", return_value=True) as dialog,
    ):
        monitor._check_ide_setup_notification(manual=True)

    dialog.assert_called_once_with("AI Guardian", message)


def test_manual_health_check_does_not_open_popup_when_notification_succeeds():
    """
    USER EXPERIENCE: Successful macOS notification -> no duplicate modal.

    Scenario:
    1. User selects Check hooks/MCP installation from the tray.
    2. macOS accepts the osascript notification command.

    Expected User Experience:
    - The user sees the health result as a notification.
    - The tray does not open a duplicate modal confirmation.
    """
    tray = SimpleNamespace(_standalone=False, _targets=[])
    monitor = TrayHealthMonitor(tray)
    message = "All installed IDE/CLI integrations are configured."

    with (
        patch("platform.system", return_value="Darwin"),
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_get_installed_ides", return_value=["claude"]),
        patch.object(monitor, "_get_unconfigured_ides", return_value=[]),
        patch("ai_guardian.tray.plugins.send_notification", return_value=True),
        patch("ai_guardian.tray.plugins.show_dialog", return_value=True) as dialog,
    ):
        monitor._check_ide_setup_notification(manual=True)

    dialog.assert_not_called()


def test_linux_health_and_prompt_fallbacks_remain_visible_and_actionable():
    """
    USER EXPERIENCE: Linux UI transport failure -> visible/actionable fallback.

    Scenario:
    1. A graphical Linux tray health check cannot deliver its notification.
    2. The tray uses the native modal dialog for the health result.
    3. A setup prompt's native and Tkinter tiers are unavailable.
    4. The browser tier remains available and returns the setup action.

    Expected User Experience:
    - The health result is shown in a modal dialog instead of being lost.
    - The setup prompt reaches the browser fallback instead of dismissing
      without an actionable result.
    - No platform-specific Linux desktop is required by the fallback order.
    """
    tray = SimpleNamespace(_standalone=False, _targets=[])
    monitor = TrayHealthMonitor(tray)
    message = "All installed IDE/CLI integrations are configured."

    with (
        patch("platform.system", return_value="Linux"),
        patch.object(monitor, "_get_installed_ides", return_value=["claude"]),
        patch.object(monitor, "_get_unconfigured_ides", return_value=[]),
        patch(
            "ai_guardian.tray.plugins.send_notification", return_value=False
        ) as notify,
        patch("ai_guardian.tray.plugins.show_dialog", return_value=True) as dialog,
    ):
        monitor._check_ide_setup_notification(manual=True)

    notify.assert_called_once_with("AI Guardian", message)
    dialog.assert_called_once_with("AI Guardian", message)

    prompt = ProactivePromptDialog("Set Up", "Hooks are missing.", "Set Up", "Cancel")
    with (
        patch("platform.system", return_value="Linux"),
        patch(
            "ai_guardian.tray.proactive_prompt.get_preferred_ui", return_value="auto"
        ),
        patch("ai_guardian.ui.display._tkinter_available", return_value=True),
        patch.object(prompt, "_show_native_fallback", return_value=None) as native,
        patch.object(
            prompt,
            "_show_tkinter_subprocess",
            side_effect=UIUnavailable("Tk initialization failed"),
        ) as tkinter,
        patch.object(prompt, "_show_ui_subprocess", return_value="action") as browser,
    ):
        assert prompt.show(tray_safe=True) == "action"

    native.assert_called_once_with()
    tkinter.assert_called_once_with()
    browser.assert_called_once_with("nicegui")


def test_linux_structured_setup_prompt_keeps_one_rich_provider_for_snooze():
    """
    USER EXPERIENCE: Linux structured setup -> consistent provider flow.

    Scenario:
    1. Fedora detects an unconfigured integration while the tray is running.
    2. The setup prompt includes profile or per-IDE controls and a Later action.
    3. The user chooses Later and then selects a snooze duration.

    Expected User Experience:
    - Native zenity/kdialog fallbacks are not used for controls they cannot
      render.
    - The setup step and delay selector use the same rich provider.
    - Profile, install, and snooze selections are not silently replaced by
      native-provider defaults.
    """
    prompt = ProactivePromptDialog(
        "Set Up AI Guardian",
        "Hooks are missing.",
        "Set Up Now",
        "Don't Ask Again",
        snooze_options=("1h", "6h", "1d", "1w"),
        profile_choices=(
            {"profile": "@standard", "name": "Standard"},
            {"profile": None, "name": "Skip"},
        ),
        two_step_snooze=True,
    )
    result = {
        "result": "snooze_6h",
        "install": [],
        "never": [],
        "profile": None,
    }

    with (
        patch("platform.system", return_value="Linux"),
        patch(
            "ai_guardian.tray.proactive_prompt.get_preferred_ui", return_value="auto"
        ),
        patch("ai_guardian.ui.display._tkinter_available", return_value=True),
        patch.object(prompt, "_show_tkinter_subprocess", return_value=result) as rich,
        patch.object(prompt, "_show_native_fallback") as native,
    ):
        assert prompt.show(tray_safe=True) == result

    rich.assert_called_once_with()
    native.assert_not_called()


def test_cursor_health_reports_user_install_scope_and_project_effective_scope():
    """
    USER EXPERIENCE: Cursor health -> distinguish installation and effective scopes.

    Expected User Experience:
    - The tray tells the user that AI Guardian installs at user scope.
    - A project-level Cursor file is visible as effective configuration, not
      mistaken for the AI Guardian installation target.
    - Missing user MCP registration is called out.
    """
    with patch("ai_guardian.tray.plugins.send_notification") as notify:
        TrayHealthMonitor._notify_ide_check_result(
            ["cursor"],
            unconfigured=["cursor"],
            statuses={
                "cursor": {
                    "installation_scope": "user",
                    "effective_scope": "project",
                    "mcp_status": "missing",
                }
            },
        )

    message = notify.call_args.args[1]
    assert "Cursor IDE/CLI (scope: user; effective: project; MCP: missing)" in message


def test_pi_cli_without_extension_is_detected_and_reported_as_unconfigured(
    tmp_path, monkeypatch
):
    """
    USER EXPERIENCE: Installed Pi CLI without AI Guardian -> offer setup.

    Expected User Experience:
    - The Pi executable is enough to distinguish an installed CLI from no Pi.
    - A missing extension remains an actionable unconfigured state.
    - The tray identifies Pi and points to its managed extension setup.
    """
    agent_dir = tmp_path / "custom-pi-home"
    agent_dir.mkdir()
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(agent_dir))
    setup = IDESetup()

    with (
        patch.object(setup, "IDE_CONFIGS", {"pi": setup.IDE_CONFIGS["pi"]}),
        patch(
            "ai_guardian.setup.hooks.shutil.which",
            side_effect=lambda executable: (
                "/usr/local/bin/pi" if executable == "pi" else None
            ),
        ),
    ):
        installed, unconfigured = _discover_unconfigured_ides(setup)
        verification = setup.verify_ide_setup("pi")

    assert installed == ["pi"]
    assert unconfigured == ["pi"]
    assert verification["mcp_status"] == "missing"

    with patch("ai_guardian.tray.plugins.send_notification") as notify:
        TrayHealthMonitor._notify_ide_check_result(
            installed,
            unconfigured=unconfigured,
            statuses={"pi": verification},
        )

    message = notify.call_args.args[1]
    assert (
        "IDE/CLI integrations need setup: Pi (MCP managed extension missing;" in message
    )
    assert "run ai-guardian setup --ide pi" in message


@pytest.mark.parametrize("evidence", ("executable", "profile", "absent"))
def test_doctor_distinguishes_omp_installation_from_guardian_activation(
    tmp_path, monkeypatch, evidence
):
    """An OMP CLI/profile without Guardian is detected but never reported active."""
    setup = IDESetup()
    agent_dir = tmp_path / ".omp" / "agent"
    if evidence == "profile":
        agent_dir.mkdir(parents=True)
        (agent_dir / "config.yml").write_text("{}", encoding="utf-8")
    monkeypatch.setattr(
        setup,
        "IDE_CONFIGS",
        {
            "omp": {
                **setup.IDE_CONFIGS["omp"],
                "config_path": str(agent_dir / "hooks" / "pre"),
            }
        },
    )
    monkeypatch.setattr(
        "ai_guardian.setup.mcp.get_mcp_config_path",
        lambda *_args, **_kwargs: agent_dir / "mcp.json",
    )
    with (
        patch("ai_guardian.setup.IDESetup", return_value=setup),
        patch(
            "ai_guardian.setup.hooks.shutil.which",
            side_effect=lambda name: (
                "/tools/omp" if name == "omp" and evidence == "executable" else None
            ),
        ),
        patch(
            "ai_guardian.cli_runtime.subprocess.run",
            return_value=SimpleNamespace(stdout="19.3.0", stderr="", returncode=0),
        ) as version_probe,
    ):
        result = Doctor().check_hooks()

    omp = next(item for item in result.integrations if item["ide"] == "omp")
    assert not (agent_dir / "hooks" / "pre").exists()
    if evidence == "absent":
        assert omp["installed"] is False
        assert omp["status"] == "skip"
        assert omp["runtime_activation"]["status"] == "not_detected"
    else:
        assert omp["installed"] is True
        assert omp["status"] not in ("pass", "skip")
        assert "not configured" in omp["message"].lower()
        assert omp["runtime_activation"]["status"] == "unverified"
    if evidence == "executable":
        assert omp["cli"]["version"] == "19.3.0"
        version_probe.assert_called_once()
    else:
        version_probe.assert_not_called()


def test_pi_mcp_health_states_are_not_collapsed_to_missing():
    base = {
        "healthy": False,
        "mcp_installed": False,
        "mcp_registration": "extension",
        "mcp_extension_path": "/tmp/pi/extensions/ai-guardian/index.ts",
        "events": {"extension": "healthy"},
        "obsolete": [],
    }
    expected_labels = {
        "missing": "MCP managed extension missing",
        "identity_missing": "MCP identity missing",
        "identity_invalid": "MCP identity invalid",
        "disabled": "MCP disabled",
    }

    for status, expected_label in expected_labels.items():
        verification = dict(
            base,
            mcp_status=status,
            mcp_diagnostic=f"{status} diagnostic",
        )
        detail = TrayHealthMonitor._verification_attention(verification)

        assert expected_label in detail
        assert "MCP server (missing)" not in detail


def test_startup_health_check_reports_result_once():
    """
    USER EXPERIENCE: Tray startup -> one hook/MCP health result notification.

    Scenario:
    1. The user starts the tray with installed integrations already healthy.
    2. The tray performs its initial automatic setup check.
    3. The web console readiness notification is also emitted.

    Expected User Experience:
    - The user sees a separate AI Guardian health result, not only
      "Web Console Ready".
    - Later periodic health polls remain silent when no setup is needed.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    message = "All installed IDE/CLI integrations are configured."

    with (
        patch.object(monitor, "_refresh_ide_setup_state", return_value=None),
        patch.object(monitor, "_get_installed_ides", return_value=["claude"]),
        patch.object(monitor, "_get_unconfigured_ides", return_value=[]),
        patch("ai_guardian.tray.plugins.send_notification") as notify,
    ):
        monitor._check_ide_setup_notification(report_result=True)

    notify.assert_called_once_with("AI Guardian", message)


def test_codex_setup_reports_conflicting_active_configuration(tmp_path, monkeypatch):
    """
    USER EXPERIENCE: Conflicting Codex hook representation -> clear diagnostic.

    Scenario:
    1. User runs Codex setup while the active user ``config.toml`` already
       defines inline hooks.
    2. AI Guardian detects that it targets ``hooks.json`` in the same layer.

    Expected User Experience:
    - Setup stops before writing a second hook representation.
    - User sees an actionable message naming the conflict and next step.
    """
    codex_home = tmp_path / "codex"
    codex_home.mkdir()
    (codex_home / "config.toml").write_text("[hooks]\n", encoding="utf-8")
    monkeypatch.setenv("CODEX_HOME", str(codex_home))

    success, message = IDESetup().setup_ide_hooks("codex")

    assert success is False
    assert message == (
        "OpenAI Codex (CLI + Desktop) setup stopped: inline hooks are already defined in "
        f"{codex_home / 'config.toml'}. AI Guardian targets "
        f"{codex_home / 'hooks.json'}; choose one hook representation in "
        "the active user layer and rerun setup to avoid duplicate hook loading."
    )
    assert not (codex_home / "hooks.json").exists()


def test_multiple_integrations_show_per_ide_install_or_never_choices(tmp_path):
    """
    USER EXPERIENCE: Multiple incomplete integrations -> per-IDE choices.

    Scenario:
    1. A local tray detects Claude Code and Cursor without healthy hooks.
    2. The tray opens one setup dialog containing both integrations.
    3. The user keeps Claude Code selected for installation and marks Cursor
       as Never install.

    Expected User Experience:
    - Each integration appears with the same Install now/Never install
      checkbox columns in Tkinter and the macOS native fallback.
    - Install now is selected by default and Never install is clear by default.
    - The first dialog has a Later button; the follow-up dialog offers 1h, 6h,
      1d, and 1w.
    - Submit applies the per-integration Install now/Never install choices.
    - Only the selected integration is configured.
    - The Never install choice is persisted for future automatic checks.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": False,
        "events": {"PreToolUse": "missing"},
        "obsolete": [],
    }

    with (
        patch.object(
            monitor,
            "_get_unconfigured_ides",
            return_value=["claude", "cursor"],
        ),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch(
            "ai_guardian.tray.proactive_prompt._state_path",
            return_value=tmp_path / "proactive_prompts.json",
        ),
        patch("ai_guardian.tray.proactive_prompt.ProactivePromptDialog") as dialog,
        patch("ai_guardian.setup.setup_hooks", return_value=True) as setup_hooks,
        patch("ai_guardian.tray.plugins.send_notification"),
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        dialog.return_value.show.return_value = {
            "result": "action",
            "install": ["claude"],
            "never": ["cursor"],
        }
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    dialog.assert_called_once_with(
        title="Set Up AI Guardian",
        message=(
            "These installed IDEs have incomplete AI Guardian hooks:\n"
            "• Claude Code: PreToolUse (missing)\n"
            "• Cursor IDE/CLI: PreToolUse (missing)\n\n"
            "Set up their security hooks now?"
        ),
        action_label="Submit",
        dismiss_label=None,
        snooze_options=("1h", "6h", "1d", "1w"),
        two_step_snooze=True,
        ide_choices=[
            {
                "ide": "claude",
                "name": "Claude Code",
                "detail": "PreToolUse (missing)",
            },
            {
                "ide": "cursor",
                "name": "Cursor IDE/CLI",
                "detail": "PreToolUse (missing)",
            },
        ],
    )
    setup_hooks.assert_called_once_with(ide_type="claude", interactive=False)


def test_setup_action_reports_doctor_style_hook_counts():
    """
    USER EXPERIENCE: Setup action -> show per-IDE hook setup results.

    Scenario:
    1. The tray offers to configure an installed IDE.
    2. The user selects "Set Up Now".
    3. AI Guardian configures the hooks and verifies the resulting adapter.

    Expected User Experience:
    - A result notification is shown after setup finishes.
    - Each IDE reports its configured hook count using doctor-style statuses.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": True,
        "events": {
            "UserPromptSubmit": "healthy",
            "PreToolUse": "healthy",
            "PostToolUse": "healthy",
        },
        "obsolete": [],
    }

    with (
        patch.object(monitor, "_get_unconfigured_ides", return_value=["claude"]),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch(
            "ai_guardian.tray.proactive_prompt.ProactivePromptDialog.show",
            return_value="action",
        ),
        patch("ai_guardian.setup.setup_hooks", return_value=True),
        patch("ai_guardian.tray.plugins.send_notification") as notify,
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    notify.assert_called_once_with(
        "AI Guardian Setup",
        "IDE/CLI setup result\n\n"
        "[PASS] Claude Code: 3/3 hooks configured\n\n"
        "1 passed",
    )


def test_setup_result_uses_final_verification_health():
    """
    USER EXPERIENCE: Healthy post-setup verification -> report success.

    Scenario:
    1. The setup adapter reports a false result because configuration changed
       during setup or was already complete.
    2. The tray performs its final hook verification.
    3. Verification reports every managed hook as healthy.

    Expected User Experience:
    - The user sees a PASS result based on the final health check.
    - The notification does not claim that setup failed.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": True,
        "events": {"PreToolUse": "healthy"},
        "obsolete": [],
    }

    with patch("ai_guardian.tray.plugins.send_notification") as notify:
        monitor._notify_ide_setup_result(
            [
                {
                    "ide": "claude",
                    "success": False,
                    "verification": verification,
                }
            ]
        )

    message = notify.call_args.args[1]
    assert "[PASS] Claude Code: 1/1 hooks configured" in message
    assert "setup failed" not in message


@pytest.mark.parametrize("scope", ["user", "project"])
def test_kilo_setup_result_distinguishes_plugin_artifact_and_callbacks(scope, tmp_path):
    """
    USER EXPERIENCE: Kilo setup -> report plugin artifact, location, and MCP separately.

    Scenario:
    1. Kilo setup verifies its auto-discovered plugin artifact.
    2. The tray formats the final setup result for user or project scope.

    Expected User Experience:
    - The 1/1 count is clearly a plugin-artifact count, not callback coverage.
    - The plugin location and separate Kilo MCP JSON/JSONC config are identified.
    - Native synthetic prompt-to-refusal replacement and Bash post-tool redaction have been manually confirmed.
    - Pre-tool enforcement, post-tool fixed-refusal delivery, and broader results remain unverified.
    """
    plugin_dir = tmp_path / (".kilo/plugin" if scope == "project" else "user/plugin")
    mcp_config = tmp_path / ("kilo.json" if scope == "project" else "user/kilo.json")
    verification = {
        "ide": "kilo",
        "healthy": True,
        "events": {"plugin": "healthy"},
        "obsolete": [],
        "scope": scope,
        "config_path": str(plugin_dir),
        "mcp_config_path": str(mcp_config),
        "mcp_installed": True,
        "plugin_runtime_status": "unverified",
    }

    with patch("ai_guardian.tray.plugins.send_notification") as notify:
        TrayHealthMonitor._notify_ide_setup_result(
            [{"ide": "kilo", "success": True, "verification": verification}]
        )

    message = notify.call_args.args[1]
    assert (
        "[PASS] Kilo Code: 1/1 plugin artifacts configured (not callback coverage)"
        in message
    )
    assert f"Plugin directory ({scope} scope): {plugin_dir}" in message
    assert (
        "MCP registration is separate, under `mcp` in the Kilo JSON/JSONC config"
        in message
    )
    assert str(mcp_config) in message
    assert "`chat.message` (prompt scanning)" in message
    assert "`tool.execute.before`" in message
    assert "`tool.execute.after`" in message
    assert "complete callback coverage is not verified" in message
    assert (
        "Kilo 7.8.27 native synthetic prompt-to-refusal replacement and Bash "
        "post-tool redaction manually confirmed; pre-tool enforcement, "
        "post-tool fixed-refusal delivery and broader results remain unverified"
    ) in message
    assert "needs attention: plugin runtime activation (unverified)" not in message


def test_kilo_setup_output_explains_plugin_artifact_and_separate_mcp(tmp_path, capsys):
    """
    USER EXPERIENCE: Kilo setup -> install a plugin, not JSON hook entries.

    Scenario:
    1. User selects project-scoped Kilo setup.
    2. Setup writes the auto-discovered plugin and separately registers MCP.

    Expected User Experience:
    - Output names the one managed plugin and its lifecycle callbacks.
    - It explains that plugin discovery does not add hook entries to Kilo config.
    - It identifies the separate MCP `mcp` entry and preserves the runtime caveat.
    """
    from ai_guardian.setup import _setup_single_ide

    project_dir = tmp_path / "kilo-project"
    project_dir.mkdir()
    setup = IDESetup()

    with (
        patch.object(
            setup, "verify_gitleaks_installed", return_value=(True, "Gitleaks ready")
        ),
        patch(
            "ai_guardian.setup.hooks._resolve_binary_path",
            return_value="/usr/bin/ai-guardian",
        ),
        patch(
            "ai_guardian.setup.mcp._resolve_binary_path",
            return_value="/usr/bin/ai-guardian",
        ),
        patch("ai_guardian.setup.mcp._register_mcp_identity"),
    ):
        success = _setup_single_ide(
            setup,
            "kilo",
            dry_run=False,
            force=False,
            no_mcp=None,
            rules=None,
            scope="project",
            project_dir=str(project_dir),
        )

    output = capsys.readouterr().out
    plugin_file = project_dir / ".kilo/plugin/ai-guardian.ts"
    mcp_config = project_dir / "kilo.json"
    assert success is True
    assert plugin_file.is_file()
    assert f"Successfully configured Kilo Code plugin at {plugin_file}" in output
    assert "Managed artifact: one auto-discovered plugin" in output
    assert "`chat.message` for prompt scanning" in output
    assert "`tool.execute.before`" in output
    assert "`tool.execute.after`" in output
    assert "no plugin entry is written to its JSON/JSONC config" in output
    assert "MCP registration is managed separately under `mcp`" in output
    assert f"MCP: Added ai-guardian MCP server to {mcp_config}" in output
    assert (
        "synthetic prompt-to-refusal replacement and Bash post-tool redaction "
        "manually confirmed" in output
    )
    assert "pre-tool enforcement" in output
    assert "remain unverified" in output

    config = json.loads(mcp_config.read_text(encoding="utf-8"))
    assert "hooks" not in config
    assert config["mcp"]["ai-guardian"]["command"] == [
        "/usr/bin/ai-guardian",
        "mcp-server",
    ]


def test_codex_setup_reports_only_managed_hook_count():
    """
    USER EXPERIENCE: Codex setup -> report five managed hooks, not twelve.

    Scenario:
    1. Codex setup verifies the hooks installed by AI Guardian.
    2. Codex exposes additional lifecycle events that are not installed by
       AI Guardian setup.

    Expected User Experience:
    - The result notification reports ``5/5 hooks configured``.
    - The notification does not imply that all twelve documented lifecycle
      events are required.
    """
    managed_events = IDESetup().expected_hook_manifest("codex")
    events = {event: "healthy" for event in managed_events}
    events.update(
        {
            event: "healthy"
            for event in (
                "SessionStart",
                "PermissionRequest",
                "PreCompact",
                "SubagentStart",
                "SubagentStop",
                "Stop",
                "Interrupt",
            )
        }
    )
    verification = {
        "healthy": True,
        "events": events,
        "obsolete": [],
    }

    with patch("ai_guardian.tray.plugins.send_notification") as notify:
        TrayHealthMonitor._notify_ide_setup_result(
            [
                {
                    "ide": "codex",
                    "success": True,
                    "verification": verification,
                }
            ]
        )

    message = notify.call_args.args[1]
    assert "[PASS] OpenAI Codex (CLI + Desktop): 5/5 hooks configured" in message
    assert CODEX_COVERAGE_NOTE in message
    assert "12/12" not in message


def test_failed_codex_setup_is_snoozed_for_automatic_prompt(tmp_path):
    """
    USER EXPERIENCE: Failed Codex setup -> avoid an immediate prompt loop.

    Scenario:
    1. The tray detects Codex without healthy managed hooks.
    2. The user selects Set Up Now.
    3. Hook setup fails.

    Expected User Experience:
    - The setup result is still reported.
    - The same automatic prompt is snoozed for one hour instead of reopening
      on the next health poll.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    verification = {
        "healthy": False,
        "events": {"PreToolUse": "missing"},
        "obsolete": [],
    }

    with (
        patch.object(monitor, "_get_unconfigured_ides", return_value=["codex"]),
        patch.object(monitor, "_has_user_config", return_value=True),
        patch(
            "ai_guardian.tray.proactive_prompt._state_path",
            return_value=tmp_path / "proactive_prompts.json",
        ),
        patch(
            "ai_guardian.tray.proactive_prompt.ProactivePromptDialog.show",
            return_value="action",
        ),
        patch.object(monitor, "_verify_ide_setup", return_value=verification),
        patch("ai_guardian.setup.setup_hooks", return_value=False),
        patch("ai_guardian.tray.plugins.send_notification"),
        patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        thread.return_value.start.side_effect = lambda: thread.call_args.kwargs[
            "target"
        ]()
        monitor._check_ide_setup_notification()

    state = ProactivePromptState(tmp_path / "proactive_prompts.json")
    assert state.load()["ide_setup_codex"]["status"] == "snoozed"
    assert not state.available("ide_setup_codex")


def test_local_daemon_ignores_project_root_only_ide(tmp_path, monkeypatch):
    """
    USER EXPERIENCE: Project-root config path only -> do not show a false popup.

    A project-local metadata directory such as ``.cursor/rules`` must not be
    treated as proof that the IDE is installed.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    monkeypatch.chdir(tmp_path)

    setup = IDESetup()
    setup.IDE_CONFIGS = {
        "cursor": {
            "config_path": str(cursor_dir / "hooks.json"),
            "config_filename": "hooks.json",
        },
        "crush": {
            "config_path": ".crush.json",
            "config_filename": "crush.json",
        },
    }
    setup.check_hooks_for_ide = MagicMock(return_value=(False, "IDE: not configured"))

    with patch("ai_guardian.setup.hooks.IDESetup", return_value=setup):
        assert monitor._get_unconfigured_ides() == []

    setup.check_hooks_for_ide.assert_not_called()


def test_local_daemon_accepts_cursor_config_directory(tmp_path, monkeypatch):
    """
    USER EXPERIENCE: Cursor config file -> include Cursor in the check.

    Cursor may be a desktop installation without a ``cursor`` executable on
    PATH. Its canonical hooks or MCP configuration file is the installation
    signal.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    cursor_dir = tmp_path / ".cursor"
    cursor_dir.mkdir()
    (cursor_dir / "mcp.json").write_text(
        '{"mcpServers": {"ai-guardian": {"command": "ai-guardian"}}}'
    )
    monkeypatch.chdir(tmp_path)

    setup = IDESetup()
    setup.IDE_CONFIGS = {
        "cursor": {
            "config_path": str(cursor_dir / "hooks.json"),
            "config_filename": "hooks.json",
        }
    }
    setup.check_hooks_for_ide = MagicMock(return_value=(False, "IDE: not configured"))

    with patch("ai_guardian.setup.hooks.IDESetup", return_value=setup):
        assert monitor._get_unconfigured_ides() == ["cursor"]

    setup.check_hooks_for_ide.assert_called_once_with("cursor", integrity=True)


def test_local_daemon_ignores_gemini_family_directories_without_cli_evidence(
    tmp_path, monkeypatch
):
    """
    USER EXPERIENCE: Shared Gemini directories -> no false setup popup.

    Gemini CLI and Antigravity use paths below ``~/.gemini``. An existing
    directory must not be treated as proof that either CLI is installed.
    """
    tray = SimpleNamespace(_standalone=True, _targets=[])
    monitor = TrayHealthMonitor(tray)
    gemini_dir = tmp_path / ".gemini"
    (gemini_dir / "config").mkdir(parents=True)
    monkeypatch.setattr("ai_guardian.setup.hooks.shutil.which", lambda _: None)

    setup = IDESetup()
    setup.IDE_CONFIGS = {
        "gemini": {
            "config_path": str(gemini_dir / "settings.json"),
            "executable": "gemini",
        },
        "antigravity": {
            "config_path": str(gemini_dir / "config" / "hooks.json"),
            "executable": "agy",
        },
    }

    with patch("ai_guardian.setup.hooks.IDESetup", return_value=setup):
        assert monitor._get_unconfigured_ides() == []
