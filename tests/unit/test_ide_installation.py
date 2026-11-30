"""Shared installation evidence across setup, Doctor, and tray health (#2923)."""

from pathlib import Path
from unittest.mock import patch

import pytest

from ai_guardian.doctor import CheckStatus, Doctor
from ai_guardian.ide_registry import SUPPORTED_IDE_REGISTRY
from ai_guardian.setup.hooks import IDESetup
from ai_guardian.tray.proactive_prompt import ProactivePromptState, sync_ide_setup_state


@pytest.mark.parametrize(
    ("integration", "executable"),
    [
        (integration, executable)
        for integration in SUPPORTED_IDE_REGISTRY
        if integration.cli_capable
        for executable in integration.cli_executables
    ],
    ids=lambda value: value.key if hasattr(value, "key") else value,
)
@pytest.mark.parametrize("available", [False, True])
def test_cli_installation_evidence_agrees_across_consumers(
    tmp_path, monkeypatch, integration, executable, available
):
    """Every registered CLI alias works before any host configuration exists."""
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.delenv("GOOSE_PATH_ROOT", raising=False)
    monkeypatch.setattr(Path, "home", lambda: home)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("ai_guardian.setup.hooks.platform.system", lambda: "Linux")
    monkeypatch.setattr(
        "ai_guardian.setup.hooks.shutil.which",
        lambda name: (
            f"/synthetic/bin/{name}" if available and name == executable else None
        ),
    )
    monkeypatch.setattr(
        IDESetup,
        "IDE_CONFIGS",
        {integration.key: IDESetup.IDE_CONFIGS[integration.key]},
    )
    monkeypatch.setattr(
        IDESetup,
        "get_config_path",
        lambda self, ide_type, **kwargs: str(
            tmp_path / "config" / ide_type / "hooks.json"
        ),
    )
    monkeypatch.setattr(IDESetup, "_mcp_config_exists", staticmethod(lambda _: False))
    monkeypatch.setattr(
        IDESetup,
        "verify_ide_setup",
        lambda self, ide_type: {
            "healthy": False,
            "events": {},
            "mcp_status": "missing",
        },
    )
    monkeypatch.setattr(
        IDESetup,
        "check_hooks_for_ide",
        lambda self, ide_type: (False, f"{integration.display_name}: not configured"),
    )
    monkeypatch.setattr(Doctor, "_detect_cli_runtime", staticmethod(lambda _: None))
    setup = IDESetup()
    state = ProactivePromptState(tmp_path / "proactive_prompts.json")

    with (
        patch(
            "ai_guardian.setup.mcp.verify_mcp_config",
            return_value={"mcp_status": "missing"},
        ),
        patch("subprocess.run") as run_cli,
    ):
        installed = setup.list_installed_ides()
        detected = setup.list_detected_ides()
        auto_detected = setup.detect_ide()
        doctor = Doctor().check_hooks()
        snapshot = sync_ide_setup_state(state=state, setup=setup)

    expected = [integration.key] if available else []
    assert installed == detected == snapshot["installed"] == expected
    assert auto_detected == (integration.key if available else None)
    result = next(
        item for item in doctor.integrations if item["ide"] == integration.key
    )
    assert result["installed"] is available
    assert (result["status"] != CheckStatus.SKIP.value) is available
    activation = "unverified" if available else "not_detected"
    assert result["runtime_activation"]["status"] == activation
    assert (
        snapshot["tray_status"][integration.key]["runtime_activation"]["status"]
        == activation
    )
    assert snapshot["needs_setup"] == expected
    run_cli.assert_not_called()


@pytest.mark.parametrize("hook_artifact", [None, "unrelated.txt", "PreToolUse"])
def test_kiro_requires_cli_or_recognized_hook_scripts(
    tmp_path, monkeypatch, hook_artifact
):
    """Neither empty hook directories nor unrelated files revive stale settings."""
    hook_dir = tmp_path / ".kiro" / "hooks"
    hook_dir.mkdir(parents=True)
    if hook_artifact:
        (hook_dir / hook_artifact).write_text(
            "#!/bin/sh\nai-guardian\n", encoding="utf-8"
        )
    monkeypatch.setattr(
        IDESetup,
        "IDE_CONFIGS",
        {"kiro": {**IDESetup.IDE_CONFIGS["kiro"], "config_path": str(hook_dir)}},
    )
    monkeypatch.setattr("ai_guardian.setup.hooks.shutil.which", lambda _: None)
    setup = IDESetup()

    with patch.object(setup, "_mcp_config_exists", return_value=True) as mcp_settings:
        expected = ["kiro"] if hook_artifact == "PreToolUse" else []
        assert setup.list_installed_ides() == setup.list_detected_ides() == expected

    mcp_settings.assert_not_called()


def test_cli_detection_preserves_goose_native_windows_exclusion(monkeypatch):
    """Registry-based CLI lookup must not enable an unsupported local host."""
    monkeypatch.setattr("ai_guardian.setup.hooks.platform.system", lambda: "Windows")
    monkeypatch.setattr(
        "ai_guardian.setup.hooks.shutil.which", lambda _: "/synthetic/bin/goose"
    )
    monkeypatch.setattr(
        IDESetup, "IDE_CONFIGS", {"goose": IDESetup.IDE_CONFIGS["goose"]}
    )

    assert IDESetup().list_installed_ides() == []
