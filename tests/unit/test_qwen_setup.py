"""Qwen setup contracts using disposable user and explicitly selected project homes."""

import json
import os
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from ai_guardian.constants import QWEN_MANAGED_HOOK_EVENTS
from ai_guardian.ide_paths import get_ide_home
from ai_guardian.setup.hooks import IDESetup
from ai_guardian.setup import mcp


@pytest.fixture
def qwen_setup(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    for name in ("HOME", "USERPROFILE"):
        monkeypatch.setenv(name, str(home))
    monkeypatch.setenv("QWEN_HOME", str(home / "custom-qwen"))
    monkeypatch.setenv("QWEN_RUNTIME_DIR", str(home / "runtime-only"))
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_DIR", str(home / "guardian"))
    monkeypatch.setattr(
        "ai_guardian.setup.hooks._resolve_binary_path", lambda: "/test/bin/ai-guardian"
    )
    monkeypatch.setattr(
        "ai_guardian.setup.hooks._cli_stability_warning", lambda _: None
    )
    monkeypatch.setattr("ai_guardian.setup.hooks._create_vbs_wrapper", lambda *_: None)
    monkeypatch.setattr(
        IDESetup, "verify_gitleaks_installed", lambda _: (True, "Scanner available")
    )
    monkeypatch.setattr(
        IDESetup, "_secret_scanning_setup_notice", lambda *_: ("", False)
    )
    monkeypatch.setattr(mcp, "_resolve_binary_path", lambda: "/test/bin/ai-guardian")
    monkeypatch.setattr(mcp, "_register_mcp_identity", lambda _: True)
    return IDESetup()


def write_config(path, config):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(config), encoding="utf-8")


def read_config(path):
    return json.loads(path.read_text(encoding="utf-8"))


def test_qwen_paths_home_is_direct_and_runtime_is_not_settings(
    qwen_setup, tmp_path, monkeypatch
):
    root = get_ide_home("qwen")
    assert root is not None
    assert Path(qwen_setup.get_config_path("qwen")) == root / "settings.json"
    assert mcp.get_mcp_config_path("qwen") == root / "settings.json"
    project = tmp_path / "project"
    project.mkdir()
    assert (
        Path(
            qwen_setup.get_config_path(
                "qwen", scope="project", project_dir=str(project)
            )
        )
        == project / ".qwen/settings.json"
    )
    assert (
        mcp.get_mcp_config_path("qwen", scope="project", project_dir=str(project))
        == project / ".qwen/settings.json"
    )
    monkeypatch.delenv("QWEN_HOME")
    assert qwen_setup.get_config_path("qwen") == "~/.qwen/settings.json"
    assert mcp.get_mcp_config_path("qwen") == Path.home() / ".qwen/settings.json"


@pytest.mark.parametrize("scope", ["user", "project"])
def test_qwen_setup_preserves_shared_handlers_and_is_idempotent(
    qwen_setup, tmp_path, scope
):
    project = tmp_path / "project"
    project.mkdir()
    target = {
        "scope": scope,
        "project_dir": str(project) if scope == "project" else None,
    }
    path = Path(qwen_setup.get_config_path("qwen", **target))
    other_group = {
        "matcher": "read_file",
        "sequential": True,
        "hooks": [{"type": "command", "command": "other-check"}],
    }
    mixed_group = {
        "matcher": "run_shell_command",
        "hooks": [
            {"type": "command", "command": "ai-guardian --ide claude"},
            {"type": "command", "command": "third-party"},
        ],
    }
    original = {
        "theme": "dark",
        "security": {"folderTrust": {"enabled": False}},
        "mcpServers": {"other": {"command": "other-mcp"}},
        "hooks": {"PreToolUse": [other_group, mixed_group]},
    }
    write_config(path, original)
    context = project / "QWEN.md"
    context.write_text("User-owned context", encoding="utf-8")

    success, message = qwen_setup.setup_ide_hooks("qwen", **target)
    assert success, message
    configured = read_config(path)
    assert tuple(configured["hooks"]) == (
        "PreToolUse",
        "SessionStart",
        "UserPromptSubmit",
        "PostToolUse",
        "SessionEnd",
    )
    assert configured["hooks"]["PreToolUse"][1] == other_group
    assert configured["hooks"]["PreToolUse"][2] == {
        **mixed_group,
        "hooks": [mixed_group["hooks"][1]],
    }
    for event in QWEN_MANAGED_HOOK_EVENTS:
        handler = configured["hooks"][event][0]["hooks"][0]
        assert handler["command"] == "/test/bin/ai-guardian --ide qwen"
        assert handler["timeout"] == 60
        assert handler.get("onFailure") == (
            "block"
            if event in ("UserPromptSubmit", "PreToolUse", "PostToolUse")
            else None
        )
    assert configured["security"] == original["security"]
    assert configured["mcpServers"] == original["mcpServers"]
    assert context.read_text(encoding="utf-8") == "User-owned context"
    before = {p: p.read_bytes() for p in path.parent.iterdir() if p.is_file()}
    assert qwen_setup.setup_ide_hooks("qwen", **target)[0]
    assert {p: p.read_bytes() for p in path.parent.iterdir() if p.is_file()} == before


def test_qwen_dry_run_creates_no_home_or_backups(qwen_setup):
    path = Path(qwen_setup.get_config_path("qwen"))
    assert qwen_setup.setup_ide_hooks("qwen", dry_run=True)[0]
    mcp._install_mcp_config(qwen_setup, "qwen", dry_run=True)
    mcp._remove_mcp_config(qwen_setup, "qwen", dry_run=True)
    assert not path.parent.exists()


@pytest.mark.parametrize(
    "bad_hooks",
    [
        [],
        "broken",
        {"PreToolUse": "broken"},
        {"PreToolUse": [{"command": "other-check"}]},
    ],
)
def test_qwen_invalid_hook_schema_is_retained(qwen_setup, bad_hooks):
    path = Path(qwen_setup.get_config_path("qwen"))
    write_config(path, {"hooks": bad_hooks, "unrelated": True})
    before = path.read_bytes()
    success, message = qwen_setup.setup_ide_hooks("qwen", force=True)
    assert not success
    assert "schema" in message
    assert path.read_bytes() == before
    assert list(path.parent.iterdir()) == [path]


@pytest.mark.parametrize(
    "field,value",
    [
        ("timeout", 60000),
        ("onFailure", "continue"),
        ("async", True),
        ("command", "/old/ai-guardian --ide qwen"),
    ],
)
def test_qwen_verification_and_reconciliation_repair_gate_drift(
    qwen_setup, field, value
):
    assert qwen_setup.setup_ide_hooks("qwen")[0]
    path = Path(qwen_setup.get_config_path("qwen"))
    config = read_config(path)
    config["hooks"]["PreToolUse"][0]["hooks"][0][field] = value
    write_config(path, config)
    assert qwen_setup.verify_hooks_for_ide("qwen")["events"]["PreToolUse"] == "changed"
    assert qwen_setup.reconcile_hooks_for_ide("qwen")[0]
    assert qwen_setup.verify_hooks_for_ide("qwen")["healthy"]


def test_qwen_reconciliation_retains_third_party_obsolete_event(qwen_setup):
    assert qwen_setup.setup_ide_hooks("qwen")[0]
    path = Path(qwen_setup.get_config_path("qwen"))
    config = read_config(path)
    config["hooks"]["Stop"] = [
        {"hooks": [{"command": "ai-guardian --ide qwen"}, {"command": "other-stop"}]}
    ]

    write_config(path, config)
    assert qwen_setup.verify_hooks_for_ide("qwen")["obsolete"] == ["Stop"]
    assert qwen_setup.reconcile_hooks_for_ide("qwen")[0]
    assert read_config(path)["hooks"]["Stop"] == [
        {"hooks": [{"command": "other-stop"}]}
    ]


def test_qwen_check_hooks_reports_exact_configuration_as_configured(qwen_setup):
    assert qwen_setup.setup_ide_hooks("qwen")[0]
    configured, message = qwen_setup.check_hooks_for_ide("qwen")
    assert configured is True
    assert message == "Qwen Code: configured"


def test_qwen_project_health_detects_hook_drift_and_user_disable(qwen_setup, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    assert qwen_setup.setup_ide_hooks("qwen")[0]
    assert qwen_setup.setup_ide_hooks(
        "qwen", scope="project", project_dir=str(project)
    )[0]
    project_path = Path(
        qwen_setup.get_config_path("qwen", scope="project", project_dir=str(project))
    )
    project_config = read_config(project_path)
    project_config["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"] = "continue"
    write_config(project_path, project_config)
    configured, detail = qwen_setup.check_hooks_for_ide(
        "qwen", scope="project", project_dir=str(project)
    )
    assert configured is False
    assert "PreToolUse" in detail or "changed" in detail

    user_path = Path(qwen_setup.get_config_path("qwen"))
    write_config(user_path, {"disableAllHooks": True})
    configured, detail = qwen_setup.check_hooks_for_ide(
        "qwen", scope="project", project_dir=str(project)
    )
    assert configured is False
    assert "disable" in detail.lower()


def test_qwen_global_disable_is_preserved_and_health_does_not_claim_enforcement(
    qwen_setup,
):
    path = Path(qwen_setup.get_config_path("qwen"))
    write_config(path, {"disableAllHooks": True})
    assert qwen_setup.setup_ide_hooks("qwen")[0]
    verification = qwen_setup.verify_hooks_for_ide("qwen")
    assert not verification["healthy"]
    assert "disableAllHooks" in verification["diagnostics"][0]
    assert read_config(path)["disableAllHooks"] is True
    assert qwen_setup.check_hooks_for_ide("qwen")[0] is False


def test_qwen_mcp_is_independent_and_removal_preserves_hooks(qwen_setup):
    assert qwen_setup.setup_ide_hooks("qwen")[0]
    assert qwen_setup.verify_ide_setup("qwen")["healthy"]
    assert qwen_setup.verify_ide_setup("qwen")["mcp_installed"] is False
    path = Path(qwen_setup.get_config_path("qwen"))
    config = read_config(path)
    config["mcpServers"] = {"other": {"command": "other-mcp"}}
    write_config(path, config)
    mcp._install_mcp_config(qwen_setup, "qwen")
    assert mcp.verify_mcp_config("qwen")["mcp_installed"] is True
    before = path.read_bytes()
    mcp._install_mcp_config(qwen_setup, "qwen")
    assert path.read_bytes() == before
    mcp._remove_mcp_config(qwen_setup, "qwen")
    assert read_config(path) == config
    assert qwen_setup.verify_hooks_for_ide("qwen")["healthy"]


def test_qwen_mcp_windows_launch_uses_executable_and_args(qwen_setup, monkeypatch):
    monkeypatch.setattr(
        mcp, "_resolve_binary_path", lambda: r"C:\Python\pythonw.exe -m ai_guardian"
    )
    mcp._install_mcp_config(qwen_setup, "qwen")
    entry = read_config(mcp.get_mcp_config_path("qwen"))["mcpServers"]["ai-guardian"]
    assert entry == {
        "command": r"C:\Python\pythonw.exe",
        "args": ["-m", "ai_guardian", "mcp-server"],
    }


def test_qwen_project_requires_explicit_existing_root(qwen_setup, tmp_path):
    assert not qwen_setup.setup_ide_hooks("qwen", scope="project")[0]
    assert not qwen_setup.setup_ide_hooks(
        "qwen", scope="project", project_dir=str(tmp_path / "missing")
    )[0]
    with pytest.raises(ValueError, match="project directory"):
        mcp.get_mcp_config_path("qwen", scope="project")


def test_qwen_project_setup_refuses_symlinked_settings_root(qwen_setup, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (project / ".qwen").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("Symlinks unavailable")
    success, message = qwen_setup.setup_ide_hooks(
        "qwen", scope="project", project_dir=str(project)
    )
    assert not success
    assert "unsafe" in message
    mcp._install_mcp_config(
        qwen_setup, "qwen", scope="project", project_dir=str(project)
    )
    assert list(outside.iterdir()) == []


def test_qwen_discovery_requires_settings_file_or_cli(qwen_setup, monkeypatch):
    monkeypatch.setattr("ai_guardian.setup.hooks.shutil.which", lambda _: None)
    path = Path(qwen_setup.get_config_path("qwen"))
    path.parent.mkdir()
    assert not qwen_setup._ide_has_install_evidence("qwen")
    path.write_text("{}", encoding="utf-8")
    assert qwen_setup._ide_has_install_evidence("qwen")
    path.unlink()
    monkeypatch.setattr(
        "ai_guardian.setup.hooks.shutil.which",
        lambda name: "/bin/qwen" if name == "qwen" else None,
    )
    assert qwen_setup._ide_has_install_evidence("qwen")


@pytest.mark.skipif(sys.platform == "win32", reason="install.sh is POSIX-only")
@pytest.mark.parametrize("settings", [False, True])
def test_bash_installer_qwen_discovery_uses_direct_config_root(
    qwen_setup, tmp_path, settings
):
    script = Path(__file__).resolve().parents[2] / "install.sh"
    content = script.read_text(encoding="utf-8")
    start = content.index("detect_installed_agents()")
    end = content.index("\n}", start) + 2
    root = get_ide_home("qwen")
    root.mkdir()
    if settings:
        (root / "settings.json").write_text("{}", encoding="utf-8")
    environment = {**os.environ, "PATH": str(tmp_path / "empty-path")}
    result = subprocess.run(
        ["/bin/bash", "-c", content[start:end] + "\ndetect_installed_agents"],
        env=environment,
        text=True,
        capture_output=True,
        check=True,
    )
    assert ("qwen" in result.stdout.split()) is settings


def test_powershell_installer_has_independent_qwen_discovery():
    script = Path(__file__).resolve().parents[2] / "install.ps1"
    content = script.read_text(encoding="utf-8")
    assert (
        '$qwenDir = if ($env:QWEN_HOME) { $env:QWEN_HOME } else { Join-Path $HOME ".qwen" }'
        in content
    )
    assert '(Test-Path (Join-Path $qwenDir "settings.json") -PathType Leaf)' in content
    assert "(Get-Command qwen -ErrorAction SilentlyContinue)" in content
