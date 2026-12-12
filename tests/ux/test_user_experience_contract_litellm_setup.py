"""USER EXPERIENCE: LiteLLM setup writes operator-owned files, not credentials."""

import json
import sys

import pytest

from ai_guardian import litellm_installer
from ai_guardian.cli import main


@pytest.fixture(autouse=True)
def isolated_litellm_setup(monkeypatch, tmp_path):
    monkeypatch.setattr(litellm_installer, "_global_config", lambda: {})
    monkeypatch.setattr(litellm_installer, "_installed_litellm_version", lambda: None)
    monkeypatch.setattr(litellm_installer, "get_state_dir", lambda: tmp_path / "state")


def test_litellm_setup_json_is_actionable_and_secret_free(
    monkeypatch, capsys, tmp_path
):
    destination = tmp_path / "operator"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ai-guardian",
            "setup",
            "--middleware",
            "litellm",
            "install",
            "--destination",
            str(destination),
            "--project",
            str(project),
            "--json",
        ],
    )

    assert main() == 0
    output = capsys.readouterr().out
    result = json.loads(output)
    assert result["config_path"].endswith("litellm-config.yaml")
    assert result["environment_path"].endswith("ai-guardian.env")
    assert "token" not in output.lower()


def test_litellm_setup_rejects_operator_config_in_selected_project(
    monkeypatch, capsys, tmp_path
):
    """USER EXPERIENCE: Setup from another directory still protects project policy."""
    admin = tmp_path / "admin"
    admin.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    destination = project / "operator-config"
    monkeypatch.chdir(admin)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ai-guardian",
            "setup",
            "--middleware",
            "litellm",
            "install",
            "--destination",
            str(destination),
            "--project",
            str(project),
            "--json",
        ],
    )

    assert main() == 1
    result = json.loads(capsys.readouterr().out)
    assert result["error"] == (
        "--destination must be outside the current project; keep operator config separate"
    )
    assert not destination.exists()
