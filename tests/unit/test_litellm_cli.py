"""CLI contract tests for LiteLLM setup."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace

from ai_guardian.cli import main


def test_litellm_install_writes_files_without_starting_daemon(
    monkeypatch, capsys, tmp_path
):
    destination = tmp_path / "operator"
    project = tmp_path / "project"
    project.mkdir()
    started = []
    monkeypatch.setattr(
        "ai_guardian.cli._ensure_daemon_started", lambda: started.append(True)
    )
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
    result = json.loads(capsys.readouterr().out)
    assert result["written"] is True
    assert Path(result["config_path"]).is_file()
    assert started == []


def test_litellm_install_rejects_project_local_destination(
    monkeypatch, capsys, tmp_path
):
    monkeypatch.chdir(tmp_path)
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
            str(tmp_path / "litellm"),
            "--json",
        ],
    )

    assert main() == 1
    result = json.loads(capsys.readouterr().out)
    assert (
        result["error"]
        == "--destination must be outside the current project; keep operator config separate"
    )
