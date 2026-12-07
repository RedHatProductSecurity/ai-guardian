"""USER EXPERIENCE: LiteLLM setup writes operator-owned files, not credentials."""

import json
import sys

from ai_guardian.cli import main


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
