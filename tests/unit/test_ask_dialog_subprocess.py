"""Tests for the ask dialog's subprocess command resolution."""

from unittest import mock

from ai_guardian.ui.ask_dialog import AskViolationInfo, _show_via_subprocess


def test_ask_subprocess_uses_current_interpreter_not_path_ai_guardian(tmp_path):
    violation = AskViolationInfo(
        violation_type="test",
        summary="test summary",
        matched_text="test",
        config_section="",
    )
    process = mock.Mock(returncode=0)
    process.communicate.return_value = (None, b"")

    with (
        mock.patch(
            "ai_guardian.daemon.get_executable_command",
            return_value=["/daemon/venv/bin/ai-guardian"],
        ),
        mock.patch("tempfile.mkdtemp", return_value=str(tmp_path)),
        mock.patch("subprocess.Popen", return_value=process) as popen,
        mock.patch("shutil.rmtree"),
    ):
        result = _show_via_subprocess(violation, "block", timeout_seconds=1)

    assert result is None
    command = popen.call_args[0][0]
    assert command[:4] == [
        "/daemon/venv/bin/ai-guardian",
        "prompt",
        "--mode",
        "ask",
    ]
