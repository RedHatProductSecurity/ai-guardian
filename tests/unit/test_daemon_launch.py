"""Active-environment command resolution for daemon and MCP launches."""

import shlex
from pathlib import Path

from ai_guardian.daemon import (
    _format_executable_command,
    _resolve_executable_command,
)
from ai_guardian.setup.utils import _split_resolved_binary


def _executable(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("#!/bin/sh\n", encoding="utf-8")
    path.chmod(0o700)
    return path


def test_prefers_console_script_from_active_interpreter_directory(tmp_path):
    runtime = tmp_path / "venv" / "bin" / "python"
    script = _executable(runtime.parent / "ai-guardian")

    command = _resolve_executable_command(
        platform_name="Linux",
        executable=str(runtime),
        which=lambda _name: str(tmp_path / "other" / "ai-guardian"),
        scripts_dir=str(runtime.parent),
    )

    assert command == [str(script)]


def test_rejects_console_script_from_another_installation(tmp_path):
    runtime = tmp_path / "venv" / "bin" / "python"
    other = _executable(tmp_path / "other" / "ai-guardian")

    command = _resolve_executable_command(
        platform_name="Linux",
        executable=str(runtime),
        which=lambda _name: str(other),
        scripts_dir=str(runtime.parent),
    )

    assert command == [str(runtime), "-m", "ai_guardian"]


def test_rejects_active_directory_symlink_to_another_installation(tmp_path):
    runtime = tmp_path / "venv" / "bin" / "python"
    outside = _executable(tmp_path / "other" / "ai-guardian")
    link = runtime.parent / "ai-guardian"
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside)

    command = _resolve_executable_command(
        platform_name="Linux",
        executable=str(runtime),
        which=lambda _name: None,
        scripts_dir=str(runtime.parent),
    )

    assert command == [str(runtime), "-m", "ai_guardian"]


def test_windows_keeps_pythonw_without_using_path_from_another_installation(tmp_path):
    scripts = tmp_path / "venv" / "Scripts"
    runtime = _executable(scripts / "python.exe")
    pythonw = _executable(scripts / "pythonw.exe")
    _executable(scripts / "ai-guardian.exe")

    command = _resolve_executable_command(
        platform_name="Windows",
        executable=str(runtime),
        which=lambda _name: str(tmp_path / "other" / "pythonw.exe"),
        scripts_dir=str(scripts),
    )

    assert command == [str(pythonw), "-m", "ai_guardian"]


def test_formats_paths_with_spaces_for_legacy_string_configuration(tmp_path):
    executable = str(tmp_path / "venv with spaces" / "bin" / "ai-guardian")

    assert _format_executable_command([executable], "Linux") == shlex.quote(executable)
    assert (
        _format_executable_command([executable, "-m", "ai_guardian"], "Linux")
        == f"{shlex.quote(executable)} -m ai_guardian"
    )


def test_parses_quoted_windows_module_fallback_without_losing_backslashes():
    assert _split_resolved_binary(r'"C:\Program Files\pythonw.exe" -m ai_guardian') == [
        r"C:\Program Files\pythonw.exe",
        "-m",
        "ai_guardian",
    ]


def test_parses_quoted_windows_console_script_without_losing_backslashes():
    assert _split_resolved_binary(r'"C:\Program Files\ai-guardian.exe"') == [
        r"C:\Program Files\ai-guardian.exe"
    ]
