"""Installer summaries consume only the stable first CLI version line."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
VERSION_OUTPUT = (
    "ai-guardian 1.24.0-dev\n"
    "Source owner: example-org\nSource branch: feature/build-info\n"
    "Wheel: ai_guardian-1.24.0.dev0-py3-none-any.whl\n"
)


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="install.sh is POSIX-only; Windows installer coverage uses install.ps1",
)
@pytest.mark.parametrize("mode", ["uv", "pip"])
def test_bash_installer_uses_only_first_version_line(tmp_path, mode):
    stub = tmp_path / "version-stub"
    stub.write_text(
        "#!/bin/sh\ncat <<'EOF'\n" + VERSION_OUTPUT + "EOF\n", encoding="utf-8"
    )
    stub.chmod(0o700)
    assignments = [
        line.strip()
        for line in (ROOT / "install.sh").read_text().splitlines()
        if line.strip().startswith("AG_VERSION=")
    ]
    assignment = assignments[0 if mode == "uv" else 1]
    result = subprocess.run(
        ["bash", "-c", assignment + '\nprintf "%s" "$AG_VERSION"'],
        env={**os.environ, "AG_CMD": str(stub)},
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout == "1.24.0-dev"


def test_powershell_installer_selects_first_line_before_extracting_version():
    line = next(
        line
        for line in (ROOT / "install.ps1").read_text().splitlines()
        if line.startswith("$AgVersion =")
    )
    assert line.index("Select-Object -First 1") < line.index("ForEach-Object")


def test_powershell_installer_uses_only_first_version_line():
    powershell = shutil.which("pwsh") or shutil.which("powershell")
    if powershell is None:
        pytest.skip("PowerShell is not installed")
    assignment = next(
        line
        for line in (ROOT / "install.ps1").read_text().splitlines()
        if line.startswith("$AgVersion =")
    )
    synthetic = (
        "@(" + ",".join(repr(line) for line in VERSION_OUTPUT.splitlines()) + ")"
    )
    command = assignment.replace("& $Python -m ai_guardian --version 2>&1", synthetic)
    result = subprocess.run(
        [powershell, "-NoProfile", "-Command", command + "\nWrite-Output $AgVersion"],
        capture_output=True,
        text=True,
        check=True,
    )
    assert result.stdout.strip() == "1.24.0-dev"
