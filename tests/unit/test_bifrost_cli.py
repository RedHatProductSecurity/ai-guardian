"""CLI contract tests for the Bifrost middleware installer."""

import json
import sys
from types import SimpleNamespace
from unittest import mock

import pytest

from ai_guardian.cli import main
from ai_guardian.bifrost_installer import BifrostInstallError


def test_bifrost_is_not_a_top_level_command(monkeypatch):
    monkeypatch.setattr(sys, "argv", ["ai-guardian", "bifrost", "install"])

    with pytest.raises(SystemExit) as exc_info:
        main()

    assert exc_info.value.code == 2


def test_bifrost_install_does_not_autostart_daemon(monkeypatch, capsys, tmp_path):
    install = mock.Mock(
        return_value=SimpleNamespace(
            to_dict=lambda: {
                "installed": True,
                "registered": False,
                "protection_verified": False,
            }
        )
    )
    fake_installer = SimpleNamespace(install=install)
    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.BifrostInstaller",
        lambda: fake_installer,
    )
    autostart = mock.Mock()
    monkeypatch.setattr("ai_guardian.cli._ensure_daemon_started", autostart)
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ai-guardian",
            "setup",
            "--middleware",
            "bifrost",
            "install",
            "--release",
            "v1.25.0",
            "--destination",
            str(tmp_path / "plugins"),
            "--bifrost-version",
            "2.6.0",
            "--json",
        ],
    )

    assert main() == 0
    autostart.assert_not_called()
    install.assert_called_once_with(
        release="v1.25.0",
        destination=str(tmp_path / "plugins"),
        bifrost_version="2.6.0",
        host_os=None,
        architecture=None,
        libc="glibc",
        dry_run=False,
        force=False,
    )
    assert json.loads(capsys.readouterr().out)["installed"] is True


def test_bifrost_install_errors_are_machine_readable(monkeypatch, capsys, tmp_path):
    def fail(**_kwargs):
        raise BifrostInstallError("checksum mismatch")

    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.BifrostInstaller",
        lambda: SimpleNamespace(install=fail),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "ai-guardian",
            "setup",
            "--middleware",
            "bifrost",
            "install",
            "--release",
            "v1.25.0",
            "--destination",
            str(tmp_path / "plugins"),
            "--bifrost-version",
            "2.6.0",
            "--json",
        ],
    )

    assert main() == 1
    assert json.loads(capsys.readouterr().out) == {"error": "checksum mismatch"}
