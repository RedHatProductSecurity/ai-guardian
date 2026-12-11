"""Bifrost installer user-experience and security-boundary contracts."""

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from ai_guardian.bifrost_installer import (
    BifrostHost,
    BifrostInstallResult,
    format_install_result,
)
from ai_guardian.cli import main


def test_user_experience_installation_does_not_claim_registration_or_protection():
    """
    USER EXPERIENCE: verified asset install -> explicit lifecycle boundaries.

    The operator sees that AI Guardian installed bytes, but must separately
    register/reload Bifrost and verify runtime protection.
    """
    result = BifrostInstallResult(
        release="v1.25.0",
        host=BifrostHost("linux", "amd64", "glibc"),
        artifact="ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so",
        destination=Path("/opt/bifrost/plugins"),
        plugin_path=Path(
            "/opt/bifrost/plugins/ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so"
        ),
        checksum_path=Path(
            "/opt/bifrost/plugins/ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so.sha256"
        ),
        sha256="a" * 64,
        dry_run=False,
        downloaded=True,
        installed=True,
        already_installed=False,
        bifrost_version="2.6.0",
        bifrost_revision="172617bb045c6f43d697843c115e64f0155ed143",
        go_version="1.27.4",
        registration_snippet=json.dumps({"plugins": []}),
        daemon_prerequisites=("Start and check an AI Guardian daemon.",),
    )

    output = format_install_result(result)

    assert "installed: installed" in output
    assert "registered: not performed" in output
    assert "protection verified: not verified" in output
    assert "no gateway config was changed" in output


def test_user_experience_cli_json_preserves_boundary_statuses(
    monkeypatch, capsys, tmp_path
):
    """
    USER EXPERIENCE: machine-readable install result -> no implicit service action.

    JSON consumers receive the same three-state boundary and can decide whether
    to perform their separately authorized Bifrost lifecycle operation.
    """
    result = SimpleNamespace(
        to_dict=lambda: {
            "installed": True,
            "registered": False,
            "protection_verified": False,
            "statuses": {
                "installed": "installed",
                "registered": "not performed",
                "protection verified": "not verified",
            },
        }
    )
    installer = SimpleNamespace(install=mock.Mock(return_value=result))
    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.BifrostInstaller", lambda: installer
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

    assert main() == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["registered"] is False
    assert payload["protection_verified"] is False
    assert payload["statuses"]["installed"] == "installed"
