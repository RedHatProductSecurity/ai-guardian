"""Silverblue tray documentation and qualification UX contract (#2939).

The manual checklist in ``docs/FEDORA_SILVERBLUE_TRAY.md`` requires a real
Silverblue GNOME/Wayland host. These tests only verify that the published guide
does not turn an external user report or a non-Silverblue repository workspace
into an unsupported certification claim.
"""

from pathlib import Path


def test_silverblue_guide_is_discoverable_and_keeps_qualification_boundary():
    """DOCUMENTATION: host recipe is linked and unqualified gaps stay explicit."""
    root = Path(__file__).parents[2]
    guide = (root / "docs/FEDORA_SILVERBLUE_TRAY.md").read_text(encoding="utf-8")
    tray = (root / "docs/MULTI_DAEMON_TRAY.md").read_text(encoding="utf-8")
    index = (root / "docs/README.md").read_text(encoding="utf-8")
    mkdocs = (root / "mkdocs.yml").read_text(encoding="utf-8")
    changelog = (root / "CHANGELOG.md").read_text(encoding="utf-8")
    normalized = " ".join(guide.split())

    assert "FEDORA_SILVERBLUE_TRAY.md" in tray
    assert "FEDORA_SILVERBLUE_TRAY.md" in index
    assert "FEDORA_SILVERBLUE_TRAY.md" in mkdocs
    assert "Silverblue / Atomic desktop tray guide (#2939)" in changelog

    assert "sudo rpm-ostree install" in normalized
    assert "/usr/bin/python3 -m venv --system-site-packages" in normalized
    assert "uv tool install --reinstall ai-guardian --with PyGObject" in normalized
    assert "Sarahbx uv/PyGObject recovery" in normalized
    assert "separately installed PyGObject package" in normalized
    assert "Toolbox and Distrobox" in normalized
    assert "Fedora Silverblue with GNOME and Wayland" in normalized
    assert (
        "No live Silverblue graphical test was run in this repository workspace"
        in normalized
    )
    assert "Fedora/Silverblue release | Not recorded in the report" in normalized
    assert "do not substitute bootc commands" in normalized.lower()
    assert (
        "gnome-extensions enable appindicatorsupport@rgcjonas.gmail.com" in normalized
    )
    assert "sudo dnf install" not in normalized


def test_silverblue_guide_covers_host_launcher_and_update_checks():
    """DOCUMENTATION: desktop launch and deployment updates remain testable."""
    root = Path(__file__).parents[2]
    guide = (root / "docs/FEDORA_SILVERBLUE_TRAY.md").read_text(encoding="utf-8")
    normalized = " ".join(guide.split())

    for phrase in (
        "tray --install --autostart",
        "~/.config/autostart/ai-guardian-tray.desktop",
        "host interpreter",
        "rpm-ostree status",
        "Apply an OS deployment update",
        "Open the tray Console action",
        "Pause...",
        "Daemon availability and tray availability are independent",
    ):
        assert phrase in normalized
