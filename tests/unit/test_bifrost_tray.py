"""Tray contract tests for the bounded Bifrost installer action."""

from types import SimpleNamespace
from unittest import mock

from ai_guardian.tray.menu_builder import TrayMenuBuilder


class FakeMenuItem:
    def __init__(self, label, action=None, **kwargs):
        self.label = label
        self.action = action
        self.kwargs = kwargs


class FakeMenu:
    SEPARATOR = object()


def test_bifrost_menu_uses_one_bounded_form(monkeypatch):
    monkeypatch.setattr(
        "ai_guardian.tray.menu_builder.pystray",
        SimpleNamespace(Menu=FakeMenu, MenuItem=FakeMenuItem),
    )
    builder = TrayMenuBuilder(SimpleNamespace())
    monkeypatch.setattr(builder, "_capture_tray_screen_bounds", lambda _icon: None)
    start_form = mock.Mock()
    monkeypatch.setattr(builder, "_start_sandbox_form", start_form)

    item = builder._build_bifrost_menu_items()[0]
    getattr(item, "action")("icon", "item")

    assert getattr(item, "label") == "Bifrost middleware..."
    start_form.assert_called_once()
    fields = start_form.call_args.args[2]
    assert {field["name"] for field in fields} == {
        "release",
        "destination",
        "bifrost_version",
        "host_os",
        "architecture",
        "libc",
        "dry_run",
        "force",
    }
    assert (
        next(field for field in fields if field["name"] == "dry_run")["default"] is True
    )
    start_form.call_args.kwargs["on_cancel"]()


def test_bifrost_tray_worker_uses_shared_installer_and_reports_result(monkeypatch):
    class ImmediateThread:
        def __init__(self, target, **_kwargs):
            self.target = target

        def start(self):
            self.target()

    result = SimpleNamespace(dry_run=True)
    installer = mock.Mock()
    installer.install.return_value = result
    show_log = mock.Mock()
    monkeypatch.setattr(
        "ai_guardian.tray.menu_builder.threading.Thread", ImmediateThread
    )
    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.BifrostInstaller", lambda: installer
    )
    monkeypatch.setattr(
        "ai_guardian.bifrost_installer.format_install_result",
        lambda _result: "verified output",
    )
    monkeypatch.setattr("ai_guardian.tray.sandbox_dialog.show_sandbox_log", show_log)

    builder = TrayMenuBuilder(SimpleNamespace())
    assert builder._bifrost_install_lock.acquire(blocking=False)
    builder._run_bifrost_install(
        {
            "release": "v1.25.0",
            "destination": "/opt/bifrost/plugins",
            "bifrost_version": "2.6.0",
            "host_os": "auto",
            "architecture": "auto",
            "libc": "glibc",
            "dry_run": True,
            "force": False,
        },
        screen_bounds=None,
    )

    installer.install.assert_called_once_with(
        release="v1.25.0",
        destination="/opt/bifrost/plugins",
        bifrost_version="2.6.0",
        host_os=None,
        architecture=None,
        libc="glibc",
        dry_run=True,
        force=False,
    )
    assert show_log.call_args.args[:3] == (
        "Bifrost middleware dry run",
        "The release and host tuple were verified. No files were written.",
        "verified output",
    )
    assert builder._bifrost_install_lock.acquire(blocking=False)
    builder._bifrost_install_lock.release()
