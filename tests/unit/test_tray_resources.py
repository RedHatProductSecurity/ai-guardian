"""Tests for the daemon-independent tray Resources submenu."""

from types import SimpleNamespace
from unittest import mock

import pytest

from ai_guardian.daemon.discovery import DaemonTarget
from ai_guardian.tray.app import DaemonTray
from ai_guardian.tray.menu import build_resources_menu, get_resource_urls


class FakeMenu:
    """Small pystray.Menu replacement that keeps nested items inspectable."""

    SEPARATOR = object()

    def __init__(self, *items):
        self.items = items


class FakeMenuItem:
    """Small pystray.MenuItem replacement for callback assertions."""

    def __init__(self, label, action=None, **kwargs):
        self.label = label
        self.action = action
        self.kwargs = kwargs

    @property
    def submenu(self):
        return self.action if isinstance(self.action, FakeMenu) else None


FAKE_PYSTRAY = SimpleNamespace(Menu=FakeMenu, MenuItem=FakeMenuItem)


@pytest.mark.parametrize(
    ("version", "docs_url", "pypi_url"),
    [
        (
            "1.24.0-dev",
            "https://ai-guardian.readthedocs.io/en/latest/",
            "https://pypi.org/project/ai-guardian/",
        ),
        (
            "1.24.0.dev0+nightly.0123456789ab",
            "https://ai-guardian.readthedocs.io/en/latest/",
            "https://pypi.org/project/ai-guardian/",
        ),
        (
            "1.24.0",
            "https://ai-guardian.readthedocs.io/en/v1.24.0/",
            "https://pypi.org/project/ai-guardian/1.24.0/",
        ),
    ],
)
def test_resource_urls_use_the_installed_build_policy(version, docs_url, pypi_url):
    urls = dict(get_resource_urls(version))

    assert urls == {
        "Ask anything in NotebookLM": (
            "https://notebook.google.com/notebook/9b78ebca-d327-4df7-8f2e-64e518f2ddcb"
        ),
        "Documentation": docs_url,
        "GitHub repository": "https://github.com/RedHatProductSecurity/ai-guardian",
        "PyPI": pypi_url,
    }


def test_resource_menu_preserves_order_and_uses_default_browser_helper(monkeypatch):
    opener = mock.Mock()
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url", opener)

    resources = build_resources_menu(FAKE_PYSTRAY, "1.24.0")

    assert [item.label for item in resources.items] == [
        "Ask anything in NotebookLM",
        "Documentation",
        "GitHub repository",
        "PyPI",
    ]

    for item in resources.items:
        item.action("icon", item)

    assert opener.call_args_list == [
        mock.call(
            "https://notebook.google.com/notebook/9b78ebca-d327-4df7-8f2e-64e518f2ddcb"
        ),
        mock.call("https://ai-guardian.readthedocs.io/en/v1.24.0/"),
        mock.call("https://github.com/RedHatProductSecurity/ai-guardian"),
        mock.call("https://pypi.org/project/ai-guardian/1.24.0/"),
    ]


@pytest.mark.parametrize(
    ("targets", "about_enabled"),
    [
        ([], False),
        ([DaemonTarget(name="local", runtime="local", status="running")], True),
    ],
)
def test_resources_are_above_about_without_changing_about_availability(
    targets, about_enabled
):
    tray = DaemonTray(
        get_stats_callback=lambda: {},
        stop_callback=lambda: None,
        pause_callback=lambda _minutes: None,
    )
    tray._targets = targets
    tray._can_autostart_daemon = mock.Mock(return_value=False)

    with (
        mock.patch("ai_guardian.tray.app.pystray", FAKE_PYSTRAY),
        mock.patch.object(tray, "_build_ssh_menu_items", return_value=[]),
        mock.patch.object(
            tray._menu, "_build_single_daemon_menu_items", return_value=[]
        ),
        mock.patch.object(
            tray._plugins, "_build_single_daemon_plugin_items", return_value=[]
        ),
        mock.patch.object(
            tray._menu, "_build_single_daemon_daemon_items", return_value=[]
        ),
        mock.patch.object(
            tray._menu, "_build_multi_daemon_menu_items", return_value=[]
        ),
        mock.patch.object(
            tray._menu, "_build_sandbox_runtime_menu_items", return_value=[]
        ),
        mock.patch.object(tray._plugins, "_build_global_plugin_items", return_value=[]),
        mock.patch.object(tray._menu, "_build_ide_setup_menu_items", return_value=[]),
    ):
        menu = tray._build_tray_menu()

    resources_index = next(
        index
        for index, item in enumerate(menu.items)
        if isinstance(item, FakeMenuItem) and item.label == "Resources"
    )
    about_index = next(
        index
        for index, item in enumerate(menu.items)
        if isinstance(item, FakeMenuItem) and callable(item.label)
    )
    about_item = menu.items[about_index]

    assert about_index == resources_index + 1
    assert about_item.kwargs["enabled"](None) is about_enabled
    assert [item.label for item in menu.items[resources_index].submenu.items] == [
        "Ask anything in NotebookLM",
        "Documentation",
        "GitHub repository",
        "PyPI",
    ]


def test_resources_stays_in_root_when_daemon_submenus_are_present():
    tray = DaemonTray(
        get_stats_callback=lambda: {},
        stop_callback=lambda: None,
        pause_callback=lambda _minutes: None,
    )
    daemon_item = FakeMenuItem(
        "local daemon",
        FakeMenu(FakeMenuItem("Status")),
    )
    tray._can_autostart_daemon = mock.Mock(return_value=False)

    with (
        mock.patch("ai_guardian.tray.app.pystray", FAKE_PYSTRAY),
        mock.patch.object(tray, "_build_ssh_menu_items", return_value=[]),
        mock.patch.object(
            tray._menu, "_build_single_daemon_menu_items", return_value=[]
        ),
        mock.patch.object(
            tray._plugins, "_build_single_daemon_plugin_items", return_value=[]
        ),
        mock.patch.object(
            tray._menu, "_build_single_daemon_daemon_items", return_value=[]
        ),
        mock.patch.object(
            tray._menu,
            "_build_multi_daemon_menu_items",
            return_value=[daemon_item],
        ),
        mock.patch.object(
            tray._menu, "_build_sandbox_runtime_menu_items", return_value=[]
        ),
        mock.patch.object(tray._plugins, "_build_global_plugin_items", return_value=[]),
        mock.patch.object(tray._menu, "_build_ide_setup_menu_items", return_value=[]),
    ):
        menu = tray._build_tray_menu()

    resources = next(
        item
        for item in menu.items
        if isinstance(item, FakeMenuItem) and item.label == "Resources"
    )
    assert resources.submenu is not None
    assert daemon_item.submenu is not None
    assert all(item.label != "Resources" for item in daemon_item.submenu.items)
