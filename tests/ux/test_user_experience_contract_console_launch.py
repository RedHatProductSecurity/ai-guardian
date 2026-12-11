"""Console links use the registered desktop handler and foreground the browser.

Manual check: select a desktop-ID browser on KDE/GNOME, start the CLI console,
then open local and remote daemon Console or Violations links, including with
the browser minimized. The same local web console should open and be restored
in the foreground without depending on the desktop ID being a command on PATH.
"""

import subprocess
from unittest.mock import Mock, call, patch

import pytest

from ai_guardian.tray.menu import open_violation_detail, open_web_console


@pytest.mark.parametrize(
    "daemon,page,path",
    [("", "", "/"), ("remote-daemon", "health-check", "/remote-daemon/health-check")],
)
def test_local_and_remote_console_use_desktop_handler_not_legacy_kde_opener(
    tmp_path, daemon, page, path
):
    (tmp_path / "web-console.port").write_text("35931", encoding="utf-8")
    with (
        patch("ai_guardian.config.utils.get_state_dir", return_value=tmp_path),
        patch("ai_guardian.desktop_utils.platform.system", return_value="Linux"),
        patch(
            "ai_guardian.desktop_utils.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as launch,
        patch("ai_guardian.desktop_utils._get_default_browser") as guess,
        patch("ai_guardian.desktop_utils.webbrowser.open") as legacy,
        patch("ai_guardian.desktop_utils._raise_browser_window"),
    ):
        assert open_web_console(daemon, page) is True
    expected = "http://127.0.0.1:35931" + ("" if path == "/" else path)
    launch.assert_called_once_with(
        ["gio", "open", expected], capture_output=True, timeout=5
    )
    guess.assert_not_called()
    legacy.assert_not_called()


@pytest.mark.parametrize("daemon", ["", "remote-daemon"])
def test_console_does_not_report_success_when_browser_launch_declines(tmp_path, daemon):
    (tmp_path / "web-console.port").write_text("35931", encoding="utf-8")
    with (
        patch("ai_guardian.config.utils.get_state_dir", return_value=tmp_path),
        patch("ai_guardian.desktop_utils.open_url", return_value=False),
    ):
        assert open_web_console(daemon) is False


@pytest.mark.parametrize("contents", [None, "not-a-port"])
def test_missing_console_port_does_not_launch_an_unrelated_browser(tmp_path, contents):
    if contents is not None:
        (tmp_path / "web-console.port").write_text(contents, encoding="utf-8")
    with (
        patch("ai_guardian.config.utils.get_state_dir", return_value=tmp_path),
        patch("ai_guardian.desktop_utils.open_url") as launch,
    ):
        assert open_web_console() is False
    launch.assert_not_called()


def test_console_and_violation_links_share_the_foreground_browser_launcher(
    tmp_path, monkeypatch
):
    (tmp_path / "web-console.port").write_text("35931", encoding="utf-8")
    browser = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.config.utils.get_state_dir", lambda: tmp_path)
    monkeypatch.setattr("ai_guardian.tray.menu._is_web_console_ready", lambda _: True)
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url", browser)

    assert open_web_console("remote-daemon", "violations") is True
    assert open_violation_detail("remote-daemon", "viol_0123456789abcdef") is True

    assert browser.call_args_list == [
        call("http://127.0.0.1:35931/remote-daemon/violations"),
        call(
            "http://127.0.0.1:35931/remote-daemon/violation-detail"
            "?id=viol_0123456789abcdef"
        ),
    ]


@pytest.mark.parametrize("opened", [True, False])
def test_tray_console_launch_failure_has_a_visible_notification(opened):
    from ai_guardian.tray.menu_builder import TrayMenuBuilder

    menu = TrayMenuBuilder(None)
    with (
        patch("ai_guardian.tray.menu.open_web_console", return_value=opened),
        patch(
            "ai_guardian.tray.menu_builder.tray_notifications.show_notification"
        ) as notify,
    ):
        assert menu._open_console_page("remote-daemon") is opened
    if opened:
        notify.assert_not_called()
    else:
        notify.assert_called_once_with(
            "Console Unavailable",
            "The Console page could not be opened. Start the Console from the tray or verify the desktop browser handler.",
        )


def test_tray_console_missing_marker_uses_neutral_failure_notification(tmp_path):
    from ai_guardian.tray.menu_builder import TrayMenuBuilder

    with (
        patch("ai_guardian.config.utils.get_state_dir", return_value=tmp_path),
        patch(
            "ai_guardian.tray.menu_builder.tray_notifications.show_notification"
        ) as notify,
    ):
        menu = TrayMenuBuilder(None)
        assert menu._open_console_page() is False
    notify.assert_called_once_with(
        "Console Unavailable",
        "The Console page could not be opened. Start the Console from the tray or verify the desktop browser handler.",
    )
