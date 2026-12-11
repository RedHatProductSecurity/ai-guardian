"""Unit tests for desktop_utils module."""

import subprocess
import webbrowser
import unittest
from unittest.mock import MagicMock, patch

from ai_guardian.desktop_utils import (
    _get_default_browser,
    _try_kdotool,
    _try_xdotool,
    _try_wmctrl,
    open_url,
)


class TestGetDefaultBrowser(unittest.TestCase):

    @patch("shutil.which", return_value="/usr/bin/firefox")
    @patch("subprocess.run")
    def test_returns_browser_name(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="firefox.desktop\n")
        self.assertEqual(_get_default_browser(), "firefox")
        mock_which.assert_called_once_with("firefox")

    @patch("shutil.which", return_value="/usr/bin/google-chrome")
    @patch("subprocess.run")
    def test_chrome_desktop_file(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="google-chrome.desktop\n")
        self.assertEqual(_get_default_browser(), "google-chrome")

    @patch("subprocess.run")
    def test_returns_none_when_xdg_settings_missing(self, mock_run):
        mock_run.side_effect = FileNotFoundError
        self.assertIsNone(_get_default_browser())

    @patch("subprocess.run")
    def test_returns_none_on_timeout(self, mock_run):
        mock_run.side_effect = subprocess.TimeoutExpired("xdg-settings", 3)
        self.assertIsNone(_get_default_browser())

    @patch("subprocess.run")
    def test_returns_none_for_non_desktop_output(self, mock_run):
        mock_run.return_value = MagicMock(stdout="")
        self.assertIsNone(_get_default_browser())

    @patch("shutil.which", return_value=None)
    @patch("subprocess.run")
    def test_returns_none_when_browser_not_in_path(self, mock_run, mock_which):
        mock_run.return_value = MagicMock(stdout="org.mozilla.firefox.desktop\n")
        self.assertIsNone(_get_default_browser())


class TestTryKdotool(unittest.TestCase):

    @patch("subprocess.run")
    def test_returns_true_on_success(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0)
        self.assertTrue(_try_kdotool())

    @patch("subprocess.run")
    def test_returns_false_when_window_activation_fails(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1)
        self.assertFalse(_try_kdotool())

    @patch("subprocess.run", side_effect=FileNotFoundError)
    def test_returns_false_when_not_installed(self, mock_run):
        self.assertFalse(_try_kdotool())

    @patch("subprocess.run", side_effect=subprocess.TimeoutExpired("kdotool", 3))
    def test_returns_false_on_timeout(self, mock_run):
        self.assertFalse(_try_kdotool())


class TestTryXdotool(unittest.TestCase):

    @patch("subprocess.run")
    def test_returns_true_on_success(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0)
        self.assertTrue(_try_xdotool())

    @patch("subprocess.run")
    def test_returns_false_when_window_activation_fails(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1)
        self.assertFalse(_try_xdotool())

    @patch("subprocess.run", side_effect=FileNotFoundError)
    def test_returns_false_when_not_installed(self, mock_run):
        self.assertFalse(_try_xdotool())

    @patch("subprocess.run", side_effect=subprocess.TimeoutExpired("xdotool", 3))
    def test_returns_false_on_timeout(self, mock_run):
        self.assertFalse(_try_xdotool())


class TestTryWmctrl(unittest.TestCase):

    @patch("subprocess.run")
    def test_returns_true_on_first_match(self, mock_run):
        mock_run.return_value = MagicMock(returncode=0)
        self.assertTrue(_try_wmctrl())
        mock_run.assert_called_once()

    @patch("subprocess.run", side_effect=FileNotFoundError)
    def test_returns_false_when_not_installed(self, mock_run):
        self.assertFalse(_try_wmctrl())

    @patch("subprocess.run")
    def test_tries_multiple_browsers(self, mock_run):
        mock_run.return_value = MagicMock(returncode=1)
        self.assertFalse(_try_wmctrl())
        self.assertEqual(mock_run.call_count, 4)


class TestOpenUrl(unittest.TestCase):

    @patch("ai_guardian.desktop_utils.threading.Thread")
    def test_browser_activation_thread_survives_detached_worker_exit(self, mock_thread):
        from ai_guardian.desktop_utils import _raise_browser_window

        _raise_browser_window(delay=0.25)

        assert mock_thread.call_args.kwargs["daemon"] is False
        mock_thread.return_value.start.assert_called_once_with()

    @patch("ai_guardian.desktop_utils.webbrowser")
    @patch("ai_guardian.desktop_utils.platform")
    def test_non_linux_uses_webbrowser(self, mock_platform, mock_wb):
        mock_platform.system.return_value = "Darwin"
        open_url("http://localhost:8080")
        mock_wb.open.assert_called_once_with("http://localhost:8080")

    @patch("ai_guardian.desktop_utils._raise_browser_window")
    @patch("ai_guardian.desktop_utils.webbrowser")
    @patch("ai_guardian.desktop_utils.subprocess.run", side_effect=FileNotFoundError)
    @patch("ai_guardian.desktop_utils.subprocess.Popen")
    @patch("ai_guardian.desktop_utils._get_default_browser", return_value="firefox")
    @patch("ai_guardian.desktop_utils.platform")
    def test_linux_launches_browser_and_raises(
        self, mock_platform, mock_get_browser, mock_popen, mock_run, mock_wb, mock_raise
    ):
        mock_platform.system.return_value = "Linux"
        open_url("http://localhost:8080")
        mock_popen.assert_called_once_with(["firefox", "http://localhost:8080"])
        mock_wb.open.assert_not_called()
        mock_raise.assert_called_once()

    @patch("ai_guardian.desktop_utils._raise_browser_window")
    @patch("ai_guardian.desktop_utils.webbrowser")
    @patch("ai_guardian.desktop_utils.subprocess.run", side_effect=FileNotFoundError)
    @patch("ai_guardian.desktop_utils._get_default_browser", return_value=None)
    @patch("ai_guardian.desktop_utils.platform")
    def test_linux_falls_back_when_browser_unknown(
        self, mock_platform, mock_get_browser, mock_run, mock_wb, mock_raise
    ):
        mock_platform.system.return_value = "Linux"
        open_url("http://localhost:8080")
        mock_wb.open.assert_called_once_with("http://localhost:8080")
        mock_raise.assert_called_once()

    @patch("ai_guardian.desktop_utils._raise_browser_window")
    @patch("ai_guardian.desktop_utils.webbrowser")
    @patch("ai_guardian.desktop_utils.subprocess.run", side_effect=FileNotFoundError)
    @patch("ai_guardian.desktop_utils.subprocess.Popen", side_effect=OSError)
    @patch("ai_guardian.desktop_utils._get_default_browser", return_value="firefox")
    @patch("ai_guardian.desktop_utils.platform")
    def test_linux_falls_back_on_launch_failure(
        self, mock_platform, mock_get_browser, mock_popen, mock_run, mock_wb, mock_raise
    ):
        mock_platform.system.return_value = "Linux"
        open_url("http://localhost:8080")
        mock_wb.open.assert_called_once_with("http://localhost:8080")
        mock_raise.assert_called_once()


def test_gio_launches_registered_desktop_handler_without_executable_name_guessing():
    url = "http://127.0.0.1:35931/daemon-name/health-check"
    with (
        patch("ai_guardian.desktop_utils.platform.system", return_value="Linux"),
        patch(
            "ai_guardian.desktop_utils.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
        patch("ai_guardian.desktop_utils._get_default_browser") as browser,
        patch("ai_guardian.desktop_utils.webbrowser.open") as fallback,
        patch("ai_guardian.desktop_utils._raise_browser_window") as raise_window,
    ):
        assert open_url(url) is True
    run.assert_called_once_with(["gio", "open", url], capture_output=True, timeout=5)
    browser.assert_not_called()
    fallback.assert_not_called()
    raise_window.assert_called_once()


def test_gio_nonzero_uses_native_browser_without_shell_or_raw_diagnostics(capsys):
    url = "http://127.0.0.1:35931/"
    with (
        patch("ai_guardian.desktop_utils.platform.system", return_value="Linux"),
        patch(
            "ai_guardian.desktop_utils.subprocess.run",
            return_value=subprocess.CompletedProcess([], 1, b"", b"private diagnostic"),
        ),
        patch("ai_guardian.desktop_utils._get_default_browser", return_value="firefox"),
        patch("ai_guardian.desktop_utils.subprocess.Popen") as launch,
        patch("ai_guardian.desktop_utils._raise_browser_window"),
    ):
        assert open_url(url) is True
    launch.assert_called_once_with(["firefox", url])
    assert capsys.readouterr().err == ""


def test_gio_timeout_does_not_start_a_second_browser(caplog):
    url = "http://127.0.0.1:35931/private-route"
    with (
        patch("ai_guardian.desktop_utils.platform.system", return_value="Linux"),
        patch(
            "ai_guardian.desktop_utils.subprocess.run",
            side_effect=subprocess.TimeoutExpired(["gio", "open", url], 5),
        ),
        patch("ai_guardian.desktop_utils._get_default_browser") as browser,
        patch("ai_guardian.desktop_utils.webbrowser.open") as fallback,
        patch("ai_guardian.desktop_utils._raise_browser_window") as raise_window,
    ):
        assert open_url(url) is False
    browser.assert_not_called()
    fallback.assert_not_called()
    raise_window.assert_not_called()
    assert url not in caplog.text


def test_linux_all_launchers_decline_reports_failure_without_raising():
    with (
        patch("ai_guardian.desktop_utils.platform.system", return_value="Linux"),
        patch(
            "ai_guardian.desktop_utils.subprocess.run", side_effect=FileNotFoundError
        ),
        patch("ai_guardian.desktop_utils._get_default_browser", return_value=None),
        patch("ai_guardian.desktop_utils.webbrowser.open", return_value=False),
        patch("ai_guardian.desktop_utils._raise_browser_window") as raise_window,
    ):
        assert open_url("http://127.0.0.1:35931/") is False
    raise_window.assert_not_called()


def test_browser_exception_does_not_abort_console_startup(caplog):
    with (
        patch("ai_guardian.desktop_utils.platform.system", return_value="Darwin"),
        patch(
            "ai_guardian.desktop_utils.webbrowser.open",
            side_effect=webbrowser.Error("private diagnostic"),
        ),
    ):
        assert open_url("http://127.0.0.1:35931/private-route") is False
    assert "private" not in caplog.text


if __name__ == "__main__":
    unittest.main()
