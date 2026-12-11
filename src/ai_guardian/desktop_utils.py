"""Desktop integration utilities for opening browser URLs."""

from __future__ import annotations

import platform
import logging
import subprocess
import threading
import time
import webbrowser
from collections.abc import Callable

_BROWSER_CLASSES = "firefox|chrom|brave|vivaldi|opera|msedge"
logger = logging.getLogger(__name__)


def open_url(url: str) -> bool:
    """Open *url* in the default browser and focus its window on Linux.

    On KDE/GNOME the browser may stay minimized after ``xdg-open``
    navigates to the URL.  This function opens the URL normally, then
    attempts to restore and focus the browser window using
    (in order): ``kdotool`` (KDE Wayland), ``xdotool`` (X11), or
    ``wmctrl`` (X11).  Silently continues if none is installed.  The
    bounded focus handoff uses a non-daemon thread so detached notification
    workers do not exit before the browser can be restored.

    Resolve Linux desktop handlers through GIO, including Flatpak/desktop IDs
    which are not executable names. Return whether a launcher accepted the URL,
    not a claim that a window was visibly rendered.
    """
    if platform.system() == "Linux":
        try:
            result = subprocess.run(
                ["gio", "open", url],
                capture_output=True,
                timeout=5,
            )
            if result.returncode == 0:
                _raise_browser_window()
                return True
        except subprocess.TimeoutExpired:
            # A timed-out launcher may already have opened a window.
            logger.warning("Browser launch timed out; not launching a second browser")
            return False
        except OSError:
            logger.debug("Desktop application launcher is unavailable")
        browser = _get_default_browser()
        if browser:
            try:
                subprocess.Popen([browser, url])
            except OSError:
                opened = _open_with_webbrowser(url)
            else:
                opened = True
        else:
            opened = _open_with_webbrowser(url)
        if opened:
            _raise_browser_window()
        else:
            logger.warning("No browser launcher accepted the requested page")
        return opened

    return _open_with_webbrowser(url)


def _open_with_webbrowser(url: str) -> bool:
    try:
        return bool(webbrowser.open(url))
    except (OSError, webbrowser.Error):
        logger.warning("The default browser could not be launched")
        return False


def open_url_after_startup(
    url: str, on_failure: Callable[[], None] | None = None
) -> None:
    """Launch outside NiceGUI startup without blocking its server/event loop."""
    import asyncio

    from nicegui import background_tasks

    async def launch():
        await asyncio.sleep(0.1)
        if await asyncio.to_thread(open_url, url) is False and on_failure is not None:
            on_failure()

    background_tasks.create(launch(), name="open-desktop-browser")


def _raise_browser_window(delay: float = 0.5) -> None:
    """Try to restore and focus the browser window after a short delay."""
    threading.Thread(target=_activate, args=(delay,), daemon=False).start()


def _activate(delay: float) -> None:
    time.sleep(delay)
    if _try_kdotool():
        return
    if _try_xdotool():
        return
    _try_wmctrl()


def _try_kdotool() -> bool:
    try:
        result = subprocess.run(
            [
                "kdotool",
                "search",
                "--class",
                _BROWSER_CLASSES,
                "windowstate",
                "--remove",
                "MINIMIZED",
                "windowactivate",
            ],
            capture_output=True,
            timeout=3,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    except Exception:
        return False


def _try_xdotool() -> bool:
    try:
        result = subprocess.run(
            [
                "xdotool",
                "search",
                "--limit",
                "1",
                "--class",
                _BROWSER_CLASSES,
                "windowmap",
                "windowactivate",
            ],
            capture_output=True,
            timeout=3,
        )
        return result.returncode == 0
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    except Exception:
        return False


def _try_wmctrl() -> bool:
    for name in ("firefox", "chrome", "chromium", "brave"):
        try:
            result = subprocess.run(
                ["wmctrl", "-xa", name],
                capture_output=True,
                timeout=3,
            )
            if result.returncode == 0:
                return True
        except FileNotFoundError:
            return False
        except Exception:
            continue
    return False


def _get_default_browser() -> str | None:
    """Return the default browser executable name, or ``None``."""
    import shutil

    try:
        result = subprocess.run(
            ["xdg-settings", "get", "default-web-browser"],
            capture_output=True,
            text=True,
            timeout=3,
        )
        desktop = result.stdout.strip()
        if not desktop.endswith(".desktop"):
            return None
        name = desktop.removesuffix(".desktop")
        if shutil.which(name):
            return name
    except (OSError, subprocess.TimeoutExpired):
        pass  # intentionally silent — subprocess may fail
    return None
