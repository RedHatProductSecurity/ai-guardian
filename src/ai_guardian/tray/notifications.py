"""
Tray notification, version checking, and upgrade utility functions.

Split from tray.py (Issue #1492) to separate health monitoring helpers
from tray lifecycle and menu construction.

All functions are stateless or static — state management remains on DaemonTray.
"""

import logging
import re
import subprocess
import threading

logger = logging.getLogger(__name__)

_SAFE_EVENT_ID_RE = re.compile(r"^viol_[0-9a-fA-F]{8,64}$", re.ASCII)
TEST_NOTIFICATION_PREFIX = "TEST — "
_MAX_NOTIFICATION_WORKERS = 32
_NOTIFICATION_WORKER_TIMEOUT = 310
_NOTIFICATION_WORKER_SLOTS = threading.BoundedSemaphore(_MAX_NOTIFICATION_WORKERS)


def format_notification_title(title: str, *, test_notification: bool = False) -> str:
    """Mark an explicitly requested test notification without changing alerts."""
    if not test_notification or title.startswith(TEST_NOTIFICATION_PREFIX):
        return title
    return f"{TEST_NOTIFICATION_PREFIX}{title}"


def _safe_click_target(click_target):
    """Return a validated ``(daemon_name, violation_id)`` action target."""
    if not isinstance(click_target, (tuple, list)) or len(click_target) != 2:
        return None
    daemon_name, violation_id = click_target
    if (
        not isinstance(daemon_name, str)
        or not daemon_name
        or len(daemon_name) > 128
        or any(not character.isprintable() for character in daemon_name)
        or not isinstance(violation_id, str)
        or not _SAFE_EVENT_ID_RE.fullmatch(violation_id)
    ):
        return None
    return daemon_name, violation_id


def _release_notification_worker(process):
    try:
        process.wait(timeout=_NOTIFICATION_WORKER_TIMEOUT)
    except subprocess.TimeoutExpired:
        logger.warning("Clickable violation notification exceeded its timeout")
        try:
            process.kill()
        except (OSError, subprocess.SubprocessError):
            pass  # intentionally silent — the worker is already being reclaimed
        try:
            process.wait(timeout=5)
        except (OSError, subprocess.SubprocessError, subprocess.TimeoutExpired):
            pass  # intentionally silent — the worker may have exited concurrently
    finally:
        _NOTIFICATION_WORKER_SLOTS.release()


def _spawn_detached_violation_notification(title, message, click_target):
    """Run the action-capable notification worker outside the producer."""
    import os
    import subprocess
    import sys
    from pathlib import Path

    target = _safe_click_target(click_target)
    if target is None:
        return False
    if not _NOTIFICATION_WORKER_SLOTS.acquire(blocking=False):
        logger.warning("Clickable violation notification worker limit reached")
        return False
    daemon_name, violation_id = target
    command = [
        sys.executable,
        "-E",
        "-m",
        "ai_guardian.tray.notification_action_worker",
        title,
        message,
        daemon_name,
        violation_id,
    ]
    options = {
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.DEVNULL,
        "stderr": subprocess.DEVNULL,
        "close_fds": True,
        "cwd": str(Path(__file__).resolve().parents[2]),
    }
    if os.name == "nt":
        options["creationflags"] = getattr(
            subprocess, "DETACHED_PROCESS", getattr(subprocess, "CREATE_NO_WINDOW", 0)
        )
    else:
        options["start_new_session"] = True
    try:
        process = subprocess.Popen(command, **options)
    except (OSError, ValueError, subprocess.SubprocessError):
        _NOTIFICATION_WORKER_SLOTS.release()
        logger.warning("Could not start clickable violation notification")
        return False
    threading.Thread(
        target=_release_notification_worker,
        args=(process,),
        daemon=True,
        name="ai-guardian-notification-reaper",
    ).start()
    return True


def show_notification(
    title, message, *, wait=False, click_target=None, test_notification=False
):
    """Show a desktop notification and optionally report command success.

    Valid violation targets use a detached native action worker on all desktop
    platforms. ``wait`` waits only for handoff, never for user interaction.
    The worker owns capability checks and plain-alert fallback. Test alerts must
    opt in explicitly so their title remains recognizable through either path.
    """
    import platform
    import subprocess

    title = format_notification_title(title, test_notification=test_notification)
    system = platform.system()
    if _safe_click_target(click_target) is not None:
        from ai_guardian.ui.display import is_interactive_available

        if not is_interactive_available():
            return False
        if system in {
            "Darwin",
            "Linux",
            "Windows",
        } and _spawn_detached_violation_notification(title, message, click_target):
            return True
    try:
        if system == "Darwin":
            from ai_guardian.daemon.multi_client import _escape_for_applescript

            safe_title = _escape_for_applescript(title)
            safe_msg = _escape_for_applescript(message)
            command = [
                "osascript",
                "-e",
                f'display notification "{safe_msg}" with title "{safe_title}"',
            ]
        elif system == "Linux":
            command = ["notify-send", title, message]
        elif system == "Windows":
            safe_title = title.replace("'", "''").replace("`", "``").replace("$", "`$")
            safe_msg = message.replace("'", "''").replace("`", "``").replace("$", "`$")
            ps = (
                "[System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms') | Out-Null; "
                "[System.Reflection.Assembly]::LoadWithPartialName('System.Drawing') | Out-Null; "
                "$n = New-Object System.Windows.Forms.NotifyIcon; "
                "$n.Icon = [System.Drawing.SystemIcons]::Information; "
                "$n.Visible = $true; "
                f"$n.ShowBalloonTip(5000, '{safe_title}', '{safe_msg}', 'Info')"
            )
            command = ["powershell", "-NoProfile", "-Command", ps]
        else:
            return False

        if wait:
            result = subprocess.run(
                command,
                check=False,
                timeout=5,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return result.returncode == 0
        subprocess.Popen(command)
        return True
    except (OSError, subprocess.SubprocessError):
        return False


def send_config_error_notification():
    """Send config error OS notification (runs in background thread)."""
    try:
        from ai_guardian.tray.plugins import send_notification as _notify

        _notify(
            "AI Guardian",
            "Config error detected — run Doctor from tray menu for details",
        )
    except Exception:
        pass


def parse_version_tuple(version_str):
    """Parse version string into (major, minor, patch) tuple.

    Handles formats like '1.9.0', 'v1.9.0', '1.9.0-dev'.
    Returns None if parsing fails.
    """
    import re

    if not version_str or version_str == "unknown":
        return None
    match = re.match(r"v?(\d+)\.(\d+)\.(\d+)", version_str)
    if match:
        return (int(match.group(1)), int(match.group(2)), int(match.group(3)))
    return None


def send_version_mismatch_notification(daemon_name, daemon_version, tray_version):
    """Send version mismatch OS notification (runs in background thread)."""
    try:
        from ai_guardian.tray.plugins import send_notification as _notify

        _notify(
            "AI Guardian",
            f"Daemon '{daemon_name}' is running v{daemon_version} — "
            f"upgrade to v{tray_version} recommended",
        )
    except Exception:
        pass


def format_time_ago(seconds):
    """Format a duration in seconds as a human-readable 'X ago' string."""
    if seconds is None:
        return ""
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s ago"
    minutes = seconds // 60
    if minutes < 60:
        return f"{minutes}m ago"
    hours = minutes // 60
    if hours < 24:
        return f"{hours}h ago"
    days = hours // 24
    return f"{days}d ago"
