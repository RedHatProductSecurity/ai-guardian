"""Handle action-capable desktop violation notifications outside the producer."""

from __future__ import annotations

import logging
import hashlib
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

from ai_guardian.tray.notifications import _safe_click_target

logger = logging.getLogger(__name__)
ACTION_TIMEOUT = 300


def _macos_provider() -> str | None:
    """Find a supported app even with launchd's restricted PATH; never install it."""
    candidates = [
        shutil.which("terminal-notifier"),
        "/opt/homebrew/bin/terminal-notifier",
        "/usr/local/bin/terminal-notifier",
        "/Applications/terminal-notifier.app/Contents/MacOS/terminal-notifier",
        str(
            Path.home()
            / "Applications/terminal-notifier.app/Contents/MacOS/terminal-notifier"
        ),
    ]
    for candidate in dict.fromkeys(candidates):
        if (
            not candidate
            or not os.path.isfile(candidate)
            or not os.access(candidate, os.X_OK)
        ):
            continue
        try:
            result = subprocess.run(
                [candidate, "-version"],
                check=False,
                capture_output=True,
                text=True,
                timeout=5,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        # 2.x removed buttons; 3.x uses the documented UserNotifications API.
        if result.returncode == 0 and re.fullmatch(
            r"(?:terminal-notifier\s+)?3\.\d+\.\d+\.?", result.stdout.strip()
        ):
            return candidate
    logger.warning(
        "macOS violation alert uses plain fallback: terminal-notifier 3.x unavailable"
    )
    return None


def _linux_actions_available() -> bool:
    """Preflight both the CLI and notification server before promising View."""
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return False
    try:
        help_result = subprocess.run(
            ["notify-send", "--help"],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        if help_result.returncode or not all(
            flag in help_result.stdout for flag in ("--action", "--wait")
        ):
            return False
        caps = subprocess.run(
            [
                "gdbus",
                "call",
                "--session",
                "--dest",
                "org.freedesktop.Notifications",
                "--object-path",
                "/org/freedesktop/Notifications",
                "--method",
                "org.freedesktop.Notifications.GetCapabilities",
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
        return caps.returncode == 0 and bool(
            re.search(r"['\"]actions['\"]", caps.stdout)
        )
    except (OSError, subprocess.SubprocessError):
        return False


def _show_action_notification(
    system: str, title: str, message: str, target: tuple[str, str]
) -> bool | None:
    """True: activated; False: delivered/uncertain; None: safe plain fallback."""
    if system == "Darwin":
        provider = _macos_provider()
        if provider is None:
            return None
        group = hashlib.sha256("\0".join(target).encode()).hexdigest()
        command = [
            provider,
            "-title",
            title,
            "-message",
            "View: hover/expand or open Notification Center (5 minutes).\n" + message,
            "-action",
            "View",
            "-timeout",
            str(ACTION_TIMEOUT),
            "-group",
            f"ai-guardian-{group}",
        ]
        # terminal-notifier prints the button title for an explicit action and
        # @ACTIONCLICKED for a notification-body click. Only the former routes.
        accepted = {"View"}
    else:
        if not _linux_actions_available():
            return None
        command = [
            "notify-send",
            "--action=view=View",
            "--wait",
            f"--expire-time={ACTION_TIMEOUT * 1000}",
            title,
            "View: expand this notification (5 minutes).\n" + message,
        ]
        # No default action is registered, so body activation is never a View
        # result. Servers that cannot expose the explicit action use fallback.
        accepted = {"view"}
    try:
        result = subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=ACTION_TIMEOUT + 10,
        )
    except OSError:
        return None  # Process never started: no alert to duplicate.
    except subprocess.SubprocessError:
        logger.warning("Violation notification action outcome uncertain; not retrying")
        return False
    if system == "Darwin" and result.returncode in {1, 2, 3, 5}:
        logger.warning("macOS violation notification rejected; using plain fallback")
        return None
    # An unexpected/nonzero Linux result may follow delivery. Do not re-alert.
    return result.returncode == 0 and result.stdout.strip() in accepted


def _show_plain_notification(title: str, message: str) -> bool:
    """Retain the alert when the provider cannot expose actions."""
    from ai_guardian.tray.notifications import show_notification

    return show_notification(title, message, wait=True)


def _open_violation_detail(daemon_name: str, violation_id: str) -> None:
    """Open the validated local Console route without exposing event data."""
    try:
        from ai_guardian.tray import menu

        if menu.open_violation_detail(daemon_name, violation_id) is False:
            logger.debug("Violation Console detail page was unavailable")
    except Exception:
        logger.warning("Could not open violation Console detail page")


def main(argv: list[str] | None = None) -> int:
    """Handle a desktop notification action and open its safe Console deep link."""
    args = sys.argv[1:] if argv is None else argv
    system = platform.system()
    from ai_guardian.ui.display import is_interactive_available

    if not is_interactive_available():
        return 1
    if len(args) != 4 or system not in {"Darwin", "Linux", "Windows"}:
        return 2
    title, message, daemon_name, violation_id = args
    target = _safe_click_target((daemon_name, violation_id))
    if target is None:
        return 2

    if system == "Windows":
        from ai_guardian.tray.windows_notification import show_violation_toast

        outcome = show_violation_toast(title, message, target, timeout=ACTION_TIMEOUT)
    else:
        outcome = _show_action_notification(system, title, message, target)
    if outcome is None:
        return 0 if _show_plain_notification(title, message) else 1
    if outcome is True:
        _open_violation_detail(*target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
