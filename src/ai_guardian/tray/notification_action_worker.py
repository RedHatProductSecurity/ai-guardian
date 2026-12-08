"""Handle action-capable desktop violation notifications outside the producer."""

from __future__ import annotations

import logging
import platform
import re
import subprocess
import sys

logger = logging.getLogger(__name__)
_SAFE_EVENT_ID_RE = re.compile(r"^viol_[0-9a-fA-F]{8,64}$", re.ASCII)


def _show_plain_notification(title: str, message: str) -> bool:
    """Retain the alert when the provider cannot expose actions."""
    system = platform.system()
    try:
        if system == "Darwin":
            from ai_guardian.daemon.multi_client import _escape_for_applescript

            safe_title = _escape_for_applescript(title)
            safe_message = _escape_for_applescript(message)
            command = [
                "osascript",
                "-e",
                f'display notification "{safe_message}" with title "{safe_title}"',
            ]
        elif system == "Linux":
            command = ["notify-send", title, message]
        else:
            return False
        result = subprocess.run(
            command,
            check=False,
            timeout=5,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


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
    if args[:1] == ["--open"]:
        if len(args) != 3 or system not in {"Darwin", "Linux"}:
            return 2
        daemon_name, violation_id = args[1:]
        if (
            not daemon_name
            or len(daemon_name) > 128
            or any(not character.isprintable() for character in daemon_name)
            or not _SAFE_EVENT_ID_RE.fullmatch(violation_id)
        ):
            return 2
        _open_violation_detail(daemon_name, violation_id)
        return 0

    if len(args) != 4 or system != "Linux":
        return 2
    title, message, daemon_name, violation_id = args
    if (
        not daemon_name
        or len(daemon_name) > 128
        or any(not character.isprintable() for character in daemon_name)
        or not _SAFE_EVENT_ID_RE.fullmatch(violation_id)
    ):
        return 2

    try:
        result = subprocess.run(
            [
                "notify-send",
                "--action=default=Open",
                "--wait",
                title,
                message,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=300,
        )
    except (OSError, subprocess.SubprocessError):
        _show_plain_notification(title, message)
        return 1
    if result.returncode != 0 or result.stdout.strip() != "default":
        if result.returncode != 0:
            _show_plain_notification(title, message)
        return 0

    _open_violation_detail(daemon_name, violation_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
