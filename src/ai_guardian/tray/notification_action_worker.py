"""Handle action-capable Linux violation notifications outside the producer."""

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
    try:
        result = subprocess.run(
            ["notify-send", title, message],
            check=False,
            timeout=5,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    return result.returncode == 0


def main(argv: list[str] | None = None) -> int:
    """Wait for a notification action and open its safe Console deep link."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 4 or platform.system() != "Linux":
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

    try:
        from ai_guardian.tray import menu

        if menu.open_violation_detail(daemon_name, violation_id) is False:
            logger.debug("Violation Console detail page was unavailable")
    except Exception:
        logger.warning("Could not open violation Console detail page")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
