"""Windows 10/11 native View toasts, owned by the detached action worker."""

from __future__ import annotations

import hashlib
from importlib.metadata import version
import logging
import re
import threading

logger = logging.getLogger(__name__)
_AUMID = "AI-Guardian.ViolationNotifications"


def show_violation_toast(
    title: str, message: str, target: tuple[str, str], *, timeout: int
) -> bool | None:
    """True on activation; False on delivered/uncertain; None only before delivery.

    Keep callbacks alive after the hook/tray producer exits. No protocol handler,
    shell command, or stored event content is registered with Windows.
    """
    from ai_guardian.tray.notifications import _safe_click_target

    if _safe_click_target(target) is None:
        return None
    try:
        installed = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version("windows-toasts"))
        if installed is None or not (1, 3, 1) <= tuple(map(int, installed.groups())) < (
            2,
            0,
            0,
        ):
            logger.warning(
                "Windows violation alert uses plain fallback: unsupported toast provider"
            )
            return None
        from windows_toasts import InteractableWindowsToaster, Toast, ToastButton
        from windows_toasts.register_hkey_aumid import register_hkey

        # A private application identity, not Command Prompt's default identity.
        # Persist only its display name, never a callback command or event data.
        register_hkey(_AUMID, "AI Guardian")
        toaster = InteractableWindowsToaster("AI Guardian", notifierAUMID=_AUMID)
        if toaster.toastNotifier.setting != 0:
            logger.warning("Windows notifications unavailable; using plain fallback")
            return None
        toast = Toast()
        toast.text_fields = [
            title,
            "View: expand this notification (5 minutes).\n" + message,
        ]
        toast.tag = hashlib.sha256("\0".join(target).encode()).hexdigest()[:16]
        toast.group = "violations"
        toast.AddAction(ToastButton("View", "view"))
    except (ImportError, OSError, ValueError, RuntimeError):
        logger.warning(
            "Windows violation alert uses plain fallback: toast provider unavailable"
        )
        return None

    done = threading.Event()
    lock = threading.Lock()
    finished = False
    outcome: bool | None = False

    def finish(result: bool | None) -> None:
        nonlocal finished, outcome
        with lock:
            if finished:
                return
            finished, outcome = True, result
            done.set()

    def activated(event) -> None:
        # Windows reports body activation with an empty argument. Only the
        # registered action identifier is allowed to open the detail route.
        finish(getattr(event, "arguments", None) == "view")

    def dismissed(event) -> None:
        # TimedOut (2) means the popup faded into Notification Center, not that
        # the record was dismissed. Keep View alive for the remaining lifetime.
        if getattr(event, "reason", None) != 2:
            finish(False)

    toast.on_activated = activated
    toast.on_dismissed = dismissed
    toast.on_failed = lambda _event: finish(None)
    try:
        toaster.show_toast(toast)
        done.wait(timeout)
    except Exception:
        # A failure after show began may have delivered the toast. No retry.
        logger.warning("Windows violation toast outcome uncertain; not retrying")
    finally:
        finish(outcome)  # Close the timeout race before removing the toast.
        try:
            toaster.remove_toast(toast)
        except Exception:
            logger.debug("Could not withdraw completed violation toast")
    return outcome
