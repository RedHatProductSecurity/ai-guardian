"""Nonblocking tray support workflow; every native window owns a child process."""

import logging
import os
import threading
import uuid
from copy import copy, deepcopy
from functools import partial
from pathlib import Path
from typing import Any, Callable

from ai_guardian.reporting import github_support as github
from ai_guardian.reporting import support_bundle as bundles
from ai_guardian.tray.notifications import show_notification
from ai_guardian.ui.monitor import monitor_origin

logger = logging.getLogger(__name__)
_review_lock = threading.Lock()


class _SupportCancelled(Exception):
    """Stop support preparation after the user cancels its progress window."""


def _result_message(result: dict, info: dict) -> str:
    """Return a safe user-facing result message for modal and fallback paths."""
    path = info.get("temp_path", "")
    if result.get("error_code") == "review_unavailable":
        if result.get("gist_url") or result.get("delivery_status") == "gist_only":
            message = (
                "The native support review dialog is unavailable or timed out. "
                "No Discussion was created."
            )
        elif result.get("delivery_status") == "zip_only":
            message = (
                "The native support review dialog is unavailable or timed out. "
                "Nothing was sent."
            )
        else:
            message = (
                "The native support review dialog is unavailable or timed out. "
                "Nothing was sent."
            )
    elif result.get("error_code") == "review_failed":
        message = result.get(
            "message", "The support review ended without a complete response."
        )
    elif result.get("delivery_status") == "zip_only":
        message = f"ZIP created locally: {result['zip_path']}. No files were uploaded or sent to support. The ZIP is not encrypted."
    elif result.get("delivery_status") == "local_only":
        message = f"Bundle exported locally to {result['destination']}. No Discussion was created."
    elif result.get("delivery_status") == "manual_required":
        message = f"Attach {result['zip_path']} in your mail client and send it yourself. AI Guardian has not sent an email."
    elif result.get("status") == "sent":
        url = result.get("discussion_url")
        message = (
            f"Support Discussion created: {url}" if url else "Support export completed."
        )
    elif result.get("message"):
        message = str(result["message"])
    else:
        message = (
            "Support did not complete. Retain any local diagnostics and try again."
        )
    if (
        path
        and Path(path).is_dir()
        and result.get("status") != "sent"
        and "Prepared files remain at" not in message
    ):
        message += f" Prepared files remain at {path}."
    if result.get("gist_url"):
        message += f" Diagnostic Gist already uploaded: {result['gist_url']}. Open it to manage or delete it."
    if info.get("source") and info["source"] != "Local tray host":
        message = f"{info['source']}: {message}"
    return message


def _show_message_modal(message: str, screen_bounds=None) -> bool:
    """Use the common modal dispatcher for support errors and fallbacks."""
    try:
        from ai_guardian.tray.plugins import show_dialog

        # Simple native message dialogs do not support monitor placement on
        # Linux/macOS. Passing bounds would exclude the native provider and
        # route the error back to the failing Tk review path.
        return bool(
            show_dialog(
                "AI Guardian Support",
                message,
            )
        )
    except Exception:
        logger.warning("Support result message modal could not be opened")
        return False


def _show_result(result: dict, info: dict, screen_bounds=None) -> None:
    """Presentation failures must never misreport an already completed send."""
    message = _result_message(result, info)
    if result.get("status") == "error":
        if not _show_message_modal(message, screen_bounds):
            show_notification("AI Guardian Support", message)
        return

    path = info.get("temp_path", "")
    request = {
        "mode": "result",
        "source": info.get("source", "Local tray host"),
        "request_id": uuid.uuid4().hex,
        "message": bundles._format_send_human(result),
        "temp_path": path if path and Path(path).is_dir() else "",
        "discussion_url": result.get("discussion_url", ""),
        "gist_url": result.get("gist_url", ""),
        "zip_path": (
            result.get("zip_path", "") if result.get("status") == "sent" else ""
        ),
    }
    try:
        github.review_dialog(request)
    except Exception:
        logger.warning("Support result dialog could not be opened")
        if not _show_message_modal(message, screen_bounds):
            show_notification("AI Guardian Support", message)


def _start_preparation_progress(message: str, screen_bounds=None):
    """Start shared progress UI, keeping a notification only as a fallback."""
    try:
        from ai_guardian.tray.sandbox_dialog import show_sandbox_progress

        progress = show_sandbox_progress(
            "Preparing diagnostics",
            message,
            screen_bounds=screen_bounds,
            cancelable=True,
        )
    except Exception:
        logger.warning("Support preparation progress could not be opened")
        progress = None
    if progress is None or type(progress).__name__ == "_FallbackSandboxProgress":
        show_notification("AI Guardian Support", message)
    return progress


def _close_preparation_progress(progress) -> None:
    if progress is not None:
        try:
            progress.close()
        except Exception:
            logger.debug("Support preparation progress could not close", exc_info=True)


def _progress_cancelled(progress) -> bool:
    checker = getattr(progress, "is_cancelled", None)
    if not callable(checker):
        return False
    try:
        return checker() is True
    except Exception:
        return False


def _run_cancellable_preparation(work: Callable[[], Any], progress) -> Any:
    """Run collection off the tray worker so Cancel can stop the review flow."""
    if progress is None:
        return work()

    completed = threading.Event()
    outcome: dict[str, Any] = {}

    def run() -> None:
        try:
            outcome["value"] = work()
        except Exception as exc:
            outcome["error"] = exc
        finally:
            value = outcome.get("value")
            if _progress_cancelled(progress) and isinstance(value, dict):
                bundle_id = value.get("bundle_id")
                if bundle_id:
                    try:
                        bundles._cleanup_bundle(bundle_id)
                    except Exception:
                        logger.warning(
                            "Cancelled support bundle cleanup failed", exc_info=True
                        )
            completed.set()

    threading.Thread(target=run, daemon=True, name="support-preparation").start()
    while not completed.wait(0.1):
        if _progress_cancelled(progress):
            raise _SupportCancelled
    if _progress_cancelled(progress):
        raise _SupportCancelled
    if "error" in outcome:
        raise outcome["error"]
    return outcome.get("value")


def run_support_flow(
    *, destination: str | None = None, target=None, client=None, screen_bounds=None
) -> dict:
    # Context belongs to this worker, not a bundle, source daemon or another
    # concurrent action. All review/consent/result children retain it.
    with monitor_origin(screen_bounds):
        return _run_support_flow(
            destination=destination,
            target=target,
            client=client,
            screen_bounds=screen_bounds,
        )


def _run_support_flow(
    *, destination: str | None = None, target=None, client=None, screen_bounds=None
) -> dict:
    """Prepare source diagnostics, review on this desktop, never infer consent."""
    from ai_guardian.reporting.remote_support import (
        SupportCollectionError,
        import_diagnostics,
        source_label,
    )

    info = {}
    started_send = False
    progress = None
    phase = "preparation"
    try:
        if target is None:
            progress = _start_preparation_progress(
                "Preparing local diagnostics. Nothing will be sent without review.",
                screen_bounds,
            )
            if progress is not None:
                progress.update_status("Collecting local diagnostics...")
            prepare = (
                bundles.prepare_bundle
                if destination is None
                else lambda: bundles.prepare_bundle(export_destination=destination)
            )
            prepared = _run_cancellable_preparation(prepare, progress)
        else:
            source = source_label(target.name, target.runtime_type or target.runtime)
            info = {"source": source}
            progress = _start_preparation_progress(
                f"Preparing diagnostics from {source}. Nothing will be sent without review.",
                screen_bounds,
            )
            if progress is not None:
                progress.update_status(f"Collecting diagnostics from {source}...")
            if client is None:
                raise SupportCollectionError(
                    "The selected daemon connection is unavailable. Nothing was sent."
                )
            payload = _run_cancellable_preparation(
                lambda: client.export_support(target), progress
            )
            if progress is not None:
                progress.update_status("Finalizing sanitized diagnostics...")
            prepared = _run_cancellable_preparation(
                lambda: import_diagnostics(payload, source), progress
            )
        _close_preparation_progress(progress)
        progress = None
        bundle_id = prepared["bundle_id"]
        info = bundles._active_bundles[bundle_id]
        phase = "review"
        if info["destination"] != github.DESTINATION:
            if not bundles._review_bundle_selection(bundle_id, info):
                return {
                    "status": "error",
                    "error_code": "cancelled",
                    "message": bundles.CANCELLED_MESSAGE,
                }
        # Public send performs the same file/category modal plus its separate
        # exact-content, identity-bound final consent. Never synthesize approval.
        phase = "send"
        started_send = True
        result = bundles.send_bundle(bundle_id)
        info = bundles._active_bundles.get(bundle_id, info)
    except _SupportCancelled:
        result = {
            "status": "cancelled",
            "error_code": "cancelled",
            "delivery_status": "not_sent",
            "message": bundles.CANCELLED_MESSAGE,
        }
    except SupportCollectionError as exc:
        result = {
            "status": "error",
            "error_code": "collection",
            "message": str(exc),
            "delivery_status": "not_sent",
        }
    except github.GitHubError as exc:
        result = {"status": "error", "error_code": exc.code, "message": str(exc)}
    except Exception as exc:
        # Collector or transport exceptions may contain private diagnostic data.
        logger.warning(
            "Tray support workflow failed during %s (%s)", phase, type(exc).__name__
        )
        phase_messages = {
            "preparation": "Support diagnostics could not be prepared. Nothing was sent; retain any prepared files locally.",
            "review": "The support review could not be opened or completed. Nothing was sent; retain any prepared files locally.",
            "send": "Support outcome is uncertain. Check the destination and your GitHub Gists before retrying.",
        }
        result = {
            "status": "error",
            "error_code": "support",
            "delivery_status": "uncertain" if started_send else "not_sent",
            "phase": phase,
            "message": phase_messages.get(
                phase,
                "Support could not complete. Retain any local diagnostics and try again.",
            ),
        }
        if started_send and info.get("destination") == github.DESTINATION:
            from ai_guardian.reporting.github_gist import recovery_url, uploaded_notice

            gist_url = recovery_url(info)
            if gist_url:
                result.update(
                    gist_url=gist_url,
                    message=result["message"] + uploaded_notice(gist_url),
                )
    finally:
        _close_preparation_progress(progress)
    if result.get("error_code") != "cancelled" or result.get("gist_url"):
        _show_result(result, info, screen_bounds)
    return result


def _worker(target=None, client=None, screen_bounds=None) -> None:
    try:
        options = {"screen_bounds": screen_bounds} if screen_bounds is not None else {}
        if target is None:
            run_support_flow(**options)
        else:
            run_support_flow(target=target, client=client, **options)
    finally:
        _review_lock.release()


def open_support_dialog(*, target=None, client=None, screen_bounds=None) -> bool:
    """Open one support workflow without blocking the tray or opening a shell."""
    from ai_guardian.ui.display import get_preferred_ui

    if get_preferred_ui() == "headless" or os.environ.get("AI_GUARDIAN_NO_TKINTER"):
        if target is not None:
            from ai_guardian.reporting.remote_support import source_label

            show_notification(
                "AI Guardian Support",
                f"Support for {source_label(target.name, target.runtime_type or target.runtime)} needs a native desktop. Nothing was sent; no tray-host diagnostics were substituted.",
            )
            return False
        show_notification(
            "AI Guardian Support",
            "The support dialog needs a native desktop. Run 'ai-guardian support send --prepare' in your own terminal for the standalone workflow. Nothing was sent.",
        )
        return False
    if not _review_lock.acquire(blocking=False):
        show_notification("AI Guardian Support", "Support review is already open.")
        return False
    try:
        if target is None:
            worker = (
                partial(_worker, screen_bounds=screen_bounds)
                if screen_bounds is not None
                else _worker
            )
        else:
            selected = copy(target)
            selected.tls = deepcopy(target.tls)
            worker = partial(_worker, selected, client, screen_bounds=screen_bounds)
        threading.Thread(target=worker, name="support-review", daemon=True).start()
    except RuntimeError:
        _review_lock.release()
        logger.warning("Tray support worker could not start")
        show_notification(
            "AI Guardian Support",
            "The support dialog could not start. Nothing was sent.",
        )
        return False
    return True
