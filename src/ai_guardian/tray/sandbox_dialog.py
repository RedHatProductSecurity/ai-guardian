"""Small native forms used by tray-managed sandbox actions."""

from __future__ import annotations

import json
import logging
import os
import platform
import queue
import subprocess
import sys
import tempfile
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, Optional, Tuple

from ai_guardian.ui.modal import (
    create_tk_root,
    present_tk_window,
    run_modal,
    run_modal_subprocess,
    run_nicegui_modal,
    UIUnavailable,
)
from ai_guardian.ui.monitor import (
    ScreenBounds,
    MonitorContext,
    capture_monitor,
    center_geometry,
    place_tk_window,
    screen_payload,
    monitor_json_default,
    placement_notice,
)

logger = logging.getLogger(__name__)

_PROGRESS_READY = "__AI_GUARDIAN_SANDBOX_PROGRESS_READY__"
_PROGRESS_READY_TIMEOUT = 5.0


class SandboxProgress:
    """Send live sandbox output to an isolated Tk progress process."""

    def __init__(self, process, on_connect: Optional[Callable[[], Any]] = None):
        self._process = process
        self._on_connect = on_connect
        self._lock = threading.Lock()
        self._closed = False
        self._failed = False
        self._cancelled = threading.Event()
        self._connect_available = False
        self._connect_requested = False
        self._ready = threading.Event()
        self._ready_success = False
        stream = getattr(process, "stdout", None)
        if stream is None:
            self._ready_success = True
            self._ready.set()
        else:
            threading.Thread(
                target=self._read_ready_signal,
                args=(stream,),
                daemon=True,
                name="sandbox-progress-ready",
            ).start()

    def _read_ready_signal(self, stream) -> None:
        """Read readiness and user actions from the child Tk process."""
        try:
            for line in stream:
                value = str(line).strip()
                if value == _PROGRESS_READY:
                    self._ready_success = True
                    self._ready.set()
                    continue
                try:
                    event = json.loads(value)
                except json.JSONDecodeError:
                    logger.debug("Ignoring malformed sandbox progress event")
                    continue
                if isinstance(event, dict) and event.get("type") == "connect":
                    self._request_connect()
                elif isinstance(event, dict) and event.get("type") == "cancel":
                    self._cancelled.set()
        except (OSError, ValueError, TypeError):
            logger.debug("Unable to read sandbox progress readiness", exc_info=True)
        finally:
            self._ready.set()

    def _request_connect(self) -> None:
        """Run the registered connect action at most once after success."""
        with self._lock:
            if not self._connect_available or self._connect_requested:
                return
            handler = self._on_connect
            if handler is None:
                return
            self._connect_requested = True

        try:
            handler()
        except Exception:
            logger.exception("Unable to connect from sandbox progress dialog")

    def wait_ready(self, timeout: float = _PROGRESS_READY_TIMEOUT) -> bool:
        """Wait for the isolated progress window to become usable."""
        return self._ready.wait(timeout) and self._ready_success

    def _send(self, payload: Dict[str, Any]) -> bool:
        with self._lock:
            if self._closed or self._failed:
                return False
            stream = getattr(self._process, "stdin", None)
            if stream is None:
                self._failed = True
                return False
            try:
                stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
                stream.flush()
            except (BrokenPipeError, OSError, ValueError) as exc:
                self._failed = True
                logger.warning("Sandbox progress dialog stopped: %s", exc)
                return False
        return True

    def append(self, text) -> None:
        """Forward one captured output chunk without interrupting the command."""
        if text:
            self._send({"type": "output", "text": str(text)})

    def update_status(self, message: str) -> None:
        """Update the visible state without adding a runtime log line."""
        if message:
            self._send({"type": "status", "message": str(message)})

    def is_cancelled(self) -> bool:
        """Return whether the user requested cancellation in the child UI."""
        return self._cancelled.is_set()

    def _send_terminal(self, payload: Dict[str, Any]) -> bool:
        """Send a terminal dialog update and release the child stdin."""
        with self._lock:
            if self._closed or self._failed:
                return False
            stream = getattr(self._process, "stdin", None)
            if stream is None:
                self._failed = True
                return False
            try:
                stream.write(json.dumps(payload, ensure_ascii=False) + "\n")
                stream.flush()
                stream.close()
            except (BrokenPipeError, OSError, ValueError) as exc:
                self._failed = True
                logger.warning("Sandbox progress dialog could not finish: %s", exc)
                return False
            self._closed = True

        threading.Thread(
            target=self._wait_for_process,
            daemon=True,
            name="sandbox-progress-reaper",
        ).start()
        return True

    def close(self) -> bool:
        """Close the dialog without presenting a completed operation."""
        return self._send_terminal({"type": "close"})

    def finish(
        self,
        success: bool,
        message: str,
        log_text: str,
        *,
        show_connect: bool = False,
    ) -> bool:
        """Tell the dialog whether to close or remain open for inspection."""
        connect_available = bool(success and show_connect and self._on_connect)
        with self._lock:
            self._connect_available = connect_available
        return self._send_terminal(
            {
                "type": "complete",
                "success": bool(success),
                "message": str(message),
                "log": str(log_text or ""),
                "connect_available": connect_available,
            }
        )

    def _wait_for_process(self) -> None:
        try:
            self._process.wait()
        except (OSError, ValueError):
            logger.debug(
                "Sandbox progress dialog process cleanup failed", exc_info=True
            )


class _FallbackSandboxProgress:
    """Keep sandbox output flowing when no live desktop provider is usable."""

    def __init__(self, title: str, message: str, provider: str):
        self._title = title
        self._provider = provider
        self._closed = False
        self._status = message

    def append(self, _text) -> None:
        """Accept output without duplicating potentially sensitive log text."""

    def update_status(self, message: str) -> None:
        if message and not self._closed:
            self._status = str(message)
            logger.debug("Sandbox progress (%s): %s", self._provider, self._status)

    def is_cancelled(self) -> bool:
        """Fallback progress has no interactive cancellation control."""
        return False

    def close(self) -> bool:
        self._closed = True
        return True

    def finish(
        self,
        success: bool,
        message: str,
        _log_text: str,
        *,
        show_connect: bool = False,
    ) -> bool:
        self._closed = True
        logger.debug(
            "Sandbox progress finished (%s, success=%s): %s",
            self._provider,
            success,
            message,
        )
        # Returning False makes failure paths show the captured log through the
        # normal log-dialog fallback instead of silently discarding it.
        return False


def _rect_components(rect) -> Optional[Tuple[float, float, float, float]]:
    """Return an AppKit rectangle as ``(x, y, width, height)``."""
    try:
        origin = rect.origin
        size = rect.size
        return (
            float(origin.x),
            float(origin.y),
            float(size.width),
            float(size.height),
        )
    except (AttributeError, TypeError, ValueError):
        return None


def _point_components(point) -> Optional[Tuple[float, float]]:
    """Return an AppKit point as ``(x, y)``."""
    try:
        return float(point.x), float(point.y)
    except (AttributeError, TypeError, ValueError):
        return None


def _point_in_rect(point, rect) -> bool:
    """Return whether an AppKit point is inside an AppKit rectangle."""
    point_components = _point_components(point)
    rect_components = _rect_components(rect)
    if point_components is None or rect_components is None:
        return False
    point_x, point_y = point_components
    rect_x, rect_y, rect_width, rect_height = rect_components
    return (
        rect_x <= point_x < rect_x + rect_width
        and rect_y <= point_y < rect_y + rect_height
    )


def _tk_screen_bounds(
    cocoa_rect, cocoa_main_rect
) -> Optional[Tuple[int, int, int, int]]:
    """Convert a Cocoa screen rectangle to Tk's top-left coordinate system.

    Cocoa uses a bottom-left origin while Tk uses a top-left origin.  The
    conversion is kept separate from AppKit access so it can be tested without
    a GUI display.
    """
    rect = _rect_components(cocoa_rect)
    main_rect = _rect_components(cocoa_main_rect)
    if rect is None or main_rect is None:
        return None

    x, y, width, height = rect
    main_x, main_y, _main_width, main_height = main_rect
    return (
        int(round(x - main_x)),
        int(round(main_y + main_height - (y + height))),
        int(round(width)),
        int(round(height)),
    )


def _status_item_screen(icon):
    """Return the display containing a macOS pystray status item, if any."""
    if icon is None:
        return None
    try:
        status_item = getattr(icon, "_status_item", None)
        if status_item is None:
            return None
        button = status_item.button()
        window = button.window()
        return window.screen()
    except Exception:
        return None


def _event_screen(AppKit):
    """Return the display containing AppKit's current menu event, if any."""
    try:
        # AppKit exposes the current event through NSApplication.  NSEvent's
        # Objective-C class method is not exported by every PyObjC build.
        event = _current_event(AppKit)
        if event is None:
            return None
        window = event.window()
        if window is None:
            return None
        return window.screen()
    except Exception:
        return None


def _current_event(AppKit):
    """Return AppKit's current event without requiring NSEvent helpers."""
    try:
        return AppKit.NSApplication.sharedApplication().currentEvent()
    except Exception:
        return None


def _mouse_event_types(AppKit):
    """Return AppKit constants representing mouse activation events."""
    names = (
        "NSLeftMouseDown",
        "NSLeftMouseUp",
        "NSRightMouseDown",
        "NSRightMouseUp",
        "NSOtherMouseDown",
        "NSOtherMouseUp",
        "NSEventTypeLeftMouseDown",
        "NSEventTypeLeftMouseUp",
        "NSEventTypeRightMouseDown",
        "NSEventTypeRightMouseUp",
        "NSEventTypeOtherMouseDown",
        "NSEventTypeOtherMouseUp",
    )
    return {
        value
        for name in names
        for value in (getattr(AppKit, name, None),)
        if isinstance(value, (int, float))
    }


def _event_is_mouse_activation(event, AppKit) -> bool:
    """Return whether an event represents a pointer-driven menu activation."""
    if event is None:
        return False
    try:
        return event.type() in _mouse_event_types(AppKit)
    except Exception:
        return False


def _screen_containing_point(point, screens):
    """Return the screen containing an AppKit global point, if any."""
    for screen in screens:
        try:
            if _point_in_rect(point, screen.frame()):
                return screen
        except (AttributeError, TypeError, ValueError):
            continue
    return None


def _get_tray_screen_bounds(icon=None) -> Optional[ScreenBounds]:
    """Capture the originating monitor, retaining the existing AppKit contract.

    This is intentionally captured by the tray process before a Tk child is
    started.  Importing AppKit in the child before ``tk.Tk()`` can trigger a
    macOS Tk initialization crash, so the child receives plain geometry data.
    The current AppKit event is preferred because its window identifies the
    display that actually dispatched the menu action. The status item's
    window and pointer location are fallbacks for keyboard and automation
    paths. ``None`` preserves the existing window-manager placement fallback.
    """
    if platform.system() != "Darwin":
        return capture_monitor(icon)

    try:
        import AppKit

        screens = tuple(AppKit.NSScreen.screens() or ())
        if len(screens) < 2:
            return None
        # Tk's Aqua virtual-screen origin is based on the display that owns
        # the menu bar, which AppKit exposes as screens[0].  mainScreen can
        # instead be the display containing keyboard focus and is not a safe
        # coordinate-system baseline.
        main_frame = screens[0].frame()
        event = _current_event(AppKit)
        screen = _event_screen(AppKit)
        pointer = AppKit.NSEvent.mouseLocation()
        pointer_screen = _screen_containing_point(pointer, screens)
        # A nested NSMenu action can retain a window from the previous menu
        # event. For an actual pointer activation, the global mouse location
        # identifies the display where the user selected the item and is more
        # reliable than that stale window.
        if _event_is_mouse_activation(event, AppKit) and pointer_screen is not None:
            screen = pointer_screen
        if screen is None:
            screen = _status_item_screen(icon)
        if screen is None:
            if event is not None and not _event_is_mouse_activation(event, AppKit):
                return MonitorContext(
                    (0, 0, 800, 600), "", enforceable=False, source="unavailable"
                )
            screen = pointer_screen
        if screen is not None:
            bounds = _tk_screen_bounds(screen.visibleFrame(), main_frame)
            if bounds is not None:
                try:
                    identity = str(screen.deviceDescription()["NSScreenNumber"])
                except (AttributeError, KeyError, TypeError):
                    # Synthetic/older AppKit bridges can lack a stable ID.
                    return bounds
                return MonitorContext(bounds, identity)
    except Exception as exc:
        logger.debug("Could not determine the tray display bounds: %s", exc)
    return MonitorContext((0, 0, 800, 600), "", enforceable=False, source="unavailable")


def _center_window_geometry(
    window_width: int, window_height: int, screen_bounds
) -> Optional[Tuple[int, int, int, int]]:
    """Return centered ``(x, y, width, height)`` geometry for a screen."""
    return center_geometry(window_width, window_height, screen_bounds)


def _place_window_on_screen(
    window, screen_bounds, window_width: int, window_height: int
) -> bool:
    """Center a Tk window on explicit screen bounds when available."""
    return place_tk_window(window, screen_bounds, window_width, window_height)


def _scroll_canvas(event, canvas) -> str:
    """Scroll a Tk canvas for native mouse-wheel events."""
    button = getattr(event, "num", None)
    delta = getattr(event, "delta", 0)
    if button == 4:
        units = -1
    elif button == 5:
        units = 1
    elif delta:
        delta = int(delta)
        magnitude = max(1, abs(delta) // 120)
        units = -magnitude if delta > 0 else magnitude
    else:
        return "break"
    canvas.yview_scroll(units, "units")
    return "break"


def _merge_browse_paths(current: str, selected) -> str:
    """Append selected paths to a comma-separated form field."""
    existing = [
        path.strip()
        for path in str(current or "").replace("\n", ",").split(",")
        if path.strip()
    ]
    if isinstance(selected, str):
        selected = [selected] if selected else []
    for path in selected or ():
        path = str(path).strip()
        if path and path not in existing:
            existing.append(path)
    return ", ".join(existing)


def _browse_selection(current: str, selected, kind: str) -> str:
    """Apply a file or directory browser selection to a form field."""
    if kind == "directory":
        selected_path = str(selected or "").strip()
        return selected_path or str(current or "")
    return _merge_browse_paths(current, selected)


def _browse_initialdir(value: str) -> Optional[str]:
    """Return a usable initial directory for a path browser."""
    first_path = str(value or "").replace("\n", ",").split(",", 1)[0].strip()
    if not first_path:
        return None
    candidate = Path(first_path).expanduser()
    if candidate.is_dir():
        return str(candidate)
    parent = candidate.parent
    return str(parent) if parent.is_dir() else None


def _dynamic_default_value(specification: Dict[str, Any], value: str) -> Optional[str]:
    """Build a dependent default value from the selected field value."""
    value = str(value or "").strip()
    if not value:
        return None
    value_by = specification.get("value_by")
    if isinstance(value_by, dict):
        return value_by.get(value)
    max_length = specification.get("value_max_length")
    if isinstance(max_length, int) and max_length > 0:
        value = value[:max_length]
    separator = str(specification.get("separator", "-"))
    return (
        f"{specification.get('prefix', '')}{value}"
        f"{separator}{specification.get('suffix', '')}"
    )


def _format_local_image_choice(reference: str, created_at: str) -> str:
    """Return the image reference with optional creation metadata for display."""
    created_at = str(created_at or "").strip()
    if not created_at:
        return reference

    # Podman and Docker report ``CreatedAt`` in UTC with a trailing timezone
    # name. Convert it using the host timezone before showing it in the picker.
    parse_value = created_at[:-4] if created_at.endswith(" UTC") else created_at
    try:
        try:
            parsed = datetime.strptime(parse_value, "%Y-%m-%d %H:%M:%S %z")
        except ValueError:
            parsed = datetime.fromisoformat(parse_value.replace("Z", "+00:00"))
    except ValueError:
        display_date = created_at
    else:
        local_time = parsed.astimezone()
        timezone_name = local_time.tzname() or local_time.strftime("%z")
        display_date = f"{local_time:%Y-%m-%d %H:%M:%S} {timezone_name}"
    return f"{reference} (created {display_date})"


def _local_image_choices(*, container_engine: Optional[str] = None):
    """List support images in the creation engine, or raise a display-safe error."""
    from ai_guardian.sandbox import DEFAULT_CONTAINER_ENGINE

    engine = (
        container_engine
        or os.environ.get("CONTAINER_ENGINE")
        or DEFAULT_CONTAINER_ENGINE
    )
    engine_name = Path(engine).stem
    engine_label = (
        engine_name if engine_name in {"podman", "docker"} else "Container engine"
    )
    try:
        result = subprocess.run(
            [
                engine,
                "image",
                "ls",
                "--filter",
                "label=ai-guardian.support-image=true",
                "--format",
                "json",
            ],
            capture_output=True,
            text=True,
            check=False,
            timeout=10,
        )
    except FileNotFoundError:
        raise RuntimeError(
            f"{engine_label} is not available. Check the selected container engine installation."
        ) from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(
            f"{engine_label} image discovery timed out. Check the engine connection and try Browse again."
        ) from None
    except OSError:
        raise RuntimeError(
            f"{engine_label} image discovery could not be started. Check the engine connection."
        ) from None
    if result.returncode != 0:
        raise RuntimeError(
            f"{engine_label} image discovery failed (exit {result.returncode}). Check that the engine is running and accessible."
        )

    choices = []
    seen_references = set()
    try:
        output = (result.stdout or "").strip()
        # Podman returns one array; Docker emits one JSON object per tagged row.
        if not output or output == "null":
            records = []
        elif output.startswith("["):
            records = json.loads(output)
        else:
            records = [json.loads(line) for line in output.splitlines() if line.strip()]
        for record in records:
            if not isinstance(record, dict) or not any(
                key in record
                for key in ("Names", "RepoTags", "Repository", "repository", "Id", "ID")
            ):
                raise ValueError("Invalid image row")
            references = record.get("Names") or record.get("RepoTags") or []
            if not isinstance(references, list) or any(
                not isinstance(value, str) for value in references
            ):
                raise ValueError("Invalid image references")
            repository = record.get("Repository", record.get("repository"))
            tag = record.get("Tag", record.get("tag"))
            if repository and tag:
                references = [f"{repository}:{tag}", *references]
            created_at = record.get("CreatedAt") or ""
            if not isinstance(created_at, str):
                raise ValueError("Invalid image date")
            for reference in references:
                reference = reference.strip()
                if (
                    not reference
                    or "<none>" in reference
                    or reference in seen_references
                ):
                    continue
                seen_references.add(reference)
                choices.append((reference, created_at.strip()))
    except (json.JSONDecodeError, TypeError, ValueError):
        raise RuntimeError(
            f"{engine_label} returned invalid image-list JSON. Check the engine version and try Browse again."
        ) from None
    return choices


def _local_image_browser_content(*, container_engine: Optional[str] = None):
    """Keep empty stores distinct from discovery failures in both form providers."""
    try:
        choices = _local_image_choices(container_engine=container_engine)
    except RuntimeError as exc:
        logger.warning("Local image discovery: %s", exc)
        return [], str(exc)
    return choices, (
        ""
        if choices
        else (
            "No labeled local AI Guardian images were found in the selected engine. "
            "Custom references can still be typed in the form."
        )
    )


def _show_local_image_picker(
    parent,
    variable,
    screen_bounds: Optional[ScreenBounds] = None,
    *,
    container_engine: Optional[str] = None,
) -> None:
    """Let the user select a labeled local AI Guardian image."""
    import tkinter as tk
    from tkinter import ttk

    choices, status = _local_image_browser_content(container_engine=container_engine)
    dialog = tk.Toplevel(parent)
    dialog.title("Select local AI Guardian image")
    dialog.geometry("620x300")
    _place_window_on_screen(dialog, screen_bounds, 620, 300)
    dialog.minsize(440, 220)
    dialog.transient(parent)
    dialog.rowconfigure(1, weight=1)
    dialog.columnconfigure(0, weight=1)

    ttk.Label(
        dialog,
        text=(
            "Images labeled ai-guardian.support-image=true are shown. "
            "Custom references can be typed in the form."
        ),
        justify="left",
        wraplength=580,
    ).grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 8))

    list_frame = ttk.Frame(dialog, padding=(12, 0, 12, 0))
    list_frame.grid(row=1, column=0, sticky="nsew")
    list_frame.rowconfigure(0, weight=1)
    list_frame.columnconfigure(0, weight=1)
    listbox = tk.Listbox(list_frame, exportselection=False)
    listbox.grid(row=0, column=0, sticky="nsew")
    scrollbar = ttk.Scrollbar(list_frame, orient="vertical", command=listbox.yview)
    scrollbar.grid(row=0, column=1, sticky="ns")
    listbox.configure(yscrollcommand=scrollbar.set)
    for reference, created_at in choices:
        listbox.insert(tk.END, _format_local_image_choice(reference, created_at))

    current = str(variable.get() or "")
    references = [reference for reference, _created_at in choices]
    if current in references:
        listbox.selection_set(references.index(current))
        listbox.see(references.index(current))
    elif choices:
        listbox.selection_set(0)

    ttk.Label(dialog, text=status, foreground="#666666", wraplength=580).grid(
        row=2, column=0, sticky="w", padx=12, pady=(8, 0)
    )

    buttons = ttk.Frame(dialog, padding=12)
    buttons.grid(row=3, column=0, sticky="ew")
    buttons.columnconfigure(0, weight=1)

    def close() -> None:
        dialog.destroy()

    def select() -> None:
        selected = listbox.curselection()
        if selected:
            variable.set(references[selected[0]])
        close()

    ttk.Button(buttons, text="Cancel", command=close).grid(row=0, column=0, sticky="w")
    ttk.Button(
        buttons,
        text="Select",
        command=select,
        state="normal" if choices else "disabled",
    ).grid(row=0, column=1, sticky="e", padx=(8, 0))
    listbox.bind("<Double-Button-1>", lambda _event: select())
    dialog.bind("<Return>", lambda _event: select())
    dialog.bind("<Escape>", lambda _event: close())
    dialog.protocol("WM_DELETE_WINDOW", close)
    try:
        dialog.grab_set()
    except tk.TclError:
        # Some desktop environments reject nested grabs; the picker remains
        # usable as a transient window in that case.
        pass


class _TkTextVariable:
    """Adapt a multiline Tk text widget to the form variable interface."""

    def __init__(self, widget):
        self.widget = widget

    def get(self):
        return self.widget.get("1.0", "end-1c")

    def set(self, value):
        self.widget.delete("1.0", "end")
        if value:
            self.widget.insert("1.0", str(value))


def _present_tk_sandbox_form(root, tk) -> None:
    """Raise the form briefly, then restore focus after the tray menu closes."""
    # KDE/XWayland may close the tray popup after this child maps. Restore focus
    # once after that handoff, without keeping the form always-on-top.
    present_tk_window(root, tk, grab=True)


def _show_tkinter_form(
    title: str,
    message: str,
    fields: Iterable[Dict[str, Any]],
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    submit_label: str = "Continue",
) -> Optional[Dict[str, Any]]:
    """Show a blocking Tk form and return its values, or ``None`` on cancel."""
    import tkinter as tk
    from tkinter import filedialog, ttk

    from ai_guardian.ui.display import _ensure_tcl_library

    _ensure_tcl_library()
    field_list = tuple(fields)
    controls: Dict[str, Tuple[str, Any]] = {}
    control_widgets: Dict[str, list[Any]] = {}
    field_labels: Dict[str, list[ttk.Label]] = {}
    enabled_states: Dict[str, bool] = {}
    dynamic_defaults: Dict[str, str] = {}
    required_checkbox_vars: list[tuple[str, Any]] = []
    submit_updater: Optional[Callable[[], None]] = None
    result: Dict[str, Any] = {}

    root = create_tk_root()
    root.withdraw()
    root.title(title)
    root.geometry("760x680")
    _place_window_on_screen(root, screen_bounds, 760, 680)
    root.minsize(620, 380)
    root.resizable(True, True)
    root.rowconfigure(0, weight=1)
    root.columnconfigure(0, weight=1)
    container = ttk.Frame(root, padding=12)
    container.grid(row=0, column=0, sticky="nsew")
    container.rowconfigure(0, weight=1)
    container.columnconfigure(0, weight=1)
    canvas = tk.Canvas(container, highlightthickness=0)
    canvas.grid(row=0, column=0, sticky="nsew")
    scrollbar = ttk.Scrollbar(container, orient="vertical", command=canvas.yview)
    scrollbar.grid(row=0, column=1, sticky="ns")
    canvas.configure(yscrollcommand=scrollbar.set)
    frame = ttk.Frame(canvas, padding=4)
    frame_window = canvas.create_window((0, 0), window=frame, anchor="nw")
    frame.columnconfigure(1, weight=1)

    def update_scroll_region(_event=None) -> None:
        canvas.configure(scrollregion=canvas.bbox("all"))

    def resize_form(event) -> None:
        canvas.itemconfigure(frame_window, width=event.width)

    def scroll_form(event):
        return _scroll_canvas(event, canvas)

    frame.bind("<Configure>", update_scroll_region)
    canvas.bind("<Configure>", resize_form)
    variable: Any
    control: Any
    widgets: list[Any]
    for sequence in ("<MouseWheel>", "<Button-4>", "<Button-5>"):
        root.bind(sequence, scroll_form, add="+")
    ttk.Label(frame, text=message, justify="left", wraplength=600).grid(
        row=0, column=0, columnspan=2, sticky="w", pady=(0, 14)
    )

    row = 1
    for field in field_list:
        name = str(field.get("name", ""))
        label = str(field.get("label", name))
        if field.get("required"):
            label += " *"
        label_widget = ttk.Label(frame, text=label)
        label_widget.grid(row=row, column=0, sticky="w", padx=(0, 12), pady=4)
        field_labels[name] = [label_widget]

        kind = field.get("type", "text")
        default = field.get("default", "")
        if kind == "bool":
            variable = tk.BooleanVar(value=bool(default))
            if field.get("required"):
                required_checkbox_vars.append((name, variable))
            control = ttk.Checkbutton(frame, variable=variable)
            control.grid(row=row, column=1, sticky="w", pady=4)
            widgets = [control]
        elif kind == "choice":
            choices = [str(choice) for choice in field.get("choices", ())]
            choice_default = _choice_default(field, choices)
            variable = tk.StringVar(
                value="" if choice_default is None else choice_default
            )
            control = ttk.Combobox(
                frame,
                textvariable=variable,
                values=choices,
                state="normal" if field.get("editable") else "readonly",
                width=int(field.get("width", 44)),
            )
            control.grid(row=row, column=1, sticky="w", pady=4)
            widgets = [control]
        elif kind == "textarea":
            control_frame = ttk.Frame(frame)
            control_frame.grid(row=row, column=1, sticky="nsew", pady=4)
            control_frame.rowconfigure(0, weight=1)
            control_frame.columnconfigure(0, weight=1)
            control = tk.Text(
                control_frame,
                width=int(field.get("width", 80)),
                height=int(field.get("height", 18)),
                wrap="none",
            )
            control.insert("1.0", "" if default is None else str(default))
            control.grid(row=0, column=0, sticky="nsew")
            vertical_scrollbar = ttk.Scrollbar(
                control_frame, orient="vertical", command=control.yview
            )
            vertical_scrollbar.grid(row=0, column=1, sticky="ns")
            horizontal_scrollbar = ttk.Scrollbar(
                control_frame, orient="horizontal", command=control.xview
            )
            horizontal_scrollbar.grid(row=1, column=0, sticky="ew")
            control.configure(
                yscrollcommand=vertical_scrollbar.set,
                xscrollcommand=horizontal_scrollbar.set,
            )
            frame.rowconfigure(row, weight=1)
            variable = _TkTextVariable(control)
            widgets = [control]
        elif kind == "image":
            variable = tk.StringVar(value="" if default is None else str(default))
            control_frame = ttk.Frame(frame)
            control_frame.grid(row=row, column=1, sticky="ew", pady=4)
            control = ttk.Entry(
                control_frame,
                textvariable=variable,
                width=int(field.get("width", 44)),
            )
            control.grid(row=0, column=0, sticky="ew")
            control_frame.columnconfigure(0, weight=1)

            def browse_image(variable: tk.Variable = variable) -> None:
                engine_control = controls.get("container_engine")
                _show_local_image_picker(
                    root,
                    variable,
                    screen_bounds,
                    container_engine=(
                        engine_control[1].get() if engine_control else None
                    ),
                )

            browse_button = ttk.Button(
                control_frame,
                text="Browse...",
                command=browse_image,
            )
            browse_button.grid(row=0, column=1, padx=(6, 0))
            widgets = [control, browse_button]
        elif kind in {"file", "directory"}:
            variable = tk.StringVar(value="" if default is None else str(default))
            control_frame = ttk.Frame(frame)
            control_frame.grid(row=row, column=1, sticky="ew", pady=4)
            control = ttk.Entry(
                control_frame,
                textvariable=variable,
                width=int(field.get("width", 44)),
                show="*" if field.get("secret") else "",
            )
            control.grid(row=0, column=0, sticky="ew")
            control_frame.columnconfigure(0, weight=1)

            def browse(variable=variable, field=field, kind=kind):
                _place_window_on_screen(
                    root, screen_bounds, root.winfo_width(), root.winfo_height()
                )
                root.update_idletasks()
                title = field.get("browse_title", "Select a path")
                if placement_notice(screen_bounds):
                    title += " — Move this window to the tray screen"
                options = {"title": title, "parent": root}
                initialdir = _browse_initialdir(variable.get())
                if initialdir:
                    options["initialdir"] = initialdir
                selected: Any = None
                if kind == "directory":
                    selected = filedialog.askdirectory(**options)
                elif field.get("multiple"):
                    selected = filedialog.askopenfilenames(**options)
                else:
                    selected = filedialog.askopenfilename(**options)
                variable.set(_browse_selection(variable.get(), selected, kind))

            browse_button = ttk.Button(control_frame, text="Browse...", command=browse)
            browse_button.grid(row=0, column=1, padx=(6, 0))
            widgets = [control, browse_button]
        else:
            variable = tk.StringVar(value="" if default is None else str(default))
            control = ttk.Entry(
                frame,
                textvariable=variable,
                width=int(field.get("width", 52)),
                show="*" if field.get("secret") else "",
            )
            control.grid(row=row, column=1, sticky="ew", pady=4)
            widgets = [control]
        controls[name] = (kind, variable)
        control_widgets[name] = widgets
        enabled_states[name] = True
        if isinstance(field.get("dynamic_default"), dict):
            dynamic_defaults[name] = str(variable.get())

        help_text = field.get("help")
        if help_text:
            help_label = ttk.Label(
                frame,
                text=str(help_text),
                justify="left",
                wraplength=460,
            )
            help_label.grid(row=row + 1, column=1, sticky="w", pady=(0, 4))
            field_labels[name].append(help_label)
            row += 2
        else:
            row += 1

    def refresh_enabled_states(*_args) -> None:
        """Refresh dependent choices and enable or disable dependent fields."""
        for field in field_list:
            name = str(field.get("name", ""))
            choices_spec = field.get("choices_by")
            if isinstance(choices_spec, dict):
                dependency = controls.get(str(choices_spec.get("field", "")))
                choices_by_value = choices_spec.get("values")
                if dependency and isinstance(choices_by_value, dict):
                    choices = choices_by_value.get(str(dependency[1].get()), ())
                    if isinstance(choices, (list, tuple, set)):
                        normalized_choices = [str(choice) for choice in choices]
                        for widget in control_widgets.get(name, ()):
                            widget.configure({"values": normalized_choices})
                        if (
                            field.get("clear_when_choice_invalid")
                            and str(controls[name][1].get()) not in normalized_choices
                        ):
                            controls[name][1].set(
                                normalized_choices[0] if normalized_choices else ""
                            )
            editable_spec = field.get("editable_by")
            if isinstance(editable_spec, dict):
                dependency = controls.get(str(editable_spec.get("field", "")))
                editable_by_value = editable_spec.get("values")
                if dependency and isinstance(editable_by_value, dict):
                    editable = bool(
                        editable_by_value.get(str(dependency[1].get()), False)
                    )
                    for widget in control_widgets.get(name, ()):
                        widget.configure(
                            {"state": "normal" if editable else "readonly"}
                        )
            current_values = {
                control_name: variable.get()
                for control_name, (_kind, variable) in controls.items()
            }
            enabled = _field_enabled(field, current_values)
            enabled_states[name] = enabled
            if not enabled and field.get("clear_when_disabled"):
                controls[name][1].set(False if controls[name][0] == "bool" else "")
            for widget in control_widgets.get(name, ()):
                if controls[name][0] == "textarea":
                    widget.configure(state="normal" if enabled else "disabled")
                else:
                    widget.state(["!disabled"] if enabled else ["disabled"])
            for widget in field_labels.get(name, ()):
                widget.state(["!disabled"] if enabled else ["disabled"])
        if submit_updater is not None:
            submit_updater()

    def refresh_dynamic_defaults(*_args) -> None:
        """Update untouched defaults that depend on another field."""
        for field in field_list:
            name = str(field.get("name", ""))
            specification = field.get("dynamic_default")
            if not isinstance(specification, dict):
                continue
            dependency = controls.get(str(specification.get("field", "")))
            target = controls.get(name)
            if not dependency or not target:
                continue
            target_variable = target[1]
            if str(target_variable.get()) != dynamic_defaults.get(name):
                continue
            updated = _dynamic_default_value(specification, str(dependency[1].get()))
            if updated is None:
                continue
            target_variable.set(updated)
            dynamic_defaults[name] = updated

    for field in field_list:
        condition = field.get("enabled_when")
        if not isinstance(condition, dict):
            continue
        dependency = controls.get(str(condition.get("field", "")))
        if dependency:
            dependency[1].trace_add("write", refresh_enabled_states)
    for field in field_list:
        specification = field.get("dynamic_default")
        if not isinstance(specification, dict):
            continue
        dependency = controls.get(str(specification.get("field", "")))
        if dependency:
            dependency[1].trace_add("write", refresh_dynamic_defaults)
    refresh_enabled_states()

    error = tk.StringVar()
    error_row = row
    ttk.Label(frame, textvariable=error, foreground="#b00020").grid(
        row=error_row, column=0, columnspan=2, sticky="w", pady=(4, 0)
    )

    def submit() -> None:
        values: Dict[str, Any] = {}
        missing = []
        for field in field_list:
            name = str(field.get("name", ""))
            kind, variable = controls[name]
            value = variable.get()
            if not enabled_states.get(name, True):
                value = False if kind == "bool" else ""
            if kind != "bool" and isinstance(value, str):
                value = value.strip()
            values[name] = value
            if field.get("required") and enabled_states.get(name, True) and not value:
                missing.append(str(field.get("label", name)))
        if missing:
            error.set("Required: " + ", ".join(missing))
            return
        result.update(values)
        root.destroy()

    def cancel() -> None:
        root.destroy()

    button_row = error_row + 1
    ttk.Button(frame, text="Cancel", command=cancel).grid(
        row=button_row, column=0, sticky="w", pady=(14, 0)
    )
    submit_button = ttk.Button(frame, text=submit_label, command=submit)
    if required_checkbox_vars:

        def update_submit_state(*_args) -> None:
            """Require consent only for required checkboxes currently enabled."""
            ready = all(
                not enabled_states.get(name, True) or variable.get()
                for name, variable in required_checkbox_vars
            )
            submit_button.state(["!disabled"] if ready else ["disabled"])

        submit_updater = update_submit_state
        for _name, variable in required_checkbox_vars:
            variable.trace_add("write", update_submit_state)
        update_submit_state()
    submit_button.grid(row=button_row, column=1, sticky="e", pady=(14, 0))
    root.protocol("WM_DELETE_WINDOW", cancel)
    root.bind("<Escape>", lambda _event: cancel())
    submit_key = (
        "<Control-Return>"
        if any(field.get("type") == "textarea" for field in field_list)
        else "<Return>"
    )
    root.bind(submit_key, lambda _event: submit())
    _present_tk_sandbox_form(root, tk)
    root.mainloop()
    return result or None


def _show_tkinter_form_subprocess(
    title: str,
    message: str,
    fields: Iterable[Dict[str, Any]],
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    submit_label: str = "Continue",
) -> Optional[Dict[str, Any]]:
    """Run a Tk form outside the tray process to isolate GUI toolkit state."""
    payload = json.dumps(
        {
            "title": title,
            "message": message,
            "fields": tuple(fields),
            "screen_bounds": screen_payload(screen_bounds),
            "submit_label": submit_label,
        },
        ensure_ascii=False,
    )
    child = (
        "import json, sys; "
        "from ai_guardian.tray.sandbox_dialog import _show_tkinter_form; "
        "from ai_guardian.ui.modal import run_modal_child; "
        "p=json.loads(sys.argv[1]); "
        "run_modal_child(lambda: _show_tkinter_form(p['title'], p['message'], p['fields'], "
        "screen_bounds=p.get('screen_bounds'), "
        "submit_label=p.get('submit_label', 'Continue')))"
    )
    process = run_modal_subprocess([sys.executable, "-c", child, payload])
    output = (process.stdout or "").strip().splitlines()
    if not output:
        return None
    try:
        value = json.loads(output[-1])
    except json.JSONDecodeError:
        logger.warning("Sandbox form returned invalid JSON")
        return None
    return value if isinstance(value, dict) else None


def _set_text_wrap(text, enabled: bool) -> None:
    """Switch a Tk text widget between wrapped and horizontally scrollable text."""
    text.configure(wrap="word" if enabled else "none")


def _show_tkinter_progress(
    title: str,
    message: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    cancelable: bool = False,
) -> None:
    """Show live sandbox output and keep failed operations available."""
    import tkinter as tk
    from tkinter import ttk

    from ai_guardian.ui.display import _ensure_tcl_library

    _ensure_tcl_library()
    updates: queue.Queue[Dict[str, Any]] = queue.Queue()
    log_parts: list[str] = []
    completed = False
    root = create_tk_root()
    root.withdraw()
    root.title(title)
    root.geometry("760x480")
    _place_window_on_screen(root, screen_bounds, 760, 480)
    root.minsize(520, 280)

    frame = ttk.Frame(root, padding=16)
    frame.grid(row=0, column=0, sticky="nsew")
    root.rowconfigure(0, weight=1)
    root.columnconfigure(0, weight=1)
    frame.rowconfigure(3, weight=1)
    frame.columnconfigure(0, weight=1)

    ttk.Label(frame, text=message, justify="left", wraplength=700).grid(
        row=0, column=0, sticky="w", pady=(0, 4)
    )
    status = tk.StringVar(value="Running...")
    ttk.Label(frame, textvariable=status, justify="left").grid(
        row=1, column=0, sticky="w", pady=(0, 10)
    )
    progressbar = ttk.Progressbar(frame, mode="indeterminate")
    progressbar.grid(row=2, column=0, sticky="ew", pady=(0, 10))
    progressbar.start(12)

    log_frame = ttk.Frame(frame)
    log_frame.grid(row=3, column=0, sticky="nsew")
    log_frame.rowconfigure(0, weight=1)
    log_frame.columnconfigure(0, weight=1)
    text = tk.Text(log_frame, wrap="none", state="disabled")
    text.grid(row=0, column=0, sticky="nsew")
    scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=text.yview)
    scrollbar.grid(row=0, column=1, sticky="ns")
    horizontal_scrollbar = ttk.Scrollbar(
        log_frame,
        orient="horizontal",
        command=text.xview,
    )
    horizontal_scrollbar.grid(row=1, column=0, sticky="ew")
    text.configure(
        xscrollcommand=horizontal_scrollbar.set,
        yscrollcommand=scrollbar.set,
    )

    wrap_lines = tk.BooleanVar(master=root, value=False)

    def toggle_wrap() -> None:
        _set_text_wrap(text, wrap_lines.get())

    ttk.Checkbutton(
        frame,
        text="Wrap lines",
        variable=wrap_lines,
        command=toggle_wrap,
    ).grid(row=4, column=0, sticky="w", pady=(8, 0))

    def replace_log(value: str) -> None:
        text.configure(state="normal")
        text.delete("1.0", "end")
        if value:
            text.insert("1.0", value)
        text.configure(state="disabled")
        text.see("end")

    def append_log(value: str) -> None:
        log_parts.append(value)
        text.configure(state="normal")
        text.insert("end", value)
        text.configure(state="disabled")
        text.see("end")

    copy_status = tk.StringVar()

    def copy() -> None:
        copy_status.set(_copy_sandbox_log("".join(log_parts), clipboard_owner=root))

    def connect() -> None:
        connect_button.configure(state="disabled")
        status.set("Opening sandbox connection...")
        try:
            print(json.dumps({"type": "connect"}), flush=True)
        except (OSError, ValueError):
            logger.debug("Unable to send sandbox connect action", exc_info=True)
            status.set("Unable to open sandbox connection.")
            connect_button.configure(state="normal")

    ttk.Label(frame, textvariable=copy_status, justify="left").grid(
        row=5, column=0, sticky="w", pady=(8, 0)
    )

    def close() -> None:
        progressbar.stop()
        root.destroy()

    def cancel() -> None:
        nonlocal completed
        if completed:
            close()
            return
        try:
            print(json.dumps({"type": "cancel"}), flush=True)
        except (OSError, ValueError):
            logger.debug("Unable to send sandbox progress cancellation", exc_info=True)
        completed = True
        progressbar.stop()
        root.destroy()

    button_frame = ttk.Frame(frame)
    button_frame.grid(row=6, column=0, sticky="e", pady=(12, 0))
    connect_button = ttk.Button(button_frame, text="Connect", command=connect)
    copy_button = ttk.Button(button_frame, text="Copy", command=copy)
    cancel_button = ttk.Button(
        button_frame,
        text="Cancel" if cancelable else "Close",
        command=cancel if cancelable else close,
    )
    copy_button.pack(side="left")
    cancel_button.pack(side="left", padx=(8, 0))
    close_handler = cancel if cancelable else close
    root.protocol("WM_DELETE_WINDOW", close_handler)
    root.bind("<Escape>", lambda _event: close_handler())

    def read_updates() -> None:
        try:
            for line in sys.stdin:
                try:
                    updates.put(json.loads(line))
                except json.JSONDecodeError:
                    logger.debug("Ignoring malformed sandbox progress update")
        finally:
            updates.put({"type": "eof"})

    def poll_updates() -> None:
        nonlocal completed
        try:
            while True:
                update = updates.get_nowait()
                update_type = update.get("type")
                if update_type == "output":
                    append_log(str(update.get("text") or ""))
                elif update_type == "status":
                    status.set(str(update.get("message") or "Running..."))
                elif update_type == "close":
                    completed = True
                    progressbar.stop()
                    root.after(0, close)
                elif update_type == "complete":
                    completed = True
                    progressbar.stop()
                    if cancelable:
                        cancel_button.configure(text="Close", command=close)
                    final_log = update.get("log")
                    if isinstance(final_log, str) and final_log != "".join(log_parts):
                        log_parts[:] = [final_log]
                        replace_log(final_log)
                    message = str(update.get("message") or "")
                    if update.get("success"):
                        status.set(message or "Completed.")
                        if update.get("connect_available"):
                            connect_button.pack(
                                side="left", padx=(0, 8), before=copy_button
                            )
                        # Keep successful output available for review. Closing
                        # after a short timer made fast operations look like a
                        # modal flash and hid their completion details.
                    else:
                        status.set(message or "Operation failed. Review output.")
                elif update_type == "eof" and not completed:
                    status.set("Operation ended before completion.")
        except queue.Empty:
            pass

        try:
            if root.winfo_exists():
                root.after(50, poll_updates)
        except tk.TclError:
            pass

    threading.Thread(
        target=read_updates,
        daemon=True,
        name="sandbox-progress-reader",
    ).start()
    root.after(50, poll_updates)
    present_tk_window(root, tk, grab=True)
    print(_PROGRESS_READY, flush=True)
    root.mainloop()


def _show_tkinter_log(
    title: str,
    message: str,
    log_text: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> None:
    """Show captured sandbox output in a scrollable Tk window."""
    import tkinter as tk
    from tkinter import ttk

    from ai_guardian.ui.display import _ensure_tcl_library

    _ensure_tcl_library()
    root = create_tk_root()
    root.withdraw()
    root.title(title)
    root.geometry("760x480")
    _place_window_on_screen(root, screen_bounds, 760, 480)
    root.minsize(520, 280)

    frame = ttk.Frame(root, padding=16)
    frame.grid(row=0, column=0, sticky="nsew")
    root.rowconfigure(0, weight=1)
    root.columnconfigure(0, weight=1)
    frame.rowconfigure(1, weight=1)
    frame.columnconfigure(0, weight=1)

    ttk.Label(frame, text=message, justify="left", wraplength=700).grid(
        row=0, column=0, sticky="w", pady=(0, 10)
    )
    log_frame = ttk.Frame(frame)
    log_frame.grid(row=1, column=0, sticky="nsew")
    log_frame.rowconfigure(0, weight=1)
    log_frame.columnconfigure(0, weight=1)
    text = tk.Text(log_frame, wrap="none", state="normal")
    text.grid(row=0, column=0, sticky="nsew")
    scrollbar = ttk.Scrollbar(log_frame, orient="vertical", command=text.yview)
    scrollbar.grid(row=0, column=1, sticky="ns")
    horizontal_scrollbar = ttk.Scrollbar(
        log_frame,
        orient="horizontal",
        command=text.xview,
    )
    horizontal_scrollbar.grid(row=1, column=0, sticky="ew")
    text.configure(
        xscrollcommand=horizontal_scrollbar.set,
        yscrollcommand=scrollbar.set,
    )
    text.insert("1.0", log_text or "(no output)")
    text.configure(state="disabled")
    copy_status = tk.StringVar()

    def copy() -> None:
        copy_status.set(_copy_sandbox_log(log_text, clipboard_owner=root))

    wrap_lines = tk.BooleanVar(master=root, value=False)

    def toggle_wrap() -> None:
        _set_text_wrap(text, wrap_lines.get())

    ttk.Checkbutton(
        frame,
        text="Wrap lines",
        variable=wrap_lines,
        command=toggle_wrap,
    ).grid(row=2, column=0, sticky="w", pady=(8, 0))
    ttk.Label(frame, textvariable=copy_status, justify="left").grid(
        row=3, column=0, sticky="w", pady=(8, 0)
    )

    def close() -> None:
        root.destroy()

    button_frame = ttk.Frame(frame)
    button_frame.grid(row=4, column=0, sticky="e", pady=(12, 0))
    ttk.Button(button_frame, text="Copy", command=copy).pack(side="left")
    ttk.Button(button_frame, text="Close", command=close).pack(side="left", padx=(8, 0))
    root.protocol("WM_DELETE_WINDOW", close)
    root.bind("<Escape>", lambda _event: close())
    present_tk_window(root, tk, grab=True)
    root.mainloop()


def _show_tkinter_confirmation(
    title: str,
    message: str,
    expected_name: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Show a destructive-action confirmation requiring the sandbox name."""
    import tkinter as tk
    from tkinter import ttk

    from ai_guardian.ui.display import _ensure_tcl_library

    _ensure_tcl_library()
    root = create_tk_root()
    root.withdraw()
    root.title(title)
    root.geometry("560x320")
    _place_window_on_screen(root, screen_bounds, 560, 320)
    root.minsize(480, 300)
    root.resizable(True, False)
    root.columnconfigure(0, weight=1)

    frame = ttk.Frame(root, padding=16)
    frame.grid(row=0, column=0, sticky="nsew")
    frame.columnconfigure(0, weight=1)

    ttk.Label(frame, text=message, justify="left", wraplength=510).grid(
        row=0, column=0, sticky="w", pady=(0, 14)
    )
    ttk.Label(frame, text="Sandbox name to copy:").grid(
        row=1, column=0, sticky="w", pady=(0, 4)
    )
    name_frame = ttk.Frame(frame)
    name_frame.grid(row=2, column=0, sticky="ew")
    name_frame.columnconfigure(0, weight=1)
    displayed_name = tk.StringVar(value=expected_name)
    ttk.Entry(
        name_frame,
        textvariable=displayed_name,
        state="readonly",
    ).grid(row=0, column=0, sticky="ew")
    copy_status = tk.StringVar()

    def copy_name() -> None:
        copy_status.set(_copy_sandbox_name_to_tk(expected_name, root))

    ttk.Button(name_frame, text="Copy", command=copy_name).grid(
        row=0, column=1, padx=(8, 0)
    )

    ttk.Label(frame, text="Type the sandbox name to confirm:").grid(
        row=3, column=0, sticky="w", pady=(10, 0)
    )
    name = tk.StringVar()
    entry = ttk.Entry(frame, textvariable=name)
    entry.grid(row=4, column=0, sticky="ew", pady=(4, 0))
    error = tk.StringVar()
    ttk.Label(frame, textvariable=error, foreground="#b00020").grid(
        row=5, column=0, sticky="w", pady=(6, 0)
    )
    ttk.Label(frame, textvariable=copy_status).grid(
        row=6, column=0, sticky="w", pady=(4, 0)
    )

    confirmed = False

    def cancel() -> None:
        root.destroy()

    def confirm() -> None:
        nonlocal confirmed
        if name.get().strip() != expected_name:
            error.set("The sandbox name does not match.")
            entry.focus_set()
            return
        confirmed = True
        root.destroy()

    button_frame = ttk.Frame(frame)
    button_frame.grid(row=7, column=0, sticky="e", pady=(14, 0))
    ttk.Button(button_frame, text="Cancel", command=cancel).pack(side="left")
    ttk.Button(button_frame, text="Delete sandbox", command=confirm).pack(
        side="left", padx=(8, 0)
    )
    root.protocol("WM_DELETE_WINDOW", cancel)
    root.bind("<Escape>", lambda _event: cancel())
    root.bind("<Return>", lambda _event: confirm())
    present_tk_window(root, tk, focus_widget=entry, grab=True)
    root.mainloop()
    return confirmed


def _show_tkinter_confirmation_subprocess(
    title: str,
    message: str,
    expected_name: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Run a destructive-action confirmation outside the tray process."""
    payload = json.dumps(
        {
            "title": title,
            "message": message,
            "expected_name": expected_name,
            "screen_bounds": screen_payload(screen_bounds),
        },
        ensure_ascii=False,
    )
    child = (
        "import json, sys; "
        "from ai_guardian.tray.sandbox_dialog import _show_tkinter_confirmation; "
        "from ai_guardian.ui.modal import run_modal_child; "
        "p=json.loads(sys.argv[1]); "
        "run_modal_child(lambda: _show_tkinter_confirmation(p['title'], p['message'], p['expected_name'], "
        "screen_bounds=p.get('screen_bounds')))"
    )
    process = run_modal_subprocess([sys.executable, "-c", child, payload])
    return (process.stdout or "").strip().splitlines()[-1:] == ["true"]


def _copy_sandbox_name_to_tk(expected_name: str, clipboard_owner) -> str:
    """Copy the exact expected name using the isolated Tk window's clipboard."""
    try:
        # Do not pump Tk events here; Return is bound to the destructive action.
        clipboard_owner.clipboard_clear()
        clipboard_owner.clipboard_append(expected_name)
    except Exception as exc:
        logger.warning(
            "Sandbox name could not be copied to the Tk clipboard (%s)",
            type(exc).__name__,
        )
        return "Could not copy sandbox name; select it and copy manually."
    return "Sandbox name copied to clipboard."


async def _copy_sandbox_name_to_browser(expected_name: str, ui) -> bool:
    """Copy the exact sandbox name through the browser clipboard API."""
    script = (
        "(async () => { try { await navigator.clipboard.writeText("
        f"{json.dumps(expected_name)}"
        "); return true; } catch (_) { return false; } })()"
    )
    try:
        return await ui.run_javascript(script) is True
    except Exception as exc:
        logger.debug(
            "Sandbox name browser clipboard operation failed (%s)",
            type(exc).__name__,
        )
        return False


def _copy_sandbox_log(log_text: str, clipboard_owner=None) -> str:
    """Copy sandbox output and return a short status message for the dialog."""
    text = log_text or ""

    # The log dialog runs in a child Tk process.  Prefer its clipboard owner so
    # the copy works even when xclip/xsel/wl-copy are not installed.  OSC 52
    # cannot be used from this process because its stdout is captured by the
    # tray while the dialog is running.
    if clipboard_owner is not None:
        try:
            clipboard_owner.clipboard_clear()
            clipboard_owner.clipboard_append(text)
            clipboard_owner.update()
            return "Copied to clipboard (Tkinter)."
        except Exception as exc:
            logger.debug("Tkinter clipboard copy failed: %s", exc)

    try:
        from ai_guardian.ui.clipboard import copy_to_system_clipboard

        error, method = copy_to_system_clipboard(text)
        if error is None:
            return f"Copied to clipboard ({method})."
        return f"Copy failed: {error}"
    except Exception as exc:
        logger.warning("Sandbox log could not be copied: %s", exc)
        return f"Copy failed: {exc}"


def _show_tkinter_log_subprocess(
    title: str,
    message: str,
    log_text: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Run the log dialog outside the tray process."""
    payload = json.dumps(
        {
            "title": title,
            "message": message,
            "log": log_text,
            "screen_bounds": screen_payload(screen_bounds),
        },
        ensure_ascii=False,
    )
    child = (
        "import json, sys; "
        "from ai_guardian.tray.sandbox_dialog import _show_tkinter_log; "
        "from ai_guardian.ui.modal import run_modal_child; "
        "p=json.loads(sys.argv[1]); "
        "run_modal_child(lambda: _show_tkinter_log(p['title'], p['message'], p['log'], "
        "screen_bounds=p.get('screen_bounds')))"
    )
    run_modal_subprocess([sys.executable, "-c", child, payload])
    return True


def _show_tkinter_progress_subprocess(
    title: str,
    message: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    on_connect: Optional[Callable[[], Any]] = None,
    cancelable: bool = False,
) -> Optional[SandboxProgress]:
    """Start the live progress window outside the tray process."""
    payload = json.dumps(
        {
            "title": title,
            "message": message,
            "screen_bounds": screen_payload(screen_bounds),
            "cancelable": bool(cancelable),
        },
        ensure_ascii=False,
    )
    child = (
        "import json; "
        "from ai_guardian.tray.sandbox_dialog import _show_tkinter_progress; "
        "p=json.loads(__import__('sys').argv[1]); "
        "_show_tkinter_progress(p['title'], p['message'], "
        "screen_bounds=p.get('screen_bounds'), cancelable=p.get('cancelable', False))"
    )
    try:
        process = subprocess.Popen(
            [sys.executable, "-c", child, payload],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            bufsize=1,
        )
    except OSError as exc:
        logger.warning("Sandbox progress dialog could not be shown: %s", exc)
        return None
    progress = SandboxProgress(process, on_connect=on_connect)
    if not progress.wait_ready():
        progress.close()
        terminate = getattr(process, "terminate", None)
        if callable(terminate):
            terminate()
        return None
    return progress


def _field_enabled(field: Dict[str, Any], values: Dict[str, Any]) -> bool:
    """Return whether a sandbox form field is active for current values."""
    condition = field.get("enabled_when")
    if isinstance(condition, (list, tuple)):
        return all(_condition_matches(item, values) for item in condition)
    return _condition_matches(condition, values)


def _condition_matches(condition: Any, values: Dict[str, Any]) -> bool:
    """Evaluate one field/value dependency for sandbox form activation."""
    if not isinstance(condition, dict):
        return True
    actual = values.get(str(condition.get("field", "")))
    expected = condition.get("values", condition.get("equals"))
    if isinstance(expected, (list, tuple, set)):
        return actual in expected
    return expected is None or actual == expected


def _field_choices(field: Dict[str, Any], values: Dict[str, Any]):
    """Return the currently applicable choices for a form field."""
    choices = field.get("choices", ())
    choices_spec = field.get("choices_by")
    if isinstance(choices_spec, dict):
        selected = values.get(str(choices_spec.get("field", "")))
        choices_by_value = choices_spec.get("values")
        if isinstance(choices_by_value, dict):
            choices = choices_by_value.get(selected, choices)
    if not isinstance(choices, (list, tuple, set)):
        return ()
    return tuple(str(choice) for choice in choices)


def _choice_default(field: Dict[str, Any], choices) -> Optional[str]:
    """Return a choice default that is valid for the rendered provider."""
    default = field.get("default", "")
    normalized = "" if default is None else str(default)
    if field.get("editable"):
        return normalized or None
    if normalized in choices:
        return normalized
    return choices[0] if choices else None


def _form_label(field: Dict[str, Any]) -> str:
    """Build a consistent label for the non-Tk sandbox form providers."""
    label = str(field.get("label", field.get("name", "")))
    return f"{label} *" if field.get("required") else label


def _run_sandbox_browser(kind: str, payload: Dict[str, Any]) -> Any:
    """Give each tray interaction a fresh server, outside the tray's app state.

    Stdin keeps complete policies/logs out of argv limits and process listings.
    The callback is fixed locally, not selected by serialized form input.
    """
    if kind not in {"form", "confirmation", "log"}:
        raise ValueError("Unsupported sandbox browser dialog")
    child = (
        "import json, sys; "
        f"from ai_guardian.tray.sandbox_dialog import _render_nicegui_{kind}; "
        "from ai_guardian.ui.modal import run_modal_child; "
        "p=json.load(sys.stdin); "
        f"run_modal_child(lambda: _render_nicegui_{kind}(**p))"
    )
    process = run_modal_subprocess(
        [sys.executable, "-c", child],
        input_text=json.dumps(
            payload, ensure_ascii=False, default=monitor_json_default
        ),
    )
    output = (process.stdout or "").strip().splitlines()
    return json.loads(output[-1]) if output else None


def _show_nicegui_form(
    title: str,
    message: str,
    fields: Iterable[Dict[str, Any]],
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    submit_label: str = "Continue",
) -> Optional[Dict[str, Any]]:
    result = _run_sandbox_browser(
        "form",
        {
            "title": title,
            "message": message,
            "fields": tuple(fields),
            "screen_bounds": screen_payload(screen_bounds),
            "submit_label": submit_label,
        },
    )
    return result if isinstance(result, dict) else None


def _render_nicegui_form(
    title: str,
    message: str,
    fields: Iterable[Dict[str, Any]],
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    submit_label: str = "Continue",
) -> Optional[Dict[str, Any]]:
    """Show the sandbox form in a browser using NiceGUI."""
    from nicegui import app, ui

    field_list = tuple(fields)
    result_holder: Dict[str, Any] = {"value": None}
    widgets: Dict[str, Tuple[str, Any]] = {}
    image_browse_buttons: Dict[str, Any] = {}
    enabled_states: Dict[str, bool] = {}

    def collect_values() -> Dict[str, Any]:
        values: Dict[str, Any] = {}
        for field in field_list:
            name = str(field.get("name", ""))
            kind, widget = widgets[name]
            value = widget.value
            if kind == "bool":
                values[name] = bool(value)
            elif value is None:
                values[name] = ""
            else:
                values[name] = str(value).strip()
        return values

    def close() -> None:
        ui.run_javascript("window.close()")
        ui.timer(0.1, app.shutdown, once=True)

    def submit() -> None:
        values = collect_values()
        missing = [
            str(field.get("label", field.get("name", "")))
            for field in field_list
            if field.get("required")
            and _field_enabled(field, values)
            and not values.get(str(field.get("name", "")))
        ]
        if missing:
            ui.notify("Required: " + ", ".join(missing), type="negative")
            return
        result_holder["value"] = values
        close()

    def browse_image(widget) -> None:
        choices, status = _local_image_browser_content(
            container_engine=collect_values().get("container_engine")
        )
        with ui.dialog() as dialog, ui.card().classes("w-full max-w-3xl"):
            ui.label("Select local AI Guardian image").classes("text-lg font-bold")
            ui.label(
                "Images labeled ai-guardian.support-image=true are shown. "
                "Custom references can be typed in the form."
            )
            options = {
                reference: _format_local_image_choice(reference, created_at)
                for reference, created_at in choices
            }
            selected = ui.select(
                options=options,
                value=(
                    widget.value
                    if widget.value in options
                    else next(iter(options), None)
                ),
                label="Local image",
                with_input=True,
            ).classes("w-full")
            if status:
                ui.label(status).classes("whitespace-pre-wrap")

            def select() -> None:
                if selected.value in options:
                    widget.set_value(selected.value)
                    dialog.close()

            with ui.row().classes("w-full justify-end"):
                ui.button("Cancel", on_click=dialog.close).props("flat")
                select_button = ui.button("Select", on_click=select)
                if not choices:
                    select_button.disable()
        dialog.open()

    @ui.page("/")
    def _form_page() -> None:
        submit_button: Any = None
        ui.query("body").style("background: #1a1a2e")
        with (
            ui.card()
            .classes("mx-auto mt-8")
            .style("min-width: 460px; max-width: 760px")
        ):
            ui.label(title).classes("text-xl font-bold")
            ui.label(message).classes("whitespace-pre-wrap")
            ui.separator()
            for field in field_list:
                name = str(field.get("name", ""))
                kind = field.get("type", "text")
                default = field.get("default", "")
                label = _form_label(field)
                current_values = {
                    other_name: str(other.get("default", ""))
                    for other in field_list
                    if (other_name := str(other.get("name", "")))
                }
                if kind == "bool":
                    widget = ui.checkbox(label, value=bool(default))
                    widgets[name] = ("bool", widget)
                elif kind == "choice":
                    choices = list(_field_choices(field, current_values))
                    choice_default = _choice_default(field, choices)
                    if field.get("editable"):
                        widget = ui.select(
                            options=choices,
                            value=choice_default,
                            label=label,
                            with_input=True,
                            new_value_mode="add-unique",
                        ).classes("w-full")
                    else:
                        widget = ui.select(
                            options=choices,
                            value=choice_default,
                            label=label,
                        ).classes("w-full")
                    widgets[name] = ("choice", widget)
                elif kind == "textarea":
                    widget = ui.textarea(
                        label=label,
                        value="" if default is None else str(default),
                    ).classes("w-full")
                    widget.style(
                        "height: 50vh; min-height: 320px; max-height: 620px; "
                        "font-family: monospace;"
                    )
                    widgets[name] = ("textarea", widget)
                elif kind == "image":
                    widget = ui.input(
                        label=label, value="" if default is None else str(default)
                    ).classes("w-full")
                    widgets[name] = ("image", widget)
                    image_browse_buttons[name] = ui.button(
                        "Browse...",
                        on_click=lambda _event, widget=widget: browse_image(widget),
                    )
                else:
                    widget = ui.input(
                        label=label,
                        value="" if default is None else str(default),
                    ).classes("w-full")
                    widgets[name] = ("text", widget)
                help_text = field.get("help")
                if help_text:
                    ui.label(str(help_text)).classes("text-xs text-grey-6")

            def refresh() -> None:
                values = collect_values()
                for field in field_list:
                    name = str(field.get("name", ""))
                    enabled = _field_enabled(field, values)
                    enabled_states[name] = enabled
                    widget = widgets[name][1]
                    if enabled:
                        widget.enable()
                    else:
                        if field.get("clear_when_disabled"):
                            widget.set_value(
                                False if widgets[name][0] == "bool" else ""
                            )
                        widget.disable()
                    browse_button = image_browse_buttons.get(name)
                    if browse_button is not None:
                        if enabled:
                            browse_button.enable()
                        else:
                            browse_button.disable()

                if submit_button is not None:
                    required_checkboxes = [
                        field
                        for field in field_list
                        if field.get("type") == "bool" and field.get("required")
                    ]
                    if required_checkboxes:
                        ready = all(
                            not enabled_states.get(str(field.get("name", "")), True)
                            or bool(values.get(str(field.get("name", ""))))
                            for field in required_checkboxes
                        )
                        if ready:
                            submit_button.enable()
                        else:
                            submit_button.disable()

            for _kind, widget in widgets.values():
                widget.on_value_change(lambda _event: refresh())
            ui.separator()
            with ui.row().classes("w-full justify-end"):
                ui.button("Cancel", on_click=close).props("flat")
                submit_button = ui.button(
                    submit_label, on_click=submit, color="primary"
                )
            refresh()

    run_nicegui_modal(title, dark=True, screen_bounds=screen_bounds)
    return result_holder["value"]


def _show_native_confirmation(
    title: str,
    message: str,
    confirm_label: str,
    *,
    expected_text: Optional[str] = None,
) -> Optional[bool]:
    """Show a native confirmation, returning ``None`` if no provider starts."""
    from ai_guardian.ui.modal import run_native_command

    if expected_text is not None:
        message = f"{message}\n\nType {expected_text} to confirm:"
    system = platform.system()
    try:
        if system == "Darwin":
            from ai_guardian.daemon.multi_client import _escape_for_applescript

            escaped_message = (
                _escape_for_applescript(message)
                .replace("\r", "")
                .replace("\n", '" & return & "')
            )
            escaped_title = _escape_for_applescript(title).replace("\n", " ")
            escaped_confirm = _escape_for_applescript(confirm_label)
            buttons = '{"Cancel", "' + escaped_confirm + '"}'
            answer = ' default answer ""' if expected_text is not None else ""
            script = (
                f'display dialog "{escaped_message}" with title "{escaped_title}"'
                f'{answer} buttons {buttons} default button "{escaped_confirm}"'
                f' cancel button "Cancel"'
            )
            result = run_native_command(["osascript", "-e", script])
            if result.returncode != 0:
                return False
            output = (result.stdout or "").strip()
            if expected_text is None:
                return f"button returned: {confirm_label}" in output
            marker = "text returned:"
            returned = (
                output.split(marker, 1)[1].split(",", 1)[0].strip()
                if marker in output
                else ""
            )
            return returned == expected_text

        if system == "Linux":
            from ai_guardian.tray.plugins import _linux_dialog_provider_order

            commands = []
            if expected_text is None:
                commands = [
                    [
                        "zenity",
                        "--question",
                        "--title",
                        title,
                        "--text",
                        message,
                        "--ok-label",
                        confirm_label,
                        "--cancel-label",
                        "Cancel",
                    ],
                    ["kdialog", "--title", title, "--yesno", message],
                ]
            else:
                prompt = message
                commands = [
                    [
                        "zenity",
                        "--entry",
                        "--title",
                        title,
                        "--text",
                        prompt,
                        "--ok-label",
                        confirm_label,
                        "--cancel-label",
                        "Cancel",
                    ],
                    ["kdialog", "--title", title, "--inputbox", prompt, ""],
                ]
            by_provider = {command[0]: command for command in commands}
            for provider in _linux_dialog_provider_order():
                command = by_provider[provider]
                try:
                    result = run_native_command(command)
                except UIUnavailable:
                    continue
                if result.returncode != 0:
                    return False
                if expected_text is None:
                    return True
                return (result.stdout or "").strip() == expected_text
            return None

        if system == "Windows":
            escaped_title = title.replace("'", "''")
            escaped_message = message.replace("'", "''")
            if expected_text is None:
                script = (
                    "Add-Type -AssemblyName PresentationFramework; "
                    f"$r=[System.Windows.MessageBox]::Show('{escaped_message}',"
                    f"'{escaped_title}','YesNo'); Write-Output $r"
                )
            else:
                script = (
                    "Add-Type -AssemblyName Microsoft.VisualBasic; "
                    f"$r=[Microsoft.VisualBasic.Interaction]::InputBox('{escaped_message}',"
                    f"'{escaped_title}',''); Write-Output $r"
                )
            result = run_native_command(
                ["powershell", "-NoProfile", "-Command", script]
            )
            if result.returncode != 0:
                return False
            if expected_text is None:
                return (result.stdout or "").strip().casefold() == "yes"
            return (result.stdout or "").strip() == expected_text
    except UIUnavailable:
        logger.debug("Native sandbox confirmation unavailable before display")
        return None
    return None


def _show_nicegui_confirmation(
    title: str,
    message: str,
    confirm_label: str,
    *,
    expected_text: Optional[str] = None,
    error_lines: Iterable[str] = (),
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    return (
        _run_sandbox_browser(
            "confirmation",
            {
                "title": title,
                "message": message,
                "confirm_label": confirm_label,
                "expected_text": expected_text,
                "error_lines": tuple(error_lines),
                "screen_bounds": screen_payload(screen_bounds),
            },
        )
        is True
    )


def _render_nicegui_confirmation(
    title: str,
    message: str,
    confirm_label: str,
    *,
    expected_text: Optional[str] = None,
    error_lines: Iterable[str] = (),
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Show an actionable confirmation in a browser using NiceGUI."""
    from nicegui import app, ui

    result_holder = {"value": False}
    expected_input: Dict[str, Any] = {"widget": None}

    def close() -> None:
        ui.run_javascript("window.close()")
        ui.timer(0.1, app.shutdown, once=True)

    def confirm() -> None:
        if expected_text is not None:
            value = expected_input["widget"].value
            if str(value or "").strip() != expected_text:
                ui.notify("The sandbox name does not match.", type="negative")
                return
        result_holder["value"] = True
        close()

    async def copy_expected_text() -> None:
        if expected_text is None:
            return
        copied = await _copy_sandbox_name_to_browser(expected_text, ui)
        if copied:
            ui.notify("Sandbox name copied to clipboard.", type="positive")
        else:
            ui.notify(
                "Could not copy sandbox name; check browser clipboard permissions or copy it manually.",
                type="negative",
            )

    @ui.page("/")
    def _confirmation_page() -> None:
        with (
            ui.card()
            .classes("mx-auto mt-8")
            .style("min-width: 460px; max-width: 760px")
        ):
            ui.label(title).classes("text-xl font-bold")
            ui.label(message).classes("whitespace-pre-wrap")
            for line in error_lines:
                ui.label(str(line)).classes("text-red-600 whitespace-pre-wrap")
            if expected_text is not None:
                ui.label("Sandbox name to copy:").classes("text-sm")
                with ui.row().classes("w-full items-start no-wrap"):
                    ui.label(expected_text).classes("font-mono break-all").style(
                        "flex: 1; min-width: 0; overflow-wrap: anywhere"
                    )
                    ui.button("Copy", on_click=copy_expected_text)
                expected_input["widget"] = ui.input(
                    label=f"Type {expected_text} to confirm"
                ).classes("w-full")
            with ui.row().classes("w-full justify-end"):
                ui.button("Cancel", on_click=close).props("flat")
                ui.button(confirm_label, on_click=confirm, color="primary")

    run_nicegui_modal(title, dark=True, screen_bounds=screen_bounds)
    return bool(result_holder["value"])


def show_sandbox_progress(
    title: str,
    message: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    on_connect: Optional[Callable[[], Any]] = None,
    cancelable: bool = False,
) -> Optional[Any]:
    """Start sandbox progress using the configured provider cascade."""
    try:
        from ai_guardian.ui.display import select_ui_provider

        provider = select_ui_provider("stream", screen_bounds=screen_bounds)
        if provider == "tkinter":
            options: Dict[str, Any] = {}
            if screen_bounds is not None:
                options["screen_bounds"] = screen_bounds
            if on_connect is not None:
                options["on_connect"] = on_connect
            options["cancelable"] = bool(cancelable)
            progress = _show_tkinter_progress_subprocess(title, message, **options)
            if progress is not None:
                return progress
        if provider != "headless":
            logger.info(
                "Sandbox progress has no live %s implementation; using captured-output fallback",
                provider,
            )
            return _FallbackSandboxProgress(title, message, provider)
        return _FallbackSandboxProgress(title, message, provider)
    except Exception as exc:
        logger.warning("Sandbox progress dialog unavailable (%s)", type(exc).__name__)
        return _FallbackSandboxProgress(title, message, "headless")


def show_sandbox_log(
    title: str,
    message: str,
    log_text: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Show captured sandbox output in a modal log dialog."""
    options: Dict[str, Any] = (
        {"screen_bounds": screen_bounds} if screen_bounds is not None else {}
    )
    return run_modal(
        "stream",
        {
            "tkinter": lambda: _show_tkinter_log_subprocess(
                title, message, log_text, **options
            ),
            "nicegui": lambda: _show_nicegui_log(title, message, log_text, **options),
        },
        fallback=False,
        screen_bounds=screen_bounds,
    )


def _show_nicegui_log(
    title: str,
    message: str,
    log_text: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    return (
        _run_sandbox_browser(
            "log",
            {
                "title": title,
                "message": message,
                "log_text": log_text,
                "screen_bounds": screen_payload(screen_bounds),
            },
        )
        is True
    )


def _render_nicegui_log(
    title: str,
    message: str,
    log_text: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Complete, scrollable output with user-initiated copy; never a cropped message."""
    from nicegui import app, ui

    @ui.page("/")
    def page():
        with ui.card().classes("mx-auto mt-8 w-11/12"):
            ui.label(title).classes("text-xl font-bold")
            ui.label(message).classes("whitespace-pre-wrap")
            ui.textarea(value=log_text).props("readonly").classes("w-full").style(
                "height: 65vh; font-family: monospace"
            )
            ui.button("Copy", on_click=lambda: ui.clipboard.write(log_text))
            ui.button("Close", on_click=app.shutdown)

    run_nicegui_modal(title, screen_bounds=screen_bounds)
    return True


def show_sandbox_confirmation(
    name: str,
    runtime: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Confirm permanent deletion without exposing tray GUI toolkit state."""
    title = "Delete AI Guardian sandbox"
    message = (
        f"Permanently delete sandbox '{name}' ({runtime})?\n\n"
        "The runtime sandbox will be removed. Saved host configuration snapshots are kept."
    )
    options: Dict[str, Any] = (
        {"screen_bounds": screen_bounds} if screen_bounds is not None else {}
    )

    return run_modal(
        "form",
        {
            "tkinter": lambda: _show_tkinter_confirmation_subprocess(
                title, message, name, **options
            ),
            "nicegui": lambda: _show_nicegui_confirmation(
                title, message, "Delete sandbox", expected_text=name, **options
            ),
        },
        fallback=False,
        screen_bounds=screen_bounds,
    )


def _show_tkinter_upload_confirmation(
    title: str,
    message: str,
    *,
    error_lines: Iterable[str] = (),
    confirm_label: str = "Continue upload",
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Show an upload summary and require explicit confirmation."""
    import tkinter as tk
    from tkinter import ttk

    from ai_guardian.ui.display import _ensure_tcl_library

    _ensure_tcl_library()
    root = create_tk_root()
    root.withdraw()
    root.title(title)
    root.geometry("720x360")
    _place_window_on_screen(root, screen_bounds, 720, 360)
    root.minsize(560, 280)
    root.resizable(True, True)
    root.rowconfigure(0, weight=1)
    root.columnconfigure(0, weight=1)

    frame = ttk.Frame(root, padding=16)
    frame.grid(row=0, column=0, sticky="nsew")
    frame.rowconfigure(0, weight=1)
    frame.columnconfigure(0, weight=1)
    message_text = tk.Text(frame, wrap="word", height=14, state="normal")
    message_text.grid(row=0, column=0, sticky="nsew")
    message_scrollbar = ttk.Scrollbar(
        frame,
        orient="vertical",
        command=message_text.yview,
    )
    message_scrollbar.grid(row=0, column=1, sticky="ns")
    horizontal_scrollbar = ttk.Scrollbar(
        frame,
        orient="horizontal",
        command=message_text.xview,
    )
    horizontal_scrollbar.grid(row=1, column=0, sticky="ew")
    message_text.configure(
        xscrollcommand=horizontal_scrollbar.set,
        yscrollcommand=message_scrollbar.set,
    )
    error_lines = set(error_lines)
    message_text.tag_configure("error", foreground="#b00020")
    for line in message.splitlines() or ("",):
        message_text.insert(
            "end",
            f"{line}\n",
            "error" if line in error_lines else (),
        )
    message_text.configure(state="disabled")

    confirmed = False

    def cancel() -> None:
        root.destroy()

    def continue_upload() -> None:
        nonlocal confirmed
        confirmed = True
        root.destroy()

    wrap_lines = tk.BooleanVar(master=root, value=True)

    def toggle_wrap() -> None:
        _set_text_wrap(message_text, wrap_lines.get())

    ttk.Checkbutton(
        frame,
        text="Wrap lines",
        variable=wrap_lines,
        command=toggle_wrap,
    ).grid(row=2, column=0, sticky="w", pady=(8, 0))

    button_frame = ttk.Frame(frame)
    button_frame.grid(row=3, column=0, sticky="e", pady=(18, 0))
    ttk.Button(button_frame, text="Cancel", command=cancel).pack(side="left")
    ttk.Button(
        button_frame,
        text=confirm_label,
        command=continue_upload,
    ).pack(side="left", padx=(8, 0))
    root.protocol("WM_DELETE_WINDOW", cancel)
    root.bind("<Escape>", lambda _event: cancel())
    root.bind("<Return>", lambda _event: continue_upload())
    present_tk_window(root, tk, grab=True)
    root.mainloop()
    return confirmed


def _show_tkinter_upload_confirmation_subprocess(
    title: str,
    message: str,
    *,
    error_lines: Iterable[str] = (),
    confirm_label: str = "Continue upload",
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Run upload confirmation outside the tray process."""
    payload = json.dumps(
        {
            "title": title,
            "message": message,
            "error_lines": tuple(error_lines),
            "confirm_label": confirm_label,
            "screen_bounds": screen_payload(screen_bounds),
        },
        ensure_ascii=False,
    )
    child = (
        "import json, sys; "
        "from ai_guardian.tray.sandbox_dialog import "
        "_show_tkinter_upload_confirmation; "
        "from ai_guardian.ui.modal import run_modal_child; "
        "p=json.loads(sys.argv[1]); "
        "run_modal_child(lambda: _show_tkinter_upload_confirmation(p['title'], p['message'], "
        "error_lines=p.get('error_lines', ()), "
        "confirm_label=p.get('confirm_label', 'Continue upload'), "
        "screen_bounds=p.get('screen_bounds')))"
    )
    process = run_modal_subprocess([sys.executable, "-c", child, payload])
    return (process.stdout or "").strip().splitlines()[-1:] == ["true"]


def show_sandbox_upload_confirmation(
    message: str,
    *,
    error_lines: Iterable[str] = (),
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Confirm an OpenShell repository upload before transfer begins."""
    return _show_sandbox_review(
        "Confirm OpenShell repository upload",
        message,
        "Continue upload",
        error_lines=tuple(error_lines),
        screen_bounds=screen_bounds,
    )


def show_sandbox_policy_confirmation(
    message: str,
    *,
    screen_bounds: Optional[ScreenBounds] = None,
) -> bool:
    """Review a complete OpenShell policy and confirm its replacement."""
    return _show_sandbox_review(
        "Apply OpenShell policy",
        message,
        "Replace policy",
        screen_bounds=screen_bounds,
    )


def _show_sandbox_review(
    title, message, confirm_label, *, error_lines=(), screen_bounds=None
) -> bool:
    # Full repository summaries, colored errors and merged policies require a
    # scrollable review, not a native compact message/yes-no dialog.
    options: Dict[str, Any] = {}
    if screen_bounds is not None:
        options["screen_bounds"] = screen_bounds
    if confirm_label != "Continue upload":
        options["confirm_label"] = confirm_label
    else:
        options["error_lines"] = error_lines
    return run_modal(
        "form",
        {
            "tkinter": lambda: _show_tkinter_upload_confirmation_subprocess(
                title, message, **options
            ),
            "nicegui": lambda: _show_nicegui_confirmation(
                title,
                message,
                confirm_label,
                error_lines=error_lines,
                **(
                    {"screen_bounds": screen_bounds}
                    if screen_bounds is not None
                    else {}
                ),
            ),
        },
        fallback=False,
        screen_bounds=screen_bounds,
    )


def show_sandbox_form(
    title: str,
    message: str,
    fields: Iterable[Dict[str, Any]],
    *,
    screen_bounds: Optional[ScreenBounds] = None,
    submit_label: str = "Continue",
) -> Optional[Dict[str, Any]]:
    """Show a sandbox form using the configured provider cascade."""
    field_list = list(fields)
    options: Dict[str, Any] = {}
    if screen_bounds is not None:
        options["screen_bounds"] = screen_bounds
    if submit_label != "Continue":
        options["submit_label"] = submit_label
    return run_modal(
        "form",
        {
            "tkinter": lambda: _show_tkinter_form_subprocess(
                title, message, field_list, **options
            ),
            "nicegui": lambda: _show_nicegui_form(
                title,
                message,
                field_list,
                **{**options, "screen_bounds": screen_bounds},
            ),
        },
        fallback=None,
        screen_bounds=screen_bounds,
    )


__all__ = [
    "show_sandbox_confirmation",
    "show_sandbox_form",
    "show_sandbox_log",
    "show_sandbox_policy_confirmation",
    "show_sandbox_progress",
    "show_sandbox_upload_confirmation",
]
