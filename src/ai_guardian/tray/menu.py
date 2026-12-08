"""
Tray menu building helpers — labels, launchers, and status formatting.

Split from tray.py (Issue #1492) to separate menu construction helpers
from tray lifecycle. All functions are stateless.
"""

import logging
from urllib.parse import quote

logger = logging.getLogger(__name__)

PANEL_TO_WEB_PATH = {
    "panel-violations": "violations",
    "panel-metrics": "metrics",
    "panel-health-check": "health-check",
}

REFRESH_INTERVAL = 10
WAKE_GAP_THRESHOLD = 30
AUTOSTART_COOLDOWN = 5.0

NOTEBOOKLM_URL = (
    "https://notebook.google.com/notebook/9b78ebca-d327-4df7-8f2e-64e518f2ddcb"
)
PROJECT_URL = "https://github.com/RedHatProductSecurity/ai-guardian"
DOCS_URL = "https://ai-guardian.readthedocs.io"
PYPI_URL = "https://pypi.org/project/ai-guardian"


def about_label(_item=None):
    """Build About menu label with tray version."""
    try:
        from ai_guardian import __version__

        return f"About — v{__version__}"
    except ImportError:
        return "About"


def get_resource_urls(version=None):
    """Return the version-aware URLs shown in the tray Resources menu."""
    if version is None:
        from ai_guardian import __version__

        version = __version__

    from ai_guardian.build_info import is_development_version

    if is_development_version(version):
        docs_url = f"{DOCS_URL}/en/latest/"
        pypi_url = f"{PYPI_URL}/"
    else:
        docs_url = f"{DOCS_URL}/en/v{version}/"
        pypi_url = f"{PYPI_URL}/{version}/"
    return (
        ("Ask anything in NotebookLM", NOTEBOOKLM_URL),
        ("Documentation", docs_url),
        ("GitHub repository", PROJECT_URL),
        ("PyPI", pypi_url),
    )


def open_resource(url):
    """Open a Resources menu URL in the user's default browser."""
    from ai_guardian.desktop_utils import open_url

    open_url(url)


def _resource_action(url):
    """Capture one URL while retaining pystray's two-argument action shape."""

    def action(_icon, _item):
        open_resource(url)

    return action


def build_resources_menu(pystray, version=None):
    """Build the daemon-independent Resources submenu."""
    items = []
    for label, url in get_resource_urls(version):
        items.append(pystray.MenuItem(label, _resource_action(url)))
    return pystray.Menu(*items)


def build_about_text():
    """Build the About dialog text with tray process info."""
    from ai_guardian.daemon.about import get_about_info, format_about_text

    return format_about_text(get_about_info())


def _daemon_status_symbol(target, has_paused_dirs=False, has_paused_sessions=False):
    """Return the symbol used for a daemon target's current state."""
    if target.status == "running" and (has_paused_dirs or has_paused_sessions):
        return "◐"
    return {
        "running": "●",
        "paused": "☾",
        "starting": "◌",
        "stopped": "⚠",
        "offline": "○",
        "error": "✗",
        "unknown": "○",
    }.get(target.status, "○")


def daemon_status_explanation(
    target,
    *,
    has_paused_dirs=False,
    has_paused_sessions=False,
    forwarding_failed=False,
    version_mismatch=False,
):
    """Return current status label, reason, and warning details for a daemon."""
    status = getattr(target, "status", None) or "unknown"
    symbol = _daemon_status_symbol(
        target,
        has_paused_dirs=has_paused_dirs,
        has_paused_sessions=has_paused_sessions,
    )
    if status == "running" and (has_paused_dirs or has_paused_sessions):
        title = "Partially paused"
        scopes = []
        if has_paused_sessions:
            scopes.append("hook sessions")
        if has_paused_dirs:
            scopes.append("project directories")
        reason = f"Daemon is running; one or more {' and '.join(scopes)} are paused."
    else:
        status_details = {
            "running": ("Running", "Daemon is running and reachable."),
            "paused": ("Paused", "Daemon is paused globally."),
            "starting": (
                "Starting",
                "Daemon is starting or recovering; tray will refresh automatically.",
            ),
            "stopped": (
                "Stopped",
                "Daemon is not running; use Start daemon to launch it.",
            ),
            "offline": (
                "Offline",
                "SSH daemon is unreachable; reconnecting automatically.",
            ),
            "error": (
                "Error",
                "Daemon reported an error; use Restart to retry.",
            ),
            "unknown": (
                "Unknown",
                "Tray has not confirmed daemon health yet; discovery will retry.",
            ),
        }
        title, reason = status_details.get(status, status_details["unknown"])
        if status in ("error", "offline") and getattr(target, "error_message", None):
            reason = " ".join(str(target.error_message).split())
            if len(reason) > 160:
                reason = reason[:157] + "..."

    warnings = []
    if forwarding_failed:
        warnings.append(
            "⚠ Ask-dialog forwarding is unavailable; daemon may need an upgrade."
        )
    if version_mismatch:
        warnings.append("⟳ Tray is newer than daemon; rebuild or upgrade the daemon.")
    return f"{symbol} {title}", reason, tuple(warnings)


def daemon_status_label(
    target,
    has_paused_dirs=False,
    active_project_dir=None,
    project_count=0,
    forwarding_failed=False,
    has_paused_sessions=False,
):
    """Format a daemon target into a status header label."""
    from ai_guardian.daemon.working_dir import shorten_path

    status_icon = _daemon_status_symbol(
        target,
        has_paused_dirs=has_paused_dirs,
        has_paused_sessions=has_paused_sessions,
    )
    display_runtime = getattr(target, "runtime_type", None) or target.runtime
    if target.runtime == "container":
        runtime = f" ({display_runtime})"
    elif target.runtime == "kubernetes":
        k8s_parts = ["kubernetes"]
        ctx = getattr(target, "context", None)
        if ctx:
            k8s_parts.append(ctx)
        ns = getattr(target, "namespace", None)
        if ns:
            k8s_parts.append(ns)
        runtime = f" ({'/'.join(k8s_parts)})"
    elif target.runtime != "local":
        runtime = f" ({display_runtime})"
    else:
        runtime = ""
    forwarding_badge = " ⚠" if forwarding_failed else ""
    label = f"{status_icon} {target.name}{runtime}{forwarding_badge}"
    if target.status == "stopped":
        label += " — daemon not running"
    elif target.status == "starting":
        label += " — starting..."
    elif target.status == "error" and getattr(target, "error_message", None):
        detail = " ".join(str(target.error_message).split())
        if len(detail) > 96:
            detail = detail[:93] + "..."
        label += f" - {detail}"
    elif active_project_dir:
        short = shorten_path(active_project_dir)
        if len(short) > 40:
            short = short[:37] + "..."
        label += f" — {short}"
        if project_count > 1:
            label += f" (+{project_count - 1} more)"
    elif getattr(target, "working_dir", None):
        short = shorten_path(target.working_dir)
        if len(short) > 40:
            short = short[:37] + "..."
        label += f" — {short}"
    return label


def launch_console(panel=None):
    """Launch the ai-guardian web console from a new terminal window."""
    from ai_guardian.daemon.multi_client import _launch_in_terminal
    from ai_guardian.tray.plugins import resolve_cli_cmd

    cmd_parts = resolve_cli_cmd("console")
    if panel:
        cmd_parts.extend(["--panel", panel])
    _launch_in_terminal(cmd_parts)


def launch_shell(cwd=None):
    """Launch the user's default shell in a new terminal window."""
    import os
    import platform

    from ai_guardian.daemon.multi_client import _launch_in_terminal

    if platform.system() == "Windows":
        shell = os.environ.get("COMSPEC", "cmd.exe")
    else:
        shell = os.environ.get("SHELL", "/bin/sh")
    _launch_in_terminal([shell], keep_open=True, cwd=cwd)


def launch_doctor():
    """Launch ai-guardian doctor in a new terminal window."""
    from ai_guardian.daemon.multi_client import _launch_in_terminal
    from ai_guardian.tray.plugins import resolve_cli_cmd

    _launch_in_terminal(resolve_cli_cmd("doctor"), keep_open=True)


def launch_support(*, target=None, client=None, screen_bounds=None):
    """Open native support review, without a shell or daemon dependency."""
    from ai_guardian.tray.support import open_support_dialog

    options = {"screen_bounds": screen_bounds} if screen_bounds is not None else {}
    if target is None:
        return open_support_dialog(**options)
    return open_support_dialog(target=target, client=client, **options)


def launch_ide_setup(ide_key, scope="user", project_dir=None):
    """Launch IDE setup in a new terminal window.

    Normal setup installs hooks and MCP at the local user/desktop level.  The
    explicit Cursor project target is reserved for cloud-agent workspaces.
    """
    from ai_guardian.daemon.multi_client import _launch_in_terminal
    from ai_guardian.tray.plugins import resolve_cli_cmd

    command = resolve_cli_cmd("setup", "--ide", ide_key)
    if scope == "project":
        if ide_key != "cursor" or not project_dir:
            logger.warning(
                "Project-scoped IDE setup requires Cursor and a project directory"
            )
            return False
        command.extend(["--project", project_dir])
    return _launch_in_terminal(command, keep_open=True)


def launch_create_config():
    """Launch ai-guardian setup --create-config in a new terminal."""
    from ai_guardian.daemon.multi_client import _launch_in_terminal
    from ai_guardian.tray.plugins import resolve_cli_cmd

    _launch_in_terminal(
        resolve_cli_cmd("setup", "--create-config"),
        keep_open=True,
    )


def _sandbox_runtime(target):
    """Return the logical sandbox runtime represented by a tray target."""
    return getattr(target, "runtime_type", None) or getattr(target, "runtime", None)


def launch_sandbox_command(target, operation, command_args=(), *, keep_open=True):
    """Launch an ``ai-guardian sandbox`` command for a discovered target."""
    from ai_guardian.daemon.multi_client import _launch_in_terminal
    from ai_guardian.tray.plugins import resolve_cli_cmd

    runtime = _sandbox_runtime(target)
    if runtime not in {"container", "openshell"}:
        logger.warning(
            "Cannot launch sandbox command for unsupported target runtime: %s",
            runtime,
        )
        return False

    operation_parts = (
        list(operation) if isinstance(operation, (tuple, list)) else [operation]
    )
    operation_args = [str(value) for value in command_args]
    if runtime == "container":
        runtime_name = getattr(target, "container_name", None)
        target_name = getattr(target, "name", None)
        if runtime_name and operation_args and operation_args[0] == target_name:
            operation_args[0] = str(runtime_name)
        container_engine = getattr(target, "container_engine", None)
        if container_engine:
            operation_options = [
                "--runtime",
                runtime,
                "--container-engine",
                str(container_engine),
            ]
        else:
            operation_options = ["--runtime", runtime]
    else:
        operation_options = ["--runtime", runtime]
    command = resolve_cli_cmd(
        "sandbox",
        *operation_parts,
        *operation_options,
        *operation_args,
    )
    return _launch_in_terminal(command, keep_open=keep_open)


def launch_sandbox_create_command(runtime, command_args=(), *, keep_open=True):
    """Launch ``ai-guardian sandbox create`` with selected form values."""
    from ai_guardian.daemon.multi_client import _launch_in_terminal
    from ai_guardian.tray.plugins import resolve_cli_cmd

    if runtime not in {"container", "openshell"}:
        logger.warning("Cannot create sandbox with unsupported runtime: %s", runtime)
        return False
    command = resolve_cli_cmd(
        "sandbox",
        "create",
        "--runtime",
        runtime,
        *(str(value) for value in command_args),
    )
    return _launch_in_terminal(command, keep_open=keep_open)


def open_web_console(daemon_name="", page=""):
    """Open the web console for a specific daemon and optional page."""
    from ai_guardian.config.utils import get_state_dir
    from ai_guardian.desktop_utils import open_url

    port_file = get_state_dir() / "web-console.port"
    try:
        port = int(port_file.read_text().strip())
        path = f"/{quote(str(daemon_name), safe='')}" if daemon_name else ""
        if page:
            path = f"{path}/{page}"
        return open_url(f"http://127.0.0.1:{port}{path}")
    except (ValueError, OSError):
        return False


def build_violation_detail_url(daemon_name, violation_id, port):
    """Build a safe local Console URL for one opaque violation ID."""
    from ai_guardian.violations.notifications import safe_event_id

    if (
        not isinstance(daemon_name, str)
        or not daemon_name
        or len(daemon_name) > 128
        or any(not character.isprintable() for character in daemon_name)
        or not isinstance(violation_id, str)
        or safe_event_id(violation_id) != violation_id
        or not isinstance(port, int)
        or not 1 <= port <= 65535
    ):
        return None
    return (
        f"http://127.0.0.1:{port}/{quote(daemon_name, safe='')}/violation-detail"
        f"?id={quote(violation_id, safe='')}"
    )


def _is_web_console_ready(port):
    """Check the port marker's server before launching a browser."""
    import socket

    try:
        with socket.create_connection(("127.0.0.1", port), timeout=1):
            return True
    except OSError:
        return False


def open_violation_detail(daemon_name, violation_id):
    """Open one violation detail page, returning false when Console is unavailable."""
    from ai_guardian.config.utils import get_state_dir
    from ai_guardian.desktop_utils import open_url

    try:
        port = int((get_state_dir() / "web-console.port").read_text().strip())
        url = build_violation_detail_url(daemon_name, violation_id, port)
        if url is None or not _is_web_console_ready(port):
            return False
        return open_url(url) is True
    except (OSError, ValueError, TypeError):
        return False
    except Exception:
        logger.warning("Could not open violation Console detail page")
        return False
