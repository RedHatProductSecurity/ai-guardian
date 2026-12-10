"""
AI Guardian Daemon Service.

Long-running daemon that processes hook requests over Unix socket (or TCP on
Windows), eliminating per-invocation Python startup overhead and enabling
cross-hook state sharing between PreToolUse and PostToolUse events.
"""

import ntpath
import os
import platform
import shlex
import shutil
import subprocess
import sys
import sysconfig
from typing import Callable, List, Optional

from ai_guardian.config.utils import get_config_dir, get_state_dir

DEFAULT_REST_PORT = 63152
DEFAULT_WEB_CONSOLE_PORT = 0

_current_daemon_state = None


def set_daemon_state(state):
    """Set the process-global DaemonState instance (one per daemon process)."""
    global _current_daemon_state
    _current_daemon_state = state


def get_daemon_state():
    """Get the process-global DaemonState instance, or None."""
    return _current_daemon_state


def is_pid_alive(pid):
    """Check if a process with the given PID is running.

    Args:
        pid: Process ID to check

    Returns:
        bool: True if the process exists
    """
    if sys.platform == "win32":
        import ctypes

        kernel32 = ctypes.windll.kernel32
        PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if handle:
            kernel32.CloseHandle(handle)
            return True
        return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (ProcessLookupError, OSError):
        return False


def is_pid_active(pid):
    """Check if a PID belongs to a live (non-zombie) process.

    Extends is_pid_alive() with zombie detection on Linux (/proc) and
    macOS/BSD (ps).
    """
    if not is_pid_alive(pid):
        return False
    try:
        with open(f"/proc/{pid}/status") as f:
            for line in f:
                if line.startswith("State:"):
                    return "Z" not in line
    except (FileNotFoundError, PermissionError, OSError):
        pass
    try:
        result = subprocess.run(
            ["ps", "-o", "state=", "-p", str(pid)],
            capture_output=True,
            text=True,
            timeout=2,
        )
        if result.returncode == 0:
            state = result.stdout.strip()
            return bool(state) and "Z" not in state
    except (subprocess.TimeoutExpired, OSError):
        pass
    return is_pid_alive(pid)


def get_runtime_executable() -> str:
    """Return the interpreter running this installation."""
    return sys.executable


def _normalise_path(path: str, platform_name: str) -> str:
    """Normalize a path for comparisons without changing the launch path."""
    path_module = ntpath if platform_name == "Windows" else os.path
    value = str(path)
    if platform_name != "Windows":
        value = os.path.realpath(value)
    return path_module.normcase(path_module.normpath(path_module.abspath(value)))


def _environment_script_dirs(
    executable: str, platform_name: str, scripts_dir: Optional[str] = None
) -> List[str]:
    """Return script directories belonging to the active interpreter."""
    directories = [os.path.dirname(str(executable))]
    if scripts_dir is None:
        try:
            scripts_dir = sysconfig.get_path("scripts")
        except (AttributeError, OSError, TypeError, ValueError):
            scripts_dir = None
    if scripts_dir:
        directories.append(str(scripts_dir))

    result: List[str] = []
    seen = set()
    for directory in directories:
        if not directory:
            continue
        normalized = _normalise_path(directory, platform_name)
        if normalized not in seen:
            seen.add(normalized)
            result.append(directory)
    return result


def _path_is_in_environment(
    path: str, directories: List[str], platform_name: str
) -> bool:
    """Return whether *path* is in an active-interpreter script directory."""
    path_module = ntpath if platform_name == "Windows" else os.path
    parent = path_module.dirname(str(path))
    if not parent:
        return False
    if platform_name != "Windows":
        parent = os.path.dirname(os.path.realpath(path))
    normalized = _normalise_path(parent, platform_name)
    return any(
        normalized == _normalise_path(directory, platform_name)
        for directory in directories
    )


def _is_launchable_file(path: str, platform_name: str) -> bool:
    """Check a directly discovered launcher before using it."""
    try:
        if not os.path.isfile(path):
            return False
        return platform_name == "Windows" or os.access(path, os.X_OK)
    except OSError:
        return False


def _find_console_script(
    *,
    executable: str,
    platform_name: str,
    which: Callable[[str], Optional[str]],
    scripts_dir: Optional[str] = None,
) -> Optional[str]:
    """Find the console script from the active environment only.

    ``shutil.which`` is useful for locating a launcher, but its result is not
    trusted by itself: an earlier PATH entry can point at another installation.
    Restrict both PATH results and direct candidates to the interpreter's own
    script directories.
    """
    directories = _environment_script_dirs(executable, platform_name, scripts_dir)
    names = (
        ("ai-guardian.exe", "ai-guardian")
        if platform_name == "Windows"
        else ("ai-guardian",)
    )

    try:
        located = which("ai-guardian")
    except (OSError, TypeError, ValueError):
        located = None
    if located and _path_is_in_environment(located, directories, platform_name):
        return str(located)

    for directory in directories:
        for name in names:
            candidate = os.path.join(directory, name)
            if _path_is_in_environment(
                candidate, directories, platform_name
            ) and _is_launchable_file(candidate, platform_name):
                return candidate
    return None


def _find_pythonw(
    *,
    executable: str,
    platform_name: str,
    which: Callable[[str], Optional[str]],
    scripts_dir: Optional[str] = None,
) -> Optional[str]:
    """Find ``pythonw`` next to the active Windows interpreter."""
    if platform_name != "Windows":
        return None
    directories = _environment_script_dirs(executable, platform_name, scripts_dir)
    for directory in directories:
        for name in ("pythonw.exe", "pythonw"):
            candidate = os.path.join(directory, name)
            if _path_is_in_environment(
                candidate, directories, platform_name
            ) and _is_launchable_file(candidate, platform_name):
                return candidate
    try:
        located = which("pythonw")
    except (OSError, TypeError, ValueError):
        located = None
    if located and _path_is_in_environment(located, directories, platform_name):
        return str(located)
    return None


def _resolve_executable_command(
    *,
    platform_name: Optional[str] = None,
    which: Optional[Callable[[str], Optional[str]]] = None,
    executable: Optional[str] = None,
    scripts_dir: Optional[str] = None,
) -> List[str]:
    """Resolve a same-environment command for CLI, daemon, and MCP launches."""
    platform_name = platform_name or platform.system()
    which = which or shutil.which
    executable = executable or sys.executable
    script = _find_console_script(
        executable=executable,
        platform_name=platform_name,
        which=which,
        scripts_dir=scripts_dir,
    )
    if platform_name == "Windows":
        # Keep the no-console-window behavior for hooks and background starts.
        pythonw = _find_pythonw(
            executable=executable,
            platform_name=platform_name,
            which=which,
            scripts_dir=scripts_dir,
        )
        if pythonw:
            return [pythonw, "-m", "ai_guardian"]
        if script:
            return [script]
    elif script:
        return [script]
    return [executable, "-m", "ai_guardian"]


def _format_executable_command(
    command: List[str], platform_name: Optional[str] = None
) -> str:
    """Serialize an argv command for legacy hook/config string fields."""
    platform_name = platform_name or platform.system()
    if platform_name == "Windows":
        return subprocess.list2cmdline(command)
    return shlex.join(command)


def get_executable_command() -> List[str]:
    """Build a command to run this package from its active installation.

    Returns:
        list: Prefer the active environment's ``ai-guardian`` console script on
            POSIX. Windows retains a same-environment ``pythonw -m`` fallback to
            avoid a console window. If no launcher is safely resolvable, use the
            current interpreter directly.
    """
    return _resolve_executable_command()


def get_socket_path():
    """Get the Unix socket path for daemon IPC."""
    return get_state_dir() / "daemon.sock"


def get_pid_path():
    """Get the PID file path for daemon process tracking."""
    return get_state_dir() / "daemon.pid"


def get_pause_path():
    """Get the pause state file path for persisting pause across restarts."""
    return get_state_dir() / "daemon.paused"


def get_auth_token_path():
    """Get the path for the auto-generated REST API auth token."""
    return get_state_dir() / "daemon.token"


def get_tray_targets_path():
    """Get the path for manual tray daemon targets config."""
    return get_config_dir() / "tray-targets.json"


def get_tray_plugins_dir():
    """Get the directory for tray plugin JSON files."""
    return get_config_dir() / "tray-plugins"


_IDE_MCP_CONFIGS = [
    ("~/.claude.json", "mcpServers"),
    ("~/.claude/settings.json", "mcpServers"),
    ("~/.cursor/mcp.json", "mcpServers"),
    ("~/.windsurf/mcp.json", "mcpServers"),
    ("~/.gemini/settings.json", "mcpServers"),
    ("~/.qwen/settings.json", "mcpServers"),
    ("~/.cline/mcp_settings.json", "mcpServers"),
    ("~/.augment/settings.json", "mcpServers"),
    ("~/.kiro/settings.json", "mcpServers"),
    ("~/.junie/mcp.json", "mcpServers"),
    ("~/.aider-desk/settings.json", "mcpServers"),
    ("~/.openclaw/settings.json", "mcpServers"),
]


def get_local_menu_tags():
    """Get menu_tags from the local daemon config for plugin filtering."""
    try:
        from ai_guardian.config.loaders import _load_config_file

        cfg, _ = _load_config_file()
        if cfg:
            tags = cfg.get("menu_tags")
            if isinstance(tags, list):
                return [t for t in tags if isinstance(t, str) and t]
    except Exception:
        pass  # intentionally silent — optional dependency
    return []


def is_mcp_installed():
    """Check if ai-guardian MCP server is configured in any supported IDE."""
    import json
    from pathlib import Path

    def has_mcp_entry(path, key):
        try:
            if not path.is_file():
                return False
            raw = path.read_text(encoding="utf-8")
            if path.suffix.lower() == ".jsonc":
                from ai_guardian.setup.mcp import _strip_jsonc_comments

                raw = _strip_jsonc_comments(raw)
            config = json.loads(raw)
            if not isinstance(config, dict):
                return False
            return "ai-guardian" in config.get(key, {})
        except (OSError, TypeError, ValueError):
            return False

    try:
        from ai_guardian.ide_paths import resolve_ide_config_path
        from ai_guardian.setup.mcp import (
            _MCP_IDE_CONFIGS,
            get_mcp_config_path,
        )

        claude_settings_path = resolve_ide_config_path(
            "claude", "~/.claude/settings.json", filename="settings.json"
        )
        if claude_settings_path:
            claude_settings = Path(claude_settings_path).expanduser()
            if has_mcp_entry(claude_settings, "mcpServers"):
                return True

        for ide_type, ide_config in _MCP_IDE_CONFIGS.items():
            if ide_type in ("codex", "cursor"):
                continue
            path = get_mcp_config_path(ide_type)
            if path is not None and has_mcp_entry(path, ide_config["config_key"]):
                return True
    except ImportError:
        # Keep the daemon's health check usable if optional setup modules are
        # unavailable in a minimal installation.
        for config_file, key in _IDE_MCP_CONFIGS:
            if has_mcp_entry(Path(config_file).expanduser(), key):
                return True

    try:
        from ai_guardian.setup.mcp import verify_cursor_mcp_config

        if verify_cursor_mcp_config(scope="auto").get("mcp_installed") is True:
            return True
    except Exception:
        pass  # intentionally silent — MCP status is best-effort

    try:
        from ai_guardian.setup.mcp import is_codex_mcp_configured

        if is_codex_mcp_configured():
            return True
    except Exception:
        pass  # intentionally silent — MCP status is best-effort

    return False
