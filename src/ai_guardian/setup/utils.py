"""Shared utility functions for ai-guardian setup modules."""

import json
import os
import platform
import re
import shlex
import shutil
import stat
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from ai_guardian.ide_paths import resolve_opencode_config


def _create_config_backup(
    config_path: Path,
) -> Tuple[Optional[Path], Optional[str]]:
    """Create a byte-for-byte, non-destructive backup of a config file.

    Backups use ``<config>.backup`` for the first snapshot and numbered
    suffixes for later snapshots.  Existing backups are never overwritten, so
    a setup flow that mutates a file more than once retains the original
    pre-flow bytes.  A missing file is not an error because no backup is
    needed before creating a new configuration.

    Returns:
        ``(backup_path, error)``.  Both values are ``None`` for a missing
        configuration file.
    """
    if not config_path.exists():
        return None, None

    try:
        original = config_path.read_bytes()
        mode = stat.S_IMODE(config_path.stat().st_mode) or 0o600
    except OSError as exc:
        return None, f"Unable to create backup for {config_path}: {exc}"

    index = 0
    while True:
        suffix = ".backup" if index == 0 else f".backup.{index}"
        backup_path = Path(f"{config_path}{suffix}")
        try:
            fd = os.open(
                backup_path,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                mode,
            )
        except FileExistsError:
            index += 1
            continue
        except OSError as exc:
            return None, f"Unable to create backup for {config_path}: {exc}"

        open_fd: Optional[int] = fd
        try:
            with os.fdopen(fd, "wb") as destination:
                open_fd = None
                destination.write(original)
        except OSError as exc:
            if open_fd is not None:
                try:
                    os.close(open_fd)
                except OSError:
                    pass  # intentionally silent — cleanup after backup failure
            try:
                backup_path.unlink()
            except OSError:
                pass  # intentionally silent — preserve the original failure
            return None, f"Unable to create backup for {config_path}: {exc}"

        return backup_path, None


def _resolve_binary_path() -> str:
    """Resolve the active installation's CLI command for generated config.

    Daemon, tray, hook, and MCP launches share the resolver so setup cannot
    accidentally pin an earlier ``PATH`` installation. Windows keeps the
    ``pythonw -m ai_guardian`` form when that interpreter is available.
    """
    from ai_guardian.daemon import (
        _format_executable_command,
        _resolve_executable_command,
    )

    system = platform.system()
    command = _resolve_executable_command(
        platform_name=system,
        which=shutil.which,
    )
    return _format_executable_command(command, system)


def _split_resolved_binary(binary_path: str) -> list[str]:
    """Parse the shared binary string without splitting unquoted path spaces."""
    module_suffix = " -m ai_guardian"
    if binary_path.endswith(module_suffix):
        executable = binary_path[: -len(module_suffix)]
        windows_path = bool(re.search(r"(?:^|[\s\"'])[A-Za-z]:[\\/]", executable))
        try:
            parsed = shlex.split(executable, posix=not windows_path)
        except ValueError:
            parsed = []
        if len(parsed) == 1:
            executable = parsed[0]
            if executable[:1] in {"'", '"'} and executable[-1:] == executable[:1]:
                executable = executable[1:-1]
        return [executable, "-m", "ai_guardian"]

    if binary_path[:1] in {"'", '"'} and binary_path[-1:] == binary_path[:1]:
        windows_path = bool(re.search(r"(?:^|[\s\"'])[A-Za-z]:[\\/]", binary_path))
        try:
            parsed = shlex.split(binary_path, posix=not windows_path)
        except ValueError:
            parsed = []
        if len(parsed) == 1:
            if parsed[0][:1] in {"'", '"'} and parsed[0][-1:] == parsed[0][:1]:
                parsed[0] = parsed[0][1:-1]
            return parsed
    return [binary_path]


def _is_ai_guardian_command(cmd: str) -> bool:
    """Check if a command string refers to ai-guardian (bare or absolute path).

    Handles commands with trailing arguments like ``--ide cursor``,
    Windows backslash paths, ``.exe`` suffixes, and the
    ``pythonw.exe -m ai_guardian`` invocation used on Windows.
    """
    if not cmd:
        return False
    windows_path = bool(re.search(r"(?:^|[\s\"'])[A-Za-z]:[\\/]", cmd))
    try:
        tokens = shlex.split(cmd, posix=not windows_path)
    except ValueError:
        tokens = cmd.split()
    if not tokens:
        return False
    first_token = tokens[0].strip("'\"")
    base = Path(first_token).stem
    if base in ("ai-guardian", "ai-guardian.exe"):
        return True
    if first_token == "ai-guardian" or first_token.endswith(
        ("/ai-guardian", "\\ai-guardian")
    ):
        return True
    if first_token.endswith(("/ai-guardian.exe", "\\ai-guardian.exe")):
        return True
    if len(tokens) >= 3 and tokens[1:3] == ["-m", "ai_guardian"]:
        return True
    return False


def _walk_commands(obj, predicate, transform, *, copy=True):
    """Walk a config tree, applying *transform* to ``command`` values matching *predicate*.

    Args:
        obj: Config structure (dict, list, or scalar).
        predicate: ``callable(value) -> bool`` — whether to transform this command value.
        transform: ``callable(value) -> new_value``.
        copy: If ``True``, return a new object tree. If ``False``, mutate *obj* in place.
    """
    if isinstance(obj, dict):
        if copy:
            result = {}
            for k, v in obj.items():
                if k == "command" and predicate(v):
                    result[k] = transform(v)
                else:
                    result[k] = _walk_commands(v, predicate, transform, copy=True)
            return result
        else:
            for k, v in obj.items():
                if k == "command" and predicate(v):
                    obj[k] = transform(v)
                else:
                    _walk_commands(v, predicate, transform, copy=False)
    elif isinstance(obj, list):
        if copy:
            return [
                _walk_commands(item, predicate, transform, copy=True) for item in obj
            ]
        else:
            for item in obj:
                _walk_commands(item, predicate, transform, copy=False)
    elif copy:
        return obj


def _substitute_command(obj, abs_path: str, ide_type: Optional[str] = None):
    """Recursively replace bare 'ai-guardian' command values with abs_path.

    When *ide_type* is provided the ``--ide <name>`` flag is appended so the
    hook command explicitly declares which adapter to use.
    """
    cmd = f"{abs_path} --ide {ide_type}" if ide_type else abs_path
    return _walk_commands(
        obj,
        predicate=lambda v: v in ("ai-guardian", "ai-guardian.exe"),
        transform=lambda _v: cmd,
        copy=True,
    )


def _upgrade_ide_flag(obj, ide_type: str):
    """Add ``--ide <name>`` to existing ai-guardian commands that lack it.

    After merging hooks, pre-existing ai-guardian entries written by an older
    version may not carry the ``--ide`` flag.  This helper walks the merged
    config and upgrades them in place.
    """
    _walk_commands(
        obj,
        predicate=lambda v: isinstance(v, str)
        and _is_ai_guardian_command(v)
        and "--ide" not in v,
        transform=lambda v: f"{v} --ide {ide_type}",
        copy=False,
    )


def _create_vbs_wrapper(cmd: str, config_dir: Path) -> Optional[Path]:
    """Create a VBS wrapper for fully hidden execution on Windows.

    The wrapper uses ``WScript.Shell.Run`` with window style 0 (hidden) so
    that neither ``pythonw.exe`` nor a transient console flash is visible.
    Users can point their hook command to
    ``wscript.exe <path>`` for maximum suppression.

    Returns the path to the generated ``.vbs`` file, or *None* on non-Windows.
    """
    if platform.system() != "Windows":
        return None
    _validate_vbs_wrapper_path(config_dir)
    content = (
        'Set WshShell = CreateObject("WScript.Shell")\n'
        f'WshShell.Run "{cmd}", 0, True\n'
    )
    config_dir.mkdir(parents=True, exist_ok=True)
    vbs_path = config_dir / "ai-guardian-hook.vbs"
    vbs_path.write_text(content, encoding="utf-8")
    return vbs_path


def _validate_vbs_wrapper_path(config_dir: Path) -> None:
    """Reject symlinked Windows hook-wrapper paths before config writes."""
    if platform.system() != "Windows":
        return
    if config_dir.is_symlink():
        raise ValueError(
            "Refusing to create hook wrapper through a symlinked directory"
        )
    vbs_path = config_dir / "ai-guardian-hook.vbs"
    if vbs_path.is_symlink():
        raise ValueError("Refusing to replace a symlinked hook wrapper")


def _notify_daemon_reload():
    """Notify daemon to reload config if running. Silent on failure."""
    try:
        from ai_guardian.daemon.client import send_reload_config

        if send_reload_config():
            print("Daemon reloaded with new configuration")
    except Exception:
        pass  # intentionally silent — optional dependency


def _strip_deprecated_config_keys(config: Dict) -> Dict:
    """Remove deprecated config keys so new configs never contain them."""
    ss = config.get("secret_scanning")
    if isinstance(ss, dict):
        ss.pop("pattern_server", None)
    config.pop("pattern_server", None)
    return config


def _strip_jsonc_comments(text: str) -> str:
    """Strip single-line (//) and multi-line (/* */) comments from JSONC.

    Quote-aware: skips // and /* inside JSON string literals.
    """
    result = []
    i = 0
    in_string = False
    while i < len(text):
        c = text[i]
        if in_string:
            result.append(c)
            if c == "\\" and i + 1 < len(text):
                i += 1
                result.append(text[i])
            elif c == '"':
                in_string = False
        elif c == '"':
            in_string = True
            result.append(c)
        elif c == "/" and i + 1 < len(text) and text[i + 1] == "/":
            while i < len(text) and text[i] != "\n":
                i += 1
            continue
        elif c == "/" and i + 1 < len(text) and text[i + 1] == "*":
            end = text.find("*/", i + 2)
            i = end + 2 if end != -1 else len(text)
            continue
        else:
            result.append(c)
        i += 1
    stripped = "".join(result)
    stripped = re.sub(r",\s*([}\]])", r"\1", stripped)
    return stripped


def _load_cli_config(
    config_path: Path, format_name: Optional[str] = None
) -> Tuple[Optional[Dict[str, Any]], Optional[str]]:
    """Load a CLI configuration without hiding parse or root-schema errors.

    Setup and health checks inspect several host-owned configuration formats.
    A malformed file must never be treated as an empty configuration because
    doing so can make setup replace unrelated user settings.

    Missing files are not errors: callers use ``(None, None)`` to distinguish a
    new integration from an unreadable existing configuration.
    """
    suffix = config_path.suffix.lower()
    normalized_format = (format_name or "").lower()
    if normalized_format in ("jsonc", "json-with-comments") or suffix == ".jsonc":
        config_format = "JSONC"
    elif normalized_format == "toml" or suffix == ".toml":
        config_format = "TOML"
    elif normalized_format in ("yaml", "yml") or suffix in (".yaml", ".yml"):
        config_format = "YAML"
    else:
        config_format = "JSON"

    if not config_path.exists():
        return None, None

    try:
        raw = config_path.read_text(encoding="utf-8")
    except OSError as exc:
        return (
            None,
            f"Unable to read {config_format} configuration {config_path}: {exc}",
        )

    if not raw.strip():
        return {}, None

    try:
        if config_format == "JSONC":
            value = json.loads(_strip_jsonc_comments(raw))
        elif config_format == "JSON":
            value = json.loads(raw)
        elif config_format == "TOML":
            try:
                import tomllib
            except ImportError:
                try:
                    import tomli as tomllib  # type: ignore
                except ImportError as exc:
                    return None, f"TOML parser is unavailable for {config_path}: {exc}"

            value = tomllib.loads(raw)
        else:
            try:
                import yaml
            except ImportError as exc:
                return None, f"YAML parser is unavailable for {config_path}: {exc}"

            try:
                value = yaml.safe_load(raw)
            except yaml.YAMLError as exc:
                return None, f"Invalid {config_format} in {config_path}: {exc}"
            if value is None:
                value = {}
    except (OSError, TypeError, ValueError) as exc:
        return None, f"Invalid {config_format} in {config_path}: {exc}"

    if not isinstance(value, dict):
        return (
            None,
            f"Invalid {config_format} schema in {config_path}: "
            "expected a top-level object/mapping",
        )
    return value, None


def _resolve_opencode_config() -> Path:
    """Find existing OpenCode config or return default path.

    Delegates to the canonical IDE path resolver so ``OPENCODE_CONFIG`` and
    ``OPENCODE_CONFIG_DIR`` are applied consistently by setup and MCP code.
    """
    return resolve_opencode_config()
