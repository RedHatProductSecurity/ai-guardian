"""
Multi-daemon client that routes tray actions to the correct daemon transport.

Supports local (Unix socket), container (REST + podman/docker exec),
Kubernetes (REST + kubectl exec), and manual (REST) targets.
"""

import json
import logging
import os
import platform
import shlex
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

from ai_guardian.daemon.discovery import DaemonTarget
from ai_guardian.daemon.rest_api import REST_AUTH_HEADER
from ai_guardian.daemon.rest_transport import (
    DaemonConnectionError,
    DaemonHTTPError,
    TLSOptions,
    open_daemon_request,
    _is_loopback_host,
)

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT = 5.0


# macOS terminals that support Terminal.app-style "do script" AppleScript.
_MACOS_DO_SCRIPT_APPS = {"Terminal", "Warp"}

# macOS CLI terminals launched directly via their binary, not AppleScript.
_MACOS_CLI_TERMINALS = {"alacritty", "kitty", "wezterm"}


def _get_configured_terminal():
    """Read daemon.tray.terminal_app from config. Returns None for auto-detect."""
    try:
        from ai_guardian.config.loaders import _load_config_file

        cfg, _ = _load_config_file()
        return (cfg or {}).get("daemon", {}).get("tray", {}).get("terminal_app")
    except Exception as exc:
        logger.debug("Could not read terminal_app from config: %s", exc)
        return None


def _escape_for_applescript(s):
    """Escape a string for use inside an AppleScript double-quoted literal."""
    return s.replace("\\", "\\\\").replace('"', '\\"')


def _build_iterm_applescript(cmd_str, keep_open):
    """Build iTerm2-specific AppleScript."""
    cmd_escaped = _escape_for_applescript(cmd_str)
    if keep_open:
        auto_close = ""
    else:
        auto_close = (
            "        repeat while (is at shell prompt of current session "
            "of current window) is false\n"
            "            delay 1\n"
            "        end repeat\n"
            "        delay 0.5\n"
            "        close current window\n"
        )
    return (
        'tell application "iTerm"\n'
        "    activate\n"
        "    create window with default profile\n"
        "    tell current session of current window\n"
        f'        write text "{cmd_escaped}"\n'
        f"{auto_close}"
        "    end tell\n"
        "end tell"
    )


def _build_terminal_applescript(app_name, cmd_str, keep_open):
    """Build Terminal.app-style AppleScript (also works for Warp)."""
    cmd_escaped = _escape_for_applescript(cmd_str)
    if keep_open:
        auto_close = ""
    else:
        auto_close = (
            "    repeat\n"
            "        delay 1\n"
            "        if not busy of currentTab then\n"
            "            close (every window whose tabs contains "
            "currentTab)\n"
            "            exit repeat\n"
            "        end if\n"
            "    end repeat\n"
        )
    return (
        f'tell application "{app_name}"\n'
        '    set currentTab to do script ""\n'
        "    delay 2\n"
        f'    do script "{cmd_escaped}" in currentTab\n'
        "    activate\n"
        "    set zoomed of front window to true\n"
        f"{auto_close}"
        "end tell"
    )


def _launch_in_terminal(
    cmd_parts, keep_open=False, clear=False, cwd=None, terminal_app=None
):
    """Launch a command in a new terminal window.

    Args:
        cmd_parts: Command and arguments to run.
        keep_open: If True, keep the terminal open after the command
            finishes so the user can read the output.
        clear: If True, clear the terminal before running the command.
        cwd: If set, cd to this directory before running the command.
        terminal_app: Override terminal application. If None, reads from
            config (daemon.tray.terminal_app). If unset, uses platform default.

    Returns:
        True if a terminal was launched, False otherwise.
    """
    if terminal_app is None:
        terminal_app = _get_configured_terminal()

    cmd_str = " ".join(shlex.quote(p) for p in cmd_parts)
    if cwd:
        cmd_str = f"cd {shlex.quote(cwd)}; {cmd_str}"
    if clear:
        cmd_str = "clear; " + cmd_str
    try:
        system = platform.system()
        if system == "Darwin":
            return _launch_macos(cmd_parts, cmd_str, keep_open, terminal_app)
        elif system == "Windows":
            flag = "/k" if keep_open else "/c"
            win_parts = (["cls", "&&"] if clear else []) + cmd_parts
            if cwd:
                win_parts = ["cd", "/d", cwd, "&&"] + win_parts
            if terminal_app and shutil.which(terminal_app):
                subprocess.Popen([terminal_app, "cmd", flag] + win_parts)
                return True
            subprocess.Popen(["cmd", flag, "start", "/max"] + win_parts)
            return True
        else:
            linux_terminals = [
                ("gnome-terminal", ["--maximize", "--"]),
                ("kgx", ["-e"]),
                ("konsole", ["--fullscreen", "-e"]),
                ("xfce4-terminal", ["--maximize", "-e"]),
                ("xterm", ["-maximized", "-e"]),
            ]
            if keep_open:
                shell_cmd = cmd_str + '; echo; read -rp "Press Enter to close..."'
                cmd_parts = ["bash", "-c", shell_cmd]
            if terminal_app and shutil.which(terminal_app):
                known_args = dict(linux_terminals)
                args = known_args.get(terminal_app, ["-e"])
                subprocess.Popen([terminal_app] + args + list(cmd_parts))
                return True
            if terminal_app:
                logger.warning(
                    "Configured terminal '%s' not found, "
                    "falling back to auto-detection.",
                    terminal_app,
                )
            for term, args in linux_terminals:
                if shutil.which(term):
                    subprocess.Popen([term] + args + cmd_parts)
                    return True
            else:
                logger.warning(
                    "No supported terminal emulator found. "
                    "Tried: gnome-terminal, kgx, konsole, "
                    "xfce4-terminal, xterm. Install one of these to use "
                    "Console/Terminal/Doctor from the tray."
                )
                return False
    except OSError as e:
        logger.warning("Failed to launch terminal: %s", e)
        return False


def _launch_macos(cmd_parts, cmd_str, keep_open, terminal_app):
    """Launch terminal on macOS. Handles iTerm2, CLI terminals, and Terminal.app."""
    app = (terminal_app or "").strip().removesuffix(".app")

    if app and not all(c.isalnum() or c in "._ -" for c in app):
        logger.warning(
            "terminal_app '%s' contains invalid characters, ignoring",
            app,
        )
        app = ""

    # CLI-based terminals (alacritty, kitty, wezterm) — launch binary directly
    cli_bin = app.lower()
    if cli_bin in _MACOS_CLI_TERMINALS and shutil.which(cli_bin):
        run_cmd = cmd_str
        if keep_open:
            run_cmd += '; echo; read -rp "Press Enter to close..."'
        subprocess.Popen([cli_bin, "-e", "bash", "-c", run_cmd])
        return True

    # iTerm2 — uses its own AppleScript API
    if app.lower() in ("iterm", "iterm2"):
        script = _build_iterm_applescript(cmd_str, keep_open)
        subprocess.Popen(["osascript", "-e", script])
        return True

    # Terminal.app, Warp, or unset (default) — "do script" AppleScript
    app_name = app or "Terminal"
    if app and app not in _MACOS_DO_SCRIPT_APPS:
        logger.warning(
            "Terminal '%s' not recognized; trying Terminal.app-style "
            "AppleScript. If it fails, use a CLI terminal name "
            "(alacritty, kitty, wezterm) or iTerm/iTerm2.",
            app,
        )
    script = _build_terminal_applescript(app_name, cmd_str, keep_open)
    subprocess.Popen(["osascript", "-e", script])
    return True


class MultiDaemonClient:
    """Routes tray actions to the appropriate daemon transport."""

    def get_status(self, target: DaemonTarget) -> Optional[dict]:
        """Get daemon status/stats."""
        if target.runtime == "local":
            return self._local_status(target)
        return self._rest_request(target, "GET", "/api/stats")

    def get_version(self, target: DaemonTarget) -> Optional[str]:
        """Get a daemon version from the stable status response.

        Older daemons may only expose the version through their stats payload,
        so retain that response as a compatibility fallback.
        """
        if target.runtime == "local":
            responses = (self._local_status(target),)
        else:
            responses = (self._rest_request(target, "GET", "/api/status"),)
        for response in responses:
            if not isinstance(response, dict):
                continue
            version = response.get("version")
            if isinstance(version, str) and version.strip():
                return version
        if target.runtime != "local":
            response = self._rest_request(target, "GET", "/api/stats")
            if isinstance(response, dict):
                version = response.get("version")
                if isinstance(version, str) and version.strip():
                    return version
        return None

    def send_pause(self, target: DaemonTarget, minutes: int) -> bool:
        """Pause daemon scanning."""
        if target.runtime == "local":
            return self._local_pause(target, minutes)
        result = self._rest_request(target, "POST", "/api/pause", {"minutes": minutes})
        if target.runtime == "ssh":
            return self._scoped_acknowledged(result, "paused")
        return result is not None

    def send_resume(self, target: DaemonTarget) -> bool:
        """Resume daemon scanning."""
        if target.runtime == "local":
            return self._local_resume(target)
        result = self._rest_request(target, "POST", "/api/resume")
        if target.runtime == "ssh":
            return self._scoped_acknowledged(result, "resumed")
        return result is not None

    def send_pause_dir(
        self,
        target: DaemonTarget,
        directory: str,
        minutes: int,
    ) -> bool:
        """Pause scanning for a specific directory."""
        if target.runtime == "local":
            from ai_guardian.daemon.client import send_pause_dir

            result = send_pause_dir(directory, minutes)
        else:
            result = self._rest_request(
                target, "POST", "/api/pause_dir", {"dir": directory, "minutes": minutes}
            )
        return self._scoped_acknowledged(result, "dir_paused")

    def send_resume_dir(self, target: DaemonTarget, directory: str) -> bool:
        """Resume scanning for a specific directory."""
        if target.runtime == "local":
            from ai_guardian.daemon.client import send_resume_dir

            result = send_resume_dir(directory)
        else:
            result = self._rest_request(
                target, "POST", "/api/resume_dir", {"dir": directory}
            )
        return self._scoped_acknowledged(result, "dir_resumed")

    def send_pause_session(
        self,
        target: DaemonTarget,
        session_key: str,
        minutes: int,
    ) -> bool:
        """Pause one stable-ID hook session on the selected daemon."""
        if target.runtime == "local":
            from ai_guardian.daemon.client import send_pause_session

            result = send_pause_session(session_key, minutes)
        else:
            result = self._rest_request(
                target,
                "POST",
                "/api/pause_session",
                {"session_key": session_key, "minutes": minutes},
            )
        return self._scoped_acknowledged(result, "session_paused")

    def send_resume_session(self, target: DaemonTarget, session_key: str) -> bool:
        """Resume one stable-ID hook session on the selected daemon."""
        if target.runtime == "local":
            from ai_guardian.daemon.client import send_resume_session

            result = send_resume_session(session_key)
        else:
            result = self._rest_request(
                target, "POST", "/api/resume_session", {"session_key": session_key}
            )
        return self._scoped_acknowledged(result, "session_resumed")

    @staticmethod
    def _scoped_acknowledged(result, status):
        """Transport success alone is not acknowledgement of a scoped request."""
        return bool(
            isinstance(result, dict)
            and result.get("status") == status
            and result.get("error") is None
        )

    def send_stop(self, target: DaemonTarget) -> bool:
        """Stop daemon."""
        if target.runtime == "local":
            from ai_guardian.daemon.client import send_shutdown

            return send_shutdown()
        return self._send_daemon_command(target, "stop")

    def send_restart(self, target: DaemonTarget) -> bool:
        """Restart daemon."""
        if target.runtime == "local":
            return self._local_restart()
        return self._send_daemon_command(target, "restart")

    # --- Upgrade transport ---

    def check_pip_available(self, target: DaemonTarget) -> bool:
        """Check whether pip is available on the target."""
        if target.runtime == "ssh":
            return self._ssh_run(
                target, ["-m", "pip", "--version"], timeout=10, python=True
            )[0]
        try:
            if target.runtime == "local":
                result = subprocess.run(
                    [sys.executable, "-m", "pip", "--version"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                return result.returncode == 0
            cmd = ["pip", "--version"]
            if target.runtime == "container":
                return self._container_exec(target, cmd, timeout=10) is not None
            if target.runtime == "kubernetes":
                return self._kubectl_exec(target, cmd, timeout=10) is not None
        except (subprocess.TimeoutExpired, OSError):
            pass  # intentionally silent — subprocess may fail
        return False

    @staticmethod
    def check_pypi_version() -> Optional[str]:
        """Fetch the latest ai-guardian version from PyPI."""
        try:
            url = "https://pypi.org/pypi/ai-guardian/json"
            req = Request(url, headers={"Accept": "application/json"})
            with urlopen(req, timeout=5) as resp:
                data = json.loads(resp.read().decode())
                return data.get("info", {}).get("version")
        except Exception:
            return None

    def run_pip_upgrade(
        self, target: DaemonTarget, version: Optional[str] = None, timeout: int = 120
    ) -> tuple:
        """Sync daemon to a specific version or upgrade to latest.

        Args:
            target: The daemon target to upgrade
            version: Specific version to install (e.g., "1.12.0"), or None for latest
            timeout: Command timeout in seconds

        Returns:
            (success, output): Tuple of success boolean and command output
        """
        try:
            # Build pip install command
            if version:
                pkg_spec = f"ai-guardian=={version}"
            else:
                pkg_spec = "ai-guardian"

            if target.runtime == "local":
                cmd = [sys.executable, "-m", "pip", "install"]
                if not version:
                    cmd.append("--upgrade")
                cmd.append(pkg_spec)
                result = subprocess.run(
                    cmd,
                    capture_output=True,
                    text=True,
                    timeout=timeout,
                )
                output = result.stdout + result.stderr
                return (result.returncode == 0, output)

            if target.runtime == "ssh":
                args = ["-m", "pip", "install"]
                if not version:
                    args.append("--upgrade")
                return self._ssh_run(
                    target, args + [pkg_spec], timeout=timeout, python=True
                )

            # Remote targets (container/kubernetes)
            cmd = ["pip", "install"]
            if not version:
                cmd.append("--upgrade")
            cmd.append(pkg_spec)
            if target.runtime == "container":
                out = self._container_exec(target, cmd, timeout=timeout)
                return (out is not None, out or "")
            if target.runtime == "kubernetes":
                out = self._kubectl_exec(target, cmd, timeout=timeout)
                return (out is not None, out or "")
        except subprocess.TimeoutExpired:
            return (False, "Version sync timed out")
        except OSError as e:
            return (False, str(e))
        return (False, "Unsupported runtime")

    def _send_daemon_command(self, target: DaemonTarget, command: str) -> bool:
        """Send a daemon subcommand via exec to a remote target."""
        cmd = ["ai-guardian", "daemon", command]
        if target.runtime == "ssh":
            return self._ssh_run(target, cmd)[0]
        if target.runtime == "container":
            return self._container_exec(target, cmd) is not None
        if target.runtime == "kubernetes":
            return self._kubectl_exec(target, cmd) is not None
        return False

    @staticmethod
    def _ssh_run(target, args, *, timeout=60, python=False):
        from ai_guardian.daemon.ssh_commands import CLI_UNAVAILABLE
        from ai_guardian.daemon.ssh_storage import SSHConnectionError

        try:
            if target.ssh_commands is None:
                raise SSHConnectionError(CLI_UNAVAILABLE)
            success, output = target.ssh_commands.run(
                args, timeout=timeout, python=python
            )
            if not success:
                target.error_message = (
                    output or "Remote command failed. Check the VM in Terminal."
                )
            return success, output
        except SSHConnectionError as exc:
            target.error_message = str(exc)
            return False, str(exc)

    def send_reload(self, target: DaemonTarget) -> bool:
        """Reload only the selected daemon and require its acknowledgement."""
        if target.runtime == "local":
            from ai_guardian.daemon.client import send_reload_config

            return send_reload_config()
        result = self._rest_request(target, "POST", "/api/reload")
        return self._scoped_acknowledged(result, "config_reloaded")

    def open_console(self, target: DaemonTarget, panel: Optional[str] = None):
        """Open console for the target daemon."""
        if target.runtime == "ssh":
            from ai_guardian.tray.menu import open_web_console, PANEL_TO_WEB_PATH

            return open_web_console(target.name, PANEL_TO_WEB_PATH.get(panel or "", ""))
        cmd = ["ai-guardian", "console"]
        if panel:
            cmd.extend(["--panel", panel])

        if target.runtime == "local":
            self._local_console(cmd)
        elif target.runtime == "container":
            self._container_console(target, cmd)
        elif target.runtime == "kubernetes":
            self._kubectl_console(target, cmd)

    def open_shell(self, target: DaemonTarget):
        """Open an interactive shell for the target daemon."""
        if target.runtime == "ssh":
            from ai_guardian.daemon.ssh_commands import CLI_UNAVAILABLE
            from ai_guardian.daemon.ssh_storage import SSHConnectionError

            if target.ssh_commands is None:
                raise SSHConnectionError(CLI_UNAVAILABLE)
            return _launch_in_terminal(
                target.ssh_commands.command(interactive=True, cwd=target.working_dir),
                # A failed SSH login must leave its diagnostic readable. The
                # launcher waits for dismissal; it never opens a local shell.
                keep_open=True,
            )
        if target.runtime == "local":
            self._local_shell(cwd=getattr(target, "working_dir", None))
        elif target.runtime == "container":
            self._container_shell(target)
        elif target.runtime == "kubernetes":
            self._kubectl_shell(target)

    def open_doctor(self, target: DaemonTarget):
        """Open doctor for the target daemon in a new terminal."""
        cmd = ["ai-guardian", "doctor"]
        if target.runtime == "ssh":
            from ai_guardian.daemon.ssh_commands import CLI_UNAVAILABLE
            from ai_guardian.daemon.ssh_storage import SSHConnectionError

            if target.ssh_commands is None:
                raise SSHConnectionError(CLI_UNAVAILABLE)
            return _launch_in_terminal(
                target.ssh_commands.command(
                    cmd, interactive=True, cwd=target.working_dir
                ),
                keep_open=True,
            )
        if target.runtime == "local":
            from ai_guardian.daemon import get_executable_command

            cmd_parts = get_executable_command() + cmd[1:]
            _launch_in_terminal(cmd_parts, keep_open=True)
        elif target.runtime == "container":
            engine = target.container_engine or "podman"
            exec_cmd: List[str] = [
                engine,
                "exec",
                "-it",
                target.container_id or "",
            ] + cmd
            _launch_in_terminal(exec_cmd, keep_open=True)
        elif target.runtime == "kubernetes":
            pod_name = target.pod_name or ""
            exec_cmd = [
                "kubectl",
                "exec",
                "-it",
                pod_name,
                "-n",
                target.namespace or "default",
                "--",
            ] + cmd
            _launch_in_terminal(exec_cmd, keep_open=True)

    def get_plugins(self, target: DaemonTarget) -> Optional[dict]:
        """Get tray plugin definitions from a daemon."""
        if target.runtime == "local":
            return self._local_plugins(
                working_dir=getattr(target, "working_dir", None),
            )
        return self._rest_request(target, "GET", "/api/tray-plugins")

    @staticmethod
    def _local_plugins(working_dir: Optional[str] = None) -> dict:
        from ai_guardian.tray.plugins import load_merged_plugins, plugins_to_dict

        return plugins_to_dict(load_merged_plugins(working_dir))

    def get_plugins_enhanced(self, target: DaemonTarget) -> Optional[dict]:
        """Get tray plugins with file metadata."""
        if target.runtime == "local":
            return self._local_plugins_enhanced(
                working_dir=getattr(target, "working_dir", None),
            )
        return self._rest_request(target, "GET", "/api/tray-plugins")

    @staticmethod
    def _local_plugins_enhanced(working_dir: Optional[str] = None) -> dict:
        from ai_guardian.tray.plugins import (
            list_plugin_files,
            load_merged_plugins,
            plugins_to_dict,
        )

        result = plugins_to_dict(load_merged_plugins(working_dir))
        result["files"] = list_plugin_files(working_dir)
        return result

    def get_plugin_templates(self, target: DaemonTarget) -> Optional[dict]:
        """Get bundled plugin templates."""
        if target.runtime == "local":
            from ai_guardian.tray.plugins import get_bundled_templates

            return {"templates": get_bundled_templates()}
        return self._rest_request(target, "GET", "/api/tray-plugin-templates")

    def save_plugin(
        self, target: DaemonTarget, filename: str, content: dict
    ) -> Optional[dict]:
        """Save a user plugin file."""
        if target.runtime == "local":
            from ai_guardian.tray.plugins import save_user_plugin

            ok, msg = save_user_plugin(filename, content)
            return {"status": "saved" if ok else "error", "message": msg}
        return self._rest_request(
            target,
            "POST",
            "/api/tray-plugins",
            {"filename": filename, "content": content},
        )

    def delete_plugin(self, target: DaemonTarget, filename: str) -> Optional[dict]:
        """Delete a user plugin file."""
        if target.runtime == "local":
            from ai_guardian.tray.plugins import delete_user_plugin

            ok, msg = delete_user_plugin(filename)
            return {"status": "deleted" if ok else "error", "message": msg}
        return self._rest_request(
            target,
            "DELETE",
            "/api/tray-plugins",
            {"filename": filename},
        )

    def toggle_plugin(
        self, target: DaemonTarget, filename: str, enabled: bool
    ) -> Optional[dict]:
        """Toggle a user plugin enabled/disabled."""
        if target.runtime == "local":
            from ai_guardian.tray.plugins import toggle_user_plugin

            ok, msg = toggle_user_plugin(filename, enabled)
            return {"status": "toggled" if ok else "error", "message": msg}
        return self._rest_request(
            target,
            "POST",
            "/api/tray-plugins/toggle",
            {"filename": filename, "enabled": enabled},
        )

    def get_about(self, target: DaemonTarget) -> Optional[dict]:
        """Get about info from a daemon."""
        if target.runtime == "local":
            return self._local_about()
        return self._rest_request(target, "GET", "/api/about")

    @staticmethod
    def _local_about() -> dict:
        from ai_guardian.daemon.about import get_about_info

        return get_about_info()

    # --- Tray ask forwarding (#1342) ---

    def register_tray(self, target, tray_host, tray_port, tray_auth_token=None):
        """Register this tray with a remote daemon for ask dialog forwarding."""
        if target.runtime == "ssh":
            from ai_guardian.daemon.ssh_tunnel import POLLING_ERROR

            result = self._rest_request(
                target, "POST", "/api/register-tray", {"poll_only": True}
            )
            if not result or result.get("poll_only") is not True:
                target.error_message = POLLING_ERROR
                return False
            return True
        result = self._rest_request(
            target,
            "POST",
            "/api/register-tray",
            {
                "host": tray_host,
                "port": int(tray_port),
                "auth_token": tray_auth_token,
            },
        )
        return result is not None

    def get_pending_prompts(self, target):
        """Poll for pending ask prompts from a remote daemon."""
        result = self._rest_request(target, "GET", "/api/pending-prompts", timeout=3.0)
        if result:
            return result.get("prompts", [])
        return None

    def send_prompt_decision(self, target, prompt_id, decision_data):
        """Send ask dialog decision back to a remote daemon."""
        body = {"prompt_id": prompt_id, **decision_data}
        result = self._rest_request(target, "POST", "/api/prompt-decision", body)
        return result is not None and result.get("status") == "accepted"

    def get_config(self, target: DaemonTarget) -> Optional[dict]:
        """Get feature configuration flags from a daemon."""
        if target.runtime == "local":
            return self._local_config()
        return self._rest_request(target, "GET", "/api/config")

    @staticmethod
    def _local_config() -> dict:
        from ai_guardian.config.loaders import _load_config_file
        from ai_guardian.config.utils import get_feature_flags, is_feature_enabled

        cfg, _ = _load_config_file()
        if not cfg:
            cfg = {}
        features: Dict[str, Any] = get_feature_flags(cfg)
        si_section = cfg.get("security_instructions")
        features["security_instructions"] = is_feature_enabled(
            (
                si_section.get("inject_on_prompt")
                if isinstance(si_section, dict)
                else None
            ),
            default=True,
        )
        mcp_cfg = cfg.get("mcp_server", {})
        features["mcp_server"] = bool(mcp_cfg) if mcp_cfg is not None else True
        scanner_action_keys = [
            "secret_redaction",
            "scan_pii",
            "prompt_injection",
            "context_poisoning",
            "ssrf_protection",
            "supply_chain",
            "config_file_scanning",
        ]
        global_action = cfg.get("action", "block")
        if isinstance(global_action, dict):
            global_action = global_action.get("mode", "block")
        scanner_actions: Dict[str, Any] = {}
        for key in scanner_action_keys:
            section = cfg.get(key, {})
            if isinstance(section, dict):
                scanner_actions[key] = section.get("action", global_action)
            else:
                scanner_actions[key] = global_action
        features["scanner_actions"] = scanner_actions
        heuristic = cfg.get("password_likelihood")
        scanner_actions["password_likelihood"] = (
            heuristic.get("action", "ask") if isinstance(heuristic, dict) else "ask"
        )
        command_credentials = cfg.get("command_credential_scanning")
        scanner_actions["command_credential_scanning"] = (
            command_credentials.get("action", "block")
            if isinstance(command_credentials, dict)
            else "block"
        )
        http_credentials = cfg.get("http_request_credential_scanning")
        scanner_actions["http_request_credential_scanning"] = (
            http_credentials.get("action", "block")
            if isinstance(http_credentials, dict)
            else "block"
        )
        features["command_credential_scanning"] = not (
            isinstance(command_credentials, dict)
            and command_credentials.get("enabled") is False
        )
        features["http_request_credential_scanning"] = not (
            isinstance(http_credentials, dict)
            and http_credentials.get("enabled") is False
        )
        if isinstance(mcp_cfg, dict):
            features["proactive_level"] = mcp_cfg.get("proactive_level", "low")
        else:
            features["proactive_level"] = "low"
        return {"features": features}

    def get_config_scoped(
        self,
        target: DaemonTarget,
        scope: str = "merged",
        project_dir: Optional[str] = None,
    ) -> Optional[dict]:
        """Get config for a specific scope."""
        if target.runtime == "local":
            from ai_guardian.config.writer import load_scoped_config

            return load_scoped_config(scope, project_dir)
        params = f"?scope={scope}"
        if project_dir:
            params += f"&project_dir={project_dir}"
        return self._rest_request(target, "GET", f"/api/config{params}")

    def get_config_provenance(
        self,
        target: DaemonTarget,
        project_dir: Optional[str] = None,
    ) -> Optional[dict]:
        """Get per-key provenance information."""
        if target.runtime == "local":
            from ai_guardian.config.writer import compute_provenance

            return compute_provenance(project_dir)
        params = f"?project_dir={project_dir}" if project_dir else ""
        return self._rest_request(target, "GET", f"/api/config/provenance{params}")

    def write_config(
        self,
        target: DaemonTarget,
        scope: str,
        section: str,
        key: Optional[str],
        value,
        project_dir: Optional[str] = None,
    ) -> Optional[dict]:
        """Write a config value to the specified scope."""
        if target.runtime == "local":
            from ai_guardian.config.writer import write_scoped_config

            success, msg = write_scoped_config(scope, section, key, value, project_dir)
            return {"status": "ok" if success else "error", "message": msg}
        body = {"scope": scope, "section": section, "value": value}
        if key is not None:
            body["key"] = key
        if project_dir:
            body["project_dir"] = project_dir
        return self._rest_request(target, "POST", "/api/config", body)

    def delete_config_override(
        self,
        target: DaemonTarget,
        section: str,
        key: Optional[str] = None,
        project_dir: Optional[str] = None,
    ) -> Optional[dict]:
        """Delete a project config override."""
        if target.runtime == "local":
            from ai_guardian.config.writer import delete_project_override

            success, msg = delete_project_override(section, key, project_dir)
            return {"status": "ok" if success else "error", "message": msg}
        body: dict = {"section": section}
        if key is not None:
            body["key"] = key
        if project_dir:
            body["project_dir"] = project_dir
        return self._rest_request(target, "DELETE", "/api/config", body)

    def write_config_bulk(
        self,
        target: DaemonTarget,
        scope: str,
        config: dict,
        project_dir: Optional[str] = None,
    ) -> Optional[dict]:
        """Write an entire config dict to the specified scope."""
        if target.runtime == "local":
            from ai_guardian.config.writer import (
                _resolve_config_path,
                _atomic_config_update,
                validate_scoped_config,
            )

            valid, validation_message = validate_scoped_config(scope, config)
            if not valid:
                return {"status": "error", "message": validation_message}

            config_path = _resolve_config_path(scope, project_dir)

            def updater(existing):
                existing.clear()
                existing.update(config)
                return False, f"Bulk write [{scope}]"

            success = _atomic_config_update(config_path, updater)
            return {"status": "ok" if success else "error"}
        body: dict = {"scope": scope, "config": config}
        if project_dir:
            body["project_dir"] = project_dir
        return self._rest_request(
            target, "POST", "/api/config/bulk", body, timeout=10.0
        )

    def get_cache_status(self, target: DaemonTarget) -> Optional[dict]:
        """Get per-project config cache status from a daemon."""
        return self._rest_request(target, "GET", "/api/cache-status")

    @staticmethod
    def _local_cache_status() -> dict:
        import time as _time
        from ai_guardian.config.loaders import _caches

        now = _time.monotonic()
        projects = []
        for cache_key, entry in sorted(_caches.items()):
            gp = entry.global_path
            pp = entry.project_path
            projects.append(
                {
                    "project_dir": cache_key if cache_key != "__global__" else None,
                    "config_path": str(pp) if pp else None,
                    "config_mtime": entry.project_mtime,
                    "last_seen_seconds_ago": round(now - entry.last_accessed, 1),
                    "has_project_override": pp is not None,
                    "global_config_path": str(gp) if gp else None,
                    "global_config_mtime": entry.global_mtime,
                    "cached_project_path": str(pp) if pp else None,
                    "cached_project_mtime": entry.project_mtime,
                    "cache_last_accessed_seconds_ago": round(
                        now - entry.last_accessed, 1
                    ),
                }
            )
        return {
            "projects": projects,
            "total_tracked": len(projects),
            "last_project_config_reload_at": None,
            "timestamp": _time.time(),
        }

    def get_violations(
        self,
        target: DaemonTarget,
        limit: int = 50,
        violation_type: Optional[str] = None,
    ) -> Optional[dict]:
        """Get recent violations from a daemon."""
        if target.runtime == "local":
            return self._local_violations(limit, violation_type)
        params = f"?limit={limit}"
        if violation_type:
            params += f"&type={violation_type}"
        return self._rest_request(target, "GET", f"/api/violations{params}")

    @staticmethod
    def _local_violations(limit: int, violation_type: Optional[str]) -> dict:
        from ai_guardian.violations.logger import ViolationLogger
        from ai_guardian.violations.decision import (
            safe_policy_decision,
            safe_violation_outcome,
        )
        from ai_guardian.violations.identity import stable_violation_id
        from ai_guardian.violations.command_context import (
            sanitize_source_url,
            sensitive_source_context_label,
        )

        _ALLOWED_FIELDS = {
            "id",
            "type",
            "violation_type",
            "severity",
            "tool",
            "file",
            "line",
            "start_column",
            "end_line",
            "end_column",
            "source_context",
            "source_url",
            "action",
            "suggestion",
            "timestamp",
            "session_id",
            "ide_type",
            "policy_decision",
            "action_taken",
            "redaction_status",
            "resolved",
            "resolved_at",
        }
        vl = ViolationLogger()
        entries = vl.get_recent_violations(limit=limit, violation_type=violation_type)
        curated = []
        for entry in entries:
            item = {k: v for k, v in entry.items() if k in _ALLOWED_FIELDS}
            item["id"] = stable_violation_id(entry)
            is_sensitive = entry.get("violation_type") in {
                "sensitive_finding",
                "secret_detected",
                "image_secret_detected",
                "pii_detected",
            }
            blocked = entry.get("blocked")
            blocked = blocked if isinstance(blocked, dict) else {}
            if is_sensitive:
                legacy_sensitive_type = (
                    entry.get("violation_type") != "sensitive_finding"
                )
                item = {
                    key: entry[key]
                    for key in ("timestamp", "severity", "resolved", "resolved_at")
                    if key in entry
                }
                item["id"] = stable_violation_id(entry)
                item["violation_type"] = "sensitive_finding"
                file_path = blocked.get("file_path")
                if legacy_sensitive_type:
                    from ai_guardian.violations.command_context import (
                        sanitize_sensitive_file_path,
                    )

                    file_path = sanitize_sensitive_file_path(file_path)
                if (
                    isinstance(file_path, str)
                    and 0 < len(file_path) <= 4096
                    and file_path.isprintable()
                ):
                    item["file"] = file_path
            source_url = sanitize_source_url(
                blocked.get("source_url") or entry.get("source_url")
            )
            item.pop("source_url", None)
            if source_url:
                item["source_url"] = source_url
            source_label = sensitive_source_context_label(blocked.get("source_context"))
            if is_sensitive or source_url or source_label == "Tool output":
                if source_label:
                    item["source_context"] = source_label
                for source_key, target_key in (
                    ("line_number", "line"),
                    ("end_line", "end_line"),
                    ("start_column", "start_column"),
                    ("end_column", "end_column"),
                ):
                    coordinate = blocked.get(source_key)
                    minimum = 0 if "column" in source_key else 1
                    if type(coordinate) is int and minimum <= coordinate <= 2**31 - 1:
                        item[target_key] = coordinate + (
                            1 if "column" in source_key else 0
                        )
            from ai_guardian.violations.utils import safe_mirror_metadata

            mirror = safe_mirror_metadata(entry.get("mirror"))
            if mirror is not None:
                item["mirror"] = mirror
            if "policy_decision" in item:
                item["policy_decision"] = safe_policy_decision(item["policy_decision"])
            if "action_taken" in entry or "redaction_status" in entry:
                item.update(
                    safe_violation_outcome(
                        entry.get("action_taken"), entry.get("redaction_status")
                    )
                )
            curated.append(item)
        from ai_guardian.violations.notifications import get_recent_notification_events

        return {
            "violations": curated,
            "count": len(curated),
            "notification_events": get_recent_notification_events(limit=250),
        }

    def get_violation_context(
        self,
        target: DaemonTarget,
        file_path: str,
        line_number: int,
        violation_type: str,
        secret_type: str = "",
        start_column: int | None = None,
        end_column: int | None = None,
    ) -> Optional[dict]:
        """Rescan a file on the daemon to get matched text for allowlisting."""
        if target.runtime == "local":
            from ai_guardian.daemon.violation_rescan import rescan_violation

            return rescan_violation(
                file_path=file_path,
                line_number=line_number,
                violation_type=violation_type,
                sub_type=secret_type,
                start_column=start_column,
                end_column=end_column,
            )
        body = {
            "file_path": file_path,
            "line_number": line_number,
            "violation_type": violation_type,
            "secret_type": secret_type,
        }
        if start_column is not None:
            body["start_column"] = start_column
        if end_column is not None:
            body["end_column"] = end_column
        return self._rest_request(target, "POST", "/api/violation-context", body)

    def scan_path(
        self,
        target: DaemonTarget,
        path: str,
    ) -> Optional[dict]:
        """Run a file/directory scan on the target daemon."""
        if target.runtime == "local":
            return self._local_scan(path)
        return self._rest_request(
            target,
            "POST",
            "/api/scan",
            body={"path": path},
            timeout=120.0,
        )

    @staticmethod
    def _local_scan(path: str) -> dict:
        """Run scan locally via FileScanner."""
        import time
        from pathlib import Path as _Path
        from ai_guardian.scanners.file_scanner import FileScanner
        from ai_guardian.ui.pattern_editor import config_section_for_rule_id
        from ai_guardian.web.config_helpers import load_web_config

        config = load_web_config()
        scanner = FileScanner(config=config)
        resolved = _Path(path).resolve()

        t0 = time.monotonic()
        findings = scanner.scan_directory(path=str(resolved))
        elapsed_ms = round((time.monotonic() - t0) * 1000)

        base = resolved if resolved.is_dir() else resolved.parent
        for f in findings:
            f["config_section"] = config_section_for_rule_id(f.get("rule_id", ""))
            fp = f.get("file_path", "")
            if fp and not _Path(fp).is_absolute():
                f["file_path"] = str(base / fp)

        return {
            "findings": findings,
            "scanned_files": len(findings),
            "scan_time_ms": elapsed_ms,
        }

    def get_metrics(
        self,
        target: DaemonTarget,
        since_days: Optional[int] = None,
    ) -> Optional[dict]:
        """Get violation metrics from a daemon."""
        if target.runtime == "local":
            return self._local_metrics(since_days)
        params = f"?since_days={since_days}" if since_days else ""
        return self._rest_request(target, "GET", f"/api/metrics{params}")

    @staticmethod
    def _local_metrics(since_days: Optional[int]) -> dict:
        from ai_guardian.reporting.metrics import MetricsComputer

        mc = MetricsComputer(since_days=since_days)
        report = mc.compute()
        return {
            "total_violations": report.total_violations,
            "by_type": report.by_type,
            "by_severity": report.by_severity,
            "resolved": report.resolved_count,
            "unresolved": report.unresolved_count,
            "cumulative_total": report.cumulative_total,
            "cumulative_by_type": report.cumulative_by_type,
            "cumulative_since": report.cumulative_since,
        }

    def get_audit(
        self,
        target: DaemonTarget,
        since: str = "30d",
        until: Optional[str] = None,
        violation_type: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> Optional[dict]:
        """Get audit report from a daemon."""
        if target.runtime == "local":
            return self._local_audit(since, until, violation_type, severity)
        params = f"?since={since}"
        if until:
            params += f"&until={until}"
        if violation_type:
            params += f"&type={violation_type}"
        if severity:
            params += f"&severity={severity}"
        return self._rest_request(target, "GET", f"/api/audit{params}")

    @staticmethod
    def _local_audit(
        since: str = "30d",
        until: Optional[str] = None,
        violation_type: Optional[str] = None,
        severity: Optional[str] = None,
    ) -> dict:
        import json as _json
        from ai_guardian.reporting.audit import AuditComputer, format_audit_json

        computer = AuditComputer(
            since=since,
            until=until,
            violation_type=violation_type,
            severity=severity,
        )
        report = computer.compute()
        return _json.loads(format_audit_json(report))

    def get_logs(
        self,
        target: DaemonTarget,
        limit: int = 500,
        level: str = "INFO",
    ) -> Optional[dict]:
        """Get log entries from a daemon."""
        if target.runtime == "local":
            return self._local_logs(limit, level)
        params = f"?limit={limit}&level={level}"
        return self._rest_request(target, "GET", f"/api/logs{params}")

    @staticmethod
    def _local_logs(limit: int = 500, level: str = "INFO") -> dict:
        from pathlib import Path as _Path
        from ai_guardian.config.utils import get_state_dir

        log_path = get_state_dir() / "ai-guardian.log"
        if not log_path.exists():
            return {"entries": [], "count": 0, "log_path": str(log_path)}

        level_priority = {
            "DEBUG": 10,
            "INFO": 20,
            "WARNING": 30,
            "ERROR": 40,
            "CRITICAL": 50,
        }
        min_priority = level_priority.get(level, 20)

        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as f:
                lines = f.readlines()
                tail = lines[-limit:] if len(lines) > limit else lines
        except OSError:
            return {"entries": [], "count": 0, "log_path": str(log_path)}

        entries = []
        for line in tail:
            line = line.rstrip()
            if not line:
                continue
            parts = line.split(" - ")
            if len(parts) >= 4:
                if len(parts) == 5:
                    ts, _, module, lvl, msg = (
                        parts[0].strip(),
                        parts[1].strip(),
                        parts[2].strip(),
                        parts[3].strip(),
                        parts[4].strip(),
                    )
                else:
                    ts, module, lvl, msg = (
                        parts[0].strip(),
                        parts[1].strip(),
                        parts[2].strip(),
                        parts[3].strip(),
                    )
                if lvl in level_priority:
                    if level_priority[lvl] >= min_priority:
                        entries.append(
                            {
                                "timestamp": ts,
                                "module": module,
                                "level": lvl,
                                "message": msg,
                            }
                        )
                elif min_priority <= 10:
                    entries.append(
                        {
                            "timestamp": "",
                            "module": "",
                            "level": "DEBUG",
                            "message": line,
                        }
                    )
            elif min_priority <= 10:
                entries.append(
                    {
                        "timestamp": "",
                        "module": "",
                        "level": "DEBUG",
                        "message": line,
                    }
                )

        return {
            "entries": entries,
            "count": len(entries),
            "log_path": str(log_path),
        }

    def get_performance(
        self,
        target: DaemonTarget,
        since_days: int = 30,
    ) -> Optional[dict]:
        """Get hook latency performance data from a daemon."""
        if target.runtime == "local":
            return self._local_performance(since_days)
        params = f"?since_days={since_days}"
        return self._rest_request(target, "GET", f"/api/performance{params}")

    @staticmethod
    def _local_performance(since_days: int = 30) -> dict:
        from ai_guardian.reporting.latency import LatencyComputer

        computer = LatencyComputer(since_days=since_days)
        report = computer.compute()
        return {
            "hook_stats": report.hook_stats,
            "check_stats": report.check_stats,
            "invocation_count": report.invocation_count,
            "paused": report.paused,
        }

    def get_health_check(
        self,
        target: DaemonTarget,
        fix: bool = False,
    ) -> Optional[dict]:
        """Run health checks on a daemon."""
        if target.runtime == "local":
            # Run local health checks in the daemon process so runtime-sensitive
            # diagnostics (for example, OpenCode V1/V2) use the daemon's
            # environment rather than a stale Web Console subprocess.
            params = "?fix=true" if fix else ""
            result = self._rest_request(target, "GET", f"/api/health-check{params}")
            if result is not None:
                return result
            return self._local_health_check(fix)
        params = "?fix=true" if fix else ""
        return self._rest_request(target, "GET", f"/api/health-check{params}")

    @staticmethod
    def _local_health_check(fix: bool = False) -> dict:
        from ai_guardian.doctor import Doctor, check_result_to_dict

        doctor = Doctor(fix=fix)
        report = doctor.run_all()
        return {
            "checks": [check_result_to_dict(c) for c in report.checks],
            "version": report.version,
        }

    def get_mcp_audit(self, target: DaemonTarget) -> Optional[dict]:
        """Run MCP security audit on a daemon."""
        if target.runtime == "local":
            return self._local_mcp_audit()
        return self._rest_request(target, "GET", "/api/mcp/audit")

    @staticmethod
    def _local_mcp_audit() -> dict:
        from ai_guardian.mcp.audit import MCPAuditor

        auditor = MCPAuditor()
        servers = auditor.discover_servers()
        report = auditor.audit_config(servers)
        return {
            "servers": [
                {
                    "name": s.name,
                    "command": s.command,
                    "is_trusted": s.is_trusted,
                    "config_sources": s.config_sources,
                    "ide_sources": sorted(
                        {MCPAuditor.ide_label(p) for p in s.config_sources}
                    ),
                    "ide_configs": [
                        {
                            "ide": ic.ide,
                            "command": ic.command,
                            "args": ic.args,
                            "env_var_names": ic.env_var_names,
                        }
                        for ic in s.ide_configs
                    ],
                }
                for s in servers
            ],
            "findings": [
                {
                    "server_name": f.server_name,
                    "severity": f.severity,
                    "category": f.category,
                    "message": f.message,
                }
                for f in report.findings
            ],
            "scan_time_ms": report.scan_time_ms,
            "trusted": sum(1 for s in servers if s.is_trusted),
            "untrusted": sum(1 for s in servers if not s.is_trusted),
        }

    def get_smoke_test(self, target: DaemonTarget) -> Optional[dict]:
        """Run smoke tests on a daemon."""
        if target.runtime == "local":
            return self._local_smoke_test()
        return self._rest_request(target, "GET", "/api/smoke-test")

    @staticmethod
    def _local_smoke_test() -> dict:
        from ai_guardian.smoke_test import SmokeTestRunner

        runner = SmokeTestRunner()
        report = runner.run()
        return {
            "phase1_checks": [
                {
                    "name": c.name,
                    "status": c.status.value,
                    "message": c.message,
                    "detail": c.detail,
                }
                for c in report.phase1_checks
            ],
            "phase2_results": [
                {
                    "scanner": r.scanner_name,
                    "display_name": r.display_name,
                    "outcome": r.outcome.value,
                    "expected_action": r.expected_action,
                    "detected": r.actual_detected,
                    "message": r.message,
                    "detail": r.detail,
                    "fix_hint": r.fix_hint,
                    "elapsed_ms": r.elapsed_ms,
                }
                for r in report.phase2_results
            ],
            "phase1_passed": report.phase1_passed,
            "version": report.version,
        }

    def refresh_pattern_cache(self, target: DaemonTarget) -> Optional[dict]:
        """Trigger pattern server cache refresh on a daemon."""
        if target.runtime == "local":
            return self._local_refresh_pattern_cache()
        return self._rest_request(target, "POST", "/api/patterns/refresh")

    @staticmethod
    def _local_refresh_pattern_cache() -> dict:
        from ai_guardian.config.loaders import _load_pattern_server_config
        from ai_guardian.patterns.server import PatternServerClient

        config = _load_pattern_server_config()
        if not config:
            return {"result": "No pattern server configured"}

        results = []
        for ptype in PatternServerClient.DEFAULT_CACHE_FILES:
            try:
                client = PatternServerClient(config, pattern_type=ptype)
                if client._fetch_patterns():
                    results.append(f"{ptype}: refreshed")
                else:
                    results.append(f"{ptype}: failed")
            except Exception as exc:
                results.append(f"{ptype}: error ({exc})")
        return {"result": "; ".join(results)}

    def get_traces(
        self,
        target: DaemonTarget,
        agent_name: Optional[str] = None,
        directory: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> Optional[dict]:
        """Get trace file listing from a daemon.

        Always uses REST — the daemon process has project config knowledge
        needed to resolve trace directories from external projects.
        """
        parts = []
        if agent_name:
            parts.append(f"agent_name={agent_name}")
        if directory:
            import urllib.parse

            parts.append(f"directory={urllib.parse.quote(directory, safe='')}")
        if limit is not None:
            parts.append(f"limit={limit}")
        params = f"?{'&'.join(parts)}" if parts else ""
        result = self._rest_request(target, "GET", f"/api/traces{params}")
        if result is not None:
            return result
        return self._local_traces(agent_name, directory, limit)

    @staticmethod
    def _local_traces(
        agent_name: Optional[str] = None,
        directory: Optional[str] = None,
        limit: Optional[int] = None,
    ) -> dict:
        from ai_guardian.daemon.traces import list_traces, resolve_trace_dirs

        if directory:
            trace_dirs = [directory]
        else:
            trace_dirs = resolve_trace_dirs()
        traces = list_traces(trace_dirs, agent_name, limit=limit)
        return {"traces": traces, "total_count": len(traces)}

    def get_trace_detail(
        self,
        target: DaemonTarget,
        filename: str,
        directory: Optional[str] = None,
    ) -> Optional[dict]:
        """Get full trace detail from a daemon.

        Always uses REST — the daemon resolves trace directories from
        all known project configs.
        """
        import urllib.parse

        path = f"/api/traces/{urllib.parse.quote(filename, safe='/')}"
        if directory:
            path += f"?directory={urllib.parse.quote(directory, safe='')}"
        result = self._rest_request(target, "GET", path)
        if result is not None:
            return result
        return self._local_trace_detail(filename, directory)

    @staticmethod
    def _local_trace_detail(
        filename: str, directory: Optional[str] = None
    ) -> Optional[dict]:
        from ai_guardian.daemon.traces import (
            read_trace_detail,
            resolve_trace_dirs,
            validate_filename,
        )

        if not validate_filename(filename):
            return None
        if directory:
            trace_dirs = [directory]
        else:
            trace_dirs = resolve_trace_dirs()
        return read_trace_detail(trace_dirs, filename)

    def export_support(self, target: DaemonTarget) -> dict:
        """Collect from this exact daemon; never execute/fall back on the tray host."""
        import re
        from ai_guardian.reporting.remote_support import SupportCollectionError

        def request(job_id=None):
            if target.runtime == "local":
                from ai_guardian.daemon.client import send_support_request

                return send_support_request(job_id, timeout=REQUEST_TIMEOUT)
            if job_id is None:
                return self._rest_request(
                    target, "POST", "/api/support-bundles", {}, raise_errors=True
                )
            return self._rest_request(
                target, "GET", f"/api/support-bundles/{job_id}", raise_errors=True
            )

        deadline = time.monotonic() + 110
        try:
            result = request()
            job_id = result.get("job_id") if isinstance(result, dict) else None
            if not isinstance(job_id, str) or not re.fullmatch(r"[a-f0-9]{32}", job_id):
                raise SupportCollectionError(
                    "The daemon could not start support collection; it may be busy. Nothing was sent."
                )
            while time.monotonic() < deadline:
                result = request(job_id)
                if not isinstance(result, dict) or result.get("job_id") != job_id:
                    raise SupportCollectionError(
                        "The daemon returned an invalid or expired support job. Nothing was sent."
                    )
                if result.get("status") == "ready":
                    from ai_guardian.reporting.remote_support import (
                        validate_diagnostics,
                    )

                    payload = result.get("diagnostics", {})
                    validate_diagnostics(payload)
                    return payload
                if result.get("status") != "preparing":
                    raise SupportCollectionError(
                        "Source support collection failed, timed out or exceeded its limits. No tray-host diagnostics were substituted. Nothing was sent."
                    )
                time.sleep(0.25)
        except DaemonHTTPError as exc:
            if exc.status in {404, 405, 501}:
                message = "This daemon does not support remote diagnostics. Upgrade the source daemon. Nothing was sent."
            elif exc.status in {401, 403}:
                message = (
                    "Authentication failed for the selected daemon. Nothing was sent."
                )
            else:
                message = "The selected daemon could not provide support diagnostics. Nothing was sent."
            raise SupportCollectionError(message) from None
        except DaemonConnectionError:
            message = (
                "The selected daemon's support endpoint is unavailable, timed out or "
                "failed transport verification. Nothing was sent."
            )
            if target.runtime == "local":
                message = (
                    "The local daemon IPC socket is unavailable or returned an invalid "
                    "response. Nothing was sent."
                )
            raise SupportCollectionError(message) from None
        raise SupportCollectionError(
            "Support collection timed out on the selected daemon. Nothing was sent."
        )

    # --- Local transport ---

    @staticmethod
    def _local_status(target: DaemonTarget) -> Optional[dict]:
        from ai_guardian.daemon.client import send_status_request

        return send_status_request()

    @staticmethod
    def _local_socket_send(msg: dict) -> bool:
        import socket as socket_mod
        from ai_guardian.daemon import get_socket_path
        from ai_guardian.daemon.protocol import encode_message, decode_message

        try:
            sock = socket_mod.socket(socket_mod.AF_UNIX, socket_mod.SOCK_STREAM)
            sock.settimeout(REQUEST_TIMEOUT)
            sock.connect(str(get_socket_path()))
            sock.sendall(encode_message(msg))
            decode_message(sock, timeout=REQUEST_TIMEOUT)
            sock.close()
            return True
        except Exception:
            return False

    @staticmethod
    def _local_pause(target: DaemonTarget, minutes: int) -> bool:
        return MultiDaemonClient._local_socket_send(
            {"version": 1, "type": "pause", "data": {"minutes": minutes}}
        )

    @staticmethod
    def _local_resume(target: DaemonTarget) -> bool:
        return MultiDaemonClient._local_socket_send({"version": 1, "type": "resume"})

    @staticmethod
    def _local_restart() -> bool:
        from ai_guardian.daemon import get_executable_command

        cmd = get_executable_command() + ["daemon", "restart"]
        try:
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            return True
        except OSError:
            return False

    @staticmethod
    def _local_console(cmd: List[str]):
        """Launch console locally in a new terminal window."""
        from ai_guardian.daemon import get_executable_command

        cmd_parts = get_executable_command() + cmd[1:]
        _launch_in_terminal(cmd_parts)

    @staticmethod
    def _local_shell(cwd=None):
        """Open default shell in a new terminal window."""
        shell = os.environ.get("SHELL", "/bin/sh")
        _launch_in_terminal([shell], keep_open=True, cwd=cwd)

    @staticmethod
    def _local_exec(cmd: List[str]) -> Optional[str]:
        from ai_guardian.daemon import get_executable_command

        full_cmd = get_executable_command() + cmd[1:]
        try:
            result = subprocess.run(
                full_cmd, capture_output=True, text=True, timeout=30
            )
            return result.stdout
        except (subprocess.TimeoutExpired, OSError):
            return None

    # --- REST transport ---

    @staticmethod
    def _tcp_reachable(host: str, port: int, timeout: float = 2.0) -> bool:
        """Fast TCP connect check. Returns True if host:port accepts connections."""
        import socket

        try:
            addresses = socket.getaddrinfo(
                host, port, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
            )
        except (OSError, socket.timeout):
            return False

        for family, socktype, proto, _canonname, sockaddr in addresses:
            try:
                with socket.socket(family, socktype, proto) as sock:
                    sock.settimeout(timeout)
                    sock.connect(sockaddr)
                return True
            except (OSError, socket.timeout):
                continue

        return False

    @staticmethod
    def _rest_request(
        target: DaemonTarget,
        method: str,
        path: str,
        body: Optional[dict] = None,
        timeout: float = REQUEST_TIMEOUT,
        *,
        raise_errors: bool = False,
    ) -> Optional[dict]:
        """Send HTTP request to daemon REST API."""
        if target.runtime == "ssh":
            from ai_guardian.daemon.ssh_storage import SSHConnectionError
            from ai_guardian.daemon.ssh_tunnel import OFFLINE_ERROR

            try:
                if target.ssh_tunnel is None:
                    raise SSHConnectionError(OFFLINE_ERROR)
                options = {"raise_http_errors": True} if raise_errors else {}
                result = target.ssh_tunnel.request(
                    method, path, body, timeout=timeout, **options
                )
                target.error_message = None
                return result
            except DaemonHTTPError:
                if raise_errors:
                    raise
                return None
            except (SSHConnectionError, DaemonConnectionError) as exc:
                target.status = "offline"
                target.error_message = str(exc)
                if raise_errors:
                    raise DaemonConnectionError(
                        "Daemon transport unavailable"
                    ) from None
                return None
        if target.url:
            base = target.url.rstrip("/")
        elif target.port:
            address = f"[{target.host}]" if ":" in target.host else target.host
            base = f"http://{address}:{target.port}"
        else:
            if raise_errors:
                raise DaemonConnectionError("Daemon endpoint unavailable")
            return None

        from urllib.parse import urlparse

        try:
            parsed = urlparse(base)
            check_host = parsed.hostname or target.host
            check_port = parsed.port or target.port
        except ValueError:
            target.error_message = (
                "Invalid daemon REST URL; check the configured endpoint."
            )
            logger.warning("%s", target.error_message)
            if raise_errors:
                raise DaemonConnectionError("Invalid daemon endpoint") from None
            return None
        if parsed.scheme == "http" and check_host and not _is_loopback_host(check_host):
            target.error_message = "Refusing insecure HTTP request to a non-loopback daemon; configure HTTPS."
            logger.warning("%s", target.error_message)
            if raise_errors:
                raise DaemonConnectionError("Insecure daemon endpoint")
            return None
        if (
            check_host
            and check_port
            and not MultiDaemonClient._tcp_reachable(check_host, check_port)
        ):
            logger.debug(
                "TCP unreachable (%s:%s), skipping REST request",
                check_host,
                check_port,
            )
            if raise_errors:
                raise DaemonConnectionError("Daemon is unreachable")
            return None

        url = f"{base}{path}"
        data = json.dumps(body).encode("utf-8") if body else None

        req = Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        if target.auth_token:
            req.add_header("Authorization", f"Bearer {target.auth_token}")
            # OpenShell's gateway-managed service currently strips the
            # Authorization header while proxying HTTP requests.  Keep the
            # standard header for direct transports and send a dedicated
            # header that the daemon accepts on gateway services.
            req.add_header(REST_AUTH_HEADER, target.auth_token)

        try:
            response = open_daemon_request(
                req, timeout=timeout, tls=TLSOptions.from_config(target.tls)
            )
            with response as resp:
                if raise_errors:
                    from ai_guardian.reporting.remote_support import MAX_WIRE_BYTES

                    if int(resp.headers.get("Content-Length", 0)) > MAX_WIRE_BYTES:
                        raise DaemonConnectionError(
                            "Daemon response exceeds the transfer limit"
                        )
                    deadline = time.monotonic() + timeout
                    chunks = bytearray()
                    while True:
                        if time.monotonic() >= deadline:
                            raise DaemonConnectionError("Daemon response timed out")
                        chunk = resp.read1(min(65536, MAX_WIRE_BYTES + 1 - len(chunks)))
                        if not chunk:
                            break
                        chunks.extend(chunk)
                        if len(chunks) > MAX_WIRE_BYTES:
                            raise DaemonConnectionError(
                                "Daemon response exceeds the transfer limit"
                            )
                    raw = bytes(chunks)
                else:
                    raw = resp.read()
                result = json.loads(raw.decode("utf-8"))
                if target.status == "error" and target.error_message:
                    target.status = "unknown"
                target.error_message = None
                return result
        except DaemonConnectionError as exc:
            target.error_message = str(exc)
            target.status = "error"
            logger.warning("%s", exc)
            if raise_errors:
                raise
            return None
        except URLError as e:
            if raise_errors:
                if isinstance(e, HTTPError):
                    e.close()
                    raise DaemonHTTPError(e.code) from None
                raise DaemonConnectionError("Daemon connection failed") from None
            if hasattr(e, "code") and e.code == 401 and not target.auth_token:
                logger.warning(
                    "REST request to %s returned 401 but no auth token available. "
                    "The remote daemon may be a newer version that requires "
                    "authentication. Upgrade the local tray/CLI to match.",
                    target.name,
                )
            else:
                logger.debug("Daemon REST request failed with an HTTP error")
            return None
        except (OSError, json.JSONDecodeError, ValueError):
            logger.debug(
                "Daemon REST request failed; check endpoint and response format"
            )
            if raise_errors:
                raise DaemonConnectionError(
                    "Daemon response unavailable or malformed"
                ) from None
            return None

    # --- Container transport ---

    @staticmethod
    def _container_exec(
        target: DaemonTarget, cmd: List[str], timeout: int = 30
    ) -> Optional[str]:
        """Execute command inside container (non-interactive)."""
        import re

        if not target.container_id or not re.match(
            r"^[a-fA-F0-9]{12,64}$", target.container_id
        ):
            logger.warning("Refusing exec: invalid container ID format")
            return None
        engine = target.container_engine or "podman"
        full_cmd = [engine, "exec", target.container_id] + cmd
        try:
            result = subprocess.run(
                full_cmd, capture_output=True, text=True, timeout=timeout
            )
            if result.returncode != 0:
                logger.debug("Container exec failed: %s", result.stderr)
                return None
            return result.stdout
        except (subprocess.TimeoutExpired, OSError) as e:
            logger.debug("Container exec error: %s", e)
            return None

    @staticmethod
    def _container_console(target: DaemonTarget, cmd: List[str]):
        """Open interactive console inside container in a new terminal."""
        engine = target.container_engine or "podman"
        exec_cmd = [engine, "exec", "-it", target.container_id] + cmd
        _launch_in_terminal(exec_cmd)

    @staticmethod
    def _container_shell(target: DaemonTarget):
        """Open interactive shell inside container in a new terminal."""
        engine = target.container_engine or "podman"
        exec_cmd = [engine, "exec", "-it", target.container_id, "/bin/sh"]
        _launch_in_terminal(exec_cmd, keep_open=True)

    # --- Kubernetes transport ---

    @staticmethod
    def _kubectl_exec(
        target: DaemonTarget, cmd: List[str], timeout: int = 30
    ) -> Optional[str]:
        """Execute command inside K8s pod (non-interactive)."""
        full_cmd = [
            "kubectl",
            "exec",
            target.pod_name or "",
            "-n",
            target.namespace or "default",
            "--",
        ] + cmd
        try:
            result = subprocess.run(
                full_cmd, capture_output=True, text=True, timeout=timeout
            )
            if result.returncode != 0:
                logger.debug("kubectl exec failed: %s", result.stderr)
                return None
            return result.stdout
        except (subprocess.TimeoutExpired, OSError) as e:
            logger.debug("kubectl exec error: %s", e)
            return None

    @staticmethod
    def _kubectl_console(target: DaemonTarget, cmd: List[str]):
        """Open interactive console inside K8s pod in a new terminal."""
        exec_cmd = [
            "kubectl",
            "exec",
            "-it",
            target.pod_name,
            "-n",
            target.namespace or "default",
            "--",
        ] + cmd
        _launch_in_terminal(exec_cmd)

    @staticmethod
    def _kubectl_shell(target: DaemonTarget):
        """Open interactive shell inside K8s pod in a new terminal."""
        exec_cmd = [
            "kubectl",
            "exec",
            "-it",
            target.pod_name,
            "-n",
            target.namespace or "default",
            "--",
            "/bin/sh",
        ]
        _launch_in_terminal(exec_cmd, keep_open=True)
