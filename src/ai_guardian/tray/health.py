"""
Health monitoring for the system tray — version checks, stale code,
config error notifications, and daemon upgrade management.

Split from tray.py (Issue #1542). TrayHealthMonitor holds version mismatch,
upgrade, and notification state. It receives a back-reference to DaemonTray.
"""

import contextlib
import io
import logging
import threading
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from ai_guardian.constants import CODEX_COVERAGE_NOTE
from ai_guardian.ide_registry import get_ide_integration
from ai_guardian.tray import notifications as tray_notifications
from ai_guardian.tray import plugins as tray_plugins

logger = logging.getLogger(__name__)


class TrayHealthMonitor:
    """Monitors daemon health: version mismatches, stale code, config errors."""

    def __init__(self, tray):
        self._tray = tray
        self._config_error_notified = False
        self._version_mismatch_notified = set()
        self._daemon_versions = {}
        self._stale_code_warned = False
        self._restart_in_progress = False
        self._pip_available = {}
        self._ssh_pip_checks = {}
        self._pypi_latest = None
        self._pypi_last_check = 0.0
        self._upgrade_in_progress = set()
        self._self_upgrade_in_progress = False
        self._upgrade_notified_version = None
        self._upgrade_prompt_in_progress = False
        self._proactive_prompt_lock = threading.Lock()
        self._ide_setup_prompt_lock = threading.Lock()
        self._ide_setup_prompt_in_progress = False
        self._ide_setup_check_in_progress = False
        self._ide_setup_check_thread = None
        self._ide_setup_snoozed_until = {}
        self._ide_setup_state = None
        self._ide_setup_snapshot = None
        self._ide_setup_previous_snapshot = None
        self._ide_setup_snapshot_used = False

    def _check_config_error_notification(self):
        """Show OS notification once when a config error is detected."""
        stats = self._tray._get_stats()
        config_error = stats.get("config_error")
        if config_error and not self._config_error_notified:
            self._config_error_notified = True
            threading.Thread(
                target=tray_notifications.send_config_error_notification,
                daemon=True,
                name="config-error-notify",
            ).start()
        elif not config_error and self._config_error_notified:
            self._config_error_notified = False

    def _check_version_mismatch(self):
        """Check each daemon's version against the tray version and warn on mismatch."""
        try:
            from ai_guardian import __version__ as tray_version
        except ImportError:
            return

        tray_tuple = tray_notifications.parse_version_tuple(tray_version)
        if tray_tuple is None:
            return

        changed = False
        for target in self._tray._targets:
            if target.status not in ("running", "paused"):
                continue
            key = (target.name, target.runtime)
            daemon_version = self._daemon_versions.get(key)
            if daemon_version is None:
                continue

            daemon_tuple = tray_notifications.parse_version_tuple(daemon_version)
            if daemon_tuple is None:
                continue

            if daemon_tuple < tray_tuple:
                if key not in self._version_mismatch_notified:
                    self._version_mismatch_notified.add(key)
                    changed = True
                    name = target.name
                    threading.Thread(
                        target=tray_notifications.send_version_mismatch_notification,
                        args=(name, daemon_version, tray_version),
                        daemon=True,
                        name="version-mismatch-notify",
                    ).start()
                ssh_check = None
                if target.runtime == "ssh":
                    context = self._ssh_pip_context(target)
                    cached = self._ssh_pip_checks.get(key)
                    now = time.monotonic()
                    if (
                        cached
                        and cached[0] is target
                        and cached[1] == context
                        and (
                            cached[3]
                            or self._pip_available.get(key, False)
                            or now - cached[2] < 60
                        )
                    ):
                        continue
                    # Retry negative SSH probes, but never reuse another
                    # connection's result or overlap its in-flight check.
                    self._pip_available.pop(key, None)
                    ssh_check = (target, context, now, True)
                    self._ssh_pip_checks[key] = ssh_check
                if key not in self._pip_available:
                    threading.Thread(
                        target=self._check_pip_available_for_target,
                        args=(target,),
                        kwargs={"ssh_check": ssh_check} if ssh_check else {},
                        daemon=True,
                        name="pip-check",
                    ).start()
            elif key in self._version_mismatch_notified:
                self._version_mismatch_notified.discard(key)
                changed = True
        if changed:
            self._tray._dispatch_to_main(self._tray._refresh_menu)

    def _check_stale_code(self):
        """Warn in tray when daemon runs stale source code (#1465).

        Check 1 (dev only): source file mtime changed since daemon started.
        Check 2 (all versions): PID-file version differs from installed version.
        Sets _stale_code_warned and refreshes the icon when state changes.
        """
        try:
            import json as _json

            from ai_guardian import __version__
            from ai_guardian.daemon import get_pid_path

            pid_path = get_pid_path()
            if not pid_path.exists():
                self._set_stale_warned(False)
                return

            try:
                pid_info = _json.loads(pid_path.read_text())
            except Exception:
                return

            stale = False

            # Check 1: dev mtime
            if __version__.endswith("-dev"):
                pid_mtime = pid_info.get("source_mtime", 0.0)
                if pid_mtime:
                    from ai_guardian.daemon.state import DaemonState

                    current_mtime = DaemonState.get_package_max_mtime()
                    if current_mtime > pid_mtime:
                        stale = True

            # Check 2: installed version vs daemon version
            if not stale:
                daemon_version = pid_info.get("version", "")
                if daemon_version and daemon_version != __version__:
                    stale = True

            self._set_stale_warned(stale)

        except Exception:
            pass  # intentionally silent — best-effort check

    def _set_stale_warned(self, stale: bool):
        """Update _stale_code_warned and refresh icon/menu if state changed."""
        if stale == self._stale_code_warned:
            return
        self._stale_code_warned = stale
        self._tray._anim._invalidate_discovery_frames()
        if self._tray._icon:

            def refresh_icon() -> None:
                self._tray._icon.icon = self._tray._create_icon()
                self._tray._refresh_menu()

            self._tray._dispatch_to_main(refresh_icon)

    def _is_target_stale(self, target) -> bool:
        """Return True if a specific daemon target is running stale code."""
        if target.runtime == "local":
            return self._stale_code_warned
        return (target.name, target.runtime) in self._version_mismatch_notified

    def _check_pypi_version(self):
        """Fetch latest version from PyPI (throttled to every 300s)."""
        import time as _time

        now = _time.monotonic()
        if now - self._pypi_last_check < 300:
            return
        self._pypi_last_check = now
        try:
            from ai_guardian.daemon.multi_client import MultiDaemonClient

            version = MultiDaemonClient.check_pypi_version()
            if version:
                self._pypi_latest = version
        except (OSError, ValueError, KeyError):
            pass  # intentionally silent — best-effort operation

    def _ssh_pip_context(self, target):
        """Snapshot the authenticated installation and connection generation."""
        commands = target.ssh_commands
        return (
            target.ssh_id,
            target.ssh_tunnel,
            commands,
            dict(commands.cli or {}) if commands is not None else None,
            self._tray._multi_client,
        )

    def _ssh_pip_check_is_current(self, target, check):
        """Reject results for offline, removed or reconnected SSH targets."""
        return bool(
            check
            and check[0] is target
            and check[1] == self._ssh_pip_context(target)
            and target.status in ("running", "paused")
            and any(current is target for current in self._tray._targets)
        )

    def _check_pip_available_for_target(self, target, *, ssh_check=None):
        """Check pip availability on a target (runs in background thread)."""
        key = (target.name, target.runtime)
        if target.runtime == "ssh":
            if ssh_check is None:
                ssh_check = (
                    target,
                    self._ssh_pip_context(target),
                    time.monotonic(),
                    True,
                )
                self._ssh_pip_checks[key] = ssh_check
            if self._ssh_pip_checks.get(
                key
            ) is not ssh_check or not self._ssh_pip_check_is_current(target, ssh_check):
                if self._ssh_pip_checks.get(key) is ssh_check:
                    self._ssh_pip_checks.pop(key, None)
                    self._pip_available.pop(key, None)
                return
        try:
            if self._tray._multi_client:
                available = self._tray._multi_client.check_pip_available(target)
            elif target.runtime == "ssh":
                available = False
            else:
                import subprocess as _sp

                python_exe = tray_plugins.get_python_executable()
                result = _sp.run(
                    [python_exe, "-m", "pip", "--version"],
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                available = result.returncode == 0
        except Exception:
            available = False
        if ssh_check is not None:
            if self._ssh_pip_checks.get(key) is not ssh_check:
                return
            if not self._ssh_pip_check_is_current(target, ssh_check):
                self._ssh_pip_checks.pop(key, None)
                self._pip_available.pop(key, None)
                return
            self._ssh_pip_checks[key] = (target, ssh_check[1], time.monotonic(), False)
        changed = self._pip_available.get(key) != available
        self._pip_available[key] = available
        if changed:
            self._tray._dispatch_to_main(self._tray._refresh_menu)

    def _is_upgrade_available(self, target):
        """Return True if target has a version mismatch and pip is available.

        Only offers upgrade if tray version is installable (not a dev version).
        """
        if not target:
            return False
        key = (target.name, target.runtime)
        if target.runtime == "ssh":
            cached = self._ssh_pip_checks.get(key)
            if not self._ssh_pip_check_is_current(target, cached):
                return False
        # Don't offer upgrade if tray is running a dev version (not on PyPI)
        try:
            from ai_guardian import __version__ as tray_version

            if "-dev" in tray_version or "dev" in tray_version.lower():
                return False
        except ImportError:
            return False
        return (
            key in self._version_mismatch_notified
            and self._pip_available.get(key, False)
            and key not in self._upgrade_in_progress
        )

    def _upgrade_label(self, target):
        """Dynamic label for the sync-to-tray-version menu item."""
        if target:
            key = (target.name, target.runtime)
            if key in self._upgrade_in_progress:
                return "Syncing…"
        try:
            from ai_guardian import __version__ as tray_version

            return f"Match Tray v{tray_version}"
        except ImportError:
            return "Match Tray Version"

    def _do_upgrade_daemon(self, target):
        """Sync daemon version to match tray version (runs in background thread)."""
        key = (target.name, target.runtime)
        self._upgrade_in_progress.add(key)
        self._tray._dispatch_to_main(self._tray._refresh_menu)

        # Get tray version to sync to
        tray_version: Optional[str]
        try:
            from ai_guardian import __version__ as tray_version
        except ImportError:
            tray_version = None

        try:
            from ai_guardian.tray.plugins import send_notification

            send_notification(
                "AI Guardian",
                (
                    f"Syncing ai-guardian on '{target.name}' to v{tray_version}…"
                    if tray_version
                    else f"Syncing ai-guardian on '{target.name}'…"
                ),
            )
        except Exception:
            pass  # intentionally silent — optional dependency

        success = False
        output = ""
        try:
            if self._tray._multi_client:
                success, output = self._tray._multi_client.run_pip_upgrade(
                    target, tray_version
                )
            elif target.runtime == "ssh":
                output = (
                    "SSH management is unavailable; no workstation upgrade was run."
                )
            else:
                import subprocess as _sp

                python_exe = tray_plugins.get_python_executable()
                # Install specific version to match tray
                if tray_version:
                    cmd = [
                        python_exe,
                        "-m",
                        "pip",
                        "install",
                        f"ai-guardian=={tray_version}",
                    ]
                else:
                    cmd = [
                        python_exe,
                        "-m",
                        "pip",
                        "install",
                        "--upgrade",
                        "ai-guardian",
                    ]
                result = _sp.run(cmd, capture_output=True, text=True, timeout=120)
                success = result.returncode == 0
                output = result.stdout + result.stderr
        except Exception as exc:
            output = str(exc)

        try:
            from ai_guardian.tray.plugins import send_notification

            if success:
                send_notification(
                    "AI Guardian",
                    f"Version sync complete on '{target.name}'. Restarting daemon…",
                )
                if self._tray._multi_client:
                    restarted = self._tray._multi_client.send_restart(target)
                    if target.runtime == "ssh" and not restarted:
                        send_notification(
                            "AI Guardian",
                            f"Version synced on '{target.name}', but restart was not confirmed. Start the daemon in Terminal and reconnect.",
                        )
                        return
                self._version_mismatch_notified.discard(key)
                self._daemon_versions.pop(key, None)
                self._pip_available.pop(key, None)
            else:
                first_line = (
                    output.strip().split("\n")[-1][:120] if output else "unknown error"
                )
                send_notification(
                    "AI Guardian",
                    f"Version sync failed on '{target.name}': {first_line}",
                )
        except Exception:
            pass  # intentionally silent — daemon comm best-effort
        finally:
            self._upgrade_in_progress.discard(key)
            self._tray._dispatch_to_main(self._tray._refresh_menu)

    def _on_upgrade_single(self, _icon, _item):
        """Click handler for single-daemon Upgrade menu item."""
        if self._tray._targets:
            target = self._tray._targets[0]
            threading.Thread(
                target=self._do_upgrade_daemon,
                args=(target,),
                daemon=True,
                name="daemon-upgrade",
            ).start()

    def _mk_upgrade(self, slot):
        """Factory returning a click handler for multi-daemon Upgrade item."""
        if not isinstance(slot, int) and slot.runtime == "ssh":
            return self._tray._menu._ssh_action(slot, self._do_upgrade_daemon)

        def action(_, __):
            if not isinstance(slot, int) or slot < len(self._tray._targets):
                target = self._tray._targets[slot] if isinstance(slot, int) else slot
                threading.Thread(
                    target=self._do_upgrade_daemon,
                    args=(target,),
                    daemon=True,
                    name=f"daemon-upgrade-{slot}",
                ).start()

        return action

    # --- Self-upgrade (local installation → latest PyPI) ---

    def _is_self_upgrade_available(self):
        """Return True if PyPI has a newer version than the local install."""
        if self._self_upgrade_in_progress:
            return False
        if not self._pypi_latest:
            return False
        try:
            from ai_guardian import __version__

            if "-dev" in __version__ or "dev" in __version__.lower():
                return False
            from ai_guardian.update_checker import is_upgrade_available

            return is_upgrade_available(__version__, self._pypi_latest)
        except (ImportError, Exception):
            return False

    def _has_local_daemon(self):
        """Return whether this tray controls a local daemon installation."""
        return self._tray._standalone or any(
            target.runtime == "local" for target in self._tray._targets
        )

    @staticmethod
    def _has_user_config():
        """Return whether the global user configuration file exists.

        The automatic setup flow must not treat a project overlay as the
        user's first-run configuration. Profile onboarding always targets the
        global file returned by :func:`get_config_dir`.
        """
        from ai_guardian.config.utils import get_config_dir

        try:
            return (get_config_dir() / "ai-guardian.json").is_file()
        except OSError as exc:
            logger.warning("Unable to check user configuration: %s", exc)
            return False

    @staticmethod
    def _security_profile_choices():
        """Return built-in security profiles for first-run onboarding."""
        from ai_guardian.profile_manager import BUILT_IN_PROFILES, PROFILE_DESCRIPTIONS

        return [
            {
                "profile": f"@{name}",
                "name": f"@{name}",
                "description": PROFILE_DESCRIPTIONS.get(name, ""),
            }
            for name in BUILT_IN_PROFILES
        ]

    def _refresh_ide_setup_state(self, include_excluded=False):
        """Refresh and cache the canonical local IDE/setup health snapshot."""
        from ai_guardian.tray.proactive_prompt import (
            ProactivePromptState,
            sync_ide_setup_state,
        )

        state = ProactivePromptState()
        self._ide_setup_state = state
        self._ide_setup_previous_snapshot = state.get_ide_setup_status()
        snapshot = sync_ide_setup_state(
            state=state,
            skip_excluded=not include_excluded,
        )
        if not isinstance(snapshot, dict):
            self._ide_setup_snapshot = None
            return None
        if snapshot.get("error"):
            self._ide_setup_snapshot = (
                snapshot if isinstance(snapshot.get("tray_status"), dict) else None
            )
            return None

        self._ide_setup_snapshot = snapshot
        return snapshot

    @staticmethod
    def _verification_is_healthy(verification):
        """Return whether a verification result explicitly reports health."""
        return isinstance(verification, dict) and verification.get("healthy") is True

    @staticmethod
    def _pi_mcp_attention(verification):
        """Return actionable tray text for a Pi MCP health state."""
        if not isinstance(verification, dict):
            return None
        if verification.get("mcp_registration") != "extension":
            return None

        status = verification.get("mcp_status")
        if not status or status == "healthy":
            return None

        labels = {
            "missing": "MCP managed extension missing",
            "migration_required": "MCP managed extension migration required",
            "missing_dependencies": "MCP SDK dependencies missing",
            "invalid_dependencies": "MCP SDK dependencies invalid",
            "identity_missing": "MCP identity missing",
            "identity_invalid": "MCP identity invalid",
            "disabled": "MCP disabled",
            "stale": "MCP managed extension stale",
            "executable_changed": "MCP executable pin changed",
            "invalid": "MCP managed extension invalid",
        }
        detail = labels.get(status, f"MCP status: {status}")
        diagnostic = verification.get("mcp_diagnostic")
        if diagnostic:
            detail += f"; {diagnostic}"

        managed_path = verification.get("mcp_extension_path")
        if status in {"missing_dependencies", "invalid_dependencies"}:
            package_path = verification.get("mcp_package_path")
            if package_path:
                managed_path = str(Path(package_path).parent)
        if managed_path and str(managed_path) not in str(diagnostic or ""):
            detail += f"; managed extension: {managed_path}"
        return detail

    @staticmethod
    def _opencode_mcp_attention(verification):
        """Describe OpenCode MCP health without implying plugin enforcement."""
        if not isinstance(verification, dict):
            return None
        if verification.get("ide") != "opencode":
            return None
        if verification.get("mcp_installed") is not False:
            return None

        status = verification.get("mcp_status") or "missing"
        scope = verification.get("effective_mcp_scope")
        source = verification.get("effective_mcp_source")
        config_path = verification.get("effective_mcp_config_path")
        if not scope or scope == "not-found":
            scope = verification.get("mcp_config_scope", "user")
            source = verification.get("mcp_config_source")
            config_path = verification.get("mcp_config_path")

        details = [f"MCP registration {status}"]
        if scope:
            details.append(f"scope: {scope}")
        if source:
            details.append(f"source: {source}")
        if config_path:
            details.append(f"config: {config_path}")
        diagnostic = verification.get("mcp_diagnostic")
        if diagnostic:
            details.append(str(diagnostic))
        return "; ".join(details)

    @staticmethod
    def _verification_attention(verification):
        """Return actionable, user-facing details for an unhealthy result."""
        if not isinstance(verification, dict):
            return "verification unavailable"

        attention: List[str] = []
        if verification.get("upgrade_required") is True:
            attention.append(
                "generated plugin or hook is out of date; upgrade required"
            )
        events = verification.get("events", {})
        if isinstance(events, dict):
            attention.extend(
                f"{event} ({status})"
                for event, status in events.items()
                if status != "healthy"
            )

        obsolete = verification.get("obsolete", [])
        if isinstance(obsolete, (list, tuple, set)):
            attention.extend(f"{event} (obsolete)" for event in obsolete)

        diagnostics = verification.get("diagnostics", [])
        if isinstance(diagnostics, (list, tuple, set)):
            attention.extend(str(diagnostic) for diagnostic in diagnostics)

        pi_mcp_attention = TrayHealthMonitor._pi_mcp_attention(verification)
        if pi_mcp_attention:
            attention.append(pi_mcp_attention)
        elif opencode_mcp_attention := TrayHealthMonitor._opencode_mcp_attention(
            verification
        ):
            attention.append(opencode_mcp_attention)
        elif verification.get("mcp_installed") is False:
            attention.append("MCP server (missing)")

        error = verification.get("error")
        if error:
            attention.append(str(error))

        return ", ".join(attention) or "configuration unreadable"

    @staticmethod
    def _verification_health_signature(verification):
        """Return a stable signature for detecting live health transitions."""
        if not isinstance(verification, dict):
            return None

        events = verification.get("events", {})
        if not isinstance(events, dict):
            events = {}
        obsolete = verification.get("obsolete", [])
        if not isinstance(obsolete, (list, tuple, set)):
            obsolete = []
        diagnostics = verification.get("diagnostics", [])
        if not isinstance(diagnostics, (list, tuple, set)):
            diagnostics = []

        return (
            verification.get("healthy") is True,
            tuple(
                sorted((str(event), str(status)) for event, status in events.items())
            ),
            tuple(sorted(str(event) for event in obsolete)),
            tuple(sorted(str(diagnostic) for diagnostic in diagnostics)),
            verification.get("hooks_healthy"),
            verification.get("mcp_installed"),
            verification.get("plugin_runtime_status"),
            (
                str(verification.get("mcp_status"))
                if verification.get("mcp_status")
                else None
            ),
            str(verification.get("error")) if verification.get("error") else None,
        )

    def _changed_unhealthy_ides(self, ide_types):
        """Return IDEs whose current unhealthy result differs from the snapshot."""
        previous = self._ide_setup_previous_snapshot
        current = self._ide_setup_snapshot
        if not isinstance(previous, dict) or not isinstance(current, dict):
            return set()

        previous_integrations = previous.get("integrations", {})
        current_integrations = current.get("integrations", {})
        if not isinstance(previous_integrations, dict) or not isinstance(
            current_integrations, dict
        ):
            return set()

        return {
            ide_type
            for ide_type in ide_types
            if ide_type in current_integrations
            and not self._verification_is_healthy(current_integrations[ide_type])
            and (
                ide_type not in previous_integrations
                or self._verification_health_signature(previous_integrations[ide_type])
                != self._verification_health_signature(current_integrations[ide_type])
            )
        }

    def _get_unconfigured_ides(self, include_excluded=False):
        """Return installed IDEs that do not yet use ai-guardian hooks."""
        snapshot = self._ide_setup_snapshot
        if isinstance(snapshot, dict):
            needs_setup = snapshot.get("needs_setup")
            if isinstance(needs_setup, (list, tuple, set)):
                self._ide_setup_snapshot_used = True
                return [ide for ide in needs_setup if isinstance(ide, str)]
        self._ide_setup_snapshot_used = False

        try:
            from ai_guardian.setup.hooks import IDESetup

            setup = IDESetup()
            excluded = (
                self._ide_setup_state.get_ide_setup_exclusions()
                if self._ide_setup_state is not None
                else set()
            )
            unconfigured = []
            for ide_type in setup.list_installed_ides():
                if not include_excluded and ide_type in excluded:
                    continue
                configured, _ = setup.check_hooks_for_ide(ide_type, integrity=True)
                if not configured:
                    unconfigured.append(ide_type)
            return unconfigured
        except Exception as exc:
            logger.warning("Unable to check IDE setup status: %s", exc)
            return []

    def _get_installed_ides(self):
        """Return locally installed IDEs, or ``None`` if the check failed."""
        snapshot = self._ide_setup_snapshot
        if isinstance(snapshot, dict):
            installed = snapshot.get("installed")
            if isinstance(installed, (list, tuple, set)):
                return [ide for ide in installed if isinstance(ide, str)]

        try:
            from ai_guardian.setup.hooks import IDESetup

            return IDESetup().list_installed_ides()
        except Exception as exc:
            logger.warning("Unable to check installed IDEs: %s", exc)
            return None

    @staticmethod
    def _verify_ide_setup(ide_type):
        """Return the current hook and integration verification for an IDE."""
        from ai_guardian.setup.hooks import IDESetup

        setup = IDESetup()
        verifier = getattr(setup, "verify_ide_setup", None)
        if callable(verifier):
            return verifier(ide_type)
        return setup.verify_hooks_for_ide(ide_type)

    @staticmethod
    def _notify_user(title, message, *, screen_bounds=None):
        """Show a tray result, falling back to a modal dialog if needed."""
        try:
            if tray_plugins.send_notification(title, message):
                return True
        except Exception as exc:
            logger.warning("Tray notification failed: %s", exc)

        logger.warning("Tray notification unavailable; showing a dialog fallback")
        try:
            if screen_bounds is None:
                shown = tray_plugins.show_dialog(title, message)
            else:
                shown = tray_plugins.show_dialog(
                    title,
                    message,
                    screen_bounds=screen_bounds,
                )
            if shown:
                return True
        except Exception as exc:
            logger.warning("Tray dialog fallback failed: %s", exc)

        logger.error("Unable to present tray result to the user")
        return False

    @staticmethod
    def _ide_display_name(ide_type):
        """Return the tray label for an IDE/CLI integration."""
        from ai_guardian.setup.hooks import IDESetup

        if ide_type == "cursor":
            return "Cursor IDE/CLI"
        return IDESetup.IDE_CONFIGS.get(ide_type, {}).get("name", ide_type)

    @staticmethod
    def _notify_ide_check_result(
        installed, unconfigured=None, statuses=None, excluded=None, screen_bounds=None
    ):
        """Tell the user the result of an IDE configuration check."""
        if installed is None:
            TrayHealthMonitor._notify_user(
                "AI Guardian",
                "Unable to check IDE/CLI configuration.",
                screen_bounds=screen_bounds,
            )
            return
        if not installed:
            TrayHealthMonitor._notify_user(
                "AI Guardian",
                "No installed IDE/CLI configuration directories were found.",
                screen_bounds=screen_bounds,
            )
            return

        statuses = statuses if isinstance(statuses, dict) else {}
        excluded = {ide for ide in (excluded or ()) if isinstance(ide, str)}
        raw_unconfigured = [ide for ide in (unconfigured or ()) if isinstance(ide, str)]
        excluded_unconfigured = excluded.intersection(raw_unconfigured)
        unconfigured = [ide for ide in raw_unconfigured if ide not in excluded]

        def _label(ide):
            name = TrayHealthMonitor._ide_display_name(ide)
            status = statuses.get(ide)
            details = []
            if isinstance(status, dict):
                installation_scope = status.get("installation_scope")
                effective_scope = status.get("effective_scope")
                if installation_scope:
                    scope_detail = installation_scope
                    if effective_scope and effective_scope != installation_scope:
                        scope_detail += f"; effective: {effective_scope}"
                    details.append(f"scope: {scope_detail}")
                elif effective_scope and effective_scope != "none":
                    details.append(f"scope: {effective_scope}")
                pi_mcp_attention = TrayHealthMonitor._pi_mcp_attention(status)
                if pi_mcp_attention:
                    details.append(pi_mcp_attention)
                elif (
                    opencode_mcp_attention := TrayHealthMonitor._opencode_mcp_attention(
                        status
                    )
                ):
                    details.append(opencode_mcp_attention)
                else:
                    mcp_status = status.get("mcp_status")
                    if mcp_status and mcp_status != "healthy":
                        details.append(f"MCP: {mcp_status}")
            return f"{name} ({'; '.join(details)})" if details else name

        if unconfigured:
            unconfigured_names = [_label(ide) for ide in unconfigured]
            TrayHealthMonitor._notify_user(
                "AI Guardian warning",
                "IDE/CLI integrations need setup: " + ", ".join(unconfigured_names),
                screen_bounds=screen_bounds,
            )
            return

        if excluded_unconfigured:
            TrayHealthMonitor._notify_user(
                "AI Guardian",
                "No additional IDE/CLI integrations need setup.",
                screen_bounds=screen_bounds,
            )
            return

        # Healthy integrations do not need space in the notification. Keeping
        # this success result short also avoids macOS banner truncation.
        TrayHealthMonitor._notify_user(
            "AI Guardian",
            "All installed IDE/CLI integrations are configured.",
            screen_bounds=screen_bounds,
        )

    @staticmethod
    def _notify_ide_setup_result(
        results, profile=None, remaining=None, screen_bounds=None
    ):
        """Show doctor-style results after setting up IDE/CLI hooks."""
        from ai_guardian.setup.hooks import IDESetup

        lines = ["IDE/CLI setup result", ""]
        counts = {"PASS": 0, "WARN": 0, "FAIL": 0}

        for result in results:
            ide_type = result["ide"]
            verification = result.get("verification")
            events = (
                verification.get("events", {}) if isinstance(verification, dict) else {}
            )
            if not isinstance(events, dict):
                events = {}
            managed_events = IDESetup().expected_hook_manifest(ide_type)
            if managed_events:
                events = {
                    event: status
                    for event, status in events.items()
                    if event in managed_events
                }
            configured = sum(status == "healthy" for status in events.values())
            total = len(events)

            if TrayHealthMonitor._verification_is_healthy(verification):
                status = "PASS"
            elif verification is None:
                status = "FAIL"
            else:
                status = "WARN"
            counts[status] += 1

            name = TrayHealthMonitor._ide_display_name(ide_type)
            if ide_type == "kilo" and total:
                detail = (
                    f"{configured}/{total} plugin artifacts configured "
                    "(not callback coverage)"
                )
            elif total:
                detail = f"{configured}/{total} hooks configured"
            elif verification is None:
                detail = "verification unavailable"
            elif ide_type == "kilo":
                detail = "no plugin artifact reported"
            else:
                detail = "no hooks reported"
            if status == "WARN":
                detail += (
                    " (needs attention: "
                    f"{TrayHealthMonitor._verification_attention(verification)})"
                )
            if isinstance(verification, dict):
                if ide_type == "kilo":
                    plugin_scope = verification.get("installation_scope") or (
                        verification.get("scope") or "user"
                    )
                    if plugin_scope == "auto":
                        plugin_scope = "user"
                    plugin_path = verification.get("config_path")
                    if plugin_path:
                        detail += (
                            f"\n  Plugin directory ({plugin_scope} scope): "
                            f"{plugin_path}"
                        )
                    mcp_config_path = verification.get("mcp_config_path")
                    mcp_location = f": {mcp_config_path}" if mcp_config_path else ""
                    integration = get_ide_integration("kilo")
                    validated_version = (
                        integration.validated_cli_version
                        if integration is not None
                        else None
                    )
                    validation_baseline = (
                        f"Kilo {validated_version} native synthetic prompt-to-refusal "
                        "replacement and Bash post-tool redaction manually confirmed"
                        if validated_version
                        else "Native synthetic prompt-to-refusal replacement and Bash "
                        "post-tool redaction manually confirmed on a versioned baseline"
                    )
                    detail += (
                        "\n  MCP registration is separate, under `mcp` in the "
                        f"Kilo JSON/JSONC config{mcp_location}"
                        "\n  Declared callbacks: `chat.message` (prompt scanning), "
                        "`tool.execute.before`, and `tool.execute.after`; complete "
                        "callback coverage is not verified"
                        f"\n  {validation_baseline}; pre-tool enforcement, "
                        "post-tool fixed-refusal "
                        "delivery and broader results remain unverified"
                    )
                else:
                    installation_scope = verification.get("installation_scope")
                    effective_scope = verification.get("effective_scope")
                    if installation_scope:
                        scope_detail = installation_scope
                        if effective_scope and effective_scope != installation_scope:
                            scope_detail += f"; effective: {effective_scope}"
                        detail += f"; scope: {scope_detail}"
                    elif effective_scope and effective_scope != "none":
                        detail += f"; scope: {effective_scope}"
            if ide_type == "codex":
                detail += f"; {CODEX_COVERAGE_NOTE}"
            lines.append(f"[{status}] {name}: {detail}")

        summary = []
        if counts["PASS"]:
            summary.append(f"{counts['PASS']} passed")
        if counts["WARN"]:
            summary.append(f"{counts['WARN']} warning(s)")
        if counts["FAIL"]:
            summary.append(f"{counts['FAIL']} error(s)")
        lines.extend(["", ", ".join(summary)])
        if profile:
            lines.extend(["", f"Security profile: {profile}"])
        if remaining:
            remaining_names = [
                TrayHealthMonitor._ide_display_name(ide_type) for ide_type in remaining
            ]
            lines.extend(
                ["", f"Still needs setup ({len(remaining_names)}):"]
                + [f"• {name}" for name in remaining_names]
            )
        TrayHealthMonitor._notify_user(
            "AI Guardian Setup",
            "\n".join(lines),
            screen_bounds=screen_bounds,
        )

    def _on_check_ide_setup(self, icon, _item):
        """Run an on-demand check for installed IDE/CLI integrations."""
        from ai_guardian.tray.dialog_placement import _get_tray_screen_bounds

        screen_bounds = _get_tray_screen_bounds(icon)
        kwargs = {"manual": True, "name": "ide-setup-check"}
        if screen_bounds is not None:
            kwargs["screen_bounds"] = screen_bounds
        self._start_ide_setup_check(**kwargs)

    def _on_startup_ide_setup(self):
        """Start the automatic IDE hook check during tray startup."""
        self._start_ide_setup_check(
            manual=False,
            name="ide-setup-startup-check",
            report_result=True,
        )

    def _ide_setup_prompt_is_snoozed(self, prompt_key):
        """Return whether this prompt was snoozed in the current tray run.

        The persistent state is the source of truth across tray restarts. The
        in-memory copy closes the small window between a prompt decision and
        the next health poll, and also keeps a second check from bypassing a
        just-recorded snooze because it observed an older health snapshot.
        """
        now = time.monotonic()
        with self._ide_setup_prompt_lock:
            snooze_until = self._ide_setup_snoozed_until.get(prompt_key)
            if snooze_until is None:
                return False
            if snooze_until > now:
                return True
            self._ide_setup_snoozed_until.pop(prompt_key, None)
            return False

    def _remember_ide_setup_snooze(self, prompt_key, result):
        """Cache a valid snooze decision until its configured expiry."""
        if not isinstance(result, str) or not result.startswith("snooze_"):
            return

        from ai_guardian.tray.proactive_prompt import SNOOZE_OPTIONS

        duration = SNOOZE_OPTIONS.get(result.removeprefix("snooze_"))
        if duration is None:
            return
        with self._ide_setup_prompt_lock:
            self._ide_setup_snoozed_until[prompt_key] = (
                time.monotonic() + duration.total_seconds()
            )

    def _start_ide_setup_check(
        self, manual, name, report_result=False, screen_bounds=None
    ):
        """Run an IDE hook check in a worker thread."""
        with self._ide_setup_prompt_lock:
            if self._ide_setup_prompt_in_progress or self._ide_setup_check_in_progress:
                return
            self._ide_setup_check_in_progress = True

        kwargs = {"manual": manual}
        if report_result:
            kwargs["report_result"] = True
        if screen_bounds is not None:
            kwargs["screen_bounds"] = screen_bounds

        def run_check(**_thread_kwargs):
            with self._ide_setup_prompt_lock:
                self._ide_setup_check_thread = threading.current_thread()
            try:
                self._check_ide_setup_notification(**kwargs)
            finally:
                with self._ide_setup_prompt_lock:
                    if not self._ide_setup_prompt_in_progress:
                        self._ide_setup_check_in_progress = False
                        self._ide_setup_check_thread = None

        try:
            threading.Thread(
                target=run_check,
                kwargs=kwargs,
                daemon=True,
                name=name,
            ).start()
        except Exception:
            with self._ide_setup_prompt_lock:
                self._ide_setup_check_in_progress = False
                self._ide_setup_check_thread = None
            raise

    def _check_ide_setup_notification(
        self, manual=False, report_result=False, screen_bounds=None
    ):
        """Prompt users to configure installed IDE integrations.

        Setup-health snapshots refresh for every tray because the status menu is
        local to the workstation. Automatic prompts remain limited to
        local-daemon trays and honor proactive-prompt state. The tray menu's
        manual check bypasses those restrictions and reports when every
        installed integration is healthy. The first startup check also reports
        its result once; periodic checks remain silent unless setup is needed.
        """
        with self._ide_setup_prompt_lock:
            if self._ide_setup_prompt_in_progress or (
                self._ide_setup_check_in_progress
                and self._ide_setup_check_thread is not threading.current_thread()
            ):
                return

        self._refresh_ide_setup_state(include_excluded=manual)

        if not manual and not self._has_local_daemon():
            return

        installed = self._get_installed_ides() if (manual or report_result) else None

        unconfigured = self._get_unconfigured_ides(include_excluded=manual)
        snapshot_integrations = (
            self._ide_setup_snapshot.get("integrations", {})
            if isinstance(self._ide_setup_snapshot, dict)
            else {}
        )
        if not isinstance(snapshot_integrations, dict):
            snapshot_integrations = {}
        setup_exclusions = (
            self._ide_setup_state.get_ide_setup_exclusions()
            if self._ide_setup_state is not None
            else set()
        )
        if manual or report_result:
            TrayHealthMonitor._notify_ide_check_result(
                installed,
                unconfigured=unconfigured,
                statuses=snapshot_integrations,
                excluded=setup_exclusions,
                screen_bounds=screen_bounds,
            )
        if not unconfigured:
            return

        from ai_guardian.setup.hooks import IDESetup
        from ai_guardian.tray.proactive_prompt import (
            ProactivePromptDialog,
            ProactivePromptState,
        )

        user_config_exists = self._has_user_config()
        profile_choices = (
            self._security_profile_choices() if not user_config_exists else None
        )
        names = [self._ide_display_name(ide) for ide in unconfigured]
        attention = {}
        statuses = {}
        for ide_type in unconfigured:
            status = (
                snapshot_integrations.get(ide_type)
                if self._ide_setup_snapshot_used
                else None
            )
            if not isinstance(status, dict):
                status = self._verify_ide_setup(ide_type)
            statuses[ide_type] = status
            attention[ide_type] = (
                self._verification_attention(status)
                if not self._verification_is_healthy(status)
                else ""
            )
        upgrade_ides = {
            ide_type
            for ide_type, status in statuses.items()
            if isinstance(status, dict) and status.get("upgrade_required") is True
        }
        opencode_mcp_only = (
            len(unconfigured) == 1
            and unconfigured[0] == "opencode"
            and isinstance(statuses.get("opencode"), dict)
            and statuses["opencode"].get("hooks_healthy") is True
            and statuses["opencode"].get("mcp_installed") is False
        )
        if opencode_mcp_only:
            # MCP repair must not implicitly offer creation of an unrelated
            # security profile when the plugin artifacts are already healthy.
            profile_choices = None
        prompt_key = "ide_setup_" + "_".join(sorted(unconfigured))
        state = self._ide_setup_state or ProactivePromptState()
        if not manual:
            excluded = state.get_ide_setup_exclusions()
            unconfigured = [
                ide_type for ide_type in unconfigured if ide_type not in excluded
            ]
            if not unconfigured:
                return
            names = [self._ide_display_name(ide) for ide in unconfigured]
            prompt_key = "ide_setup_" + "_".join(sorted(unconfigured))
        changed_unhealthy = self._changed_unhealthy_ides(unconfigured)
        if (
            not manual
            and not state.available(prompt_key)
            and not (changed_unhealthy.intersection(unconfigured))
        ):
            return

        if not manual and self._ide_setup_prompt_is_snoozed(prompt_key):
            return

        # Re-check under the lock immediately before starting the prompt. A
        # periodic health tick can overlap the startup/manual worker while the
        # first check is still calculating its verification snapshot.
        with self._ide_setup_prompt_lock:
            if bool(self._ide_setup_prompt_in_progress):
                return
            if (
                self._ide_setup_check_in_progress
                and self._ide_setup_check_thread is not threading.current_thread()
            ):
                return
            if not self._proactive_prompt_lock.acquire(blocking=False):
                logger.debug(
                    "Skipping IDE setup prompt because another proactive "
                    "tray prompt is already active"
                )
                return
            self._ide_setup_prompt_in_progress = True

        codex_mcp_only = False
        if len(unconfigured) == 1 and unconfigured[0] == "codex":
            codex_status = statuses.get("codex")
            codex_mcp_only = (
                isinstance(codex_status, dict)
                and codex_status.get("hooks_healthy") is True
                and codex_status.get("mcp_installed") is False
            )

        def _show_prompt():
            try:
                if len(names) == 1:
                    if unconfigured[0] in upgrade_ides:
                        message = (
                            f"{names[0]} has an outdated AI Guardian plugin or hook.\n\n"
                            f"Current hook status: {attention.get(unconfigured[0], 'out of date')}\n\n"
                            "Upgrade its AI Guardian integration now?"
                        )
                        action_label = "Upgrade Now"
                    elif codex_mcp_only:
                        codex_status = statuses["codex"]
                        message = (
                            f"{TrayHealthMonitor._ide_display_name('codex')} hooks are "
                            "configured, but the AI Guardian "
                            "MCP server is missing.\n\n"
                            f"{CODEX_COVERAGE_NOTE}\n\n"
                            f"Codex MCP configuration: "
                            f"{codex_status.get('mcp_config_path', 'global config.toml')}"
                            "\n\nRegister the AI Guardian MCP server now?"
                        )
                        action_label = "Set Up MCP"
                    elif opencode_mcp_only:
                        opencode_status = statuses["opencode"]
                        mcp_status = opencode_status.get("mcp_status", "missing")
                        scope = opencode_status.get("effective_mcp_scope")
                        source = opencode_status.get("effective_mcp_source")
                        config_path = opencode_status.get("effective_mcp_config_path")
                        if not scope or scope == "not-found":
                            scope = opencode_status.get("mcp_config_scope", "user")
                            source = opencode_status.get("mcp_config_source")
                            config_path = opencode_status.get("mcp_config_path")
                        location = []
                        if scope:
                            location.append(f"scope: {scope}")
                        if source:
                            location.append(f"source: {source}")
                        if config_path:
                            location.append(f"config: {config_path}")
                        location_detail = (
                            f" ({'; '.join(location)})" if location else ""
                        )
                        diagnostic = opencode_status.get("mcp_diagnostic")
                        diagnostic_detail = f"\n{diagnostic}" if diagnostic else ""
                        message = (
                            "OpenCode plugin files are configured; runtime load is "
                            "not verified.\n\n"
                            f"AI Guardian MCP registration status: {mcp_status}"
                            f"{location_detail}.{diagnostic_detail}\n\n"
                            "Register the AI Guardian MCP server now?"
                        )
                        action_label = "Set Up MCP"
                    else:
                        message = (
                            f"{names[0]} is installed but is not protected by "
                            "AI Guardian.\n\n"
                        )
                        if unconfigured[0] == "codex":
                            message += f"{CODEX_COVERAGE_NOTE}\n\n"
                        detail = attention.get(unconfigured[0])
                        if detail:
                            message += f"Current hook status: {detail}\n\n"
                        if profile_choices:
                            message += (
                                "No user security profile is configured yet. "
                                "Choose one below; @standard is recommended, or "
                                "skip configuration for now.\n\n"
                            )
                        message += "Set up its security hooks now?"
                        action_label = "Set Up Now"
                else:
                    if upgrade_ides:
                        message = (
                            "These installed IDEs have outdated or incomplete AI Guardian "
                            "integrations:\n"
                            + "\n".join(
                                f"• {name}: {attention.get(ide, 'unknown')}"
                                for ide, name in zip(unconfigured, names)
                            )
                            + "\n\nUpgrade their AI Guardian integrations now?"
                        )
                    else:
                        message = (
                            "These installed IDEs have incomplete AI Guardian hooks:\n"
                            + "\n".join(
                                f"• {name}: {attention.get(ide, 'unknown')}"
                                for ide, name in zip(unconfigured, names)
                            )
                            + "\n\n"
                        )
                    if "codex" in unconfigured:
                        message += f"{CODEX_COVERAGE_NOTE}\n\n"
                    if profile_choices:
                        message += (
                            "No user security profile is configured yet. Choose one "
                            "below; @standard is recommended, or skip configuration "
                            "for now.\n\n"
                        )
                    if not upgrade_ides:
                        message += "Set up their security hooks now?"
                dialog_kwargs: Dict[str, Any] = {
                    "title": "Set Up AI Guardian",
                    "message": message,
                    "action_label": (action_label if len(names) == 1 else "Submit"),
                    "dismiss_label": "Don't Ask Again" if len(names) == 1 else None,
                    "snooze_options": ("1h", "6h", "1d", "1w"),
                    "two_step_snooze": True,
                }
                if profile_choices:
                    dialog_kwargs["profile_choices"] = profile_choices
                if screen_bounds is not None:
                    dialog_kwargs["screen_bounds"] = screen_bounds
                if len(names) == 1:
                    dialog = ProactivePromptDialog(**dialog_kwargs)
                else:
                    dialog_kwargs["ide_choices"] = [
                        {
                            "ide": ide_type,
                            "name": name,
                            "detail": attention.get(ide_type, "unknown"),
                        }
                        for ide_type, name in zip(unconfigured, names)
                    ]
                    dialog = ProactivePromptDialog(**dialog_kwargs)
                result = dialog.show(tray_safe=True)
                if isinstance(result, dict):
                    action = result.get("result", "dismiss")
                    selected_install = {
                        ide_type
                        for ide_type in (result.get("install") or ())
                        if ide_type in unconfigured
                    }
                    selected_never = {
                        ide_type
                        for ide_type in (result.get("never") or ())
                        if ide_type in unconfigured
                    }
                    selected_install -= selected_never
                    selected_profile = result.get("profile")
                else:
                    action = result
                    selected_install = (
                        set(unconfigured) if action == "action" else set()
                    )
                    selected_never = set()
                    selected_profile = "@standard" if profile_choices else None

                if not isinstance(action, str):
                    action = "dismiss"
                if profile_choices and action == "action":
                    if not isinstance(result, dict) or "profile" not in result:
                        selected_profile = "@standard"
                    elif selected_profile == "":
                        selected_profile = None
                    elif not isinstance(selected_profile, str):
                        selected_profile = None
                if action != "action":
                    if action.startswith("snooze_") or (
                        len(unconfigured) == 1 and len(names) == 1
                    ):
                        state.record(prompt_key, action)
                        self._remember_ide_setup_snooze(prompt_key, action)
                    return

                state.update_ide_setup_exclusions(
                    install=selected_install,
                    never=selected_never,
                )

                # A single-IDE first-run prompt uses the profile selector as
                # its only chooser, so an action implicitly includes that IDE.
                if (
                    profile_choices
                    and len(unconfigured) == 1
                    and isinstance(result, dict)
                    and not result.get("install")
                ):
                    selected_install = set(unconfigured)

                configured_profile = None
                if profile_choices and selected_profile:
                    from ai_guardian.setup import create_default_config

                    try:
                        config_success, config_message = create_default_config(
                            profile=selected_profile,
                            force=False,
                        )
                    except Exception as exc:
                        logger.warning(
                            "Security profile setup failed for %s: %s",
                            selected_profile,
                            exc,
                        )
                        config_success = False
                        config_message = str(exc)
                    if not config_success:
                        state.record(prompt_key, "snooze_1h")
                        self._notify_user(
                            "AI Guardian Setup",
                            "Unable to create the AI Guardian security profile "
                            f"{selected_profile}.\n\n{config_message}",
                            screen_bounds=screen_bounds,
                        )
                        return
                    configured_profile = selected_profile

                if not selected_install:
                    self._refresh_ide_setup_state(include_excluded=manual)
                    if configured_profile:
                        self._notify_user(
                            "AI Guardian Configuration",
                            f"Security profile {configured_profile} is configured.",
                            screen_bounds=screen_bounds,
                        )
                    return

                from ai_guardian.setup import setup_hooks

                setup_results = []
                for ide_type in unconfigured:
                    if ide_type not in selected_install:
                        continue
                    setup_status = statuses.get(ide_type)
                    setup_events = (
                        setup_status.get("events", {})
                        if isinstance(setup_status, dict)
                        else {}
                    )
                    setup_obsolete = (
                        setup_status.get("obsolete", [])
                        if isinstance(setup_status, dict)
                        else []
                    )
                    needs_force = (
                        bool(setup_obsolete)
                        or (
                            isinstance(setup_events, dict)
                            and any(
                                status == "changed" for status in setup_events.values()
                            )
                        )
                        or (
                            isinstance(setup_status, dict)
                            and setup_status.get("upgrade_required") is True
                        )
                    )
                    setup_output = io.StringIO()
                    try:
                        with (
                            contextlib.redirect_stdout(setup_output),
                            contextlib.redirect_stderr(setup_output),
                        ):
                            if needs_force:
                                setup_success = setup_hooks(
                                    ide_type=ide_type,
                                    interactive=False,
                                    force=True,
                                )
                            else:
                                setup_success = setup_hooks(
                                    ide_type=ide_type, interactive=False
                                )
                        setup_success = bool(setup_success)
                    except Exception as exc:
                        logger.warning("IDE setup failed for %s: %s", ide_type, exc)
                        setup_success = False

                    try:
                        verification = self._verify_ide_setup(ide_type)
                    except Exception as exc:
                        logger.warning(
                            "Unable to verify IDE setup for %s: %s",
                            ide_type,
                            exc,
                        )
                        verification = None
                    if not setup_success:
                        setup_diagnostic = setup_output.getvalue().strip()
                        if setup_diagnostic:
                            if not isinstance(verification, dict):
                                verification = {"healthy": False}
                            diagnostics = verification.get("diagnostics", [])
                            if not isinstance(diagnostics, (list, tuple, set)):
                                diagnostics = []
                            else:
                                diagnostics = list(diagnostics)
                            diagnostics.append(setup_diagnostic)
                            verification["diagnostics"] = diagnostics
                    setup_results.append(
                        {
                            "ide": ide_type,
                            # The final verification is authoritative. The
                            # setup return value can be false when a race or
                            # an already-configured result is encountered.
                            "success": self._verification_is_healthy(verification),
                            "setup_success": setup_success,
                            "verification": verification,
                        }
                    )
                unhealthy = [
                    result["ide"]
                    for result in setup_results
                    if not self._verification_is_healthy(result.get("verification"))
                ]
                if unhealthy:
                    # A failed or incomplete setup should not immediately
                    # reopen the same automatic prompt on the next health
                    # poll. Keep manual checks available while backing off
                    # automatic retries for one hour.
                    remaining = sorted(set(unhealthy) - selected_never)
                    if remaining:
                        failed_prompt_key = "ide_setup_" + "_".join(remaining)
                        state.record(failed_prompt_key, "snooze_1h")
                        self._remember_ide_setup_snooze(
                            failed_prompt_key,
                            "snooze_1h",
                        )
                self._refresh_ide_setup_state(include_excluded=manual)
                self._notify_ide_setup_result(
                    setup_results,
                    profile=configured_profile,
                    remaining=sorted(
                        (set(unconfigured) - selected_install - selected_never)
                        | set(unhealthy)
                    ),
                    screen_bounds=screen_bounds,
                )
            except Exception as exc:
                logger.warning("IDE setup prompt failed: %s", exc)
            finally:
                with self._ide_setup_prompt_lock:
                    self._ide_setup_prompt_in_progress = False
                    self._ide_setup_check_in_progress = False
                    self._ide_setup_check_thread = None
                self._proactive_prompt_lock.release()

        try:
            threading.Thread(
                target=_show_prompt,
                daemon=True,
                name="ide-setup-prompt",
            ).start()
        except Exception:
            with self._ide_setup_prompt_lock:
                self._ide_setup_prompt_in_progress = False
                self._ide_setup_check_in_progress = False
                self._ide_setup_check_thread = None
            self._proactive_prompt_lock.release()
            raise

    def _self_upgrade_label(self):
        """Dynamic label for the self-upgrade menu item."""
        if self._self_upgrade_in_progress:
            return "Upgrading…"
        try:
            from ai_guardian.update_checker import is_image_managed_installation

            if is_image_managed_installation():
                return "Update image deployment"
        except Exception:
            pass  # intentionally silent — best-effort image-managed label
        return f"Upgrade to v{self._pypi_latest}" if self._pypi_latest else "Upgrade"

    def _do_self_upgrade(self):
        """Run self-upgrade in a background thread, then re-exec tray."""
        import os
        import sys

        self._self_upgrade_in_progress = True
        self._tray._dispatch_to_main(self._tray._refresh_menu)

        try:
            from ai_guardian.tray.plugins import send_notification
            from ai_guardian.update_checker import perform_full_upgrade

            result = perform_full_upgrade(force=True, restart_daemon=True)

            if result.success:
                send_notification(
                    "AI Guardian Updated",
                    f"Upgraded to v{result.new_version or self._pypi_latest}. "
                    "Restarting tray…",
                )
                import time

                time.sleep(1)
                os.execv(sys.executable, [sys.executable] + sys.argv)
            elif result.permission_error:
                send_notification(
                    "Upgrade Failed — Permission Denied",
                    result.output,
                )
            elif result.image_managed:
                send_notification(
                    "AI Guardian Image Update Required",
                    result.output,
                )
            else:
                send_notification(
                    "Upgrade Failed",
                    result.output[:200],
                )
        except Exception as exc:
            logger.warning("Self-upgrade failed: %s", exc)
        finally:
            self._self_upgrade_in_progress = False
            self._tray._dispatch_to_main(self._tray._refresh_menu)

    def _on_self_upgrade(self, _icon, _item):
        """Click handler for self-upgrade menu item."""
        threading.Thread(
            target=self._do_self_upgrade,
            daemon=True,
            name="self-upgrade",
        ).start()

    def _check_self_upgrade_notification(self):
        """Show a persistent upgrade prompt when a new version is detected."""
        if not self._has_local_daemon() or not self._is_self_upgrade_available():
            return
        if self._upgrade_prompt_in_progress:
            return

        try:
            from ai_guardian.config.loaders import _load_update_checking_config

            cfg = _load_update_checking_config()
            if isinstance(cfg, tuple):
                cfg = cfg[0]
            if not cfg.get("notify", True):
                return
        except Exception:
            pass

        from ai_guardian.tray.proactive_prompt import (
            ProactivePromptDialog,
            ProactivePromptState,
        )
        from ai_guardian.update_checker import is_image_managed_installation

        version = self._pypi_latest
        image_managed = is_image_managed_installation()
        prompt_key = f"upgrade_v{version}"
        state = ProactivePromptState()
        if not state.available(prompt_key):
            return

        self._upgrade_notified_version = version
        if not self._proactive_prompt_lock.acquire(blocking=False):
            logger.debug(
                "Skipping upgrade prompt because another proactive tray "
                "prompt is already active"
            )
            return
        self._upgrade_prompt_in_progress = True

        def _show_prompt():
            try:
                from ai_guardian import __version__ as current_version

                dialog = ProactivePromptDialog(
                    title="AI Guardian Update Available",
                    message=(
                        f"A new version is available: v{current_version} → v{version}\n\n"
                        + (
                            "This installation is managed by a bootc image. "
                            "Rebuild and redeploy the image to update AI Guardian."
                            if image_managed
                            else "Upgrade now to get the latest security and reliability fixes."
                        )
                    ),
                    action_label=(
                        "Show Update Guidance" if image_managed else "Upgrade Now"
                    ),
                    dismiss_label="Skip This Version",
                    snooze_options=("1h", "6h", "1d", "1w"),
                )
                result = dialog.show(tray_safe=True)
                state.record(
                    prompt_key, result if isinstance(result, str) else "dismiss"
                )
                if result == "action":
                    self._do_self_upgrade()
            except Exception as exc:
                logger.warning("Upgrade prompt failed: %s", exc)
            finally:
                self._upgrade_prompt_in_progress = False
                self._proactive_prompt_lock.release()

        try:
            threading.Thread(
                target=_show_prompt,
                daemon=True,
                name="upgrade-prompt",
            ).start()
        except Exception:
            self._upgrade_prompt_in_progress = False
            self._proactive_prompt_lock.release()
            raise
