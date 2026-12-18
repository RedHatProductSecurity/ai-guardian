"""CLI and daemon handler functions for AI Guardian.

These functions were extracted from hook_processing.py to reduce
cross-module coupling. They handle CLI subcommands and daemon
configuration — not hook processing logic.
"""

import json
import logging
import os
import sys
from pathlib import Path

from ai_guardian.config.loaders import _load_config_file
from ai_guardian.constants import ViolationType

logger = logging.getLogger(__name__)


def _handle_ide_setup_command(args):
    """Handle local IDE/setup state commands."""
    command = getattr(args, "ide_setup_command", None)
    if command not in {"sync", "reset"}:
        print(
            "Usage: ai-guardian ide-setup sync [--json] | " "reset --ide IDE [--json]",
            file=sys.stderr,
        )
        return 1

    if command == "sync":
        from ai_guardian.tray.proactive_prompt import sync_ide_setup_state

        result = sync_ide_setup_state()
    else:
        from ai_guardian.tray.proactive_prompt import reset_ide_setup_state

        result = reset_ide_setup_state(getattr(args, "ide_type", ""))

    if getattr(args, "json_output", False):
        print(json.dumps(result, indent=2))
    elif result.get("error"):
        action = "sync" if command == "sync" else "reset"
        print(
            f"Unable to {action} IDE setup state: {result['error']}",
            file=sys.stderr,
        )
    elif command == "reset":
        ide_type = result.get("ide", "unknown")
        if result.get("changed"):
            print(f"Reset IDE setup decisions for {ide_type}.")
        else:
            print(f"No saved IDE setup decisions found for {ide_type}.")
    else:
        print("IDE setup state synchronized. No hooks were changed.")
        integrations = result.get("integrations", {})
        for status in integrations.values():
            if status.get("healthy") is True:
                state = "configured"
            elif status.get("excluded"):
                state = "excluded (needs setup)"
            elif status.get("error"):
                state = "check failed"
            else:
                state = "needs setup"
            print(f"  {status.get('name', status.get('ide', 'unknown'))}: {state}")

    return 1 if result.get("error") else 0


def _format_duration_ago(secs):
    """Format a duration in seconds as a human-readable 'X ago' string.

    Args:
        secs: Number of seconds (int or float)

    Returns:
        str: Formatted string like '30s ago', '5m ago', '2h ago', '3d ago'
    """
    secs = int(secs)
    if secs < 60:
        return f"{secs}s ago"
    if secs < 3600:
        return f"{secs // 60}m ago"
    if secs < 86400:
        return f"{secs // 3600}h ago"
    return f"{secs // 86400}d ago"


def _sensitive_finding_location_lines(blocked):
    """Format only the safe locator fields retained for sensitive history."""
    from ai_guardian.violations.command_context import (
        sanitize_source_url,
        sensitive_source_context_label,
    )

    file_path = blocked.get("file_path")
    if not (
        isinstance(file_path, str)
        and 0 < len(file_path) <= 4096
        and file_path.isprintable()
    ):
        file_path = None
    line = blocked.get("line_number")
    line = line if type(line) is int and 1 <= line <= 2**31 - 1 else None
    end_line = blocked.get("end_line")
    end_line = (
        end_line if type(end_line) is int and 1 <= end_line <= 2**31 - 1 else None
    )
    column = blocked.get("start_column")
    column = column if type(column) is int and 0 <= column <= 2**31 - 1 else None
    end_column = blocked.get("end_column")
    end_column = (
        end_column if type(end_column) is int and 0 <= end_column <= 2**31 - 1 else None
    )
    lines = []
    source_url = sanitize_source_url(blocked.get("source_url"))
    source_label = sensitive_source_context_label(blocked.get("source_context"))
    position = ""
    if line is not None:
        line_detail = (
            f"lines {line}-{end_line}"
            if end_line is not None and end_line != line
            else f"line {line}"
        )
        if column is not None:
            line_detail += f", column {column + 1}"
            if end_column is not None:
                line_detail += f"-{end_column + 1}"
        response_position = source_url or (
            not file_path and source_label == "Tool output"
        )
        position = f" ({'response ' if response_position else ''}{line_detail})"
    if file_path or source_url:
        location = f"  URL: {source_url}" if source_url else f"  File: {file_path}"
        lines.append(location + position)
    else:
        if source_label:
            lines.append(
                f"  Source: {source_label}{position}; precise location was not retained"
            )
        elif line is not None:
            lines.append(f"  Line: {line}; precise file location was not retained")
        else:
            lines.append(
                "  Source location unavailable; precise location was not retained"
            )
    return lines


def _format_violation_outcome_badges(violation):
    """Return safe bracketed action/redaction labels for terminal history."""
    if "action_taken" not in violation and "redaction_status" not in violation:
        return []

    from ai_guardian.violations.decision import violation_protection_outcome

    outcome = violation_protection_outcome(
        violation.get("action_taken"),
        violation.get("redaction_status"),
        violation.get("allow_reason"),
    )
    badges = [
        f"[Protection: {outcome['protection_label']}]",
        f"[Action Taken: {outcome['action_label']}]",
        f"[Redaction Status: {outcome['redaction_label']}]",
        f"[Allow Reason: {outcome['allow_reason_label']}]",
    ]
    if (
        os.environ.get("NO_COLOR") is not None
        or os.environ.get("TERM") == "dumb"
        or not getattr(sys.stdout, "isatty", lambda: False)()
    ):
        return badges

    protection_colors = {
        "Applied (operation blocked)": "1;37;42",
        "Applied (content redacted)": "1;37;42",
        "Not applied (warning only)": "1;30;43",
        "Not applied (logged only)": "1;37;44",
        "Not applied (allowed)": "1;30;43",
        "Unknown": "1;30;47",
    }
    outcome_colors = {
        "block": "1;37;41",
        "warn": "1;30;43",
        "log": "1;37;44",
        "allow": "1;37;42",
        "redacted": "1;37;42",
        "not_redacted": "1;30;47",
        "not_applicable": "1;37;100",
        "unknown": "1;30;47",
        "Ask mode: allowed once": "1;37;42",
        "Ask mode: always allowed": "1;37;42",
        "Source annotation suppression": "1;37;44",
        "Ignored file policy": "1;37;44",
        "Allowlist policy": "1;37;44",
        "Non-blocking policy downgrade": "1;30;43",
        "Redacted before allowing": "1;37;42",
        "Policy allowed": "1;30;43",
    }
    color_keys = (
        "protection_label",
        "action_taken",
        "redaction_status",
        "allow_reason_label",
    )
    return [
        f"\033[{protection_colors[outcome[key]] if key == 'protection_label' else outcome_colors.get(outcome[key], '1;37;100')}m{badge}\033[0m"
        for badge, key in zip(badges, color_keys)
    ]


def _humanize_violation_detail_key(key):
    """Turn persisted snake-case keys into readable labels."""
    abbreviations = {
        "api": "API",
        "id": "ID",
        "ip": "IP",
        "mcp": "MCP",
        "pii": "PII",
        "ssrf": "SSRF",
        "url": "URL",
    }
    words = str(key).replace("_", " ").split()
    return " ".join(
        abbreviations.get(word.lower(), word[0].upper() + word[1:]) for word in words
    )


def _format_violation_detail_scalar(value):
    """Render JSON scalar values on one readable terminal line."""
    if isinstance(value, str):
        return (
            value.replace("\r\n", "\n")
            .replace("\r", "\n")
            .replace("\n", "\\n")
            .replace("\t", "\\t")
        )
    return str(value)


def _format_violation_detail_value(value, indent=0):
    """Format nested JSON values as indented, labeled terminal text."""
    padding = " " * indent
    if isinstance(value, dict):
        fields = [(key, item) for key, item in value.items() if item is not None]
        if not fields:
            return [f"{padding}(none)"]
        lines = []
        for key, item in fields:
            lines.extend(_format_violation_detail_field(key, item, indent))
        return lines

    if isinstance(value, list):
        if not value:
            return [f"{padding}(none)"]
        lines = []
        for item in value:
            if isinstance(item, (dict, list)):
                lines.append(f"{padding}-")
                lines.extend(_format_violation_detail_value(item, indent + 2))
            else:
                lines.append(f"{padding}- {_format_violation_detail_scalar(item)}")
        return lines

    return [f"{padding}{_format_violation_detail_scalar(value)}"]


def _format_violation_detail_field(key, value, indent=0):
    """Format one labeled field, recursively indenting mappings and lists."""
    padding = " " * indent
    label = _humanize_violation_detail_key(key)
    if isinstance(value, (dict, list)):
        if not value or (
            isinstance(value, dict) and not any(v is not None for v in value.values())
        ):
            return [f"{padding}{label}: (none)"]
        return [f"{padding}{label}:"] + _format_violation_detail_value(
            value, indent + 2
        )
    return [f"{padding}{label}: {_format_violation_detail_scalar(value)}"]


def _format_violation_detail(violation):
    """Render one violation record as labeled human-readable terminal text."""
    violation_id = violation.get("id") or violation.get("violation_id") or "Unknown"
    lines = [
        "Violation Details",
        f"Violation ID: {_format_violation_detail_scalar(violation_id)}",
    ]

    for key, label in (
        ("timestamp", "Timestamp"),
        ("violation_type", "Type"),
        ("severity", "Severity"),
    ):
        value = violation.get(key)
        if value is None:
            continue
        if key == "violation_type":
            value = _humanize_violation_detail_key(value)
        elif key == "severity" and isinstance(value, str):
            value = _humanize_violation_detail_key(value)
        lines.append(f"{label}: {_format_violation_detail_scalar(value)}")

    if "action_taken" in violation or "redaction_status" in violation:
        from ai_guardian.violations.decision import violation_protection_outcome

        outcome = violation_protection_outcome(
            violation.get("action_taken"),
            violation.get("redaction_status"),
            violation.get("allow_reason"),
        )
        lines.extend(
            [
                f"Protection: {outcome['protection_label']}",
                f"Action Taken: {outcome['action_label']}",
                f"Redaction Status: {outcome['redaction_label']}",
                f"Allow Reason: {outcome['allow_reason_label']}",
            ]
        )

    resolved = violation.get("resolved")
    if isinstance(resolved, bool):
        lines.append(f"Status: {'Resolved' if resolved else 'Unresolved'}")
    elif resolved is not None:
        lines.append(f"Status: {_format_violation_detail_scalar(resolved)}")

    summary_fields = {
        "id",
        "violation_id",
        "timestamp",
        "violation_type",
        "severity",
        "action_taken",
        "redaction_status",
        "allow_reason",
        "resolved",
    }
    for key, value in violation.items():
        if key in summary_fields or value is None:
            continue
        lines.extend(_format_violation_detail_field(key, value))

    return "\n".join(lines)


def _handle_violations_command(args):
    """
    Handle the violations subcommand.

    Args:
        args: Parsed command-line arguments

    Returns:
        int: Exit code (0 for success, 1 for error)
    """
    from ai_guardian.violations.logger import ViolationLogger

    violation_logger = ViolationLogger()
    violation_id = getattr(args, "violation_id", None)
    json_output = getattr(args, "json_output", False)

    # Handle --clear
    if args.clear:
        if args.yes:
            confirm = "y"
        else:
            confirm = input("Are you sure you want to clear all violations? [y/N] ")
        if confirm.lower() == "y":
            if violation_logger.clear_log():
                print("Violations log cleared successfully")
                return 0
            else:
                print("Error: Failed to clear violations log", file=sys.stderr)
                return 1
        else:
            print("Cancelled")
            return 0

    # Handle --export
    if args.export:
        export_path = Path(args.export)
        if violation_logger.export_violations(export_path, violation_type=args.type):
            print(f"Violations exported to {export_path}")
            return 0
        else:
            print(
                f"Error: Failed to export violations to {export_path}", file=sys.stderr
            )
            return 1

    # Look up a specific record across unresolved and resolved history.
    if violation_id is not None:
        violations = violation_logger.get_recent_violations(
            limit=10_000,
            resolved=None,
        )
        violation = next(
            (
                entry
                for entry in violations
                if entry.get("id") == violation_id
                or entry.get("violation_id") == violation_id
            ),
            None,
        )
        if violation is None:
            print("Error: Violation ID not found", file=sys.stderr)
            return 1

        serialized = json.dumps(violation, indent=2, ensure_ascii=False)
        if json_output:
            print(serialized)
        else:
            print(_format_violation_detail(violation))
        return 0

    # Display violations
    violations = violation_logger.get_recent_violations(
        limit=args.limit,
        violation_type=args.type,
        resolved=False,  # Only show unresolved violations by default
    )

    if json_output:
        print(json.dumps(violations, indent=2, ensure_ascii=False))
        return 0

    if not violations:
        print("No recent violations found")
        return 0

    # Format and display violations
    print(f"\nRecent Violations (last {len(violations)}):\n")

    for v in violations:
        timestamp = v.get("timestamp", "Unknown")
        sensitive_type = v.get("violation_type") in {
            "sensitive_finding",
            "secret_detected",
            "image_secret_detected",
            "pii_detected",
        }
        vtype = (
            "SENSITIVE FINDING"
            if sensitive_type
            else v.get("violation_type", "unknown").upper().replace("_", " ")
        )
        severity = v.get("severity", "warning").upper()
        blocked = v.get("blocked", {})
        suggestion = v.get("suggestion", {})
        if sensitive_type:
            suggestion = {}

        # Format severity with color indicators
        severity_indicator = {"WARNING": "⚠", "HIGH": "🔴", "CRITICAL": "🔒"}.get(
            severity, "•"
        )

        print(f"[{timestamp}] {severity_indicator} {vtype} ({severity.lower()})")
        outcome_badges = _format_violation_outcome_badges(v)
        if outcome_badges:
            print(f"  {' '.join(outcome_badges)}")
        violation_id = v.get("id") or v.get("violation_id") or "Unknown"
        print(f"  ID: {json.dumps(violation_id)}")

        # Display blocked details based on violation type
        if v.get("violation_type") == ViolationType.TOOL_PERMISSION:
            tool_name = blocked.get("tool_name", "Unknown")
            tool_value = blocked.get("tool_value", "")
            reason = blocked.get("reason", "")
            print(f"  Tool: {tool_name}/{tool_value}")
            if blocked.get("file_path"):
                print(f"  File: {blocked['file_path']}")
            print(f"  Reason: {reason}")

        elif v.get("violation_type") == ViolationType.DIRECTORY_BLOCKING:
            file_path = blocked.get("file_path", "Unknown")
            denied_dir = blocked.get("denied_directory", "")
            print(f"  File: {file_path}")
            print(f"  Denied by: {denied_dir}/.ai-read-deny")

        elif sensitive_type:
            if v.get("violation_type") != "sensitive_finding":
                from ai_guardian.violations.command_context import (
                    sanitize_sensitive_file_path,
                )

                blocked = dict(blocked) if isinstance(blocked, dict) else {}
                blocked["file_path"] = sanitize_sensitive_file_path(
                    blocked.get("file_path")
                )
            for locator_line in _sensitive_finding_location_lines(
                blocked if isinstance(blocked, dict) else {}
            ):
                print(locator_line)

        elif v.get("violation_type") == ViolationType.SECRET_REDACTION:
            for locator_line in _sensitive_finding_location_lines(
                blocked if isinstance(blocked, dict) else {}
            ):
                print(locator_line)

        elif v.get("violation_type") in (
            ViolationType.PROMPT_INJECTION,
            ViolationType.JAILBREAK_DETECTED,
        ):
            source = blocked.get("source", "unknown")
            pattern = blocked.get("pattern", "Unknown")
            print(
                f"  Type: {'Jailbreak' if v.get('violation_type') == ViolationType.JAILBREAK_DETECTED else 'Injection'}"
            )
            if blocked.get("file_path"):
                print(f"  File: {blocked['file_path']}")
            else:
                print(f"  Source: {source}")
            print(f"  Pattern: {pattern}")

        # Display suggestion
        action = suggestion.get("action", "")
        if action:
            print(f"  → Suggestion: {action}")

        print()

    print("To allow blocked operations, run: ai-guardian console (when available)")
    print("Or manually edit: ~/.config/ai-guardian/ai-guardian.json\n")

    return 0


def _get_daemon_mode(config=None):
    """Deprecated: daemon mode is no longer used. Always returns 'auto'.

    Kept for backward compatibility with existing imports.
    """
    return "auto"


def _get_client_timeout(config=None):
    """Get daemon client timeout from config.

    Args:
        config: Pre-loaded config dict (skips _load_config_file when provided)

    Returns:
        float: Timeout in seconds (default 2.0, range 0.5-10.0)
    """
    try:
        if config is None:
            config, _ = _load_config_file()
        if config:
            daemon_config = config.get("daemon", {})
            timeout = daemon_config.get("client_timeout_seconds", 2.0)
            try:
                timeout = float(timeout)
            except (TypeError, ValueError):
                return 2.0
            return max(0.5, min(10.0, timeout))
    except Exception:
        pass  # intentionally silent — best-effort operation
    return 2.0


def _set_daemon_mode_in_config(mode):
    """Deprecated: daemon mode is no longer used. No-op.

    Kept for backward compatibility with existing imports.
    """
    pass


def _handle_daemon_command(args):
    """Handle daemon subcommands (start, stop, status, restart)."""
    cmd = getattr(args, "daemon_command", None)

    if cmd == "start":
        rest_host = getattr(args, "rest_host", None)
        rest_port = getattr(args, "rest_port", None)

        # Clear stop-requested marker so auto-start resumes (#775)
        try:
            from ai_guardian.daemon import get_state_dir

            marker = get_state_dir() / "daemon.stop-requested"
            if marker.exists():
                marker.unlink(missing_ok=True)
                logger.info("Cleared stop-requested marker (explicit daemon start)")
        except OSError:
            pass  # intentionally silent — best-effort operation

        if args.background:
            from ai_guardian.daemon.client import start_daemon_background

            start_options = {}
            if rest_host is not None:
                start_options["rest_host"] = rest_host
            if rest_port is not None:
                start_options["rest_port"] = rest_port
            if start_daemon_background(**start_options):
                print("ai-guardian daemon started")
                return 0
            else:
                print("Failed to start daemon in background", file=sys.stderr)
                return 1
        else:
            from ai_guardian.daemon.auto_setup import (
                auto_upgrade_typescript_integrations,
            )

            auto_upgrade_typescript_integrations()

            from ai_guardian.daemon.server import DaemonServer

            idle_timeout = (
                args.idle_timeout if args.idle_timeout is not None else 0
            ) * 60
            server_options = {"idle_timeout": idle_timeout}
            if rest_host is not None:
                server_options["rest_host"] = rest_host
            if rest_port is not None:
                server_options["rest_port"] = rest_port
            server = DaemonServer(**server_options)
            try:
                server.start()
            except RuntimeError as e:
                print(f"Error: {e}", file=sys.stderr)
                return 1
            return 0

    elif cmd == "stop":
        from ai_guardian.daemon.client import (
            is_daemon_running,
            send_shutdown,
            _read_pid_from_file,
            wait_for_process_death,
        )
        from ai_guardian.daemon import get_pid_path, get_state_dir

        # Write stop-requested marker so auto-start is suppressed briefly
        try:
            marker = get_state_dir() / "daemon.stop-requested"
            marker.parent.mkdir(parents=True, exist_ok=True)
            marker.touch()
        except OSError:
            pass  # intentionally silent — best-effort operation

        if not is_daemon_running():
            # Clean up stale lock file even when daemon isn't running
            lock_path = str(get_pid_path()) + ".lock"
            if os.path.exists(lock_path):
                try:
                    os.unlink(lock_path)
                except OSError:
                    pass  # intentionally silent — best-effort operation
            print("ai-guardian daemon is not running")
            return 0

        old_pid = _read_pid_from_file()
        if send_shutdown(timeout=_get_client_timeout()):
            if old_pid and not wait_for_process_death(old_pid, timeout=5.0):
                print(
                    f"Warning: daemon (PID {old_pid}) acknowledged stop but "
                    "did not exit within 5s",
                    file=sys.stderr,
                )
                return 1
            print("ai-guardian daemon stopped")
            return 0
        else:
            print("Failed to stop daemon", file=sys.stderr)
            return 1

    elif cmd == "status":
        from ai_guardian.daemon.client import is_daemon_running, send_status_request
        from ai_guardian.daemon import get_pid_path, get_socket_path, is_pid_alive

        if not is_daemon_running():
            pid_path = get_pid_path()
            if pid_path.exists():
                try:
                    pid_info = json.loads(pid_path.read_text())
                    pid = pid_info.get("pid", 0)
                    if pid and is_pid_alive(pid):
                        print(
                            f"ai-guardian daemon: process alive (pid {pid}) but not responsive"
                        )
                        return 1
                except (json.JSONDecodeError, OSError) as e:
                    logger.warning("Failed to read config: %s", e)

            print("ai-guardian daemon: not running")
            return 1

        stats = send_status_request(timeout=_get_client_timeout())
        if stats:
            uptime = stats.get("uptime_seconds", 0)
            hours = int(uptime // 3600)
            minutes = int((uptime % 3600) // 60)
            uptime_str = f"{hours}h {minutes}m" if hours else f"{minutes}m"

            pid_path = get_pid_path()
            pid = "unknown"
            pid_info = {}
            try:
                metadata = json.loads(pid_path.read_text())
                if isinstance(metadata, dict):
                    pid_info = metadata
                    pid = pid_info.get("pid", "unknown")
            except Exception:
                pass  # intentionally silent — best-effort operation

            blocked = stats.get("blocked_count", 0)
            req_count = stats.get("request_count", 0)
            paused = ""
            if stats.get("paused"):
                remaining = stats.get("pause_remaining_seconds", 0)
                if remaining > 0:
                    mins = int(remaining // 60)
                    secs = int(remaining % 60)
                    paused = f" (PAUSED — {mins}m {secs}s left)"
                else:
                    paused = " (PAUSED — indefinite)"

            reload_ago = stats.get("last_config_reload_seconds_ago")
            if reload_ago is not None:
                config_str = f"loaded (last reload: {_format_duration_ago(reload_ago)})"
            else:
                config_str = "loaded"

            print(f"ai-guardian daemon: running (pid {pid}){paused}")
            print("IPC: running")
            rest_status = stats.get(
                "rest_status", pid_info.get("rest_status", "unknown")
            )
            rest_port = stats.get("rest_port", pid_info.get("rest_port", 0))
            rest_scheme = stats.get("rest_scheme", pid_info.get("rest_scheme", "http"))
            if not isinstance(rest_scheme, str) or rest_scheme not in {
                "http",
                "https",
            }:
                rest_scheme = "unknown"
            if rest_status == "available" or (rest_status == "unknown" and rest_port):
                print(f"REST API: available ({rest_scheme.upper()}, port {rest_port})")
            elif rest_status == "disabled":
                print("REST API: disabled")
            else:
                print(
                    "REST API: unavailable"
                    if rest_status == "unavailable"
                    else "REST API: unknown (older daemon)"
                )
                rest_error = stats.get("rest_error", pid_info.get("rest_error", ""))
                if rest_error:
                    print(f"REST startup: {rest_error}")
            print(f"Uptime: {uptime_str}")
            print(f"Hooks processed: {req_count} ({blocked} blocked)")
            print(f"Config: {config_str}")

            sock_path = get_socket_path()
            if sock_path.exists():
                print(f"Socket: {sock_path}")
            elif stats.get("port"):
                print(f"TCP: 127.0.0.1:{stats['port']}")

            project_count = stats.get("project_configs_tracked", 0)
            project_reload_ago = stats.get("last_project_config_reload_seconds_ago")
            if project_count > 0:
                if project_reload_ago is not None:
                    print(
                        f"Project configs tracked: {project_count} (last reload: {_format_duration_ago(project_reload_ago)})"
                    )
                else:
                    print(f"Project configs tracked: {project_count}")

            # Per-directory pauses (#958)
            paused_dirs = stats.get("paused_dirs", {})
            if paused_dirs:
                print(f"Paused directories (all sessions): {len(paused_dirs)}")
                for d, remaining in paused_dirs.items():
                    if remaining > 0:
                        mins = int(remaining // 60)
                        secs = int(remaining % 60)
                        print(f"  {d} ({mins}m {secs}s left)")
                    else:
                        print(f"  {d} (indefinite)")

            active_sessions = stats.get(
                "pause_control_sessions", stats.get("active_sessions")
            )
            if isinstance(active_sessions, list):
                if active_sessions:
                    print(
                        f"Active hook sessions with stable IDs: {len(active_sessions)}"
                    )
                    for session in active_sessions:
                        pause_status = ""
                        if session.get("paused"):
                            remaining = session.get("pause_remaining_seconds", 0)
                            pause_status = (
                                f" (paused {int(remaining // 60)}m "
                                f"{int(remaining % 60)}s left)"
                                if remaining > 0
                                else (
                                    " (paused until resume, SessionEnd, 30 minutes "
                                    "without hook activity, or daemon restart)"
                                )
                            )
                        print(
                            f"  {session.get('session_key')} — "
                            f"{session.get('agent')} — "
                            f"{session.get('project_dir') or 'unknown directory'}"
                            f"{pause_status}"
                        )
                else:
                    print("Active hook sessions with stable IDs: none")
                    print(
                        "Session-scoped pause is unavailable until a recently active "
                        "stable session is observed."
                    )
            else:
                print(
                    "Session-scoped pause is unavailable: this daemon does not "
                    "report stable hook session identities."
                )
            print(
                "Session pause applies only to listed stable-ID sessions; global "
                "or directory-wide pause also covers callers without stable IDs."
            )

            print(f"Active contexts: {stats.get('active_contexts', 0)}")
            print(f"Cached patterns: {stats.get('cached_patterns', 0)}")
        else:
            print("ai-guardian daemon: running (could not fetch stats)")
        return 0

    elif cmd == "restart":
        from ai_guardian.daemon.client import (
            is_daemon_running,
            send_shutdown,
            _read_pid_from_file,
            wait_for_process_death,
        )

        if is_daemon_running():
            old_pid = _read_pid_from_file()
            send_shutdown(timeout=_get_client_timeout())
            if old_pid and not wait_for_process_death(old_pid, timeout=5.0):
                print(
                    f"Warning: old daemon (PID {old_pid}) did not exit within 5s",
                    file=sys.stderr,
                )

        args.daemon_command = "start"
        args.background = True
        if not hasattr(args, "idle_timeout"):
            args.idle_timeout = None
        if not hasattr(args, "no_tray"):
            args.no_tray = False
        return _handle_daemon_command(args)

    elif cmd == "reload":
        from ai_guardian.daemon.client import is_daemon_running, send_reload_config

        if not is_daemon_running():
            print("ai-guardian daemon is not running", file=sys.stderr)
            return 1

        if send_reload_config(timeout=_get_client_timeout()):
            print("ai-guardian daemon: config reloaded")
            return 0
        else:
            print("Failed to reload daemon config", file=sys.stderr)
            return 1

    elif cmd == "pause":
        from ai_guardian.daemon.client import is_daemon_running, send_pause_dir

        if not is_daemon_running():
            print("ai-guardian daemon is not running", file=sys.stderr)
            return 1

        directory = getattr(args, "dir", None)
        session_key = getattr(args, "session", None)
        if not isinstance(session_key, str) or not session_key:
            session_key = None
        minutes = getattr(args, "minutes", 0)

        if directory:
            directory = os.path.realpath(directory)
            result = send_pause_dir(directory, minutes, timeout=_get_client_timeout())
            if result and result.get("status") == "dir_paused":
                dur = f" for {minutes} minutes" if minutes > 0 else " indefinitely"
                print(
                    f"ai-guardian daemon: scanning paused{dur} for all sessions "
                    f"in {directory}"
                )
                return 0
            else:
                print("Failed to pause directory scanning", file=sys.stderr)
                return 1
        elif session_key:
            from ai_guardian.daemon.client import send_pause_session

            result = send_pause_session(
                session_key, minutes, timeout=_get_client_timeout()
            )
            if result and result.get("status") == "session_paused":
                dur = (
                    f" for {minutes} minutes"
                    if minutes > 0
                    else " until resume or session end"
                )
                print(
                    f"ai-guardian daemon: scanning paused{dur} for hook session "
                    f"{session_key}"
                )
                return 0
            print(
                "Could not pause that session. Session-scoped pause requires a "
                "currently active session with a stable identity; use --dir to "
                "pause all sessions in a directory.",
                file=sys.stderr,
            )
            return 1
        else:
            # Global pause via existing socket protocol
            from ai_guardian.daemon.protocol import encode_message, PROTOCOL_VERSION
            from ai_guardian.daemon.client import _connect
            from ai_guardian.daemon.protocol import decode_message

            try:
                sock = _connect(timeout=_get_client_timeout())
                if sock is None:
                    print("Failed to connect to daemon", file=sys.stderr)
                    return 1
                msg = {
                    "version": PROTOCOL_VERSION,
                    "type": "pause",
                    "data": {"minutes": minutes},
                }
                sock.sendall(encode_message(msg))
                response = decode_message(sock, timeout=_get_client_timeout())
                sock.close()
                if response.get("type") == "response":
                    dur = f" for {minutes} minutes" if minutes > 0 else " indefinitely"
                    print(f"ai-guardian daemon: scanning paused{dur}")
                    return 0
            except Exception:
                pass  # intentionally silent — best-effort operation
            print("Failed to pause daemon", file=sys.stderr)
            return 1

    elif cmd == "resume":
        from ai_guardian.daemon.client import is_daemon_running, send_resume_dir

        if not is_daemon_running():
            print("ai-guardian daemon is not running", file=sys.stderr)
            return 1

        directory = getattr(args, "dir", None)
        session_key = getattr(args, "session", None)
        if not isinstance(session_key, str) or not session_key:
            session_key = None

        if directory:
            directory = os.path.realpath(directory)
            result = send_resume_dir(directory, timeout=_get_client_timeout())
            if result and result.get("status") == "dir_resumed":
                print(
                    "ai-guardian daemon: scanning resumed for all sessions "
                    f"in {directory}"
                )
                return 0
            else:
                print("Failed to resume directory scanning", file=sys.stderr)
                return 1
        elif session_key:
            from ai_guardian.daemon.client import send_resume_session

            result = send_resume_session(session_key, timeout=_get_client_timeout())
            if result and result.get("status") == "session_resumed":
                print(
                    "ai-guardian daemon: scanning resumed for hook session "
                    f"{session_key}"
                )
                return 0
            print(
                "Could not resume that session. Session-scoped resume requires a "
                "currently active session with a stable identity.",
                file=sys.stderr,
            )
            return 1
        else:
            # Global resume via existing socket protocol
            from ai_guardian.daemon.protocol import encode_message, PROTOCOL_VERSION
            from ai_guardian.daemon.client import _connect
            from ai_guardian.daemon.protocol import decode_message

            try:
                sock = _connect(timeout=_get_client_timeout())
                if sock is None:
                    print("Failed to connect to daemon", file=sys.stderr)
                    return 1
                msg = {"version": PROTOCOL_VERSION, "type": "resume"}
                sock.sendall(encode_message(msg))
                response = decode_message(sock, timeout=_get_client_timeout())
                sock.close()
                if response.get("type") == "response":
                    print("ai-guardian daemon: scanning resumed")
                    return 0
            except Exception:
                pass  # intentionally silent — best-effort operation
            print("Failed to resume daemon", file=sys.stderr)
            return 1

    elif cmd == "reset":
        import signal
        import time

        from ai_guardian.daemon import (
            get_pid_path,
            get_socket_path,
            get_state_dir,
            is_pid_alive,
        )

        state_dir = get_state_dir()
        pid_path = get_pid_path()
        sock_path = get_socket_path()
        lock_path = str(pid_path) + ".lock"
        marker_path = state_dir / "daemon.stop-requested"
        pause_path = state_dir / "daemon.paused"

        actions = []

        # Kill daemon process if running
        pid = None
        pid_is_alive = False
        if pid_path.exists():
            try:
                pid_info = json.loads(pid_path.read_text())
                candidate = pid_info.get("pid", 0)
                if isinstance(candidate, int) and not isinstance(candidate, bool):
                    pid = candidate
            except (
                json.JSONDecodeError,
                OSError,
                TypeError,
                ValueError,
                AttributeError,
            ):
                pid = None

        if pid:
            pid_is_alive = is_pid_alive(pid)

        # A running daemon can retain the startup lock even when its PID file
        # is missing or was interrupted during an atomic replacement. Use that
        # record as recovery metadata, but only when it names a live process.
        if not pid:
            try:
                lock_candidate = int(Path(lock_path).read_text().strip())
            except (OSError, ValueError):
                lock_candidate = 0
            if lock_candidate and is_pid_alive(lock_candidate):
                pid = lock_candidate
                pid_is_alive = True

        if pid and pid_is_alive:
            try:
                os.kill(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError, OSError):
                pass  # intentionally silent — process may have exited

            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                pid_is_alive = is_pid_alive(pid)
                if not pid_is_alive:
                    break
                time.sleep(0.2)

            if pid_is_alive:
                try:
                    if sys.platform == "win32":
                        os.kill(pid, signal.SIGTERM)
                    else:
                        os.kill(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError, OSError):
                    pass  # intentionally silent — process may have exited
                time.sleep(0.5)
                actions.append(
                    f"Stopping daemon process (pid {pid})... killed (SIGKILL)"
                )
            else:
                actions.append(f"Stopping daemon process (pid {pid})... stopped")

        # Clean up state files
        for path, label in [
            (pid_path, "daemon.pid"),
            (lock_path, "daemon.pid.lock"),
            (sock_path, "daemon.sock"),
            (marker_path, "daemon.stop-requested"),
            (pause_path, "daemon.paused"),
        ]:
            p = Path(path) if isinstance(path, str) else path
            if p.exists():
                try:
                    p.unlink()
                    actions.append(f"Removed {label}")
                except OSError:
                    pass  # intentionally silent — cleanup best-effort

        if not actions:
            print("No daemon state to reset")
        else:
            for a in actions:
                print(a)
            print(
                "Daemon reset complete. Start again with: ai-guardian daemon start -b"
            )
        return 0

    else:
        print(
            "Usage: ai-guardian daemon {start|stop|status|restart|reload|pause|resume|reset}"
        )
        return 1


def _handle_tray_command(args):
    """Handle the standalone tray subcommand (Issue #527)."""
    if getattr(args, "uninstall", False):
        return _handle_tray_uninstall()
    if getattr(args, "install", False):
        return _handle_tray_install(getattr(args, "autostart", False))

    tray_command = getattr(args, "tray_command", None)

    if tray_command == "stop":
        return _handle_tray_stop()

    if tray_command == "restart":
        _handle_tray_stop()
        args.tray_command = "start"
        if not getattr(args, "background", False):
            args.background = True
        return _handle_tray_start(args)

    if tray_command is None or tray_command == "start":
        return _handle_tray_start(args)

    print("Usage: ai-guardian tray {start|stop|restart}")
    return 1


def _handle_tray_install(autostart=False):
    """Create a desktop shortcut and optionally enable autostart."""
    from ai_guardian.daemon.desktop import get_desktop_integration

    desktop = get_desktop_integration()

    if desktop.shortcut_exists():
        print("Desktop shortcut already exists.")
    else:
        if desktop.install_shortcut():
            print("Created AI Guardian shortcut in Applications menu.")
        else:
            print("Failed to create desktop shortcut.", file=sys.stderr)
            return 1

    if autostart:
        if desktop.autostart_exists():
            print("Autostart already configured.")
        else:
            if desktop.install_autostart():
                print("Configured to start on login.")
            else:
                print("Failed to configure autostart.", file=sys.stderr)
                return 1
    return 0


def _handle_tray_uninstall():
    """Remove desktop shortcut and autostart configuration."""
    from ai_guardian.daemon.desktop import get_desktop_integration

    desktop = get_desktop_integration()

    removed_shortcut = desktop.uninstall_shortcut()
    removed_autostart = desktop.uninstall_autostart()

    if removed_shortcut:
        print("Removed desktop shortcut.")
    if removed_autostart:
        print("Removed autostart configuration.")
    if not removed_shortcut and not removed_autostart:
        print("No desktop shortcut or autostart found.")
    return 0


def _handle_tray_stop():
    """Stop the running standalone tray.

    Waits for the process to exit after sending SIGTERM so that a
    subsequent ``tray start`` does not race against a dying process.
    """
    from ai_guardian.tray.app import _get_tray_lock_path
    from ai_guardian.daemon import is_pid_alive

    lock_path = _get_tray_lock_path()
    if not lock_path.exists():
        print("ai-guardian tray is not running")
        return 1

    import os
    import signal
    import time

    try:
        pid = int(lock_path.read_text().strip())
        os.kill(pid, signal.SIGTERM)

        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if not is_pid_alive(pid):
                break
            time.sleep(0.1)
        else:
            try:
                force = getattr(signal, "SIGKILL", signal.SIGTERM)
                os.kill(pid, force)
            except ProcessLookupError:
                pass  # intentionally silent — process may have exited

        _stop_tray_web_console(signal, time)

        lock_path.unlink(missing_ok=True)
        print(f"ai-guardian tray stopped (pid {pid})")
        return 0
    except ProcessLookupError:
        print("ai-guardian tray is not running (stale lock file removed)")
        lock_path.unlink(missing_ok=True)
        return 1
    except (ValueError, OSError) as e:
        print(f"Failed to stop tray: {e}", file=sys.stderr)
        return 1


def _stop_tray_web_console(signal, time):
    """Stop the console owned by the tray being shut down, if any."""
    from ai_guardian.daemon import is_pid_alive
    from ai_guardian.web.app import _get_tray_pid_file

    pid_file = _get_tray_pid_file()
    try:
        console_pid = int(pid_file.read_text().strip())
    except (OSError, ValueError):
        return
    if console_pid <= 0:
        return
    try:
        os.kill(console_pid, signal.SIGTERM)
    except ProcessLookupError:
        pid_file.unlink(missing_ok=True)
        return
    for _ in range(30):
        if not is_pid_alive(console_pid):
            pid_file.unlink(missing_ok=True)
            return
        time.sleep(0.1)
    try:
        os.kill(console_pid, getattr(signal, "SIGKILL", signal.SIGTERM))
    except ProcessLookupError:
        pass  # intentionally silent — process exited during shutdown
    pid_file.unlink(missing_ok=True)


def _handle_tray_start(args):
    """Start the standalone multi-daemon tray client."""
    import subprocess

    wait_for_tray_lock_release = getattr(args, "wait_for_tray_lock_release", None)
    if isinstance(wait_for_tray_lock_release, int) and not isinstance(
        wait_for_tray_lock_release, bool
    ):
        if wait_for_tray_lock_release > 0:
            _wait_for_tray_lock_release(wait_for_tray_lock_release)

    from ai_guardian.daemon.path_env import ensure_scanner_path

    ensure_scanner_path()

    if getattr(args, "background", False):
        from ai_guardian.daemon import get_executable_command

        cmd = get_executable_command() + ["tray", "start"]
        if getattr(args, "no_discover", False):
            cmd.append("--no-discover")
        try:
            subprocess.Popen(
                cmd,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            print("ai-guardian tray started in background")
            return 0
        except OSError as e:
            print(f"Failed to start tray in background: {e}", file=sys.stderr)
            return 1

    from ai_guardian.tray.app import DaemonTray, is_tray_available, _is_tray_running
    from ai_guardian.daemon.target_service import DaemonTargetService

    if not is_tray_available():
        import platform

        msg = "System tray not available."
        if platform.system() == "Linux":
            try:
                import gi  # noqa: F401
            except ImportError:
                msg += (
                    "\nGObject Introspection (gi) is not available in this Python environment."
                    "\nThis is common with 'uv tool install' which creates an isolated env."
                    "\nFix: reinstall with --venv: curl -fsSL .../install.sh | bash -s -- --venv"
                )
        msg += "\nRun 'ai-guardian doctor' for details."
        print(msg, file=sys.stderr)
        return 1

    try:
        if sys.stdin.isatty():
            from ai_guardian.daemon.desktop import get_desktop_integration

            desktop = get_desktop_integration()
            if not desktop.shortcut_exists():
                answer = (
                    input("No desktop shortcut found. Create one? [Y/n] ")
                    .strip()
                    .lower()
                )
                if answer in ("", "y", "yes"):
                    if desktop.install_shortcut():
                        print("Created AI Guardian shortcut in Applications menu.")
                        answer = input("Start on login? [y/N] ").strip().lower()
                        if answer in ("y", "yes"):
                            if desktop.install_autostart():
                                print("Configured to start on login.")
    except Exception:
        pass  # intentionally silent — best-effort operation

    config = {}
    try:
        cfg, _err = _load_config_file()
        if cfg:
            config = cfg
    except Exception:
        pass  # intentionally silent — best-effort operation

    no_discover = getattr(args, "no_discover", False)

    if no_discover:
        disc_config = dict(config)
        disc_config.setdefault("daemon", {}).setdefault("tray", {})
        disc_config["daemon"]["tray"]["discover_containers"] = False
        disc_config["daemon"]["tray"]["discover_kubernetes"] = False
    else:
        disc_config = config

    target_service = DaemonTargetService(config=disc_config)
    discovery = target_service.discovery
    multi_client = target_service

    from ai_guardian.daemon.client import send_status_request

    get_stats = lambda: send_status_request() or {}

    from ai_guardian.daemon.discovery import DaemonTarget

    _local_target = DaemonTarget("local", "local")

    def _pause_callback(mins):
        if mins > 0:
            multi_client.send_pause(_local_target, mins)
        else:
            multi_client.send_resume(_local_target)

    tray = DaemonTray(
        get_stats_callback=get_stats,
        stop_callback=lambda: None,
        pause_callback=_pause_callback,
        discovery=discovery,
        multi_client=multi_client,
        standalone=True,
    )

    existing_pid = _is_tray_running()
    if existing_pid:
        print(f"Tray is already running (pid {existing_pid})")
        return 0

    print("ai-guardian tray started (multi-daemon mode)")
    tray.run_blocking()
    return 0


def _wait_for_tray_lock_release(pid):
    """Wait until the previous tray releases its single-instance lock."""
    import time

    from ai_guardian.daemon import is_pid_active
    from ai_guardian.tray.app import _get_tray_lock_path

    lock_path = _get_tray_lock_path()
    while True:
        try:
            lock_pid = int(lock_path.read_text().strip())
        except (FileNotFoundError, ValueError):
            return
        if lock_pid != pid or not is_pid_active(pid):
            return
        time.sleep(0.1)


def _handle_prompt(args):
    """Handle the unified prompt subcommand (Issue #1143).

    Dispatches to params mode (tray plugin parameter form) or ask mode
    (violation decision dialog) based on --mode flag.
    """
    if args.mode == "params":
        return _handle_prompt_params(args)
    return _handle_prompt_ask(args)


def _handle_prompt_params(args):
    """Handle prompt --mode params: collect params and output resolved command."""
    import json
    import logging as log_mod
    import os
    import tempfile

    prompt_logger = log_mod.getLogger("ai_guardian.prompt")

    if not args.params:
        prompt_logger.error("--params is required for mode=params")
        return 1
    if not args.template:
        prompt_logger.error("--template is required for mode=params")
        return 1

    try:
        params = json.loads(args.params)
    except json.JSONDecodeError as e:
        prompt_logger.error("Invalid params JSON: %s", e)
        return 1

    if not isinstance(params, list):
        prompt_logger.error("--params must be a JSON array")
        return 1

    try:
        from ai_guardian.ui.tray_prompt import TrayPromptApp
    except ImportError as e:
        prompt_logger.error("UI dependencies not available: %s", e)
        return 1

    extra_vars = {}
    raw_extra = getattr(args, "extra_vars", None)
    if raw_extra and isinstance(raw_extra, str):
        try:
            extra_vars = json.loads(raw_extra)
            if not isinstance(extra_vars, dict):
                extra_vars = {}
        except (json.JSONDecodeError, TypeError):
            extra_vars = {}

    screen_bounds = None
    raw_screen_bounds = getattr(args, "screen_bounds", None)
    if isinstance(raw_screen_bounds, str) and raw_screen_bounds:
        try:
            from ai_guardian.ui.monitor import restore_context

            screen_bounds = restore_context(json.loads(raw_screen_bounds))
        except (TypeError, ValueError, json.JSONDecodeError):
            prompt_logger.warning("Ignoring invalid --screen-bounds value")

    app = TrayPromptApp(
        params=params,
        command_template=args.template,
        command_type=getattr(args, "type", "terminal"),
        extra_vars=extra_vars,
        title=getattr(args, "title", None),
        screen_bounds=screen_bounds,
    )

    result = app.run()

    output_file = getattr(args, "output_file", None)

    if result is None:
        if output_file:
            tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(output_file))
            os.close(tmp_fd)
            os.replace(tmp_path, output_file)
        return 0

    if output_file:
        tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(output_file))
        os.write(tmp_fd, result.encode("utf-8"))
        os.close(tmp_fd)
        os.replace(tmp_path, output_file)
    else:
        print(result)

    return 0


def _handle_prompt_ask(args):
    """Handle prompt --mode ask: show ask dialog and write result to file."""
    import json
    import logging as log_mod
    import os
    import tempfile

    prompt_logger = log_mod.getLogger("ai_guardian.prompt")

    if not args.violation:
        prompt_logger.error("--violation is required for mode=ask")
        return 1

    try:
        violation_data = json.loads(args.violation)
    except json.JSONDecodeError as e:
        prompt_logger.error("Invalid violation JSON: %s", e)
        return 1

    try:
        from ai_guardian.ui.ask_dialog import (
            AskViolationInfo,
            _TkinterAskDialog,
            _NiceGuiAskDialog,
            _map_fallback_to_decision,
            AskResult,
        )
        from ai_guardian.ui.modal import run_modal
    except ImportError as e:
        prompt_logger.error("UI dependencies not available: %s", e)
        return 1

    violation = AskViolationInfo(
        violation_type=violation_data.get("violation_type", ""),
        summary=violation_data.get("summary", ""),
        matched_text=violation_data.get("matched_text", ""),
        config_section=violation_data.get("config_section", ""),
        error_message=violation_data.get("error_message", ""),
        matched_pattern=violation_data.get("matched_pattern", ""),
        file_path=violation_data.get("file_path"),
        line_number=violation_data.get("line_number"),
        start_column=violation_data.get("start_column"),
        project_path=violation_data.get("project_path"),
        session_id=violation_data.get("session_id"),
        tool_name=violation_data.get("tool_name"),
        hook_event=violation_data.get("hook_event"),
        finding_index=violation_data.get("finding_index"),
        total_findings=violation_data.get("total_findings"),
    )

    if violation.project_path:
        from ai_guardian.config.utils import (
            set_project_dir_override,
            clear_project_dir_override,
        )

        set_project_dir_override(violation.project_path)

    try:
        fallback = getattr(args, "fallback", "block")
        timeout = int(getattr(args, "timeout", 300))

        result = run_modal(
            "form",
            {
                "tkinter": lambda: _TkinterAskDialog(violation, timeout).run(),
                "nicegui": lambda: _NiceGuiAskDialog(violation, timeout).run(),
            },
            fallback=None,
        )

        if result is None:
            decision = _map_fallback_to_decision(fallback)
            result = AskResult(decision=decision)

        output = json.dumps(
            {
                "decision": result.decision.value,
                "allowlist_pattern": result.allowlist_pattern,
                "config_saved": getattr(result, "config_saved", False),
                "config_path": getattr(result, "config_path", None),
                "config_scope": getattr(result, "config_scope", None),
                "source_annotation_saved": getattr(
                    result, "source_annotation_saved", False
                ),
                "ignore_path": getattr(result, "ignore_path", None),
                "ignore_scanner_types": getattr(result, "ignore_scanner_types", None),
            }
        )

        output_file = getattr(args, "output_file", None)
        if output_file:
            tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(output_file))
            os.write(tmp_fd, output.encode("utf-8"))
            os.close(tmp_fd)
            os.replace(tmp_path, output_file)
        else:
            print(output)

        return 0
    finally:
        if violation.project_path:
            clear_project_dir_override()


def _handle_tray_target_select(args):
    """Handle the tray-target-select subcommand: pick daemon targets."""
    import json
    import logging as log_mod
    import os
    import tempfile

    sel_logger = log_mod.getLogger("ai_guardian.tray_target_select")

    try:
        targets = json.loads(args.targets)
    except json.JSONDecodeError as e:
        sel_logger.error("Invalid targets JSON: %s", e)
        return 1

    if not isinstance(targets, list):
        sel_logger.error("--targets must be a JSON array")
        return 1

    try:
        from ai_guardian.ui.tray_target_selector import TrayTargetSelectorApp
    except ImportError as e:
        sel_logger.error("UI dependencies not available: %s", e)
        return 1

    from ai_guardian.ui.monitor import restore_context

    try:
        screen_bounds = restore_context(
            json.loads(getattr(args, "screen_bounds", None) or "null")
        )
    except (TypeError, ValueError):
        screen_bounds = None
    options = {"screen_bounds": screen_bounds} if screen_bounds is not None else {}
    app = TrayTargetSelectorApp(targets=targets, **options)
    result = app.run()

    output_file = getattr(args, "output_file", None)

    if result is None:
        if output_file:
            tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(output_file))
            os.close(tmp_fd)
            os.replace(tmp_path, output_file)
        return 0

    if output_file:
        tmp_fd, tmp_path = tempfile.mkstemp(dir=os.path.dirname(output_file))
        os.write(tmp_fd, result.encode("utf-8"))
        os.close(tmp_fd)
        os.replace(tmp_path, output_file)
    else:
        print(result)

    return 0
