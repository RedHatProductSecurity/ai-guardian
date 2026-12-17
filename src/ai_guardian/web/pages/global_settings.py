"""Global Settings page — all security features with toggles and actions."""

import re
from datetime import datetime, timedelta, timezone

from nicegui import run, ui

from ai_guardian.web.components.header import create_header, create_sidebar
from ai_guardian.web.components.help_panel import add_help_button, field_help_icon
from ai_guardian.web.config_helpers import (
    load_web_config,
    load_web_config_global,
    save_web_config,
    save_web_config_value,
    get_web_config_provenance,
    get_web_config_scope_label,
)
from ai_guardian.agent_config_protection import is_agent_config_protection_enabled
from ai_guardian.constants import (
    NOTIFICATION_SEVERITY_LEVELS,
    normalize_notification_minimum_severity,
)
from ai_guardian.self_protection import is_host_agent_cli_protection_enabled
from ai_guardian.violations.notifications import get_minimum_notification_severity

DEVELOPER_SESSION_NON_BLOCKING_HELP = (
    "WARNING: This dangerous option reduces AI Guardian protection for "
    "successful block-action findings in files inside the current project. It "
    "never relaxes user prompts, tool inputs without an in-project file, or "
    "scanner errors; prompt protection remains blocking. This only takes effect "
    "when Developer Session CLI Access is also enabled; it does not enable that "
    "setting. Scanning and violation logging continue. Sensitive project-file "
    "content is relaxed only when the host safely replaces it with verified "
    "sanitized content; otherwise it remains blocked. Scanner errors follow "
    "on_scan_error, including fail-closed behavior when set to block. These "
    "settings do not disable other protections, so other hooks may still block "
    "an operation. For legitimate development work, review the violation and "
    "follow your organization's approved exception process. Restart the "
    "daemon/session after changing this setting."
)

FEATURE_GROUPS = [
    (
        "Scanning",
        [
            (
                "secret_scanning",
                "Secret Scanning",
                "Scan for API keys, tokens, credentials",
            ),
            (
                "command_credential_scanning",
                "Command Credential Scanning",
                "Block inline credentials in supported HTTP command arguments",
            ),
            (
                "http_request_credential_scanning",
                "HTTP Request Credential Scanning",
                "Block hard-coded credentials in supported HTTP request source code",
            ),
            ("scan_pii", "PII Detection", "GDPR/CCPA compliance scanning"),
            (
                "image_scanning",
                "Image Scanning",
                "OCR-based scanning for secrets and PII in images",
            ),
            (
                "transcript_scanning",
                "Transcript Scanning",
                "Scan conversation for secrets/PII from ! commands",
            ),
        ],
    ),
    (
        "Threat Detection",
        [
            (
                "prompt_injection",
                "Prompt Injection",
                "Detect and block prompt injection attacks",
            ),
            (
                "ssrf_protection",
                "SSRF Protection",
                "Block requests to private networks and metadata",
            ),
            (
                "config_file_scanning",
                "Config File Scanner",
                "Detect credential exfiltration in config files",
            ),
            (
                "context_poisoning",
                "Context Poisoning",
                "Detect context poisoning attempts",
            ),
            (
                "supply_chain",
                "Supply Chain",
                "Detect malicious patterns in agent config files",
            ),
            (
                "code_scanning",
                "Code Security",
                "Python code security scanning",
            ),
            (
                "scan_offensive",
                "Offensive Language",
                "Detect profanity, slurs, and non-inclusive terminology",
            ),
            (
                "canary_detection",
                "Canary Detection",
                "Detect user-registered tripwire values to catch data exfiltration",
            ),
            (
                "topic_blocking",
                "Topic Blocking",
                "Block or warn on organization-defined sensitive topics",
            ),
            (
                "exfil_detection",
                "Exfil Detection",
                "Detect bash commands that steal credentials via curl, base64, key files, and cloud metadata",
            ),
        ],
    ),
    (
        "Response Protection",
        [
            (
                "secret_redaction",
                "Secret Redaction",
                "Redact secrets from tool outputs",
            ),
            (
                "annotations",
                "Annotations",
                "Inline suppression for file-content scanner findings",
            ),
        ],
    ),
    (
        "Access Control",
        [
            ("permissions", "Permissions", "Tool permission enforcement"),
            (
                "security_instructions",
                "Security Instructions",
                "Inject security rules into AI context",
            ),
        ],
    ),
    (
        "Monitoring",
        [
            (
                "violation_logging",
                "Violation Logging",
                "Log blocked operations for audit",
            ),
            (
                "audit_logging",
                "Compliance Audit Logging",
                "Record sanitized final hook decisions",
            ),
            (
                "latency_tracking",
                "Latency Tracking",
                "Record per-hook timing to latency.jsonl",
            ),
        ],
    ),
]

FEATURE_ACTIONS = {
    "command_credential_scanning": {
        "block": "Block",
        "ask": "Ask (block if approval is unavailable)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "http_request_credential_scanning": {
        "block": "Block",
        "ask": "Ask (block if approval is unavailable)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "prompt_injection": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "ssrf_protection": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "config_file_scanning": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "scan_pii": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "redact": "Redact",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "secret_redaction": {"warn": "Warn", "log-only": "Log Only"},
    "image_scanning": {"block": "Block", "warn": "Warn", "log-only": "Log Only"},
    "context_poisoning": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "supply_chain": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "code_scanning": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "scan_offensive": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log": "Log",
        "log-only": "Log Only",
    },
    "canary_detection": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "exfil_detection": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    },
    "topic_blocking": {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "warn": "Warn",
        "log": "Log",
    },
}

ACTION_DEFAULTS = {
    "command_credential_scanning": "block",
    "http_request_credential_scanning": "block",
    "prompt_injection": "block",
    "ssrf_protection": "block",
    "config_file_scanning": "block",
    "scan_pii": "block",
    "secret_redaction": "warn",
    "image_scanning": "block",
    "context_poisoning": "warn",
    "supply_chain": "block",
    "code_scanning": "warn",
    "scan_offensive": "log",
    "canary_detection": "block",
    "exfil_detection": "block",
    "topic_blocking": "block",
}

DURATION_RE = re.compile(r"^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?$", re.IGNORECASE)

_NOTIFICATION_SEVERITY_LABELS = {
    "critical": "Critical — critical events only",
    "high": "High — high and critical events",
    "warning": "Warning — warning, high, and critical events",
    "info": "Info — all notification severities",
}
NOTIFICATION_SEVERITY_OPTIONS = {
    severity: _NOTIFICATION_SEVERITY_LABELS[severity]
    for severity in NOTIFICATION_SEVERITY_LEVELS
}


def _parse_duration(text):
    text = text.strip()
    m = DURATION_RE.match(text)
    if not m:
        try:
            return timedelta(minutes=int(text))
        except ValueError:
            return None
    d, h, mi = int(m.group(1) or 0), int(m.group(2) or 0), int(m.group(3) or 0)
    if d == 0 and h == 0 and mi == 0:
        return None
    return timedelta(days=d, hours=h, minutes=mi)


def _get_enabled(config, section):
    if section == "permissions":
        return config.get("permissions", {}).get("enabled", True)
    if section == "security_instructions":
        si = config.get("security_instructions", {})
        if isinstance(si, dict):
            return si.get("inject_on_prompt", True)
        return True
    if section == "annotations":
        return config.get("annotations", {}).get("enabled", True)
    default_enabled = (
        False
        if section in ("latency_tracking", "audit_logging", "topic_blocking")
        else True
    )
    val = config.get(section, {})
    if isinstance(val, dict):
        enabled = val.get("enabled", default_enabled)
        if isinstance(enabled, dict):
            disabled_until = enabled.get("disabled_until")
            if disabled_until:
                try:
                    dt = datetime.fromisoformat(disabled_until.replace("Z", "+00:00"))
                    if datetime.now(timezone.utc) < dt:
                        return "temp_disabled", dt, enabled.get("reason", "")
                except (ValueError, TypeError):
                    pass  # intentionally silent — invalid value uses default
                return True, None, ""
            return enabled.get("value", default_enabled), None, ""
        return enabled, None, ""
    return default_enabled, None, ""


def _get_action(config, section):
    val = config.get(section, {})
    if isinstance(val, dict):
        return val.get("action", ACTION_DEFAULTS.get(section, "block"))
    return ACTION_DEFAULTS.get(section, "block")


def _get_developer_session_enabled(config):
    """Read the global-only developer-session setting for display."""
    section = config.get("developer_session", {})
    return isinstance(section, dict) and section.get("enabled") is True


def _set_developer_session_enabled(config, value):
    """Update developer-session access without changing other global settings."""
    section = config.get("developer_session", {})
    if not isinstance(section, dict):
        section = {}
    section["enabled"] = bool(value)
    config["developer_session"] = section
    return config


def _get_developer_session_non_blocking_findings_enabled(config):
    """Read the global-only non-blocking-findings option for display."""
    section = config.get("developer_session", {})
    return isinstance(section, dict) and section.get("non_blocking_findings") is True


def _set_developer_session_non_blocking_findings_enabled(config, value):
    """Update the independent non-blocking-findings opt-in."""
    section = config.get("developer_session", {})
    if not isinstance(section, dict):
        section = {}
    section["non_blocking_findings"] = bool(value)
    config["developer_session"] = section
    return config


def _get_agent_config_protection_enabled(config):
    """Read the global-only supported-agent protection setting."""
    return is_agent_config_protection_enabled(config)


def _set_agent_config_protection_enabled(config, value):
    """Update supported-agent protection without changing other settings."""
    section = config.get("agent_config_protection", {})
    if not isinstance(section, dict):
        section = {}
    section["enabled"] = bool(value)
    config["agent_config_protection"] = section
    return config


def _get_host_agent_cli_protection_enabled(config):
    """Read the global-only host CLI self-protection setting."""
    return is_host_agent_cli_protection_enabled(config)


def _set_host_agent_cli_protection_enabled(config, value):
    """Update host CLI self-protection without changing other settings."""
    section = config.get("self_protection", {})
    if not isinstance(section, dict):
        section = {}
    section["block_host_agent_cli"] = bool(value)
    config["self_protection"] = section
    return config


def _get_minimum_notification_severity(config):
    """Read the global notification threshold using the canonical taxonomy."""
    if not isinstance(config, dict):
        return normalize_notification_minimum_severity(None)
    notifications = config.get("violation_notifications", {})
    return get_minimum_notification_severity(notifications)


def _save_minimum_notification_severity(value):
    """Save only the global notification threshold without replacing config."""
    return save_web_config_value(
        "violation_notifications",
        "minimum_severity",
        normalize_notification_minimum_severity(value),
        scope="global",
    )


def _format_remaining(dt):
    remaining = dt - datetime.now(timezone.utc)
    total = max(0, int(remaining.total_seconds()))
    if total == 0:
        return "expired"
    d = total // 86400
    h = (total % 86400) // 3600
    m = (total % 3600) // 60
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    return " ".join(parts) if parts else "<1m"


def _set_feature_enabled(section, value):
    config = load_web_config()
    if section == "permissions":
        if "permissions" not in config:
            config["permissions"] = {}
        config["permissions"]["enabled"] = value
    elif section == "security_instructions":
        if "security_instructions" not in config:
            config["security_instructions"] = {}
        config["security_instructions"]["inject_on_prompt"] = value
    else:
        sect = config.get(section, {})
        if not isinstance(sect, dict):
            sect = {}
        sect["enabled"] = value
        config[section] = sect
    save_web_config(config)


def _set_feature_action(section, action_value):
    config = load_web_config()
    sect = config.get(section, {})
    if not isinstance(sect, dict):
        sect = {}
    sect["action"] = action_value
    config[section] = sect
    save_web_config(config)


def _set_rest_tls_config(config, tls_config):
    """Validate form structure without reading paths on the Console host.

    The selected daemon validates its own certificate files at restart.
    """
    from ai_guardian.daemon.rest_transport import DaemonConnectionError, TLSOptions

    tls_config = dict(tls_config)
    for key in ("cert_file", "key_file"):
        if isinstance(tls_config.get(key), str):
            tls_config[key] = tls_config[key].strip()

    client_config = tls_config.get("client", {})
    if isinstance(client_config, dict):
        client_config = dict(client_config)
        for key in ("ca_file", "server_name", "certificate_sha256"):
            if isinstance(client_config.get(key), str):
                client_config[key] = client_config[key].strip()
        tls_config["client"] = client_config

    if not isinstance(tls_config.get("enabled"), bool) or not all(
        isinstance(tls_config.get(key), str) for key in ("cert_file", "key_file")
    ):
        raise DaemonConnectionError(
            "Check the HTTPS certificate and private-key paths."
        )
    if tls_config["enabled"] and not all(
        tls_config[key].strip() for key in ("cert_file", "key_file")
    ):
        raise DaemonConnectionError("HTTPS requires certificate and private-key paths.")
    if tls_config["enabled"] and (
        not isinstance(client_config, dict)
        or not isinstance(client_config.get("server_name"), str)
        or not client_config["server_name"].strip()
    ):
        raise DaemonConnectionError(
            "HTTPS requires an expected server SAN identity (SNI)."
        )
    TLSOptions.from_config(client_config)
    config.setdefault("daemon", {})["rest_tls"] = tls_config
    return config


HTTPS_SAVE_ERROR = (
    "HTTPS settings could not be saved. Check that the selected daemon is reachable "
    "and its configuration is writable. For SSH targets, unlock the required key "
    "in your SSH agent and reconnect before saving."
)


def _save_rest_tls_config(tls_config):
    """Validate and update only daemon.rest_tls, preserving all other settings."""
    config = _set_rest_tls_config({}, tls_config)
    return save_web_config_value(
        "daemon",
        "rest_tls",
        config["daemon"]["rest_tls"],
        scope="global",
    )


def _create_rest_tls_settings(global_config, *, editable):
    tls = global_config.get("daemon", {}).get("rest_tls", {})
    client = tls.get("client", {})
    with ui.card().classes("w-full"):
        ui.label("Daemon REST HTTPS").classes("text-lg font-bold")
        ui.label(
            "Certificate and listener changes require a daemon restart. Reload does not change the live listener. "
            "HTTPS does not change the bind address or replace daemon-token authentication."
        ).classes("text-xs text-grey-6")
        enabled = ui.switch("Enable native HTTPS", value=tls.get("enabled", False))
        cert = ui.input(
            "Certificate chain PEM path on daemon host (required when enabled)",
            value=tls.get("cert_file", ""),
        ).classes("w-full")
        key = ui.input(
            "Private-key PEM path on daemon host (required when enabled)",
            value=tls.get("key_file", ""),
        ).classes("w-full")
        ui.label(
            "Local REST client trust: provision an independently verified CA/certificate first. "
            "Never paste private keys or tokens here. Remote manual targets have separate TLS trust in tray-targets.json."
        ).classes("text-xs text-grey-6")
        ca = ui.input(
            "Trusted CA PEM path (empty: system trust)", value=client.get("ca_file", "")
        ).classes("w-full")
        name = ui.input(
            "Expected server SAN identity / SNI (required when enabled)",
            value=client.get("server_name", ""),
        ).classes("w-full")
        pin = ui.input(
            "Optional independently verified SHA-256 leaf pin",
            value=client.get("certificate_sha256", ""),
        ).classes("w-full")

        async def save_tls():
            from ai_guardian.daemon.rest_transport import DaemonConnectionError

            if not editable:
                return
            try:
                saved = await run.io_bound(
                    _save_rest_tls_config,
                    {
                        "enabled": enabled.value,
                        "cert_file": cert.value,
                        "key_file": key.value,
                        "client": {
                            "ca_file": ca.value,
                            "server_name": name.value,
                            "certificate_sha256": pin.value,
                        },
                    },
                )
            except DaemonConnectionError as exc:
                ui.notify(str(exc), type="negative")
                return
            if saved:
                ui.notify(
                    "HTTPS settings saved; restart the daemon to apply listener and certificate changes.",
                    type="positive",
                )
            else:
                ui.notify(HTTPS_SAVE_ERROR, type="negative")

        save = ui.button("Save HTTPS settings", on_click=save_tls)
        if not editable:
            for control in (enabled, cert, key, ca, name, pin, save):
                control.disable()
            ui.label("HTTPS settings are global-only; select Global scope to edit.")


def _create_notification_severity_settings(global_config, *, editable):
    """Render the global minimum severity control for notification delivery."""
    with ui.card().classes("w-full"):
        with ui.row().classes("items-center gap-1"):
            ui.label("Minimum Notification Severity").classes("text-lg font-bold")
            field_help_icon("violation_notifications.minimum_severity")
        ui.label(
            "Filter both desktop and email violation alerts globally. This changes "
            "future delivery only; violation history and per-type channel preferences "
            "are unchanged."
        ).classes("text-xs text-grey-6")
        ui.markdown(
            "- **Critical**: critical events only.\n"
            "- **High**: high and critical events.\n"
            "- **Warning**: warning, high, and critical events.\n"
            "- **Info**: all notification severities.\n\n"
            "`warning` is the severity label; `warn` is an action. `none` records "
            "are not notification alerts."
        ).classes("text-xs text-grey-6")
        minimum_select = ui.select(
            options=NOTIFICATION_SEVERITY_OPTIONS,
            value=_get_minimum_notification_severity(global_config),
            label="Minimum notification severity",
        ).classes("w-80")
        if not editable:
            minimum_select.disable()
            ui.badge("Global only", color="blue").props("dense")

        async def save_minimum(e):
            if not editable:
                return
            saved = await run.io_bound(_save_minimum_notification_severity, e.value)
            if not saved:
                ui.notify(
                    "Save failed: configuration is read-only or unavailable",
                    type="negative",
                )
                return
            ui.notify("Minimum notification severity saved", type="positive")

        minimum_select.on_value_change(save_minimum)


def create_global_settings_page(service, daemon_name: str):
    sidebar = create_sidebar(daemon_name, current=f"/{daemon_name}/settings")
    create_header(daemon_name, drawer=sidebar)

    with ui.column().classes("flex-grow p-6 gap-4"):
        with ui.row().classes("items-center gap-2"):
            ui.label("Global Settings").classes("text-2xl font-bold")
            add_help_button("global_settings")

        content = ui.column().classes("w-full gap-4")

        async def refresh():
            content.clear()
            config = await run.io_bound(load_web_config)
            global_config = await run.io_bound(load_web_config_global)

            provenance = await run.io_bound(get_web_config_provenance)
            scope_label = get_web_config_scope_label()

            with content:
                with ui.row().classes("items-center gap-2"):
                    from ai_guardian.web.config_helpers import (
                        _get_current_target,
                        _is_remote_target,
                    )

                    _target = _get_current_target()
                    if _is_remote_target(_target):
                        path_label = f"Config: (remote: {_target.name})"
                    else:
                        from ai_guardian.config.utils import get_config_dir

                        path_label = f"Config: {get_config_dir() / 'ai-guardian.json'}"
                    ui.label(path_label).classes("text-xs text-grey-6")
                    ui.badge(
                        scope_label,
                        color="green" if scope_label == "Global" else "blue",
                    ).classes("text-xs")

                _create_rest_tls_settings(
                    global_config, editable=scope_label == "Global"
                )
                _create_notification_severity_settings(
                    global_config, editable=scope_label == "Global"
                )

                # --- Configuration & CLI Protection ---
                with ui.card().classes("w-full"):
                    ui.label("Configuration & CLI Protection").classes(
                        "text-lg font-bold"
                    )
                    ui.label(
                        "Controls protections for agent-originated CLI execution and "
                        "protected AI Guardian and IDE configuration."
                    ).classes("text-xs text-grey-6")
                    ui.separator().classes("my-1")
                    with ui.row().classes("items-center gap-2 w-full"):
                        agent_config_switch = ui.switch(
                            "Agent Configuration Protection",
                            value=_get_agent_config_protection_enabled(global_config),
                        ).classes("flex-grow")
                        if scope_label != "Global":
                            agent_config_switch.disable()
                            ui.badge("Inherited from global", color="blue").props(
                                "dense"
                            )
                    ui.label(
                        "Blocks agent-originated changes to supported CLI/IDE settings, "
                        "hooks, MCP registrations, plugins, extensions, and project "
                        "artifacts. Disabling this is a global security choice."
                    ).classes("text-xs text-grey-6 ml-8")

                    async def save_agent_config_protection(event):
                        current_global = await run.io_bound(load_web_config_global)
                        updated_global = _set_agent_config_protection_enabled(
                            current_global, event.value
                        )
                        saved = await run.io_bound(
                            save_web_config, updated_global, scope="global"
                        )
                        if not saved:
                            ui.notify(
                                "Save failed: configuration is read-only or unavailable",
                                type="negative",
                            )
                            return
                        ui.notify(
                            "Agent Configuration Protection saved; restart the daemon/session to apply",
                            type="warning" if not event.value else "positive",
                        )

                    agent_config_switch.on_value_change(save_agent_config_protection)
                    ui.separator().classes("my-1")
                    with ui.row().classes("items-center gap-2 w-full"):
                        host_cli_switch = ui.switch(
                            "Host CLI Execution Protection",
                            value=_get_host_agent_cli_protection_enabled(global_config),
                        ).classes("flex-grow")
                        if scope_label != "Global":
                            host_cli_switch.disable()
                            ui.badge("Global only", color="blue").props("dense")
                    ui.label(
                        "Blocks agent-originated attempts to launch the active supported "
                        "host CLI before a child process starts. Disabling this reduces "
                        "self-protection and does not disable other scanners."
                    ).classes("text-xs text-grey-6 ml-8")

                    async def save_host_cli_protection(event):
                        current_global = await run.io_bound(load_web_config_global)
                        updated_global = _set_host_agent_cli_protection_enabled(
                            current_global, event.value
                        )
                        saved = await run.io_bound(
                            save_web_config, updated_global, scope="global"
                        )
                        if not saved:
                            ui.notify(
                                "Save failed: configuration is read-only or unavailable",
                                type="negative",
                            )
                            return
                        ui.notify(
                            "Host CLI Execution Protection saved; applies to subsequent hook evaluations",
                            type="warning" if not event.value else "positive",
                        )

                    host_cli_switch.on_value_change(save_host_cli_protection)
                    ui.separator().classes("my-1")
                    with ui.row().classes("items-center gap-2 w-full"):
                        developer_switch = ui.switch(
                            "Developer Session CLI Access",
                            value=_get_developer_session_enabled(global_config),
                        ).classes("flex-grow")
                        if scope_label != "Global":
                            developer_switch.disable()
                            ui.badge("Global only", color="blue").props("dense")
                    ui.label(
                        "Allows agent-originated AI Guardian CLI commands for a trusted "
                        "development session. Restart the daemon/session after changing it."
                    ).classes("text-xs text-grey-6 ml-8")

                    async def save_developer_session(event):
                        current_global = await run.io_bound(load_web_config_global)
                        updated_global = _set_developer_session_enabled(
                            current_global, event.value
                        )
                        saved = await run.io_bound(
                            save_web_config, updated_global, scope="global"
                        )
                        if not saved:
                            ui.notify(
                                "Save failed: configuration is read-only or unavailable",
                                type="negative",
                            )
                            return
                        ui.notify(
                            "Developer Session CLI Access saved; restart the daemon/session to apply",
                            type="warning",
                        )

                    developer_switch.on_value_change(save_developer_session)

                    with ui.row().classes("items-center gap-2 w-full"):
                        findings_switch = ui.switch(
                            "Non-blocking Detection Findings",
                            value=_get_developer_session_non_blocking_findings_enabled(
                                global_config
                            ),
                        ).classes("flex-grow")
                        if scope_label != "Global":
                            findings_switch.disable()
                            ui.badge("Global only", color="blue").props("dense")
                    ui.label(DEVELOPER_SESSION_NON_BLOCKING_HELP).classes(
                        "text-xs text-warning font-semibold ml-8"
                    )

                    async def save_non_blocking_findings(event):
                        current_global = await run.io_bound(load_web_config_global)
                        updated_global = (
                            _set_developer_session_non_blocking_findings_enabled(
                                current_global, event.value
                            )
                        )
                        saved = await run.io_bound(
                            save_web_config, updated_global, scope="global"
                        )
                        if not saved:
                            ui.notify(
                                "Save failed: configuration is read-only or unavailable",
                                type="negative",
                            )
                            return
                        ui.notify(
                            "Non-blocking Detection Findings saved; restart the daemon/session to apply",
                            type="warning",
                        )

                    findings_switch.on_value_change(save_non_blocking_findings)

                # --- On Scan Error ---
                with ui.card().classes("w-full"):
                    on_scan_error = config.get("on_scan_error", "allow")
                    with ui.row().classes("items-center gap-4"):
                        ui.label("On Scan Error:").classes("text-sm font-bold")
                        field_help_icon("on_scan_error")
                        sel = ui.select(
                            options={
                                "allow": "Allow (fail-open)",
                                "block": "Block (fail-closed)",
                            },
                            value=on_scan_error,
                        ).classes("w-48")

                        async def save_err(e):
                            cfg = await run.io_bound(load_web_config)
                            cfg["on_scan_error"] = e.value
                            saved = await run.io_bound(save_web_config, cfg)
                            if not saved:
                                ui.notify(
                                    "Save failed: configuration is read-only or unavailable",
                                    type="negative",
                                )
                                return
                            ui.notify("Saved", type="positive")

                        sel.on_value_change(save_err)

                    ui.markdown(
                        "Controls what happens when a scanner itself crashes.\n\n"
                        "- **allow** (default) — fail-open: log a warning, let the operation through. "
                        "Best for development and low-friction workflows.\n"
                        "- **block** — fail-closed: block the operation if *any* scanner fails. "
                        "Safer but a scanner bug = blocked workflow.\n\n"
                        "**Applies to all scanners:** secret, PII, prompt injection, "
                        "code security, canary, exfil, etc. "
                        "Recommended: `allow` for dev, `block` for production/compliance environments."
                    ).classes("text-xs text-gray-600 mt-2")

                # --- Feature Groups ---
                for group_name, features in FEATURE_GROUPS:
                    with ui.card().classes("w-full"):
                        ui.label(group_name).classes("text-lg font-bold")

                        for section, label, desc in features:
                            ui.separator().classes("my-1")
                            ui.html(f'<div id="feature-{section}"></div>')
                            raw = _get_enabled(config, section)
                            if isinstance(raw, tuple) and len(raw) == 3:
                                is_temp = raw[0] == "temp_disabled"
                                until = raw[1]
                                reason = raw[2]
                                is_enabled = bool(raw[0]) if not is_temp else False
                            else:
                                is_temp = False
                                until = None
                                reason = ""
                                is_enabled = (
                                    bool(raw[0])
                                    if isinstance(raw, tuple)
                                    else bool(raw)
                                )

                            if is_temp and until:
                                with ui.row().classes("items-center gap-2 w-full"):
                                    ui.icon("timer").classes("text-amber")
                                    ui.label(label).classes(
                                        "font-bold text-sm flex-grow"
                                    )
                                    remaining = _format_remaining(until)
                                    ui.badge(
                                        f"TEMP DISABLED — {remaining}",
                                        color="amber",
                                    ).classes("text-xs")
                                ui.label(desc).classes("text-xs text-grey-6 ml-8")
                                if reason:
                                    ui.label(f"Reason: {reason}").classes(
                                        "text-xs text-grey-7 ml-8"
                                    )

                                async def do_reenable(sec=section):
                                    await run.io_bound(_set_feature_enabled, sec, True)
                                    ui.notify(f"{sec}: re-enabled", type="positive")
                                    await refresh()

                                ui.button(
                                    "Re-enable Now",
                                    icon="play_arrow",
                                    color="green",
                                    on_click=do_reenable,
                                ).props("dense size=sm").classes("ml-8")
                            else:
                                with ui.row().classes("items-center gap-2 w-full"):
                                    sw = ui.switch(label, value=is_enabled).classes(
                                        "flex-grow"
                                    )
                                    sect_prov = provenance.get(section, {})
                                    prov_src = (
                                        sect_prov
                                        if isinstance(sect_prov, str)
                                        else (
                                            sect_prov.get("enabled", "global")
                                            if isinstance(sect_prov, dict)
                                            else "global"
                                        )
                                    )
                                    if prov_src == "project":
                                        ui.badge("P", color="blue").props(
                                            "dense"
                                        ).classes("text-xs")
                                    ui.label(desc).classes("text-xs text-grey-6")
                                    field_help_icon(section)

                                    async def on_toggle(e, sec=section):
                                        await run.io_bound(
                                            _set_feature_enabled, sec, e.value
                                        )
                                        ui.notify(
                                            f"{sec}: {'enabled' if e.value else 'disabled'}",
                                            type="positive",
                                        )

                                    sw.on_value_change(on_toggle)

                                with ui.row().classes("items-center gap-2 ml-8"):
                                    dur = (
                                        ui.input(placeholder="e.g. 30m, 2h, 1d")
                                        .props("dense outlined")
                                        .classes("w-32")
                                    )
                                    rsn = (
                                        ui.input(placeholder="Reason")
                                        .props("dense outlined")
                                        .classes("w-40")
                                    )

                                    async def do_temp(sec=section, d=dur, r=rsn):
                                        delta = _parse_duration(d.value or "30m")
                                        if not delta:
                                            ui.notify(
                                                "Invalid duration (e.g. 30m, 2h, 1d)",
                                                type="negative",
                                            )
                                            return
                                        until_ts = (
                                            datetime.now(timezone.utc) + delta
                                        ).strftime("%Y-%m-%dT%H:%M:%SZ")
                                        entry = {
                                            "value": False,
                                            "disabled_until": until_ts,
                                        }
                                        rv = r.value.strip()
                                        if rv:
                                            entry["reason"] = rv
                                        await run.io_bound(
                                            _set_feature_enabled, sec, entry
                                        )
                                        ui.notify(
                                            f"{sec}: temp disabled for {d.value or '30m'}",
                                            type="warning",
                                        )
                                        await refresh()

                                    ui.button(
                                        "Temp Disable",
                                        icon="timer",
                                        on_click=do_temp,
                                    ).props("dense size=sm")

                            # Action dropdown
                            if section in FEATURE_ACTIONS:
                                current_action = _get_action(config, section)
                                with ui.row().classes("items-center gap-2 ml-8 mt-1"):
                                    ui.label("Action:").classes("text-sm text-grey-6")
                                    field_help_icon(f"{section}.action")
                                    act_sel = ui.select(
                                        options=FEATURE_ACTIONS[section],
                                        value=current_action,
                                    ).classes("w-36")

                                    async def on_action(e, sec=section):
                                        await run.io_bound(
                                            _set_feature_action, sec, e.value
                                        )
                                        ui.notify(
                                            f"{sec} action: {e.value}",
                                            type="positive",
                                        )

                                    act_sel.on_value_change(on_action)

                                    act_prov = provenance.get(section, {})
                                    act_prov_src = (
                                        act_prov.get("action", "global")
                                        if isinstance(act_prov, dict)
                                        else "global"
                                    )
                                    if act_prov_src == "project":
                                        ui.badge("P", color="blue").props(
                                            "dense"
                                        ).classes("text-xs")

                                        async def do_reset(sec=section):
                                            from ai_guardian.config.writer import (
                                                delete_project_override,
                                            )

                                            await run.io_bound(
                                                delete_project_override,
                                                sec,
                                                "action",
                                            )
                                            ui.notify(
                                                f"Reset {sec}.action to global default",
                                                type="info",
                                            )
                                            await refresh()

                                        ui.button(
                                            "Reset",
                                            icon="undo",
                                            color="grey",
                                            on_click=do_reset,
                                        ).props("dense flat size=sm")

        async def _refresh_and_scroll():
            await refresh()
            await ui.run_javascript(
                "if (location.hash) {"
                "  const el = document.querySelector(location.hash);"
                '  if (el) el.scrollIntoView({behavior: "smooth", block: "center"});'
                "}"
            )

        ui.timer(0.1, _refresh_and_scroll, once=True)
