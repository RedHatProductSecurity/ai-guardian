"""Violation Logging page — full configuration editing."""

import logging
import json
import re
import threading
from datetime import datetime, timedelta, timezone

from nicegui import run, ui

from ai_guardian.web.components.header import create_header, create_sidebar
from ai_guardian.web.components.help_panel import field_help_icon
from ai_guardian.web.config_helpers import load_web_config, load_web_config_global
from ai_guardian.violations.notifications import (
    NOTIFICATION_TYPE_LABELS,
    VIOLATION_NOTIFICATION_TYPES,
    get_notification_preferences,
    notification_email_ready,
)

ALL_LOG_TYPES = [
    ("tool_permission", "Tool Permission — blocked tool/skill invocations"),
    ("directory_blocking", "Directory Blocking — protected directory access"),
    ("secret_detected", "Secret Detected — API keys, tokens, credentials"),
    (
        "suspected_password",
        "Suspected Password — experimental likelihood heuristic, not proof",
    ),
    ("secret_redaction", "Secret Redaction — redacted secrets in output"),
    ("prompt_injection", "Prompt Injection — injection/obfuscation attacks"),
    ("jailbreak_detected", "Jailbreak Detected — jailbreak and role-play attempts"),
    ("ssrf_blocked", "SSRF Blocked — requests to private IPs/metadata"),
    ("config_file_exfil", "Config File Exfil — config exfiltration attempts"),
    ("pii_detected", "PII Detected — personal identifiable information"),
    ("secret_in_transcript", "Secret in Transcript — secrets from ! shell commands"),
    ("pii_in_transcript", "PII in Transcript — PII from ! shell commands"),
    (
        "prompt_injection_in_transcript",
        "Injection in Transcript — prompt injection from ! shell commands",
    ),
    ("annotation_suppressed", "Annotation Suppressed — inline suppression applied"),
    (
        "middleware_paused",
        "Middleware Paused — OpenShell requests denied while enforcement is paused",
    ),
    ("image_secret_detected", "Image Secret — secrets found in images via OCR"),
    ("image_pii_detected", "Image PII — PII found in images via OCR"),
    (
        "http_request_credential_detected",
        "HTTP Request Credential — hard-coded credentials in supported HTTP requests",
    ),
    (
        "command_credential_detected",
        "Command Credential — inline credentials in supported shell commands",
    ),
]
_NOTIFICATION_CONFIG_LOCK = threading.Lock()

DURATION_RE = re.compile(r"^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?$", re.IGNORECASE)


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


def _save_vlog_config(updates):
    from ai_guardian.web.config_helpers import load_web_config, save_web_config

    config = load_web_config()
    if "violation_logging" not in config:
        config["violation_logging"] = {}
    config["violation_logging"].update(updates)
    return save_web_config(config)


def _save_remote_mirroring_config(enabled):
    """Save the receiver's global mirror opt-in, never a project override."""
    from ai_guardian.web.config_helpers import load_web_config_global, save_web_config

    config = load_web_config_global()
    if "violation_logging" not in config:
        config["violation_logging"] = {}
    config["violation_logging"]["mirror_remote_violations"] = bool(enabled)
    return save_web_config(config, scope="global")


def _save_notification_config(updates):
    """Save alert preferences globally without touching support destinations."""
    from ai_guardian.web.config_helpers import load_web_config_global, save_web_config

    if not isinstance(updates, dict):
        return False
    if any(key not in {"by_type", "email"} for key in updates):
        return False

    with _NOTIFICATION_CONFIG_LOCK:
        config = load_web_config_global()
        notifications = config.get("violation_notifications", {})
        if not isinstance(notifications, dict):
            notifications = {}

        preferences = get_notification_preferences(notifications)
        alert_email = notifications.get("email", {})
        alert_email = dict(alert_email) if isinstance(alert_email, dict) else {}
        email_update = updates.get("email", {})
        if not isinstance(email_update, dict):
            return False
        if any(key != "recipient" for key in email_update):
            return False
        if "recipient" in email_update:
            if not isinstance(email_update["recipient"], str):
                return False
            alert_email["recipient"] = email_update["recipient"]

        by_type_updates = updates.get("by_type", {})
        if not isinstance(by_type_updates, dict):
            return False
        support = config.get("support", {})
        smtp = support.get("email", {}) if isinstance(support, dict) else {}
        candidate_notifications = {"email": alert_email}
        email_ready = notification_email_ready(candidate_notifications, smtp)
        for violation_type, channels in by_type_updates.items():
            if (
                violation_type not in preferences
                or not isinstance(channels, dict)
                or any(channel not in {"desktop", "email"} for channel in channels)
                or any(not isinstance(value, bool) for value in channels.values())
            ):
                return False
            if channels.get("email") is True and not email_ready:
                return False
            preferences[violation_type].update(channels)

        notifications.pop("enabled", None)
        notifications.pop("channels", None)
        notifications["by_type"] = preferences
        notifications["email"] = alert_email
        config["violation_notifications"] = notifications
        return save_web_config(config, scope="global")


def _load_local_stats():
    from ai_guardian.web.config_helpers import load_web_violations

    result = load_web_violations()
    violations = result.get("violations", []) if result else []
    type_counts = {}
    for v in violations:
        vtype = v.get("violation_type", v.get("type", "unknown"))
        type_counts[vtype] = type_counts.get(vtype, 0) + 1
    return {"total": len(violations), "by_type": type_counts}


def _format_remaining(dt):
    remaining = dt - datetime.now(timezone.utc)
    total_secs = max(0, int(remaining.total_seconds()))
    if total_secs == 0:
        return "expired"
    d = total_secs // 86400
    h = (total_secs % 86400) // 3600
    m = (total_secs % 3600) // 60
    parts = []
    if d:
        parts.append(f"{d}d")
    if h:
        parts.append(f"{h}h")
    if m:
        parts.append(f"{m}m")
    return " ".join(parts) if parts else "<1m"


def create_violation_logging_page(service, daemon_name: str):
    """Build the violation logging configuration page."""

    sidebar = create_sidebar(daemon_name, current=f"/{daemon_name}/violation-logging")
    create_header(daemon_name, drawer=sidebar)

    with ui.column().classes("flex-grow p-6 gap-4"):
        ui.label("Violation Logging Settings").classes("text-2xl font-bold")

        content = ui.column().classes("w-full gap-4")

        async def refresh():
            content.clear()
            config = await run.io_bound(load_web_config)
            global_config = await run.io_bound(load_web_config_global)
            vlog = config.get("violation_logging", {})
            global_vlog = global_config.get("violation_logging", {})
            notifications = global_config.get("violation_notifications", {})
            if not isinstance(notifications, dict):
                notifications = {}
            notification_preferences = get_notification_preferences(notifications)
            alert_email = notifications.get("email", {})
            if not isinstance(alert_email, dict):
                alert_email = {}
            support = global_config.get("support", {})
            support_email = (
                support.get("email", {}) if isinstance(support, dict) else {}
            )
            if not isinstance(support_email, dict):
                support_email = {}

            enabled_raw = vlog.get("enabled", True)
            is_temp = False
            disabled_until = None
            if isinstance(enabled_raw, dict):
                disabled_until_str = enabled_raw.get("disabled_until")
                if disabled_until_str:
                    try:
                        disabled_until = datetime.fromisoformat(
                            disabled_until_str.replace("Z", "+00:00")
                        )
                        if datetime.now(timezone.utc) < disabled_until:
                            is_temp = True
                    except (ValueError, TypeError):
                        pass  # intentionally silent — invalid value uses default
                if not is_temp:
                    enabled_raw = enabled_raw.get("value", True)

            is_enabled = not is_temp and bool(enabled_raw)
            max_entries = vlog.get("max_entries", 1000)
            retention_days = vlog.get("retention_days", 30)
            log_types = vlog.get("log_types", [t for t, _ in ALL_LOG_TYPES])
            mirror_remote_violations = (
                global_vlog.get("mirror_remote_violations") is True
            )
            alert_recipient = alert_email.get("recipient", "")
            smtp_ready = notification_email_ready(notifications, support_email)

            with content:
                # --- Enable/Disable Toggle ---
                with ui.card().classes("w-full"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("Violation Logging").classes("text-lg font-bold")
                        field_help_icon("violation_logging")
                    ui.label(
                        "Log blocked operations to JSONL file for audit and review"
                    ).classes("text-xs text-grey-6")

                    if is_temp and disabled_until:
                        remaining = _format_remaining(disabled_until)
                        reason = ""
                        if isinstance(vlog.get("enabled"), dict):
                            reason = vlog["enabled"].get("reason", "")
                        with ui.row().classes("items-center gap-2 mt-2"):
                            ui.icon("timer").classes("text-amber")
                            ui.label(f"TEMP DISABLED — {remaining} left").classes(
                                "text-amber font-bold"
                            )
                            if reason:
                                ui.label(f"({reason})").classes("text-xs text-grey-6")

                        async def do_reenable():
                            await run.io_bound(_save_vlog_config, {"enabled": True})
                            ui.notify("Re-enabled", type="positive")
                            await refresh()

                        ui.button(
                            "Re-enable Now",
                            icon="play_arrow",
                            color="green",
                            on_click=do_reenable,
                        ).props("dense size=sm")
                    else:
                        switch = ui.switch("Enabled", value=is_enabled)

                        async def on_toggle(e):
                            await run.io_bound(_save_vlog_config, {"enabled": e.value})
                            ui.notify(
                                "Enabled" if e.value else "Disabled",
                                type="positive",
                            )

                        switch.on_value_change(on_toggle)

                        with ui.row().classes("items-center gap-2 mt-2"):
                            dur_input = (
                                ui.input(
                                    placeholder="e.g. 30m, 2h, 1d",
                                )
                                .props("dense outlined")
                                .classes("w-36")
                            )
                            rsn_input = (
                                ui.input(
                                    placeholder="Reason (optional)",
                                )
                                .props("dense outlined")
                                .classes("w-48")
                            )

                            async def do_temp_disable(d=dur_input, r=rsn_input):
                                delta = _parse_duration(d.value or "30m")
                                if not delta:
                                    ui.notify(
                                        "Invalid duration (e.g. 30m, 2h, 1d)",
                                        type="negative",
                                    )
                                    return
                                until = (datetime.now(timezone.utc) + delta).strftime(
                                    "%Y-%m-%dT%H:%M:%SZ"
                                )
                                entry = {"value": False, "disabled_until": until}
                                reason = r.value.strip()
                                if reason:
                                    entry["reason"] = reason
                                await run.io_bound(
                                    _save_vlog_config, {"enabled": entry}
                                )
                                ui.notify(
                                    f"Temp disabled for {d.value or '30m'}",
                                    type="warning",
                                )
                                await refresh()

                            ui.button(
                                "Temp Disable",
                                icon="timer",
                                on_click=do_temp_disable,
                            ).props("dense size=sm")

                # --- Remote Violation Mirroring ---
                with ui.card().classes("w-full"):
                    ui.label("Remote Violation Mirroring").classes("text-lg font-bold")
                    ui.label(
                        "When enabled, import curated summaries from reachable remote "
                        "daemons into this daemon's global local history. Raw blocked content, "
                        "context, and suggestions are not copied. Mirrored records are "
                        "read-only and link to the source record when available. "
                        "Requires violation logging to be enabled."
                    ).classes("text-xs text-grey-6")
                    mirror_switch = ui.switch(
                        "Mirror remote violations",
                        value=mirror_remote_violations,
                    )

                    async def save_mirror_setting(e):
                        saved = await run.io_bound(
                            _save_remote_mirroring_config,
                            bool(e.value),
                        )
                        if saved:
                            ui.notify(
                                "Remote violation mirroring "
                                + ("enabled" if e.value else "disabled"),
                                type="positive",
                            )
                        else:
                            ui.notify(
                                "Could not save remote violation mirroring setting",
                                type="negative",
                            )
                            await refresh()

                    mirror_switch.on_value_change(save_mirror_setting)

                # --- Violation Notifications ---
                with ui.card().classes("w-full"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("Violation Notifications").classes("text-lg font-bold")
                        field_help_icon("violation_notifications")
                    ui.label(
                        "Alerts are independent of violation logging and detection. "
                        "They include only category, severity, and originating daemon; "
                        "detected values and scanned content are never included."
                    ).classes("text-xs text-grey-6")
                    ui.label(
                        "Choose desktop and email alerts separately for each violation "
                        "type. Missing preferences default to desktop on and email off, "
                        "except annotation suppression audit records, which are quiet "
                        "unless enabled explicitly."
                    ).classes("text-xs text-grey-6")

                    with ui.row().classes("items-center gap-4 w-full"):
                        ui.label("Violation type").classes("flex-grow font-bold")
                        ui.label("Desktop").classes("w-24 font-bold")
                        ui.label("Email").classes("w-24 font-bold")

                    for violation_type in VIOLATION_NOTIFICATION_TYPES:
                        type_preferences = notification_preferences[violation_type]
                        with ui.row().classes("items-center gap-4 w-full"):
                            ui.label(NOTIFICATION_TYPE_LABELS[violation_type]).classes(
                                "flex-grow"
                            )
                            desktop_switch = ui.switch(
                                "Desktop", value=type_preferences["desktop"]
                            ).props("dense")
                            email_switch = ui.switch(
                                "Email", value=type_preferences["email"]
                            ).props("dense")
                            if not smtp_ready:
                                email_switch.disable()

                            async def save_desktop_channel(e, type_key=violation_type):
                                saved = await run.io_bound(
                                    _save_notification_config,
                                    {"by_type": {type_key: {"desktop": bool(e.value)}}},
                                )
                                if not saved:
                                    ui.notify(
                                        "Could not save notification preference",
                                        type="negative",
                                    )
                                    await refresh()

                            async def save_email_channel(e, type_key=violation_type):
                                saved = await run.io_bound(
                                    _save_notification_config,
                                    {"by_type": {type_key: {"email": bool(e.value)}}},
                                )
                                if not saved:
                                    ui.notify(
                                        "Could not save notification preference",
                                        type="negative",
                                    )
                                    await refresh()

                            desktop_switch.on_value_change(save_desktop_channel)
                            email_switch.on_value_change(save_email_channel)

                    with ui.row().classes("items-center gap-2 w-full"):
                        recipient_input = (
                            ui.input(
                                "Alert email recipient",
                                value=(
                                    alert_recipient
                                    if isinstance(alert_recipient, str)
                                    else ""
                                ),
                            )
                            .props("dense outlined type=email")
                            .classes("flex-grow max-w-xl min-w-0")
                        )
                        field_help_icon("violation_notifications.email.recipient")

                    async def save_alert_recipient(e, inp=recipient_input):
                        saved = await run.io_bound(
                            _save_notification_config,
                            {"email": {"recipient": inp.value or ""}},
                        )
                        if not saved:
                            ui.notify(
                                "Could not save alert email recipient",
                                type="negative",
                            )
                        await refresh()

                    recipient_input.on("blur", save_alert_recipient)
                    if smtp_ready:
                        ui.label(
                            "Email preferences are available. Alerts use the configured "
                            "TLS SMTP transport but not its support-bundle destination."
                        ).classes("text-xs text-grey-6")
                    else:
                        ui.label(
                            "Per-type email preferences are disabled until an alert "
                            "recipient is set above and usable TLS SMTP settings are "
                            "configured under Support email settings. Plaintext SMTP "
                            "is not used."
                        ).classes("text-xs text-amber")

                # --- Retention Settings ---
                with ui.card().classes("w-full"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("Retention Settings").classes("text-lg font-bold")
                        field_help_icon("violation_logging.max_entries")

                    with ui.row().classes("items-center gap-4"):
                        ui.label("Max Entries:").classes("text-sm")
                        max_input = (
                            ui.number(
                                value=max_entries,
                                min=1,
                                step=1,
                            )
                            .props("dense outlined")
                            .classes("w-32")
                        )

                        async def save_max(e, inp=max_input):
                            try:
                                val = int(inp.value)
                                if val < 1:
                                    raise ValueError
                                await run.io_bound(
                                    _save_vlog_config, {"max_entries": val}
                                )
                                ui.notify(f"Max entries: {val}", type="positive")
                            except (ValueError, TypeError):
                                ui.notify(
                                    "Must be a positive integer",
                                    type="negative",
                                )

                        max_input.on("blur", save_max)

                    with ui.row().classes("items-center gap-4 mt-2"):
                        ui.label("Retention Days:").classes("text-sm")
                        ret_input = (
                            ui.number(
                                value=retention_days,
                                min=1,
                                step=1,
                            )
                            .props("dense outlined")
                            .classes("w-32")
                        )

                        async def save_ret(e, inp=ret_input):
                            try:
                                val = int(inp.value)
                                if val < 1:
                                    raise ValueError
                                await run.io_bound(
                                    _save_vlog_config,
                                    {"retention_days": val},
                                )
                                ui.notify(
                                    f"Retention: {val} days",
                                    type="positive",
                                )
                            except (ValueError, TypeError):
                                ui.notify(
                                    "Must be a positive integer",
                                    type="negative",
                                )

                        ret_input.on("blur", save_ret)

                # --- Log Types ---
                with ui.card().classes("w-full"):
                    ui.label("Violation Types to Log").classes("text-lg font-bold")
                    ui.label(
                        "Uncheck types to stop logging specific categories. "
                        "Empty selection logs all types."
                    ).classes("text-xs text-grey-6")

                    checkboxes = {}
                    for log_type, description in ALL_LOG_TYPES:
                        checked = log_type in log_types
                        cb = ui.checkbox(description, value=checked).classes("text-sm")
                        checkboxes[log_type] = cb

                        async def on_type_change(e, cbs=checkboxes):
                            enabled_types = [lt for lt, c in cbs.items() if c.value]
                            await run.io_bound(
                                _save_vlog_config,
                                {"log_types": enabled_types},
                            )
                            ui.notify(
                                f"Log types updated " f"({len(enabled_types)} enabled)",
                                type="positive",
                            )

                        cb.on_value_change(on_type_change)

                # --- Statistics ---
                with ui.card().classes("w-full"):
                    ui.label("Log Statistics").classes("text-lg font-bold")
                    stats = await run.io_bound(_load_local_stats)
                    ui.label(f"Total logged violations: {stats['total']}").classes(
                        "text-sm"
                    )
                    if stats["by_type"]:
                        rows = [
                            {"type": k, "count": v}
                            for k, v in sorted(
                                stats["by_type"].items(),
                                key=lambda x: x[1],
                                reverse=True,
                            )
                        ]
                        ui.table(
                            columns=[
                                {
                                    "name": "type",
                                    "label": "Type",
                                    "field": "type",
                                    "sortable": True,
                                },
                                {
                                    "name": "count",
                                    "label": "Count",
                                    "field": "count",
                                    "sortable": True,
                                },
                            ],
                            rows=rows,
                            row_key="type",
                        ).classes("w-full max-w-md")

        ui.timer(0.1, refresh, once=True)
