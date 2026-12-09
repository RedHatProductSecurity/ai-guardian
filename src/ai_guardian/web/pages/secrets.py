"""Secret Scanning page — secret detection settings and allowlist config."""

import asyncio
import json
import re as re_mod
from datetime import datetime, timedelta, timezone

from nicegui import run, ui

from ai_guardian.web.components.header import create_header, create_sidebar
from ai_guardian.web.components.help_panel import add_help_button, field_help_icon
from ai_guardian.web.config_helpers import (
    is_web_config_read_only,
    load_web_config,
    load_web_config_global,
    save_web_config,
)
from ai_guardian.scanners.toml_patterns import validate_custom_secret_patterns

DURATION_RE = re_mod.compile(r"^(?:(\d+)d)?(?:(\d+)h)?(?:(\d+)m)?$", re_mod.IGNORECASE)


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


def _parse_enabled(raw):
    """Parse an enabled value, returning (is_temp, until_dt, reason, is_enabled)."""
    if isinstance(raw, dict):
        disabled_until = raw.get("disabled_until")
        if disabled_until:
            try:
                until_dt = datetime.fromisoformat(disabled_until.replace("Z", "+00:00"))
                if datetime.now(timezone.utc) < until_dt:
                    return True, until_dt, raw.get("reason", ""), False
            except (ValueError, TypeError):
                pass  # intentionally silent — invalid value uses default
        return False, None, "", bool(raw.get("value", True))
    return False, None, "", bool(raw)


def _render_toggle(
    label, desc, is_temp, until_dt, reason, is_enabled, save_fn, refresh_fn
):
    """Render a toggle card with temp-disable support.

    save_fn(value) — called with bool or dict to persist.
    refresh_fn()   — called to reload the page.
    """
    with ui.card().classes("w-full"):
        if is_temp and until_dt:
            remaining = _format_remaining(until_dt)
            with ui.row().classes("items-center gap-2 w-full"):
                ui.icon("timer").classes("text-amber")
                ui.label(label).classes("font-bold text-sm flex-grow")
                ui.badge(f"TEMP DISABLED — {remaining}", color="amber").classes(
                    "text-xs"
                )
            ui.label(desc).classes("text-xs text-grey-6 ml-8")
            if reason:
                ui.label(f"Reason: {reason}").classes("text-xs text-grey-7 ml-8")

            async def do_reenable():
                await run.io_bound(save_fn, True)
                ui.notify(f"{label} re-enabled", type="positive")
                await refresh_fn()

            ui.button(
                "Re-enable Now", icon="play_arrow", color="green", on_click=do_reenable
            ).props("dense size=sm").classes("ml-8")
        else:
            with ui.row().classes("items-center gap-2 w-full"):
                sw = ui.switch(label, value=bool(is_enabled)).classes("flex-grow")
                ui.label(desc).classes("text-xs text-grey-6")

                async def on_toggle(e):
                    await run.io_bound(save_fn, e.value)
                    ui.notify(
                        f"{label} {'enabled' if e.value else 'disabled'}",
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

                async def do_temp(d=dur, r=rsn):
                    delta = _parse_duration(d.value or "30m")
                    if not delta:
                        ui.notify(
                            "Invalid duration (e.g. 30m, 2h, 1d)", type="negative"
                        )
                        return
                    until_ts = (datetime.now(timezone.utc) + delta).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"
                    )
                    entry = {"value": False, "disabled_until": until_ts}
                    rv = r.value.strip()
                    if rv:
                        entry["reason"] = rv
                    await run.io_bound(save_fn, entry)
                    ui.notify(
                        f"{label} temp disabled for {d.value or '30m'}", type="warning"
                    )
                    await refresh_fn()

                ui.button("Temp Disable", icon="timer", on_click=do_temp).props(
                    "dense size=sm"
                )


def _save_secret_scanning_action(value):
    """Save the supported action without creating a secret allowlist."""
    if is_web_config_read_only() or value not in ("block", "ask:block"):
        return False
    config = load_web_config()
    section = config.get("secret_scanning", {})
    section = dict(section) if isinstance(section, dict) else {}
    section["action"] = value
    config["secret_scanning"] = section
    return save_web_config(config)


def _save_password_likelihood_setting(key, value):
    """Save a human-changed field globally without overwriting its sibling."""
    if is_web_config_read_only() or not (
        (key == "enabled" and isinstance(value, bool))
        or (key == "action" and value in ("ask", "warn", "block"))
    ):
        return False
    config = load_web_config_global()
    section = config.get("password_likelihood", {})
    section = dict(section) if isinstance(section, dict) else {}
    section[key] = value
    config["password_likelihood"] = section
    return save_web_config(config, scope="global")


def _render_password_likelihood(config):
    section = config.get("password_likelihood", {})
    if not isinstance(section, dict):
        section = {}
    with ui.card().classes("w-full"):
        with ui.row().classes("items-center gap-2"):
            ui.label("Password Likelihood (Experimental, Opt-in)").classes(
                "text-lg font-bold"
            )
            add_help_button("password_likelihood")
        ui.label(
            "Global policy for this daemon; changes save automatically. "
            "Offline heuristic, not proof of a password. "
            "Ask (default) requests Allow Once / Block approval for contextual candidates "
            "or incomplete analysis; unavailable approval blocks. Ambiguous candidates remain "
            "advisory. Warn does not prevent leaks; Block requests denial. Actual host "
            "enforcement needs qualification. "
            "No vault access or automatic heuristic redaction."
        ).classes("text-xs text-grey-6")
        with ui.row().classes("items-center gap-2"):
            enabled = ui.checkbox(
                "Enable local password-likelihood analysis",
                value=section.get("enabled") is True,
            )
            field_help_icon("password_likelihood.enabled")
        with ui.row().classes("items-center gap-2"):
            selected_action = section.get("action", "ask")
            action = ui.select(
                ["ask", "warn", "block"],
                value=(
                    selected_action
                    if selected_action in ("ask", "warn", "block")
                    else "block"
                ),
                label="Outcome",
            )
            field_help_icon("password_likelihood.action")

        save_lock = asyncio.Lock()

        async def save(key, value):
            # Preserve rapid edits to both controls: each save loads fresh policy.
            async with save_lock:
                success = await run.io_bound(
                    _save_password_likelihood_setting, key, value
                )
                ui.notify(
                    (
                        "Global password-likelihood settings saved"
                        if success
                        else "Could not save global password-likelihood settings"
                    ),
                    type="positive" if success else "negative",
                )

        async def save_enabled(event):
            await save("enabled", event.value)

        async def save_action(event):
            await save("action", event.value)

        enabled.on_value_change(save_enabled)
        action.on_value_change(save_action)
        if is_web_config_read_only():
            enabled.disable()
            action.disable()


def _save_command_credential_setting(key, value):
    """Save only a human-changed command scanner setting to global policy."""
    if is_web_config_read_only() or not (
        (key == "enabled" and isinstance(value, bool))
        or (key == "action" and value in ("block", "ask", "warn", "log-only"))
    ):
        return False
    config = load_web_config_global()
    section = config.get("command_credential_scanning", {})
    section = dict(section) if isinstance(section, dict) else {}
    section[key] = value
    config["command_credential_scanning"] = section
    return save_web_config(config, scope="global")


def _render_command_credential_scanning(config):
    section = config.get("command_credential_scanning", {})
    if not isinstance(section, dict):
        section = {}
    with ui.card().classes("w-full"):
        with ui.row().classes("items-center gap-2"):
            ui.label("Command Credential Scanning (Default On)").classes(
                "text-lg font-bold"
            )
            add_help_button("command_credential_scanning")
        ui.label(
            "Separate command-aware scanner for supported curl, wget, and PowerShell "
            "web-request arguments. The default Block action stops inline literal "
            "credentials before execution. Credential references and interactive "
            "authentication remain advisory. No values are retained, and a pre-tool "
            "block cannot retract command text already seen by the model."
        ).classes("text-xs text-grey-6")
        with ui.row().classes("items-center gap-2"):
            enabled = ui.checkbox(
                "Enable command credential scanning",
                value=section.get("enabled") is not False,
            )
            field_help_icon("command_credential_scanning.enabled")
        with ui.row().classes("items-center gap-2"):
            selected_action = section.get("action", "block")
            action = ui.select(
                ["block", "ask", "warn", "log-only"],
                value=(
                    selected_action
                    if selected_action in ("block", "ask", "warn", "log-only")
                    else "block"
                ),
                label="Inline credential / incomplete analysis action",
            )
            field_help_icon("command_credential_scanning.action")

        save_lock = asyncio.Lock()

        async def save(key, value):
            async with save_lock:
                success = await run.io_bound(
                    _save_command_credential_setting, key, value
                )
                ui.notify(
                    (
                        "Global command credential settings saved"
                        if success
                        else "Could not save global command credential settings"
                    ),
                    type="positive" if success else "negative",
                )

        async def save_enabled(event):
            await save("enabled", event.value)

        async def save_action(event):
            await save("action", event.value)

        enabled.on_value_change(save_enabled)
        action.on_value_change(save_action)
        if is_web_config_read_only():
            enabled.disable()
            action.disable()


def _save_http_request_credential_setting(key, value):
    """Save only a human-changed HTTP source scanner setting globally."""
    if is_web_config_read_only() or not (
        (key == "enabled" and isinstance(value, bool))
        or (key == "action" and value in ("block", "ask", "warn", "log-only"))
    ):
        return False
    config = load_web_config_global()
    section = config.get("http_request_credential_scanning", {})
    section = dict(section) if isinstance(section, dict) else {}
    section[key] = value
    config["http_request_credential_scanning"] = section
    return save_web_config(config, scope="global")


def _render_http_request_credential_scanning(config):
    section = config.get("http_request_credential_scanning", {})
    if not isinstance(section, dict):
        section = {}
    with ui.card().classes("w-full"):
        with ui.row().classes("items-center gap-2"):
            ui.label("HTTP Request Credential Scanning (Default On)").classes(
                "text-lg font-bold"
            )
            add_help_button("http_request_credential_scanning")
        ui.label(
            "Statically analyzes Python, JavaScript, and TypeScript source submitted through supported Write/Edit "
            "pre-tool hooks for inline credentials in HTTP authentication, "
            "authorization/API-key headers, and credential-named request fields. "
            "Source is never imported or executed; values and snippets are withheld. "
            "This does not prevent the model from seeing source before the hook runs."
        ).classes("text-xs text-grey-6")
        with ui.row().classes("items-center gap-2"):
            enabled = ui.checkbox(
                "Enable HTTP request credential scanning",
                value=section.get("enabled") is not False,
            )
            field_help_icon("http_request_credential_scanning.enabled")
        with ui.row().classes("items-center gap-2"):
            selected_action = section.get("action", "block")
            action = ui.select(
                ["block", "ask", "warn", "log-only"],
                value=(
                    selected_action
                    if selected_action in ("block", "ask", "warn", "log-only")
                    else "block"
                ),
                label="Inline credential / incomplete analysis action",
            )
            field_help_icon("http_request_credential_scanning.action")

        save_lock = asyncio.Lock()

        async def save(key, value):
            async with save_lock:
                success = await run.io_bound(
                    _save_http_request_credential_setting, key, value
                )
                ui.notify(
                    (
                        "Global HTTP request credential settings saved"
                        if success
                        else "Could not save global HTTP request credential settings"
                    ),
                    type="positive" if success else "negative",
                )

        async def save_enabled(event):
            await save("enabled", event.value)

        async def save_action(event):
            await save("action", event.value)

        enabled.on_value_change(save_enabled)
        action.on_value_change(save_action)
        if is_web_config_read_only():
            enabled.disable()
            action.disable()


def create_secrets_page(service, daemon_name: str):
    """Create the Secret Scanning settings page."""
    sidebar = create_sidebar(daemon_name, current=f"/{daemon_name}/secrets")
    create_header(daemon_name, drawer=sidebar)

    with ui.column().classes("flex-grow p-6 gap-4"):
        with ui.row().classes("items-center gap-2"):
            ui.label("Secret Detection Settings").classes("text-2xl font-bold")
            add_help_button("secret_scanning")
        ui.label("Configure secret scanning and allowlist patterns.").classes(
            "text-xs text-grey-6"
        )

        content = ui.column().classes("w-full gap-4")

        async def refresh():
            content.clear()
            config = await run.io_bound(load_web_config)
            global_config = await run.io_bound(load_web_config_global)

            with content:
                _render_password_likelihood(config)
                _render_command_credential_scanning(global_config)
                _render_http_request_credential_scanning(global_config)
                ss = config.get("secret_scanning", {})
                if not isinstance(ss, dict):
                    ss = {}

                # --- Secret scanning toggle ---
                is_temp, until_dt, reason, is_enabled = _parse_enabled(
                    ss.get("enabled", True)
                )

                def save_scanning(value):
                    cfg = load_web_config()
                    sect = cfg.get("secret_scanning", {})
                    if not isinstance(sect, dict):
                        sect = {}
                    sect["enabled"] = value
                    cfg["secret_scanning"] = sect
                    save_web_config(cfg)

                _render_toggle(
                    "Secret Scanning",
                    "Scan for API keys, tokens, and credentials in tool inputs/outputs.",
                    is_temp,
                    until_dt,
                    reason,
                    is_enabled,
                    save_scanning,
                    refresh,
                )

                with ui.card().classes("w-full"):
                    ui.label("Secret Finding Action").classes("text-lg font-bold")
                    ui.label(
                        "Block is the default. ask:block offers only a user-only, "
                        "operation-scoped Allow Once / Block decision when the host "
                        "can pause before exposure. Post-tool output remains blocked "
                        "or redacted, and no persistent allowlist is written."
                    ).classes("text-xs text-grey-6")
                    selected_action = ss.get("action", "block")
                    action = ui.select(
                        ["block", "ask:block"],
                        value=(
                            selected_action
                            if selected_action in ("block", "ask:block")
                            else "block"
                        ),
                        label="Secret finding action",
                    )
                    field_help_icon("secret_scanning.action")

                    async def save_action(event):
                        success = await run.io_bound(
                            _save_secret_scanning_action, event.value
                        )
                        ui.notify(
                            (
                                "Secret scanning action saved"
                                if success
                                else "Could not save secret scanning action"
                            ),
                            type="positive" if success else "negative",
                        )

                    action.on_value_change(save_action)
                    if is_web_config_read_only():
                        action.disable()

                # --- Allowlist patterns ---
                with ui.card().classes("w-full"):
                    ui.label("Allowlist Patterns").classes("text-lg font-bold")
                    ui.label(
                        "Regex patterns for known-safe secret values that should be ignored."
                    ).classes("text-xs text-grey-6")

                    allowlist = ss.get("allowlist_patterns", [])
                    if allowlist:
                        for idx, pat in enumerate(allowlist):
                            with ui.row().classes("items-center gap-2 w-full"):
                                ui.icon("check").classes("text-green")
                                ui.label(pat).classes("flex-grow text-sm").style(
                                    "font-family: monospace"
                                )

                                async def remove_pat(i=idx):
                                    cfg = await run.io_bound(load_web_config)
                                    sect = cfg.get("secret_scanning", {})
                                    if not isinstance(sect, dict):
                                        return
                                    pats = sect.get("allowlist_patterns", [])
                                    if i < len(pats):
                                        pats.pop(i)
                                        sect["allowlist_patterns"] = pats
                                        cfg["secret_scanning"] = sect
                                        await run.io_bound(save_web_config, cfg)
                                        ui.notify("Pattern removed", type="positive")
                                        await refresh()

                                ui.button(
                                    icon="delete", on_click=remove_pat, color="red"
                                ).props("flat dense size=sm")
                    else:
                        ui.label("No allowlist patterns.").classes(
                            "text-grey-6 text-sm"
                        )

                    with ui.row().classes("items-center gap-2 mt-2"):
                        al_input = (
                            ui.input(
                                placeholder="Enter regex (e.g., pk_test_[A-Za-z0-9]{24,})"
                            )
                            .props("dense outlined")
                            .classes("flex-grow")
                        )

                        async def add_allowlist():
                            pattern = al_input.value.strip()
                            if not pattern:
                                ui.notify("Enter a pattern", type="negative")
                                return
                            try:
                                re_mod.compile(pattern)
                            except re_mod.error as e:
                                ui.notify(f"Invalid regex: {e}", type="negative")
                                return
                            cfg = await run.io_bound(load_web_config)
                            sect = cfg.get("secret_scanning", {})
                            if not isinstance(sect, dict):
                                sect = {}
                            pats = sect.get("allowlist_patterns", [])
                            if pattern in pats:
                                ui.notify("Pattern already exists", type="warning")
                                return
                            pats.append(pattern)
                            sect["allowlist_patterns"] = pats
                            cfg["secret_scanning"] = sect
                            await run.io_bound(save_web_config, cfg)
                            al_input.value = ""
                            ui.notify(f"Added: {pattern}", type="positive")
                            await refresh()

                        ui.button("Add", icon="add", on_click=add_allowlist).props(
                            "dense"
                        )

                # --- Custom Secret Detection Rules ---
                with ui.card().classes("w-full"):
                    ui.label("Custom Secret Detection Rules").classes(
                        "text-lg font-bold"
                    )
                    ui.label(
                        "These regex rules augment bundled detection patterns and "
                        "run only when the built-in toml-patterns engine is selected. "
                        "External-only engines do not use them. This is separate from "
                        "secret_redaction.additional_patterns, which only configures "
                        "tool-output redaction."
                    ).classes("text-xs text-grey-6")

                    custom_patterns_input = (
                        ui.textarea(
                            label="Rules (JSON array)",
                            value=json.dumps(
                                ss.get("additional_patterns", []), indent=2
                            ),
                            placeholder=(
                                '[{"id":"org-internal-token","match_type":"regex",'
                                '"regex":"ORG_INTERNAL_TOKEN_[A-Z0-9]{16}"}]'
                            ),
                        )
                        .props("outlined autogrow")
                        .classes("w-full font-mono")
                    )

                    async def save_custom_patterns():
                        try:
                            submitted_patterns = json.loads(custom_patterns_input.value)
                        except (json.JSONDecodeError, TypeError) as exc:
                            if isinstance(exc, json.JSONDecodeError):
                                detail = f"line {exc.lineno}, column {exc.colno}"
                            else:
                                detail = "enter a JSON array"
                            ui.notify(
                                f"Custom detection rules were not saved: invalid JSON ({detail})",
                                type="negative",
                            )
                            return

                        valid_patterns, errors = validate_custom_secret_patterns(
                            submitted_patterns
                        )
                        if errors:
                            ui.notify(
                                "Custom detection rules were not saved: "
                                + "; ".join(errors),
                                type="negative",
                            )
                            return

                        cfg = await run.io_bound(load_web_config)
                        sect = cfg.get("secret_scanning", {})
                        if not isinstance(sect, dict):
                            sect = {}
                        sect["additional_patterns"] = valid_patterns
                        cfg["secret_scanning"] = sect
                        saved = await run.io_bound(save_web_config, cfg)
                        if not saved:
                            ui.notify(
                                "Could not save custom secret detection rules",
                                type="negative",
                            )
                            return

                        ui.notify(
                            "Custom secret detection rules saved", type="positive"
                        )
                        await refresh()

                    save_patterns_button = ui.button(
                        "Save custom rules",
                        icon="save",
                        on_click=save_custom_patterns,
                    ).props("dense")
                    if is_web_config_read_only():
                        save_patterns_button.disable()

                # --- False Positive Filtering: Entropy (Issue #1091) ---
                with ui.card().classes("w-full"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("Minimum Entropy Threshold").classes(
                            "text-lg font-bold"
                        )
                        field_help_icon("secret_scanning.entropy")
                    ui.label(
                        "Shannon entropy filter for secret detection. Matches below "
                        "this threshold are rejected as likely placeholders. "
                        "Range: 0.0 (identical chars) to ~6.0 (fully random). "
                        "Real API keys typically score 4.0+."
                    ).classes("text-xs text-grey-6")

                    current_entropy = ss.get("min_entropy")
                    entropy_input = (
                        ui.number(
                            label="Min Entropy (empty = disabled)",
                            value=current_entropy,
                            min=0.0,
                            max=8.0,
                            step=0.1,
                        )
                        .props("dense outlined clearable")
                        .classes("w-48")
                    )

                    ui.label(
                        "0.0 = identical (XXXX) · ~1.0 = two chars (abab) · "
                        "~3.3 = lowercase · ~4.7 = alphanumeric · "
                        "Recommended: 3.0"
                    ).classes("text-xs text-grey-5 mt-1")

                    async def save_entropy(e):
                        val = e.value
                        if val is None or val == "":
                            val = None
                        else:
                            try:
                                val = float(val)
                                if val < 0 or val > 8:
                                    ui.notify(
                                        "Entropy must be between 0.0 and 8.0",
                                        type="negative",
                                    )
                                    return
                            except (ValueError, TypeError):
                                ui.notify("Must be a number", type="negative")
                                return
                        cfg = await run.io_bound(load_web_config)
                        sect = cfg.get("secret_scanning", {})
                        if not isinstance(sect, dict):
                            sect = {}
                        sect["min_entropy"] = val
                        cfg["secret_scanning"] = sect
                        await run.io_bound(save_web_config, cfg)
                        status = f"{val}" if val is not None else "disabled"
                        ui.notify(f"Min entropy: {status}", type="positive")

                    entropy_input.on("blur", save_entropy)

                # --- False Positive Filtering: Stopwords (Issue #1091) ---
                with ui.card().classes("w-full"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("Stopwords").classes("text-lg font-bold")
                        field_help_icon("secret_scanning.stopwords")
                    ui.label(
                        "Matched secrets containing these words are suppressed "
                        "(case-insensitive substring match). User words are merged "
                        "with bundled stopwords — bundled words cannot be removed."
                    ).classes("text-xs text-grey-6")

                    # Show bundled stopwords count
                    bundled_count = 0
                    try:
                        from ai_guardian.patterns import BUNDLED_FILES

                        sw_path = BUNDLED_FILES.get("stopwords")
                        if sw_path and sw_path.exists():
                            import sys as _sys

                            if _sys.version_info >= (3, 11):
                                import tomllib as _tomllib
                            else:
                                import tomli as _tomllib
                            with open(sw_path, "rb") as f:
                                sw_data = _tomllib.load(f)
                            bundled_count = len(
                                sw_data.get("stopwords", {}).get("words", [])
                            )
                    except Exception:
                        pass  # intentionally silent — optional dependency

                    ui.label(f"Bundled: {bundled_count} words (always active)").classes(
                        "text-xs text-grey-5"
                    )

                    user_sw = ss.get("stopwords", [])
                    if user_sw:
                        ui.label(f"User-added: {len(user_sw)} words").classes(
                            "text-xs text-grey-5"
                        )
                        for idx, word in enumerate(user_sw):
                            with ui.row().classes("items-center gap-2 w-full"):
                                ui.icon("block").classes("text-orange")
                                ui.label(word).classes("flex-grow text-sm").style(
                                    "font-family: monospace"
                                )

                                async def remove_sw(i=idx):
                                    cfg = await run.io_bound(load_web_config)
                                    sect = cfg.get("secret_scanning", {})
                                    if not isinstance(sect, dict):
                                        return
                                    words = sect.get("stopwords", [])
                                    if i < len(words):
                                        removed = words.pop(i)
                                        sect["stopwords"] = words
                                        cfg["secret_scanning"] = sect
                                        await run.io_bound(save_web_config, cfg)
                                        ui.notify(
                                            f"Removed: {removed}",
                                            type="positive",
                                        )
                                        await refresh()

                                ui.button(
                                    icon="delete", on_click=remove_sw, color="red"
                                ).props("flat dense size=sm")
                    else:
                        ui.label("No user-added stopwords.").classes(
                            "text-grey-6 text-sm"
                        )

                    with ui.row().classes("items-center gap-2 mt-2"):
                        sw_input = (
                            ui.input(placeholder="Enter stopword (min 3 chars)")
                            .props("dense outlined")
                            .classes("flex-grow")
                        )

                        async def add_stopword():
                            word = sw_input.value.strip().lower()
                            if not word:
                                ui.notify("Enter a word", type="negative")
                                return
                            if len(word) < 3:
                                ui.notify(
                                    "Stopword must be at least 3 characters",
                                    type="negative",
                                )
                                return
                            cfg = await run.io_bound(load_web_config)
                            sect = cfg.get("secret_scanning", {})
                            if not isinstance(sect, dict):
                                sect = {}
                            words = sect.get("stopwords", [])
                            if word in [w.lower() for w in words]:
                                ui.notify("Stopword already added", type="warning")
                                return
                            words.append(word)
                            sect["stopwords"] = words
                            cfg["secret_scanning"] = sect
                            await run.io_bound(save_web_config, cfg)
                            sw_input.value = ""
                            ui.notify(f"Added: {word}", type="positive")
                            await refresh()

                        ui.button("Add", icon="add", on_click=add_stopword).props(
                            "dense"
                        )

                # --- Ignore files ---
                with ui.card().classes("w-full"):
                    ui.label("Ignore Files").classes("text-lg font-bold")
                    ui.label(
                        "Glob patterns for files to exclude from secret scanning."
                    ).classes("text-xs text-grey-6")

                    ignore_files = ss.get("ignore_files", [])
                    if ignore_files:
                        for idx, entry in enumerate(ignore_files):
                            with ui.row().classes("items-center gap-2 w-full"):
                                ui.icon("visibility_off").classes("text-grey-6")
                                ui.label(entry).classes("flex-grow text-sm").style(
                                    "font-family: monospace"
                                )

                                async def remove_ignore_file(i=idx):
                                    cfg = await run.io_bound(load_web_config)
                                    sect = cfg.get("secret_scanning", {})
                                    if not isinstance(sect, dict):
                                        return
                                    items = sect.get("ignore_files", [])
                                    if i < len(items):
                                        items.pop(i)
                                        sect["ignore_files"] = items
                                        cfg["secret_scanning"] = sect
                                        await run.io_bound(save_web_config, cfg)
                                        ui.notify(
                                            "File pattern removed", type="positive"
                                        )
                                        await refresh()

                                ui.button(
                                    icon="delete",
                                    on_click=remove_ignore_file,
                                    color="red",
                                ).props("flat dense size=sm")
                    else:
                        ui.label("No ignore file patterns.").classes(
                            "text-grey-6 text-sm"
                        )

                    with ui.row().classes("items-center gap-2 mt-2"):
                        if_input = (
                            ui.input(
                                placeholder="Enter glob pattern (e.g. **/tests/fixtures/**)"
                            )
                            .props("dense outlined")
                            .classes("flex-grow")
                        )

                        async def add_ignore_file():
                            val = if_input.value.strip()
                            if not val:
                                ui.notify("Enter a pattern", type="negative")
                                return
                            cfg = await run.io_bound(load_web_config)
                            sect = cfg.get("secret_scanning", {})
                            if not isinstance(sect, dict):
                                sect = {}
                            items = sect.get("ignore_files", [])
                            if val in items:
                                ui.notify("Pattern already exists", type="warning")
                                return
                            items.append(val)
                            sect["ignore_files"] = items
                            cfg["secret_scanning"] = sect
                            await run.io_bound(save_web_config, cfg)
                            if_input.value = ""
                            ui.notify(f"Added: {val}", type="positive")
                            await refresh()

                        ui.button("Add", icon="add", on_click=add_ignore_file).props(
                            "dense"
                        )

                # --- Ignore tools ---
                with ui.card().classes("w-full"):
                    ui.label("Ignore Tools").classes("text-lg font-bold")
                    ui.label(
                        "Tool name patterns to exclude from secret scanning."
                    ).classes("text-xs text-grey-6")

                    ignore_tools = ss.get("ignore_tools", [])
                    if ignore_tools:
                        for idx, entry in enumerate(ignore_tools):
                            with ui.row().classes("items-center gap-2 w-full"):
                                ui.icon("build").classes("text-grey-6")
                                ui.label(entry).classes("flex-grow text-sm").style(
                                    "font-family: monospace"
                                )

                                async def remove_ignore_tool(i=idx):
                                    cfg = await run.io_bound(load_web_config)
                                    sect = cfg.get("secret_scanning", {})
                                    if not isinstance(sect, dict):
                                        return
                                    items = sect.get("ignore_tools", [])
                                    if i < len(items):
                                        items.pop(i)
                                        sect["ignore_tools"] = items
                                        cfg["secret_scanning"] = sect
                                        await run.io_bound(save_web_config, cfg)
                                        ui.notify(
                                            "Tool pattern removed", type="positive"
                                        )
                                        await refresh()

                                ui.button(
                                    icon="delete",
                                    on_click=remove_ignore_tool,
                                    color="red",
                                ).props("flat dense size=sm")
                    else:
                        ui.label("No ignore tool patterns.").classes(
                            "text-grey-6 text-sm"
                        )

                    with ui.row().classes("items-center gap-2 mt-2"):
                        it_input = (
                            ui.input(
                                placeholder="Enter tool name pattern (e.g. mcp__*)"
                            )
                            .props("dense outlined")
                            .classes("flex-grow")
                        )

                        async def add_ignore_tool():
                            val = it_input.value.strip()
                            if not val:
                                ui.notify("Enter a pattern", type="negative")
                                return
                            cfg = await run.io_bound(load_web_config)
                            sect = cfg.get("secret_scanning", {})
                            if not isinstance(sect, dict):
                                sect = {}
                            items = sect.get("ignore_tools", [])
                            if val in items:
                                ui.notify("Pattern already exists", type="warning")
                                return
                            items.append(val)
                            sect["ignore_tools"] = items
                            cfg["secret_scanning"] = sect
                            await run.io_bound(save_web_config, cfg)
                            it_input.value = ""
                            ui.notify(f"Added: {val}", type="positive")
                            await refresh()

                        ui.button("Add", icon="add", on_click=add_ignore_tool).props(
                            "dense"
                        )

                # --- Secret Validation (opt-in, Issue #976) ---
                validate_on = ss.get("validate_secrets", False)

                with ui.card().classes("w-full"):
                    with ui.row().classes("items-center gap-1"):
                        ui.label("Secret Validation").classes("text-lg font-bold")
                        field_help_icon("secret_scanning.validate_secrets")
                    ui.label(
                        "Validate detected secrets against provider APIs "
                        "to check if they are still active."
                    ).classes("text-xs text-grey-6")

                    sv_switch = ui.switch(
                        "Enable Secret Validation",
                        value=bool(validate_on),
                    )

                    # Privacy consent banner — visible only when enabled
                    privacy_banner = (
                        ui.card()
                        .classes("w-full")
                        .style(
                            "background-color: rgba(255, 152, 0, 0.1); "
                            "border-left: 4px solid #ff9800"
                        )
                    )
                    privacy_banner.set_visibility(bool(validate_on))

                    with privacy_banner:
                        with ui.row().classes("items-center gap-2"):
                            ui.icon("warning").classes("text-amber")
                            ui.label("Privacy Warning").classes(
                                "font-bold text-sm text-amber"
                            )
                        ui.label(
                            "Detected secrets will be sent to external provider "
                            "APIs for liveness validation. This happens "
                            "automatically on every detection. By enabling this "
                            "feature you consent to outbound network calls with "
                            "sensitive data."
                        ).classes("text-xs text-grey-7 ml-8")

                    async def on_validate_toggle(e, banner=privacy_banner):
                        banner.set_visibility(e.value)
                        cfg = await run.io_bound(load_web_config)
                        sect = cfg.get("secret_scanning", {})
                        if not isinstance(sect, dict):
                            sect = {}
                        sect["validate_secrets"] = e.value
                        cfg["secret_scanning"] = sect
                        await run.io_bound(save_web_config, cfg)
                        ui.notify(
                            f"Secret validation "
                            f"{'enabled' if e.value else 'disabled'}",
                            type="positive",
                        )

                    sv_switch.on_value_change(on_validate_toggle)

                # --- Validation timeout ---
                with ui.card().classes("w-full"):
                    ui.label("Validation Timeout").classes("text-lg font-bold")
                    ui.label(
                        "Timeout in milliseconds per secret validation "
                        "HTTP request (per-secret, not total)."
                    ).classes("text-xs text-grey-6")

                    timeout_val = ss.get("validation_timeout_ms", 3000)
                    timeout_input = (
                        ui.number(
                            label="Timeout (ms)",
                            value=timeout_val,
                            min=500,
                            max=30000,
                            step=100,
                        )
                        .props("dense outlined")
                        .classes("w-48")
                    )

                    async def save_timeout(e):
                        try:
                            val = int(e.value)
                            if val < 500 or val > 30000:
                                ui.notify(
                                    "Timeout must be between 500 and 30000 ms",
                                    type="negative",
                                )
                                return
                        except (ValueError, TypeError):
                            ui.notify("Timeout must be a number", type="negative")
                            return
                        cfg = await run.io_bound(load_web_config)
                        sect = cfg.get("secret_scanning", {})
                        if not isinstance(sect, dict):
                            sect = {}
                        sect["validation_timeout_ms"] = val
                        cfg["secret_scanning"] = sect
                        await run.io_bound(save_web_config, cfg)
                        ui.notify(f"Validation timeout: {val} ms", type="positive")

                    timeout_input.on("blur", save_timeout)

                # --- On inactive action ---
                with ui.card().classes("w-full"):
                    ui.label("Inactive Secret Action").classes("text-lg font-bold")
                    ui.label(
                        "Action to take when a detected secret is validated "
                        "as inactive (revoked/expired). Active and unverified "
                        "secrets always block regardless of this setting."
                    ).classes("text-xs text-grey-6")

                    on_inactive_val = ss.get("on_inactive", "warn")
                    inactive_sel = ui.select(
                        options={
                            "warn": "Warn — log warning, skip block",
                            "allow": "Allow — silently skip",
                        },
                        value=on_inactive_val,
                    ).classes("w-64")

                    async def save_on_inactive(e):
                        cfg = await run.io_bound(load_web_config)
                        sect = cfg.get("secret_scanning", {})
                        if not isinstance(sect, dict):
                            sect = {}
                        sect["on_inactive"] = e.value
                        cfg["secret_scanning"] = sect
                        await run.io_bound(save_web_config, cfg)
                        ui.notify(f"Inactive action: {e.value}", type="positive")

                    inactive_sel.on_value_change(save_on_inactive)

        ui.timer(0.1, refresh, once=True)
