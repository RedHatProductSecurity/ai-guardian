"""Topic blocking configuration page."""

import json
import re

from nicegui import ui

from ai_guardian.web.components.header import create_header, create_sidebar
from ai_guardian.web.components.help_panel import add_help_button, field_help_icon
from ai_guardian.web.config_helpers import load_web_config, save_web_config


def create_topic_blocking_page(service, daemon_name: str):
    """Render opt-in topic blocking settings without implicit activation."""
    config = load_web_config() or {}
    section = config.get("topic_blocking", {})
    if not isinstance(section, dict):
        section = {}
    enabled = bool(section.get("enabled", False))
    action = section.get("action", "block")

    sidebar = create_sidebar(daemon_name, current=f"/{daemon_name}/topic-blocking")
    create_header(daemon_name, drawer=sidebar)
    with ui.column().classes("flex-grow p-6 gap-4"):
        with ui.row().classes("items-center gap-2"):
            ui.label("Topic Blocking").classes("text-2xl font-bold")
            add_help_button("topic_blocking")
        ui.label(
            "Optional organization-defined rules for sensitive topics. No topics are "
            "installed by default, and editing settings does not enable scanning."
        ).classes("text-xs text-grey-6")

        with ui.card().classes("w-full"):
            with ui.row().classes("items-center gap-1"):
                ui.label("Configuration").classes("text-lg font-bold")
                field_help_icon("topic_blocking")
            enable = ui.switch("Enable topic blocking", value=enabled)
            ui.label("Explicit opt-in is required; the default is disabled.").classes(
                "text-xs text-grey-6"
            )
            action_select = ui.select(
                ["block", "warn", "log", "ask"],
                label="Global action",
                value=action if action in {"block", "warn", "log", "ask"} else "block",
            ).classes("w-48")
            field_help_icon("topic_blocking.action")

        topics_area = ui.textarea(
            label="Denied topics (JSON list of name, patterns, action, and optional message)",
            value=json.dumps(section.get("topics", []), indent=2),
        ).classes("w-full font-mono text-sm")
        field_help_icon("topic_blocking.topics")
        ui.label(
            "Each configured topic is denied when enabled. Allowlist regexes below "
            "are exceptions for approved content."
        ).classes("text-xs text-grey-6")
        files_area = ui.textarea(
            label="Ignored file globs (JSON list)",
            value=json.dumps(section.get("ignore_files", []), indent=2),
        ).classes("w-full font-mono text-sm")
        field_help_icon("topic_blocking.ignore_files")
        tools_area = ui.textarea(
            label="Ignored tools (JSON list)",
            value=json.dumps(section.get("ignore_tools", []), indent=2),
        ).classes("w-full font-mono text-sm")
        field_help_icon("topic_blocking.ignore_tools")
        allowlist_area = ui.textarea(
            label="Allowlist regexes (JSON list)",
            value=json.dumps(section.get("allowlist_patterns", []), indent=2),
        ).classes("w-full font-mono text-sm")
        field_help_icon("topic_blocking.allowlist_patterns")

        def parse_list(area, label):
            try:
                value = json.loads(area.value or "[]")
            except json.JSONDecodeError as exc:
                raise ValueError(f"{label} must be valid JSON: {exc.msg}") from exc
            if not isinstance(value, list):
                raise ValueError(f"{label} must be a JSON list")
            return value

        def save():
            try:
                topics = parse_list(topics_area, "Topics")
                for topic in topics:
                    if not isinstance(topic, dict) or not topic.get("name"):
                        raise ValueError("Each topic needs a name and patterns")
                    if (
                        not isinstance(topic.get("patterns"), list)
                        or not topic["patterns"]
                    ):
                        raise ValueError(f"Topic {topic['name']} needs patterns")
                    topic_action = topic.get("action", action_select.value)
                    if topic_action not in {"block", "warn", "log", "ask"}:
                        raise ValueError(f"Invalid action for topic {topic['name']}")
                    for pattern in topic["patterns"]:
                        re.compile(pattern)
                files = parse_list(files_area, "Ignored files")
                tools = parse_list(tools_area, "Ignored tools")
                allowlist = parse_list(allowlist_area, "Allowlist patterns")
                for pattern in allowlist:
                    re.compile(pattern)
                updated = load_web_config() or {}
                updated["topic_blocking"] = {
                    "enabled": bool(enable.value),
                    "action": action_select.value,
                    "topics": topics,
                    "ignore_files": files,
                    "ignore_tools": tools,
                    "allowlist_patterns": allowlist,
                }
                save_web_config(updated)
                ui.notify("Topic blocking settings saved.", type="positive")
            except (ValueError, re.error) as exc:
                ui.notify(str(exc), type="negative")

        ui.button("Save", on_click=save).classes("mt-2")
