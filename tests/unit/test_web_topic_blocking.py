"""Web Console contract checks for topic blocking."""

import json
from copy import deepcopy
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")


def test_topic_blocking_page_and_navigation_are_registered():
    from ai_guardian.web.pages.topic_blocking import create_topic_blocking_page
    from ai_guardian.web.pages.dashboard import FEATURE_PAGE_SLUGS
    from ai_guardian.web.pages.global_settings import FEATURE_ACTIONS

    assert callable(create_topic_blocking_page)
    assert FEATURE_PAGE_SLUGS["topic_blocking"] == "topic-blocking"
    assert FEATURE_ACTIONS["topic_blocking"] == {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "warn": "Warn",
        "log": "Log",
    }


def test_topic_blocking_defaults_are_explicitly_opt_in():
    from ai_guardian.config.loaders import _TOPIC_BLOCKING_DEFAULTS

    assert _TOPIC_BLOCKING_DEFAULTS == {
        "enabled": False,
        "action": "block",
        "topics": [],
        "ignore_files": [],
        "ignore_tools": [],
        "allowlist_patterns": [],
    }


@pytest.mark.parametrize(
    ("config", "expected"),
    [
        ({}, False),
        ({"topic_blocking": {}}, False),
        ({"topic_blocking": {"topics": [{"name": "internal"}]}}, False),
        ({"topic_blocking": {"enabled": False}}, False),
        ({"topic_blocking": {"enabled": True}}, True),
    ],
)
def test_feature_summaries_require_explicit_topic_opt_in(config, expected):
    from ai_guardian.web.pages.dashboard import _get_feature_status
    from ai_guardian.web.pages.global_settings import _get_enabled

    assert _get_feature_status(config, "topic_blocking") is expected
    assert _get_enabled(config, "topic_blocking") == (expected, None, "")
    assert _get_feature_status(config, "secret_scanning") is True
    assert _get_enabled(config, "secret_scanning") == (True, None, "")


@pytest.mark.parametrize(
    ("previous_daemon", "previous_project", "selected_daemon", "selected_project"),
    [
        ("", "", "remote", ""),
        ("local", "/old-project", "remote", "/selected-project"),
        ("remote", "/old-project", "remote", "/selected-project"),
        ("remote", "/old-project", "local", ""),
    ],
)
def test_topic_page_loads_and_saves_selected_target(
    monkeypatch,
    previous_daemon,
    previous_project,
    selected_daemon,
    selected_project,
):
    """Routing must be initialized before form values are loaded, not only on save."""
    from ai_guardian.web import config_helpers
    from ai_guardian.web.pages import topic_blocking

    selected_config = {
        "topic_blocking": {
            "enabled": True,
            "action": "warn",
            "topics": [{"name": "selected", "patterns": ["SELECTED_TOPIC"]}],
            "ignore_files": ["selected/*.md"],
            "ignore_tools": ["SelectedTool"],
            "allowlist_patterns": ["APPROVED"],
        },
        "untouched": "selected-target-value",
    }
    previous_config = {
        "topic_blocking": {
            "enabled": False,
            "action": "block",
            "topics": [{"name": "previous", "patterns": ["PREVIOUS_TOPIC"]}],
        }
    }
    target = SimpleNamespace(name=selected_daemon, runtime=selected_daemon)
    service = Mock()
    service.get_target_by_name.side_effect = lambda name: (
        target if name == selected_daemon else SimpleNamespace(name=name)
    )
    service.get_config_scoped.side_effect = lambda target, scope, project_dir=None: (
        deepcopy(selected_config)
        if (target.name, project_dir or "") == (selected_daemon, selected_project)
        else deepcopy(previous_config)
    )
    service.write_config_bulk.return_value = {"status": "success"}
    monkeypatch.setattr(config_helpers, "_daemon_service", service)
    monkeypatch.setattr(config_helpers, "_current_daemon_name", previous_daemon)
    monkeypatch.setattr(config_helpers, "_current_project_dir", previous_project)
    monkeypatch.setattr(config_helpers, "is_web_config_read_only", lambda: False)
    monkeypatch.setattr(config_helpers, "_invalidate_config_cache_after_save", Mock())

    def initialize_header(daemon_name, **_kwargs):
        config_helpers.set_current_daemon_name(daemon_name)
        config_helpers.set_current_project_dir(selected_project)

    monkeypatch.setattr(topic_blocking, "create_header", initialize_header)
    monkeypatch.setattr(topic_blocking, "create_sidebar", Mock())
    monkeypatch.setattr(topic_blocking, "add_help_button", Mock())
    monkeypatch.setattr(topic_blocking, "field_help_icon", Mock())
    ui = MagicMock()

    def element(*_args, value=None, **_kwargs):
        widget = MagicMock()
        widget.value = value
        widget.classes.return_value = widget
        return widget

    for name in ("column", "row", "card", "label", "switch", "select", "textarea"):
        getattr(ui, name).side_effect = element
    monkeypatch.setattr(topic_blocking, "ui", ui)

    topic_blocking.create_topic_blocking_page(service, selected_daemon)

    assert service.get_config_scoped.call_args.args == (target, "merged")
    assert service.get_config_scoped.call_args.kwargs == {
        "project_dir": selected_project or None
    }
    assert ui.switch.call_args.kwargs["value"] is True
    assert ui.select.call_args.kwargs["value"] == "warn"
    assert json.loads(ui.textarea.call_args_list[0].kwargs["value"]) == (
        selected_config["topic_blocking"]["topics"]
    )

    ui.button.call_args.kwargs["on_click"]()

    assert service.write_config_bulk.call_args.args == (
        target,
        "project" if selected_project else "global",
        selected_config,
    )
    assert service.write_config_bulk.call_args.kwargs == (
        {"project_dir": selected_project} if selected_project else {}
    )
