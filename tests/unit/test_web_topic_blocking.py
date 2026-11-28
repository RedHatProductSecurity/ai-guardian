"""Web Console contract checks for topic blocking."""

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
