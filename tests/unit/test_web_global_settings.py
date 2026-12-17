"""Tests for the configuration and CLI protection Web settings."""

import inspect

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")

from ai_guardian.web.pages.global_settings import (
    FEATURE_ACTIONS,
    _get_minimum_notification_severity,
    _get_agent_config_protection_enabled,
    _get_developer_session_enabled,
    _get_developer_session_non_blocking_findings_enabled,
    _set_agent_config_protection_enabled,
    _set_developer_session_enabled,
    _set_developer_session_non_blocking_findings_enabled,
    _get_host_agent_cli_protection_enabled,
    _set_host_agent_cli_protection_enabled,
    _save_minimum_notification_severity,
)


def test_ssrf_global_action_options_match_supported_modes():
    assert FEATURE_ACTIONS["ssrf_protection"] == {
        "block": "Block",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    }


def test_ssrf_page_schedules_initial_refresh():
    from ai_guardian.web.pages.ssrf import create_ssrf_page

    assert "ui.timer(0.1, refresh, once=True)" in inspect.getsource(create_ssrf_page)


@pytest.mark.parametrize(
    "action",
    ["block", "ask", "ask:warn", "ask:log-only", "warn", "log-only"],
)
def test_ssrf_action_selection_persists_value(monkeypatch, action):
    from ai_guardian.web.pages import global_settings

    config = {"ssrf_protection": {"enabled": True}}
    saved = []
    monkeypatch.setattr(global_settings, "load_web_config", lambda: config)
    monkeypatch.setattr(
        global_settings, "save_web_config", lambda value: saved.append(value)
    )

    global_settings._set_feature_action("ssrf_protection", action)

    assert config["ssrf_protection"]["action"] == action
    assert saved == [config]


def test_scan_pii_global_action_options_restrict_ask_fallbacks():
    from ai_guardian.web.pages.global_settings import FEATURE_ACTIONS

    assert FEATURE_ACTIONS["scan_pii"] == {
        "block": "Block",
        "ask:block": "Ask (block if headless)",
        "redact": "Redact",
        "warn": "Warn",
        "log-only": "Log Only",
    }


def test_canary_action_options_include_ask_block():
    from ai_guardian.web.pages.global_settings import FEATURE_ACTIONS

    assert FEATURE_ACTIONS["canary_detection"] == {
        "block": "Block",
        "ask:block": "Ask (block if headless)",
        "ask": "Ask (block if headless)",
        "ask:warn": "Ask (warn if headless)",
        "ask:log-only": "Ask (log-only if headless)",
        "warn": "Warn",
        "log-only": "Log Only",
    }


def test_canary_page_renders_ask_block_action(monkeypatch):
    from ai_guardian.web.pages import canary_detection

    class _Element:
        def __init__(self, value=None):
            self.value = value

        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def classes(self, *_args):
            return self

    class _FakeUI:
        def __init__(self):
            self.action_options = None

        def column(self, *_args, **_kwargs):
            return _Element()

        row = column
        card = column
        label = column
        badge = column
        switch = lambda self, *_args, **kwargs: _Element(kwargs.get("value"))
        textarea = switch
        button = column

        def select(self, options, **kwargs):
            self.action_options = options
            return _Element(kwargs.get("value"))

    fake_ui = _FakeUI()
    monkeypatch.setattr(canary_detection, "ui", fake_ui)
    monkeypatch.setattr(
        canary_detection, "create_sidebar", lambda *args, **kwargs: None
    )
    monkeypatch.setattr(canary_detection, "create_header", lambda *args, **kwargs: None)
    monkeypatch.setattr(canary_detection, "add_help_button", lambda *args: None)
    monkeypatch.setattr(canary_detection, "field_help_icon", lambda *args: None)
    monkeypatch.setattr(
        canary_detection,
        "load_web_config",
        lambda: {
            "canary_detection": {
                "enabled": False,
                "action": "ask:block",
                "tokens": [],
            }
        },
    )
    monkeypatch.setattr(canary_detection, "_load_canary_violations", lambda: 0)

    canary_detection.create_canary_detection_page(None, "test-daemon")

    assert fake_ui.action_options == [
        "block",
        "ask:block",
        "warn",
        "log-only",
        "ask",
        "ask:warn",
        "ask:log-only",
    ]


@pytest.mark.parametrize(
    ("page_module", "page_factory"),
    [
        ("config_scanner", "create_config_scanner_page"),
        ("scan_pii", "create_scan_pii_page"),
        ("exfil_detection", "create_exfil_detection_page"),
    ],
)
def test_feature_pages_render_action_mode_controls(page_module, page_factory):
    import importlib

    page = importlib.import_module(f"ai_guardian.web.pages.{page_module}")
    source = inspect.getsource(getattr(page, page_factory))

    assert 'ui.label("Action Mode")' in source
    assert "act_sel = ui.select" in source
    for action in ("ask", "ask:warn", "ask:log-only", "warn", "log-only"):
        if page_module == "scan_pii" and action in {
            "ask",
            "ask:warn",
            "ask:log-only",
        }:
            assert f'"{action}"' not in source
        else:
            assert f'"{action}"' in source


def test_developer_session_defaults_to_disabled():
    assert _get_developer_session_enabled({}) is False


def test_developer_session_reads_only_boolean_true():
    assert (
        _get_developer_session_enabled({"developer_session": {"enabled": True}}) is True
    )
    assert (
        _get_developer_session_enabled({"developer_session": {"enabled": "true"}})
        is False
    )


def test_developer_session_save_preserves_other_config():
    config = {"permissions": {"enabled": True}}

    updated = _set_developer_session_enabled(config, True)

    assert updated is config
    assert updated["permissions"] == {"enabled": True}
    assert updated["developer_session"] == {"enabled": True}


def test_developer_session_save_coerces_switch_value():
    config = {}

    _set_developer_session_enabled(config, 0)

    assert config["developer_session"]["enabled"] is False


def test_non_blocking_findings_defaults_off_and_requires_boolean_true():
    assert _get_developer_session_non_blocking_findings_enabled({}) is False
    assert (
        _get_developer_session_non_blocking_findings_enabled(
            {"developer_session": {"non_blocking_findings": True}}
        )
        is True
    )
    assert (
        _get_developer_session_non_blocking_findings_enabled(
            {"developer_session": {"non_blocking_findings": "true"}}
        )
        is False
    )


def test_non_blocking_findings_save_preserves_cli_access_and_other_config():
    config = {
        "permissions": {"enabled": True},
        "developer_session": {"enabled": True},
    }

    updated = _set_developer_session_non_blocking_findings_enabled(config, True)

    assert updated is config
    assert updated["permissions"] == {"enabled": True}
    assert updated["developer_session"] == {
        "enabled": True,
        "non_blocking_findings": True,
    }


def test_agent_config_protection_defaults_enabled_and_requires_boolean_false():
    assert _get_agent_config_protection_enabled({}) is True
    assert (
        _get_agent_config_protection_enabled(
            {"agent_config_protection": {"enabled": "false"}}
        )
        is True
    )
    assert (
        _get_agent_config_protection_enabled(
            {"agent_config_protection": {"enabled": False}}
        )
        is False
    )


def test_agent_config_protection_save_preserves_other_config():
    config = {"permissions": {"enabled": False}}

    updated = _set_agent_config_protection_enabled(config, False)

    assert updated is config
    assert updated["permissions"] == {"enabled": False}
    assert updated["agent_config_protection"] == {"enabled": False}


def test_host_agent_cli_protection_defaults_enabled_and_requires_boolean_false():
    assert _get_host_agent_cli_protection_enabled({}) is True
    assert (
        _get_host_agent_cli_protection_enabled(
            {"self_protection": {"block_host_agent_cli": "false"}}
        )
        is True
    )
    assert (
        _get_host_agent_cli_protection_enabled(
            {"self_protection": {"block_host_agent_cli": False}}
        )
        is False
    )


def test_host_agent_cli_protection_save_preserves_other_config():
    config = {"permissions": {"enabled": False}}

    updated = _set_host_agent_cli_protection_enabled(config, False)

    assert updated is config
    assert updated["permissions"] == {"enabled": False}
    assert updated["self_protection"] == {"block_host_agent_cli": False}


def test_minimum_notification_severity_defaults_to_critical_and_reads_global_value():
    assert _get_minimum_notification_severity({}) == "critical"
    assert (
        _get_minimum_notification_severity(
            {"violation_notifications": {"minimum_severity": "warning"}}
        )
        == "warning"
    )
    assert (
        _get_minimum_notification_severity(
            {"violation_notifications": {"minimum_severity": "none"}}
        )
        == "critical"
    )


def test_minimum_notification_severity_save_is_global_and_normalized(monkeypatch):
    saved = []
    monkeypatch.setattr(
        "ai_guardian.web.pages.global_settings.save_web_config_value",
        lambda *args, **kwargs: saved.append((args, kwargs)) or True,
    )

    assert _save_minimum_notification_severity("HIGH") is True

    assert saved == [
        (
            ("violation_notifications", "minimum_severity", "high"),
            {"scope": "global"},
        )
    ]
