"""Unit tests for private, at-most-once violation notification delivery."""

from unittest.mock import Mock
from concurrent.futures import ThreadPoolExecutor
import logging
import os
import queue
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

import pytest

from ai_guardian.violations import notifications
from ai_guardian.violations.notifications import (
    NotificationStore,
    ViolationNotificationService,
    safe_event_id,
)


def _service(
    path,
    *,
    settings=None,
    smtp=None,
    desktop_sender=None,
    background=False,
    daemon_name=None,
):
    effective_settings = {
        "minimum_severity": "info",
        "by_type": {},
        "email": {"recipient": ""},
    }
    if isinstance(settings, dict):
        effective_settings.update(settings)
    return ViolationNotificationService(
        effective_settings,
        smtp or {},
        store=NotificationStore(path),
        desktop_sender=desktop_sender,
        background=background,
        daemon_name=daemon_name or "local-daemon",
    )


def test_local_alert_is_minimal_and_independent_of_history_storage(tmp_path):
    sent = []
    service = _service(
        tmp_path / "notifications.sqlite3",
        desktop_sender=lambda title, message: sent.append((title, message)) or True,
    )

    event_id = service.notify_local(
        "secret_detected", "critical", "viol_0123456789abcdef"
    )

    assert event_id == "viol_0123456789abcdef"
    assert sent == [
        (
            "AI Guardian violation: Sensitive finding",
            "Severity: critical\n"
            "Protection outcome: Unknown\n"
            "Action taken: Unknown\n"
            "Redaction status: Not redacted\n"
            "Originating daemon: local-daemon",
        )
    ]
    event = service.store.recent_local_events()[0]
    assert event == {
        "id": "viol_0123456789abcdef",
        "timestamp": event["timestamp"],
        "category": "Sensitive finding",
        "violation_type": "secret_detected",
        "severity": "critical",
        "action_taken": "unknown",
        "redaction_status": "not_redacted",
        "allow_reason": "unknown",
        "source_daemon": "local-daemon",
        "delivery": {"desktop": "delivered", "email": "not_configured"},
    }
    assert "blocked" not in event
    assert "context" not in event
    assert "scanned content" not in repr(event)


def test_blocked_alert_explains_that_protection_was_applied(tmp_path):
    sent = []
    service = _service(
        tmp_path / "notifications.sqlite3",
        desktop_sender=lambda title, message: sent.append((title, message)) or True,
    )

    service.notify_local(
        "secret_detected",
        "critical",
        "viol_0123456789abcdef",
        action_taken="block",
        redaction_status="not_redacted",
        allow_reason="unknown",
    )

    assert sent == [
        (
            "AI Guardian violation: Sensitive finding",
            "Severity: critical\n"
            "Protection outcome: Applied (operation blocked)\n"
            "Action taken: Blocked\n"
            "Redaction status: Not redacted (content withheld by blocking)\n"
            "Originating daemon: local-daemon",
        )
    ]
    event = service.store.recent_local_events()[0]
    assert event["action_taken"] == "block"
    assert event["redaction_status"] == "not_redacted"


@pytest.mark.parametrize(
    ("action_taken", "redaction_status", "protection_label", "action_label"),
    [
        ("warn", "not_applicable", "Not applied (warning only)", "Warned"),
        ("log", "not_applicable", "Not applied (logged only)", "Logged"),
        ("allow", "not_applicable", "Not applied (allowed)", "Allowed"),
        ("allow", "redacted", "Applied (content redacted)", "Allowed"),
    ],
)
def test_alert_copy_distinguishes_non_blocking_and_redacted_outcomes(
    tmp_path, action_taken, redaction_status, protection_label, action_label
):
    sent = []
    service = _service(
        tmp_path / f"notifications-{action_taken}-{redaction_status}.sqlite3",
        desktop_sender=lambda title, message: sent.append((title, message)) or True,
    )

    service.notify_local(
        "prompt_injection",
        "high",
        None,
        action_taken=action_taken,
        redaction_status=redaction_status,
    )

    assert len(sent) == 1
    assert f"Protection outcome: {protection_label}" in sent[0][1]
    assert f"Action taken: {action_label}" in sent[0][1]


def test_default_desktop_transport_receives_local_click_target(tmp_path, monkeypatch):
    sender = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.tray.notifications.show_notification", sender)
    service = _service(
        tmp_path / "notifications.sqlite3",
        daemon_name="local daemon/one",
    )

    service.notify_local("ssrf_blocked", "high", "viol_0123456789abcdef")

    assert sender.call_args.args[0] == "AI Guardian violation: SSRF blocked"
    assert sender.call_args.kwargs["wait"] is True
    assert sender.call_args.kwargs["click_target"] == (
        "local daemon/one",
        "viol_0123456789abcdef",
    )


def test_default_desktop_transport_receives_remote_source_click_target(
    tmp_path, monkeypatch
):
    sender = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.tray.notifications.show_notification", sender)
    service = _service(tmp_path / "notifications.sqlite3")
    event = {
        "id": "viol_abcdef0123456789",
        "timestamp": "2026-11-02T12:00:00Z",
        "category": "Prompt injection",
        "violation_type": "prompt_injection",
        "severity": "high",
        "source_daemon": "remote / one",
        "delivery": {"desktop": "failed", "email": "not_configured"},
    }

    assert service.relay_remote_event("a" * 64, event) is True
    assert sender.call_args.kwargs["click_target"] == (
        "remote / one",
        "viol_abcdef0123456789",
    )


def test_remote_relay_binds_click_route_to_discovered_target_name(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    from ai_guardian.daemon.notification_relay import (
        relay_remote_violation_notifications,
    )

    sender = Mock(return_value=True)
    service = _service(tmp_path / "notifications.sqlite3", desktop_sender=sender)
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda _cls: service),
    )
    target = SimpleNamespace(
        name="trusted remote",
        runtime="manual",
        status="running",
        url="https://remote.example",
    )

    class Client:
        def get_violations(self, _target, limit):
            assert limit == 1000
            return {
                "notification_events": [
                    {
                        "id": "viol_0123456789abcdef",
                        "category": "Sensitive finding",
                        "violation_type": "secret_detected",
                        "severity": "high",
                        "source_daemon": "untrusted remote name",
                        "delivery": {"desktop": "failed"},
                    }
                ],
                "violations": [],
            }

    assert relay_remote_violation_notifications(Client(), [target]) == 1
    sender.assert_called_once_with(
        "AI Guardian violation: Sensitive finding",
        "Severity: high\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Not redacted\n"
        "Originating daemon: trusted remote",
    )


def test_violation_detail_url_quotes_daemon_and_opaque_id():
    from ai_guardian.tray.menu import build_violation_detail_url

    assert build_violation_detail_url(
        "remote / one?prod", "viol_0123456789abcdef", 35931
    ) == (
        "http://127.0.0.1:35931/remote%20%2F%20one%3Fprod/violation-detail"
        "?id=viol_0123456789abcdef"
    )


def test_open_violation_detail_fails_closed_without_console_or_browser(
    tmp_path, monkeypatch
):
    from ai_guardian.tray.menu import open_violation_detail

    monkeypatch.setattr("ai_guardian.config.utils.get_state_dir", lambda: tmp_path)
    browser = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url", browser)

    assert open_violation_detail("remote / one", "viol_0123456789abcdef") is False
    browser.assert_not_called()


def test_open_violation_detail_returns_browser_failure_without_retry(
    tmp_path, monkeypatch
):
    from ai_guardian.tray.menu import open_violation_detail

    (tmp_path / "web-console.port").write_text("35931")
    monkeypatch.setattr("ai_guardian.config.utils.get_state_dir", lambda: tmp_path)
    monkeypatch.setattr(
        "ai_guardian.tray.menu._is_web_console_ready", lambda _port: True
    )
    browser = Mock(return_value=False)
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url", browser)

    assert open_violation_detail("remote / one", "viol_0123456789abcdef") is False
    browser.assert_called_once_with(
        "http://127.0.0.1:35931/remote%20%2F%20one/violation-detail"
        "?id=viol_0123456789abcdef"
    )


def test_open_violation_detail_does_not_launch_against_stale_port_marker(
    tmp_path, monkeypatch
):
    from ai_guardian.tray.menu import open_violation_detail

    (tmp_path / "web-console.port").write_text("35931")
    monkeypatch.setattr("ai_guardian.config.utils.get_state_dir", lambda: tmp_path)
    monkeypatch.setattr(
        "ai_guardian.tray.menu._is_web_console_ready", lambda _port: False
    )
    browser = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url", browser)

    assert open_violation_detail("remote / one", "viol_0123456789abcdef") is False
    browser.assert_not_called()


def test_missing_type_preferences_keep_audit_events_quiet():
    preferences = notifications.get_notification_preferences({})

    assert set(preferences) == set(notifications.VIOLATION_NOTIFICATION_TYPES)
    assert preferences["annotation_suppressed"] == {
        "desktop": False,
        "email": False,
    }
    assert preferences["prompt_injection"] == {"desktop": True, "email": False}


def test_explicit_audit_preferences_override_quiet_default():
    preferences = notifications.get_notification_preferences(
        {
            "by_type": {
                "annotation_suppressed": {"desktop": True, "email": True},
            }
        }
    )

    assert preferences["annotation_suppressed"] == {"desktop": True, "email": True}


def test_missing_minimum_severity_defaults_to_critical():
    assert notifications.get_minimum_notification_severity({}) == "critical"
    assert (
        notifications.get_minimum_notification_severity({"minimum_severity": "warning"})
        == "warning"
    )
    assert (
        notifications.get_minimum_notification_severity(
            {"minimum_severity": "unsupported"}
        )
        == "critical"
    )


def test_service_uses_critical_default_for_omitted_threshold(tmp_path):
    sender = Mock(return_value=True)
    service = ViolationNotificationService(
        {"by_type": {}, "email": {"recipient": ""}},
        store=NotificationStore(tmp_path / "notifications.sqlite3"),
        desktop_sender=sender,
        background=False,
    )

    service.notify_local("tool_permission", "high", "viol_0123456789abcdef")

    sender.assert_not_called()
    assert service.store.recent_local_events()[0]["delivery"] == {
        "desktop": "local_disabled",
        "email": "local_disabled",
    }


@pytest.mark.parametrize(
    ("minimum", "severity", "expected_delivery"),
    [
        ("critical", "critical", "delivered"),
        ("critical", "high", "local_disabled"),
        ("high", "high", "delivered"),
        ("high", "warning", "local_disabled"),
        ("warning", "warning", "delivered"),
        ("warning", "info", "local_disabled"),
        ("info", "info", "delivered"),
        ("info", "none", "local_disabled"),
    ],
)
def test_minimum_severity_filters_local_delivery(
    tmp_path, minimum, severity, expected_delivery
):
    sender = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={"minimum_severity": minimum, "by_type": {}, "email": {}},
        desktop_sender=sender,
    )

    service.notify_local("tool_permission", severity, "viol_0123456789abcdef")

    event = service.store.recent_local_events()[0]
    assert event["severity"] == severity
    assert event["delivery"]["desktop"] == expected_delivery
    if expected_delivery == "delivered":
        sender.assert_called_once()
    else:
        sender.assert_not_called()


def test_legacy_notification_labels_are_normalized_before_threshold_filtering(tmp_path):
    sender = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={"minimum_severity": "warning", "by_type": {}, "email": {}},
        desktop_sender=sender,
    )

    service.notify_local("tool_permission", "medium", "viol_0123456789abcdef")

    event = service.store.recent_local_events()[0]
    assert event["severity"] == "warning"
    assert event["delivery"]["desktop"] == "delivered"
    sender.assert_called_once()


def test_minimum_severity_applies_to_desktop_and_email_together(tmp_path, monkeypatch):
    email_sender = Mock(return_value="delivered")
    monkeypatch.setattr(notifications, "_send_email_notification", email_sender)
    sender = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={
            "minimum_severity": "high",
            "by_type": {"tool_permission": {"desktop": True, "email": True}},
            "email": {"recipient": "alerts@example.org"},
        },
        smtp={
            "smtp_host": "mail.example.org",
            "smtp_port": 587,
            "smtp_tls": True,
            "auth": {"method": "none"},
        },
        desktop_sender=sender,
    )

    service.notify_local("tool_permission", "warning", "viol_0123456789abcdef")

    event = service.store.recent_local_events()[0]
    assert event["delivery"] == {"desktop": "local_disabled", "email": "local_disabled"}
    sender.assert_not_called()
    email_sender.assert_not_called()


def test_per_type_preferences_control_local_channels(tmp_path, monkeypatch):
    email_sender = Mock(return_value="delivered")
    monkeypatch.setattr(notifications, "_send_email_notification", email_sender)
    smtp = {
        "smtp_host": "mail.example.org",
        "smtp_port": 587,
        "smtp_tls": True,
        "auth": {"method": "none"},
    }
    desktop_sender = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={
            "by_type": {
                "secret_detected": {"desktop": False, "email": True},
                "prompt_injection": {"desktop": False, "email": False},
            },
            "email": {"recipient": "alerts@example.org"},
        },
        smtp=smtp,
        desktop_sender=desktop_sender,
    )

    service.notify_local("secret_detected", "high", "viol_0123456789abcdef")
    service.notify_local("prompt_injection", "high", "viol_abcdef0123456789")
    service.notify_local("tool_permission", "high", "viol_1234567890abcdef")

    assert email_sender.call_count == 1
    assert email_sender.call_args.args[0]["violation_type"] == "secret_detected"
    desktop_sender.assert_called_once_with(
        "AI Guardian violation: Tool permission",
        "Severity: high\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Not applicable\n"
        "Originating daemon: local-daemon",
    )
    deliveries = {
        event["violation_type"]: event["delivery"]
        for event in service.store.recent_local_events()
    }
    assert deliveries["secret_detected"] == {
        "desktop": "not_configured",
        "email": "delivered",
    }
    assert deliveries["prompt_injection"] == {
        "desktop": "not_configured",
        "email": "not_configured",
    }
    assert deliveries["tool_permission"] == {
        "desktop": "delivered",
        "email": "not_configured",
    }


def test_annotation_suppression_is_quiet_but_remains_in_local_outbox(tmp_path):
    sender = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        desktop_sender=sender,
    )

    service.notify_local(
        "annotation_suppressed",
        "info",
        "viol_0123456789abcdef",
        action_taken="log",
        redaction_status="not_applicable",
    )

    sender.assert_not_called()
    event = service.store.recent_local_events()[0]
    assert event["action_taken"] == "log"
    assert event["redaction_status"] == "not_applicable"
    assert event["delivery"] == {
        "desktop": "not_configured",
        "email": "not_configured",
    }


def test_explicit_annotation_suppression_alert_keeps_logged_outcome(tmp_path):
    sender = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={
            "by_type": {"annotation_suppressed": {"desktop": True, "email": False}}
        },
        desktop_sender=sender,
    )

    service.notify_local(
        "annotation_suppressed",
        "info",
        "viol_abcdef0123456789",
        action_taken="log",
        redaction_status="not_applicable",
    )

    sender.assert_called_once()
    assert "Protection outcome: Not applied (logged only)" in sender.call_args.args[1]
    assert "Action taken: Logged" in sender.call_args.args[1]


def test_legacy_global_settings_preserve_disabled_intent():
    disabled = notifications.get_notification_preferences(
        {
            "enabled": False,
            "channels": {"desktop": True, "email": True},
            "by_type": {"tool_permission": {"desktop": True, "email": True}},
        }
    )
    assert all(
        settings == {"desktop": False, "email": False} for settings in disabled.values()
    )

    legacy_channels = notifications.get_notification_preferences(
        {
            "enabled": True,
            "channels": {"desktop": False, "email": True},
        }
    )
    assert all(
        settings == {"desktop": False, "email": True}
        for settings in legacy_channels.values()
    )


def test_legacy_global_channels_still_apply_to_audit_events():
    preferences = notifications.get_notification_preferences(
        {"enabled": True, "channels": {"desktop": True, "email": False}}
    )

    assert preferences["annotation_suppressed"] == {
        "desktop": True,
        "email": False,
    }


def test_notification_store_adds_violation_type_to_existing_outbox(tmp_path):
    path = tmp_path / "notifications.sqlite3"
    connection = sqlite3.connect(path)
    connection.execute(
        "CREATE TABLE notification_events ("
        "event_key TEXT PRIMARY KEY, namespace TEXT NOT NULL, "
        "event_id TEXT NOT NULL, occurred_at TEXT NOT NULL, "
        "category TEXT NOT NULL, severity TEXT NOT NULL, "
        "source_daemon TEXT NOT NULL, created_at REAL NOT NULL)"
    )
    connection.commit()
    connection.close()
    os.chmod(path, 0o600)

    connection = NotificationStore(path)._connect()
    try:
        columns = {
            row["name"]
            for row in connection.execute("PRAGMA table_info(notification_events)")
        }
    finally:
        connection.close()

    assert "violation_type" in columns
    assert "action_taken" in columns
    assert "redaction_status" in columns


def test_local_retry_does_not_send_same_channel_twice(tmp_path):
    send = Mock(return_value=True)
    service = _service(tmp_path / "notifications.sqlite3", desktop_sender=send)
    event_id = "viol_abcdef0123456789"

    service.notify_local("tool_permission", "high", event_id)
    service.notify_local("tool_permission", "high", event_id)

    send.assert_called_once()
    assert len(service.store.recent_local_events()) == 1


def test_direct_hook_handoff_persists_before_starting_worker(tmp_path, monkeypatch):
    service = _service(tmp_path / "notifications.sqlite3")
    spawned = []
    notification_queue = queue.Queue(maxsize=2)

    def start_worker(event_id):
        pending = service.store.pending_local_event(event_id)
        assert pending is not None
        spawned.append(event_id)
        return True

    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda cls, **_kwargs: service),
    )
    monkeypatch.setattr(notifications, "_spawn_notification_worker", start_worker)
    monkeypatch.setattr(notifications, "_NOTIFICATION_QUEUE", notification_queue)

    with notifications.direct_hook_notification_handoff():
        assert notifications.schedule_violation_notification(
            "tool_permission", "high", "viol_0123456789abcdef"
        )

    assert spawned == ["viol_0123456789abcdef"]
    assert notification_queue.empty()
    assert service.store.recent_local_events()[0]["delivery"]["desktop"] == "pending"


def test_direct_hook_handoff_honors_per_type_preferences(tmp_path, monkeypatch):
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={"by_type": {"secret_detected": {"desktop": False, "email": False}}},
    )
    spawned = Mock(return_value=True)
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda cls, **_kwargs: service),
    )
    monkeypatch.setattr(notifications, "_spawn_notification_worker", spawned)

    with notifications.direct_hook_notification_handoff():
        assert notifications.schedule_violation_notification(
            "secret_detected", "high", "viol_0123456789abcdef"
        )

    spawned.assert_not_called()
    event = service.store.recent_local_events()[0]
    assert event["violation_type"] == "secret_detected"
    assert event["delivery"] == {
        "desktop": "not_configured",
        "email": "not_configured",
    }


def test_direct_hook_handoff_keeps_annotation_audit_quiet(tmp_path, monkeypatch):
    service = _service(tmp_path / "notifications.sqlite3")
    spawned = Mock(return_value=True)
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda cls, **_kwargs: service),
    )
    monkeypatch.setattr(notifications, "_spawn_notification_worker", spawned)

    with notifications.direct_hook_notification_handoff():
        assert notifications.schedule_violation_notification(
            "annotation_suppressed",
            "info",
            "viol_0123456789abcdef",
            action_taken="log",
            redaction_status="not_applicable",
        )

    spawned.assert_not_called()
    event = service.store.recent_local_events()[0]
    assert event["action_taken"] == "log"
    assert event["delivery"] == {
        "desktop": "not_configured",
        "email": "not_configured",
    }


def test_direct_hook_handoff_suppresses_below_minimum_without_starting_worker(
    tmp_path, monkeypatch
):
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={"minimum_severity": "high"},
    )
    spawned = Mock(return_value=True)
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda cls, **_kwargs: service),
    )
    monkeypatch.setattr(notifications, "_spawn_notification_worker", spawned)

    with notifications.direct_hook_notification_handoff():
        assert notifications.schedule_violation_notification(
            "tool_permission", "warning", "viol_0123456789abcdef"
        )

    spawned.assert_not_called()
    event = service.store.recent_local_events()[0]
    assert event["severity"] == "warning"
    assert event["delivery"] == {
        "desktop": "local_disabled",
        "email": "local_disabled",
    }


def test_pending_worker_rechecks_current_minimum_severity(tmp_path):
    path = tmp_path / "notifications.sqlite3"
    initial = _service(path, settings={"minimum_severity": "info"})
    event_id, created, has_pending = initial.persist_local(
        "tool_permission", "high", "viol_0123456789abcdef"
    )
    assert created is True
    assert has_pending is True

    sender = Mock(return_value=True)
    current = ViolationNotificationService(
        {"minimum_severity": "critical"},
        store=NotificationStore(path),
        desktop_sender=sender,
        background=False,
    )

    assert current.dispatch_pending_local_event(event_id) is True
    sender.assert_not_called()
    assert current.store.recent_local_events()[0]["delivery"]["desktop"] == (
        "local_disabled"
    )


def test_detached_worker_delivers_persisted_event_once(tmp_path):
    sent = []
    service = _service(
        tmp_path / "notifications.sqlite3",
        desktop_sender=lambda title, message: sent.append((title, message)) or True,
    )
    event_id, created, has_pending_channels = service.persist_local(
        "tool_permission", "high", "viol_0123456789abcdef"
    )

    assert created is True
    assert has_pending_channels is True
    assert service.dispatch_pending_local_event(event_id) is True
    assert service.dispatch_pending_local_event(event_id) is False
    assert sent == [
        (
            "AI Guardian violation: Tool permission",
            "Severity: high\n"
            "Protection outcome: Unknown\n"
            "Action taken: Unknown\n"
            "Redaction status: Not applicable\n"
            "Originating daemon: local-daemon",
        )
    ]
    assert service.store.recent_local_events()[0]["delivery"]["desktop"] == "delivered"


def test_normal_notification_handoff_remains_async(monkeypatch):
    notification_queue = queue.Queue(maxsize=2)
    monkeypatch.setattr(notifications, "_NOTIFICATION_QUEUE", notification_queue)
    monkeypatch.setattr(notifications, "_DISPATCHER_STARTED", True)

    assert notifications.schedule_violation_notification(
        "tool_permission", "high", "viol_0123456789abcdef"
    )
    assert notification_queue.get_nowait() == (
        "tool_permission",
        "high",
        "viol_0123456789abcdef",
        None,
        None,
        None,
    )


def test_notification_worker_launch_is_detached_and_does_not_inherit_hook_pipes(
    monkeypatch,
):
    calls = []
    monkeypatch.setattr(
        notifications.subprocess,
        "Popen",
        lambda command, **options: calls.append((command, options)),
    )

    assert notifications._spawn_notification_worker("viol_0123456789abcdef")

    command, options = calls[0]
    assert command[-2:] == [
        "ai_guardian.violations.notification_worker",
        "viol_0123456789abcdef",
    ]
    assert "-E" in command
    assert options["stdin"] is notifications.subprocess.DEVNULL
    assert options["stdout"] is notifications.subprocess.DEVNULL
    assert options["stderr"] is notifications.subprocess.DEVNULL
    assert options["close_fds"] is True
    assert options["cwd"] == str(Path(notifications.__file__).resolve().parents[2])
    if notifications.os.name == "nt":
        assert options["creationflags"]
    else:
        assert options["start_new_session"] is True


def test_notification_outbox_prunes_expired_events_on_read(tmp_path):
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={"enabled": False},
    )
    service.notify_local("tool_permission", "warning", "viol_abcdef0123456789")
    connection = service.store._connect()
    try:
        connection.execute(
            "UPDATE notification_events SET created_at = 0 WHERE event_id = ?",
            ("viol_abcdef0123456789",),
        )
        connection.commit()
    finally:
        connection.close()

    assert service.store.recent_local_events() == []


def test_violation_alert_invocation_is_independent_of_history_logging(
    tmp_path, monkeypatch
):
    from ai_guardian.violations.logger import ViolationLogger

    notify = Mock()
    monkeypatch.setattr(ViolationLogger, "_notify_violation", notify)
    logger = ViolationLogger(
        log_path=tmp_path / "violations.jsonl",
        config={"enabled": False, "log_types": []},
    )

    logger.log_violation(
        "prompt_injection",
        blocked={},
        context={},
        violation_id="viol_abcdef0123456789",
    )

    notify.assert_called_once_with(
        "prompt_injection",
        "warning",
        "viol_abcdef0123456789",
        action_taken="allow",
        redaction_status="not_applicable",
        allow_reason="policy_allow",
    )
    assert not (tmp_path / "violations.jsonl").exists()


def test_violation_alert_carries_effective_block_outcome(tmp_path, monkeypatch):
    from ai_guardian.violations.logger import ViolationLogger

    notify = Mock()
    monkeypatch.setattr(ViolationLogger, "_notify_violation", notify)
    logger = ViolationLogger(
        log_path=tmp_path / "violations.jsonl",
        config={"enabled": False, "log_types": []},
    )

    logger.log_violation(
        "secret_detected",
        blocked={"file_path": "src/config.py"},
        context={},
        action_taken="block",
        redaction_status="not_redacted",
        allow_reason="unknown",
        violation_id="viol_0123456789abcdef",
    )

    notify.assert_called_once_with(
        "secret_detected",
        "warning",
        "viol_0123456789abcdef",
        action_taken="block",
        redaction_status="not_redacted",
        allow_reason="unknown",
    )


def test_remote_success_suppresses_local_duplicate(tmp_path):
    event_id = "viol_0123456789abcdef"
    remote = _service(
        tmp_path / "remote.sqlite3",
        desktop_sender=lambda *_args: True,
        daemon_name="remote-daemon",
    )
    remote.notify_local("directory_blocking", "high", event_id)
    remote_event = remote.store.recent_local_events()[0]

    local_send = Mock(return_value=True)
    local = _service(tmp_path / "local.sqlite3", desktop_sender=local_send)
    assert local.relay_remote_event("a" * 64, remote_event) is False
    assert local.relay_remote_event("a" * 64, remote_event) is False
    local_send.assert_not_called()


def test_remote_annotation_audit_failure_does_not_create_local_alert(tmp_path):
    remote = _service(
        tmp_path / "remote.sqlite3",
        settings={
            "by_type": {"annotation_suppressed": {"desktop": True, "email": False}}
        },
        desktop_sender=lambda *_args: False,
        daemon_name="remote-daemon",
    )
    remote.notify_local(
        "annotation_suppressed",
        "info",
        "viol_0123456789abcdef",
        action_taken="log",
        redaction_status="not_applicable",
    )
    remote_event = remote.store.recent_local_events()[0]
    assert remote_event["delivery"]["desktop"] == "failed"

    local_send = Mock(return_value=True)
    local = _service(tmp_path / "local.sqlite3", desktop_sender=local_send)
    assert local.relay_remote_event("a" * 64, remote_event) is False
    local_send.assert_not_called()


def test_remote_failure_falls_back_locally_once(tmp_path):
    event_id = "viol_0123456789abcdef"
    remote = _service(
        tmp_path / "remote.sqlite3",
        desktop_sender=lambda *_args: False,
        daemon_name="remote-daemon",
    )
    remote.notify_local("prompt_injection", "high", event_id)
    remote_event = remote.store.recent_local_events()[0]
    assert remote_event["delivery"]["desktop"] == "failed"

    local_send = Mock(return_value=True)
    local = _service(tmp_path / "local.sqlite3", desktop_sender=local_send)
    assert local.relay_remote_event("b" * 64, remote_event) is True
    assert local.relay_remote_event("b" * 64, remote_event) is False
    local_send.assert_called_once_with(
        "AI Guardian violation: Prompt injection",
        "Severity: high\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Not applicable\n"
        "Originating daemon: remote-daemon",
    )


def test_remote_fallback_respects_local_minimum_severity(tmp_path):
    local_send = Mock(return_value=True)
    local = _service(
        tmp_path / "local.sqlite3",
        settings={"minimum_severity": "high"},
        desktop_sender=local_send,
    )
    event = {
        "id": "viol_0123456789abcdef",
        "category": "Prompt injection",
        "violation_type": "prompt_injection",
        "severity": "warning",
        "source_daemon": "remote-daemon",
        "delivery": {"desktop": "failed", "email": "not_configured"},
    }

    assert local.relay_remote_event("b" * 64, event) is False
    assert local.relay_remote_event("b" * 64, event) is False
    local_send.assert_not_called()


def test_remote_fallback_does_not_guess_ambiguous_legacy_category(tmp_path):
    local_send = Mock(return_value=True)
    local = _service(
        tmp_path / "local.sqlite3",
        settings={
            "by_type": {
                "prompt_injection": {"desktop": True, "email": False},
                "prompt_injection_in_transcript": {
                    "desktop": False,
                    "email": False,
                },
            }
        },
        desktop_sender=local_send,
    )
    event = {
        "id": "viol_abcdef0123456789",
        "category": "Prompt injection",
        "severity": "high",
        "source_daemon": "remote-daemon",
        "delivery": {"desktop": "failed", "email": "not_configured"},
    }

    assert local.relay_remote_event("e" * 64, event) is False
    local_send.assert_not_called()


def test_remote_fallback_uses_the_exact_local_violation_type_preference(tmp_path):
    local_send = Mock(return_value=True)
    local = _service(
        tmp_path / "local.sqlite3",
        settings={
            "by_type": {
                "secret_detected": {"desktop": False, "email": False},
                "prompt_injection": {"desktop": True, "email": False},
            }
        },
        desktop_sender=local_send,
    )
    secret_event = {
        "id": "viol_0123456789abcdef",
        "category": "Sensitive finding",
        "violation_type": "secret_detected",
        "severity": "high",
        "source_daemon": "remote-daemon",
        "delivery": {"desktop": "failed", "email": "not_configured"},
    }
    prompt_event = {
        **secret_event,
        "id": "viol_abcdef0123456789",
        "category": "Prompt injection",
        "violation_type": "prompt_injection",
    }

    assert local.relay_remote_event("e" * 64, secret_event) is False
    assert local.relay_remote_event("e" * 64, prompt_event) is True
    local_send.assert_called_once_with(
        "AI Guardian violation: Prompt injection",
        "Severity: high\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Not applicable\n"
        "Originating daemon: remote-daemon",
    )


def test_concurrent_remote_retries_claim_only_one_local_delivery(tmp_path):
    send = Mock(return_value=True)
    service = _service(tmp_path / "local.sqlite3", desktop_sender=send)
    event = {
        "id": "viol_0123456789abcdef",
        "timestamp": "2026-11-02T12:00:00Z",
        "category": "Tool permission",
        "severity": "high",
        "source_daemon": "remote-daemon",
        "delivery": {"desktop": "failed", "email": "not_configured"},
    }

    with ThreadPoolExecutor(max_workers=8) as executor:
        results = list(
            executor.map(
                lambda _index: service.relay_remote_event("d" * 64, event),
                range(8),
            )
        )

    assert results.count(True) == 1
    send.assert_called_once()


def test_pending_remote_send_waits_then_falls_back_only_on_known_failure(tmp_path):
    local_send = Mock(return_value=True)
    local = _service(tmp_path / "local.sqlite3", desktop_sender=local_send)
    event = {
        "id": "viol_0123456789abcdef",
        "timestamp": "2026-11-02T12:00:00Z",
        "category": "SSRF blocked",
        "severity": "high",
        "source_daemon": "remote-daemon",
        "delivery": {"desktop": "pending", "email": "not_configured"},
    }

    assert local.relay_remote_event("c" * 64, event) is False
    local_send.assert_not_called()

    event["delivery"]["desktop"] = "failed"
    assert local.relay_remote_event("c" * 64, event) is True
    local_send.assert_called_once()


def test_email_uses_separate_recipient_and_tls_transport(tmp_path, monkeypatch):
    email_sender = Mock(return_value="delivered")
    monkeypatch.setattr(notifications, "_send_email_notification", email_sender)
    smtp = {
        "smtp_host": "mail.example.org",
        "smtp_port": 587,
        "smtp_tls": True,
        "auth": {"method": "none"},
    }
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={
            "by_type": {"ssrf_blocked": {"desktop": False, "email": True}},
            "email": {"recipient": "alerts@example.org"},
        },
        smtp=smtp,
    )

    service.notify_local("ssrf_blocked", "critical", "viol_0123456789abcdef")

    event = email_sender.call_args.args[0]
    assert event["category"] == "SSRF blocked"
    assert event["severity"] == "critical"
    assert event["source_daemon"] == "local-daemon"
    assert email_sender.call_args.args[1] is smtp
    assert email_sender.call_args.args[2] == "alerts@example.org"
    assert service.store.recent_local_events()[0]["delivery"]["email"] == "delivered"


def test_smtp_email_contains_only_the_safe_envelope_and_uses_starttls(monkeypatch):
    from email.message import EmailMessage

    calls = []

    class FakeSMTP:
        def __init__(self, host, port, timeout):
            calls.append(("connect", host, port, timeout))

        def starttls(self, context):
            calls.append(("starttls", context.verify_mode, context.check_hostname))

        def send_message(self, message):
            assert isinstance(message, EmailMessage)
            calls.append(("send", message))
            return {}

        def quit(self):
            calls.append(("quit",))

    monkeypatch.setattr(notifications.smtplib, "SMTP", FakeSMTP)
    event = {
        "id": "viol_0123456789abcdef",
        "timestamp": "2026-11-02T12:00:00Z",
        "category": "Sensitive finding",
        "severity": "critical",
        "source_daemon": "remote-daemon",
    }
    settings = {
        "smtp_host": "mail.example.org",
        "smtp_port": 587,
        "smtp_tls": True,
        "auth": {"method": "none"},
    }

    assert (
        notifications._send_email_notification(event, settings, "alerts@example.org")
        == "delivered"
    )

    assert calls[0] == ("connect", "mail.example.org", 587, 10)
    assert calls[1][0] == "starttls"
    assert calls[1][1:] == (notifications.ssl.CERT_REQUIRED, True)
    message = calls[2][1]
    assert message["To"] == "alerts@example.org"
    assert message["Subject"] == "AI Guardian violation: Sensitive finding"
    assert message.get_content() == (
        "AI Guardian detected a violation.\n\n"
        "Category: Sensitive finding\n"
        "Severity: critical\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Unknown\n"
        "Originating daemon: remote-daemon\n"
    )
    assert "blocked" not in message.get_content()
    assert "private-scanned-content" not in message.as_string()
    assert calls[-1] == ("quit",)


@pytest.mark.parametrize(
    "smtp,recipient",
    [
        ({}, "alerts@example.org"),
        (
            {
                "smtp_host": "mail.example.org",
                "smtp_port": 587,
                "smtp_tls": False,
                "auth": {"method": "none"},
            },
            "alerts@example.org",
        ),
        (
            {
                "smtp_host": "mail.example.org",
                "smtp_port": 587,
                "smtp_tls": True,
                "auth": {"method": "none"},
            },
            "",
        ),
    ],
)
def test_email_requires_recipient_and_tls_smtp(tmp_path, monkeypatch, smtp, recipient):
    email_sender = Mock()
    monkeypatch.setattr(notifications, "_send_email_notification", email_sender)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={
            "minimum_severity": "info",
            "by_type": {"tool_permission": {"desktop": False, "email": True}},
            "email": {"recipient": recipient},
        },
        smtp=smtp,
    )

    service.notify_local("tool_permission", "warning", "viol_0123456789abcdef")

    email_sender.assert_not_called()
    assert service.store.recent_local_events()[0]["delivery"]["email"] == (
        "not_configured"
    )


def test_smtp_authentication_failure_does_not_log_server_details(
    tmp_path, monkeypatch, caplog
):
    def authentication_failure(*_args, **_kwargs):
        raise notifications.smtplib.SMTPAuthenticationError(
            535, b"synthetic-private-auth-detail"
        )

    monkeypatch.setattr(notifications.smtplib, "SMTP", authentication_failure)
    smtp = {
        "smtp_host": "mail.example.org",
        "smtp_port": 587,
        "smtp_tls": True,
        "auth": {"method": "none"},
    }
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={
            "minimum_severity": "info",
            "by_type": {"tool_permission": {"desktop": False, "email": True}},
            "email": {"recipient": "alerts@example.org"},
        },
        smtp=smtp,
    )

    service.notify_local("tool_permission", "warning", "viol_0123456789abcdef")

    assert "synthetic-private-auth-detail" not in caplog.text
    assert service.store.recent_local_events()[0]["delivery"]["email"] == "failed"


def test_remote_old_daemon_fallback_uses_only_curated_fields(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from ai_guardian.daemon.notification_relay import (
        relay_remote_violation_notifications,
    )

    send = Mock(return_value=True)
    service = _service(tmp_path / "notifications.sqlite3", desktop_sender=send)
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda _cls: service),
    )
    target = SimpleNamespace(
        name="remote-daemon",
        runtime="manual",
        status="running",
        url="https://remote.example",
    )

    class Client:
        def get_violations(self, _target, limit):
            assert limit == 1000
            return {
                "violations": [
                    {
                        "id": "viol_0123456789abcdef",
                        "timestamp": datetime.now(timezone.utc).isoformat(),
                        "violation_type": "secret_detected",
                        "severity": "high",
                        "blocked": {"value": "private-scanned-content"},
                        "context": {"prompt": "private-prompt-content"},
                    }
                ],
                "count": 1,
            }

    assert relay_remote_violation_notifications(Client(), [target]) == 1
    assert send.call_args.args == (
        "AI Guardian violation: Sensitive finding",
        "Severity: high\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Not redacted\n"
        "Originating daemon: remote-daemon",
    )
    assert "private-scanned-content" not in repr(send.call_args)
    assert "private-prompt-content" not in repr(send.call_args)
    send.assert_called_once()


def test_older_notification_outbox_uses_curated_violation_type_for_fallback(
    tmp_path, monkeypatch
):
    from types import SimpleNamespace

    from ai_guardian.daemon.notification_relay import (
        relay_remote_violation_notifications,
    )

    send = Mock(return_value=True)
    service = _service(
        tmp_path / "notifications.sqlite3",
        settings={"by_type": {"pii_detected": {"desktop": True, "email": False}}},
        desktop_sender=send,
    )
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda _cls: service),
    )
    target = SimpleNamespace(
        name="remote-daemon",
        runtime="manual",
        status="running",
        url="https://remote.example",
    )

    class Client:
        def get_violations(self, _target, limit):
            assert limit == 1000
            return {
                "notification_events": [
                    {
                        "id": "viol_0123456789abcdef",
                        "category": "Sensitive finding",
                        "severity": "high",
                        "source_daemon": "remote-daemon",
                        "delivery": {"desktop": "failed"},
                    }
                ],
                "violations": [
                    {
                        "id": "viol_0123456789abcdef",
                        "violation_type": "pii_detected",
                    }
                ],
            }

    assert relay_remote_violation_notifications(Client(), [target]) == 1
    send.assert_called_once_with(
        "AI Guardian violation: Sensitive finding",
        "Severity: high\n"
        "Protection outcome: Unknown\n"
        "Action taken: Unknown\n"
        "Redaction status: Not redacted\n"
        "Originating daemon: remote-daemon",
    )


def test_legacy_remote_baseline_does_not_replay_old_history(tmp_path, monkeypatch):
    from types import SimpleNamespace

    from ai_guardian.daemon.notification_relay import (
        relay_remote_violation_notifications,
    )

    send = Mock(return_value=True)
    service = _service(tmp_path / "notifications.sqlite3", desktop_sender=send)
    monkeypatch.setattr(
        ViolationNotificationService,
        "from_global_config",
        classmethod(lambda _cls: service),
    )
    target = SimpleNamespace(
        name="old-remote",
        runtime="manual",
        status="running",
        url="https://old-remote.example",
    )

    class Client:
        timestamp = "2020-01-01T00:00:00Z"

        def get_violations(self, _target, limit):
            assert limit == 1000
            return {
                "violations": [
                    {
                        "id": "viol_0123456789abcdef",
                        "timestamp": self.timestamp,
                        "violation_type": "tool_permission",
                        "severity": "high",
                    }
                ]
            }

    client = Client()
    assert relay_remote_violation_notifications(client, [target]) == 0
    send.assert_not_called()

    client.timestamp = datetime.now(timezone.utc).isoformat()
    assert relay_remote_violation_notifications(client, [target]) == 1
    send.assert_called_once()


def test_untrusted_event_ids_are_replaced_with_stable_opaque_ids():
    first = safe_event_id("legacy-id-with-private-value")
    second = safe_event_id("legacy-id-with-private-value")

    assert first == second
    assert first.startswith("viol_")
    assert "private-value" not in first


def test_full_dispatch_queue_drops_alert_without_raising(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger=notifications.__name__)
    full_queue = queue.Queue(maxsize=1)
    full_queue.put_nowait(("tool_permission", "warning", "viol_0"))
    monkeypatch.setattr(notifications, "_NOTIFICATION_QUEUE", full_queue)
    monkeypatch.setattr(notifications, "_DISPATCHER_STARTED", True)

    assert (
        notifications.schedule_violation_notification(
            "tool_permission", "warning", "viol_0123456789abcdef"
        )
        is False
    )
    assert "Violation notification queue is full" in caplog.text
