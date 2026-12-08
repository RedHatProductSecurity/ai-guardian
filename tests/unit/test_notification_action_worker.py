"""Tests for detached desktop violation notification action handling."""

from types import SimpleNamespace
from unittest.mock import Mock

from ai_guardian.tray import notification_action_worker


def test_open_action_routes_to_the_matching_violation_detail(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="default\n"))
    open_detail = Mock(return_value=True)
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Linux")
    monkeypatch.setattr(notification_action_worker.subprocess, "run", run)
    monkeypatch.setattr("ai_guardian.tray.menu.open_violation_detail", open_detail)

    assert (
        notification_action_worker.main(
            [
                "AI Guardian violation: Prompt injection",
                "Severity: high\nOriginating daemon: remote / one",
                "remote / one",
                "viol_0123456789abcdef",
            ]
        )
        == 0
    )

    run.assert_called_once_with(
        [
            "notify-send",
            "--action=default=Open",
            "--wait",
            "AI Guardian violation: Prompt injection",
            "Severity: high\nOriginating daemon: remote / one",
        ],
        check=False,
        capture_output=True,
        text=True,
        timeout=300,
    )
    open_detail.assert_called_once_with("remote / one", "viol_0123456789abcdef")


def test_dismissed_action_does_not_launch_browser(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="\n"))
    open_detail = Mock()
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Linux")
    monkeypatch.setattr(notification_action_worker.subprocess, "run", run)
    monkeypatch.setattr("ai_guardian.tray.menu.open_violation_detail", open_detail)

    assert (
        notification_action_worker.main(
            ["Title", "Message", "daemon", "viol_0123456789abcdef"]
        )
        == 0
    )
    open_detail.assert_not_called()


def test_action_provider_failure_preserves_plain_alert(monkeypatch):
    run = Mock(
        side_effect=[
            SimpleNamespace(returncode=1, stdout=""),
            SimpleNamespace(returncode=0),
        ]
    )
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Linux")
    monkeypatch.setattr(notification_action_worker.subprocess, "run", run)

    assert (
        notification_action_worker.main(
            ["Title", "Message", "daemon", "viol_0123456789abcdef"]
        )
        == 0
    )
    assert run.call_args_list[1].args[0] == ["notify-send", "Title", "Message"]


def test_invalid_action_metadata_is_rejected_without_provider_call(monkeypatch):
    run = Mock()
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Linux")
    monkeypatch.setattr(notification_action_worker.subprocess, "run", run)

    assert (
        notification_action_worker.main(["Title", "Message", "daemon", "raw-id"]) == 2
    )
    run.assert_not_called()


def test_macos_action_opens_matching_detail_after_producer_exits(monkeypatch):
    open_detail = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.tray.menu.open_violation_detail", open_detail)
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Darwin")

    assert (
        notification_action_worker.main(
            ["--open", "remote / one", "viol_0123456789abcdef"]
        )
        == 0
    )
    open_detail.assert_called_once_with("remote / one", "viol_0123456789abcdef")


def test_macos_dismissal_does_not_launch_browser(monkeypatch):
    open_detail = Mock()
    monkeypatch.setattr("ai_guardian.tray.menu.open_violation_detail", open_detail)
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Darwin")

    # terminal-notifier invokes the callback only for an explicit click;
    # dismissal does not invoke this worker at all.
    assert notification_action_worker.main(["--open", "daemon", "raw-id"]) == 2
    open_detail.assert_not_called()


def test_macos_provider_failure_preserves_plain_alert(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(notification_action_worker.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(notification_action_worker.subprocess, "run", run)

    assert notification_action_worker._show_plain_notification("Title", "Message")
    assert run.call_args.args[0][0] == "osascript"
