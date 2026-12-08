"""Tests for desktop-notification command success reporting."""

import os
import platform
import shlex
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

from ai_guardian.tray import notifications


def test_waiting_notification_reports_command_success(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "run", run)

    assert notifications.show_notification("AI Guardian", "Alert", wait=True) is True

    run.assert_called_once_with(
        ["notify-send", "AI Guardian", "Alert"],
        check=False,
        timeout=5,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def test_waiting_notification_reports_command_failure(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=1),
    )

    assert notifications.show_notification("AI Guardian", "Alert", wait=True) is False


def test_async_notification_preserves_existing_nonblocking_behavior(monkeypatch):
    popen = Mock()
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "Popen", popen)

    assert notifications.show_notification("AI Guardian", "Alert") is True

    popen.assert_called_once_with(["notify-send", "AI Guardian", "Alert"])


def test_waiting_notification_reports_timeout_and_missing_command(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(
        subprocess,
        "run",
        Mock(side_effect=subprocess.TimeoutExpired("notify-send", 5)),
    )
    assert notifications.show_notification("AI Guardian", "Alert", wait=True) is False

    monkeypatch.setattr(
        subprocess, "run", Mock(side_effect=FileNotFoundError("notify-send"))
    )
    assert notifications.show_notification("AI Guardian", "Alert", wait=True) is False


def test_linux_violation_notification_starts_detached_action_worker(monkeypatch):
    popen = Mock()
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)

    assert (
        notifications.show_notification(
            "AI Guardian violation: SSRF blocked",
            "Severity: high\nOriginating daemon: remote / one",
            wait=True,
            click_target=("remote / one", "viol_0123456789abcdef"),
        )
        is True
    )

    command = popen.call_args.args[0]
    options = popen.call_args.kwargs
    assert command[-4:] == [
        "AI Guardian violation: SSRF blocked",
        "Severity: high\nOriginating daemon: remote / one",
        "remote / one",
        "viol_0123456789abcdef",
    ]
    assert command[-2] == "remote / one"
    assert command[-4] == "AI Guardian violation: SSRF blocked"
    assert command[-5] == "ai_guardian.tray.notification_action_worker"
    assert options["stdin"] is subprocess.DEVNULL
    assert options["stdout"] is subprocess.DEVNULL
    assert options["stderr"] is subprocess.DEVNULL
    assert options["close_fds"] is True
    if os.name == "nt":
        assert "creationflags" in options
    else:
        assert options["start_new_session"] is True


def test_invalid_click_target_falls_back_to_plain_notification(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)

    assert (
        notifications.show_notification(
            "AI Guardian", "Alert", wait=True, click_target=("daemon", "raw-id")
        )
        is True
    )
    run.assert_called_once_with(
        ["notify-send", "AI Guardian", "Alert"],
        check=False,
        timeout=5,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def test_macos_violation_notification_starts_detached_action_worker(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/local/bin/" + name)

    assert (
        notifications.show_notification(
            "AI Guardian",
            "Alert",
            wait=True,
            click_target=("daemon", "viol_0123456789abcdef"),
        )
        is True
    )

    command = run.call_args.args[0]
    assert command[:5] == [
        "terminal-notifier",
        "-title",
        "AI Guardian",
        "-message",
        "Alert",
    ]
    callback = shlex.split(command[command.index("-execute") + 1])
    assert callback[-3:] == [
        "--open",
        "daemon",
        "viol_0123456789abcdef",
    ]
    assert command[-2:] == ["-group", "ai-guardian-viol_0123456789abcdef"]


def test_macos_provider_timeout_does_not_duplicate_plain_alert(monkeypatch):
    run = Mock(side_effect=subprocess.TimeoutExpired("terminal-notifier", 5))
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/local/bin/" + name)

    assert (
        notifications.show_notification(
            "AI Guardian",
            "Alert",
            wait=True,
            click_target=("daemon", "viol_0123456789abcdef"),
        )
        is True
    )
    run.assert_called_once()


def test_macos_missing_provider_falls_back_to_plain_notification(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr("shutil.which", lambda _name: None)

    assert (
        notifications.show_notification(
            "AI Guardian",
            "Alert",
            wait=True,
            click_target=("daemon", "viol_0123456789abcdef"),
        )
        is True
    )
    assert run.call_args.args[0][0] == "osascript"


def test_macos_invalid_click_target_falls_back_to_plain_notification(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(subprocess, "run", run)

    assert (
        notifications.show_notification(
            "AI Guardian", "Alert", wait=True, click_target=("daemon", "raw-id")
        )
        is True
    )
    run.assert_called_once()
    assert run.call_args.args[0][0] == "osascript"


def test_unsupported_platform_returns_false(monkeypatch):
    run = Mock()
    monkeypatch.setattr(platform, "system", lambda: "FreeBSD")
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setattr(subprocess, "Popen", run)

    assert notifications.show_notification("AI Guardian", "Alert", wait=True) is False
    run.assert_not_called()
