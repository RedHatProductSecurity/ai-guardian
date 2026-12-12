"""Tests for desktop-notification command success reporting."""

import os
import platform
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_guardian.tray import notifications


@pytest.fixture(autouse=True)
def graphical_session(monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", "auto")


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


def test_clickable_notification_worker_limit_preserves_plain_alert_fallback(
    monkeypatch,
):
    slots = Mock()
    slots.acquire.return_value = False
    popen = Mock()
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(notifications, "_NOTIFICATION_WORKER_SLOTS", slots)
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "run", run)

    assert notifications.show_notification(
        "AI Guardian", "Alert", wait=True, click_target=("daemon", "viol_01234567")
    )

    slots.acquire.assert_called_once_with(blocking=False)
    popen.assert_not_called()
    run.assert_called_once()


def test_explicit_test_notification_prefixes_action_title(monkeypatch):
    popen = Mock()
    monkeypatch.setattr(platform, "system", lambda: "Linux")
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/" + name)

    assert notifications.show_notification(
        "AI Guardian violation: Sensitive finding",
        "Severity: high",
        wait=True,
        click_target=("daemon", "viol_0123456789abcdef"),
        test_notification=True,
    )

    assert popen.call_args.args[0][-4] == (
        "TEST — AI Guardian violation: Sensitive finding"
    )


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


@pytest.mark.parametrize("system", ["Darwin", "Linux", "Windows"])
def test_violation_wait_only_waits_for_detached_handoff(monkeypatch, system):
    popen = Mock()
    run = Mock(side_effect=AssertionError("Producer must not wait for user action"))
    monkeypatch.setattr(platform, "system", lambda: system)
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "run", run)

    assert notifications.show_notification(
        "AI Guardian",
        "Alert",
        wait=True,
        click_target=("remote / one", "viol_0123456789abcdef"),
    )
    command = popen.call_args.args[0]
    assert command[-5:] == [
        "ai_guardian.tray.notification_action_worker",
        "AI Guardian",
        "Alert",
        "remote / one",
        "viol_0123456789abcdef",
    ]
    assert "-execute" not in command
    assert "web-console.port" not in repr(command)
    run.assert_not_called()


def test_headless_violation_does_not_start_ui(monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", "headless")
    popen = Mock()
    monkeypatch.setattr(subprocess, "Popen", popen)
    assert not notifications.show_notification(
        "AI Guardian", "Alert", click_target=("daemon", "viol_0123456789abcdef")
    )
    popen.assert_not_called()


def test_windows_handoff_detaches_without_console_or_inherited_pipes(monkeypatch):
    import sys

    popen = Mock()
    monkeypatch.setattr(subprocess, "Popen", popen)
    monkeypatch.setattr(subprocess, "DETACHED_PROCESS", 8, raising=False)
    # Only the worker's local import sees this OS facade; pathlib retains the
    # actual host OS, so the test remains runnable outside Windows.
    with monkeypatch.context() as context:
        context.setitem(sys.modules, "os", SimpleNamespace(name="nt"))
        assert notifications._spawn_detached_violation_notification(
            "AI Guardian", "Alert", ("daemon", "viol_0123456789abcdef")
        )
    options = popen.call_args.kwargs
    assert options["creationflags"] == 8
    assert "start_new_session" not in options
    assert options["stdin"] is subprocess.DEVNULL
    assert options["stdout"] is subprocess.DEVNULL
    assert options["stderr"] is subprocess.DEVNULL


def test_worker_start_failure_preserves_plain_alert(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(subprocess, "Popen", Mock(side_effect=OSError))
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(subprocess, "run", run)
    assert notifications.show_notification(
        "AI Guardian",
        "Alert",
        wait=True,
        click_target=("daemon", "viol_0123456789abcdef"),
    )
    assert run.call_args.args[0][0] == "osascript"
    assert "View" not in run.call_args.args[0][-1]


def test_explicit_test_notification_prefixes_plain_fallback(monkeypatch):
    monkeypatch.setattr(platform, "system", lambda: "Darwin")
    monkeypatch.setattr(subprocess, "Popen", Mock(side_effect=OSError))
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(subprocess, "run", run)

    assert notifications.show_notification(
        "AI Guardian violation: Sensitive finding",
        "Severity: high",
        wait=True,
        click_target=("daemon", "viol_0123456789abcdef"),
        test_notification=True,
    )

    assert (
        "TEST — AI Guardian violation: Sensitive finding" in run.call_args.args[0][-1]
    )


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
