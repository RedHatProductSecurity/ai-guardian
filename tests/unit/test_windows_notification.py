"""Windows native toasts are isolated from WinRT and the real user's registry."""

import logging
import sys
import threading
from types import ModuleType, SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_guardian.tray import windows_notification as windows

TARGET = ("remote / one", "viol_0123456789abcdef")


@pytest.fixture
def provider(monkeypatch):
    toast = SimpleNamespace(AddAction=Mock())
    toaster = Mock()
    toaster.toastNotifier = SimpleNamespace(setting=0)
    factory = Mock(return_value=toaster)
    register = Mock()
    module = ModuleType("windows_toasts")
    module.Toast = Mock(return_value=toast)
    module.InteractableWindowsToaster = factory
    module.ToastButton = lambda label, action: (label, action)
    registry = ModuleType("windows_toasts.register_hkey_aumid")
    registry.register_hkey = register
    monkeypatch.setitem(sys.modules, "windows_toasts", module)
    monkeypatch.setitem(sys.modules, "windows_toasts.register_hkey_aumid", registry)
    monkeypatch.setattr(windows, "version", lambda _: "1.4.0")
    done = threading.Event()
    event = Mock(wraps=done)
    event.wait = Mock(return_value=False)  # No real five-minute test waits.
    monkeypatch.setattr(
        windows, "threading", SimpleNamespace(Event=lambda: event, Lock=threading.Lock)
    )
    return SimpleNamespace(
        toast=toast, toaster=toaster, factory=factory, register=register, event=event
    )


@pytest.mark.parametrize(
    "action,expected", [("view", True), ("", True), (None, False), ("unrelated", False)]
)
def test_native_view_and_body_are_the_only_navigation_results(
    provider, action, expected
):
    provider.toaster.show_toast.side_effect = lambda toast: toast.on_activated(
        SimpleNamespace(arguments=action)
    )
    assert (
        windows.show_violation_toast("Title", "Message", TARGET, timeout=300)
        is expected
    )
    provider.toast.AddAction.assert_called_once_with(("View", "view"))
    provider.factory.assert_called_once_with(
        "AI Guardian", notifierAUMID="AI-Guardian.ViolationNotifications"
    )
    provider.register.assert_called_once_with(
        "AI-Guardian.ViolationNotifications", "AI Guardian"
    )
    assert provider.toast.text_fields == [
        "Title",
        "View: expand this notification (5 minutes).\nMessage",
    ]
    provider.toaster.remove_toast.assert_called_once_with(provider.toast)


@pytest.mark.parametrize("reason", [0, 1, 2])
def test_dismissal_and_expiration_never_activate(provider, reason):
    provider.toaster.show_toast.side_effect = lambda toast: toast.on_dismissed(
        SimpleNamespace(reason=reason)
    )
    assert (
        windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is False
    )
    provider.toaster.remove_toast.assert_called_once()


def test_faded_toast_keeps_center_activation_alive(provider):
    provider.toaster.show_toast.side_effect = lambda toast: toast.on_dismissed(
        SimpleNamespace(reason=2)
    )
    provider.event.wait.side_effect = lambda _: provider.toast.on_activated(
        SimpleNamespace(arguments="view")
    )
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is True


def test_first_terminal_event_wins_and_late_callbacks_are_inert(provider):
    def show(toast):
        toast.on_dismissed(SimpleNamespace(reason=0))
        toast.on_activated(SimpleNamespace(arguments="view"))

    provider.toaster.show_toast.side_effect = show
    assert (
        windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is False
    )
    provider.toast.on_activated(SimpleNamespace(arguments="view"))
    assert provider.event.set.call_count == 1


def test_duplicate_activation_is_consumed_once(provider):
    def show(toast):
        toast.on_activated(SimpleNamespace(arguments="view"))
        toast.on_activated(SimpleNamespace(arguments=""))

    provider.toaster.show_toast.side_effect = show
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is True
    assert provider.event.set.call_count == 1


def test_known_failed_toast_allows_plain_fallback(provider):
    provider.toaster.show_toast.side_effect = lambda toast: toast.on_failed(
        SimpleNamespace(error_code=-1)
    )
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is None


def test_uncertain_show_failure_does_not_duplicate_alert(provider, caplog):
    caplog.set_level(logging.WARNING, logger=windows.__name__)
    provider.toaster.show_toast.side_effect = RuntimeError("private event data")
    assert (
        windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is False
    )
    assert "private event data" not in caplog.text
    assert "outcome uncertain" in caplog.text


@pytest.mark.parametrize("version", ["1.3.0", "2.0.0", "1.4.0.dev1", "unrecognized"])
def test_unsupported_provider_falls_back_before_show(provider, monkeypatch, version):
    monkeypatch.setattr(windows, "version", lambda _: version)
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is None
    provider.toaster.show_toast.assert_not_called()
    provider.register.assert_not_called()


def test_missing_provider_and_denied_registration_are_safe(provider, monkeypatch):
    from importlib.metadata import PackageNotFoundError

    monkeypatch.setattr(windows, "version", Mock(side_effect=PackageNotFoundError))
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is None
    monkeypatch.setattr(windows, "version", lambda _: "1.3.1")
    provider.register.side_effect = PermissionError()
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is None
    provider.toaster.show_toast.assert_not_called()


def test_windows_notification_permission_disabled_uses_plain_fallback(provider):
    provider.toaster.toastNotifier.setting = 1
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is None
    provider.toaster.show_toast.assert_not_called()


def test_missing_winrt_import_uses_plain_fallback(provider, monkeypatch):
    monkeypatch.setitem(sys.modules, "windows_toasts", None)
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is None
    provider.register.assert_not_called()


def test_python310_compatible_provider_remains_supported(provider, monkeypatch):
    monkeypatch.setattr(windows, "version", lambda _: "1.3.1")
    provider.toaster.show_toast.side_effect = lambda toast: toast.on_activated(
        SimpleNamespace(arguments="view")
    )
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is True


def test_cleanup_failure_does_not_lose_an_explicit_activation(provider, caplog):
    caplog.set_level(logging.DEBUG, logger=windows.__name__)
    provider.toaster.show_toast.side_effect = lambda toast: toast.on_activated(
        SimpleNamespace(arguments="view")
    )
    provider.toaster.remove_toast.side_effect = RuntimeError("private provider output")
    assert windows.show_violation_toast("Title", "Message", TARGET, timeout=300) is True
    assert "Could not withdraw completed violation toast" in caplog.text
    assert "private provider output" not in caplog.text
