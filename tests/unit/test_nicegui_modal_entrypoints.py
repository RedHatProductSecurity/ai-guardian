"""Regression coverage for browser modal lifecycle and captured monitor handoff."""

import json
import sys
from contextvars import Context
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")

from ai_guardian.tray import sandbox_dialog
from ai_guardian.tray.proactive_prompt import ProactivePromptDialog
from ai_guardian.ui.ask_dialog import AskDecision, AskViolationInfo, build_dialog_title
from ai_guardian.ui.modal import run_modal_child
from ai_guardian.ui.monitor import MonitorContext, screen_payload
from ai_guardian.web.ask_dialog_nicegui import _NiceGuiAskDialog


@pytest.fixture
def browser(monkeypatch):
    """Run startup/page callbacks with inert controls, never a desktop server."""
    ui = MagicMock()
    app = Mock()
    pages = []
    ui.page.return_value.side_effect = lambda page: pages.append(page) or page
    ui.dialog.return_value.__enter__.return_value = ui.dialog.return_value
    monkeypatch.setitem(sys.modules, "nicegui", SimpleNamespace(ui=ui, app=app))
    monkeypatch.setattr("platform.system", lambda: "Linux")
    monkeypatch.setattr("ai_guardian.ui.modal._find_free_port", lambda: 43123)
    opener = Mock()
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url", opener)
    monkeypatch.setattr("ai_guardian.desktop_utils.open_url_after_startup", opener)
    return ui, app, opener, pages


def ask_dialog():
    return _NiceGuiAskDialog(
        AskViolationInfo("secret_detected", "Synthetic finding", "benign", "secrets"),
        timeout_seconds=30,
    )


@pytest.mark.parametrize(
    "action,decision",
    [
        ("Allow Once", AskDecision.ALLOW_ONCE),
        ("Block", AskDecision.BLOCK),
        ("disconnect", AskDecision.BLOCK),
        ("timeout", AskDecision.BLOCK),
    ],
)
def test_standalone_ask_uses_shared_loopback_lifecycle(browser, action, decision):
    ui, app, opener, pages = browser
    dialog = ask_dialog()

    def interact(**_kwargs):
        opener.assert_not_called()
        app.on_startup.call_args.args[0]()
        pages[0]()
        if action == "disconnect":
            app.on_disconnect.call_args.args[0]()
        elif action == "timeout":
            ui.timer.call_args.args[1]()
        else:
            next(
                call.kwargs["on_click"]
                for call in ui.button.call_args_list
                if call.args[0] == action
            )()

    ui.run.side_effect = interact
    assert dialog.run().decision is decision
    ui.run.assert_called_once_with(
        host="127.0.0.1",
        port=43123,
        title=build_dialog_title(dialog._violation),
        dark=True,
        show=False,
        reload=False,
    )
    app.on_disconnect.assert_called_once_with(app.shutdown)
    opener.assert_called_once_with("http://127.0.0.1:43123")
    app.shutdown.assert_called_once_with()


@pytest.mark.parametrize("launched", [False, True])
def test_ask_child_reports_only_prelaunch_failure_as_retryable(
    browser, capsys, launched
):
    ui, app, opener, _pages = browser

    def fail(**_kwargs):
        if launched:
            Context().run(app.on_startup.call_args.args[0])
        raise RuntimeError("Synthetic lifecycle failure")

    ui.run.side_effect = fail
    with pytest.raises(SystemExit):
        run_modal_child(ask_dialog().run)
    output = capsys.readouterr().out
    assert ("__AI_GUARDIAN_MODAL_UNAVAILABLE__" in output) is (not launched)
    assert opener.call_count == int(launched)


@pytest.mark.parametrize("structured", [False, True])
@pytest.mark.parametrize("later", [False, True])
def test_proactive_browser_keeps_monitor_and_snooze_in_one_lifecycle(
    browser, monkeypatch, structured, later
):
    ui, app, _opener, _pages = browser
    bounds = MonitorContext((-1920, 40, 1920, 1040), "captured-display", scale=1.25)
    prompt = ProactivePromptDialog(
        "Setup",
        "Synthetic message",
        "Install",
        "Never",
        ide_choices=({"ide": "claude", "name": "Claude"},) if structured else (),
        profile_choices=(
            ({"profile": "@standard", "name": "Standard"},) if structured else ()
        ),
        screen_bounds=bounds,
        two_step_snooze=True,
    )

    def interact(*_args, **_kwargs):
        if later:
            next(
                call.kwargs["on_click"]
                for call in ui.button.call_args_list
                if call.args[0] == "Later"
            )()
            event, close = ui.dialog.return_value.on.call_args.args
            assert event == "hide"
            close()

    helper = Mock(side_effect=interact)
    monkeypatch.setattr("ai_guardian.ui.modal.run_nicegui_modal", helper)
    result = (
        prompt._show_ide_choices_nicegui() if structured else prompt._show_nicegui()
    )
    if structured:
        assert isinstance(result, dict)
        assert result["result"] == "snooze_1h"
    else:
        assert result == "snooze_1h"
    helper.assert_called_once_with("Setup", screen_bounds=bounds)
    assert app.shutdown.call_count == int(later)
    ui.run.assert_not_called()


@pytest.mark.parametrize("kind", ["delete", "upload", "policy", "log"])
@pytest.mark.parametrize(
    "bounds",
    [
        None,
        (-1920, 40, 1920, 1040),
        MonitorContext(
            (-1920, 40, 1920, 1040),
            "captured-display",
            scale=1.25,
            enforceable=False,
            source="unavailable",
        ),
    ],
)
def test_sandbox_browser_preserves_monitor_through_child_to_helper(
    browser, monkeypatch, kind, bounds
):
    helper = Mock()
    monkeypatch.setattr(sandbox_dialog, "run_nicegui_modal", helper)
    monkeypatch.setattr(
        "ai_guardian.ui.modal.ui_provider_order", lambda *_args, **_kwargs: ("nicegui",)
    )
    expected_bounds = json.loads(json.dumps(screen_payload(bounds)))

    def child(command, *, input_text):
        assert len(command) == 3  # display metadata/content stays out of argv
        payload = json.loads(input_text)
        assert payload["screen_bounds"] == expected_bounds
        if kind == "log":
            assert payload["log_text"] == "Complete synthetic output\n" * 1000
        else:
            assert (
                payload["confirm_label"]
                == {
                    "delete": "Delete sandbox",
                    "upload": "Continue upload",
                    "policy": "Replace policy",
                }[kind]
            )
            if kind == "delete":
                assert payload["expected_text"] == "synthetic-sandbox"
            if kind == "upload":
                assert payload["error_lines"] == ["Synthetic review error"]
        renderer = (
            sandbox_dialog._render_nicegui_log
            if kind == "log"
            else sandbox_dialog._render_nicegui_confirmation
        )
        return SimpleNamespace(stdout=json.dumps(renderer(**payload)))

    transport = Mock(side_effect=child)
    monkeypatch.setattr(sandbox_dialog, "run_modal_subprocess", transport)
    if kind == "delete":
        result = sandbox_dialog.show_sandbox_confirmation(
            "synthetic-sandbox", "container", screen_bounds=bounds
        )
    elif kind == "upload":
        result = sandbox_dialog.show_sandbox_upload_confirmation(
            "Complete review",
            error_lines=("Synthetic review error",),
            screen_bounds=bounds,
        )
    elif kind == "policy":
        result = sandbox_dialog.show_sandbox_policy_confirmation(
            "Complete policy", screen_bounds=bounds
        )
    else:
        result = sandbox_dialog.show_sandbox_log(
            "Output",
            "Message",
            "Complete synthetic output\n" * 1000,
            screen_bounds=bounds,
        )
    assert result is (kind == "log")  # no implicit confirmation on close
    transport.assert_called_once()
    helper.assert_called_once()
    assert helper.call_args.kwargs["screen_bounds"] == expected_bounds
