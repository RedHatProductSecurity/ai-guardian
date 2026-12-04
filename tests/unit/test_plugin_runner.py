"""Parent transport selection and terminal outcomes for tray plugin forms."""

import json
import subprocess
import tempfile
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_guardian.tray import plugin_runner, plugins
from ai_guardian.ui import display
from ai_guardian.ui.modal import UIUnavailable, mark_modal_displayed


@pytest.fixture
def transport(monkeypatch, tmp_path):
    pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")
    from ai_guardian.ui import tray_prompt

    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", "auto")
    monkeypatch.setattr(display, "_tkinter_available", lambda: True)
    target = SimpleNamespace(runtime="local", working_dir="/project")
    builder = plugin_runner.TrayPluginMenuBuilder(SimpleNamespace(_targets=[target]))
    monkeypatch.setattr(
        builder, "_serialize_targets_for_selector", lambda: [{"name": "Local"}]
    )
    item = plugins.PluginItem(
        label="Render",
        command="render {tray.name}",
        type="modal",
        run_on_target=True,
        params=[plugins.PluginParam("name", hint="Name", default="sample")],
    )
    directory = tmp_path / "prompt"
    directory.mkdir()
    mkdir = Mock(return_value=str(directory))
    monkeypatch.setattr(tempfile, "mkdtemp", mkdir)
    popen = Mock()
    monkeypatch.setattr(subprocess, "Popen", popen)
    poll = Mock(return_value=None)
    monkeypatch.setattr(plugins, "poll_output_file", poll)
    execute = Mock()
    monkeypatch.setattr(plugins, "execute_plugin_command", execute)
    multi_execute = Mock()
    monkeypatch.setattr(builder, "_execute_multi_target_command", multi_execute)
    terminal = Mock()
    monkeypatch.setattr("ai_guardian.daemon.multi_client._launch_in_terminal", terminal)
    thread = Mock(side_effect=lambda *, target, **kw: SimpleNamespace(start=target))
    monkeypatch.setattr(plugin_runner.threading, "Thread", thread)
    real_prompt = tray_prompt.TrayPromptApp
    prompt = Mock()
    prompt.return_value.run.return_value = None
    monkeypatch.setattr(tray_prompt, "TrayPromptApp", prompt)
    return SimpleNamespace(
        builder=builder,
        item=item,
        target=target,
        bounds=(1920, 0, 1920, 1080),
        directory=directory,
        mkdir=mkdir,
        popen=popen,
        poll=poll,
        execute=execute,
        multi_execute=multi_execute,
        terminal=terminal,
        thread=thread,
        prompt=prompt,
        real_prompt=real_prompt,
        tray_prompt=tray_prompt,
    )


@pytest.fixture(params=[False, True], ids=["single", "multi"])
def form_transport(transport, request):
    t = transport
    if request.param:
        t.invoke = lambda: t.builder._execute_multi_target_with_params(
            t.item, [t.target], screen_bounds=t.bounds
        )
        t.dispatch = t.multi_execute
    else:
        t.invoke = lambda: t.builder._execute_plugin_command_with_params(
            plugins._item_to_dict(t.item), target=t.target, screen_bounds=t.bounds
        )
        t.dispatch = t.execute
    return t


@pytest.mark.parametrize(
    "preferred,tk_available,provider",
    [
        ("auto", True, "tkinter"),
        ("auto", False, "nicegui"),
        ("tkinter", True, "tkinter"),
        ("tkinter", False, "headless"),
        ("nicegui", True, "nicegui"),
        ("headless", True, "headless"),
    ],
)
def test_parameter_transport_preferences(
    form_transport, monkeypatch, preferred, tk_available, provider
):
    t = form_transport
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", preferred)
    monkeypatch.setattr(display, "_tkinter_available", lambda: tk_available)
    t.invoke()
    assert t.popen.call_count == (provider == "tkinter")
    assert t.prompt.call_count == (provider == "nicegui")
    assert t.thread.call_count == (provider != "headless")
    t.dispatch.assert_not_called()
    t.terminal.assert_not_called()
    if provider == "tkinter":
        command = t.popen.call_args.args[0]
        assert json.loads(command[command.index("--screen-bounds") + 1]) == list(
            t.bounds
        )
        assert (
            json.loads(command[command.index("--params") + 1])
            == plugins._item_to_dict(t.item)["params"]
        )
        assert command[command.index("--template") + 1] == t.item.command
        assert command[command.index("--title") + 1] == t.item.label
        assert command[command.index("--type") + 1] == "modal"
    elif provider == "nicegui":
        assert t.prompt.call_args.kwargs["screen_bounds"] == t.bounds
        assert (
            t.prompt.call_args.kwargs["params"]
            == plugins._item_to_dict(t.item)["params"]
        )


@pytest.mark.parametrize("preferred", ["auto", "tkinter"])
def test_parameter_process_start_failure_is_terminal(
    form_transport, monkeypatch, preferred, caplog
):
    # CLI tests may suppress logging globally; pytest restores this capture scope.
    caplog.set_level("WARNING", logger="ai_guardian")
    t = form_transport
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", preferred)
    t.popen.side_effect = OSError("private dialog payload")
    t.invoke()
    t.popen.assert_called_once()
    t.poll.assert_not_called()
    t.thread.assert_not_called()
    t.prompt.assert_not_called()
    t.dispatch.assert_not_called()
    t.terminal.assert_not_called()
    assert not t.directory.exists()
    assert "Plugin prompt could not start: OSError" in caplog.text
    assert "private dialog payload" not in caplog.text


@pytest.mark.parametrize("provider", ["tkinter", "nicegui"])
@pytest.mark.parametrize("result", [None, "render sample"])
def test_parameter_result_dispatches_at_most_once(
    form_transport, monkeypatch, provider, result
):
    t = form_transport
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", provider)
    t.poll.return_value = result
    t.prompt.return_value.run.return_value = result
    t.invoke()
    assert t.dispatch.call_count == bool(result)
    assert t.popen.call_count == (provider == "tkinter")
    assert t.prompt.call_count == (provider == "nicegui")
    t.terminal.assert_not_called()
    if result:
        assert t.dispatch.call_args.kwargs["screen_bounds"] == t.bounds
        assert t.dispatch.call_args.kwargs["run_on_target"] is True
        assert t.dispatch.call_args.kwargs["label"] == "Render"


@pytest.mark.parametrize("failure", [UIUnavailable, RuntimeError])
@pytest.mark.parametrize("stage", ["construct", "run"])
@pytest.mark.parametrize("preferred", ["auto", "nicegui"])
def test_direct_prompt_failure_never_reopens_or_dispatches(
    form_transport, monkeypatch, failure, stage, preferred, caplog
):
    caplog.set_level("WARNING", logger="ai_guardian")
    t = form_transport
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", preferred)
    monkeypatch.setattr(display, "_tkinter_available", lambda: False)
    if stage == "construct":
        t.prompt.side_effect = failure("private dialog payload")
    else:
        t.prompt.return_value.run.side_effect = failure("private dialog payload")
    t.invoke()
    t.prompt.assert_called_once()
    assert t.prompt.return_value.run.call_count == (stage == "run")
    t.popen.assert_not_called()
    t.dispatch.assert_not_called()
    t.terminal.assert_not_called()
    assert "Direct prompt call failed" in caplog.text
    assert "private dialog payload" not in caplog.text


@pytest.mark.parametrize("preferred", ["auto", "tkinter"])
@pytest.mark.parametrize("outcome", ["startup", "displayed", "cancel", "unknown"])
def test_child_runtime_only_retries_proven_startup_failure(
    form_transport, monkeypatch, preferred, outcome
):
    t = form_transport
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", preferred)

    def tk_run():
        if outcome == "cancel":
            return None
        if outcome == "displayed":
            mark_modal_displayed()
        if outcome == "unknown":
            raise RuntimeError("unknown visibility")
        raise UIUnavailable("Tk cannot start")

    tk = Mock()
    tk.return_value.run.side_effect = tk_run
    gui = Mock()
    gui.return_value.run.return_value = "render sample"
    monkeypatch.setattr(t.tray_prompt, "_TkinterPromptApp", tk)
    monkeypatch.setattr(t.tray_prompt, "_NiceGuiPromptApp", gui)

    def launch_child(command):
        # Reconstruct the parameter CLI's app without starting a real desktop.
        app = t.real_prompt(
            params=json.loads(command[command.index("--params") + 1]),
            command_template=command[command.index("--template") + 1],
            command_type=command[command.index("--type") + 1],
            title=command[command.index("--title") + 1],
            screen_bounds=json.loads(command[command.index("--screen-bounds") + 1]),
        )
        t.poll.return_value = app.run()

    t.popen.side_effect = launch_child
    t.invoke()
    fallback = preferred == "auto" and outcome == "startup"
    t.popen.assert_called_once()
    tk.return_value.run.assert_called_once()
    assert gui.return_value.run.call_count == fallback
    assert t.dispatch.call_count == fallback
    t.prompt.assert_not_called()
    t.terminal.assert_not_called()


@pytest.mark.parametrize("preferred", ["auto", "nicegui", "tkinter", "headless"])
def test_target_selector_respects_nicegui_only_capability(
    transport, monkeypatch, preferred
):
    t = transport
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", preferred)
    t.builder._execute_plugin_with_target_select(t.item, screen_bounds=t.bounds)
    allowed = preferred in ("auto", "nicegui")
    assert t.popen.call_count == allowed
    assert t.mkdir.call_count == allowed
    assert t.thread.call_count == allowed
    t.execute.assert_not_called()
    t.multi_execute.assert_not_called()
    t.terminal.assert_not_called()


def test_target_selector_process_start_failure_is_terminal(transport, caplog):
    caplog.set_level("WARNING", logger="ai_guardian")
    t = transport
    t.popen.side_effect = OSError("private dialog payload")
    t.builder._execute_plugin_with_target_select(t.item, screen_bounds=t.bounds)
    t.popen.assert_called_once()
    t.poll.assert_not_called()
    t.thread.assert_not_called()
    t.prompt.assert_not_called()
    t.multi_execute.assert_not_called()
    t.terminal.assert_not_called()
    assert not t.directory.exists()
    assert "Plugin target selector could not start: OSError" in caplog.text
    assert "private dialog payload" not in caplog.text


@pytest.mark.parametrize("raw", [None, "", "invalid", "{}", "[]", "[0]"])
@pytest.mark.parametrize("with_params", [False, True])
def test_target_selector_result_never_reopens_or_duplicates(
    transport, monkeypatch, raw, with_params
):
    t = transport
    if not with_params:
        t.item.params = []
    collect = Mock()
    monkeypatch.setattr(t.builder, "_execute_multi_target_with_params", collect)
    t.poll.return_value = raw
    t.builder._execute_plugin_with_target_select(t.item, screen_bounds=t.bounds)
    t.popen.assert_called_once()
    t.popen.return_value.wait.assert_called_once()
    assert collect.call_count == (raw == "[0]" and with_params)
    assert t.multi_execute.call_count == (raw == "[0]" and not with_params)
    t.execute.assert_not_called()
    t.terminal.assert_not_called()
    if raw == "[0]":
        dispatched = collect if with_params else t.multi_execute
        assert dispatched.call_args.kwargs["screen_bounds"] == t.bounds


def test_unknown_parameter_transport_never_opens_terminal(form_transport, monkeypatch):
    t = form_transport
    monkeypatch.setattr(display, "select_ui_provider", lambda *a, **kw: "textual")
    t.invoke()
    t.popen.assert_not_called()
    t.prompt.assert_not_called()
    t.dispatch.assert_not_called()
    t.terminal.assert_not_called()
