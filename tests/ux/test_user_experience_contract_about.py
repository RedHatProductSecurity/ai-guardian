"""About attribution UX. Never open live windows or browsers during tests.

Manual desktop verification:
1. Open About from the global tray menu and from a connected daemon's submenu.
   It must finish opening normally in front, not flash then minimize/drop behind
   other windows after the tray menu closes. Check again after one second on KDE
   Wayland/XWayland. It must not stay always-on-top or steal focus after startup.
2. Expect Author: Dominique Vernier (ITDoVe), with existing
   version/system/scanner/repository details preserved. Older daemons still show it.
3. With Tk available, the author line is a keyboard-focusable link. Clicking it,
   or focusing it and pressing Enter/Space, opens the profile; opening About alone
   must not launch a browser. Closing About must not open the profile either.
4. Without Tk, the browser About fallback keeps the same compact, clickable attribution.
   The full author-profile URL must not appear in the visible About text.
5. Reopen About and shared informational modals several times. Each action must
   map only one completed window. Leave each open beyond 30 seconds: it must not
   disappear or change providers. OK, Escape and title-bar Close must not open a
   replacement. Check GNOME/zenity and KDE/kdialog on X11/Wayland where available.
6. With an unavailable/failing startup provider, expect a usable fallback. If a
   Tk dialog fails after mapping, expect a diagnostic, never another toolkit.
   Record distro/version, preferred UI, provider/process, time to transition and
   a redacted screen recording if an immediate appearance flash remains.
7. Web Console → About shows Author: Dominique Vernier (ITDoVe) in the Project
    card, opening https://github.com/itdove in a new tab only when selected.
8. Install a development wheel, then check --version, local/remote tray About,
   and Web Console About. Source owner/branch/commit and the wheel basename appear
   separately; the first CLI line and compact tray menu label stay unchanged.
   Editable installs have no wheel line; older daemons omit unavailable metadata.
9. Use long branch/wheel identifiers on a small/scaled display. Tk wraps and
   scrolls all details while OK stays reachable; the browser wraps long words.
   Repeat with a stable release: no source or wheel lines may appear.
"""

import subprocess
import sys
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_guardian.tray import dialog_placement, menu_builder, plugins


@pytest.mark.parametrize("remote", [False, True])
@pytest.mark.parametrize("per_daemon", [False, True])
def test_about_shows_author_and_profile_without_automatically_opening_it(
    monkeypatch, remote, per_daemon
):
    """USER EXPERIENCE: Open About → author/profile visible; browser stays closed."""
    target = SimpleNamespace(
        name="example-daemon", runtime="container" if remote else "local"
    )
    client = Mock()
    # This older-daemon response intentionally has no author/author_url fields.
    client.get_about.return_value = {
        "version": "1.20.0",
        "python": "3.12",
        "platform": "test",
        "scanners": [],
    }
    tray = SimpleNamespace(
        _targets=[target],
        _multi_client=client,
        _daemon_about_cache={},
        _is_multi_daemon=lambda: False,
    )
    builder = menu_builder.TrayMenuBuilder(tray)
    monkeypatch.setattr(builder, "_capture_tray_screen_bounds", lambda icon: None)
    monkeypatch.setattr(
        "ai_guardian.config.loaders._load_config_file", lambda: ({}, None)
    )
    monkeypatch.setattr(
        "ai_guardian.daemon.about.socket.gethostname", lambda: "synthetic-host"
    )
    monkeypatch.setattr(
        "ai_guardian.scanners.manager.ScannerManager.list_configured", lambda self: []
    )
    dialog = Mock(return_value=True)
    monkeypatch.setattr("ai_guardian.tray.plugins.show_dialog", dialog)
    browser = Mock()
    monkeypatch.setattr("webbrowser.open", browser)
    thread = Mock()
    monkeypatch.setattr(menu_builder.threading, "Thread", thread)
    action = builder._on_daemon_about(0) if per_daemon else builder._on_about
    action(None, None)
    thread.call_args.kwargs["target"]()
    dialog.assert_called_once()
    assert "Author: Dominique Vernier (ITDoVe)" in dialog.call_args.args[1]
    assert "https://github.com/itdove" not in dialog.call_args.args[1]
    assert "AI Guardian v" in dialog.call_args.args[1]
    assert (
        "https://github.com/RedHatProductSecurity/ai-guardian"
        in dialog.call_args.args[1]
    )
    assert dialog.call_args.kwargs["links"] == (
        ("(ITDoVe)", "https://github.com/itdove"),
    )
    browser.assert_not_called()


@pytest.mark.parametrize("remote", [False, True])
@pytest.mark.parametrize("per_daemon", [False, True])
@pytest.mark.parametrize("version", ["1.24.0-dev", "1.24.0"])
@pytest.mark.parametrize("has_wheel", [False, True])
def test_build_identity_is_dev_only_in_local_and_remote_about(
    monkeypatch, remote, per_daemon, version, has_wheel
):
    """USER EXPERIENCE: About identifies dev builds without changing release views."""
    target = SimpleNamespace(
        name="example-daemon", runtime="container" if remote else "local"
    )
    info = {
        "version": version,
        "source_owner": "example-org",
        "source_branch": "feature/build-info",
        "source_commit": "0123456789ab",
    }
    wheel = "ai_guardian-1.24.0.dev0-py3-none-any.whl"
    if has_wheel:
        info["wheel_filename"] = wheel
    client = Mock()
    client.get_about.return_value = info
    tray = SimpleNamespace(
        _targets=[target],
        _multi_client=client,
        _daemon_about_cache={},
        _is_multi_daemon=lambda: False,
    )
    builder = menu_builder.TrayMenuBuilder(tray)
    monkeypatch.setattr(builder, "_capture_tray_screen_bounds", lambda icon: None)
    monkeypatch.setattr("ai_guardian.daemon.about.get_about_info", lambda: info)
    dialog = Mock(return_value=True)
    monkeypatch.setattr(plugins, "show_dialog", dialog)
    thread = Mock()
    monkeypatch.setattr(menu_builder.threading, "Thread", thread)
    action = builder._on_daemon_about(0) if per_daemon else builder._on_about

    action(None, None)
    thread.call_args.kwargs["target"]()

    dialog.assert_called_once()
    lines = dialog.call_args.args[1].splitlines()
    assert lines[0] == f"AI Guardian v{version}"
    if version.endswith("-dev"):
        assert "Source owner: example-org" in lines
        assert "Source branch: feature/build-info" in lines
        assert "Source commit: 0123456789ab" in lines
        assert (f"Wheel: {wheel}" in lines) is has_wheel
    else:
        assert not any(line.startswith(("Source ", "Wheel:")) for line in lines)


@pytest.mark.parametrize("provider", ["zenity", "kdialog"])
@pytest.mark.parametrize("returncode", [0, 1])
def test_linux_message_reopening_and_dismissal_never_cascade_to_another_provider(
    monkeypatch, provider, returncode
):
    """USER EXPERIENCE: Read as long as needed, close/reopen → one modal per action.

    A process remains alive while the user reads. Neither a reading deadline nor
    the ordinary window-close exit code may turn dismissal into a second dialog.
    """
    monkeypatch.setattr(plugins.platform, "system", lambda: "Linux")
    monkeypatch.setattr("ai_guardian.ui.display.get_preferred_ui", lambda: "auto")
    other = "kdialog" if provider == "zenity" else "zenity"
    monkeypatch.setattr(
        plugins, "_linux_dialog_provider_order", lambda: (provider, other)
    )
    run = Mock(return_value=subprocess.CompletedProcess([], returncode, "", ""))
    monkeypatch.setattr(subprocess, "run", run)

    for _ in range(3):
        assert plugins.show_dialog("Information", "Synthetic message")

    assert run.call_count == 3
    for call in run.call_args_list:
        assert call.args[0][0] == provider
        assert call.kwargs["timeout"] is None


@pytest.mark.parametrize(
    ("returncode", "stdout", "expected", "launches"),
    [
        (0, "ai-guardian-message-ready\n", True, 1),
        (1, "", True, 2),
        (1, "ai-guardian-message-ready\n", False, 1),
    ],
)
def test_about_uses_browser_fallback_only_if_tk_never_displayed(
    monkeypatch, returncode, stdout, expected, launches
):
    """USER EXPERIENCE: A displayed About is never replaced by another toolkit.

    Startup failure retains a complete browser fallback. A failure after the
    window mapped is reported, not presented as a reason to open a second modal.
    """
    monkeypatch.setattr(plugins.platform, "system", lambda: "Linux")
    monkeypatch.setattr("ai_guardian.ui.display.get_preferred_ui", lambda: "auto")
    monkeypatch.setattr("ai_guardian.ui.display._tkinter_available", lambda: True)
    monkeypatch.setattr(
        plugins, "_linux_dialog_provider_order", lambda: ("zenity", "kdialog")
    )
    run = Mock(
        side_effect=[
            subprocess.CompletedProcess([], returncode, stdout, "Synthetic failure"),
            subprocess.CompletedProcess([], 0, "", ""),
        ]
    )
    monkeypatch.setattr(subprocess, "run", run)
    browser = Mock()
    monkeypatch.setattr("webbrowser.open", browser)

    assert (
        plugins.show_dialog(
            "About AI Guardian",
            "Author: Dominique Vernier (ITDoVe)",
            links=(("(ITDoVe)", "https://github.com/itdove"),),
        )
        is expected
    )

    assert run.call_count == launches
    if launches == 2:
        assert "_show_nicegui_message" in run.call_args.args[0][2]
    browser.assert_not_called()


def test_about_stays_visible_when_the_window_manager_releases_the_raising_hint(
    monkeypatch,
):
    """USER EXPERIENCE: About opens → stays visible after its startup hint ends.

    Model a WM that drops the dialog behind other windows when topmost is cleared.
    This is a deterministic activation contract, not live desktop verification.
    """
    state = {"normal": False, "focused": False, "topmost": False}
    root = Mock()

    def deiconify():
        state["normal"] = True

    def focus_force():
        state["focused"] = True

    def attributes(name, value):
        assert name == "-topmost"
        state["topmost"] = value
        if not value:
            state["normal"] = False
            state["focused"] = False

    def mainloop():
        for call in root.after_idle.call_args_list:
            call.args[0]()
        for call in root.after.call_args_list:
            call.args[1]()

    root.deiconify.side_effect = deiconify
    root.focus_force.side_effect = focus_force
    root.attributes.side_effect = attributes
    root.mainloop.side_effect = mainloop
    ttk = SimpleNamespace(Frame=Mock(), Label=Mock(), Button=Mock(), Scrollbar=Mock())
    tk = SimpleNamespace(
        Tk=Mock(return_value=root), Canvas=Mock(), ttk=ttk, TclError=RuntimeError
    )
    monkeypatch.setitem(sys.modules, "tkinter", tk)
    monkeypatch.setitem(sys.modules, "tkinter.ttk", ttk)
    monkeypatch.setattr("ai_guardian.ui.display._ensure_tcl_library", lambda: None)
    monkeypatch.setattr(dialog_placement, "_place_window_on_screen", Mock())
    browser = Mock()
    monkeypatch.setattr("webbrowser.open", browser)
    dialog_placement._show_tkinter_message(
        "About AI Guardian",
        "Author: Dominique Vernier (ITDoVe)",
        links=(("(ITDoVe)", "https://github.com/itdove"),),
    )
    assert state == {"normal": True, "focused": True, "topmost": False}
    root.iconify.assert_not_called()
    root.withdraw.assert_called_once()
    browser.assert_not_called()


@pytest.mark.parametrize("per_daemon", [False, True])
@pytest.mark.parametrize("failure_stage", ["metadata", "renderer"])
@pytest.mark.parametrize("preference", ["auto", "headless"])
def test_about_failure_is_reported_without_private_contents_or_replacement_modal(
    monkeypatch, caplog, per_daemon, failure_stage, preference
):
    """USER EXPERIENCE: About fails -> safe diagnostic, not a replacement dialog.

    Desktop notification reports failure without claiming the window never opened.
    Headless stays noninteractive. Metadata/renderer error details are never echoed.
    """
    # CLI tests may suppress logging globally; pytest restores this capture scope.
    caplog.set_level("WARNING", logger="ai_guardian")
    target = SimpleNamespace(name="example-daemon", runtime="container")
    client = Mock()
    client.get_about.return_value = {"version": "1.24.0", "scanners": []}
    dialog = Mock(return_value=True)
    failure = RuntimeError("private response and dialog contents")
    if failure_stage == "metadata":
        client.get_about.side_effect = failure
    else:
        dialog.side_effect = failure
    tray = SimpleNamespace(
        _targets=[target], _multi_client=client, _daemon_about_cache={}
    )
    builder = menu_builder.TrayMenuBuilder(tray)
    monkeypatch.setattr(builder, "_capture_tray_screen_bounds", lambda icon: None)
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", preference)
    monkeypatch.setattr(plugins, "show_dialog", dialog)
    notify = Mock()
    monkeypatch.setattr(menu_builder.tray_notifications, "show_notification", notify)
    thread = Mock()
    monkeypatch.setattr(menu_builder.threading, "Thread", thread)
    action = builder._on_daemon_about(0) if per_daemon else builder._on_about

    action(None, None)
    thread.call_args.kwargs["target"]()

    assert dialog.call_count == int(failure_stage == "renderer")
    assert "About dialog failed (RuntimeError)" in caplog.text
    assert "private response" not in caplog.text
    if preference == "headless":
        notify.assert_not_called()
    else:
        notify.assert_called_once_with(
            "AI Guardian",
            "About information could not be shown. Check the tray logs for details.",
        )


@pytest.mark.parametrize("per_daemon", [False, True])
def test_about_no_ui_result_does_not_claim_an_error_or_reopen(monkeypatch, per_daemon):
    """USER EXPERIENCE: A terminal no-UI result does not trigger another surface."""
    target = SimpleNamespace(name="example-daemon", runtime="container")
    client = Mock()
    client.get_about.return_value = {"version": "1.24.0", "scanners": []}
    builder = menu_builder.TrayMenuBuilder(
        SimpleNamespace(_targets=[target], _multi_client=client, _daemon_about_cache={})
    )
    monkeypatch.setattr(builder, "_capture_tray_screen_bounds", lambda icon: None)
    dialog, notify, thread = Mock(return_value=False), Mock(), Mock()
    monkeypatch.setattr(plugins, "show_dialog", dialog)
    monkeypatch.setattr(menu_builder.tray_notifications, "show_notification", notify)
    monkeypatch.setattr(menu_builder.threading, "Thread", thread)

    action = builder._on_daemon_about(0) if per_daemon else builder._on_about
    action(None, None)
    thread.call_args.kwargs["target"]()

    dialog.assert_called_once()
    notify.assert_not_called()
