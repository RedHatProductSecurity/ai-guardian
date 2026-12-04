"""Shared menu layouts and selected-connection action binding."""

from unittest import mock

import pytest

from ai_guardian.daemon.discovery import DaemonTarget
from ai_guardian.tray.ssh_connections import target_action
from ai_guardian.tray.pause import PauseSnapshot
from tests.fixtures.tray_pause import pause_values
from tests.fixtures.ssh_tray import build, find, make_tray, visible


@pytest.fixture
def remote():
    return DaemonTarget(
        "ssh-vm",
        "ssh",
        status="running",
        ssh_id="vm-id",
        ssh_tunnel=mock.Mock(),
        ssh_commands=mock.Mock(cli={"python": "/remote/venv/bin/python"}),
        stats={
            "request_count": 42,
            "version": "1.21.0",
            "mcp_installed": True,
            "mcp_proactive_level": "high",
        },
    )


@pytest.fixture
def upgrade_tray(remote, monkeypatch):
    from ai_guardian.tray.health import TrayHealthMonitor

    monkeypatch.setattr("ai_guardian.__version__", "1.24.0")
    tray = make_tray([remote])
    tray._health = TrayHealthMonitor(tray)
    key = (remote.name, remote.runtime)
    tray._health._daemon_versions[key] = "1.21.0"
    tray._health._version_mismatch_notified.add(key)
    tray._multi_client.check_pip_available.return_value = True
    return tray


def test_ssh_pip_result_refreshes_native_menu(remote, upgrade_tray):
    tray = upgrade_tray
    tray._health._check_pip_available_for_target(remote)

    tray._multi_client.check_pip_available.assert_called_once_with(remote)
    assert tray._health._is_upgrade_available(remote)
    tray._dispatch_to_main.assert_called_once_with(tray._refresh_menu)


@pytest.mark.parametrize("error", [False, True])
def test_failed_ssh_pip_probe_is_retried_with_backoff(remote, upgrade_tray, error):
    tray = upgrade_tray
    key = (remote.name, remote.runtime)
    tray._multi_client.check_pip_available.return_value = False
    if error:
        tray._multi_client.check_pip_available.side_effect = OSError("SSH unavailable")
    with mock.patch("ai_guardian.tray.health.time.monotonic", return_value=100):
        tray._health._check_pip_available_for_target(remote)
    assert not tray._health._is_upgrade_available(remote)

    with (
        mock.patch("ai_guardian.tray.health.time.monotonic", return_value=110),
        mock.patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        tray._health._check_version_mismatch()
    thread.assert_not_called()

    with (
        mock.patch("ai_guardian.tray.health.time.monotonic", return_value=161),
        mock.patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        tray._health._check_version_mismatch()
        thread.assert_called_once()
        assert thread.call_args.kwargs["name"] == "pip-check"
        tray._multi_client.check_pip_available.side_effect = None
        tray._multi_client.check_pip_available.return_value = True
        thread.call_args.kwargs["target"](
            *thread.call_args.kwargs["args"], **thread.call_args.kwargs["kwargs"]
        )
    assert tray._health._pip_available[key]
    assert tray._health._is_upgrade_available(remote)


@pytest.mark.parametrize(
    "changed", ["ssh_tunnel", "ssh_commands", "target", "client", "cli", "ssh_id"]
)
def test_ssh_pip_cache_does_not_survive_connection_change(
    remote, upgrade_tray, changed
):
    tray = upgrade_tray
    tray._health._check_pip_available_for_target(remote)
    if changed == "target":
        from dataclasses import replace

        remote = replace(remote)
        tray._targets = [remote]
    elif changed == "client":
        tray._multi_client = mock.Mock()
    elif changed == "cli":
        remote.ssh_commands.cli["python"] = "/remote/new-venv/bin/python"
    elif changed == "ssh_id":
        remote.ssh_id = "new-id"
    else:
        setattr(remote, changed, mock.Mock(cli=dict(remote.ssh_commands.cli)))

    with mock.patch("ai_guardian.tray.health.threading.Thread") as thread:
        tray._health._check_version_mismatch()
    thread.assert_called_once()
    assert thread.call_args.kwargs["args"] == (remote,)
    assert not tray._health._is_upgrade_available(remote)


@pytest.mark.parametrize(
    "changed", ["ssh_tunnel", "ssh_commands", "removed", "offline", "cli"]
)
def test_stale_ssh_pip_probe_cannot_enable_upgrade(remote, upgrade_tray, changed):
    tray = upgrade_tray

    def connection_changed(_target):
        if changed == "removed":
            tray._targets = []
        elif changed == "offline":
            remote.status = "offline"
        elif changed == "cli":
            remote.ssh_commands.cli["python"] = "/remote/new-venv/bin/python"
        else:
            setattr(remote, changed, mock.Mock(cli=dict(remote.ssh_commands.cli)))
        return True

    tray._multi_client.check_pip_available.side_effect = connection_changed
    tray._health._check_pip_available_for_target(remote)
    assert not tray._health._is_upgrade_available(remote)
    tray._dispatch_to_main.assert_not_called()


def test_ssh_pip_probe_deduplicates_and_ignores_replaced_worker(remote, upgrade_tray):
    tray = upgrade_tray
    with mock.patch("ai_guardian.tray.health.threading.Thread") as thread:
        tray._health._check_version_mismatch()
        old = thread.call_args.kwargs
        tray._health._check_version_mismatch()
        thread.assert_called_once()
        remote.ssh_tunnel = mock.Mock()
        tray._health._check_version_mismatch()
        new = thread.call_args.kwargs
    new["target"](*new["args"], **new["kwargs"])
    old["target"](*old["args"], **old["kwargs"])
    tray._multi_client.check_pip_available.assert_called_once_with(remote)
    assert tray._health._is_upgrade_available(remote)


def test_old_ssh_probe_completion_cannot_overwrite_new_result(remote, upgrade_tray):
    tray = upgrade_tray

    def reconnect_during_probe(_target):
        remote.ssh_tunnel = mock.Mock()
        tray._multi_client.check_pip_available.side_effect = None
        tray._multi_client.check_pip_available.return_value = False
        tray._health._check_pip_available_for_target(remote)
        return True

    tray._multi_client.check_pip_available.side_effect = reconnect_during_probe
    tray._health._check_pip_available_for_target(remote)
    assert not tray._health._pip_available[(remote.name, remote.runtime)]
    tray._dispatch_to_main.assert_called_once_with(tray._refresh_menu)


def test_successful_ssh_pip_probe_stays_cached(remote, upgrade_tray):
    tray = upgrade_tray
    with mock.patch("ai_guardian.tray.health.time.monotonic", return_value=100):
        tray._health._check_pip_available_for_target(remote)
    with (
        mock.patch("ai_guardian.tray.health.time.monotonic", return_value=200),
        mock.patch("ai_guardian.tray.health.threading.Thread") as thread,
    ):
        tray._health._check_version_mismatch()
    thread.assert_not_called()
    assert tray._health._is_upgrade_available(remote)


def test_offline_ssh_target_cannot_keep_cached_upgrade_suggestion(remote, upgrade_tray):
    tray = upgrade_tray
    tray._health._check_pip_available_for_target(remote)
    remote.status = "offline"
    with mock.patch("ai_guardian.tray.health.threading.Thread") as thread:
        tray._health._check_version_mismatch()
    thread.assert_not_called()
    assert not tray._health._is_upgrade_available(remote)


@pytest.mark.parametrize(
    "success,restarted", [(True, True), (True, False), (False, False)]
)
def test_ssh_upgrade_only_syncs_selected_target_and_keeps_failed_warning(
    remote, upgrade_tray, success, restarted
):
    tray = upgrade_tray
    key = (remote.name, remote.runtime)
    other = DaemonTarget("other", "ssh", status="running", ssh_id="other-id")
    other_key = (other.name, other.runtime)
    tray._targets.append(other)
    tray._health._version_mismatch_notified.add(other_key)
    tray._health._daemon_versions[other_key] = "1.20.0"
    tray._health._pip_available.update({key: True, other_key: True})
    tray._multi_client.run_pip_upgrade.return_value = (success, "result")
    tray._multi_client.send_restart.return_value = restarted
    with (
        mock.patch("subprocess.run") as run,
        mock.patch("ai_guardian.tray.plugins.send_notification"),
    ):
        tray._health._do_upgrade_daemon(remote)
    run.assert_not_called()
    tray._multi_client.run_pip_upgrade.assert_called_once_with(remote, "1.24.0")
    if success:
        tray._multi_client.send_restart.assert_called_once_with(remote)
    else:
        tray._multi_client.send_restart.assert_not_called()
    assert (key in tray._health._version_mismatch_notified) is not (
        success and restarted
    )
    assert other_key in tray._health._version_mismatch_notified
    assert tray._health._daemon_versions[other_key] == "1.20.0"
    assert tray._health._pip_available[other_key]
    assert key not in tray._health._upgrade_in_progress


def test_discovered_alias_menu_actions_use_pystray_supported_arity(remote, monkeypatch):
    monkeypatch.setenv("PYSTRAY_BACKEND", "dummy")
    pystray = pytest.importorskip("pystray")
    tray = make_tray([DaemonTarget("local", "local", status="paused"), remote])
    tray._discovery = mock.Mock()
    tray._discovery.ssh_alias_discovery = {
        "enabled": True,
        "aliases": ["guardian-test"],
        "notices": [],
    }
    tray._stopped_container_targets = []

    with (
        mock.patch("ai_guardian.tray.app.pystray", pystray),
        mock.patch("ai_guardian.tray.menu_builder.pystray", pystray),
        mock.patch("ai_guardian.tray.plugin_runner.pystray", pystray),
    ):
        menu = tray._build_tray_menu()

    ssh_menu = next(item for item in menu if item.text == "SSH")
    candidate = next(
        item
        for item in ssh_menu.submenu.items
        if item.text == "SSH aliases available to pair (1)"
    )
    alias_item = candidate.submenu.items[0]
    review = alias_item.submenu.items[0]
    with mock.patch.object(tray, "_on_add_ssh_daemon") as add_daemon:
        review._action("icon", "item")
    add_daemon.assert_called_once_with("icon", "item", alias="guardian-test")


@pytest.mark.parametrize("multi", [False, True])
def test_standard_menu_structure_and_cached_selected_vm_statistics(remote, multi):
    tray = make_tray(([DaemonTarget("local", "local")] if multi else []) + [remote])
    menu = build(tray)
    if multi:
        menu = visible(menu)[1].submenu
    labels = [item.label for item in visible(menu)]
    standard = [
        "Status",
        *([] if multi else ["Pause..."]),
        "Terminal",
        "Console",
        "Violations",
        "Metrics & Audit",
        "Statistics",
    ]
    assert [label for label in labels if label in standard] == standard
    assert find(build(tray), "Pause...").submenu is None
    assert "Maintenance" in labels
    assert "MCP Proactive: high" in labels
    assert "Manage SSH connection..." in labels
    assert "Web Console" not in labels
    assert find(find(menu, "Statistics").submenu, "Requests: 42")
    tray._multi_client.get_status.assert_not_called()


@pytest.mark.parametrize(
    "panel,page",
    [("Console", ""), ("Violations", "violations"), ("Metrics & Audit", "metrics")],
)
def test_navigation_bound_after_reorder_and_never_autostarts_workstation(
    remote, panel, page
):
    local = DaemonTarget("local", "local")
    tray = make_tray([local, remote])
    menu = visible(build(tray))[1].submenu
    tray._targets.reverse()
    with (
        mock.patch("ai_guardian.tray.ssh_connections.threading.Thread") as thread,
        mock.patch(
            "ai_guardian.tray.dialog_placement._get_tray_screen_bounds",
            return_value=None,
        ),
        mock.patch("ai_guardian.tray.menu.open_web_console") as open_console,
    ):
        find(menu, panel).action(None, None)
        open_console.assert_not_called()
        thread.call_args.kwargs["target"]()
    open_console.assert_called_once_with(remote.name, page)
    tray._check_and_autostart_daemon.assert_not_called()


def test_pause_worker_keeps_clicked_tunnel_and_reports_failure(remote):
    tray = make_tray([remote])
    remote.stats["paused"] = False
    tray._multi_client.get_status.side_effect = lambda _: remote.stats
    snapshot = PauseSnapshot(tray)
    selection = snapshot.resolve(pause_values(snapshot))
    old = remote.ssh_tunnel
    tray._multi_client.send_pause.return_value = False
    remote.ssh_tunnel = mock.Mock()
    assert selection[0].target.ssh_tunnel is old
    assert "connection changed" in snapshot.request(*selection)
    tray._multi_client.send_pause.assert_not_called()


def test_removed_connection_cannot_retarget_another_vm(remote):
    tray = make_tray([remote])
    callback = mock.Mock()
    with (
        mock.patch("ai_guardian.tray.ssh_connections.threading.Thread") as thread,
        mock.patch(
            "ai_guardian.tray.dialog_placement._get_tray_screen_bounds",
            return_value=None,
        ),
        mock.patch("ai_guardian.tray.plugins.show_dialog") as dialog,
    ):
        target_action(tray, remote, callback)()
        tray._targets = [DaemonTarget("replacement", "ssh")]
        thread.call_args.kwargs["target"]()
    callback.assert_not_called()
    assert "removed" in dialog.call_args.args[1]


@pytest.mark.parametrize(
    "stats,label",
    [
        ({}, "MCP Proactive: unavailable"),
        ({"mcp_installed": False}, "MCP: not installed"),
    ],
)
def test_missing_remote_mcp_fields_never_use_workstation_state(remote, stats, label):
    remote.stats = stats
    tray = make_tray([remote])
    menu = find(build(tray), label)
    assert not find(menu.submenu, "high").enabled
    assert "reconnect or upgrade" in visible(menu.submenu)[0].label


def test_remote_mcp_write_uses_vm_global_scope_only(remote):
    tray = make_tray([remote])
    tray._multi_client.write_config.return_value = {"status": "ok"}
    level = find(find(build(tray), "MCP Proactive: high").submenu, "medium")
    with (
        mock.patch("ai_guardian.tray.ssh_connections.threading.Thread") as thread,
        mock.patch(
            "ai_guardian.tray.dialog_placement._get_tray_screen_bounds",
            return_value=None,
        ),
    ):
        level.action(None, None)
        tray._multi_client.write_config.assert_not_called()
        thread.call_args.kwargs["target"]()
    args = tray._multi_client.write_config.call_args.args
    assert args[0].ssh_id == remote.ssh_id
    assert args[1:] == ("global", "mcp_server", "proactive_level", "medium")
    assert tray._proactive_level == "low"


@pytest.mark.parametrize("scope", ["dir", "session"])
@pytest.mark.parametrize("resume", [False, True])
def test_scoped_pause_controls_keep_clicked_connection_and_never_broaden(
    remote, scope, resume
):
    tray = make_tray([remote, DaemonTarget("local", "local")])
    verb = "resume" if resume else "pause"
    operation = getattr(tray._multi_client, f"send_{verb}_{scope}")
    operation.return_value = False
    remote.stats.update(
        paused=False,
        active_project_dirs=["/vm/project"],
        paused_dirs={"/vm/project": 0} if resume else {},
        active_sessions=[{"session_key": "stable-vm-session", "paused": resume}],
    )
    tray._multi_client.get_status.side_effect = lambda _: remote.stats
    snapshot = PauseSnapshot(tray)
    identity = "/vm/project" if scope == "dir" else "stable-vm-session"
    selection = snapshot.resolve(
        pause_values(
            snapshot,
            scope=scope,
            identity=identity,
            action="Resume" if resume else "Pause",
        )
    )
    remote.ssh_tunnel = mock.Mock()
    tray._targets.reverse()
    assert "no request was sent" in snapshot.request(*selection)
    operation.assert_not_called()
    tray._multi_client.send_pause.assert_not_called()
    tray._multi_client.send_resume.assert_not_called()


def test_ssh_upgrade_cannot_fall_back_to_workstation_without_transport(remote):
    from ai_guardian.tray.health import TrayHealthMonitor

    tray = make_tray([remote])
    tray._health = TrayHealthMonitor(tray)
    tray._multi_client = None
    with (
        mock.patch("subprocess.run") as run,
        mock.patch("ai_guardian.tray.plugins.send_notification") as notify,
    ):
        tray._health._check_pip_available_for_target(remote)
        tray._health._do_upgrade_daemon(remote)
    run.assert_not_called()
    assert not tray._health._pip_available[(remote.name, "ssh")]
    assert "no workstation upgrade was run" in notify.call_args.args[1]


def test_ssh_upgrade_reports_unconfirmed_restart_without_clearing_version_warning(
    remote,
):
    from ai_guardian.tray.health import TrayHealthMonitor

    tray = make_tray([remote])
    tray._health = TrayHealthMonitor(tray)
    key = (remote.name, "ssh")
    tray._health._version_mismatch_notified.add(key)
    tray._multi_client.run_pip_upgrade.return_value = (True, "updated")
    tray._multi_client.send_restart.return_value = False
    with mock.patch("ai_guardian.tray.plugins.send_notification") as notify:
        tray._health._do_upgrade_daemon(remote)
    assert "restart was not confirmed" in notify.call_args.args[1]
    assert key in tray._health._version_mismatch_notified
    assert key not in tray._health._upgrade_in_progress


def test_offline_vm_keeps_terminal_start_management_and_explicit_status(remote):
    remote.status = "offline"
    remote.stats = None
    remote.ssh_tunnel = None
    remote.error_message = "SSH daemon offline; reconnecting with backoff."
    tray = make_tray([remote])
    menu = build(tray)
    assert find(menu, "Terminal").enabled
    assert find(menu, "Start daemon")
    assert find(menu, "Reconnect SSH tunnel").visible
    assert find(menu, "Manage SSH connection...")
    assert not find(menu, "Console").enabled
    assert "Offline" in tray._menu._daemon_status_details(remote)[1]
    assert "backoff" in tray._menu._daemon_status_details(remote)[3]


def test_connected_ssh_target_hides_manual_reconnect_action(remote):
    tray = make_tray([remote])
    menu = build(tray)

    reconnect = next(
        item
        for item in menu.items
        if getattr(item, "text", None) == "Reconnect SSH tunnel"
    )
    assert not reconnect.visible


def test_vm_directory_label_never_shortens_against_workstation_home(remote):
    remote.working_dir = "/workstation/home/project"
    tray = make_tray([remote])
    with mock.patch(
        "ai_guardian.daemon.working_dir.shorten_path", return_value="~/project"
    ) as shorten:
        assert (
            tray._menu._working_dir_menu_label(remote)
            == "Working Dir: /workstation/home/project"
        )
    shorten.assert_not_called()


def test_local_first_then_alphabetical_across_remote_transports():
    from ai_guardian.tray.app import DaemonTray

    targets = [
        DaemonTarget("Zulu", "ssh"),
        DaemonTarget("beta", "container"),
        DaemonTarget("workstation", "local"),
        DaemonTarget("Alpha", "manual"),
        DaemonTarget("delta", "kubernetes"),
    ]
    assert [t.name for t in DaemonTray._sort_targets(targets)] == [
        "workstation",
        "Alpha",
        "beta",
        "delta",
        "Zulu",
    ]
    assert targets[0].name == "Zulu"  # discovery's list is not mutated
    assert [t.name for t in DaemonTray._sort_targets(reversed(targets))] == [
        "workstation",
        "Alpha",
        "beta",
        "delta",
        "Zulu",
    ]


def test_container_action_cannot_retarget_vm_when_sort_order_changes(remote):
    container = DaemonTarget(
        "Zulu", "container", status="running", container_id="container-z"
    )
    tray = make_tray([container, remote])
    menu = visible(build(tray))[0].submenu
    tray._targets.reverse()
    find(menu, "Terminal").action(None, None)
    tray._multi_client.open_shell.assert_called_once_with(container)


def test_discovery_sorts_before_plugin_binding_and_preserves_selection(remote):
    remote.name = "Zulu"
    tray = make_tray([remote])
    tray._active_target = remote
    tray._status = "running"
    tray._anim = mock.Mock()
    tray._discovery = mock.Mock(stopped_container_targets=[])
    tray._menu._apply_working_dirs = mock.Mock()
    tray._plugins._poll_plugins = mock.Mock()
    tray._register_tray_with_remotes = mock.Mock()
    tray._catchup_remote_traces = mock.Mock()
    targets = [
        remote,
        DaemonTarget("alpha", "container"),
        DaemonTarget("workstation", "local"),
    ]
    tray._on_targets_updated(targets)
    assert [t.name for t in tray._targets] == ["workstation", "alpha", "Zulu"]
    assert tray._active_target is remote
    tray._plugins._poll_plugins.assert_called_once()
    assert tray._violation_mirror_wake.is_set()


def test_same_count_reorder_rebuilds_descriptors_after_popup_closes(remote):
    tray = make_tray([DaemonTarget("local", "local"), remote])
    tray._menu_target_snapshot = tray._target_menu_identity()
    tray._menu_target_count = 2
    tray._menu_stopped_container_count = 0
    tray._menu_stopped_container_snapshot = ()
    tray._stopped_container_targets = []
    tray._icon = mock.Mock()
    tray._appindicator_menu_open = True
    tray._build_tray_menu = mock.Mock(return_value="replacement-menu")
    tray._schedule_appindicator_menu_watch = mock.Mock()
    tray._targets.reverse()
    # Use the actual implementation, not the fixture's dispatch stub.
    from ai_guardian.tray.app import DaemonTray

    DaemonTray._refresh_menu(tray)
    tray._build_tray_menu.assert_not_called()
    assert tray._menu_refresh_pending
    tray._appindicator_menu_open = False
    DaemonTray._refresh_menu(tray)
    tray._build_tray_menu.assert_called_once()
    assert tray._icon.menu == "replacement-menu"


@pytest.mark.parametrize(
    "changed_field,value",
    [
        ("url", "https://new.invalid:9443/api"),
        ("host", "new.invalid"),
        ("port", 9443),
        ("ca_file", "/etc/ai-guardian/new-ca.pem"),
        ("server_name", "new.invalid"),
        ("certificate_sha256", "ab" * 32),
    ],
)
def test_manual_target_menu_identity_tracks_endpoint_and_tls_changes(
    changed_field, value
):
    tls = {
        "ca_file": "/etc/ai-guardian/ca.pem",
        "server_name": "daemon.invalid",
        "certificate_sha256": "cd" * 32,
    }
    original = DaemonTarget(
        "configured",
        "manual",
        host="daemon.invalid",
        port=8443,
        url="https://daemon.invalid:8443/api",
        tls=tls,
    )
    replacement_values = {
        "host": original.host,
        "port": original.port,
        "url": original.url,
        "tls": dict(tls),
    }
    if changed_field in tls:
        replacement_values["tls"][changed_field] = value
    else:
        replacement_values[changed_field] = value
    replacement = DaemonTarget("configured", "manual", **replacement_values)
    tray = make_tray([original])
    original_identity = tray._target_menu_identity()

    tray._targets = [replacement]

    assert tray._target_menu_identity() != original_identity


def test_equivalent_manual_discovery_keeps_menu_identity_stable():
    def target():
        return DaemonTarget(
            "configured",
            "manual",
            host="daemon.invalid",
            port=8443,
            url="https://daemon.invalid:8443/api",
            tls={"server_name": "daemon.invalid"},
        )

    tray = make_tray([target()])
    original_identity = tray._target_menu_identity()

    tray._targets = [target()]

    assert tray._target_menu_identity() == original_identity


def test_ssh_target_menu_identity_tracks_connection_generation(remote):
    tray = make_tray([remote])
    original_identity = tray._target_menu_identity()
    replacement = DaemonTarget(
        remote.name,
        "ssh",
        status=remote.status,
        ssh_id=remote.ssh_id,
    )

    tray._targets = [replacement]

    assert tray._target_menu_identity() != original_identity


def test_manual_discovery_refresh_rebuilds_actions_for_replacement_target():
    from ai_guardian.tray.app import DaemonTray

    local = DaemonTarget("workstation", "local", status="running")
    original = DaemonTarget(
        "remote",
        "manual",
        status="running",
        host="old.invalid",
        port=8443,
        url="https://old.invalid:8443/api",
        tls={"server_name": "old.invalid"},
    )
    replacement = DaemonTarget(
        "remote",
        "manual",
        status="running",
        host="new.invalid",
        port=9443,
        url="https://new.invalid:9443/api",
        tls={"server_name": "new.invalid", "certificate_sha256": "ef" * 32},
    )
    tray = make_tray([local, original])
    tray._icon = mock.Mock()
    tray._icon.menu = build(tray)
    tray._appindicator_menu_open = False
    tray._menu_target_count = len(tray._targets)
    tray._menu_target_snapshot = tray._target_menu_identity()
    tray._menu_stopped_container_count = 0
    tray._menu_stopped_container_snapshot = ()
    tray._stopped_container_targets = []
    tray._status = "running"
    tray._active_target = local
    tray._menu._invalidate_stats = mock.Mock()
    tray._menu._apply_working_dirs = mock.Mock()
    tray._plugins._poll_plugins = mock.Mock()
    tray._anim = mock.Mock()
    tray._anim._refresh_menu_and_clear_discovery_flag.side_effect = lambda: (
        DaemonTray._refresh_menu(tray)
    )
    tray._discovery = mock.Mock(stopped_container_targets=[])
    tray._register_tray_with_remotes = mock.Mock()
    tray._catchup_remote_traces = mock.Mock()
    tray._dispatch_to_main.side_effect = lambda callback: callback()
    tray._build_tray_menu = mock.Mock(side_effect=lambda: build(tray))
    tray._schedule_appindicator_menu_watch = mock.Mock()

    tray._on_targets_updated([local, replacement])

    tray._build_tray_menu.assert_called_once_with()
    remote_menu = visible(tray._icon.menu)[1].submenu
    find(remote_menu, "Terminal").action(None, None)
    tray._multi_client.open_shell.assert_called_once_with(replacement)


def test_remote_counter_and_mcp_changes_trigger_native_menu_refresh(remote):
    tray = make_tray([remote])
    tray._status = "running"
    tray._stopped_container_targets = []
    before = tray._build_stats_snapshot()
    assert before is not None
    remote.stats = {**remote.stats, "request_count": 43}
    after = tray._build_stats_snapshot()
    assert after != before
    remote.stats["mcp_proactive_level"] = "low"
    assert tray._build_stats_snapshot() != after


@pytest.mark.parametrize(
    "config,expected",
    [
        ({}, "low"),
        ({"mcp_server": {"proactive_level": "high"}}, "high"),
        ({"mcp_server": None}, "low"),
    ],
)
def test_daemon_publishes_its_own_mcp_menu_state(tmp_path, config, expected):
    from ai_guardian.daemon.state import DaemonState

    state = DaemonState(
        config_path=tmp_path / "config.json",
        sessions_file=tmp_path / "sessions.json",
        pause_file=tmp_path / "paused",
    )
    state._config = config
    state._mcp_installed = True
    stats = state.get_stats()
    assert stats["mcp_installed"] is True
    assert stats["mcp_proactive_level"] == expected
    assert stats["mcp_enabled"] is True
