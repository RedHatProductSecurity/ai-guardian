"""UX contracts for connecting directly from tray sandbox creation."""

from types import SimpleNamespace
from unittest import mock

import pytest


def test_tls_host_config_uses_an_independent_enrolled_container_identity(
    tmp_path, monkeypatch
):
    """Sharing security rules does not share the host daemon's private TLS key."""
    import json
    import subprocess
    from ai_guardian.sandbox import create_sandbox

    host = tmp_path / "ai-guardian.json"
    original = {
        "daemon": {
            "rest_tls": {
                "enabled": True,
                "cert_file": "/host/cert.pem",
                "key_file": "/host/private.key",
            }
        },
        "secret_scanning": {"enabled": True},
    }
    host.write_text(json.dumps(original), encoding="utf-8")
    monkeypatch.delenv("AI_GUARDIAN_PROFILE", raising=False)
    args = SimpleNamespace(
        runtime="container",
        container_engine="podman",
        name="tls-sandbox",
        config_dir=str(tmp_path),
        cli="qwen",
        command_args=[],
    )
    with (
        mock.patch("ai_guardian.sandbox._sandbox_name_exists", return_value=False),
        mock.patch("ai_guardian.sandbox._run", return_value=0) as launch,
        mock.patch(
            "ai_guardian.sandbox._run_capture",
            return_value=subprocess.CompletedProcess([], 0, "a" * 64, ""),
        ),
        mock.patch(
            "ai_guardian.daemon.container_tls.prepare_container_tls",
            return_value=tmp_path / "dedicated-identity",
        ),
        mock.patch("ai_guardian.daemon.container_tls.enroll_container_tls") as enroll,
    ):
        assert create_sandbox(args, interactive=False, output=[]) == 0
    command = launch.call_args.args[0]
    assert "/host/private.key" not in " ".join(command)
    assert (
        "AI_GUARDIAN_CONTAINER_TLS_DIR=/sandbox/.config/ai-guardian/container-tls"
        in command
    )
    enroll.assert_called_once_with(tmp_path / "dedicated-identity", "podman", "a" * 64)
    assert json.loads(host.read_text(encoding="utf-8")) == original


@pytest.mark.parametrize("runtime", ["container", "openshell"])
def test_creation_cli_list_is_alphabetical_without_changing_defaults_or_support(
    runtime, monkeypatch
):
    """Runtime changes keep alphabetized CLI choices and preserve supported selections."""
    from ai_guardian.ide_registry import SANDBOX_CLI_IDE_TYPES_BY_RUNTIME
    from ai_guardian.tray.app import DaemonTray

    monkeypatch.delenv("AI_GUARDIAN_CLI", raising=False)
    tray = DaemonTray(
        get_stats_callback=lambda: {},
        stop_callback=lambda: None,
        pause_callback=lambda _minutes: None,
        multi_client=mock.MagicMock(),
    )
    with mock.patch(
        "ai_guardian.tray.menu_builder.discover_openshell_policies", return_value=()
    ):
        fields = tray._menu._sandbox_create_fields({"runtime": runtime})
        selected_fields = tray._menu._sandbox_create_fields(
            {"runtime": runtime, "cli": "claude"}
        )
    cli = next(field for field in fields if field["name"] == "cli")
    selected_cli = next(field for field in selected_fields if field["name"] == "cli")
    assert cli["default"] == "codex"
    assert selected_cli["default"] == "claude"
    assert cli["choices"] == tuple(
        sorted(SANDBOX_CLI_IDE_TYPES_BY_RUNTIME[runtime], key=str.casefold)
    )
    assert set(cli["choices"]) == set(SANDBOX_CLI_IDE_TYPES_BY_RUNTIME[runtime])
    for selected_runtime, choices in cli["choices_by"]["values"].items():
        assert choices == tuple(sorted(choices, key=str.casefold))
        assert set(choices) == set(SANDBOX_CLI_IDE_TYPES_BY_RUNTIME[selected_runtime])
    assert ("qwen" in cli["choices"]) is (runtime == "container")


@pytest.mark.parametrize("runtime", ["container", "openshell"])
def test_user_experience_successful_tray_creation_offers_connect(runtime):
    """
    USER EXPERIENCE: Successful tray creation can connect to that sandbox.

    Scenario:
    1. The user creates a container or OpenShell sandbox from the tray.
    2. Creation succeeds and the completion dialog keeps its output visible.
    3. The user selects Connect in that dialog.

    Expected experience:
    - Connect appears only in the successful completion state.
    - Connect launches the existing interactive flow for the new name/runtime.
    - Creation is not repeated; Copy and Close remain available.
    """
    from ai_guardian.tray.app import DaemonTray

    tray = DaemonTray(
        get_stats_callback=lambda: {},
        stop_callback=lambda: None,
        pause_callback=lambda _minutes: None,
        multi_client=mock.MagicMock(),
    )
    progress = mock.MagicMock()

    with (
        mock.patch("ai_guardian.sandbox.create_sandbox", return_value=0) as create,
        mock.patch.object(
            tray._menu, "_show_sandbox_progress", return_value=progress
        ) as show_progress,
        mock.patch(
            "ai_guardian.tray.menu_builder.tray_menu.launch_sandbox_command"
        ) as launch,
        mock.patch(
            "ai_guardian.tray.menu_builder.tray_notifications.show_notification"
        ),
    ):
        tray._menu._run_sandbox_create(
            SimpleNamespace(runtime=runtime, name="ag-created")
        )
        connect = show_progress.call_args.kwargs["on_connect"]
        connect()

    create.assert_called_once()
    progress.finish.assert_called_once_with(
        True,
        "Sandbox 'ag-created' created.",
        "",
        show_connect=True,
    )
    target, operation, arguments = launch.call_args.args
    assert target.name == "ag-created"
    assert tray._menu._sandbox_runtime(target) == runtime
    assert operation == "connect"
    assert arguments == ["ag-created"]
    assert launch.call_args.kwargs == {"keep_open": True}


def test_user_experience_failed_tray_creation_keeps_log_without_connect():
    """
    USER EXPERIENCE: Failed creation remains reviewable without Connect.

    Expected experience:
    - The failure details stay in the completion dialog for review.
    - No Connect action is enabled or offered after a failed create.
    - The separate failure-log fallback is not opened when progress is available.
    """
    from ai_guardian.tray.app import DaemonTray

    tray = DaemonTray(
        get_stats_callback=lambda: {},
        stop_callback=lambda: None,
        pause_callback=lambda _minutes: None,
        multi_client=mock.MagicMock(),
    )
    progress = mock.MagicMock()

    def fail_create(_args, *, interactive, output):
        assert interactive is False
        output.append("runtime failed\n")
        return 1

    with (
        mock.patch("ai_guardian.sandbox.create_sandbox", side_effect=fail_create),
        mock.patch.object(tray._menu, "_show_sandbox_progress", return_value=progress),
        mock.patch("ai_guardian.tray.sandbox_dialog.show_sandbox_log") as show_log,
    ):
        tray._menu._run_sandbox_create(
            SimpleNamespace(runtime="openshell", name="ag-failed")
        )

    progress.finish.assert_called_once_with(
        False, "Unable to create sandbox 'ag-failed'.", "runtime failed"
    )
    show_log.assert_not_called()
