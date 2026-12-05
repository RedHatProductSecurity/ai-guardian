"""Tests for the ``ai-guardian sandbox`` lifecycle command."""

import json
import os
import shutil
import subprocess
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
import yaml

from ai_guardian.sandbox import (
    CONTAINER_GOOGLE_CREDENTIALS_PATH,
    OPENSHELL_ENTRYPOINT,
    _compose_openshell_policy,
    _ensure_openshell_cli_provider,
    _ensure_openshell_google_cloud_provider,
    _ensure_openshell_daemon,
    _fetch_sandbox_config,
    _initial_config_source,
    _load_snapshot_config,
    _openshell_create,
    _openshell_native_create,
    _openshell_provider_environment,
    _openshell_provider_type,
    _openshell_sandbox_environment,
    _openshell_vertex_context,
    _expose_openshell_service,
    _run,
    _runtime,
    _resolve_sandbox_name,
    _sandbox_name_exists,
    _validate_create_options,
    create_sandbox,
    handle_sandbox_command,
)


def _args(**overrides):
    values = {
        "sandbox_command": "status",
        "sandbox_config_command": None,
        "runtime": "container",
        "container_engine": "podman",
        "openshell_cli": "openshell",
        "name": "demo",
        "cli": None,
        "opencode_agent": None,
        "agent_provider": None,
        "restore_config": None,
        "fresh_config": False,
        "snapshot": "latest",
        "json_output": False,
        "command_args": [],
        "follow": False,
        "tail": None,
        "source": None,
        "level": None,
        "since": None,
        "model": None,
        "openshell_auth": None,
        "openshell_mode": "ai-guardian",
        "container_network": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.mark.parametrize("enabled", [False, True])
def test_container_tls_is_provisioned_separately_from_host_identity(tmp_path, enabled):
    from ai_guardian.sandbox import _container_create

    host = {
        "daemon": {
            "rest_tls": {
                "enabled": enabled,
                "cert_file": "/host/certificate.pem",
                "key_file": "/host/private.key",
            }
        }
    }
    source = tmp_path / "ai-guardian.json"
    source.write_text(json.dumps(host), encoding="utf-8")
    args = _args(sandbox_command="create", config_dir=str(tmp_path), cli="qwen")
    bundle = tmp_path / "independent-identity"
    with patch(
        "ai_guardian.daemon.container_tls.prepare_container_tls", return_value=bundle
    ) as prepare:
        command, _ = _container_create(args)
    assert prepare.call_count == int(enabled)
    assert "/host/private.key" not in " ".join(command)
    assert "AI_GUARDIAN_REST_HOST=0.0.0.0" not in command
    assert source.read_text(encoding="utf-8") == json.dumps(host)
    if enabled:
        assert (
            f"{bundle / 'server'}:/sandbox/.config/ai-guardian/container-tls:ro,z"
            in command
        )
        assert (
            "AI_GUARDIAN_CONTAINER_TLS_DIR=/sandbox/.config/ai-guardian/container-tls"
            in command
        )
    else:
        assert not hasattr(args, "_container_tls_bundle")


def test_docker_tls_generates_identity_inside_container_for_rootless_access(tmp_path):
    from ai_guardian.sandbox import _container_create

    source = tmp_path / "ai-guardian.json"
    source.write_text(
        json.dumps({"daemon": {"rest_tls": {"enabled": True}}}), encoding="utf-8"
    )
    args = _args(
        sandbox_command="create",
        config_dir=str(tmp_path),
        cli="qwen",
        container_engine="docker",
    )
    with patch("ai_guardian.daemon.container_tls.prepare_container_tls") as prepare:
        command, _ = _container_create(args)
    prepare.assert_not_called()
    assert "AI_GUARDIAN_CONTAINER_TLS_GENERATE=true" in command
    assert (
        "AI_GUARDIAN_CONTAINER_TLS_DIR=/sandbox/.config/ai-guardian/container-tls"
        in command
    )
    assert not any(str(tmp_path / "server") in value for value in command)


def test_docker_generated_tls_collects_only_certificate_for_host_trust(tmp_path):
    from ai_guardian.sandbox import _create

    source = tmp_path / "ai-guardian.json"
    source.write_text(
        json.dumps({"daemon": {"rest_tls": {"enabled": True}}}), encoding="utf-8"
    )
    args = _args(
        sandbox_command="create",
        config_dir=str(tmp_path),
        cli="qwen",
        container_engine="docker",
    )
    bundle = tmp_path / "trust-bundle"
    inspected = subprocess.CompletedProcess([], 0, "a" * 64 + "\n", "")
    copied = subprocess.CompletedProcess([], 0, "", "")
    with (
        patch("ai_guardian.sandbox._run", return_value=0),
        patch(
            "ai_guardian.sandbox._run_capture", side_effect=[inspected, copied]
        ) as capture,
        patch(
            "ai_guardian.daemon.container_tls.prepare_container_tls_trust",
            return_value=bundle,
        ),
        patch("ai_guardian.daemon.container_tls.enroll_container_tls") as enroll,
    ):
        assert _create(args, interactive=False) == 0
    assert capture.call_args_list[1].args[0] == [
        "docker",
        "cp",
        "a" * 64 + ":/sandbox/.config/ai-guardian/container-tls/server.pem",
        str(bundle / "trust.pem"),
    ]
    enroll.assert_called_once_with(bundle, "docker", "a" * 64)


@pytest.mark.parametrize("result", [0, 1])
def test_container_trust_is_enrolled_only_for_successful_verified_creation(
    tmp_path, result
):
    from ai_guardian.sandbox import _create

    (tmp_path / "ai-guardian.json").write_text(
        json.dumps({"daemon": {"rest_tls": {"enabled": True}}}), encoding="utf-8"
    )
    args = _args(sandbox_command="create", config_dir=str(tmp_path), cli="qwen")
    bundle = tmp_path / "identity"
    with (
        patch(
            "ai_guardian.daemon.container_tls.prepare_container_tls",
            return_value=bundle,
        ),
        patch("ai_guardian.daemon.container_tls.enroll_container_tls") as enroll,
        patch("ai_guardian.sandbox._run", return_value=result),
        patch(
            "ai_guardian.sandbox._run_capture",
            return_value=subprocess.CompletedProcess([], 0, "a" * 64 + "\n", ""),
        ) as inspect,
    ):
        assert _create(args, interactive=False) == result
    if result == 0:
        inspect.assert_called_once_with(
            ["podman", "inspect", "--format", "{{.Id}}", "demo"]
        )
        enroll.assert_called_once_with(bundle, "podman", "a" * 64)
    else:
        inspect.assert_not_called()
        enroll.assert_not_called()


def test_failed_container_enrollment_removes_new_container(tmp_path):
    from ai_guardian.daemon.rest_transport import DaemonConnectionError
    from ai_guardian.sandbox import _create

    (tmp_path / "ai-guardian.json").write_text(
        json.dumps({"daemon": {"rest_tls": {"enabled": True}}}), encoding="utf-8"
    )
    args = _args(sandbox_command="create", config_dir=str(tmp_path), cli="qwen")
    bundle = tmp_path / "identity"
    with (
        patch(
            "ai_guardian.daemon.container_tls.prepare_container_tls",
            return_value=bundle,
        ),
        patch(
            "ai_guardian.daemon.container_tls.enroll_container_tls",
            side_effect=DaemonConnectionError("invalid identity"),
        ),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
        patch(
            "ai_guardian.sandbox._run_capture",
            return_value=subprocess.CompletedProcess([], 0, "a" * 64 + "\n", ""),
        ),
    ):
        assert _create(args, interactive=False) == 2
    assert run.call_args_list[-1].args[0] == ["podman", "rm", "--force", "demo"]


@pytest.fixture(autouse=True)
def sandbox_names_are_available():
    """Keep command-construction tests independent of installed runtimes."""
    credential_environment = {
        name: ""
        for name in (
            "ANTHROPIC_API_KEY",
            "ANTHROPIC_VERTEX_PROJECT_ID",
            "CLOUD_ML_REGION",
            "GOOGLE_CLOUD_PROJECT",
            "GCP_PROJECT",
            "VERTEX_AI_PROJECT_ID",
            "VERTEX_AI_REGION",
            "VERTEX_LOCATION",
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "OPENAI_MODEL",
            "OPENAI_WIRE_API",
            "OPENCODE_API_KEY",
            "GOOGLE_APPLICATION_CREDENTIALS",
        )
    }
    with (
        patch("ai_guardian.sandbox._sandbox_name_exists", return_value=False),
        patch("ai_guardian.sandbox._container_id", return_value="0" * 64),
        patch.dict(os.environ, credential_environment, clear=False),
    ):
        yield


@pytest.mark.parametrize(
    ("runtime", "cli", "expected_command"),
    (
        (
            "container",
            "podman",
            ["podman", "inspect", "demo"],
        ),
        (
            "openshell",
            "openshell",
            ["openshell", "sandbox", "get", "demo", "--output", "json"],
        ),
    ),
)
def test_sandbox_name_exists_probes_selected_runtime(runtime, cli, expected_command):
    args = _args(runtime=runtime, container_engine=cli, openshell_cli=cli)

    with patch(
        "ai_guardian.sandbox._run_capture",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run_capture:
        assert _sandbox_name_exists(args, runtime, "demo") is True

    run_capture.assert_called_once_with(expected_command)


def test_resolve_sandbox_name_preserves_unused_requested_name():
    args = _args(runtime="container", name="demo")

    with patch(
        "ai_guardian.sandbox._sandbox_name_exists", return_value=False
    ) as exists:
        assert _resolve_sandbox_name(args, "container") == "demo"

    exists.assert_called_once_with(args, "container", "demo")


def test_resolve_sandbox_name_adds_local_timestamp_on_container_collision():
    args = _args(runtime="container", cli="codex", name=None)
    timestamp = datetime(2026, 9, 17, 12, 34, 56)

    with (
        patch(
            "ai_guardian.sandbox._sandbox_name_exists",
            side_effect=[True, False],
        ),
        patch("ai_guardian.sandbox.datetime") as clock,
    ):
        clock.now.return_value = timestamp
        assert _resolve_sandbox_name(args, "container") == "ag-codex-20260917_123456"


def test_resolve_sandbox_name_preserves_openshell_name_on_collision():
    args = _args(runtime="openshell", name="demo")

    with patch("ai_guardian.sandbox._sandbox_name_exists") as exists:
        assert _resolve_sandbox_name(args, "openshell") == "demo"

    exists.assert_not_called()


def test_resolve_sandbox_name_preserves_long_openshell_name():
    args = _args(runtime="openshell", name="sandbox-name-that-is-too-long")

    with patch("ai_guardian.sandbox._sandbox_name_exists") as exists:
        assert (
            _resolve_sandbox_name(args, "openshell") == "sandbox-name-that-is-too-long"
        )

    exists.assert_not_called()


def test_container_start_uses_selected_engine():
    args = _args(sandbox_command="start", container_engine="docker")

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0] == ["docker", "start", "demo"]


def test_container_lifecycle_uses_runtime_container_name():
    args = _args(
        sandbox_command="exec",
        name="logical-name",
        container_name="runtime-name",
        command_args=["--", "pwd"],
    )

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0] == [
        "podman",
        "exec",
        "--interactive",
        "--tty",
        "runtime-name",
        "pwd",
    ]


def test_programmatic_lifecycle_command_captures_runtime_output():
    args = _args(sandbox_command="status")
    output = []

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess(
            [], 0, stdout="status output\n", stderr="status warning\n"
        ),
    ):
        assert handle_sandbox_command(args, output=output) == 0

    assert output == ["status output\n", "status warning\n"]


def test_live_output_uses_line_streaming_process():
    seen = []

    class LiveOutput(list):
        def __init__(self):
            super().__init__()
            self.stream_callback = seen.append

        def append(self, value):
            super().append(value)
            self.stream_callback(value)

    output = LiveOutput()
    process = MagicMock()
    process.stdout.readline.side_effect = ["first\n", "second\n", ""]
    process.wait.return_value = 0

    with patch("ai_guardian.sandbox.subprocess.Popen", return_value=process) as popen:
        assert _run(["podman", "rm", "demo"], output=output) == 0

    assert output == ["first\n", "second\n"]
    assert seen == ["first\n", "second\n"]
    process.stdout.close.assert_called_once_with()
    popen.assert_called_once_with(
        ["podman", "rm", "demo"],
        env=None,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )


def test_openshell_start_recovers_container_stopped_out_of_band():
    args = _args(
        sandbox_command="start",
        runtime="openshell",
        container_id="container-id",
    )
    output = []

    with (
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess(
                    [], 1, stdout="", stderr="sandbox must be stopped to start\n"
                ),
                subprocess.CompletedProcess([], 0, stdout="container-id\n", stderr=""),
            ],
        ) as run,
        patch(
            "ai_guardian.sandbox._ensure_openshell_service", return_value=0
        ) as forward,
        patch("ai_guardian.sandbox._ensure_openshell_daemon", return_value=0) as daemon,
    ):
        assert handle_sandbox_command(args, output=output) == 0

    assert run.call_args_list[0].args[0] == [
        "openshell",
        "sandbox",
        "start",
        "demo",
    ]
    assert run.call_args_list[1].args[0] == [
        "podman",
        "start",
        "container-id",
    ]
    assert "starting the underlying container instead" in "".join(output)
    forward.assert_called_once_with(args, "demo", output=output)
    daemon.assert_called_once_with(args, "demo", output=output)


def test_create_defaults_to_openshell():
    args = _args(sandbox_command="create", runtime=None)

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_SANDBOX_RUNTIME": ""}),
        patch("ai_guardian.sandbox.create_sandbox", return_value=0) as create,
    ):
        assert _runtime(args) == "openshell"
        assert handle_sandbox_command(args) == 0

    create.assert_called_once_with(args, output=None)


def test_sandbox_create_reserves_agent_for_opencode_profiles():
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        opencode_agent="codex",
    )

    with pytest.raises(
        ValueError,
        match="--opencode-agent-profile/--agent is supported only with --cli opencode",
    ):
        _validate_create_options(args)


def test_sandbox_create_accepts_opencode_claude_profile_for_openshell():
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        cli="opencode",
        opencode_agent="claude",
    )

    _validate_create_options(args)


def test_sandbox_create_rejects_cli_not_supported_by_openshell():
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        cli="gemini",
    )

    with pytest.raises(
        ValueError,
        match="CLI 'gemini' is not supported for openshell sandboxes",
    ):
        _validate_create_options(args)


def test_sandbox_create_rejects_unsupported_openshell_cli():
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        cli="pi",
        agent_provider="openai-codex",
    )

    with pytest.raises(ValueError, match="supported CLIs: codex"):
        _validate_create_options(args)


def test_container_list_is_scoped_to_managed_sandboxes():
    args = _args(sandbox_command="list", container_engine="docker")
    del args.name

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0] == [
        "docker",
        "ps",
        "--all",
        "--filter",
        "label=ai-guardian.managed=true",
    ]


def test_openshell_list_is_scoped_to_managed_sandboxes():
    args = _args(sandbox_command="list", runtime="openshell")
    del args.name

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0] == [
        "openshell",
        "sandbox",
        "list",
        "--selector",
        "ai-guardian.managed=true",
    ]


def test_openshell_status_uses_gateway_get_command():
    args = _args(
        sandbox_command="status",
        runtime="openshell",
        json_output=True,
    )

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0] == [
        "openshell",
        "sandbox",
        "get",
        "demo",
        "--output",
        "json",
    ]


def test_openshell_lifecycle_commands():
    cases = (
        ("start", ["openshell", "sandbox", "start", "demo"]),
        ("stop", ["openshell", "sandbox", "stop", "demo"]),
        (
            "connect",
            [
                "openshell",
                "sandbox",
                "exec",
                "--name",
                "demo",
                "--tty",
                "--",
                "/bin/bash",
                "-l",
            ],
        ),
        ("delete", ["openshell", "sandbox", "delete", "demo"]),
        (
            "exec",
            [
                "openshell",
                "sandbox",
                "exec",
                "--name",
                "demo",
                "--",
                "printf",
                "hello",
            ],
        ),
        ("logs", ["openshell", "logs", "demo"]),
    )

    for operation, expected in cases:
        args = _args(
            sandbox_command=operation,
            runtime="openshell",
            command_args=["--", "printf", "hello"] if operation == "exec" else [],
        )
        with (
            patch(
                "ai_guardian.sandbox.subprocess.run",
                return_value=subprocess.CompletedProcess([], 0),
            ) as run,
            patch("ai_guardian.sandbox._ensure_openshell_service", return_value=0),
            patch("ai_guardian.sandbox._ensure_openshell_daemon", return_value=0),
        ):
            assert handle_sandbox_command(args) == 0

        assert run.call_args.args[0] == expected


def test_openshell_restart_stops_before_starting():
    args = _args(sandbox_command="restart", runtime="openshell")

    with (
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
        patch("ai_guardian.sandbox._ensure_openshell_service", return_value=0),
        patch("ai_guardian.sandbox._ensure_openshell_daemon", return_value=0) as daemon,
    ):
        assert handle_sandbox_command(args) == 0

    assert [call.args[0] for call in run.call_args_list] == [
        ["openshell", "sandbox", "stop", "demo"],
        ["openshell", "sandbox", "start", "demo"],
    ]
    daemon.assert_called_once_with(args, "demo", output=None)


def test_ensure_openshell_daemon_starts_unresponsive_daemon():
    args = _args(runtime="openshell")
    not_running = subprocess.CompletedProcess(
        [], 1, stdout="ai-guardian daemon: not running\n", stderr=""
    )

    with (
        patch("ai_guardian.sandbox._runtime_exec_capture", return_value=not_running),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
    ):
        assert _ensure_openshell_daemon(args, "demo") == 0

    run.assert_called_once_with(
        [
            "openshell",
            "sandbox",
            "exec",
            "--name",
            "demo",
            "--no-tty",
            "--",
            "ai-guardian",
            "daemon",
            "start",
            "--background",
        ],
        output=None,
    )


def test_ensure_openshell_daemon_skips_running_daemon():
    args = _args(runtime="openshell")
    running = subprocess.CompletedProcess([], 0)

    with (
        patch("ai_guardian.sandbox._runtime_exec_capture", return_value=running),
        patch("ai_guardian.sandbox._run") as run,
    ):
        assert _ensure_openshell_daemon(args, "demo") == 0

    run.assert_not_called()


def test_lifecycle_command_auto_detects_openshell_by_label():
    args = _args(sandbox_command="delete", runtime=None)

    def fake_run(command, **kwargs):
        if command[:2] == ["podman", "inspect"]:
            return subprocess.CompletedProcess(command, 125, stderr="not found")
        if command[:4] == ["openshell", "sandbox", "get", "demo"]:
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(
                    {
                        "name": "demo",
                        "labels": {
                            "ai-guardian.managed": "true",
                            "ai-guardian.runtime": "openshell",
                        },
                    }
                ),
            )
        return subprocess.CompletedProcess(command, 0)

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_SANDBOX_RUNTIME": ""}),
        patch("ai_guardian.sandbox.subprocess.run", side_effect=fake_run) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert run.call_args_list[-1].args[0] == [
        "openshell",
        "sandbox",
        "delete",
        "demo",
    ]


def test_lifecycle_command_auto_detects_container_by_runtime_label():
    args = _args(sandbox_command="delete", runtime=None)

    def fake_run(command, **kwargs):
        if command[:2] == ["podman", "inspect"]:
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(
                    [{"Config": {"Labels": {"ai-guardian.runtime": "container"}}}]
                ),
            )
        if command[:4] == ["openshell", "sandbox", "get", "demo"]:
            return subprocess.CompletedProcess(command, 1, stderr="not found")
        return subprocess.CompletedProcess(command, 0)

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_SANDBOX_RUNTIME": ""}),
        patch("ai_guardian.sandbox.subprocess.run", side_effect=fake_run) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert run.call_args_list[-1].args[0] == ["podman", "rm", "--force", "demo"]


def test_lifecycle_auto_detection_finds_docker_and_retains_engine():
    args = _args(sandbox_command="delete", runtime=None, container_engine=None)

    def fake_run(command, **kwargs):
        if command[:2] == ["podman", "inspect"]:
            return subprocess.CompletedProcess(command, 125, stderr="not found")
        if command[:2] == ["docker", "inspect"]:
            return subprocess.CompletedProcess(
                command,
                0,
                stdout=json.dumps(
                    [{"Config": {"Labels": {"ai-guardian.daemon": "true"}}}]
                ),
            )
        if command[:4] == ["openshell", "sandbox", "get", "demo"]:
            return subprocess.CompletedProcess(command, 1, stderr="not found")
        return subprocess.CompletedProcess(command, 0)

    with (
        patch.dict(
            os.environ,
            {"AI_GUARDIAN_SANDBOX_RUNTIME": "", "CONTAINER_ENGINE": ""},
        ),
        patch("ai_guardian.sandbox.subprocess.run", side_effect=fake_run) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert run.call_args_list[-1].args[0] == ["docker", "rm", "--force", "demo"]


def test_list_without_runtime_includes_both_supported_runtimes(capsys):
    args = _args(sandbox_command="list", runtime=None)

    def fake_run(command, **kwargs):
        if command[0] == "podman":
            return subprocess.CompletedProcess(command, 0, stdout="container-list\n")
        return subprocess.CompletedProcess(command, 0, stdout="openshell-list\n")

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_SANDBOX_RUNTIME": ""}),
        patch("ai_guardian.sandbox.subprocess.run", side_effect=fake_run) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert [call.args[0] for call in run.call_args_list] == [
        [
            "podman",
            "ps",
            "--all",
            "--filter",
            "label=ai-guardian.managed=true",
        ],
        ["openshell", "sandbox", "list", "--selector", "ai-guardian.managed=true"],
    ]
    output = capsys.readouterr().out
    assert "container sandboxes:" in output
    assert "openshell sandboxes:" in output
    assert "container-list" in output
    assert "openshell-list" in output


def test_container_create_is_detached_and_keeps_config_read_only(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = config_dir / "ai-guardian.json"
    config_path.write_text("{}\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    args = _args(
        sandbox_command="create",
        name="demo",
        cli="codex",
        profile=None,
        config_dir=str(config_dir),
        repo=str(repo),
        port=8123,
        container_network="smoke-internal",
        image="example/ai-guardian:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    command = run.call_args.args[0]
    assert command[:5] == [
        "podman",
        "run",
        "--detach",
        "--interactive",
        "--tty",
    ]
    assert command[5:8] == ["--label", "ai-guardian.managed=true", "--label"]
    assert "ai-guardian.daemon=true" in command
    assert "--name" in command
    assert command[command.index("--name") + 1] == "demo"
    assert "ai-guardian.name=demo" in command
    assert "--userns=keep-id" in command
    assert "--publish" in command
    assert command[command.index("--publish") + 1] == "8123:63152"
    assert command[command.index("--network") + 1] == "smoke-internal"
    assert f"{config_path}:/sandbox/.config/ai-guardian.host.json:ro,z" in command
    assert (
        "AI_GUARDIAN_HOST_CONFIG_PATH=/sandbox/.config/ai-guardian.host.json" in command
    )
    assert f"{repo}:/sandbox/repo" in command
    assert command[-3:] == ["example/ai-guardian:test", "bash", "-l"]


@pytest.mark.parametrize("engine", ["docker", "podman"])
def test_normal_qwen_runtime_selects_local_home_and_provider_without_argv_secrets(
    tmp_path, engine
):
    args = _args(
        sandbox_command="create",
        runtime="container",
        container_engine=engine,
        cli="qwen",
        image="example/ai-guardian:qwen",
        profile="@strict",
        config_dir=str(tmp_path / "config"),
        environment=[],
    )
    provider_environment = {
        "QWEN_HOME": str(tmp_path / "host-qwen-private"),
        "OPENAI_API_KEY": "synthetic-qwen-credential",
        "OPENAI_BASE_URL": "http://mock-provider.invalid/v1",
        "OPENAI_MODEL": "synthetic-qwen-model",
        "OPENAI_WIRE_API": "responses",
    }
    with (
        patch.dict(os.environ, provider_environment, clear=False),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0
    command = run.call_args.args[0]
    assert command[0] == engine
    assert "AI_GUARDIAN_AGENT=qwen" in command
    assert "AI_GUARDIAN_PROFILE=@strict" in command
    assert "QWEN_HOME=/sandbox/.qwen" in command
    assert not any("host-qwen-private" in argument for argument in command)
    for name in (
        "OPENAI_API_KEY",
        "OPENAI_BASE_URL",
        "OPENAI_MODEL",
        "OPENAI_WIRE_API",
    ):
        assert name in command
        assert provider_environment[name] not in command
        assert run.call_args.kwargs["env"][name] == provider_environment[name]
    assert command[-3:] == ["example/ai-guardian:qwen", "bash", "-l"]


def test_qwen_openshell_selection_fails_before_runtime_contact():
    args = _args(sandbox_command="create", runtime="openshell", cli="qwen")
    with patch("ai_guardian.sandbox.subprocess.run") as run:
        with pytest.raises(
            ValueError, match="CLI 'qwen' is not supported for openshell"
        ):
            _validate_create_options(args)
    run.assert_not_called()


def test_sandbox_create_rejects_container_network_for_openshell():
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        container_network="smoke-internal",
    )

    with pytest.raises(
        ValueError,
        match="--container-network is supported for container sandboxes only",
    ):
        _validate_create_options(args)


def test_sandbox_create_rejects_empty_container_network():
    args = _args(
        sandbox_command="create",
        runtime="container",
        container_network=" ",
    )

    with pytest.raises(
        ValueError, match="--container-network requires a non-empty network name"
    ):
        _validate_create_options(args)


def test_sandbox_cli_parses_container_network():
    from ai_guardian.cli import main

    handled = []
    argv = [
        "ai-guardian",
        "sandbox",
        "create",
        "--runtime",
        "container",
        "--container-network",
        "smoke-internal",
    ]

    with (
        patch("sys.argv", argv),
        patch(
            "ai_guardian.cli.handle_sandbox_command",
            side_effect=lambda args: handled.append(args) or 0,
        ),
    ):
        assert main() == 0

    assert handled[0].container_network == "smoke-internal"


def test_container_create_uses_timestamped_name_after_collision():
    args = _args(
        sandbox_command="create",
        runtime="container",
        name="demo",
        cli="codex",
        image="example/ai-guardian:test",
        environment=[],
        label=[],
    )
    output = []

    with (
        patch(
            "ai_guardian.sandbox._sandbox_name_exists",
            side_effect=[True, False],
        ),
        patch("ai_guardian.sandbox.datetime") as clock,
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
    ):
        clock.now.return_value = datetime(2026, 9, 17, 12, 34, 56)
        assert create_sandbox(args, interactive=False, output=output) == 0

    expected_name = "demo-20260917_123456"
    command = run.call_args.args[0]
    assert args.name == expected_name
    assert command[command.index("--name") + 1] == expected_name
    assert f"ai-guardian.name={expected_name}" in command
    assert "--network" not in command
    assert "already in use" in "".join(output)


def test_container_create_forwards_vertex_auth_and_mounts_adc(tmp_path):
    adc_path = tmp_path / ".config" / "gcloud" / "application_default_credentials.json"
    adc_path.parent.mkdir(parents=True)
    adc_path.write_text("{}\n", encoding="utf-8")
    args = _args(
        sandbox_command="create",
        name="claude-vertex",
        cli="claude",
        image="example/ai-guardian:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )

    with (
        patch.dict(
            os.environ,
            {
                "HOME": str(tmp_path),
                "USERPROFILE": str(tmp_path),
                "ANTHROPIC_API_KEY": "inherited-placeholder",
                "ANTHROPIC_VERTEX_PROJECT_ID": "test-project",
                "CLOUD_ML_REGION": "global",
            },
            clear=True,
        ),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    command = run.call_args.args[0]
    assert "CLAUDE_CODE_USE_VERTEX=1" in command
    assert "ANTHROPIC_API_KEY" not in command
    assert "ANTHROPIC_VERTEX_PROJECT_ID=test-project" in command
    assert "CLOUD_ML_REGION=global" in command
    assert (
        f"GOOGLE_APPLICATION_CREDENTIALS={CONTAINER_GOOGLE_CREDENTIALS_PATH}" in command
    )
    assert f"{adc_path}:{CONTAINER_GOOGLE_CREDENTIALS_PATH}:ro,z" in command


def test_container_create_uses_latest_saved_config_snapshot(tmp_path):
    state_dir = tmp_path / "state"
    snapshot_dir = state_dir / "sandboxes" / "demo" / "20260913T192805.123456Z"
    snapshot_dir.mkdir(parents=True)
    snapshot_path = snapshot_dir / "ai-guardian.json"
    snapshot_path.write_text('{"action": "ask"}\n', encoding="utf-8")
    (snapshot_dir / "metadata.json").write_text(
        json.dumps(
            {
                "sandbox_name": "demo",
                "runtime": "container",
                "saved_at": "2026-09-13T19:28:05.123456Z",
            }
        ),
        encoding="utf-8",
    )
    args = _args(
        sandbox_command="create",
        name="demo",
        restore_config="latest",
        config_dir=None,
        repo=None,
        profile=None,
        port=8123,
        image="example/ai-guardian:test",
        environment=[],
        label=[],
    )

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_STATE_DIR": str(state_dir)}, clear=False),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    command = run.call_args.args[0]
    assert f"{snapshot_path}:/sandbox/.config/ai-guardian.host.json:ro,z" in command
    assert "AI_GUARDIAN_HOST_CONFIG_MOUNTED=true" in command
    assert "AI_GUARDIAN_RESTORE_CONFIG=true" in command


@pytest.mark.parametrize("runtime", ["container", "openshell"])
def test_reused_name_auto_restores_matching_runtime_snapshot(tmp_path, runtime):
    state_dir = tmp_path / "state"
    snapshot_dir = state_dir / "sandboxes" / "demo" / "20260913T192805.123456Z"
    snapshot_dir.mkdir(parents=True)
    snapshot_path = snapshot_dir / "ai-guardian.json"
    snapshot_path.write_text('{"action": "ask"}\n', encoding="utf-8")
    (snapshot_dir / "metadata.json").write_text(
        json.dumps({"sandbox_name": "demo", "runtime": runtime}),
        encoding="utf-8",
    )
    args = _args(
        name="demo",
        runtime=runtime,
        restore_config=None,
        fresh_config=False,
        config_dir=None,
    )

    with patch.dict(os.environ, {"AI_GUARDIAN_STATE_DIR": str(state_dir)}, clear=False):
        assert _initial_config_source(args) == snapshot_path

    assert args.restore_config == "latest"


def test_reused_name_without_snapshot_uses_host_config(tmp_path):
    state_dir = tmp_path / "state"
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = config_dir / "ai-guardian.json"
    config_path.write_text('{"action": "warn"}\n', encoding="utf-8")
    args = _args(
        name="demo",
        runtime="openshell",
        restore_config=None,
        fresh_config=False,
        config_dir=str(config_dir),
    )

    with patch.dict(os.environ, {"AI_GUARDIAN_STATE_DIR": str(state_dir)}, clear=False):
        assert _initial_config_source(args) == config_path

    assert args.restore_config is None


def test_fresh_config_ignores_matching_snapshot(tmp_path):
    state_dir = tmp_path / "state"
    snapshot_dir = state_dir / "sandboxes" / "demo" / "20260913T192805.123456Z"
    snapshot_dir.mkdir(parents=True)
    (snapshot_dir / "ai-guardian.json").write_text(
        '{"action": "ask"}\n', encoding="utf-8"
    )
    (snapshot_dir / "metadata.json").write_text(
        json.dumps({"sandbox_name": "demo", "runtime": "openshell"}),
        encoding="utf-8",
    )
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    config_path = config_dir / "ai-guardian.json"
    config_path.write_text('{"action": "warn"}\n', encoding="utf-8")
    args = _args(
        name="demo",
        runtime="openshell",
        restore_config=None,
        fresh_config=True,
        config_dir=str(config_dir),
    )

    with patch.dict(os.environ, {"AI_GUARDIAN_STATE_DIR": str(state_dir)}, clear=False):
        assert _initial_config_source(args) == config_path

    assert args.restore_config is None


def test_restore_config_requires_name(capsys):
    args = _args(
        sandbox_command="create",
        name=None,
        restore_config="latest",
        config_dir=None,
    )

    with patch("ai_guardian.sandbox.subprocess.run") as run:
        assert handle_sandbox_command(args) == 2

    run.assert_not_called()
    assert "--name is required with --restore-config" in capsys.readouterr().err


def test_restore_config_missing_snapshot_is_rejected_before_runtime(tmp_path, capsys):
    args = _args(
        sandbox_command="create",
        runtime="container",
        name="new-sandbox",
        restore_config="latest",
        config_dir=None,
        image="example/ai-guardian:test",
    )

    with (
        patch.dict(
            os.environ,
            {"AI_GUARDIAN_STATE_DIR": str(tmp_path / "state")},
            clear=False,
        ),
        patch("ai_guardian.sandbox.subprocess.run") as run,
    ):
        assert handle_sandbox_command(args) == 2

    run.assert_not_called()
    assert "no configuration snapshot found" in capsys.readouterr().err


def test_first_time_container_create_uses_generated_config_without_snapshot(
    tmp_path,
):
    args = _args(
        sandbox_command="create",
        runtime="container",
        name="new-sandbox",
        restore_config=None,
        config_dir=str(tmp_path / "missing-config"),
        fresh_config=True,
        image="example/ai-guardian:test",
        command_args=[],
    )

    with (
        patch.dict(
            os.environ,
            {"AI_GUARDIAN_STATE_DIR": str(tmp_path / "state")},
            clear=False,
        ),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    command = run.call_args.args[0]
    assert "AI_GUARDIAN_HOST_CONFIG_MOUNTED=false" in command
    assert "AI_GUARDIAN_RESTORE_CONFIG=true" not in command


def test_restore_config_cannot_be_combined_with_profile(capsys):
    args = _args(
        sandbox_command="create",
        restore_config="latest",
        config_dir=None,
        profile="@standard",
    )

    with patch("ai_guardian.sandbox.subprocess.run") as run:
        assert handle_sandbox_command(args) == 2

    run.assert_not_called()
    assert "cannot be combined with --profile" in capsys.readouterr().err


def test_sandbox_config_save_persists_daemon_config_snapshot(tmp_path, capsys):
    args = _args(
        sandbox_command="config",
        sandbox_config_command="save",
        runtime="container",
        name="demo",
        json_output=True,
    )
    config = {"action": "ask", "secret_scanning": {"enabled": True}}

    with (
        patch.dict(
            os.environ,
            {"AI_GUARDIAN_STATE_DIR": str(tmp_path / "state")},
            clear=False,
        ),
        patch(
            "ai_guardian.sandbox._fetch_sandbox_config", return_value=config
        ) as fetch,
    ):
        assert handle_sandbox_command(args) == 0

    fetch.assert_called_once_with(args, "container", "demo")
    result = json.loads(capsys.readouterr().out)
    snapshot_path = Path(result["snapshot"])
    assert result["sandbox_name"] == "demo"
    assert result["runtime"] == "container"
    assert json.loads(snapshot_path.read_text(encoding="utf-8")) == config
    metadata = json.loads(
        (snapshot_path.parent / "metadata.json").read_text(encoding="utf-8")
    )
    assert metadata["sandbox_name"] == "demo"
    assert metadata["runtime"] == "container"


def test_fetch_sandbox_config_reads_global_config_from_daemon():
    args = _args(runtime="container", name="demo")
    target = object()
    config = {"action": "warn"}

    with (
        patch("ai_guardian.sandbox._sandbox_rest_target", return_value=target),
        patch(
            "ai_guardian.daemon.multi_client.MultiDaemonClient.get_config_scoped",
            return_value=config,
        ) as get_config,
    ):
        assert _fetch_sandbox_config(args, "container", "demo") == config

    get_config.assert_called_once_with(target, scope="global")


def test_sandbox_config_restore_sends_latest_snapshot_to_daemon(tmp_path):
    snapshot_dir = tmp_path / "state" / "sandboxes" / "demo" / "20260913T192805.123456Z"
    snapshot_dir.mkdir(parents=True)
    snapshot_path = snapshot_dir / "ai-guardian.json"
    config = {"action": "block", "ssrf_protection": {"enabled": True}}
    snapshot_path.write_text(json.dumps(config), encoding="utf-8")
    args = _args(
        sandbox_command="config",
        sandbox_config_command="restore",
        runtime="container",
        name="demo",
        snapshot="latest",
    )
    target = object()

    with (
        patch.dict(
            os.environ,
            {"AI_GUARDIAN_STATE_DIR": str(tmp_path / "state")},
            clear=False,
        ),
        patch("ai_guardian.sandbox._sandbox_rest_target", return_value=target),
        patch(
            "ai_guardian.daemon.multi_client.MultiDaemonClient.write_config_bulk",
            return_value={"status": "ok"},
        ) as write_config,
    ):
        assert handle_sandbox_command(args) == 0

    write_config.assert_called_once_with(target, "global", config)


def test_sandbox_config_list_filters_runtime(tmp_path, capsys):
    state_root = tmp_path / "state" / "sandboxes" / "demo"
    for timestamp, runtime in (
        ("20260913T192805.123456Z", "container"),
        ("20260913T192806.123456Z", "openshell"),
    ):
        snapshot_dir = state_root / timestamp
        snapshot_dir.mkdir(parents=True)
        (snapshot_dir / "ai-guardian.json").write_text("{}", encoding="utf-8")
        (snapshot_dir / "metadata.json").write_text(
            json.dumps(
                {
                    "sandbox_name": "demo",
                    "runtime": runtime,
                    "saved_at": timestamp,
                }
            ),
            encoding="utf-8",
        )
    args = _args(
        sandbox_command="config",
        sandbox_config_command="list",
        runtime="container",
        name="demo",
        json_output=True,
    )

    with patch.dict(
        os.environ,
        {"AI_GUARDIAN_STATE_DIR": str(tmp_path / "state")},
        clear=False,
    ):
        assert handle_sandbox_command(args) == 0

    records = json.loads(capsys.readouterr().out)
    assert len(records) == 1
    assert records[0]["runtime"] == "container"


def test_latest_snapshot_is_scoped_to_requested_runtime(tmp_path):
    state_root = tmp_path / "state" / "sandboxes" / "demo"
    for timestamp, runtime, action in (
        ("20260913T192805.123456Z", "container", "container-action"),
        ("20260913T192806.123456Z", "openshell", "openshell-action"),
    ):
        snapshot_dir = state_root / timestamp
        snapshot_dir.mkdir(parents=True)
        (snapshot_dir / "ai-guardian.json").write_text(
            json.dumps({"action": action}), encoding="utf-8"
        )
        (snapshot_dir / "metadata.json").write_text(
            json.dumps({"sandbox_name": "demo", "runtime": runtime}),
            encoding="utf-8",
        )

    with patch.dict(
        os.environ,
        {"AI_GUARDIAN_STATE_DIR": str(tmp_path / "state")},
        clear=False,
    ):
        snapshot_path, config = _load_snapshot_config("demo", runtime="container")

    assert snapshot_path.parent.name == "20260913T192805.123456Z"
    assert config == {"action": "container-action"}


def test_container_create_preserves_explicit_command():
    args = _args(
        sandbox_command="create",
        image="example/ai-guardian:test",
        command_args=["--", "ai-guardian", "daemon", "status"],
        profile=None,
        environment=[],
        label=[],
    )

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0][-4:] == [
        "example/ai-guardian:test",
        "ai-guardian",
        "daemon",
        "status",
    ]


def test_openshell_create_exposes_gateway_managed_service(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "ai-guardian.json").write_text("{}\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    policy = tmp_path / "policy.yaml"
    policy.write_text("version: 1\n", encoding="utf-8")
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        profile=None,
        config_dir=str(config_dir),
        repo=str(repo),
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=["DEBUG=1"],
        policy=[str(policy)],
        provider=["ai-guardian-codex"],
        label=["team=security"],
    )

    with (
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
        patch(
            "ai_guardian.sandbox._expose_openshell_service", return_value=0
        ) as service,
    ):
        assert handle_sandbox_command(args) == 0

    service.assert_called_once_with(args, "demo", output=None)

    create_command = run.call_args_list[0].args[0]
    exec_command = run.call_args_list[1].args[0]
    shell_command = run.call_args_list[2].args[0]
    assert create_command[:5] == [
        "openshell",
        "sandbox",
        "create",
        "--from",
        "example/ai-guardian-openshell:test",
    ]
    assert "--detach" in create_command
    assert "--name" in create_command
    assert create_command[create_command.index("--name") + 1] == "demo"
    assert "ai-guardian.name=demo" in create_command
    assert [
        create_command[index + 1]
        for index, value in enumerate(create_command[:-1])
        if value == "--provider"
    ] == ["ai-guardian-codex"]
    policy_argument = create_command[create_command.index("--policy") + 1]
    assert Path(policy_argument).name == "policy.yaml"
    assert policy_argument != str(policy)
    assert f"{repo}:/sandbox/repo" in create_command
    assert "DEBUG=1" in create_command
    assert "--" not in create_command
    assert "--forward" not in create_command
    assert exec_command == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        "demo",
        "--no-tty",
        "--workdir",
        "/sandbox/repo",
        "--",
        OPENSHELL_ENTRYPOINT,
        "/bin/true",
    ]
    assert shell_command == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        "demo",
        "--tty",
        "--workdir",
        "/sandbox/repo",
        "--",
        OPENSHELL_ENTRYPOINT,
        "bash",
        "-l",
    ]


def test_openshell_create_composes_baseline_overlay_and_agent_policy(tmp_path):
    base = tmp_path / "base.yaml"
    base.write_text(
        "version: 1\nfilesystem_policy:\n  read_write: [/sandbox]\n"
        "network_policies:\n  base:\n    endpoints: []\n",
        encoding="utf-8",
    )
    agent_dir = tmp_path / "agents"
    agent_dir.mkdir()
    (agent_dir / "codex.yaml").write_text(
        "version: 1\nnetwork_policies:\n  codex:\n    endpoints: []\n",
        encoding="utf-8",
    )
    overlay = tmp_path / "overlay.yaml"
    overlay.write_text(
        "network_policies:\n  overlay:\n    endpoints: []\n",
        encoding="utf-8",
    )
    args = _args(policy=[str(overlay)])

    with patch.dict(
        os.environ,
        {
            "AI_GUARDIAN_OPEN_SHELL_BASE_POLICY": str(base),
            "AI_GUARDIAN_OPEN_SHELL_AGENT_POLICY_DIR": str(agent_dir),
        },
        clear=False,
    ):
        policy_path, policy_dir = _compose_openshell_policy(args, "codex")
        try:
            policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
        finally:
            shutil.rmtree(policy_dir)

    assert policy["version"] == 1
    assert policy["filesystem_policy"]["read_write"] == ["/sandbox"]
    assert set(policy["network_policies"]) == {"base", "overlay", "codex"}


def test_openshell_create_adds_managed_policy_and_provider_modes(tmp_path):
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        config_dir=str(tmp_path / "config"),
        repo=None,
        profile=None,
        image="example/ai-guardian-openshell:test",
        environment=[],
        policy=[],
        provider=["codex-provider"],
        label=[],
    )

    with patch(
        "ai_guardian.sandbox._openshell_cli_has_credentials", return_value=False
    ):
        command, name, uploads, policy_dir = _openshell_create(args)
    try:
        assert name == "demo"
        assert uploads is False
        assert "--no-auto-providers" in command
        assert "--auto-providers" not in command
        assert command[command.index("--provider") + 1] == "codex-provider"
        assert Path(command[command.index("--policy") + 1]).name == "policy.yaml"
    finally:
        shutil.rmtree(policy_dir)


@pytest.mark.parametrize(
    ("cli", "agent", "project_variable", "region_variable"),
    (
        ("claude", None, "ANTHROPIC_VERTEX_PROJECT_ID", "CLOUD_ML_REGION"),
        ("opencode", "claude", "GOOGLE_CLOUD_PROJECT", "VERTEX_LOCATION"),
    ),
)
def test_openshell_vertex_create_attaches_gateway_adc_provider_without_workload_secrets(
    tmp_path, cli, agent, project_variable, region_variable
):
    adc_path = tmp_path / "adc.json"
    adc_path.write_text("{}\n", encoding="utf-8")
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="vertex-demo",
        cli=cli,
        opencode_agent=agent,
        config_dir=str(tmp_path / "config"),
        repo=None,
        profile=None,
        image="example/ai-guardian-openshell:test",
        environment=[
            f"{project_variable}=contract-project",
            f"{region_variable}=us-east5",
            f"GOOGLE_APPLICATION_CREDENTIALS={adc_path}",
            "GCP_ADC_ACCESS_TOKEN=credential-placeholder",
            "ANTHROPIC_API_KEY=anthropic-placeholder",
            "ANTHROPIC_AUTH_TOKEN=anthropic-placeholder",
            "CLAUDE_CODE_OAUTH_TOKEN=anthropic-placeholder",
        ],
        policy=[],
        provider=[],
        label=[],
    )

    with (
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["google-cloud"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=False),
        patch(
            "ai_guardian.sandbox._run_openshell_provider_command", return_value=0
        ) as provider_run,
    ):
        command, _name, uploads, policy_dir = _openshell_create(args)
    try:
        assert uploads is False
        assert "--provider" in command
        assert command[command.index("--provider") + 1] == "ai-guardian-google-cloud"
        assert "--no-auto-providers" in command
        env_values = [
            command[index + 1]
            for index, value in enumerate(command[:-1])
            if value == "--env"
        ]
        assert "GCE_METADATA_HOST=127.0.0.1:8174" in env_values
        assert "GCE_METADATA_IP=127.0.0.1:8174" in env_values
        assert "METADATA_SERVER_DETECTION=assume-present" in env_values
        assert f"{project_variable}=contract-project" in env_values
        assert f"{region_variable}=us-east5" in env_values
        assert "GOOGLE_APPLICATION_CREDENTIALS" not in " ".join(env_values)
        assert "GCP_ADC_ACCESS_TOKEN" not in " ".join(env_values)
        assert str(adc_path) not in " ".join(env_values)
        assert "credential-placeholder" not in " ".join(env_values)
        assert "ANTHROPIC_API_KEY" not in " ".join(env_values)
        assert "ANTHROPIC_AUTH_TOKEN" not in " ".join(env_values)
        assert "CLAUDE_CODE_OAUTH_TOKEN" not in " ".join(env_values)
        assert "anthropic-placeholder" not in " ".join(env_values)
        assert provider_run.call_args.args[0][1:3] == ["provider", "create"]
        provider_command = provider_run.call_args.args[0]
        assert "--from-gcloud-adc" in provider_command
        assert "contract-project" not in provider_command
        assert all(adc_path.as_posix() not in value for value in provider_command)
        policy = yaml.safe_load(
            Path(command[command.index("--policy") + 1]).read_text(encoding="utf-8")
        )
        vertex_rules = [
            rule
            for rule in policy["network_policies"].values()
            if rule.get("name") == "ai-guardian-google-vertex"
        ]
        assert len(vertex_rules) == 1
        assert all(
            endpoint["credential_binding"]["provider"] == "ai-guardian-google-cloud"
            for endpoint in vertex_rules[0]["endpoints"]
        )
        binary_paths = {binary["path"] for binary in vertex_rules[0]["binaries"]}
        if cli == "claude":
            assert "/usr/local/bin/node" in binary_paths
        else:
            assert "/usr/local/bin/opencode" in binary_paths
    finally:
        shutil.rmtree(policy_dir)


def test_openshell_vertex_attaches_an_existing_google_cloud_provider(tmp_path):
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="vertex-existing-provider",
        cli="opencode",
        opencode_agent="claude",
        config_dir=str(tmp_path / "config"),
        repo=None,
        profile=None,
        image="example/ai-guardian-openshell:test",
        environment=[
            "GOOGLE_CLOUD_PROJECT=contract-project",
            "VERTEX_LOCATION=us-east5",
        ],
        policy=[],
        provider=["existing-gcp-provider"],
        label=[],
    )

    with (
        patch(
            "ai_guardian.sandbox._openshell_provider_type",
            return_value="google-cloud",
        ),
        patch("ai_guardian.sandbox._ensure_openshell_google_cloud_provider") as ensure,
    ):
        command, _name, _uploads, policy_dir = _openshell_create(args)
    try:
        assert command[command.index("--provider") + 1] == "existing-gcp-provider"
        assert "--no-auto-providers" in command
        ensure.assert_not_called()
        policy = yaml.safe_load(
            Path(command[command.index("--policy") + 1]).read_text(encoding="utf-8")
        )
        vertex_rule = policy["network_policies"]["ai_guardian_google_vertex"]
        assert all(
            endpoint["credential_binding"]["provider"] == "existing-gcp-provider"
            for endpoint in vertex_rule["endpoints"]
        )
        assert {endpoint["host"] for endpoint in vertex_rule["endpoints"]} == {
            "aiplatform.googleapis.com",
            "aiplatform.us.rep.googleapis.com",
            "aiplatform.eu.rep.googleapis.com",
            "us-east5-aiplatform.googleapis.com",
        }
    finally:
        shutil.rmtree(policy_dir)


def test_openshell_provider_type_reads_human_readable_provider_get_output():
    args = _args()
    provider_name = "ai-guardian-google-cloud"
    provider_output = (
        "Provider:\n\n  Name: ai-guardian-google-cloud\n  Type: google-cloud\n"
    )
    result = subprocess.CompletedProcess([], 0, provider_output, "")

    with patch("ai_guardian.sandbox._run_capture", return_value=result) as run_capture:
        assert _openshell_provider_type(args, provider_name) == "google-cloud"

    run_capture.assert_called_once_with(["openshell", "provider", "get", provider_name])


def test_openshell_vertex_policy_binds_regional_and_replicated_endpoints(tmp_path):
    args = _args(policy=[])
    policy_path, policy_dir = _compose_openshell_policy(
        args,
        "claude",
        vertex_provider="gateway-gcp",
        vertex_region="us-east5",
    )
    try:
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    finally:
        shutil.rmtree(policy_dir)

    vertex_rule = policy["network_policies"]["ai_guardian_google_vertex"]
    assert {endpoint["host"] for endpoint in vertex_rule["endpoints"]} == {
        "aiplatform.googleapis.com",
        "us-east5-aiplatform.googleapis.com",
        "aiplatform.us.rep.googleapis.com",
        "aiplatform.eu.rep.googleapis.com",
    }
    assert not any("*" in endpoint["host"] for endpoint in vertex_rule["endpoints"])
    assert all(
        endpoint["credential_binding"] == {"provider": "gateway-gcp"}
        for endpoint in vertex_rule["endpoints"]
    )
    assert "/sandbox/.local/share/claude/versions/**" in {
        binary["path"] for binary in vertex_rule["binaries"]
    }


def test_openshell_global_vertex_policy_omits_regional_endpoint(tmp_path):
    policy_path, policy_dir = _compose_openshell_policy(
        _args(policy=[]), "opencode", vertex_provider="gateway-gcp"
    )
    try:
        policy = yaml.safe_load(policy_path.read_text(encoding="utf-8"))
    finally:
        shutil.rmtree(policy_dir)

    hosts = {
        endpoint["host"]
        for endpoint in policy["network_policies"]["ai_guardian_google_vertex"][
            "endpoints"
        ]
    }
    assert hosts == {
        "aiplatform.googleapis.com",
        "aiplatform.us.rep.googleapis.com",
        "aiplatform.eu.rep.googleapis.com",
    }


def test_openshell_vertex_policy_rejects_non_location_region(tmp_path):
    with pytest.raises(ValueError, match="single Google Cloud location"):
        _compose_openshell_policy(
            _args(policy=[]),
            "claude",
            vertex_provider="gateway-gcp",
            vertex_region="region.attacker.example",
        )


def test_existing_openshell_google_cloud_provider_updates_only_project_settings():
    args = _args(openshell_cli="openshell")
    with (
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["google-cloud"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=True),
        patch(
            "ai_guardian.sandbox._openshell_provider_type",
            return_value="google-cloud",
        ),
        patch(
            "ai_guardian.sandbox._run_openshell_provider_command", return_value=0
        ) as provider_run,
    ):
        provider_name = _ensure_openshell_google_cloud_provider(
            args, "contract-project", "us-east5"
        )

    command = provider_run.call_args.args[0]
    assert provider_name == "ai-guardian-google-cloud"
    assert command[1:4] == ["provider", "update", provider_name]
    assert "--from-gcloud-adc" not in command
    assert "project_id=contract-project" in command
    assert "region=us-east5" in command
    assert "--wait" in command


def test_openshell_vertex_environment_filters_credentials_and_routing_overrides():
    args = _args(
        environment=[
            "GOOGLE_CLOUD_PROJECT=untrusted-project-override",
            "VERTEX_LOCATION=untrusted-region-override",
            "GOOGLE_APPLICATION_CREDENTIALS=/host/adc.json",
            "GOOGLE_OAUTH_ACCESS_TOKEN=secret-placeholder",
            "GCP_ADC_ACCESS_TOKEN=secret-placeholder",
            "CLOUDSDK_AUTH_ACCESS_TOKEN=secret-placeholder",
            "ANTHROPIC_API_KEY=secret-placeholder",
            "ANTHROPIC_AUTH_TOKEN=secret-placeholder",
            "CLAUDE_CODE_OAUTH_TOKEN=secret-placeholder",
            "GCE_METADATA_HOST=attacker.example:8174",
            "UNRELATED_SETTING=kept",
            "GOOGLE_APPLICATION_CREDENTIALS",
        ]
    )

    environment = _openshell_sandbox_environment(args, vertex=True)

    assert environment == ["UNRELATED_SETTING=kept"]


def test_openshell_vertex_explicit_environment_overrides_process_aliases():
    args = _args(
        cli="opencode",
        opencode_agent="claude",
        environment=[
            "GOOGLE_CLOUD_PROJECT=explicit-project",
            "VERTEX_LOCATION=explicit-region",
        ],
    )

    with patch.dict(
        os.environ,
        {
            "ANTHROPIC_VERTEX_PROJECT_ID": "ambient-project",
            "CLOUD_ML_REGION": "ambient-region",
        },
    ):
        assert _openshell_vertex_context(args, "opencode") == (
            "explicit-project",
            "explicit-region",
        )


def test_native_openshell_create_does_not_add_ai_guardian_bootstrap(tmp_path):
    policy = tmp_path / "native.yaml"
    policy.write_text(
        "version: 1\nfilesystem_policy:\n  read_write: [/sandbox]\n",
        encoding="utf-8",
    )
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        openshell_mode="native",
        name="native-demo",
        cli="codex",
        image="example/native:latest",
        repo=None,
        environment=["TERM=xterm"],
        policy=[str(policy)],
        provider=[],
        openshell_auth="oauth",
        label=["team=security"],
        command_args=[],
    )

    with (
        patch("ai_guardian.sandbox._openshell_cli_has_credentials", return_value=True),
        patch("ai_guardian.sandbox._ensure_openshell_cli_provider") as ensure_provider,
    ):
        command, name, uploads, policy_dir = _openshell_native_create(args)
    try:
        assert name == "native-demo"
        assert uploads is False
        assert command[:5] == [
            "openshell",
            "sandbox",
            "create",
            "--detach",
            "--name",
        ]
        assert command[command.index("--from") + 1] == "example/native:latest"
        assert command[command.index("--env") + 1] == "TERM=xterm"
        assert "--auto-providers" in command
        assert "ai-guardian.managed=true" not in command
        assert "/usr/local/bin/entrypoint.sh" not in command
        ensure_provider.assert_not_called()
        composed = yaml.safe_load(
            Path(command[command.index("--policy") + 1]).read_text(encoding="utf-8")
        )
        assert composed["filesystem_policy"]["read_write"] == ["/sandbox"]
    finally:
        shutil.rmtree(policy_dir)


def test_existing_openshell_codex_provider_refreshes_local_credentials(tmp_path):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps(
            {
                "tokens": {
                    "access_token": "access-placeholder",
                    "refresh_token": "refresh-placeholder",
                    "account_id": "account-placeholder",
                    "id_token": "id-placeholder",
                }
            }
        ),
        encoding="utf-8",
    )
    args = _args(environment=[])

    with (
        patch.dict(os.environ, {"CODEX_HOME": str(codex_home)}, clear=True),
        patch(
            "ai_guardian.sandbox.Path.home",
            side_effect=RuntimeError("Could not determine home directory."),
        ),
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles", return_value=["codex"]
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=True),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
    ):
        assert _ensure_openshell_cli_provider(args, "codex") == "ai-guardian-codex"

    command = run.call_args.args[0]
    assert command[:4] == [
        "openshell",
        "provider",
        "update",
        "ai-guardian-codex",
    ]
    assert command[-1] == "--from-existing"
    assert "access-placeholder" not in command
    assert run.call_args.kwargs["env"]["CODEX_AUTH_ACCESS_TOKEN"] == (
        "access-placeholder"
    )


def test_existing_openshell_codex_provider_refreshes_api_key(tmp_path):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": "api-secret"}),
        encoding="utf-8",
    )
    args = _args(environment=[])

    with (
        patch.dict(
            os.environ,
            {"HOME": str(tmp_path), "CODEX_HOME": str(codex_home)},
            clear=True,
        ),
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["codex", "openai"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=True),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
    ):
        assert _ensure_openshell_cli_provider(args, "codex") == "ai-guardian-openai"

    command = run.call_args.args[0]
    assert command[:4] == [
        "openshell",
        "provider",
        "update",
        "ai-guardian-openai",
    ]
    assert command[command.index("--credential") + 1] == "OPENAI_API_KEY"
    assert "api-secret" not in command
    assert run.call_args.kwargs["env"]["OPENAI_API_KEY"] == "api-secret"


def test_explicit_openshell_oauth_selection_does_not_fall_back_to_api_key(
    tmp_path,
):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps(
            {
                "auth_mode": "apikey",
                "OPENAI_API_KEY": "api-secret",
                "tokens": {
                    "access_token": "access-secret",
                    "refresh_token": "refresh-secret",
                    "account_id": "account-secret",
                },
            }
        ),
        encoding="utf-8",
    )
    args = _args(environment=[], openshell_auth="oauth")

    with (
        patch.dict(
            os.environ,
            {"HOME": str(tmp_path), "CODEX_HOME": str(codex_home)},
            clear=True,
        ),
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["codex", "openai"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=False),
        patch("ai_guardian.sandbox._openshell_providers_v2_enabled", return_value=True),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
    ):
        assert _ensure_openshell_cli_provider(args, "codex") == "ai-guardian-codex"

    command = run.call_args.args[0]
    assert command[command.index("--type") + 1] == "codex"
    assert command[-1] == "--from-existing"
    assert "api-secret" not in command
    assert "OPENAI_API_KEY" not in run.call_args.kwargs["env"]


def test_explicit_openshell_api_key_selection_requires_a_key(tmp_path):
    args = _args(environment=[], openshell_auth="api-key")

    with (
        patch.dict(os.environ, {"CODEX_HOME": str(tmp_path)}, clear=False),
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["codex", "openai"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=False),
        pytest.raises(ValueError, match="no OPENAI_API_KEY"),
    ):
        _ensure_openshell_cli_provider(args, "codex")


def test_explicit_openshell_api_key_reuses_existing_provider_without_oauth_refresh(
    tmp_path,
):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps(
            {
                "tokens": {
                    "access_token": "access-secret",
                    "refresh_token": "refresh-secret",
                    "account_id": "account-secret",
                }
            }
        ),
        encoding="utf-8",
    )
    args = _args(environment=[], openshell_auth="api-key")

    with (
        patch.dict(
            os.environ,
            {"HOME": str(tmp_path), "CODEX_HOME": str(codex_home)},
            clear=True,
        ),
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["codex", "openai"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=True),
        patch("ai_guardian.sandbox._run") as run,
    ):
        assert _ensure_openshell_cli_provider(args, "codex") == "ai-guardian-openai"

    run.assert_not_called()


def test_missing_openshell_api_key_profile_lists_setup_guidance(tmp_path):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps({"auth_mode": "apikey", "OPENAI_API_KEY": "api-secret"}),
        encoding="utf-8",
    )
    args = _args(environment=[f"CODEX_HOME={codex_home}"])

    with patch(
        "ai_guardian.sandbox._openshell_provider_profiles", return_value=["codex"]
    ):
        with pytest.raises(ValueError) as error:
            _ensure_openshell_cli_provider(args, "codex")

    message = str(error.value)
    assert "available profiles: codex" in message
    assert (
        "openshell provider profile import --file /path/to/openai.yaml --global"
        in message
    )
    assert "docs/Sandbox.md#openshell-provider-setup" in message
    assert "api-secret" not in message


def test_openshell_provider_environment_bridges_codex_oauth_without_command_leak(
    tmp_path,
):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps(
            {
                "tokens": {
                    "access_token": "access-secret",
                    "refresh_token": "refresh-secret",
                    "account_id": "account-secret",
                    "id_token": "id-secret",
                }
            }
        ),
        encoding="utf-8",
    )
    args = _args(environment=[])

    with patch.dict(
        os.environ, {"HOME": str(tmp_path), "CODEX_HOME": str(codex_home)}, clear=False
    ):
        environment = _openshell_provider_environment(args, "codex")

    assert environment["CODEX_AUTH_ACCESS_TOKEN"] == "access-secret"
    assert environment["CODEX_AUTH_REFRESH_TOKEN"] == "refresh-secret"
    assert environment["CODEX_AUTH_ACCOUNT_ID"] == "account-secret"
    assert environment["CODEX_AUTH_ID_TOKEN"] == "id-secret"
    with (
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["codex", "openai"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=False),
        patch("ai_guardian.sandbox._openshell_providers_v2_enabled", return_value=True),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
        patch.dict(
            os.environ,
            {"HOME": str(tmp_path), "CODEX_HOME": str(codex_home)},
            clear=False,
        ),
    ):
        assert _ensure_openshell_cli_provider(args, "codex") == "ai-guardian-codex"

    command = run.call_args.args[0]
    assert "access-secret" not in command
    assert run.call_args.kwargs["env"]["CODEX_AUTH_ACCESS_TOKEN"] == "access-secret"


def test_openshell_provider_environment_bridges_codex_api_key_without_command_leak(
    tmp_path,
):
    codex_home = tmp_path / ".codex"
    codex_home.mkdir()
    (codex_home / "auth.json").write_text(
        json.dumps(
            {
                "auth_mode": "apikey",
                "OPENAI_API_KEY": "api-secret",
            }
        ),
        encoding="utf-8",
    )
    args = _args(environment=[f"CODEX_HOME={codex_home}"])

    with (
        patch(
            "ai_guardian.sandbox._openshell_provider_profiles",
            return_value=["codex", "openai"],
        ),
        patch("ai_guardian.sandbox._openshell_provider_exists", return_value=False),
        patch("ai_guardian.sandbox._run", return_value=0) as run,
        patch.dict(
            os.environ,
            {"HOME": str(tmp_path)},
            clear=True,
        ),
    ):
        assert _ensure_openshell_cli_provider(args, "codex") == "ai-guardian-openai"

    command = run.call_args.args[0]
    assert "api-secret" not in command
    assert command[command.index("--credential") + 1] == "OPENAI_API_KEY"
    assert run.call_args.kwargs["env"]["OPENAI_API_KEY"] == "api-secret"


def test_openshell_create_uses_latest_saved_config_snapshot(tmp_path):
    state_dir = tmp_path / "state"
    snapshot_dir = state_dir / "sandboxes" / "demo" / "20260913T192805.123456Z"
    snapshot_dir.mkdir(parents=True)
    snapshot_path = snapshot_dir / "ai-guardian.json"
    snapshot_path.write_text('{"action": "ask"}\n', encoding="utf-8")
    (snapshot_dir / "metadata.json").write_text(
        json.dumps({"sandbox_name": "demo", "runtime": "openshell"}),
        encoding="utf-8",
    )
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        restore_config="latest",
        config_dir=None,
        repo=None,
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_STATE_DIR": str(state_dir)}, clear=False),
        patch(
            "ai_guardian.sandbox._ensure_openshell_cli_provider",
            return_value="ai-guardian-codex",
        ),
        patch("ai_guardian.sandbox._expose_openshell_service", return_value=0),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    create_command = run.call_args_list[0].args[0]
    assert (
        f"{snapshot_path}:{'/sandbox/.config/ai-guardian.host.json'}" in create_command
    )
    assert "AI_GUARDIAN_RESTORE_CONFIG=true" in create_command


def test_openshell_create_invokes_entrypoint_without_uploads(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        profile=None,
        config_dir=str(config_dir),
        repo=None,
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )

    with (
        patch("ai_guardian.sandbox._openshell_cli_has_credentials", return_value=False),
        patch("ai_guardian.sandbox._expose_openshell_service", return_value=0),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert run.call_args_list[0].args[0][-4:] == [
        "--",
        OPENSHELL_ENTRYPOINT,
        "bash",
        "-l",
    ]
    assert run.call_args_list[1].args[0] == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        "demo",
        "--tty",
        "--",
        OPENSHELL_ENTRYPOINT,
        "bash",
        "-l",
    ]


def test_programmatic_openshell_create_skips_interactive_shell_and_captures_output(
    tmp_path,
):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        profile=None,
        config_dir=str(config_dir),
        repo=None,
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )
    output = []

    with (
        patch("ai_guardian.sandbox._openshell_cli_has_credentials", return_value=False),
        patch("ai_guardian.sandbox._expose_openshell_service", return_value=0),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess(
                [], 0, stdout="created\n", stderr=""
            ),
        ) as run,
    ):
        assert create_sandbox(args, interactive=False, output=output) == 0

    assert output == ["created\n"]
    assert run.call_count == 1
    command = run.call_args.args[0]
    assert command[:5] == [
        "openshell",
        "sandbox",
        "create",
        "--from",
        "example/ai-guardian-openshell:test",
    ]
    assert "CODEX_HOME=/sandbox/.codex" in command
    assert "AI_GUARDIAN_CODEX_SANDBOX_MODE=danger-full-access" in command
    assert "AI_GUARDIAN_HOST_CONFIG_MOUNTED=false" in command
    assert "--auto-providers" in command
    assert Path(command[command.index("--policy") + 1]).name == "policy.yaml"
    assert command[-4:] == ["--", OPENSHELL_ENTRYPOINT, "bash", "-l"]


def test_openshell_create_preserves_name_after_collision():
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        profile=None,
        config_dir=None,
        repo=None,
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )
    output = []

    with (
        patch("ai_guardian.sandbox._openshell_cli_has_credentials", return_value=False),
        patch(
            "ai_guardian.sandbox._expose_openshell_service", return_value=0
        ) as expose,
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
    ):
        assert create_sandbox(args, interactive=False, output=output) == 0

    expected_name = "demo"
    command = run.call_args.args[0]
    assert args.name == expected_name
    assert command[command.index("--name") + 1] == expected_name
    assert f"ai-guardian.name={expected_name}" in command
    expose.assert_called_once_with(args, expected_name, output=output)


def test_openshell_create_stages_uploads_before_entrypoint_exec(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "ai-guardian.json").write_text("{}\n", encoding="utf-8")
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name=None,
        cli="codex",
        profile=None,
        config_dir=str(config_dir),
        repo=None,
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
    )

    with (
        patch(
            "ai_guardian.sandbox._ensure_openshell_cli_provider",
            return_value="ai-guardian-codex",
        ),
        patch("ai_guardian.sandbox._expose_openshell_service", return_value=0),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    create_command = run.call_args_list[0].args[0]
    exec_command = run.call_args_list[1].args[0]
    shell_command = run.call_args_list[2].args[0]
    generated_name = create_command[create_command.index("--name") + 1]
    assert generated_name == "ag-codex"
    assert "--" not in create_command
    assert exec_command == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        generated_name,
        "--no-tty",
        "--",
        OPENSHELL_ENTRYPOINT,
        "/bin/true",
    ]
    assert shell_command == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        generated_name,
        "--tty",
        "--",
        OPENSHELL_ENTRYPOINT,
        "bash",
        "-l",
    ]


def test_openshell_create_runs_explicit_command_after_bootstrap(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "ai-guardian.json").write_text("{}\n", encoding="utf-8")
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        name="demo",
        cli="codex",
        profile=None,
        config_dir=str(config_dir),
        repo=None,
        port=None,
        image="example/ai-guardian-openshell:test",
        api_key=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
        command_args=["--", "ai-guardian", "daemon", "status"],
    )

    with (
        patch(
            "ai_guardian.sandbox._ensure_openshell_cli_provider",
            return_value="ai-guardian-codex",
        ),
        patch(
            "ai_guardian.sandbox._expose_openshell_service", return_value=0
        ) as service,
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert run.call_args_list[1].args[0] == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        "demo",
        "--no-tty",
        "--",
        OPENSHELL_ENTRYPOINT,
        "/bin/true",
    ]
    assert run.call_args_list[2].args[0] == [
        "openshell",
        "sandbox",
        "exec",
        "--name",
        "demo",
        "--no-tty",
        "--",
        "ai-guardian",
        "daemon",
        "status",
    ]
    service.assert_called_once_with(args, "demo", output=None)


def test_openshell_create_rejects_api_keys_without_leaking_them(capsys):
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        api_key="sensitive-test-value",
        profile=None,
        environment=[],
        policy=[],
        provider=[],
        label=[],
        name="demo",
        image="example/ai-guardian-openshell:test",
        port=None,
        repo=None,
        config_dir=None,
        command_args=[],
    )

    with (patch("ai_guardian.sandbox.subprocess.run") as run,):
        assert handle_sandbox_command(args) == 2

    run.assert_not_called()
    assert "sensitive-test-value" not in capsys.readouterr().out


def test_openshell_expose_uses_gateway_managed_service():
    args = _args(runtime="openshell", port=None)
    service_url = "http://demo--ai-guardian.openshell.localhost:43152/"

    with (
        patch("ai_guardian.sandbox._run", return_value=0) as run,
        patch(
            "ai_guardian.sandbox._get_openshell_service_url",
            return_value=service_url,
        ) as get_service,
    ):
        assert _expose_openshell_service(args, "demo") == 0

    run.assert_called_once_with(
        [
            "openshell",
            "service",
            "expose",
            "demo",
            "63152",
            "ai-guardian",
        ],
        output=[],
    )
    get_service.assert_called_once_with(args, "demo")


def test_openshell_expose_captures_service_url_from_cli_output():
    args = _args(runtime="openshell", port=None)
    service_url = "http://demo--ai-guardian.openshell.localhost:43152/"
    output = []

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess(
            [], 0, stdout=f"Service URL: {service_url}\n", stderr=""
        ),
    ) as run:
        assert _expose_openshell_service(args, "demo", output=output) == 0

    assert service_url in "".join(output)
    assert "OpenShell AI Guardian service:" in "".join(output)
    run.assert_called_once_with(
        [
            "openshell",
            "service",
            "expose",
            "demo",
            "63152",
            "ai-guardian",
        ],
        env=None,
        capture_output=True,
        text=True,
        check=False,
    )


def test_openshell_start_ensures_gateway_managed_service():
    args = _args(sandbox_command="start", runtime="openshell", name="demo")

    with (
        patch(
            "ai_guardian.sandbox.subprocess.run",
            return_value=subprocess.CompletedProcess([], 0),
        ) as run,
        patch("ai_guardian.sandbox._ensure_openshell_daemon", return_value=0),
        patch(
            "ai_guardian.sandbox._ensure_openshell_service", return_value=0
        ) as service,
    ):
        assert handle_sandbox_command(args) == 0

    assert run.call_args.args[0] == ["openshell", "sandbox", "start", "demo"]
    service.assert_called_once_with(args, "demo", output=None)


def test_openshell_stop_does_not_manage_a_host_forward():
    args = _args(sandbox_command="stop", runtime="openshell", name="demo")

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        return_value=subprocess.CompletedProcess([], 0),
    ) as run:
        assert handle_sandbox_command(args) == 0

    run.assert_called_once_with(
        ["openshell", "sandbox", "stop", "demo"],
        env=None,
        check=False,
    )


def test_openshell_delete_removes_gateway_service_before_sandbox():
    args = _args(sandbox_command="delete", runtime="openshell", name="demo")

    with (
        patch(
            "ai_guardian.sandbox._get_openshell_service_url",
            return_value="http://demo--ai-guardian.openshell.localhost:43152/",
        ),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=[
                subprocess.CompletedProcess([], 0),
                subprocess.CompletedProcess([], 0),
            ],
        ) as run,
    ):
        assert handle_sandbox_command(args) == 0

    assert [call.args[0] for call in run.call_args_list] == [
        ["openshell", "service", "delete", "demo", "ai-guardian"],
        ["openshell", "sandbox", "delete", "demo"],
    ]


def test_sandbox_command_is_registered_without_daemon_autostart():
    from ai_guardian.cli import main

    with (
        patch(
            "sys.argv",
            ["ai-guardian", "sandbox", "status", "demo", "--runtime", "openshell"],
        ),
        patch("ai_guardian.cli._ensure_daemon_started") as start,
        patch("ai_guardian.cli.handle_sandbox_command", return_value=0) as handler,
    ):
        assert main() == 0

    start.assert_not_called()
    args = handler.call_args.args[0]
    assert args.command == "sandbox"
    assert args.sandbox_command == "status"
    assert args.runtime == "openshell"
    assert args.name == "demo"


def test_sandbox_create_accepts_latest_config_restore_option():
    from ai_guardian.cli import main

    with (
        patch(
            "sys.argv",
            [
                "ai-guardian",
                "sandbox",
                "create",
                "--runtime",
                "container",
                "--name",
                "demo",
                "--restore-config",
                "latest",
            ],
        ),
        patch("ai_guardian.cli._ensure_daemon_started") as start,
        patch("ai_guardian.cli.handle_sandbox_command", return_value=0) as handler,
    ):
        assert main() == 0

    start.assert_not_called()
    args = handler.call_args.args[0]
    assert args.restore_config == "latest"


def test_sandbox_create_help_describes_collision_aware_names(capsys):
    from ai_guardian.cli import main

    with patch("sys.argv", ["ai-guardian", "sandbox", "create", "--help"]):
        with pytest.raises(SystemExit) as error:
            main()

    assert error.value.code == 0
    help_text = capsys.readouterr().out
    assert "defaults to ag-<cli>" in help_text
    assert "local timestamp" in help_text


def test_sandbox_port_must_be_between_one_and_65535():
    from ai_guardian.cli import main

    with patch(
        "sys.argv",
        ["ai-guardian", "sandbox", "create", "--runtime", "container", "--port", "0"],
    ):
        with pytest.raises(SystemExit) as error:
            main()

    assert error.value.code == 2


def test_create_rejects_malformed_explicit_image_reference(capsys):
    args = _args(
        sandbox_command="create",
        runtime="openshell",
        image="localhost:ai-guardian:openshell",
    )

    with patch("ai_guardian.sandbox.subprocess.run") as run:
        assert handle_sandbox_command(args) == 2

    run.assert_not_called()
    assert "invalid image reference" in capsys.readouterr().err


@pytest.mark.parametrize(
    ("runtime", "container_engine", "openshell_cli", "missing"),
    (
        (
            "container",
            "definitely-missing-podman",
            "openshell",
            "definitely-missing-podman",
        ),
        (
            "container",
            "definitely-missing-docker",
            "openshell",
            "definitely-missing-docker",
        ),
        (
            "openshell",
            "podman",
            "definitely-missing-openshell",
            "definitely-missing-openshell",
        ),
    ),
)
def test_missing_runtime_executable_returns_shell_not_found(
    runtime, container_engine, openshell_cli, missing, capsys
):
    args = _args(
        sandbox_command="status",
        runtime=runtime,
        container_engine=container_engine,
        openshell_cli=openshell_cli,
    )

    with patch(
        "ai_guardian.sandbox.subprocess.run",
        side_effect=FileNotFoundError,
    ):
        assert handle_sandbox_command(args) == 127

    assert f"required executable was not found: {missing}" in capsys.readouterr().err


def test_auto_detection_reports_missing_runtime_executables(capsys):
    args = _args(sandbox_command="status", runtime=None)

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_SANDBOX_RUNTIME": ""}),
        patch(
            "ai_guardian.sandbox.subprocess.run",
            side_effect=FileNotFoundError,
        ),
        patch("ai_guardian.sandbox.shutil.which", return_value=None),
    ):
        assert handle_sandbox_command(args) == 2

    error = capsys.readouterr().err
    assert "could not auto-detect runtime for sandbox 'demo'" in error
    assert "container (podman)" in error
    assert "openshell (openshell)" in error


def test_list_reports_missing_runtime_when_other_runtime_is_available(capsys):
    args = _args(sandbox_command="list", runtime=None)
    del args.name

    def fake_run(command, **kwargs):
        if command[0] == "podman":
            raise FileNotFoundError
        return subprocess.CompletedProcess(command, 0, stdout="openshell-list\n")

    def fake_which(executable):
        return None if executable == "podman" else f"/usr/bin/{executable}"

    with (
        patch.dict(os.environ, {"AI_GUARDIAN_SANDBOX_RUNTIME": ""}),
        patch("ai_guardian.sandbox.subprocess.run", side_effect=fake_run),
        patch("ai_guardian.sandbox.shutil.which", side_effect=fake_which),
    ):
        assert handle_sandbox_command(args) == 0

    assert (
        "Warning: container: required executable was not found: podman"
        in capsys.readouterr().err
    )
