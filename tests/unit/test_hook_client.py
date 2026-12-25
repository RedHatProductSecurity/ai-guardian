"""Dependency-light local and remote hook transport coverage (#3033)."""

import json
import os
import socket
import sys
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

import pytest

import ai_guardian_hook_client as hook_client
from ai_guardian_hook_client import (
    HookDaemonConnectionError,
    MAX_REMOTE_REQUEST_SIZE,
    send_hook_request,
)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX launcher symlink parity")
@pytest.mark.parametrize("target_kind", ["direct", "inside", "outside"])
def test_launcher_selection_matches_shared_environment_boundary(
    tmp_path, monkeypatch, target_kind
):
    from ai_guardian.daemon import _resolve_executable_command

    scripts = tmp_path / "venv" / "bin"
    scripts.mkdir(parents=True)
    runtime = str(scripts / "python")
    launcher = scripts / "ai-guardian"
    if target_kind == "direct":
        target = launcher
    elif target_kind == "inside":
        target = scripts / "real-ai-guardian"
    else:
        target = tmp_path / "other" / "ai-guardian"
        target.parent.mkdir()
    target.write_text("#!/bin/sh\n", encoding="utf-8")
    target.chmod(0o700)
    if target != launcher:
        launcher.symlink_to(target)
    monkeypatch.setattr(hook_client.sys, "executable", runtime)
    monkeypatch.setattr(hook_client.platform, "system", lambda: "Linux")
    monkeypatch.setattr(hook_client.sysconfig, "get_path", lambda _name: str(scripts))

    shared_command = _resolve_executable_command(
        platform_name="Linux",
        executable=runtime,
        scripts_dir=str(scripts),
        which=lambda _name: None,
    )
    expected = (
        [runtime, "-m", "ai_guardian"] if target_kind == "outside" else [str(launcher)]
    )
    assert shared_command == expected
    assert hook_client._same_environment_command() == expected


def _serve_framed_connection(listener, response):
    connection, _ = listener.accept()
    try:
        header = b""
        while len(header) < 4:
            header += connection.recv(4 - len(header))
        length = int.from_bytes(header, "big")
        payload = b""
        while len(payload) < length:
            payload += connection.recv(length - len(payload))
        request = json.loads(payload.decode("utf-8"))
        response["request"] = request
        encoded = json.dumps(
            {
                "version": 1,
                "type": "response",
                "data": {"output": "{}", "exit_code": 0},
            },
            separators=(",", ":"),
        ).encode("utf-8")
        connection.sendall(len(encoded).to_bytes(4, "big") + encoded)
    finally:
        connection.close()
        listener.close()


@pytest.mark.skipif(
    sys.platform == "win32",
    reason="Unix-domain daemon sockets are not available on Windows",
)
def test_local_unix_socket_uses_framed_hook_protocol(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    socket_path = state_dir / "daemon.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    listener.bind(str(socket_path))
    listener.listen(1)
    response = {}
    worker = threading.Thread(
        target=_serve_framed_connection, args=(listener, response), daemon=True
    )
    worker.start()

    monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(state_dir))
    monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
    monkeypatch.setattr("ai_guardian_hook_client.platform.system", lambda: "Linux")

    assert send_hook_request({"hook_event_name": "PreToolUse"}, timeout=2) == {
        "output": "{}",
        "exit_code": 0,
    }
    worker.join(timeout=2)
    assert response["request"]["type"] == "hook"
    assert response["request"]["data"]["_daemon_cwd"]


def test_unknown_workspace_does_not_forward_plugin_cwd():
    payload = hook_client._hook_payload(
        {
            "_ide_type": "opencode",
            "_ai_guardian_workspace_unavailable": True,
        }
    )

    assert "_daemon_cwd" not in payload


def test_local_tcp_daemon_is_supported_on_windows(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    (state_dir / "daemon.pid").write_text(
        json.dumps({"pid": os.getpid(), "port": listener.getsockname()[1]}),
        encoding="utf-8",
    )
    response = {}
    worker = threading.Thread(
        target=_serve_framed_connection, args=(listener, response), daemon=True
    )
    worker.start()

    monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(state_dir))
    monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
    monkeypatch.setattr("ai_guardian_hook_client.platform.system", lambda: "Windows")

    assert send_hook_request({"hook_event_name": "PreToolUse"}, timeout=2) == {
        "output": "{}",
        "exit_code": 0,
    }
    worker.join(timeout=2)
    assert response["request"]["data"]["_daemon_cwd"]


def test_local_timeout_marks_sent_request_as_accepted(monkeypatch):
    class FakeSocket:
        def sendall(self, _payload):
            return None

        def close(self):
            return None

    monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
    monkeypatch.setattr(
        "ai_guardian_hook_client._connect", lambda _timeout: FakeSocket()
    )
    monkeypatch.setattr(
        "ai_guardian_hook_client._decode_message",
        lambda _sock, timeout: (_ for _ in ()).throw(TimeoutError()),
    )

    with pytest.raises(TimeoutError) as caught:
        send_hook_request({}, timeout=1, raise_errors=True)

    assert getattr(caught.value, "request_accepted", False) is True


def test_local_tcp_rejects_stale_windows_pid_before_connect(tmp_path, monkeypatch):
    state_dir = tmp_path / "state"
    state_dir.mkdir()
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.bind(("127.0.0.1", 0))
    listener.listen(1)
    (state_dir / "daemon.pid").write_text(
        json.dumps({"pid": 2**31 - 1, "port": listener.getsockname()[1]}),
        encoding="utf-8",
    )
    monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(state_dir))
    monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
    monkeypatch.setattr("ai_guardian_hook_client.platform.system", lambda: "Windows")

    try:
        assert send_hook_request({"hook_event_name": "PreToolUse"}, timeout=0.1) is None
    finally:
        listener.close()


def test_remote_http_hook_sends_authentication_without_health_request(monkeypatch):
    requests = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802 - stdlib handler contract
            body = self.rfile.read(int(self.headers["Content-Length"]))
            requests.append(
                ("POST", self.path, self.headers.get("Authorization"), body)
            )
            encoded = b'{"output":"{}","exit_code":0}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(encoded)))
            self.end_headers()
            self.wfile.write(encoded)

        def do_GET(self):  # noqa: N802 - stdlib handler contract
            requests.append(("GET", self.path, self.headers.get("Authorization"), b""))
            self.send_error(500)

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        monkeypatch.setenv(
            "AI_GUARDIAN_DAEMON_URL", f"http://127.0.0.1:{server.server_port}"
        )
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "bootstrap-token")
        assert send_hook_request({"hook_event_name": "PreToolUse"}, timeout=2) == {
            "output": "{}",
            "exit_code": 0,
        }
    finally:
        server.shutdown()
        server.server_close()
        worker.join(timeout=2)

    assert [(method, path) for method, path, _auth, _body in requests] == [
        ("POST", "/api/hook")
    ]
    assert requests[0][2] == "Bearer bootstrap-token"
    assert json.loads(requests[0][3])["_daemon_cwd"]


def test_remote_hook_request_is_bounded_before_network_send(monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "http://127.0.0.1:63152")
    with pytest.raises(HookDaemonConnectionError):
        send_hook_request(
            {"prompt": "x" * MAX_REMOTE_REQUEST_SIZE},
            timeout=2,
            raise_errors=True,
        )


def test_remote_https_hook_reuses_configured_tls_identity_and_pin(
    tmp_path, monkeypatch
):
    from tests.fixtures.daemon_tls import make_identity, serve_endpoint

    identity = make_identity(Path(tmp_path) / "identity")
    with serve_endpoint(identity) as server:
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", f"https://127.0.0.1:{server.port}")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "bootstrap-token")
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_CA_FILE", identity["ca_file"])
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_SERVER_NAME", identity["server_name"])
        monkeypatch.setenv(
            "AI_GUARDIAN_DAEMON_CERT_SHA256", identity["certificate_sha256"]
        )

        assert send_hook_request({"hook_event_name": "PreToolUse"}, timeout=5) == {}

    assert server.requests[0]["Authorization"] == "Bearer bootstrap-token"
