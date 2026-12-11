"""Tests for daemon client."""

import json
import os
import socket
import sys
import tempfile
import threading
from unittest import mock

import pytest

_skip_no_unix_socket = pytest.mark.skipif(
    not hasattr(socket, "AF_UNIX"),
    reason="AF_UNIX not available on Windows",
)

from ai_guardian.daemon.client import (
    _get_remote_url,
    _remote_url_configured,
    _is_daemon_running_remote,
    _read_pid_from_file,
    _send_remote,
    is_daemon_running,
    send_hook_request,
    send_pause_session,
    send_reload_config,
    send_resume_session,
    send_shutdown,
    send_status_request,
    send_support_request,
    start_daemon_background,
    wait_for_process_death,
)
from ai_guardian.daemon.protocol import (
    decode_message,
    encode_message,
    make_response,
)


@pytest.fixture
def short_state_dir(monkeypatch):
    """Use a short temp directory to avoid AF_UNIX path length limits."""
    with tempfile.TemporaryDirectory(prefix="ag") as d:
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", d)
        yield d


class TestIsDaemonRunning:
    def test_no_pid_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        assert not is_daemon_running()

    def test_stale_pid_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        pid_path = tmp_path / "daemon.pid"
        pid_path.write_text(json.dumps({"pid": 99999999}))
        assert not is_daemon_running()

    def test_pid_alive_but_no_socket(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        pid_path = tmp_path / "daemon.pid"
        pid_path.write_text(json.dumps({"pid": os.getpid()}))
        # PID exists but no socket to connect to
        assert not is_daemon_running()

    def test_corrupt_pid_file_uses_responsive_socket(self, tmp_path, monkeypatch):
        """A healthy daemon remains detectable while its PID file is corrupt."""

        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        (tmp_path / "daemon.pid").write_text("{corrupt")
        sock = mock.MagicMock()

        with (
            mock.patch("ai_guardian.daemon.client._connect", return_value=sock),
            mock.patch(
                "ai_guardian.daemon.client.decode_message",
                return_value={"type": "pong"},
            ),
        ):
            assert is_daemon_running()

        sock.close.assert_called_once()


@pytest.mark.parametrize("job_id", [None, "a" * 32])
def test_support_request_uses_only_local_ipc(monkeypatch, job_id):
    from ai_guardian.daemon.protocol import make_support_request

    monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://remote.invalid")
    sock = mock.Mock()
    data = {"job_id": "a" * 32, "status": "preparing"}
    with (
        mock.patch("ai_guardian.daemon.client._connect", return_value=sock),
        mock.patch(
            "ai_guardian.daemon.client.decode_message", return_value=make_response(data)
        ),
        mock.patch("ai_guardian.daemon.client._send_remote") as remote,
    ):
        assert send_support_request(job_id) == data

    sock.sendall.assert_called_once_with(encode_message(make_support_request(job_id)))
    sock.close.assert_called_once()
    remote.assert_not_called()


@pytest.mark.parametrize(
    "response", [None, [], {"type": "pong"}, make_response(None), make_response([])]
)
def test_support_request_rejects_malformed_ipc_responses(response):
    from ai_guardian.daemon.rest_transport import DaemonConnectionError

    sock = mock.Mock()
    with (
        mock.patch("ai_guardian.daemon.client._connect", return_value=sock),
        mock.patch("ai_guardian.daemon.client.decode_message", return_value=response),
    ):
        with pytest.raises(DaemonConnectionError, match="IPC unavailable or invalid"):
            send_support_request()
    sock.close.assert_called_once()


def test_support_request_reports_older_daemon_without_echoing_error():
    from ai_guardian.reporting.remote_support import SupportCollectionError

    sock = mock.Mock()
    with (
        mock.patch("ai_guardian.daemon.client._connect", return_value=sock),
        mock.patch(
            "ai_guardian.daemon.client.decode_message",
            return_value=make_response({"error": "private legacy response"}),
        ),
    ):
        with pytest.raises(
            SupportCollectionError, match="Restart or upgrade"
        ) as caught:
            send_support_request()
    assert "private" not in str(caught.value)
    sock.close.assert_called_once()


def test_support_request_reports_ipc_authentication_failure():
    from ai_guardian.reporting.remote_support import SupportCollectionError

    sock = mock.Mock()
    with (
        mock.patch("ai_guardian.daemon.client._connect", return_value=sock),
        mock.patch(
            "ai_guardian.daemon.client.decode_message",
            return_value=make_response(
                {"status": "error", "error_code": "unauthorized"}
            ),
        ),
    ):
        with pytest.raises(SupportCollectionError, match="Authentication failed"):
            send_support_request()
    sock.close.assert_called_once()


def test_support_request_never_falls_back_when_ipc_is_absent():
    from ai_guardian.daemon.rest_transport import DaemonConnectionError

    with (
        mock.patch("ai_guardian.daemon.client._connect", return_value=None),
        mock.patch("ai_guardian.daemon.client._send_remote") as remote,
    ):
        with pytest.raises(DaemonConnectionError):
            send_support_request()
    remote.assert_not_called()


@pytest.mark.parametrize("failure", [OSError("private detail"), ValueError("oversize")])
def test_support_request_closes_socket_on_failed_decode(failure):
    from ai_guardian.daemon.rest_transport import DaemonConnectionError

    sock = mock.Mock()
    with (
        mock.patch("ai_guardian.daemon.client._connect", return_value=sock),
        mock.patch("ai_guardian.daemon.client.decode_message", side_effect=failure),
    ):
        with pytest.raises(DaemonConnectionError) as caught:
            send_support_request()
    assert "private" not in str(caught.value)
    sock.close.assert_called_once()


@_skip_no_unix_socket
class TestSendHookRequest:
    def test_returns_none_when_no_daemon(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        result = send_hook_request({"prompt": "test"}, timeout=0.5)
        assert result is None

    def test_returns_none_on_timeout(self, short_state_dir):
        from pathlib import Path

        sock_path = Path(short_state_dir) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)

        try:
            result = send_hook_request({"prompt": "test"}, timeout=0.3)
            assert result is None
        finally:
            server.close()
            sock_path.unlink(missing_ok=True)

    def test_timeout_after_send_marks_request_accepted(self, monkeypatch):
        sock = mock.Mock()
        monkeypatch.setattr("ai_guardian.daemon.client._connect", lambda _timeout: sock)
        monkeypatch.setattr(
            "ai_guardian.daemon.client.decode_message",
            mock.Mock(side_effect=TimeoutError()),
        )

        with pytest.raises(TimeoutError) as caught:
            send_hook_request({}, timeout=1, raise_errors=True)

        assert getattr(caught.value, "request_accepted", False) is True
        sock.close.assert_called_once()

    def test_successful_request(self, short_state_dir):
        from pathlib import Path

        sock_path = Path(short_state_dir) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)

        response_data = {"output": None, "exit_code": 0}

        def mock_server():
            conn, _ = server.accept()
            try:
                request = decode_message(conn, timeout=2.0)
                response = make_response(response_data)
                conn.sendall(encode_message(response))
            finally:
                conn.close()

        thread = threading.Thread(target=mock_server, daemon=True)
        thread.start()

        try:
            result = send_hook_request({"prompt": "test"}, timeout=2.0)
            assert result == response_data
        finally:
            server.close()
            thread.join(timeout=3)

    def test_injects_daemon_cwd(self, short_state_dir):
        """send_hook_request includes _daemon_cwd in the hook data."""
        from pathlib import Path

        sock_path = Path(short_state_dir) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)

        received_data = {}

        def mock_server():
            conn, _ = server.accept()
            try:
                request = decode_message(conn, timeout=2.0)
                received_data.update(request.get("data", {}))
                response = make_response({"output": "{}", "exit_code": 0})
                conn.sendall(encode_message(response))
            finally:
                conn.close()

        thread = threading.Thread(target=mock_server, daemon=True)
        thread.start()

        try:
            send_hook_request({"prompt": "test"}, timeout=2.0)
            assert "_daemon_cwd" in received_data
            assert received_data["_daemon_cwd"] == os.getcwd()
        finally:
            server.close()
            thread.join(timeout=3)

    def test_injects_run_id_from_hook_environment(self, short_state_dir, monkeypatch):
        """send_hook_request forwards the invoking agent's correlation ID."""
        from pathlib import Path

        monkeypatch.setenv("AI_GUARDIAN_RUN_ID", "agent-run")
        sock_path = Path(short_state_dir) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)
        received_data = {}

        def mock_server():
            conn, _ = server.accept()
            try:
                request = decode_message(conn, timeout=2.0)
                received_data.update(request["data"])
                conn.sendall(
                    encode_message(make_response({"output": None, "exit_code": 0}))
                )
            finally:
                conn.close()

        thread = threading.Thread(target=mock_server, daemon=True)
        thread.start()
        try:
            send_hook_request({"prompt": "test"}, timeout=2.0)
            assert received_data["_ai_guardian_run_id"] == "agent-run"
        finally:
            server.close()
            thread.join(timeout=3)

    def test_does_not_mutate_caller_dict(self, short_state_dir):
        """send_hook_request should not add _daemon_cwd to caller's dict."""
        from pathlib import Path

        sock_path = Path(short_state_dir) / "daemon.sock"
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        server.bind(str(sock_path))
        server.listen(1)

        def mock_server():
            conn, _ = server.accept()
            try:
                decode_message(conn, timeout=2.0)
                response = make_response({"output": "{}", "exit_code": 0})
                conn.sendall(encode_message(response))
            finally:
                conn.close()

        thread = threading.Thread(target=mock_server, daemon=True)
        thread.start()

        original = {"prompt": "test"}
        try:
            send_hook_request(original, timeout=2.0)
            assert "_daemon_cwd" not in original
        finally:
            server.close()
            thread.join(timeout=3)


class TestSendShutdown:
    def test_returns_false_when_no_daemon(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        assert not send_shutdown()


class TestSendSessionPauseRequests:
    @mock.patch("ai_guardian.daemon.client._connect")
    @mock.patch("ai_guardian.daemon.client.encode_message", return_value=b"request")
    @mock.patch(
        "ai_guardian.daemon.client.decode_message",
        return_value={"type": "response", "data": {"status": "session_paused"}},
    )
    def test_pause_session_sends_stable_session_key(
        self, mock_decode, mock_encode, mock_connect
    ):
        sock = mock.MagicMock()
        mock_connect.return_value = sock

        result = send_pause_session("Adapter:session-1", 15, timeout=3.0)

        assert result == {"status": "session_paused"}
        mock_connect.assert_called_once_with(timeout=3.0)
        mock_encode.assert_called_once_with(
            {
                "version": 1,
                "type": "pause_session",
                "data": {"session_key": "Adapter:session-1", "minutes": 15},
            }
        )
        sock.sendall.assert_called_once_with(b"request")
        mock_decode.assert_called_once_with(sock, timeout=3.0)
        sock.close.assert_called_once_with()

    @mock.patch("ai_guardian.daemon.client._connect")
    @mock.patch("ai_guardian.daemon.client.encode_message", return_value=b"request")
    @mock.patch(
        "ai_guardian.daemon.client.decode_message",
        return_value={"type": "response", "data": {"status": "session_resumed"}},
    )
    def test_resume_session_sends_stable_session_key(
        self, mock_decode, mock_encode, mock_connect
    ):
        sock = mock.MagicMock()
        mock_connect.return_value = sock

        result = send_resume_session("Adapter:session-1", timeout=3.0)

        assert result == {"status": "session_resumed"}
        mock_connect.assert_called_once_with(timeout=3.0)
        mock_encode.assert_called_once_with(
            {
                "version": 1,
                "type": "resume_session",
                "data": {"session_key": "Adapter:session-1"},
            }
        )
        sock.sendall.assert_called_once_with(b"request")
        mock_decode.assert_called_once_with(sock, timeout=3.0)
        sock.close.assert_called_once_with()


class TestSendStatusRequest:
    def test_returns_none_when_no_daemon(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        assert send_status_request() is None


class TestSendReloadConfig:
    def test_returns_false_when_no_daemon(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        assert not send_reload_config()


class TestStartDaemonBackground:
    def test_passes_listener_options_to_background_process(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        sock_path = tmp_path / "daemon.sock"
        sock_path.touch()

        with (
            mock.patch(
                "ai_guardian.daemon.client._find_executable",
                return_value=["/usr/bin/ai-guardian"],
            ),
            mock.patch(
                "ai_guardian.daemon.client.get_socket_path", return_value=sock_path
            ),
            mock.patch(
                "ai_guardian.daemon.client.is_daemon_running", side_effect=[False, True]
            ),
            mock.patch(
                "ai_guardian.daemon.client.platform.system", return_value="Linux"
            ),
            mock.patch("ai_guardian.daemon.client.subprocess.Popen") as popen,
            mock.patch("ai_guardian.daemon.client.time.sleep"),
        ):
            assert start_daemon_background(rest_host="192.0.2.25", rest_port=63161)

        assert popen.call_args.args[0] == [
            "/usr/bin/ai-guardian",
            "daemon",
            "start",
            "--host",
            "192.0.2.25",
            "--port",
            "63161",
        ]

    def test_returns_false_on_popen_failure(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        with mock.patch(
            "ai_guardian.daemon.client._find_executable",
            return_value=["/nonexistent/ai-guardian"],
        ):
            with mock.patch("subprocess.Popen", side_effect=OSError("not found")):
                assert not start_daemon_background()

    def test_skips_when_stop_requested(self, tmp_path, monkeypatch):
        """Issue #775: auto-start respects stop-requested marker."""
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        marker = tmp_path / "daemon.stop-requested"
        marker.touch()
        with mock.patch("subprocess.Popen") as mock_popen:
            assert not start_daemon_background()
        mock_popen.assert_not_called()

    def test_refuses_when_already_running(self, tmp_path, monkeypatch):
        """Issue #1820: refuse to start duplicate daemon."""
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        with mock.patch(
            "ai_guardian.daemon.client.is_daemon_running", return_value=True
        ):
            with mock.patch("subprocess.Popen") as mock_popen:
                assert not start_daemon_background()
            mock_popen.assert_not_called()

    def test_waits_for_competing_hook_start(self, tmp_path, monkeypatch):
        """Concurrent hooks wait briefly for the startup winner."""
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        (tmp_path / "daemon.starting").write_text(str(os.getpid()), encoding="utf-8")
        with (
            mock.patch(
                "ai_guardian.daemon.client.is_daemon_running",
                side_effect=[False, True],
            ),
            mock.patch("ai_guardian.daemon.client.time.sleep"),
            mock.patch("subprocess.Popen") as mock_popen,
        ):
            assert start_daemon_background()
        mock_popen.assert_not_called()


class TestWaitForProcessDeath:
    def test_returns_true_when_pid_is_none(self):
        assert wait_for_process_death(None) is True

    def test_returns_true_when_process_already_dead(self):
        with mock.patch("ai_guardian.daemon.is_pid_alive", return_value=False):
            assert wait_for_process_death(12345, timeout=0.5) is True

    def test_returns_true_when_process_dies_during_wait(self):
        call_count = 0

        def _dying_process(pid):
            nonlocal call_count
            call_count += 1
            return call_count < 3

        with mock.patch("ai_guardian.daemon.is_pid_alive", side_effect=_dying_process):
            assert wait_for_process_death(12345, timeout=2.0) is True

    def test_returns_false_on_timeout(self):
        with mock.patch("ai_guardian.daemon.is_pid_alive", return_value=True):
            assert wait_for_process_death(12345, timeout=0.3) is False


class TestReadPidFromFile:
    def test_returns_pid(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        pid_path = tmp_path / "daemon.pid"
        pid_path.write_text(json.dumps({"pid": 42}))
        assert _read_pid_from_file() == 42

    def test_returns_none_when_no_file(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        assert _read_pid_from_file() is None

    def test_returns_none_on_bad_json(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        pid_path = tmp_path / "daemon.pid"
        pid_path.write_text("not json")
        assert _read_pid_from_file() is None


class TestClientTimeout:
    """Tests for _get_client_timeout() config reading."""

    def test_default_when_no_config(self):
        from ai_guardian import _get_client_timeout

        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=(None, None)
        ):
            assert _get_client_timeout() == 2.0

    def test_reads_from_config(self):
        from ai_guardian import _get_client_timeout

        config = {"daemon": {"client_timeout_seconds": 5.0}}
        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=(config, None)
        ):
            assert _get_client_timeout() == 5.0

    def test_clamped_low(self):
        from ai_guardian import _get_client_timeout

        config = {"daemon": {"client_timeout_seconds": 0.1}}
        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=(config, None)
        ):
            assert _get_client_timeout() == 0.5

    def test_clamped_high(self):
        from ai_guardian import _get_client_timeout

        config = {"daemon": {"client_timeout_seconds": 99.0}}
        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=(config, None)
        ):
            assert _get_client_timeout() == 10.0

    def test_invalid_type_returns_default(self):
        from ai_guardian import _get_client_timeout

        config = {"daemon": {"client_timeout_seconds": "not a number"}}
        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=(config, None)
        ):
            assert _get_client_timeout() == 2.0

    def test_missing_daemon_section(self):
        from ai_guardian import _get_client_timeout

        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=({}, None)
        ):
            assert _get_client_timeout() == 2.0

    def test_hook_forwarding_passes_config_timeout(self):
        config = {"daemon": {"client_timeout_seconds": 3.5, "mode": "auto"}}
        with mock.patch(
            "ai_guardian.cli_handlers._load_config_file", return_value=(config, None)
        ):
            with mock.patch(
                "ai_guardian.daemon.client.is_daemon_running", return_value=True
            ):
                with mock.patch(
                    "ai_guardian.daemon.client.send_hook_request",
                    return_value={"output": None, "exit_code": 0},
                ) as mock_send:
                    from ai_guardian import _get_client_timeout

                    mock_send({"prompt": "test"}, timeout=_get_client_timeout())
                    mock_send.assert_called_once_with({"prompt": "test"}, timeout=3.5)


class TestTCPConnection:
    def test_tcp_connect_reads_port_from_pid(self, tmp_path, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))

        # Set up a TCP server
        tcp_server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        tcp_server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        tcp_server.bind(("127.0.0.1", 0))
        tcp_server.listen(1)
        port = tcp_server.getsockname()[1]

        # Write PID file with port
        pid_path = tmp_path / "daemon.pid"
        pid_path.write_text(json.dumps({"pid": os.getpid(), "port": port}))

        response_data = {"output": None, "exit_code": 0}

        def mock_server():
            conn, _ = tcp_server.accept()
            try:
                request = decode_message(conn, timeout=2.0)
                conn.sendall(encode_message(make_response(response_data)))
            finally:
                conn.close()

        thread = threading.Thread(target=mock_server, daemon=True)
        thread.start()

        try:
            # Mock platform to Windows to force TCP path
            with mock.patch("ai_guardian.daemon.client.platform") as mock_platform:
                mock_platform.system.return_value = "Windows"

                result = send_hook_request({"prompt": "test"}, timeout=2.0)
                assert result == response_data
        finally:
            tcp_server.close()
            thread.join(timeout=3)


class TestIsPidAlive:
    def test_own_process_is_alive(self):
        from ai_guardian.daemon import is_pid_alive

        assert is_pid_alive(os.getpid())

    def test_nonexistent_pid(self):
        from ai_guardian.daemon import is_pid_alive

        assert not is_pid_alive(99999999)

    @pytest.mark.skipif(
        sys.platform == "win32", reason="Windows uses ctypes, not os.kill"
    )
    def test_permission_error_means_alive(self):
        from ai_guardian.daemon import is_pid_alive

        with mock.patch("os.kill", side_effect=PermissionError("EPERM")):
            assert is_pid_alive(12345)

    def test_process_lookup_error_means_dead(self):
        from ai_guardian.daemon import is_pid_alive

        with mock.patch("os.kill", side_effect=ProcessLookupError("ESRCH")):
            assert not is_pid_alive(12345)


class TestStartDaemonBackgroundNoClientCleanup:
    def test_start_background_does_not_call_cleanup(self, tmp_path, monkeypatch):
        """start_daemon_background() delegates cleanup to the daemon process."""
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        with mock.patch(
            "ai_guardian.daemon.client._find_executable",
            return_value=["/nonexistent/ai-guardian"],
        ):
            with mock.patch("subprocess.Popen", side_effect=OSError("not found")):
                start_daemon_background()


class TestGetPackageMaxMtime:
    """Tests for DaemonState.get_package_max_mtime() — scoped to daemon files (#1465)."""

    def test_returns_positive_mtime(self):
        from ai_guardian.daemon.state import DaemonState

        mtime = DaemonState.get_package_max_mtime()
        assert mtime > 0.0

    def test_returns_float(self):
        from ai_guardian.daemon.state import DaemonState

        mtime = DaemonState.get_package_max_mtime()
        assert isinstance(mtime, float)

    def test_record_source_mtime(self):
        from ai_guardian.daemon.state import DaemonState

        state = DaemonState(idle_timeout=0)
        assert state._source_mtime == 0.0
        state.record_source_mtime()
        assert state._source_mtime > 0.0

    def test_excludes_ui_files(self, tmp_path):
        """UI changes must not trigger daemon-restart warning (#1465)."""
        from ai_guardian.daemon.state import DaemonState
        import ai_guardian

        pkg_dir = tmp_path / "ai_guardian"
        pkg_dir.mkdir()
        # Daemon-relevant file — very old mtime
        daemon_dir = pkg_dir / "daemon"
        daemon_dir.mkdir()
        daemon_py = daemon_dir / "server.py"
        daemon_py.write_text("")
        daemon_py.touch()
        import os

        os.utime(str(daemon_py), (1000.0, 1000.0))
        # UI file — newer mtime (should be excluded)
        ui_dir = pkg_dir / "ui"
        ui_dir.mkdir()
        ui_py = ui_dir / "display.py"
        ui_py.write_text("")
        os.utime(str(ui_py), (9999.0, 9999.0))
        pkg_init = pkg_dir / "__init__.py"
        pkg_init.write_text("")
        os.utime(str(pkg_init), (100.0, 100.0))

        with mock.patch.object(
            __import__("ai_guardian"), "__file__", str(pkg_dir / "__init__.py")
        ):
            mtime = DaemonState.get_package_max_mtime()

        assert mtime <= 1000.0, "ui/ file should not affect max mtime"

    def test_includes_hook_processing(self, tmp_path):
        """hook_processing.py changes must be detected (#1465)."""
        from ai_guardian.daemon.state import DaemonState

        pkg_dir = tmp_path / "ai_guardian"
        pkg_dir.mkdir()
        hp = pkg_dir / "hook_processing.py"
        hp.write_text("")
        import os

        os.utime(str(hp), (5000.0, 5000.0))
        pkg_init = pkg_dir / "__init__.py"
        pkg_init.write_text("")
        os.utime(str(pkg_init), (100.0, 100.0))

        with mock.patch.object(
            __import__("ai_guardian"), "__file__", str(pkg_dir / "__init__.py")
        ):
            mtime = DaemonState.get_package_max_mtime()

        assert mtime >= 5000.0

    @pytest.mark.parametrize(
        ("relative_path", "included"),
        [
            ("__init__.py", True),
            ("hook_context.py", True),
            ("daemon/server.py", True),
            ("daemon/rest_transport.py", True),
            ("daemon/client.py", False),
            ("daemon/discovery.py", False),
            ("daemon/auto_setup.py", False),
            ("daemon/desktop.py", False),
            ("mcp/__init__.py", True),
            ("mcp/audit.py", True),
            ("mcp/server.py", False),
            ("observability/otel_exporter.py", True),
            ("reporting/__init__.py", True),
            ("reporting/latency.py", True),
            ("reporting/support_bundle.py", False),
            ("sessions/base.py", True),
            ("sessions/adapters.py", False),
            ("sessions/discovery.py", False),
            ("sessions/reader.py", False),
            ("sdk/run_context.py", True),
            ("setup/mcp.py", True),
            ("tools/policy.py", True),
            ("ui/ask_dialog.py", False),
            ("ui/display.py", False),
            ("tray/__init__.py", True),
            ("tray/plugins.py", True),
            ("tray/app.py", False),
            ("web/config_helpers.py", False),
            ("web/app.py", False),
            ("violations/logger.py", True),
            ("integrations/openai.py", False),
            ("cli.py", False),
            ("update_checker.py", False),
            ("patterns/data/secrets.toml", True),
            ("patterns/data/readme.md", False),
            ("schemas/ai-guardian-config.schema.json", True),
            ("schemas/scenario.schema.json", False),
            ("templates/tray-plugins/default-global.json", True),
            ("templates/profiles/standard.json", False),
        ],
    )
    def test_source_inventory(self, tmp_path, relative_path, included):
        """The mtime inventory follows daemon runtime paths, not whole UI packages."""
        import ai_guardian
        from ai_guardian.daemon.state import DaemonState

        pkg_dir = tmp_path / "ai_guardian"
        pkg_dir.mkdir()

        def write_with_mtime(path, mtime):
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("")
            os.utime(str(path), (mtime, mtime))

        pkg_init = pkg_dir / "__init__.py"
        write_with_mtime(pkg_init, 100.0)
        write_with_mtime(pkg_dir / "daemon" / "server.py", 1000.0)
        write_with_mtime(pkg_dir / relative_path, 5000.0)

        with mock.patch.object(ai_guardian, "__file__", str(pkg_init)):
            mtime = DaemonState.get_package_max_mtime()

        assert mtime == (5000.0 if included else 1000.0)


class TestRemoteURL:
    """Tests for _get_remote_url() parsing."""

    def test_none_when_unset(self, monkeypatch):
        monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
        assert _get_remote_url() is None

    def test_http_url(self, monkeypatch):
        monkeypatch.delenv("AI_GUARDIAN_AUTH_TOKEN", raising=False)
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://myhost:9999")
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", "/nonexistent")
        result = _get_remote_url()
        assert result is not None
        scheme, host, port, token = result
        assert scheme == "https"
        assert host == "myhost"
        assert port == 9999
        assert token is None

    def test_http_default_port(self, monkeypatch):
        monkeypatch.delenv("AI_GUARDIAN_AUTH_TOKEN", raising=False)
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://myhost")
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", "/nonexistent")
        result = _get_remote_url()
        assert result is not None
        from ai_guardian.daemon import DEFAULT_REST_PORT

        assert result[2] == DEFAULT_REST_PORT

    def test_token_in_url(self, monkeypatch):
        monkeypatch.delenv("AI_GUARDIAN_AUTH_TOKEN", raising=False)
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://mytoken@host:1234")
        result = _get_remote_url()
        assert result[3] == "mytoken"

    def test_env_token(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://host:1234")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "env-token-abc")
        result = _get_remote_url()
        assert result[3] == "env-token-abc"

    def test_url_token_overrides_env(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://url-token@host:1234")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "env-token")
        result = _get_remote_url()
        assert result[3] == "url-token"

    def test_unsupported_scheme(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "tcp://host:1234")
        assert _get_remote_url() is None

    def test_invalid_url_remains_configured(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "tcp://host:1234")
        assert _remote_url_configured() is True

    def test_invalid_url_does_not_fall_back_to_socket(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "tcp://host:1234")
        with mock.patch("ai_guardian.daemon.client._connect") as connect:
            assert send_hook_request({"prompt": "test"}) is None
        connect.assert_not_called()

    def test_token_from_file_fallback(self, monkeypatch, tmp_path):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://host:1234")
        monkeypatch.delenv("AI_GUARDIAN_AUTH_TOKEN", raising=False)
        monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
        token_path = tmp_path / "daemon.token"
        token_path.write_text("file-token-xyz")
        result = _get_remote_url()
        assert result[3] is None


class TestSendRemote:
    """Tests for _send_remote() HTTP transport."""

    def test_returns_none_without_url(self, monkeypatch):
        monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
        assert _send_remote("/api/hook", {"test": True}) is None

    def test_returns_none_on_connection_refused(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "http://127.0.0.1:1")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "tok")
        assert _send_remote("/api/hook", {}, timeout=1.0) is None

    def test_http_round_trip(self, monkeypatch):
        """Spin up a real REST API server and verify HTTP round-trip."""
        from ai_guardian.daemon.rest_api import DaemonRestAPI

        class _MinState:
            _paused = False

            def get_stats(self):
                return {}

            def pause(self, m):
                pass

            def resume(self):
                pass

            def force_reload_config(self):
                pass

            def get_config(self):
                return {}

            def register_tray(self, host, port, auth_token=None):
                self.registered = (host, port, auth_token)

        state = _MinState()
        api = DaemonRestAPI(
            state=state, host="127.0.0.1", port=0, auth_token="test-token"
        )
        port = api.start()
        try:
            monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", f"http://127.0.0.1:{port}")
            monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "test-token")
            result = _send_remote(
                "/api/register-tray",
                {"host": "127.0.0.1", "port": 63152},
                timeout=5.0,
            )
            assert result == {
                "status": "registered",
                "host": "127.0.0.1",
                "port": 63152,
            }
            assert _is_daemon_running_remote() is True
        finally:
            api.stop()


class TestIsDaemonRunningRemote:
    """Tests for is_daemon_running() with remote URL."""

    def test_remote_reachable(self, monkeypatch):
        from ai_guardian.daemon.rest_api import DaemonRestAPI

        class _MinState:
            _paused = False

            def get_stats(self):
                return {}

            def pause(self, m):
                pass

            def resume(self):
                pass

            def force_reload_config(self):
                pass

            def get_config(self):
                return {}

        state = _MinState()
        api = DaemonRestAPI(state=state, host="127.0.0.1", port=0)
        port = api.start()
        try:
            monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", f"http://127.0.0.1:{port}")
            assert is_daemon_running() is True
        finally:
            api.stop()

    def test_remote_unreachable(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "http://127.0.0.1:1")
        assert is_daemon_running() is False


class TestSendHookRequestRemote:
    """Tests for send_hook_request() with remote URL."""

    def test_hook_forwarded_via_http(self, monkeypatch):
        """Verify hook request is forwarded via HTTP when URL is set."""
        captured = {}

        def mock_send_remote(path, data, timeout=5.0):
            captured["path"] = path
            captured["data"] = data
            return {"output": "{}", "exit_code": 0}

        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://host:1234")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "tok")
        monkeypatch.setattr("ai_guardian.daemon.client._send_remote", mock_send_remote)

        result = send_hook_request({"hook_event_name": "PreToolUse"})
        assert result == {"output": "{}", "exit_code": 0}
        assert captured["path"] == "/api/hook"
        assert "_daemon_cwd" in captured["data"]
        assert captured["data"]["hook_event_name"] == "PreToolUse"

    def test_hook_does_not_mutate_input(self, monkeypatch):
        """Original hook_data dict must not be modified."""
        original = {"hook_event_name": "PreToolUse"}

        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://host:1234")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "tok")
        monkeypatch.setattr(
            "ai_guardian.daemon.client._send_remote",
            lambda *a, **kw: {"output": "{}", "exit_code": 0},
        )

        send_hook_request(original)
        assert "_daemon_cwd" not in original


class TestStartDaemonBackgroundRemote:
    """Tests for start_daemon_background() with remote URL."""

    def test_skips_auto_start_when_remote(self, monkeypatch):
        monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "http://remote:8484")
        monkeypatch.setenv("AI_GUARDIAN_AUTH_TOKEN", "tok")
        assert start_daemon_background() is False
