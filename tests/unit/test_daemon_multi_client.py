"""Tests for multi-daemon client routing."""

from unittest import mock

import pytest


from ai_guardian.daemon.discovery import DaemonTarget
from ai_guardian.daemon.multi_client import MultiDaemonClient
from ai_guardian.daemon.rest_api import REST_AUTH_HEADER


class TestLocalRouting:
    @mock.patch("ai_guardian.daemon.client.send_status_request")
    def test_status_via_socket(self, mock_status):
        mock_status.return_value = {"request_count": 100}
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.get_status(target)
        assert result == {"request_count": 100}
        mock_status.assert_called_once()

    @mock.patch("subprocess.Popen")
    @mock.patch("shutil.which", return_value="/usr/bin/ai-guardian")
    def test_restart_local(self, mock_which, mock_popen):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.send_restart(target)
        assert result is True
        mock_popen.assert_called_once()

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_console_uses_current_interpreter(self, mock_launch):
        with mock.patch(
            "ai_guardian.daemon.get_executable_command",
            return_value=["/tray/venv/bin/ai-guardian"],
        ):
            MultiDaemonClient._local_console(["ai-guardian", "console"])

        assert mock_launch.call_args[0][0] == ["/tray/venv/bin/ai-guardian", "console"]

    @mock.patch("subprocess.run")
    def test_pip_check_uses_current_interpreter(self, mock_run):
        mock_run.return_value.returncode = 0
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch("sys.executable", "/tray/venv/bin/python"):
            assert MultiDaemonClient().check_pip_available(target)

        assert mock_run.call_args[0][0] == [
            "/tray/venv/bin/python",
            "-m",
            "pip",
            "--version",
        ]

    @mock.patch("subprocess.run")
    def test_pip_upgrade_uses_current_interpreter(self, mock_run):
        mock_run.return_value.returncode = 0
        mock_run.return_value.stdout = "installed"
        mock_run.return_value.stderr = ""
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch("sys.executable", "/tray/venv/bin/python"):
            success, output = MultiDaemonClient().run_pip_upgrade(
                target, version="1.18.0"
            )

        assert success is True
        assert output == "installed"
        assert mock_run.call_args[0][0] == [
            "/tray/venv/bin/python",
            "-m",
            "pip",
            "install",
            "ai-guardian==1.18.0",
        ]


class TestSensitiveViolationProjection:
    def test_local_api_projects_only_safe_locator_fields(self, monkeypatch):
        from unittest.mock import MagicMock, patch

        from ai_guardian.daemon.multi_client import MultiDaemonClient
        from ai_guardian.violations import command_context

        monkeypatch.setattr(
            command_context, "_source_path_is_verified_safe", lambda _value: True
        )

        private_marker = "synthetic-private-rest-value"
        history = MagicMock()
        history.get_recent_violations.return_value = [
            {
                "violation_type": "secret_detected",
                "severity": "high",
                "action_taken": "allow",
                "redaction_status": "redacted",
                "file_path": "/should/not/use/context.csv",
                "blocked": {
                    "file_path": "/repo/source.csv",
                    "line_number": 9,
                    "start_column": 0,
                    "end_line": 9,
                    "end_column": 5,
                    "source_context": "posttooluse",
                    "matched_text": private_marker,
                },
                "suggestion": {"message": private_marker},
                "policy_decision": {"reason": private_marker},
            }
        ]

        with (
            patch(
                "ai_guardian.violations.logger.ViolationLogger", return_value=history
            ),
            patch(
                "ai_guardian.violations.notifications.get_recent_notification_events",
                return_value=[],
            ),
        ):
            response = MultiDaemonClient._local_violations(10, None)

        violation = response["violations"][0]
        assert violation["violation_type"] == "sensitive_finding"
        assert violation["file"] == "/repo/source.csv"
        assert violation["line"] == 9
        assert violation["start_column"] == 1
        assert violation["end_line"] == 9
        assert violation["end_column"] == 6
        assert violation["source_context"] == "Tool output"
        assert violation["action_taken"] == "allow"
        assert violation["redaction_status"] == "redacted"
        assert "tool" not in violation
        assert "session_id" not in violation
        assert "action" not in violation
        assert "suggestion" not in violation
        assert "policy_decision" not in violation
        assert private_marker not in str(violation)


class TestPerformanceRouting:
    def test_local_performance_exposes_paused_state(self):
        from ai_guardian.reporting.latency import LatencyReport

        with mock.patch(
            "ai_guardian.reporting.latency.LatencyComputer.compute",
            return_value=LatencyReport(paused=True),
        ):
            result = MultiDaemonClient._local_performance()

        assert result["paused"] is True


class TestHealthCheckRouting:
    @mock.patch.object(MultiDaemonClient, "_local_health_check")
    @mock.patch.object(MultiDaemonClient, "_rest_request")
    def test_local_health_check_prefers_running_daemon(
        self, mock_rest_request, mock_local_health_check
    ):
        daemon_report = {
            "checks": [
                {
                    "name": "hooks",
                    "integrations": [
                        {
                            "ide": "opencode",
                            "message": "CLI: opencode 2.0.22 (v2)",
                        }
                    ],
                }
            ],
            "version": "1.20.0-dev",
        }
        mock_rest_request.return_value = daemon_report
        target = DaemonTarget(name="local", runtime="local", port=63152)

        result = MultiDaemonClient().get_health_check(target)

        assert result == daemon_report
        mock_rest_request.assert_called_once_with(target, "GET", "/api/health-check")
        mock_local_health_check.assert_not_called()

    def test_local_health_check_preserves_hook_integrations(self):
        from ai_guardian.doctor import CheckResult, CheckStatus, DoctorReport

        report = DoctorReport(
            checks=[
                CheckResult(
                    name="hooks",
                    status=CheckStatus.WARN,
                    message="No IDEs detected",
                    integrations=[
                        {
                            "ide": "claude",
                            "display_name": "Claude Code",
                            "status": "skip",
                            "message": "Not installed",
                            "installed": False,
                        }
                    ],
                )
            ],
            version="1.0.0",
        )

        with mock.patch("ai_guardian.doctor.Doctor") as doctor_cls:
            doctor_cls.return_value.run_all.return_value = report
            result = MultiDaemonClient._local_health_check()

        assert result["checks"][0]["integrations"][0]["display_name"] == "Claude Code"


class TestRestTransportSecurity:
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_rejects_http_for_non_loopback_target(self, mock_urlopen):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="remote", runtime="manual", host="remote.example", port=63152
        )
        assert client._rest_request(target, "GET", "/api/status") is None
        mock_urlopen.assert_not_called()

    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=True)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_allows_http_for_loopback_target(self, mock_urlopen, mock_reachable):
        mock_urlopen.return_value.__enter__.return_value.read.return_value = b"{}"
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="local-http", runtime="manual", host="127.0.0.1", port=63152
        )
        assert client._rest_request(target, "GET", "/api/status") == {}
        assert mock_urlopen.call_args[0][0].full_url.startswith("http://127.0.0.1")

    @mock.patch("ai_guardian.daemon.rest_transport.build_opener")
    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=True)
    def test_openshell_service_bypasses_host_proxy(self, mock_reachable, build_opener):
        response = build_opener.return_value.open.return_value
        response.__enter__.return_value.read.return_value = b"{}"
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="openshell",
            runtime="container",
            url="http://ag--ai-guardian.openshell.localhost:17670",
        )

        assert client._rest_request(target, "GET", "/api/health") == {}
        build_opener.assert_called_once()


class TestLocalPauseResumeRouting:
    """Test local daemon pause/resume via socket (issue #683)."""

    @mock.patch.object(MultiDaemonClient, "_local_socket_send", return_value=True)
    def test_pause_local_sends_socket_message(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.send_pause(target, 5)
        assert result is True
        mock_send.assert_called_once_with(
            {"version": 1, "type": "pause", "data": {"minutes": 5}}
        )

    @mock.patch.object(MultiDaemonClient, "_local_socket_send", return_value=True)
    def test_resume_local_sends_socket_message(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.send_resume(target)
        assert result is True
        mock_send.assert_called_once_with({"version": 1, "type": "resume"})

    @mock.patch.object(MultiDaemonClient, "_local_socket_send", return_value=False)
    def test_pause_local_returns_false_on_failure(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.send_pause(target, 10)
        assert result is False


class TestLocalDirPauseResumeRouting:
    """Test per-directory pause/resume via socket (#997)."""

    @mock.patch(
        "ai_guardian.daemon.client.send_pause_dir",
        return_value={"status": "dir_paused"},
    )
    def test_pause_dir_local_sends_socket_message(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.send_pause_dir(target, "/home/user/project", 5)
        assert result is True
        mock_send.assert_called_once_with("/home/user/project", 5)

    @mock.patch(
        "ai_guardian.daemon.client.send_resume_dir",
        return_value={"status": "dir_resumed"},
    )
    def test_resume_dir_local_sends_socket_message(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.send_resume_dir(target, "/home/user/project")
        assert result is True
        mock_send.assert_called_once_with("/home/user/project")

    def test_pause_dir_remote_uses_rest(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client,
            "_rest_request",
            return_value={"status": "dir_paused"},
        ) as mock_rest:
            result = client.send_pause_dir(target, "/app/project", 30)
            assert result is True
            mock_rest.assert_called_once_with(
                target,
                "POST",
                "/api/pause_dir",
                {"dir": "/app/project", "minutes": 30},
            )

    def test_resume_dir_remote_uses_rest(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client,
            "_rest_request",
            return_value={"status": "dir_resumed"},
        ) as mock_rest:
            result = client.send_resume_dir(target, "/app/project")
            assert result is True
            mock_rest.assert_called_once_with(
                target,
                "POST",
                "/api/resume_dir",
                {"dir": "/app/project"},
            )


class TestSessionPauseRouting:
    """Route stable-session pause controls through local and REST transports."""

    @mock.patch(
        "ai_guardian.daemon.client.send_pause_session",
        return_value={"status": "session_paused"},
    )
    def test_pause_session_local_uses_daemon_client(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")

        assert client.send_pause_session(target, "Adapter:session-1", 15)
        mock_send.assert_called_once_with("Adapter:session-1", 15)

    @mock.patch(
        "ai_guardian.daemon.client.send_resume_session",
        return_value={"status": "session_resumed"},
    )
    def test_resume_session_local_uses_daemon_client(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")

        assert client.send_resume_session(target, "Adapter:session-1")
        mock_send.assert_called_once_with("Adapter:session-1")

    @mock.patch(
        "ai_guardian.daemon.client.send_pause_session",
        return_value={"error": "session is not active"},
    )
    def test_local_session_pause_reports_unknown_identity(self, mock_send):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")

        assert not client.send_pause_session(target, "unknown-session", 0)
        mock_send.assert_called_once()

    def test_pause_session_remote_uses_rest(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="remote",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client, "_rest_request", return_value={"status": "session_paused"}
        ) as mock_rest:
            assert client.send_pause_session(target, "Adapter:session-1", 15)
        mock_rest.assert_called_once_with(
            target,
            "POST",
            "/api/pause_session",
            {"session_key": "Adapter:session-1", "minutes": 15},
        )

    def test_resume_session_remote_uses_rest(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="remote",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client, "_rest_request", return_value={"status": "session_resumed"}
        ) as mock_rest:
            assert client.send_resume_session(target, "Adapter:session-1")
        mock_rest.assert_called_once_with(
            target,
            "POST",
            "/api/resume_session",
            {"session_key": "Adapter:session-1"},
        )


class TestScopedPauseAcknowledgements:
    @pytest.mark.parametrize("runtime", ["local", "manual", "container"])
    @pytest.mark.parametrize("scope", ["dir", "session"])
    @pytest.mark.parametrize("resume", [False, True])
    @pytest.mark.parametrize(
        "response",
        [
            None,
            {},
            [],
            {"error": "unsupported"},
            {"status": "error"},
            {"status": "paused"},
        ],
    )
    def test_only_matching_scope_acknowledgements_count_as_success(
        self, runtime, scope, resume, response
    ):
        client = MultiDaemonClient()
        target = DaemonTarget(name="selected", runtime=runtime)
        verb = "resume" if resume else "pause"
        method = getattr(client, f"send_{verb}_{scope}")
        args = (
            (target, "selected-identity")
            if resume
            else (target, "selected-identity", 5)
        )
        with (
            mock.patch.object(client, "_rest_request", return_value=response),
            mock.patch(
                f"ai_guardian.daemon.client.send_{verb}_{scope}", return_value=response
            ),
            mock.patch.object(
                MultiDaemonClient, "_local_socket_send", return_value=True
            ),
        ):
            assert method(*args) is False

    @pytest.mark.parametrize(
        "status", ["dir_paused", "dir_resumed", "session_paused", "session_resumed"]
    )
    def test_acknowledgement_with_error_is_not_success(self, status):
        assert not MultiDaemonClient._scoped_acknowledged(
            {"status": status, "error": "denied"}, status
        )
        assert MultiDaemonClient._scoped_acknowledged(
            {"status": status, "error": None}, status
        )


class TestContainerRouting:
    def test_status_via_rest(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client, "_rest_request", return_value={"request_count": 50}
        ):
            result = client.get_status(target)
            assert result == {"request_count": 50}

    def test_version_prefers_status_endpoint(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client,
            "_rest_request",
            side_effect=[{"version": "1.20.0"}, {"version": "old"}],
        ) as request:
            assert client.get_version(target) == "1.20.0"
        request.assert_called_once_with(target, "GET", "/api/status")

    def test_version_falls_back_to_stats_for_older_daemon(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client,
            "_rest_request",
            side_effect=[{}, {"version": "1.19.0"}],
        ) as request:
            assert client.get_version(target) == "1.19.0"
        assert [call.args for call in request.call_args_list] == [
            (target, "GET", "/api/status"),
            (target, "GET", "/api/stats"),
        ]

    def test_pause_via_rest(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            host="127.0.0.1",
            port=49200,
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        with mock.patch.object(
            client, "_rest_request", return_value={"status": "paused"}
        ):
            result = client.send_pause(target, 15)
            assert result is True

    @mock.patch("subprocess.run")
    def test_restart_via_podman_exec(self, mock_run):
        mock_run.return_value = mock.MagicMock(returncode=0, stdout="ok", stderr="")
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        result = client.send_restart(target)
        assert result is True
        mock_run.assert_called_once()
        cmd = mock_run.call_args[0][0]
        assert cmd[0] == "podman"
        assert "exec" in cmd
        assert "abc123def456abc123" in cmd

    @mock.patch.object(MultiDaemonClient, "_rest_request")
    def test_support_via_container_rest(self, request):
        from tests.fixtures.support_remote import diagnostics

        request.side_effect = [
            {"job_id": "a" * 32, "status": "preparing"},
            {"job_id": "a" * 32, "status": "ready", "diagnostics": diagnostics()},
        ]
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc789def012abc789",
            container_engine="docker",
        )
        result = client.export_support(target)
        assert result == diagnostics()
        assert all(call.args[0] is target for call in request.call_args_list)
        assert request.call_args_list[0].args[1:3] == ("POST", "/api/support-bundles")

    @mock.patch("subprocess.Popen")
    @mock.patch("platform.system", return_value="Linux")
    @mock.patch("shutil.which", return_value="/usr/bin/gnome-terminal")
    def test_console_via_podman_exec(self, mock_which, mock_platform, mock_popen):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        client.open_console(target)
        mock_popen.assert_called_once()
        cmd = mock_popen.call_args[0][0]
        assert "podman" in cmd
        assert "exec" in cmd
        assert "-it" in cmd


class TestKubernetesRouting:
    @mock.patch("subprocess.run")
    def test_restart_via_kubectl_exec(self, mock_run):
        mock_run.return_value = mock.MagicMock(returncode=0, stdout="ok", stderr="")
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="kubernetes",
            pod_name="guardian-abc",
            namespace="ai-sdlc",
        )
        result = client.send_restart(target)
        assert result is True
        cmd = mock_run.call_args[0][0]
        assert cmd[0] == "kubectl"
        assert "exec" in cmd
        assert "guardian-abc" in cmd
        assert "-n" in cmd
        assert "ai-sdlc" in cmd

    @mock.patch("subprocess.run")
    def test_kubectl_exec_failure(self, mock_run):
        mock_run.return_value = mock.MagicMock(
            returncode=1, stdout="", stderr="connection refused"
        )
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="kubernetes",
            pod_name="guardian-abc",
            namespace="default",
        )
        result = client.send_restart(target)
        assert result is False


class TestRestRequest:
    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=True)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_successful_get(self, mock_urlopen, _mock_tcp):
        response_data = {"request_count": 100}
        mock_resp = mock.MagicMock()
        mock_resp.read.return_value = b'{"request_count": 100}'
        mock_resp.__enter__ = mock.MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = mock.MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        target = DaemonTarget(
            name="test", runtime="container", host="127.0.0.1", port=49200
        )
        result = MultiDaemonClient._rest_request(target, "GET", "/api/stats")
        assert result == response_data

    def test_no_port_returns_none(self):
        target = DaemonTarget(name="test", runtime="container", port=0)
        result = MultiDaemonClient._rest_request(target, "GET", "/api/stats")
        assert result is None

    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=True)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_auth_token_in_url_target(self, mock_urlopen, _mock_tcp):
        mock_resp = mock.MagicMock()
        mock_resp.read.return_value = b"{}"
        mock_resp.__enter__ = mock.MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = mock.MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        target = DaemonTarget(
            name="test",
            runtime="manual",
            url="https://guardian.co:63152",
            auth_token="my-token",
        )
        MultiDaemonClient._rest_request(target, "GET", "/api/health")
        req = mock_urlopen.call_args[0][0]
        assert req.get_header("Authorization") == "Bearer my-token"
        headers = {key.lower(): value for key, value in req.header_items()}
        assert headers[REST_AUTH_HEADER.lower()] == "my-token"


class TestManualRouting:
    def test_restart_manual_returns_false(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="test", runtime="manual")
        assert client.send_restart(target) is False


class TestTcpReachable:
    """Tests for TCP reachability check (issue #711)."""

    @pytest.mark.parametrize(
        ("host", "family_name", "sockaddr"),
        [
            ("127.0.0.1", "AF_INET", ("127.0.0.1", 63152)),
            ("::1", "AF_INET6", ("::1", 63152, 0, 0)),
            ("daemon.example", "AF_INET6", ("2001:db8::1", 63152, 0, 0)),
        ],
        ids=["ipv4-literal", "ipv6-literal", "ipv6-resolved"],
    )
    def test_reachable_addresses_return_true(self, host, family_name, sockaddr):
        import socket

        family = getattr(socket, family_name)
        address = (
            family,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            sockaddr,
        )
        with mock.patch("socket.getaddrinfo", return_value=[address]) as getaddrinfo:
            with mock.patch("socket.socket") as mock_socket_cls:
                mock_sock = mock_socket_cls.return_value.__enter__.return_value
                assert MultiDaemonClient._tcp_reachable(host, 63152) is True

        getaddrinfo.assert_called_once_with(
            host, 63152, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM
        )
        mock_socket_cls.assert_called_once_with(
            family, socket.SOCK_STREAM, socket.IPPROTO_TCP
        )
        mock_sock.settimeout.assert_called_once_with(2.0)
        mock_sock.connect.assert_called_once_with(sockaddr)
        mock_socket_cls.return_value.__exit__.assert_called_once()

    def test_tries_remaining_resolved_addresses_after_connect_failure(self):
        import socket

        addresses = [
            (
                socket.AF_INET6,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("2001:db8::1", 63152, 0, 0),
            ),
            (
                socket.AF_INET,
                socket.SOCK_STREAM,
                socket.IPPROTO_TCP,
                "",
                ("192.0.2.1", 63152),
            ),
        ]
        ipv6_socket = mock.MagicMock()
        ipv4_socket = mock.MagicMock()
        ipv6_socket.__enter__.return_value.connect.side_effect = OSError(
            "Network unreachable"
        )

        with mock.patch("socket.getaddrinfo", return_value=addresses):
            with mock.patch(
                "socket.socket", side_effect=[ipv6_socket, ipv4_socket]
            ) as mock_socket_cls:
                assert MultiDaemonClient._tcp_reachable("daemon.example", 63152)

        assert mock_socket_cls.call_args_list == [
            mock.call(socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP),
            mock.call(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP),
        ]
        ipv6_socket.__enter__.return_value.connect.assert_called_once_with(
            ("2001:db8::1", 63152, 0, 0)
        )
        ipv6_socket.__exit__.assert_called_once()
        ipv4_socket.__enter__.return_value.connect.assert_called_once_with(
            ("192.0.2.1", 63152)
        )
        ipv4_socket.__exit__.assert_called_once()

    def test_unreachable_host_returns_false(self):
        import socket

        address = (
            socket.AF_INET,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("10.0.0.99", 63152),
        )
        with mock.patch("socket.socket") as mock_socket_cls:
            mock_sock = mock_socket_cls.return_value.__enter__.return_value
            mock_sock.connect.side_effect = OSError("Network unreachable")
            with mock.patch("socket.getaddrinfo", return_value=[address]):
                assert MultiDaemonClient._tcp_reachable("10.0.0.99", 63152) is False

    def test_timeout_returns_false(self):
        import socket

        address = (
            socket.AF_INET6,
            socket.SOCK_STREAM,
            socket.IPPROTO_TCP,
            "",
            ("2001:db8::1", 63152, 0, 0),
        )
        with mock.patch("socket.socket") as mock_socket_cls:
            mock_sock = mock_socket_cls.return_value.__enter__.return_value
            mock_sock.connect.side_effect = socket.timeout("timed out")
            with mock.patch("socket.getaddrinfo", return_value=[address]):
                assert MultiDaemonClient._tcp_reachable("2001:db8::1", 63152) is False


class TestRestRequestReachabilityCheck:
    """Tests for REST request socket pre-check (issue #711)."""

    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=False)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_skips_request_on_unreachable_host(self, mock_urlopen, mock_reachable):
        target = DaemonTarget(
            name="remote",
            runtime="manual",
            host="10.0.0.99",
            port=63152,
        )
        result = MultiDaemonClient._rest_request(target, "GET", "/api/status")
        assert result is None
        mock_urlopen.assert_not_called()

    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=True)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_proceeds_on_reachable_host(self, mock_urlopen, mock_reachable):
        mock_resp = mock.MagicMock()
        mock_resp.read.return_value = b'{"status": "running"}'
        mock_resp.__enter__ = mock.MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = mock.MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp

        target = DaemonTarget(
            name="remote",
            runtime="manual",
            host="10.0.0.99",
            port=63152,
            url="https://10.0.0.99:63152",
        )
        result = MultiDaemonClient._rest_request(target, "GET", "/api/status")
        assert result == {"status": "running"}
        mock_urlopen.assert_called_once()

    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=False)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_skips_request_on_unreachable_ipv6_host(self, mock_urlopen, mock_reachable):
        target = DaemonTarget(
            name="local-ipv6",
            runtime="manual",
            host="::1",
            port=63152,
            url="http://[::1]:63152",
        )

        result = MultiDaemonClient._rest_request(target, "GET", "/api/status")

        assert result is None
        mock_reachable.assert_called_once_with("::1", 63152)
        mock_urlopen.assert_not_called()

    @mock.patch.object(MultiDaemonClient, "_tcp_reachable", return_value=True)
    @mock.patch("ai_guardian.daemon.multi_client.open_daemon_request")
    def test_proceeds_to_verified_transport_on_reachable_ipv6_host(
        self, mock_urlopen, mock_reachable
    ):
        mock_resp = mock.MagicMock()
        mock_resp.read.return_value = b'{"status": "running"}'
        mock_resp.__enter__ = mock.MagicMock(return_value=mock_resp)
        mock_resp.__exit__ = mock.MagicMock(return_value=False)
        mock_urlopen.return_value = mock_resp
        target = DaemonTarget(
            name="remote-ipv6",
            runtime="manual",
            host="2001:db8::1",
            port=63152,
            url="https://[2001:db8::1]:63152",
        )

        result = MultiDaemonClient._rest_request(target, "GET", "/api/status")

        assert result == {"status": "running"}
        mock_reachable.assert_called_once_with("2001:db8::1", 63152)
        mock_urlopen.assert_called_once()
        assert mock_urlopen.call_args.args[0].full_url == (
            "https://[2001:db8::1]:63152/api/status"
        )


class TestOpenShellRouting:
    """Tests for open_shell() routing per runtime (issue #706)."""

    @mock.patch.object(MultiDaemonClient, "_local_shell")
    def test_local_routes_to_local_shell(self, mock_shell):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        client.open_shell(target)
        mock_shell.assert_called_once()

    @mock.patch.object(MultiDaemonClient, "_container_shell")
    def test_container_routes_to_container_shell(self, mock_shell):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        client.open_shell(target)
        mock_shell.assert_called_once_with(target)

    @mock.patch.object(MultiDaemonClient, "_kubectl_shell")
    def test_kubernetes_routes_to_kubectl_shell(self, mock_shell):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="kubernetes",
            pod_name="guardian-abc",
            namespace="ai-sdlc",
        )
        client.open_shell(target)
        mock_shell.assert_called_once_with(target)

    def test_manual_runtime_is_noop(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="test", runtime="manual")
        client.open_shell(target)

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_local_shell_uses_shell_env(self, mock_launch):
        with mock.patch.dict("os.environ", {"SHELL": "/bin/zsh"}):
            MultiDaemonClient._local_shell()
        mock_launch.assert_called_once_with(
            ["/bin/zsh"],
            keep_open=True,
            cwd=None,
        )

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_local_shell_defaults_to_sh(self, mock_launch):
        with mock.patch.dict("os.environ", {}, clear=True):
            MultiDaemonClient._local_shell()
        mock_launch.assert_called_once_with(
            ["/bin/sh"],
            keep_open=True,
            cwd=None,
        )

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_container_shell_builds_exec_command(self, mock_launch):
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        MultiDaemonClient._container_shell(target)
        mock_launch.assert_called_once()
        cmd = mock_launch.call_args[0][0]
        assert cmd == ["podman", "exec", "-it", "abc123def456abc123", "/bin/sh"]

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_container_shell_uses_docker_engine(self, mock_launch):
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="docker",
        )
        MultiDaemonClient._container_shell(target)
        cmd = mock_launch.call_args[0][0]
        assert cmd[0] == "docker"

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_kubectl_shell_builds_exec_command(self, mock_launch):
        target = DaemonTarget(
            name="test",
            runtime="kubernetes",
            pod_name="guardian-abc",
            namespace="ai-sdlc",
        )
        MultiDaemonClient._kubectl_shell(target)
        mock_launch.assert_called_once()
        cmd = mock_launch.call_args[0][0]
        assert cmd == [
            "kubectl",
            "exec",
            "-it",
            "guardian-abc",
            "-n",
            "ai-sdlc",
            "--",
            "/bin/sh",
        ]

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_kubectl_shell_defaults_namespace(self, mock_launch):
        target = DaemonTarget(
            name="test", runtime="kubernetes", pod_name="guardian-abc", namespace=None
        )
        MultiDaemonClient._kubectl_shell(target)
        cmd = mock_launch.call_args[0][0]
        assert "-n" in cmd
        assert cmd[cmd.index("-n") + 1] == "default"

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_local_shell_passes_working_dir_as_cwd(self, mock_launch):
        with mock.patch.dict("os.environ", {"SHELL": "/bin/bash"}):
            MultiDaemonClient._local_shell(cwd="/home/user/project")
        mock_launch.assert_called_once_with(
            ["/bin/bash"],
            keep_open=True,
            cwd="/home/user/project",
        )

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_open_shell_local_passes_working_dir(self, mock_launch):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="local",
            runtime="local",
            working_dir="/home/user/dev",
        )
        with mock.patch.dict("os.environ", {"SHELL": "/bin/zsh"}):
            client.open_shell(target)
        mock_launch.assert_called_once_with(
            ["/bin/zsh"],
            keep_open=True,
            cwd="/home/user/dev",
        )


class TestOpenDoctorRouting:
    """Tests for open_doctor() routing per runtime (issue #746)."""

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_local_routes_to_local_doctor(self, mock_launch):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        client.open_doctor(target)
        mock_launch.assert_called_once()
        cmd = mock_launch.call_args[0][0]
        assert "doctor" in cmd
        assert mock_launch.call_args[1].get("keep_open") is True

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_container_routes_to_container_exec(self, mock_launch):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="podman",
        )
        client.open_doctor(target)
        mock_launch.assert_called_once()
        cmd = mock_launch.call_args[0][0]
        assert cmd[0] == "podman"
        assert "exec" in cmd
        assert "-it" in cmd
        assert "abc123def456abc123" in cmd
        assert "doctor" in cmd
        assert mock_launch.call_args[1].get("keep_open") is True

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_container_uses_docker_engine(self, mock_launch):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="container",
            container_id="abc123def456abc123",
            container_engine="docker",
        )
        client.open_doctor(target)
        cmd = mock_launch.call_args[0][0]
        assert cmd[0] == "docker"

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_kubernetes_routes_to_kubectl_exec(self, mock_launch):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test",
            runtime="kubernetes",
            pod_name="guardian-abc",
            namespace="ai-sdlc",
        )
        client.open_doctor(target)
        mock_launch.assert_called_once()
        cmd = mock_launch.call_args[0][0]
        assert cmd[0] == "kubectl"
        assert "exec" in cmd
        assert "-it" in cmd
        assert "guardian-abc" in cmd
        assert "-n" in cmd
        assert "ai-sdlc" in cmd
        assert "doctor" in cmd
        assert mock_launch.call_args[1].get("keep_open") is True

    @mock.patch("ai_guardian.daemon.multi_client._launch_in_terminal")
    def test_kubernetes_defaults_namespace(self, mock_launch):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="test", runtime="kubernetes", pod_name="guardian-abc", namespace=None
        )
        client.open_doctor(target)
        cmd = mock_launch.call_args[0][0]
        assert cmd[cmd.index("-n") + 1] == "default"

    def test_manual_runtime_is_noop(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="test", runtime="manual")
        client.open_doctor(target)


class TestGetPlugins:
    """Tests for get_plugins() routing (issue #590)."""

    @mock.patch.object(MultiDaemonClient, "_local_plugins")
    def test_local_target_calls_local_plugins(self, mock_local):
        mock_local.return_value = {"plugins": [{"name": "Test", "items": []}]}
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.get_plugins(target)
        assert result == {"plugins": [{"name": "Test", "items": []}]}
        mock_local.assert_called_once()

    @mock.patch.object(MultiDaemonClient, "_rest_request")
    def test_container_target_uses_rest(self, mock_rest):
        mock_rest.return_value = {"plugins": []}
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="sandbox",
            runtime="container",
            container_engine="podman",
            container_id="abc123def456",
            host="127.0.0.1",
            port=63152,
        )
        result = client.get_plugins(target)
        mock_rest.assert_called_once_with(target, "GET", "/api/tray-plugins")
        assert result == {"plugins": []}

    @mock.patch.object(MultiDaemonClient, "_rest_request")
    def test_manual_target_uses_rest(self, mock_rest):
        mock_rest.return_value = {"plugins": [{"name": "P", "items": []}]}
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="remote",
            runtime="manual",
            host="10.0.0.1",
            port=63152,
        )
        result = client.get_plugins(target)
        mock_rest.assert_called_once_with(target, "GET", "/api/tray-plugins")

    @mock.patch.object(MultiDaemonClient, "_rest_request", return_value=None)
    def test_returns_none_on_network_failure(self, mock_rest):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="remote", runtime="manual", host="10.0.0.1", port=63152
        )
        result = client.get_plugins(target)
        assert result is None


class TestGetAbout:
    """Tests for get_about() routing (issue #766)."""

    @mock.patch.object(MultiDaemonClient, "_rest_request")
    def test_remote_about_preserves_optional_development_fields(self, mock_rest):
        info = {
            "version": "1.24.0-dev",
            "source_owner": "example-org",
            "source_branch": "feature/build-info",
            "source_commit": "0123456789ab",
            "wheel_filename": "ai_guardian-1.24.0.dev0-py3-none-any.whl",
        }
        mock_rest.return_value = info
        target = DaemonTarget(
            name="example-daemon", runtime="manual", host="127.0.0.1", port=63152
        )
        assert MultiDaemonClient().get_about(target) == info
        mock_rest.assert_called_once_with(target, "GET", "/api/about")

    @mock.patch.object(MultiDaemonClient, "_local_about")
    def test_local_target_calls_local_about(self, mock_local):
        mock_local.return_value = {"version": "1.9.0", "python": "3.12.11"}
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        result = client.get_about(target)
        assert result["version"] == "1.9.0"
        mock_local.assert_called_once()

    @mock.patch.object(MultiDaemonClient, "_rest_request")
    def test_container_target_uses_rest(self, mock_rest):
        mock_rest.return_value = {"version": "1.8.0"}
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="sandbox",
            runtime="container",
            container_engine="podman",
            container_id="abc123def456",
            host="127.0.0.1",
            port=63152,
        )
        result = client.get_about(target)
        mock_rest.assert_called_once_with(target, "GET", "/api/about")

    def test_local_about_returns_dict(self):
        result = MultiDaemonClient._local_about()
        assert isinstance(result, dict)
        assert "version" in result
        assert "python" in result
        assert result["author"] == "Dominique Vernier"
        assert result["author_url"] == "https://github.com/itdove"


class TestLaunchInTerminalErrorHandling:
    """Tests for terminal launch error handling (issue #754)."""

    @mock.patch("platform.system", return_value="Linux")
    @mock.patch("shutil.which", return_value=None)
    def test_logs_warning_when_no_terminal_found(self, _mock_which, _mock_sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        with mock.patch("ai_guardian.daemon.multi_client.logger") as mock_logger:
            result = _launch_in_terminal(["echo", "hello"])
            assert result is False
            mock_logger.warning.assert_called_once()
            assert "No supported terminal" in mock_logger.warning.call_args[0][0]

    @mock.patch("platform.system", return_value="Linux")
    @mock.patch("shutil.which", return_value="/usr/bin/gnome-terminal")
    @mock.patch("subprocess.Popen", side_effect=OSError("Permission denied"))
    def test_logs_warning_on_popen_failure(self, _popen, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        with mock.patch("ai_guardian.daemon.multi_client.logger") as mock_logger:
            result = _launch_in_terminal(["echo", "hello"])
            assert result is False
            mock_logger.warning.assert_called_once()
            assert "Failed to launch" in mock_logger.warning.call_args[0][0]

    @mock.patch("platform.system", return_value="Linux")
    @mock.patch(
        "shutil.which",
        side_effect=lambda x: "/usr/bin/konsole" if x == "konsole" else None,
    )
    @mock.patch("subprocess.Popen")
    def test_returns_true_on_success(self, _popen, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"])
        assert result is True

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    def test_macos_returns_true(self, _popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"])
        assert result is True

    @mock.patch("platform.system", return_value="Windows")
    @mock.patch("subprocess.Popen")
    def test_windows_returns_true(self, _popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"])
        assert result is True


class TestLaunchInTerminalConfiguredApp:
    """Tests for configurable terminal_app (issue #1730)."""

    # -- macOS: iTerm2 --

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    def test_macos_iterm_uses_iterm_applescript(self, mock_popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="iTerm")
        assert result is True
        script = mock_popen.call_args[0][0][2]
        assert 'tell application "iTerm"' in script
        assert "write text" in script
        assert "do script" not in script

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    def test_macos_iterm2_name_variant(self, mock_popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="iTerm2")
        assert result is True
        script = mock_popen.call_args[0][0][2]
        assert 'tell application "iTerm"' in script

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    def test_macos_iterm_dot_app_stripped(self, mock_popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="iTerm.app")
        assert result is True
        script = mock_popen.call_args[0][0][2]
        assert 'tell application "iTerm"' in script

    # -- macOS: CLI terminals --

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch(
        "ai_guardian.daemon.multi_client.shutil.which",
        side_effect=lambda x: f"/opt/{x}" if x == "alacritty" else None,
    )
    @mock.patch("subprocess.Popen")
    def test_macos_alacritty_launches_cli(self, mock_popen, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="Alacritty")
        assert result is True
        args = mock_popen.call_args[0][0]
        assert args[0] == "alacritty"
        assert "-e" in args

    # -- macOS: defaults --

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    def test_macos_defaults_to_terminal_when_no_app(self, mock_popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="")
        assert result is True
        script = mock_popen.call_args[0][0][2]
        assert 'tell application "Terminal"' in script

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    def test_macos_warp_uses_do_script(self, mock_popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="Warp")
        assert result is True
        script = mock_popen.call_args[0][0][2]
        assert 'tell application "Warp"' in script
        assert "do script" in script

    # -- Linux --

    @mock.patch("platform.system", return_value="Linux")
    @mock.patch(
        "shutil.which",
        side_effect=lambda x: "/usr/bin/alacritty" if x == "alacritty" else None,
    )
    @mock.patch("subprocess.Popen")
    def test_linux_uses_configured_app(self, mock_popen, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="alacritty")
        assert result is True
        args = mock_popen.call_args[0][0]
        assert args[0] == "alacritty"
        assert "-e" in args

    @mock.patch("platform.system", return_value="Linux")
    @mock.patch("shutil.which", return_value=None)
    def test_linux_falls_back_when_configured_not_found(self, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        with mock.patch("ai_guardian.daemon.multi_client.logger") as mock_logger:
            result = _launch_in_terminal(["echo", "hello"], terminal_app="nonexistent")
            assert result is False
            warn_calls = mock_logger.warning.call_args_list
            assert any("nonexistent" in str(c) for c in warn_calls)

    # -- Windows --

    @mock.patch("platform.system", return_value="Windows")
    @mock.patch(
        "shutil.which",
        side_effect=lambda x: "C:\\wt.exe" if x == "wt" else None,
    )
    @mock.patch("subprocess.Popen")
    def test_windows_uses_configured_app(self, mock_popen, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="wt")
        assert result is True
        args = mock_popen.call_args[0][0]
        assert args[0] == "wt"

    @mock.patch("platform.system", return_value="Windows")
    @mock.patch("shutil.which", return_value=None)
    @mock.patch("subprocess.Popen")
    def test_windows_falls_back_to_cmd_when_not_found(self, mock_popen, _which, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"], terminal_app="nonexistent")
        assert result is True
        args = mock_popen.call_args[0][0]
        assert args[0] == "cmd"

    # -- Config reading --

    @mock.patch("platform.system", return_value="Darwin")
    @mock.patch("subprocess.Popen")
    @mock.patch(
        "ai_guardian.daemon.multi_client._get_configured_terminal",
        return_value="Warp",
    )
    def test_reads_config_when_no_terminal_app_arg(self, _cfg, mock_popen, _sys):
        from ai_guardian.daemon.multi_client import _launch_in_terminal

        result = _launch_in_terminal(["echo", "hello"])
        assert result is True
        script = mock_popen.call_args[0][0][2]
        assert 'tell application "Warp"' in script


class TestUpgradeTransport:
    """Tests for pip upgrade transport methods."""

    def test_check_pip_available_local(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(returncode=0)
            assert client.check_pip_available(target) is True

    def test_check_pip_unavailable_local(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(returncode=1)
            assert client.check_pip_available(target) is False

    def test_check_pip_available_container(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="c1",
            runtime="container",
            status="running",
            container_id="abc123def456",
            container_engine="podman",
        )
        with mock.patch.object(
            MultiDaemonClient, "_container_exec", return_value="pip 24.0"
        ):
            assert client.check_pip_available(target) is True

    def test_check_pip_unavailable_container(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="c1",
            runtime="container",
            status="running",
            container_id="abc123def456",
            container_engine="podman",
        )
        with mock.patch.object(MultiDaemonClient, "_container_exec", return_value=None):
            assert client.check_pip_available(target) is False

    def test_check_pip_available_kubernetes(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="k1",
            runtime="kubernetes",
            status="running",
            pod_name="guardian-pod",
            namespace="default",
        )
        with mock.patch.object(
            MultiDaemonClient, "_kubectl_exec", return_value="pip 24.0"
        ):
            assert client.check_pip_available(target) is True

    def test_check_pypi_version_success(self):
        import json

        fake_resp = mock.MagicMock()
        fake_resp.read.return_value = json.dumps(
            {"info": {"version": "2.0.0"}}
        ).encode()
        fake_resp.__enter__ = mock.MagicMock(return_value=fake_resp)
        fake_resp.__exit__ = mock.MagicMock(return_value=False)
        with mock.patch(
            "ai_guardian.daemon.multi_client.urlopen", return_value=fake_resp
        ):
            result = MultiDaemonClient.check_pypi_version()
            assert result == "2.0.0"

    def test_check_pypi_version_network_error(self):
        from urllib.error import URLError

        with mock.patch(
            "ai_guardian.daemon.multi_client.urlopen",
            side_effect=URLError("no network"),
        ):
            result = MultiDaemonClient.check_pypi_version()
            assert result is None

    def test_run_pip_upgrade_local_success(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(
                returncode=0,
                stdout="Successfully installed",
                stderr="",
            )
            success, output = client.run_pip_upgrade(target)
            assert success is True
            assert "Successfully installed" in output
            args = mock_run.call_args
            assert args[1]["timeout"] == 120

    def test_run_pip_upgrade_local_failure(self):
        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(
                returncode=1,
                stdout="",
                stderr="Permission denied",
            )
            success, output = client.run_pip_upgrade(target)
            assert success is False

    def test_run_pip_upgrade_container(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="c1",
            runtime="container",
            status="running",
            container_id="abc123def456",
            container_engine="podman",
        )
        with mock.patch.object(
            MultiDaemonClient,
            "_container_exec",
            return_value="Successfully installed",
        ) as mock_exec:
            success, output = client.run_pip_upgrade(target)
            assert success is True
            mock_exec.assert_called_once_with(
                target,
                ["pip", "install", "--upgrade", "ai-guardian"],
                timeout=120,
            )

    def test_run_pip_upgrade_kubernetes(self):
        client = MultiDaemonClient()
        target = DaemonTarget(
            name="k1",
            runtime="kubernetes",
            status="running",
            pod_name="guardian-pod",
            namespace="default",
        )
        with mock.patch.object(
            MultiDaemonClient,
            "_kubectl_exec",
            return_value="Successfully installed",
        ) as mock_exec:
            success, output = client.run_pip_upgrade(target)
            assert success is True
            mock_exec.assert_called_once_with(
                target,
                ["pip", "install", "--upgrade", "ai-guardian"],
                timeout=120,
            )

    def test_run_pip_upgrade_timeout(self):
        import subprocess

        client = MultiDaemonClient()
        target = DaemonTarget(name="local", runtime="local")
        with mock.patch(
            "subprocess.run", side_effect=subprocess.TimeoutExpired("pip", 120)
        ):
            success, output = client.run_pip_upgrade(target)
            assert success is False
            assert "timed out" in output.lower()

    def test_container_exec_custom_timeout(self):
        target = DaemonTarget(
            name="c1",
            runtime="container",
            status="running",
            container_id="abc123def456",
            container_engine="podman",
        )
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(
                returncode=0,
                stdout="ok",
            )
            MultiDaemonClient._container_exec(target, ["echo"], timeout=120)
            assert mock_run.call_args[1]["timeout"] == 120

    def test_kubectl_exec_custom_timeout(self):
        target = DaemonTarget(
            name="k1",
            runtime="kubernetes",
            status="running",
            pod_name="guardian-pod",
            namespace="default",
        )
        with mock.patch("subprocess.run") as mock_run:
            mock_run.return_value = mock.MagicMock(
                returncode=0,
                stdout="ok",
            )
            MultiDaemonClient._kubectl_exec(target, ["echo"], timeout=120)
            assert mock_run.call_args[1]["timeout"] == 120
