"""Transport and verdict conformance for the shared middleware client."""

import io
import json
import logging
from pathlib import Path
import socket
import struct
import sys
import threading
import time
from unittest.mock import MagicMock

import pytest

from ai_guardian.middleware import client as module
from ai_guardian.middleware.client import DaemonClient, MiddlewareError, Verdict


@pytest.fixture(autouse=True)
def isolated_environment(monkeypatch, tmp_path):
    for key in tuple(module.os.environ):
        if key.startswith("AI_GUARDIAN_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_DIR", str(tmp_path))
    monkeypatch.setenv("XDG_STATE_HOME", str(tmp_path / "state"))


def test_environment_defaults_and_operator_project(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_GUARDIAN_PROJECT_DIR", "/untrusted-other-project")
    client = DaemonClient.from_environment()
    assert client.fail_closed
    assert client.max_payload == 262144
    assert client.timeout == 10
    assert client._project_dir == ""
    assert client._socket == str(tmp_path / "state" / "ai-guardian" / "daemon.sock")
    monkeypatch.setenv("AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR", "operator-project")
    monkeypatch.setenv("AI_GUARDIAN_MIDDLEWARE_MAX_PAYLOAD_BYTES", "42")
    monkeypatch.setenv("AI_GUARDIAN_MIDDLEWARE_TIMEOUT_SECONDS", "2.5")
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_SOCKET", "operator.sock")
    client = DaemonClient.from_environment()
    assert client._project_dir == str(Path.cwd() / "operator-project")
    assert client._socket == "operator.sock"
    assert client.max_payload == 42
    assert client.timeout == 2.5


@pytest.mark.parametrize("policy", ["allow", "block"])
@pytest.mark.parametrize("mode", ["", "fail_open", "fail_closed"])
def test_global_failure_policy_and_override(monkeypatch, policy, mode):
    monkeypatch.setenv(
        "AI_GUARDIAN_CONFIG_INLINE", json.dumps({"on_scan_error": policy})
    )
    monkeypatch.setenv("AI_GUARDIAN_LITELLM_FAILURE_MODE", mode)
    monkeypatch.setenv("AI_GUARDIAN_BIFROST_FAILURE_MODE", "fail_open")
    assert DaemonClient.from_environment().fail_closed == (
        mode == "fail_closed" if mode else policy == "block"
    )


def test_failure_policy_precedence(monkeypatch, tmp_path):
    (tmp_path / "ai-guardian.json").write_text('{"on_scan_error":"allow"}')
    assert not DaemonClient.from_environment().fail_closed
    overlay = tmp_path / "overlay.json"
    overlay.write_text('{"on_scan_error":"block"}')
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_OVERLAY", str(overlay))
    assert DaemonClient.from_environment().fail_closed
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_INLINE", '{"on_scan_error":"allow"}')
    assert not DaemonClient.from_environment().fail_closed
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_INLINE", "not json")
    assert DaemonClient.from_environment().fail_closed
    overlay.write_text('{"on_scan_error":"unknown"}')
    assert not DaemonClient.from_environment().fail_closed
    (tmp_path / "ai-guardian").mkdir()
    (tmp_path / "ai-guardian" / "ai-guardian.json").write_text("invalid")
    assert DaemonClient.from_environment().fail_closed


@pytest.mark.parametrize(
    "key,value",
    [
        ("AI_GUARDIAN_MIDDLEWARE_MAX_PAYLOAD_BYTES", "0"),
        ("AI_GUARDIAN_MIDDLEWARE_MAX_PAYLOAD_BYTES", "12junk"),
        ("AI_GUARDIAN_MIDDLEWARE_TIMEOUT_SECONDS", "nan"),
        ("AI_GUARDIAN_MIDDLEWARE_TIMEOUT_SECONDS", "inf"),
        ("AI_GUARDIAN_MIDDLEWARE_TIMEOUT_SECONDS", "-1"),
        ("AI_GUARDIAN_LITELLM_FAILURE_MODE", "allow"),
        ("AI_GUARDIAN_DAEMON_URL", "http://daemon.example"),
        ("AI_GUARDIAN_DAEMON_URL", "https://user:secret@daemon.example"),
        ("AI_GUARDIAN_DAEMON_URL", "https://daemon.example?credential=secret"),
        ("AI_GUARDIAN_DAEMON_URL", "https://daemon.example#secret"),
        ("AI_GUARDIAN_DAEMON_URL", "https://daemon.example:invalid"),
    ],
)
def test_invalid_configuration_safe(monkeypatch, key, value):
    monkeypatch.setenv(key, value)
    with pytest.raises(MiddlewareError) as caught:
        DaemonClient.from_environment()
    assert caught.value.code == "ai_guardian_configuration_error"
    assert caught.value.structural
    assert str(caught.value) == "ai_guardian_configuration_error"


def test_token_sources_and_no_credentials_in_repr(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://daemon.example/")
    monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path))
    (tmp_path / "daemon.token").write_text(" file-token \n")
    client = DaemonClient.from_environment()
    assert client._token == "file-token"
    assert client._url == "https://daemon.example"
    explicit = tmp_path / "explicit.token"
    explicit.write_text("explicit-token")
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_TOKEN_FILE", str(explicit))
    assert DaemonClient.from_environment()._token == "explicit-token"
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_TOKEN", "env-token")
    client = DaemonClient.from_environment()
    assert client._token == "env-token"
    assert "env-token" not in repr(client)


@pytest.mark.parametrize("token", ["", "\n", "header\r\ninjection", "x" * 65537])
def test_bad_token_files(monkeypatch, tmp_path, token):
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://daemon.example")
    path = tmp_path / "token"
    path.write_text(token)
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_TOKEN_FILE", str(path))
    with pytest.raises(MiddlewareError, match="ai_guardian_configuration_error"):
        DaemonClient.from_environment()


@pytest.fixture
def https(monkeypatch):
    connection = MagicMock()
    response = connection.getresponse.return_value
    response.status = 200
    response.read1.side_effect = [b'{"clean":true,"blocked":false}', b""] * 2
    response.isclosed.return_value = False
    factory = MagicMock(return_value=connection)
    context = MagicMock()
    monkeypatch.setattr(module.http.client, "HTTPSConnection", factory)
    monkeypatch.setattr(module.ssl, "create_default_context", context)
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_URL", "https://daemon.example:9443/base")
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_TOKEN", "synthetic-token")
    monkeypatch.setenv("AI_GUARDIAN_DAEMON_CA_FILE", "/operator/ca.pem")
    return connection, factory, context


def test_https_contract_tls_and_per_call_correlation(https, monkeypatch, tmp_path):
    connection, factory, context = https
    project_dir = tmp_path / "operator-project"
    monkeypatch.setenv("AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR", str(project_dir))
    client = DaemonClient.from_environment()
    assert client.check("safe content").clean
    first = json.loads(connection.request.call_args.kwargs["body"])
    assert first == {
        "content": "safe content",
        "checks": list(module.DEFAULT_CHECKS),
        "action": "block",
        "project_dir": str(project_dir.resolve()),
        "correlation_id": first["correlation_id"],
    }
    assert len(first["correlation_id"]) == 32
    int(first["correlation_id"], 16)
    client.check("safe content", checks=("pii",))
    second = json.loads(connection.request.call_args.kwargs["body"])
    assert first["correlation_id"] != second["correlation_id"]
    assert second["checks"] == ["pii"]
    assert connection.request.call_args.args == ("POST", "/base/api/check")
    assert connection.request.call_args.kwargs["headers"] == {
        "Authorization": "Bearer synthetic-token",
        "Content-Type": "application/json",
    }
    context.assert_called_with(cafile="/operator/ca.pem")
    factory.assert_called_with(
        "daemon.example", 9443, timeout=10.0, context=context.return_value
    )
    assert all(
        0 < call.args[0] <= 65536
        for call in connection.getresponse.return_value.read1.call_args_list
    )
    assert connection.connect.call_count == 2
    assert connection.close.call_count == 2


@pytest.mark.parametrize("status", [301, 302, 307, 308, 401, 500])
def test_https_rejects_redirects_and_errors(https, status):
    connection, factory, _ = https
    connection.getresponse.return_value.status = status
    with pytest.raises(MiddlewareError, match="ai_guardian_unavailable"):
        DaemonClient.from_environment().check("safe")
    assert factory.call_count == 1
    connection.getresponse.return_value.read1.assert_not_called()
    connection.close.assert_called_once()


@pytest.mark.parametrize("failure", [OSError, TimeoutError, module.ssl.SSLError])
def test_https_failures_are_safe(https, failure):
    connection, _, _ = https
    connection.request.side_effect = failure("sensitive-content-and-credential")
    with pytest.raises(MiddlewareError) as caught:
        DaemonClient.from_environment().check("sensitive-content")
    assert str(caught.value) == "ai_guardian_unavailable"
    assert not caught.value.structural
    assert caught.value.__suppress_context__
    connection.close.assert_called_once()


def test_http_response_bound(https, monkeypatch):
    connection, _, _ = https
    monkeypatch.setattr(module, "MAX_DAEMON_RESPONSE_BYTES", 8)
    connection.getresponse.return_value.read1.side_effect = [b"x" * 9]
    with pytest.raises(MiddlewareError, match="ai_guardian_response_too_large"):
        DaemonClient.from_environment().check("safe")
    connection.getresponse.return_value.read1.assert_called_once_with(9)


@pytest.mark.parametrize("payload", [b"bad-json", b"{} {}", b"[]", b"\xff", b"{}"])
def test_http_invalid_responses(https, payload):
    connection, _, _ = https
    connection.getresponse.return_value.read1.side_effect = [payload, b""]
    with pytest.raises(MiddlewareError, match="ai_guardian_invalid_verdict"):
        DaemonClient.from_environment().check("safe")


@pytest.mark.parametrize("phase", ["connect", "request", "getresponse", "read1"])
def test_http_total_deadline_checks_each_phase(https, monkeypatch, phase):
    connection, _, _ = https
    response = connection.getresponse.return_value
    now = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: now[0])
    timer = MagicMock()
    monkeypatch.setattr(module.threading, "Timer", MagicMock(return_value=timer))
    operation = response.read1 if phase == "read1" else getattr(connection, phase)

    def expire(*args, **kwargs):
        now[0] = 2.0
        return response if phase == "getresponse" else b"x"

    operation.side_effect = expire
    with pytest.raises(MiddlewareError, match="ai_guardian_unavailable"):
        DaemonClient(_url="https://daemon.example", timeout=1).check("safe")
    timer.cancel.assert_called_once()
    connection.close.assert_called_once()
    if phase == "getresponse":
        response.read1.assert_not_called()


def test_http_trickling_reads_consume_one_total_budget(https, monkeypatch):
    connection, _, _ = https
    now = [0.0]
    monkeypatch.setattr(module.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(module.threading, "Timer", MagicMock())

    def trickle(length):
        now[0] += 0.3
        return b"x"

    response = connection.getresponse.return_value
    response.read1.side_effect = trickle
    with pytest.raises(MiddlewareError, match="ai_guardian_unavailable"):
        DaemonClient(_url="https://daemon.example", timeout=1).check("safe")
    assert response.read1.call_count == 4
    assert connection.sock.settimeout.call_args.args[0] == pytest.approx(0.1)
    response.close.assert_called_once()


def test_http_connection_close_complete_response(https):
    connection, _, _ = https
    response = connection.getresponse.return_value
    response.isclosed.return_value = True
    assert DaemonClient.from_environment().check("safe").clean
    assert response.read1.call_count == 1


@pytest.mark.parametrize("phase", ["headers", "body", "chunk_header"])
def test_http_real_trickle_is_interrupted_by_deadline(monkeypatch, phase):
    stop = threading.Event()
    errors = []
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        port = listener.getsockname()[1]

        def serve():
            try:
                with listener.accept()[0] as connection:
                    connection.settimeout(1)
                    with connection.makefile("rb") as request:
                        length = 0
                        while line := request.readline():
                            if line == b"\r\n":
                                break
                            if line.lower().startswith(b"content-length:"):
                                length = int(line.split(b":")[1])
                        request.read(length)
                        prefix = b"HTTP/1.1 200 OK\r\n"
                        if phase == "body":
                            prefix += b"Content-Length: 100000\r\n\r\n"
                        elif phase == "chunk_header":
                            prefix += b"Transfer-Encoding: chunked\r\n\r\n"
                        else:
                            prefix += b"X-Trickle: "
                        connection.sendall(prefix)
                        while not stop.wait(0.005):
                            connection.sendall(b"1")
            except OSError:
                # Expected when the client shuts down the expired transport.
                pass
            except Exception as error:
                errors.append(error)

        monkeypatch.setattr(
            module.http.client,
            "HTTPSConnection",
            lambda host, endpoint_port, *, timeout, context: module.http.client.HTTPConnection(
                "127.0.0.1", port, timeout=timeout
            ),
        )
        worker = threading.Thread(target=serve)
        worker.start()
        start = time.monotonic()
        try:
            with pytest.raises(MiddlewareError, match="ai_guardian_unavailable"):
                DaemonClient(_url="https://daemon.example", timeout=0.1).check("safe")
            assert time.monotonic() - start < 1.5
        finally:
            stop.set()
            worker.join(timeout=3)
        assert not worker.is_alive()
        assert not errors


@pytest.mark.parametrize(
    "verdict,decision",
    [
        ({"clean": True, "blocked": False}, "allow"),
        ({"clean": False, "blocked": True}, "deny"),
        ({"clean": True, "blocked": False, "paused": True}, "paused"),
        (
            {
                "clean": False,
                "blocked": False,
                "findings": [{"should_block": False, "action_taken": "redact"}],
            },
            "redaction",
        ),
    ],
)
def test_check_audit_log_is_safe_and_correlated(https, caplog, verdict, decision):
    connection, _, _ = https
    private = "private-input-token-url-path-reason"
    verdict.update(message=private, reason_code=private, redacted=private)
    # Explicit advisory metadata prevents best-effort redaction changing allow.
    if decision == "allow":
        verdict["findings"] = [{"action_taken": "warn"}]
    connection.getresponse.return_value.read1.side_effect = [
        json.dumps(verdict).encode(),
        b"",
    ]
    client = DaemonClient.from_environment()
    with caplog.at_level(logging.DEBUG, logger=module.__name__):
        client.check(private)
    correlation = json.loads(connection.request.call_args.kwargs["body"])[
        "correlation_id"
    ]
    assert caplog.messages == [
        f"middleware_check correlation_id={correlation} bytes={len(private)} "
        f"decision={decision} code=none"
    ]
    assert private not in caplog.text
    for forbidden in ("daemon.example", "synthetic-token", "/operator/ca.pem"):
        assert forbidden not in caplog.text


def test_check_error_audit_is_safe(https, caplog):
    connection, _, _ = https
    connection.request.side_effect = OSError("sensitive-transport-error")
    client = DaemonClient.from_environment()
    with caplog.at_level(logging.DEBUG, logger=module.__name__):
        with pytest.raises(MiddlewareError):
            client.check("private-payload")
    correlation = json.loads(connection.request.call_args.kwargs["body"])[
        "correlation_id"
    ]
    assert caplog.messages == [
        f"middleware_check correlation_id={correlation} bytes=15 "
        "decision=error code=ai_guardian_unavailable"
    ]
    assert "sensitive-transport-error" not in caplog.text
    assert "private-payload" not in caplog.text
    assert "Traceback" not in caplog.text


def test_payload_rejection_audit_count_is_bounded(caplog):
    with caplog.at_level(logging.DEBUG, logger=module.__name__):
        with pytest.raises(MiddlewareError):
            DaemonClient(max_payload=4).check("private-payload" * 10)
    assert len(caplog.messages) == 1
    assert " bytes=5 decision=error code=ai_guardian_payload_too_large" in caplog.text
    assert "private-payload" not in caplog.text


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"clean": "true", "blocked": False},
        {"clean": 1, "blocked": False},
        {"clean": True, "blocked": None},
        {"clean": False, "blocked": False},
        {"clean": True, "blocked": False, "paused": 0},
        {"clean": True, "blocked": False, "redacted": []},
        {"clean": True, "blocked": False, "findings": {}},
        {"clean": True, "blocked": False, "findings": ["bad"]},
        {"clean": True, "blocked": False, "findings": [{"should_block": 0}]},
        {"clean": True, "blocked": False, "findings": [{"action_taken": None}]},
        {"clean": True, "blocked": False, "reason_code": []},
        {"clean": True, "blocked": False, "message": {}},
    ],
)
def test_strict_verdict_validation(data):
    with pytest.raises(MiddlewareError, match="ai_guardian_invalid_verdict"):
        Verdict.from_data(data)


@pytest.mark.parametrize(
    "finding,blocks,redacts",
    [
        ({}, True, True),
        ({"should_block": True}, True, True),
        ({"should_block": False}, False, True),
        ({"action_taken": "block"}, True, True),
        ({"action_taken": "redact"}, True, True),
        ({"should_block": False, "action_taken": "redact"}, False, True),
        ({"action_taken": "warn"}, False, False),
        ({"action_taken": "log"}, False, False),
        ({"action_taken": "log-only"}, False, False),
        ({"should_block": True, "action_taken": "warn"}, True, False),
        ({"action_taken": "future-action"}, True, True),
    ],
)
def test_go_finding_semantics(finding, blocks, redacts):
    verdict = Verdict.from_data(
        {"clean": False, "blocked": False, "findings": [finding], "redacted": "safe"}
    )
    assert verdict.blocks() is blocks
    assert verdict.requires_redaction() is redacts
    assert "safe" not in repr(verdict)


def test_pause_and_explicit_deny_precedence():
    data = {
        "clean": False,
        "blocked": False,
        "paused": True,
        "findings": [{}],
        "redacted": None,
    }
    assert not Verdict.from_data(data).blocks()
    data["blocked"] = True
    assert Verdict.from_data(data).blocks()
    assert Verdict.from_data({"clean": True, "blocked": False}).findings == ()
    assert Verdict.from_data(
        {"clean": True, "blocked": False, "redacted": "safe"}
    ).requires_redaction()
    assert Verdict.from_data(
        {"clean": False, "blocked": False, "findings": [{"action_taken": "redact"}]}
    ).requires_redaction()


def test_malformed_explicit_deny_never_fails_open():
    with pytest.raises(MiddlewareError) as caught:
        Verdict.from_data({"blocked": True, "clean": "invalid"})
    assert caught.value.code == "ai_guardian_invalid_verdict"
    assert caught.value.structural


@pytest.mark.parametrize("ancillary", [{"message": {}}, {"reason_code": []}])
@pytest.mark.parametrize(
    "enforcement",
    [
        {"findings": [{"should_block": True}]},
        {"findings": [{"should_block": True, "action_taken": "warn"}]},
        {"findings": [{"should_block": False, "action_taken": "redact"}]},
        {"findings": [{"action_taken": "redact"}]},
        {"findings": [{}]},
        {"findings": [{"action_taken": "future-action"}]},
        {"redacted": "mandatory replacement"},
        {"redacted": "mandatory replacement", "findings": []},
        {"redacted": "mandatory replacement", "findings": [{"should_block": False}]},
        {
            "redacted": "mandatory replacement",
            "findings": [{"should_block": False, "action_taken": "future-action"}],
        },
        {
            "redacted": "mandatory replacement",
            "findings": [{"action_taken": "warn"}, {"should_block": False}],
        },
        {"redacted": "mandatory replacement", "findings": {}},
        {"redacted": "mandatory replacement", "findings": [None]},
        {"findings": [{"action_taken": "warn"}, {"should_block": True}]},
        {"findings": [None, {"should_block": True}]},
    ],
)
def test_malformed_ancillary_fields_preserve_enforcement(ancillary, enforcement):
    with pytest.raises(MiddlewareError) as caught:
        Verdict.from_data(
            {"clean": False, "blocked": False, **enforcement, **ancillary}
        )
    assert caught.value.code == "ai_guardian_invalid_verdict"
    assert caught.value.structural


@pytest.mark.parametrize(
    "advisory",
    [
        {"findings": [{"should_block": False}]},
        {"findings": [{"should_block": False, "action_taken": "future-action"}]},
        {"findings": [{"action_taken": "warn"}], "redacted": "best effort"},
        {"findings": [{"action_taken": "log"}], "redacted": "best effort"},
        {
            "findings": [{"should_block": False, "action_taken": "log-only"}],
            "redacted": "best effort",
        },
        {"paused": True, "findings": [{"should_block": True}]},
        {"paused": True, "findings": [{}]},
    ],
)
def test_malformed_advisories_remain_subject_to_failure_policy(advisory):
    data = {"clean": False, "blocked": False, **advisory}
    valid = Verdict.from_data(data)
    assert not valid.blocks()
    assert not valid.requires_redaction()
    with pytest.raises(MiddlewareError) as caught:
        Verdict.from_data({**data, "message": {}})
    assert caught.value.code == "ai_guardian_invalid_verdict"
    assert not caught.value.structural


@pytest.mark.parametrize("content", ["12345", "\u00e9" * 3])
def test_payload_limit_is_utf8_bytes(content):
    with pytest.raises(MiddlewareError) as caught:
        DaemonClient(max_payload=4).check(content)
    assert caught.value.code == "ai_guardian_payload_too_large"
    assert caught.value.structural


@pytest.mark.parametrize(
    "content,checks",
    [
        (None, ("pii",)),
        ("safe", ()),
        ("safe", "pii"),
        ("safe", ("unsupported",)),
        ("\ud800", ("pii",)),
    ],
)
def test_invalid_request(content, checks):
    with pytest.raises(MiddlewareError) as caught:
        DaemonClient().check(content, checks)
    assert caught.value.code == "ai_guardian_invalid_request"
    assert caught.value.structural


@pytest.mark.parametrize("without_unix", [False, True])
def test_serialized_request_is_independently_bounded(monkeypatch, without_unix):
    if without_unix:
        monkeypatch.delattr(module.socket, "AF_UNIX", raising=False)
    with pytest.raises(MiddlewareError, match="ai_guardian_payload_too_large"):
        DaemonClient(max_payload=1, _project_dir="p" * 66000).check("x")


@pytest.fixture
def unix_connection(monkeypatch):
    connection = MagicMock()
    connection.__enter__.return_value = connection
    monkeypatch.setattr(module.socket, "AF_UNIX", object(), raising=False)
    monkeypatch.setattr(module.socket, "socket", MagicMock(return_value=connection))
    return connection


def test_unix_framing_partial_reads(unix_connection):
    wire = json.dumps(
        {"type": "response", "data": {"data": {"clean": True, "blocked": False}}}
    ).encode()
    response = io.BytesIO(struct.pack("!I", len(wire)) + wire)
    connection = unix_connection
    connection.recv.side_effect = lambda length: response.read(min(length, 2))
    client = DaemonClient(_socket="operator.sock", _project_dir="/operator/project")
    assert client.check("application-value", checks=("secrets",)).clean
    frame = connection.sendall.call_args.args[0]
    assert struct.unpack("!I", frame[:4])[0] == len(frame[4:])
    request = json.loads(frame[4:])
    assert request["version"] == 1
    assert request["type"] == "sdk_check"
    assert request["data"]["check_type"] == "middleware"
    assert request["data"]["text"] == "application-value"
    assert request["data"]["checks"] == ["secrets"]
    assert request["data"]["action"] == "block"
    assert request["data"]["project_dir"] == "/operator/project"
    assert "content" not in request["data"]
    connection.connect.assert_called_once_with("operator.sock")


@pytest.mark.parametrize(
    "wire,code",
    [
        (b"\x00", "ai_guardian_invalid_verdict"),
        (struct.pack("!I", 20) + b"short", "ai_guardian_invalid_verdict"),
        (
            struct.pack("!I", module.MAX_DAEMON_RESPONSE_BYTES + 1),
            "ai_guardian_response_too_large",
        ),
        (struct.pack("!I", 2) + b"{}", "ai_guardian_invalid_verdict"),
    ],
)
def test_unix_bounded_and_truncated_responses(unix_connection, wire, code):
    connection = unix_connection
    response = io.BytesIO(wire)
    connection.recv.side_effect = response.read
    with pytest.raises(MiddlewareError, match=code):
        DaemonClient(_socket="operator.sock").check("safe")


@pytest.mark.parametrize(
    "envelope",
    [
        {"type": "error", "error": "private-daemon-message"},
        {"type": "response", "error": "private-daemon-message"},
        {"type": "response", "data": {}},
        {"type": "response", "data": {"data": {"clean": True}}},
        [],
    ],
)
def test_unix_invalid_envelope(unix_connection, envelope):
    payload = json.dumps(envelope).encode()
    wire = io.BytesIO(struct.pack("!I", len(payload)) + payload)
    connection = unix_connection
    connection.recv.side_effect = wire.read
    with pytest.raises(MiddlewareError) as caught:
        DaemonClient().check("safe")
    assert str(caught.value) == "ai_guardian_invalid_verdict"


def test_unix_unavailable_without_platform_support(monkeypatch):
    monkeypatch.delattr(module.socket, "AF_UNIX", raising=False)
    factory = MagicMock()
    monkeypatch.setattr(module.socket, "socket", factory)
    with pytest.raises(MiddlewareError, match="ai_guardian_unavailable") as caught:
        DaemonClient(_socket="operator.sock").check("safe")
    assert not caught.value.structural
    factory.assert_not_called()


def test_https_does_not_require_unix_support(https, monkeypatch):
    monkeypatch.delattr(module.socket, "AF_UNIX", raising=False)
    assert DaemonClient.from_environment().check("safe").clean


@pytest.mark.skipif(sys.platform == "win32", reason="Unix-domain daemon transport")
def test_real_unix_transport(tmp_path):
    path = str(tmp_path / "daemon.sock")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
        server.bind(path)
        server.listen(1)
        server.settimeout(3)
        errors = []

        def respond():
            try:
                with server.accept()[0] as connection:
                    connection.settimeout(3)
                    header = connection.recv(4)
                    length = struct.unpack("!I", header)[0]
                    request = bytearray()
                    while len(request) < length:
                        request.extend(connection.recv(length - len(request)))
                    assert json.loads(request)["data"]["text"] == "safe"
                    payload = b'{"type":"response","data":{"data":{"clean":true,"blocked":false}}}'
                    connection.sendall(struct.pack("!I", len(payload)) + payload)
            except Exception as error:
                errors.append(error)

        worker = threading.Thread(target=respond)
        worker.start()
        try:
            assert DaemonClient(_socket=path, timeout=2).check("safe").clean
        finally:
            worker.join(timeout=4)
        assert not worker.is_alive()
        assert not errors


def test_shared_contract_fixture():
    fixture = json.loads(
        (
            Path(__file__).parents[1] / "fixtures" / "middleware_contract.json"
        ).read_text()
    )
    contract = json.loads((Path(module.__file__).parent / "contract.json").read_text())
    assert fixture["contract"] == contract["contract"]
    assert fixture["version"] == contract["version"] == 1
    for case in fixture["cases"]:
        if "daemon" not in case:
            continue
        if case["expected"].get("failure"):
            with pytest.raises(MiddlewareError):
                Verdict.from_data(case["daemon"])
            continue
        verdict = Verdict.from_data(case["daemon"])
        decision = (
            "deny" if verdict.blocks() else "paused" if verdict.paused else "allow"
        )
        assert decision == case["expected"]["decision"], case["name"]
