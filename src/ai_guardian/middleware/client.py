"""Adapter-neutral, bounded client for the middleware daemon contract.

This client never starts a daemon or turns a transport error into an allow.
Adapters apply ``fail_closed`` to control-plane errors, never to explicit denials.
"""

from __future__ import annotations

import http.client
import json
import logging
import math
import os
from pathlib import Path
import secrets
import socket
import ssl
import struct
import threading
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit

DEFAULT_CHECKS = ("injection", "context_poisoning", "secrets", "pii")
DEFAULT_MAX_PAYLOAD = 262144
MAX_DAEMON_RESPONSE_BYTES = 10 * 1024 * 1024
DEFAULT_TIMEOUT = 10.0
_ADVISORY_ACTIONS = frozenset({"warn", "log", "log-only"})
_CHECKS = frozenset((*DEFAULT_CHECKS, "offensive", "canary"))
logger = logging.getLogger(__name__)


class MiddlewareError(Exception):
    """Safe, stable failure classification, with no untrusted error details."""

    def __init__(self, code: str, *, structural: bool = False):
        super().__init__(code)
        self.code = code
        self.structural = structural


@dataclass(frozen=True)
class Finding:
    should_block: bool | None = None
    action_taken: str = ""


@dataclass(frozen=True)
class Verdict:
    clean: bool
    blocked: bool
    paused: bool = False
    redacted: str = field(default="", repr=False)
    findings: tuple[Finding, ...] = ()

    def blocks(self) -> bool:
        if self.blocked:
            return True
        if self.paused:
            return False
        return any(
            (
                finding.should_block
                if finding.should_block is not None
                else finding.action_taken not in _ADVISORY_ACTIONS
            )
            for finding in self.findings
        )

    def requires_redaction(self) -> bool:
        if any(finding.action_taken == "redact" for finding in self.findings):
            return True
        advisory = bool(self.findings) and all(
            finding.action_taken in _ADVISORY_ACTIONS for finding in self.findings
        )
        return bool(self.redacted) and not advisory

    @classmethod
    def from_data(cls, data: object) -> Verdict:
        """Validate wire types before applying Bifrost verdict semantics."""
        invalid = MiddlewareError("ai_guardian_invalid_verdict")
        if not isinstance(data, dict):
            raise invalid
        # Preserve recognizable enforcement before ancillary validation can fail.
        invalid.structural = data.get("blocked") is True
        raw_findings = data.get("findings", [])
        redacted = data.get("redacted")
        advisory = isinstance(raw_findings, list) and bool(raw_findings)
        if isinstance(raw_findings, list):
            for finding in raw_findings:
                if not isinstance(finding, dict):
                    advisory = False
                    continue
                action = finding.get("action_taken", "")
                action_advisory = (
                    isinstance(action, str) and action in _ADVISORY_ACTIONS
                )
                advisory = advisory and action_advisory
                should_block = finding.get("should_block")
                if action == "redact" or (
                    data.get("paused") is not True
                    and (
                        should_block is True
                        or (should_block is None and not action_advisory)
                    )
                ):
                    invalid.structural = True
        if isinstance(redacted, str) and redacted and not advisory:
            invalid.structural = True
        if any(type(data.get(key)) is not bool for key in ("clean", "blocked")):
            raise invalid
        if "paused" in data and type(data["paused"]) is not bool:
            raise invalid
        if redacted is not None and not isinstance(redacted, str):
            raise invalid
        for key in ("reason_code", "message"):
            if key in data and not isinstance(data[key], str):
                raise invalid
        if not isinstance(raw_findings, list):
            raise invalid
        findings = []
        for finding in raw_findings:
            if not isinstance(finding, dict):
                raise invalid
            should_block = finding.get("should_block")
            if should_block is not None and type(should_block) is not bool:
                raise invalid
            action = finding.get("action_taken", "")
            if not isinstance(action, str):
                raise invalid
            # Unknown actions are conservatively blocking, as in the Go client.
            findings.append(Finding(should_block, action))
        verdict = cls(
            clean=data["clean"],
            blocked=data["blocked"],
            paused=data.get("paused", False),
            redacted=redacted or "",
            findings=tuple(findings),
        )
        if not (verdict.blocked or verdict.clean or verdict.paused or findings):
            raise invalid
        return verdict


def _read_json(path: Path) -> object:
    with path.open("rb") as stream:
        payload = stream.read(MAX_DAEMON_RESPONSE_BYTES + 1)
    if len(payload) > MAX_DAEMON_RESPONSE_BYTES:
        raise ValueError("oversized JSON")
    return json.loads(payload)


def _configured_scan_error_action() -> str:
    def action(data: object) -> str | None:
        value = data.get("on_scan_error") if isinstance(data, dict) else None
        return value if value in ("allow", "block") else None

    inline = os.environ.get("AI_GUARDIAN_CONFIG_INLINE", "")
    if inline:
        try:
            value = action(json.loads(inline))
            if value:
                return value
        except (ValueError, RecursionError):
            logger.warning(
                "Invalid inline middleware failure policy; trying global policy"
            )
    overlay = os.environ.get("AI_GUARDIAN_CONFIG_OVERLAY", "")
    config_dir = (
        os.environ.get("AI_GUARDIAN_CONFIG_DIR")
        or os.environ.get("AI_GUARDIAN_HOME")
        or os.environ.get("XDG_CONFIG_HOME")
        or str(Path.home() / ".config")
    )
    paths = [Path(overlay)] if overlay else []
    base = Path(config_dir)
    # Match Go: the flat global file is used only if the nested file is unreadable.
    nested = base / "ai-guardian" / "ai-guardian.json"
    for path in paths:
        try:
            value = action(_read_json(path))
            if value:
                return value
        except (OSError, ValueError, RecursionError):
            logger.warning(
                "Cannot read middleware overlay policy; trying global policy"
            )
    try:
        try:
            data = _read_json(nested)
        except OSError:
            data = _read_json(base / "ai-guardian.json")
        return action(data) or "block"
    except (ValueError, RecursionError):
        logger.warning("Invalid global middleware failure policy; using fail closed")
        return "block"
    except OSError:
        logger.debug("No readable global middleware failure policy; using fail closed")
        return "block"


@dataclass(frozen=True, repr=False)
class DaemonClient:
    """Configured transport; project context is exclusively operator-mapped."""

    fail_closed: bool = True
    max_payload: int = DEFAULT_MAX_PAYLOAD
    timeout: float = DEFAULT_TIMEOUT
    _url: str = ""
    _token: str = field(default="", repr=False)
    _socket: str = ""
    _project_dir: str = ""
    _ca_file: str = ""

    @classmethod
    def from_environment(cls) -> DaemonClient:
        try:
            max_payload = int(
                os.environ.get("AI_GUARDIAN_MIDDLEWARE_MAX_PAYLOAD_BYTES")
                or DEFAULT_MAX_PAYLOAD
            )
            timeout = float(
                os.environ.get("AI_GUARDIAN_MIDDLEWARE_TIMEOUT_SECONDS")
                or DEFAULT_TIMEOUT
            )
            if max_payload <= 0 or not math.isfinite(timeout) or timeout <= 0:
                raise ValueError
            project = os.environ.get("AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR", "")
            project = os.path.abspath(project) if project else ""
            fail_closed = _configured_scan_error_action() == "block"
            mode = os.environ.get("AI_GUARDIAN_LITELLM_FAILURE_MODE", "")
            if mode:
                if mode not in ("fail_open", "fail_closed"):
                    raise ValueError
                fail_closed = mode == "fail_closed"
            url = os.environ.get("AI_GUARDIAN_DAEMON_URL", "").rstrip("/")
            token = ""
            if url:
                parsed = urlsplit(url)
                if (
                    parsed.scheme != "https"
                    or not parsed.hostname
                    or parsed.username is not None
                    or parsed.password is not None
                    or parsed.query
                    or parsed.fragment
                ):
                    raise ValueError
                _ = parsed.port
                token = os.environ.get("AI_GUARDIAN_DAEMON_TOKEN", "")
                if not token:
                    token_file = os.environ.get("AI_GUARDIAN_DAEMON_TOKEN_FILE", "")
                    state = os.environ.get("AI_GUARDIAN_STATE_DIR", "")
                    if not token_file and state:
                        token_file = str(Path(state) / "daemon.token")
                    if not token_file:
                        raise ValueError
                    with Path(token_file).open("r", encoding="utf-8") as stream:
                        token = stream.read(65537).strip()
                if (
                    not token
                    or len(token) > 65536
                    or any(ord(char) < 32 or ord(char) > 126 for char in token)
                ):
                    raise ValueError
            state_dir = os.environ.get("AI_GUARDIAN_STATE_DIR")
            if not state_dir:
                state_home = os.environ.get("XDG_STATE_HOME")
                state_dir = str(
                    Path(state_home) / "ai-guardian"
                    if state_home
                    else Path.home() / ".local" / "state" / "ai-guardian"
                )
            return cls(
                fail_closed=fail_closed,
                max_payload=max_payload,
                timeout=timeout,
                _url=url,
                _token=token,
                _socket=os.environ.get("AI_GUARDIAN_DAEMON_SOCKET")
                or str(Path(state_dir) / "daemon.sock"),
                _project_dir=project,
                _ca_file=os.environ.get("AI_GUARDIAN_DAEMON_CA_FILE", ""),
            )
        except (OSError, ValueError, RuntimeError):
            raise MiddlewareError(
                "ai_guardian_configuration_error", structural=True
            ) from None

    def check(self, content: str, checks: tuple[str, ...] = DEFAULT_CHECKS) -> Verdict:
        correlation_id = secrets.token_hex(16)
        byte_count = 0
        decision = "error"
        code = "none"
        try:
            if not isinstance(content, str) or not isinstance(checks, (tuple, list)):
                raise MiddlewareError("ai_guardian_invalid_request", structural=True)
            if not checks or any(
                not isinstance(c, str) or c not in _CHECKS for c in checks
            ):
                raise MiddlewareError("ai_guardian_invalid_request", structural=True)
            byte_count = min(len(content.encode("utf-8")), self.max_payload + 1)
            if byte_count > self.max_payload:
                raise MiddlewareError("ai_guardian_payload_too_large", structural=True)
            body = {
                "content": content,
                "checks": list(checks),
                "action": "block",
                "correlation_id": correlation_id,
            }
            if self._project_dir:
                body["project_dir"] = self._project_dir
            verdict = self._check_http(body) if self._url else self._check_unix(body)
            decision = (
                "deny"
                if verdict.blocks()
                else (
                    "paused"
                    if verdict.paused
                    else "redaction" if verdict.requires_redaction() else "allow"
                )
            )
            return verdict
        except MiddlewareError as error:
            code = error.code
            raise
        except UnicodeError:
            code = "ai_guardian_invalid_request"
            raise MiddlewareError(code, structural=True) from None
        except (OSError, ValueError, http.client.HTTPException):
            code = "ai_guardian_unavailable"
            raise MiddlewareError(code) from None
        finally:
            logger.debug(
                "middleware_check correlation_id=%s bytes=%d decision=%s code=%s",
                correlation_id,
                byte_count,
                decision,
                code,
            )

    def _encode(self, data: object) -> bytes:
        payload = json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()
        # JSON escaping and framing metadata are bounded independently of content.
        if len(payload) > min(self.max_payload * 6 + 65536, 0xFFFFFFFF):
            raise MiddlewareError("ai_guardian_payload_too_large", structural=True)
        return payload

    @staticmethod
    def _decode(payload: bytes) -> object:
        try:
            return json.loads(payload)
        except (ValueError, UnicodeError, RecursionError):
            raise MiddlewareError("ai_guardian_invalid_verdict") from None

    def _check_http(self, body: dict) -> Verdict:
        deadline = time.monotonic() + self.timeout
        payload = self._encode(body)
        endpoint = urlsplit(self._url)
        if endpoint.hostname is None:
            raise MiddlewareError("ai_guardian_configuration_error", structural=True)
        context = ssl.create_default_context(cafile=self._ca_file or None)
        connection = http.client.HTTPSConnection(
            endpoint.hostname, endpoint.port, timeout=self.timeout, context=context
        )
        transport = None
        response = None

        def remaining() -> float:
            duration = deadline - time.monotonic()
            if duration <= 0:
                raise TimeoutError
            return duration

        def expire() -> None:
            # Headers and chunk framing can perform multiple reads internally.
            # Interrupt the transport even when a peer keeps each idle read alive.
            active = transport if transport is not None else connection.sock
            if active is not None:
                try:
                    active.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass  # intentionally silent - transport deadline cleanup

        timer = threading.Timer(remaining(), expire)
        timer.daemon = True
        try:
            timer.start()
            # The system DNS resolver is outside socket timeout control. Connection
            # and TLS handshake timeouts still consume the same remaining budget.
            connection.timeout = remaining()
            connection.connect()
            transport = connection.sock
            if transport is None:
                raise OSError
            transport.settimeout(remaining())
            connection.request(
                "POST",
                endpoint.path.rstrip("/") + "/api/check",
                body=payload,
                headers={
                    "Authorization": "Bearer " + self._token,
                    "Content-Type": "application/json",
                },
            )
            transport.settimeout(remaining())
            response = connection.getresponse()
            remaining()
            # http.client never follows redirects, especially with credentials.
            if not 200 <= response.status < 300:
                raise MiddlewareError("ai_guardian_unavailable")
            data = bytearray()
            while True:
                transport.settimeout(remaining())
                chunk = response.read1(
                    min(65536, MAX_DAEMON_RESPONSE_BYTES + 1 - len(data))
                )
                remaining()
                if not chunk:
                    break
                data.extend(chunk)
                if len(data) > MAX_DAEMON_RESPONSE_BYTES:
                    raise MiddlewareError("ai_guardian_response_too_large")
                if response.isclosed():
                    break
            verdict = Verdict.from_data(self._decode(bytes(data)))
            remaining()
            return verdict
        finally:
            timer.cancel()
            if response is not None:
                response.close()
            connection.close()

    def _check_unix(self, body: dict) -> Verdict:
        data = {**body, "check_type": "middleware", "text": body["content"]}
        del data["content"]
        payload = self._encode({"version": 1, "type": "sdk_check", "data": data})
        if not hasattr(socket, "AF_UNIX"):
            raise MiddlewareError("ai_guardian_unavailable")
        deadline = time.monotonic() + self.timeout
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as connection:
            connection.settimeout(self.timeout)
            connection.connect(self._socket)
            connection.settimeout(max(deadline - time.monotonic(), 0.001))
            connection.sendall(struct.pack("!I", len(payload)) + payload)

            def receive(length: int) -> bytes:
                result = bytearray()
                while len(result) < length:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise TimeoutError
                    connection.settimeout(remaining)
                    chunk = connection.recv(length - len(result))
                    if not chunk:
                        raise MiddlewareError("ai_guardian_invalid_verdict")
                    result.extend(chunk)
                return bytes(result)

            length = struct.unpack("!I", receive(4))[0]
            if length > MAX_DAEMON_RESPONSE_BYTES:
                raise MiddlewareError("ai_guardian_response_too_large")
            envelope = self._decode(receive(length))
        if (
            not isinstance(envelope, dict)
            or envelope.get("type") != "response"
            or envelope.get("error", "") != ""
            or not isinstance(envelope.get("data"), dict)
        ):
            raise MiddlewareError("ai_guardian_invalid_verdict")
        return Verdict.from_data(envelope["data"].get("data"))
