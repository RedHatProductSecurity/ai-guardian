"""Dependency-light daemon transport used by the hook bootstrap.

This module intentionally lives beside ``ai_guardian_hook_runtime`` rather than
inside the application package.  A healthy daemon request must not import the
scanner stack just to open a socket or an authenticated REST connection.
"""

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import re
import shlex
import socket
import ssl
import stat
import subprocess
import sys
import sysconfig
import time
from dataclasses import dataclass
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse, urlsplit
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

DEFAULT_REST_PORT = 63152
MAX_MESSAGE_SIZE = 16 * 1024 * 1024
MAX_REMOTE_REQUEST_SIZE = 64 * 1024
PROTOCOL_VERSION = 1
DAEMON_START_TIMEOUT_SECONDS = 10.0
DAEMON_START_RACE_WAIT_SECONDS = 2.0


class HookDaemonConnectionError(RuntimeError):
    """A safe transport error with no endpoint, credential, or body details."""

    def __init__(
        self,
        message: str,
        *,
        retryable_start: bool = False,
        request_accepted: bool = False,
    ):
        super().__init__(message)
        self.retryable_start = retryable_start
        self.request_accepted = request_accepted


def _state_dir() -> Path:
    configured = os.environ.get("AI_GUARDIAN_STATE_DIR")
    if configured:
        return Path(configured).expanduser()

    state_home = os.environ.get("XDG_STATE_HOME")
    if state_home:
        return Path(state_home) / "ai-guardian"

    if platform.system() == "Windows":
        localappdata = os.environ.get("LOCALAPPDATA")
        if localappdata:
            return Path(localappdata) / "ai-guardian" / "state"
        return Path.home() / "AppData" / "Local" / "ai-guardian" / "state"
    return Path.home() / ".local" / "state" / "ai-guardian"


def _socket_path() -> Path:
    return _state_dir() / "daemon.sock"


def _pid_path() -> Path:
    return _state_dir() / "daemon.pid"


def _stop_marker() -> Path:
    return _state_dir() / "daemon.stop-requested"


def _startup_gate() -> Path:
    return _state_dir() / "daemon.starting"


def _read_pid_info():
    try:
        return json.loads(_pid_path().read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return None


def _is_pid_alive(pid) -> bool:
    if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0:
        return False
    if sys.platform == "win32":
        try:
            import ctypes

            handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)
            if handle:
                ctypes.windll.kernel32.CloseHandle(handle)
                return True
            return False
        except (AttributeError, OSError):
            return False
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except (ProcessLookupError, OSError):
        return False


def _encode_message(data) -> bytes:
    payload = json.dumps(data, separators=(",", ":")).encode("utf-8")
    if len(payload) > MAX_MESSAGE_SIZE:
        raise ValueError("daemon message exceeds the protocol limit")
    return len(payload).to_bytes(4, "big") + payload


def _recv_exact(sock, size: int) -> bytes:
    chunks = []
    received = 0
    while received < size:
        chunk = sock.recv(size - received)
        if not chunk:
            raise ConnectionError("daemon closed the connection")
        chunks.append(chunk)
        received += len(chunk)
    return b"".join(chunks)


def _decode_message(sock, timeout: float):
    old_timeout = sock.gettimeout()
    try:
        sock.settimeout(timeout)
        length = int.from_bytes(_recv_exact(sock, 4), "big")
        if length <= 0 or length > MAX_MESSAGE_SIZE:
            raise ValueError("invalid daemon message length")
        return json.loads(_recv_exact(sock, length).decode("utf-8"))
    finally:
        sock.settimeout(old_timeout)


def _connect(timeout: float):
    if platform.system() == "Windows":
        info = _read_pid_info()
        port = info.get("port") if isinstance(info, dict) else None
        pid = info.get("pid") if isinstance(info, dict) else None
        if (
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
            or not _is_pid_alive(pid)
        ):
            return None
        try:
            return socket.create_connection(("127.0.0.1", port), timeout=timeout)
        except (OSError, socket.error):
            return None

    path = _socket_path()
    if not path.exists():
        return None
    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(path))
        return sock
    except (OSError, socket.error):
        return None


def _remote_url_configured() -> bool:
    return bool(os.environ.get("AI_GUARDIAN_DAEMON_URL"))


def _remote_details():
    value = os.environ.get("AI_GUARDIAN_DAEMON_URL")
    if not value:
        return None
    try:
        parsed = urlparse(value)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or DEFAULT_REST_PORT
    except (TypeError, ValueError):
        return None

    if parsed.scheme not in {"http", "https"}:
        return None
    try:
        loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = host.lower() in {"localhost", "localhost.localdomain"}
    if parsed.scheme == "http" and not loopback:
        return None

    token = parsed.username or os.environ.get("AI_GUARDIAN_AUTH_TOKEN")
    return parsed.scheme, host, port, token


def _material_file(value: str, *, private: bool = False) -> Path:
    path = Path(value).expanduser()
    metadata = path.stat()
    if not stat.S_ISREG(metadata.st_mode):
        raise ValueError("configured trust material is not a regular file")
    if os.name != "nt":
        trusted_owners = {0, os.geteuid()}
        if (
            metadata.st_uid not in trusted_owners
            or path.lstat().st_uid not in trusted_owners
        ):
            raise ValueError("configured trust material has an untrusted owner")
        if metadata.st_mode & (0o077 if private else 0o022):
            raise ValueError("configured trust material has unsafe permissions")
        for parent in set(path.absolute().parents) | set(path.resolve().parents):
            info = parent.stat()
            if (
                parent.lstat().st_uid not in trusted_owners
                or info.st_uid not in trusted_owners
                or (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)
            ):
                raise ValueError("configured trust material has an unsafe parent")
    return path


def _validate_server_name(value: str) -> str:
    if not value:
        return value
    try:
        ipaddress.ip_address(value)
        return value
    except ValueError:
        encoded = value.encode("idna").decode("ascii")
        labels = encoded.removesuffix(".").split(".")
        if len(encoded) > 253 or not all(
            re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
            for label in labels
        ):
            raise ValueError("invalid daemon TLS server name") from None
        return encoded


@dataclass(frozen=True)
class _TLSOptions:
    ca_file: str = ""
    server_name: str = ""
    certificate_sha256: str = ""

    @classmethod
    def from_environment(cls):
        values = {
            "ca_file": os.environ.get("AI_GUARDIAN_DAEMON_CA_FILE", ""),
            "server_name": os.environ.get("AI_GUARDIAN_DAEMON_SERVER_NAME", ""),
            "certificate_sha256": os.environ.get("AI_GUARDIAN_DAEMON_CERT_SHA256", ""),
        }
        if not all(isinstance(value, str) for value in values.values()):
            raise HookDaemonConnectionError("invalid daemon TLS configuration")
        try:
            values["server_name"] = _validate_server_name(values["server_name"])
        except (UnicodeError, ValueError) as exc:
            raise HookDaemonConnectionError("invalid daemon TLS configuration") from exc
        pin = values["certificate_sha256"].replace(":", "").lower()
        if pin and not re.fullmatch(r"[0-9a-f]{64}", pin):
            raise HookDaemonConnectionError("invalid daemon TLS configuration")
        values["certificate_sha256"] = pin
        return cls(**values)

    def context(self) -> ssl.SSLContext:
        try:
            ca_file = str(_material_file(self.ca_file)) if self.ca_file else None
            context = ssl.create_default_context(cafile=ca_file)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.hostname_checks_common_name = False
            return context
        except (OSError, ValueError):
            raise HookDaemonConnectionError(
                "invalid daemon TLS configuration"
            ) from None


class _VerifiedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host, *, tls: _TLSOptions, context: ssl.SSLContext, **kwargs):
        super().__init__(host, context=context, **kwargs)
        self._tls = tls
        self._verified_context = context

    def connect(self):
        http.client.HTTPConnection.connect(self)
        try:
            self.sock = self._verified_context.wrap_socket(
                self.sock, server_hostname=self._tls.server_name or self.host
            )
            if self._tls.certificate_sha256:
                certificate = self.sock.getpeercert(binary_form=True)
                if not certificate:
                    raise HookDaemonConnectionError(
                        "daemon certificate verification failed"
                    )
                actual = hashlib.sha256(certificate).hexdigest()
                if not hmac.compare_digest(actual, self._tls.certificate_sha256):
                    raise HookDaemonConnectionError("daemon certificate pin mismatch")
        except HookDaemonConnectionError:
            self.close()
            raise
        except (OSError, ValueError):
            self.close()
            raise


class _VerifiedHTTPSHandler(HTTPSHandler):
    def __init__(self, tls: _TLSOptions):
        self._tls = tls
        self._verified_context = tls.context()
        super().__init__(context=self._verified_context)

    def https_open(self, req):
        def connection(host, **kwargs):
            return _VerifiedHTTPSConnection(
                host, tls=self._tls, context=self._verified_context, **kwargs
            )

        return self.do_open(connection, req)


class _NoDaemonRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        fp.close()
        raise HookDaemonConnectionError("daemon REST redirects are not allowed")


def _open_remote_request(request: Request, *, timeout: float, tls: _TLSOptions):
    options = tls
    parsed = urlsplit(request.full_url)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
    ):
        raise HookDaemonConnectionError("invalid daemon REST URL")
    if request.host != parsed.netloc or getattr(request, "_tunnel_host", None):
        raise HookDaemonConnectionError("daemon REST proxy connections are not allowed")
    if parsed.scheme != "https" and options != _TLSOptions():
        raise HookDaemonConnectionError("daemon TLS requires HTTPS")
    if parsed.scheme == "http":
        try:
            loopback = ipaddress.ip_address(parsed.hostname).is_loopback
        except ValueError:
            loopback = parsed.hostname.lower().rstrip(".") in {
                "localhost",
                "localhost.localdomain",
            }
        if not loopback:
            raise HookDaemonConnectionError("insecure daemon REST is not allowed")
    try:
        _ = parsed.port
        handlers = [ProxyHandler({}), _NoDaemonRedirect()]
        if parsed.scheme == "https":
            handlers.append(_VerifiedHTTPSHandler(options))
        return build_opener(*handlers).open(request, timeout=timeout)
    except HTTPError:
        raise
    except HookDaemonConnectionError:
        raise
    except URLError as exc:
        if isinstance(exc.reason, ssl.SSLCertVerificationError):
            raise HookDaemonConnectionError("daemon TLS verification failed") from None
        error = HookDaemonConnectionError("daemon REST connection failed")
        error.request_accepted = isinstance(exc.reason, (TimeoutError, socket.timeout))
        raise error from None
    except (OSError, http.client.HTTPException, ValueError, TypeError) as exc:
        error = HookDaemonConnectionError("daemon REST connection failed")
        error.request_accepted = isinstance(exc, (TimeoutError, socket.timeout))
        raise error from None


def _send_remote(path: str, data, timeout: float = 5.0, *, method: str = "POST"):
    remote = _remote_details()
    if not remote:
        raise HookDaemonConnectionError("remote daemon is not configured")
    scheme, host, port, token = remote
    address = f"[{host}]" if ":" in host else host
    payload = None if data is None else json.dumps(data).encode("utf-8")
    if payload is not None and len(payload) > MAX_REMOTE_REQUEST_SIZE:
        raise HookDaemonConnectionError(
            "daemon hook request exceeds the protocol limit"
        )
    request = Request(
        f"{scheme}://{address}:{port}{path}",
        data=payload,
        method=method,
    )
    if data is not None:
        request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    response_opened = False
    try:
        with _open_remote_request(
            request, timeout=timeout, tls=_TLSOptions.from_environment()
        ) as response:
            response_opened = True
            body = response.read(MAX_MESSAGE_SIZE + 1)
            if len(body) > MAX_MESSAGE_SIZE:
                raise HookDaemonConnectionError(
                    "daemon response exceeds the protocol limit"
                )
            return json.loads(body.decode("utf-8"))
    except HTTPError as exc:
        setattr(exc, "request_accepted", True)
        raise
    except Exception as exc:
        setattr(
            exc,
            "request_accepted",
            bool(getattr(exc, "request_accepted", False) or response_opened),
        )
        raise


def _hook_payload(hook_data):
    data = dict(hook_data)
    if not data.get("_ai_guardian_workspace_unavailable"):
        data["_daemon_cwd"] = os.getcwd()
    run_id = os.environ.get("AI_GUARDIAN_RUN_ID")
    if run_id:
        data["_ai_guardian_run_id"] = run_id
    return data


def send_hook_request(hook_data, timeout: float = 2.0, *, raise_errors: bool = False):
    """Send a hook request over the configured local or remote transport."""
    request_accepted = False
    try:
        data = _hook_payload(hook_data)
        if _remote_url_configured():
            return _send_remote("/api/hook", data, timeout=timeout)

        sock = _connect(timeout)
        if sock is None:
            raise HookDaemonConnectionError(
                "local daemon IPC is unavailable", retryable_start=True
            )
        try:
            # Once the connection is established, a failed send is ambiguous:
            # the daemon may have accepted a partial request already.
            request_accepted = True
            sock.sendall(
                _encode_message(
                    {"version": PROTOCOL_VERSION, "type": "hook", "data": data}
                )
            )
            response = _decode_message(sock, timeout=timeout)
        finally:
            sock.close()
        if not isinstance(response, dict) or response.get("type") != "response":
            raise HookDaemonConnectionError(
                "invalid daemon response envelope", request_accepted=True
            )
        data = response.get("data")
        if not isinstance(data, dict):
            raise HookDaemonConnectionError(
                "invalid daemon response payload", request_accepted=True
            )
        return data
    except Exception as exc:
        if not hasattr(exc, "request_accepted"):
            setattr(exc, "request_accepted", request_accepted)
        if raise_errors:
            raise
        return None


def is_daemon_running() -> bool:
    """Check local daemon liveness; remote hooks use their request directly."""
    if _remote_url_configured():
        return False

    info = _read_pid_info()
    pid = info.get("pid") if isinstance(info, dict) else None
    if pid is not None and not _is_pid_alive(pid):
        return False
    sock = _connect(1.0)
    if sock is None:
        return False
    try:
        sock.sendall(_encode_message({"version": PROTOCOL_VERSION, "type": "ping"}))
        response = _decode_message(sock, timeout=1.0)
        return isinstance(response, dict) and response.get("type") == "pong"
    except Exception:
        return False
    finally:
        sock.close()


def stop_requested() -> bool:
    """Return whether an operator explicitly stopped the local daemon."""
    try:
        return _stop_marker().exists()
    except OSError:
        return False


def _same_environment_command():
    executable = sys.executable
    platform_name = platform.system()
    directories = [os.path.dirname(executable)]
    try:
        scripts_dir = sysconfig.get_path("scripts")
    except (AttributeError, OSError, TypeError, ValueError):
        scripts_dir = None
    if scripts_dir:
        directories.append(scripts_dir)

    seen = set()
    unique_directories = []
    for directory in directories:
        normalized = os.path.normcase(os.path.abspath(directory))
        if directory and normalized not in seen:
            seen.add(normalized)
            unique_directories.append(directory)

    if platform_name == "Windows":
        for directory in unique_directories:
            for name in ("pythonw.exe", "pythonw"):
                candidate = os.path.join(directory, name)
                if os.path.isfile(candidate):
                    return [candidate, "-m", "ai_guardian"]
        for directory in unique_directories:
            candidate = os.path.join(directory, "ai-guardian.exe")
            if os.path.isfile(candidate):
                return [candidate]
    else:
        environment_directories = {
            os.path.normcase(os.path.realpath(directory))
            for directory in unique_directories
        }
        for directory in unique_directories:
            candidate = os.path.join(directory, "ai-guardian")
            if (
                os.path.isfile(candidate)
                and os.access(candidate, os.X_OK)
                and os.path.normcase(os.path.dirname(os.path.realpath(candidate)))
                in environment_directories
            ):
                return [candidate]
    return [executable, "-m", "ai_guardian"]


def _tcp_pid_has_port() -> bool:
    info = _read_pid_info()
    port = info.get("port") if isinstance(info, dict) else None
    return isinstance(port, int) and not isinstance(port, bool) and 1 <= port <= 65535


def start_daemon_background() -> bool:
    """Start a local daemon without importing the application package."""
    if _remote_url_configured() or _stop_marker().exists():
        return False

    gate = _startup_gate()
    owns_gate = False
    try:
        gate.parent.mkdir(parents=True, exist_ok=True)
        try:
            descriptor = os.open(str(gate), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                os.write(descriptor, str(os.getpid()).encode("ascii"))
            finally:
                os.close(descriptor)
            owns_gate = True
        except FileExistsError:
            try:
                owner = int(gate.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                owner = None
            if owner is None or not _is_pid_alive(owner):
                try:
                    gate.unlink()
                except OSError:
                    return False
                return start_daemon_background()
            deadline = time.monotonic() + DAEMON_START_RACE_WAIT_SECONDS
            while time.monotonic() < deadline:
                if stop_requested():
                    return False
                time.sleep(0.1)
                if is_daemon_running():
                    return True
            return False

        if is_daemon_running():
            return False
        if stop_requested():
            return False

        command = _same_environment_command() + ["daemon", "start"]
        system = platform.system()
        if system == "Darwin":
            command_text = " ".join(shlex.quote(value) for value in command)
            script = f'do shell script "{command_text} &> /dev/null &"'
            subprocess.Popen(
                ["osascript", "-e", script],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        elif system == "Windows":
            subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=(
                    getattr(subprocess, "DETACHED_PROCESS", 0)
                    | getattr(subprocess, "CREATE_NO_WINDOW", 0)
                ),
            )
        else:
            subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )

        deadline = time.monotonic() + DAEMON_START_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            time.sleep(0.1)
            if _socket_path().exists() or _tcp_pid_has_port():
                if is_daemon_running():
                    return True
        return False
    except Exception:
        return False
    finally:
        if owns_gate:
            try:
                gate.unlink()
            except OSError:
                pass  # intentionally silent - startup gate cleanup


__all__ = [
    "HookDaemonConnectionError",
    "is_daemon_running",
    "send_hook_request",
    "stop_requested",
    "start_daemon_background",
]
