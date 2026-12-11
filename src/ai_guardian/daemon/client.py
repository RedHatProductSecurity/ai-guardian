"""
Thin client for communicating with the ai-guardian daemon.

Used by hook invocations to forward requests to the running daemon
instead of processing them in-process.
"""

import json
import logging
import os
import platform
import shlex
import socket
import subprocess
import time
import ipaddress
from typing import Optional, Tuple
from urllib.parse import urlparse

from ai_guardian.daemon import get_pid_path, get_socket_path, is_pid_alive
from ai_guardian.daemon.rest_transport import (
    DaemonConnectionError,
    TLSOptions,
    open_daemon_request,
)
from ai_guardian.daemon.protocol import (
    decode_message,
    encode_message,
    make_hook_request,
    make_ml_detect_request,
    make_pause_dir,
    make_pause_session,
    make_ping,
    make_resume_dir,
    make_resume_session,
    make_sdk_check,
    make_shutdown,
    make_status_request,
    make_support_request,
    make_reload_config,
    make_subscribe,
)

logger = logging.getLogger(__name__)

DAEMON_START_TIMEOUT_SECONDS = 10.0
DAEMON_START_RACE_WAIT_SECONDS = 2.0


def _remote_url_configured() -> bool:
    """Return whether a remote daemon URL was explicitly configured."""
    return bool(os.environ.get("AI_GUARDIAN_DAEMON_URL"))


def _get_remote_url() -> Optional[Tuple[str, str, int, Optional[str]]]:
    """Parse AI_GUARDIAN_DAEMON_URL env var for remote daemon connectivity.

    Returns:
        (scheme, host, port, auth_token) or None if env var is not set.
        HTTPS is required for non-loopback hosts.
    """
    url = os.environ.get("AI_GUARDIAN_DAEMON_URL")
    if not url:
        return None

    try:
        parsed = urlparse(url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port
    except ValueError:
        logger.warning("Invalid daemon URL; check the endpoint and port")
        return None

    if parsed.scheme not in ("http", "https"):
        logger.warning(
            "Unsupported daemon URL scheme; use http:// locally or https:// remotely"
        )
        return None

    try:
        is_loopback = ipaddress.ip_address(host).is_loopback
    except ValueError:
        is_loopback = host.lower() in {"localhost", "localhost.localdomain"}
    if parsed.scheme == "http" and not is_loopback:
        logger.warning(
            "Refusing insecure HTTP daemon URL for non-loopback host; configure HTTPS"
        )
        return None
    from ai_guardian.daemon import DEFAULT_REST_PORT

    port = port or DEFAULT_REST_PORT

    auth_token = None
    if parsed.username:
        auth_token = parsed.username
    elif os.environ.get("AI_GUARDIAN_AUTH_TOKEN"):
        auth_token = os.environ["AI_GUARDIAN_AUTH_TOKEN"]

    return (parsed.scheme, host, port, auth_token)


def _send_remote(path, data, timeout=5.0, *, raise_errors=False):
    """Send a request to the remote daemon via HTTP REST API.

    Args:
        path: REST API path (e.g., "/api/hook")
        data: Request body dict (JSON-serialized)
        timeout: HTTP request timeout in seconds

    Returns:
        dict or None: Response data, or None on failure
    """
    remote = _get_remote_url()
    if not remote:
        return None

    scheme, host, port, auth_token = remote
    address = f"[{host}]" if ":" in host else host
    url = f"{scheme}://{address}:{port}{path}"

    response_opened = False
    try:
        from urllib.request import Request

        payload = json.dumps(data).encode("utf-8")
        req = Request(url, data=payload, method="POST")
        req.add_header("Content-Type", "application/json")
        if auth_token:
            req.add_header("Authorization", f"Bearer {auth_token}")

        with open_daemon_request(
            req, timeout=timeout, tls=_remote_tls_options()
        ) as resp:
            response_opened = True
            return json.loads(resp.read().decode("utf-8"))
    except DaemonConnectionError as exc:
        setattr(
            exc,
            "request_accepted",
            bool(getattr(exc, "request_accepted", False) or response_opened),
        )
        if raise_errors:
            raise
        logger.warning("%s", exc)
        return None
    except Exception as exc:
        setattr(exc, "request_accepted", response_opened or hasattr(exc, "code"))
        if raise_errors:
            raise
        logger.debug("Remote daemon request failed")
        return None


def _remote_tls_options() -> TLSOptions:
    return TLSOptions.from_config(
        {
            "ca_file": os.environ.get("AI_GUARDIAN_DAEMON_CA_FILE", ""),
            "server_name": os.environ.get("AI_GUARDIAN_DAEMON_SERVER_NAME", ""),
            "certificate_sha256": os.environ.get("AI_GUARDIAN_DAEMON_CERT_SHA256", ""),
        }
    )


def _is_daemon_running_remote():
    """Check if a remote daemon is reachable via /api/health.

    Returns:
        bool: True if remote daemon responds with status ok
    """
    remote = _get_remote_url()
    if not remote:
        return False

    scheme, host, port, _token = remote
    address = f"[{host}]" if ":" in host else host
    url = f"{scheme}://{address}:{port}/api/health"

    try:
        from urllib.request import Request

        req = Request(url, method="GET")
        with open_daemon_request(req, timeout=2.0, tls=_remote_tls_options()) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return data.get("status") == "ok"
    except DaemonConnectionError as exc:
        logger.warning("%s", exc)
        return False
    except Exception:
        return False


def is_daemon_running():
    """Check if the daemon is running by testing PID file and socket connectivity.

    When AI_GUARDIAN_DAEMON_URL is set, checks the remote daemon via HTTP
    instead of local PID file and socket.

    Returns:
        bool: True if daemon is running and responsive
    """
    if _remote_url_configured():
        return _is_daemon_running_remote()

    pid_path = get_pid_path()
    pid = None
    try:
        if pid_path.exists():
            pid_info = json.loads(pid_path.read_text())
            candidate = pid_info.get("pid")
            if isinstance(candidate, int) and not isinstance(candidate, bool):
                pid = candidate
    except (json.JSONDecodeError, OSError, TypeError, ValueError, AttributeError):
        # The Unix socket is authoritative for local liveness. A malformed
        # PID file must not make a healthy daemon appear stopped.
        logger.warning("Daemon PID file is invalid; checking socket directly")

    try:
        if pid is not None and (not pid or not is_pid_alive(pid)):
            return False

        # Verify socket connectivity with a ping
        sock = _connect(timeout=1.0)
        if sock is None:
            return False

        try:
            sock.sendall(encode_message(make_ping()))
            response = decode_message(sock, timeout=1.0)
            return response.get("type") == "pong"
        finally:
            sock.close()

    except Exception:
        return False


def send_hook_request(hook_data, timeout=2.0, *, raise_errors=False):
    """Send hook data to daemon and get response.

    When AI_GUARDIAN_DAEMON_URL is set, forwards via HTTP POST to /api/hook.

    Args:
        hook_data: Parsed JSON hook data from IDE
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: Response with 'output' and 'exit_code', or None on failure
    """
    data = {**hook_data, "_daemon_cwd": os.getcwd()}
    run_id = os.environ.get("AI_GUARDIAN_RUN_ID")
    if run_id:
        data["_ai_guardian_run_id"] = run_id

    if _remote_url_configured():
        if raise_errors:
            return _send_remote("/api/hook", data, timeout=timeout, raise_errors=True)
        return _send_remote("/api/hook", data, timeout=timeout)

    request_accepted = False
    try:
        sock = _connect(timeout)
        if sock is None:
            return None

        try:
            request = make_hook_request(data)
            # A failed send is ambiguous after the socket is connected; the
            # daemon may have accepted a partial request already.
            request_accepted = True
            sock.sendall(encode_message(request))
            response = decode_message(sock, timeout=timeout)

            if response.get("type") == "response":
                data = response.get("data")
                if isinstance(data, dict):
                    return data
                error = ValueError("invalid daemon response payload")
                setattr(error, "request_accepted", True)
                raise error
            error = ValueError("invalid daemon response envelope")
            setattr(error, "request_accepted", True)
            raise error
        finally:
            sock.close()

    except (socket.error, socket.timeout, ConnectionError, ValueError) as exc:
        setattr(exc, "request_accepted", request_accepted)
        if raise_errors:
            raise
        return None
    except Exception as e:
        setattr(e, "request_accepted", request_accepted)
        if raise_errors:
            raise
        logger.debug(f"Daemon request failed: {e}")
        return None


def send_sdk_check(check_type, data, timeout=5.0):
    """Send an SDK security check to the daemon.

    When AI_GUARDIAN_DAEMON_URL is set, forwards via HTTP POST to /api/check.

    Args:
        check_type: "content", "file", "command", "image", "sanitize",
            "sanitize_image", or "violations"
        data: Check-specific parameters
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: Response with check results, or None on failure
    """
    if _remote_url_configured():
        payload = {"check_type": check_type, **data}
        return _send_remote("/api/check", payload, timeout=timeout)

    try:
        sock = _connect(timeout)
        if sock is None:
            return None

        try:
            request = make_sdk_check(check_type, data)
            sock.sendall(encode_message(request))
            response = decode_message(sock, timeout=timeout)

            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()

    except (socket.error, socket.timeout, ConnectionError, ValueError):
        return None
    except Exception as e:
        logger.debug(f"SDK check request failed: {e}")
        return None


def send_engine_test(engine_name, text, use_pattern_server=False, timeout=30.0):
    """Send engine test request to the daemon.

    Routes the scan through the daemon process so listen mode is used
    for engines that support it (e.g. leaktk).

    Args:
        engine_name: Scanner engine preset name
        text: Content string to scan
        use_pattern_server: Resolve pattern-server config path
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: EngineTestResult as dict, or None on failure
    """
    try:
        sock = _connect(timeout)
        if sock is None:
            return None

        try:
            from ai_guardian.daemon.protocol import make_engine_test

            request = make_engine_test(engine_name, text, use_pattern_server)
            sock.sendall(encode_message(request))
            response = decode_message(sock, timeout=timeout)

            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()

    except (socket.error, socket.timeout, ConnectionError, ValueError):
        return None
    except Exception as e:
        logger.debug("Engine test request failed: %s", e)
        return None


def _read_pid_from_file():
    """Read daemon PID from PID file.

    Returns:
        int or None: The PID, or None if unreadable
    """
    from ai_guardian.daemon import get_pid_path

    pid_path = get_pid_path()
    try:
        if pid_path.exists():
            return json.loads(pid_path.read_text()).get("pid")
    except (json.JSONDecodeError, OSError):
        pass
    return None


def wait_for_process_death(pid, timeout=5.0):
    """Wait for a process to exit.

    Args:
        pid: Process ID to wait for
        timeout: Maximum seconds to wait

    Returns:
        bool: True if process died within timeout
    """
    from ai_guardian.daemon import is_pid_alive

    if pid is None:
        return True
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not is_pid_alive(pid):
            return True
        time.sleep(0.1)
    return not is_pid_alive(pid)


def send_shutdown(timeout=2.0):
    """Send shutdown request to the daemon.

    Args:
        timeout: Connection + response timeout in seconds

    Returns:
        bool: True if shutdown was acknowledged
    """
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return False

        try:
            sock.sendall(encode_message(make_shutdown()))
            response = decode_message(sock, timeout=timeout)
            return response.get("type") == "response"
        finally:
            sock.close()
    except Exception:
        return False


def send_status_request(timeout=2.0):
    """Request daemon status/stats.

    Args:
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: Daemon stats, or None on failure
    """
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None

        try:
            sock.sendall(encode_message(make_status_request()))
            response = decode_message(sock, timeout=timeout)
            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()
    except Exception:
        return None


def send_support_request(job_id=None, timeout=5.0):
    """Use local IPC only; never redirect diagnostics to an environment URL."""
    from ai_guardian.reporting.remote_support import SupportCollectionError

    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            raise DaemonConnectionError("Local daemon IPC unavailable")
        try:
            request = make_support_request(job_id)
            if sock.family in (socket.AF_INET, socket.AF_INET6):
                from ai_guardian.daemon import get_auth_token_path
                from ai_guardian.storage import check_storage_file

                token_path = get_auth_token_path()
                check_storage_file(token_path, private=True)
                request["auth_token"] = token_path.read_text(encoding="utf-8").strip()
            sock.sendall(encode_message(request))
            response = decode_message(sock, timeout=timeout)
        finally:
            sock.close()
        if not isinstance(response, dict) or response.get("type") != "response":
            raise ValueError("Invalid support response envelope")
        data = response.get("data")
        if not isinstance(data, dict):
            raise ValueError("Invalid support response data")
        if data.get("error_code") == "unauthorized":
            raise SupportCollectionError(
                "Authentication failed for local daemon IPC diagnostics. Nothing was sent."
            )
        if "error" in data:
            raise SupportCollectionError(
                "This local daemon does not support IPC diagnostics. Restart or upgrade "
                "the local daemon. Nothing was sent."
            )
        return data
    except (OSError, ConnectionError, ValueError) as exc:
        if isinstance(exc, SupportCollectionError):
            raise
        raise DaemonConnectionError("Local daemon IPC unavailable or invalid") from None


def send_reload_config(timeout=2.0):
    """Request daemon to reload its configuration.

    Args:
        timeout: Connection + response timeout in seconds

    Returns:
        bool: True if reload was acknowledged
    """
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return False

        try:
            sock.sendall(encode_message(make_reload_config()))
            response = decode_message(sock, timeout=timeout)
            return response.get("type") == "response"
        finally:
            sock.close()
    except Exception:
        return False


def send_pause_dir(directory, minutes=0, timeout=2.0):
    """Pause scanning for a specific project directory.

    Args:
        directory: Absolute path of the project directory
        minutes: Pause duration in minutes. 0 = indefinite.
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: Response data, or None on failure
    """
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None

        try:
            sock.sendall(encode_message(make_pause_dir(directory, minutes)))
            response = decode_message(sock, timeout=timeout)
            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()
    except Exception:
        return None


def send_resume_dir(directory, timeout=2.0):
    """Resume scanning for a specific project directory.

    Args:
        directory: Absolute path of the project directory
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: Response data, or None on failure
    """
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None

        try:
            sock.sendall(encode_message(make_resume_dir(directory)))
            response = decode_message(sock, timeout=timeout)
            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()
    except Exception:
        return None


def send_pause_session(session_key, minutes=0, timeout=2.0):
    """Pause a currently active hook session by its daemon-reported key."""
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None
        try:
            sock.sendall(encode_message(make_pause_session(session_key, minutes)))
            response = decode_message(sock, timeout=timeout)
            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()
    except Exception:
        return None


def send_resume_session(session_key, timeout=2.0):
    """Resume a currently active hook session by its daemon-reported key."""
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None
        try:
            sock.sendall(encode_message(make_resume_session(session_key)))
            response = decode_message(sock, timeout=timeout)
            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()
    except Exception:
        return None


def send_ml_detect(content, source_type="user_prompt", timeout=2.0):
    """Send ML detection request to daemon.

    Args:
        content: Text to classify for prompt injection
        source_type: "user_prompt" or "file_content"
        timeout: Connection + response timeout in seconds

    Returns:
        dict or None: Detection result with 'available', 'is_injection',
                      'confidence', etc., or None if daemon unreachable
    """
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None

        try:
            sock.sendall(encode_message(make_ml_detect_request(content, source_type)))
            response = decode_message(sock, timeout=timeout)
            if response.get("type") == "response":
                return response.get("data")
            return None
        finally:
            sock.close()
    except Exception:
        return None


def connect_subscriber(timeout=2.0):
    """Connect to daemon as a push event subscriber (#650).

    Returns a connected socket that receives length-prefixed JSON event
    messages whenever daemon state changes. Caller owns the socket and
    must close it when done.

    Returns:
        socket.socket or None: Subscribed socket, or None on failure
    """
    sock = None
    try:
        sock = _connect(timeout=timeout)
        if sock is None:
            return None

        sock.sendall(encode_message(make_subscribe()))
        response = decode_message(sock, timeout=timeout)

        if (
            response.get("type") == "response"
            and response.get("data", {}).get("status") == "subscribed"
        ):
            return sock

        sock.close()
        return None
    except Exception:
        if sock:
            try:
                sock.close()
            except OSError:
                pass
        return None


def start_daemon_background(rest_host=None, rest_port=None):
    """Start daemon as a background process for lazy start in auto mode.

    Respects the stop-requested marker written by ``daemon stop``.
    Skips auto-start when AI_GUARDIAN_DAEMON_URL is set (remote daemon
    is managed externally).

    Args:
        rest_host: Optional REST API listener host override.
        rest_port: Optional REST API listener port override.

    Returns:
        bool: True if daemon started successfully
    """
    if _remote_url_configured():
        logger.debug("Remote daemon URL configured, skipping auto-start")
        return False

    try:
        # Honour explicit stop — don't auto-restart (#775)
        from ai_guardian.daemon import get_state_dir

        marker = get_state_dir() / "daemon.stop-requested"
        if marker.exists():
            logger.debug("Skipping auto-start: stop-requested marker present")
            return False

        startup_gate = get_state_dir() / "daemon.starting"
        try:
            startup_gate.parent.mkdir(parents=True, exist_ok=True)
            descriptor = os.open(
                startup_gate,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            os.write(descriptor, str(os.getpid()).encode())
            os.close(descriptor)
            owns_startup_gate = True
        except FileExistsError:
            try:
                owner = int(startup_gate.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                owner = None
            if owner is None or not is_pid_alive(owner):
                try:
                    startup_gate.unlink()
                except OSError:
                    return False
                return start_daemon_background(rest_host=rest_host, rest_port=rest_port)
            # Another short-lived hook owns startup. Give its daemon a bounded
            # chance to become ready instead of launching a competing process.
            for _ in range(int(DAEMON_START_RACE_WAIT_SECONDS / 0.1)):
                time.sleep(0.1)
                if is_daemon_running():
                    return True
            return False
        except OSError:
            return False

        try:
            if is_daemon_running():
                logger.warning("Daemon already running, refusing to start duplicate")
                return False

            # Find the ai-guardian command
            cmd = _find_executable()
            daemon_cmd = cmd + ["daemon", "start"]
            if rest_host is not None:
                daemon_cmd.extend(["--host", str(rest_host)])
            if rest_port is not None:
                daemon_cmd.extend(["--port", str(rest_port)])
            logger.info(f"Starting daemon: {' '.join(daemon_cmd)}")

            # Start detached daemon process
            if platform.system() == "Darwin":
                # On macOS, use osascript to launch with GUI session access
                # so the system tray icon can attach to the menu bar
                cmd_str = " ".join(shlex.quote(arg) for arg in daemon_cmd)
                script = f'do shell script "{cmd_str} &> /dev/null &"'
                subprocess.Popen(
                    ["osascript", "-e", script],
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            elif platform.system() == "Windows":
                subprocess.Popen(
                    daemon_cmd,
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
                    daemon_cmd,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    start_new_session=True,
                )

            # Wait for daemon to become ready
            sock_path = get_socket_path()
            for _ in range(int(DAEMON_START_TIMEOUT_SECONDS / 0.1)):
                time.sleep(0.1)
                if sock_path.exists() or _tcp_pid_has_port():
                    if is_daemon_running():
                        logger.info("Daemon started in background")
                        return True

            logger.warning(
                "Daemon start timed out after %.0fs", DAEMON_START_TIMEOUT_SECONDS
            )
            return False
        finally:
            if owns_startup_gate:
                try:
                    startup_gate.unlink()
                except OSError:
                    pass  # intentionally silent — startup gate cleanup

    except Exception as e:
        logger.debug(f"Failed to start daemon: {e}")
        return False


def _connect(timeout):
    """Connect to daemon socket (Unix or TCP).

    Args:
        timeout: Connection timeout in seconds

    Returns:
        socket.socket or None: Connected socket, or None on failure
    """
    if platform.system() == "Windows":
        return _connect_tcp(timeout)
    return _connect_unix(timeout)


def _connect_unix(timeout):
    """Connect to Unix domain socket."""
    sock_path = get_socket_path()
    if not sock_path.exists():
        return None

    try:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(str(sock_path))
        return sock
    except (socket.error, OSError):
        return None


def _connect_tcp(timeout):
    """Connect to TCP socket (read port from PID file)."""
    pid_path = get_pid_path()
    if not pid_path.exists():
        return None

    try:
        pid_info = json.loads(pid_path.read_text())
        port = pid_info.get("port")
        if not port:
            return None

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        sock.connect(("127.0.0.1", port))
        return sock
    except (socket.error, OSError, json.JSONDecodeError):
        return None


def _find_executable():
    """Find the ai-guardian command.

    Returns:
        list: Command to invoke ai-guardian
    """
    from ai_guardian.daemon import get_executable_command

    return get_executable_command()


def _tcp_pid_has_port():
    """Check if PID file contains a TCP port (for Windows)."""
    try:
        pid_path = get_pid_path()
        if not pid_path.exists():
            return False
        pid_info = json.loads(pid_path.read_text())
        return "port" in pid_info
    except Exception:
        return False
