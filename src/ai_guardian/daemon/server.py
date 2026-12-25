"""
Daemon server for ai-guardian.

Listens on a Unix domain socket (or TCP on Windows), accepts hook requests,
processes them via process_hook_data(), and manages lifecycle including
idle timeout and graceful shutdown.
"""

import json
import logging
import math
import os
import platform
import signal
import socket
import threading
from pathlib import Path
from typing import Any, Dict

from ai_guardian.daemon import (
    get_pid_path,
    get_socket_path,
    is_pid_alive,
    is_pid_active,
)
from ai_guardian.daemon.protocol import (
    decode_message,
    encode_message,
    make_event,
    make_pong,
    make_response,
)
from ai_guardian.daemon.state import DaemonState
from ai_guardian.constants import HookEvent
from ai_guardian.sdk import ImageProcessingError, SecurityViolation
from ai_guardian.storage import (
    StorageError,
    check_storage_directory,
    check_storage_file,
    make_private_directory,
)

logger = logging.getLogger(__name__)

IDLE_CHECK_INTERVAL = 60  # seconds


# Kept as module-level alias for backward compatibility
_is_pid_alive = is_pid_alive


def track_hook_session(state, hook_data, cwd=None):
    """Track hook sessions only when an adapter supplies a stable identity.

    Project-directory and time-based fallbacks are intentionally not used:
    they would make concurrent sessions appear to be one session.
    """
    try:
        from ai_guardian.hook_processing import detect_adapter

        adapter = detect_adapter(hook_data)
        normalized = adapter.normalize_input(hook_data)
        session_id = normalized.session_id
        if (
            not isinstance(session_id, str)
            or not session_id
            or len(session_id) > 512
            or not session_id.isprintable()
        ):
            return None

        session_key = f"{adapter.__class__.__name__}:{session_id}"
        if normalized.event == HookEvent.SESSION_END:
            state.end_session(session_key)
            return session_key

        project_dir = cwd or normalized.working_dir or hook_data.get("cwd")
        from ai_guardian.sessions.base import resolve_session_title

        title = resolve_session_title(
            explicit=[
                hook_data.get(key)
                for key in (
                    "session_name",
                    "session_title",
                    "title",
                    "sessionTitle",
                    "customTitle",
                    "aiTitle",
                )
            ]
        )
        state.record_session_activity(
            session_key,
            session_id,
            adapter.name,
            project_dir=project_dir,
            session_title=title,
        )
        return session_key
    except Exception:
        logger.warning("Unable to track stable hook session identity", exc_info=True)
        return None


def handle_paused_otel(state, hook_data, cwd=None):
    """Track session observability while daemon is paused (#2034, #2190).

    Extracted so both the socket server and REST API can share this logic.
    """
    session_id = hook_data.get("session_id")
    if not session_id:
        return
    event_name = hook_data.get("hook_event_name") or hook_data.get("hookEventName", "")
    is_opencode_session_end = (
        isinstance(event_name, str)
        and event_name.lower() == "session.end"
        and hook_data.get("hook_source") == "opencode"
    )
    try:
        if event_name == "SessionEnd" or is_opencode_session_end:
            token_usage = None
            adapter_name = None
            try:
                from ai_guardian.hook_processing import detect_adapter

                adapter_name = detect_adapter(hook_data).name
            except Exception:
                pass
            try:
                from ai_guardian.scanners.transcript.common import (
                    parse_hook_token_usage,
                )

                token_usage = parse_hook_token_usage(
                    hook_data, adapter_name=adapter_name
                )
            except Exception:
                pass
            state.flush_otel_emitter(
                session_id,
                adapter_name=adapter_name,
                token_usage=token_usage,
            )
            state.finalize_hook_trace(
                session_id,
                token_usage=token_usage,
                usage_available=token_usage is not None,
            )
            return

        adapter_name = None
        project_name = None
        adapter = None
        try:
            from ai_guardian.hook_processing import detect_adapter

            adapter = detect_adapter(hook_data)
            adapter_name = adapter.name
        except Exception:
            pass
        try:
            from ai_guardian.config.utils import get_project_name

            if cwd:
                project_name = get_project_name(cwd)
        except Exception:
            pass
        if adapter is not None:
            normalized = adapter.normalize_input(hook_data)
            state.record_hook_trace_event(
                hook_data,
                normalized,
                {"output": None, "exit_code": 0},
                adapter=adapter,
            )

        emitter = state.get_otel_emitter(session_id)
        if not emitter:
            return
        emitter.record_session_start(
            adapter_name=adapter_name,
            project_name=project_name,
        )
    except Exception:
        logger.debug("Paused OTEL handling failed (non-fatal)", exc_info=True)


def handle_sdk_check(state, data, *, middleware_handler=None):
    """Process an SDK check for both socket and REST daemon transports."""
    import base64

    state.record_activity()
    check_type = data.get("check_type", "")

    try:
        if check_type == "middleware":
            if middleware_handler is None:
                return {"error": "middleware checks are unavailable"}
            return {"data": middleware_handler(data)}

        from ai_guardian.sdk import RunContext, _DirectSession
        from ai_guardian.scanners.image_scanner import MAX_IMAGE_BYTES

        session = _DirectSession(config=state.get_config())

        if check_type == "content":
            result = session.check_content(
                data.get("text", ""),
                filename=data.get("filename", "input"),
            )
        elif check_type == "file":
            result = session.check_file(
                data.get("file_path", ""),
                content=data.get("content"),
            )
        elif check_type == "command":
            result = session.check_command(data.get("command", ""))
        elif check_type == "image":
            image_payload = data.get("image_base64")
            if not isinstance(image_payload, str):
                raise ImageProcessingError("image payload is missing")
            try:
                image_data = base64.b64decode(
                    image_payload.encode("ascii"), validate=True
                )
            except (ValueError, UnicodeEncodeError) as exc:
                raise ImageProcessingError("image payload is invalid") from exc
            if len(image_data) > MAX_IMAGE_BYTES:
                raise ImageProcessingError("image payload exceeds the maximum size")
            context = RunContext(run_id=data["run_id"]) if data.get("run_id") else None
            result = session.check_image(image_data, context=context)
        elif check_type == "sanitize":
            sanitized = session.sanitize(data.get("text", ""))
            return {"data": sanitized}
        elif check_type == "sanitize_image":
            image_payload = data.get("image_base64")
            if not isinstance(image_payload, str):
                raise ImageProcessingError("image payload is missing")
            try:
                image_data = base64.b64decode(
                    image_payload.encode("ascii"), validate=True
                )
            except (ValueError, UnicodeEncodeError) as exc:
                raise ImageProcessingError("image payload is invalid") from exc
            if len(image_data) > MAX_IMAGE_BYTES:
                raise ImageProcessingError("image payload exceeds the maximum size")
            sanitized = session.sanitize_image(
                image_data,
                redact_strategy=data.get("redact_strategy", "blackout"),
                context=(
                    RunContext(run_id=data["run_id"]) if data.get("run_id") else None
                ),
            )
            sanitized = dict(sanitized)
            sanitized["sanitized_image"] = base64.b64encode(
                sanitized["sanitized_image"]
            ).decode("ascii")
            return {"data": sanitized}
        elif check_type == "violations":
            violations = session.get_violations(
                tool_use_id=data.get("tool_use_id"),
                session_id=data.get("session_id"),
                violation_type=data.get("violation_type"),
                limit=data.get("limit", 50),
            )
            return {"data": {"violations": violations}}
        else:
            return {"error": f"Unknown check_type: {check_type}"}

        return {
            "data": {
                "blocked": result.blocked,
                "detected": result.detected,
                "violation_type": result.violation_type,
                "violation_id": result.violation_id,
                "message": result.message,
                "details": result.details,
            }
        }
    except SecurityViolation as exc:
        result = exc.result
        return {
            "data": {
                "blocked": result.blocked,
                "detected": result.detected,
                "violation_type": result.violation_type,
                "violation_id": result.violation_id,
                "message": result.message,
                "details": result.details,
            }
        }
    except ImageProcessingError as exc:
        logger.error("SDK image operation failed")
        return {"error": str(exc)}
    except Exception as exc:
        if check_type in {"image", "sanitize_image"}:
            logger.error("SDK image operation failed")
            return {"error": "image processing failed"}
        logger.error("SDK check failed", exc_info=True)
        return {"error": str(exc)}


class DaemonServer:
    """Long-running daemon server for ai-guardian."""

    def __init__(
        self,
        idle_timeout=0.0,
        use_tcp=False,
        enable_rest_api=True,
        *,
        rest_host=None,
        rest_port=None,
    ):
        """Initialize daemon server.

        Args:
            idle_timeout: Seconds of inactivity before auto-stop (0 to disable)
            use_tcp: Force TCP mode (auto-detected on Windows)
            enable_rest_api: Enable REST API for tray/remote queries
            rest_host: Optional REST API listener host override
            rest_port: Optional REST API listener port override
        """
        self._use_tcp = use_tcp or (platform.system() == "Windows")
        self._enable_rest_api = enable_rest_api
        self._rest_host_override = rest_host
        self._rest_port_override = rest_port
        self._server_socket = None
        self._running = False
        self._shutdown_event = threading.Event()
        self._ready_event = threading.Event()
        self._stop_lock = threading.Lock()
        self._rest_api = None
        self._rest_port = 0
        self._rest_error = ""
        self._tcp_port = 0
        self._ipc_support_token = None
        self.state = DaemonState(idle_timeout=idle_timeout)
        from ai_guardian.daemon.support import SupportJobs

        self._support_jobs = SupportJobs(self.state, socket.gethostname())

        # Push notification subscribers (#650)
        self._subscribers = []
        self._subscribers_lock = threading.Lock()
        self.state.add_state_observer(self._broadcast_event)

        from ai_guardian.daemon import set_daemon_state

        set_daemon_state(self.state)

    def start(self):
        """Start the daemon server (blocking).

        Sets up signal handlers, creates socket, and enters accept loop.
        The daemon runs headless — use 'ai-guardian tray' for the system
        tray client.
        """
        from ai_guardian.daemon.path_env import ensure_scanner_path

        ensure_scanner_path()

        self._acquire_pid_lock()
        try:
            self._cleanup_stale()
            self._setup_signals()
            self._server_socket = self._setup_socket()
            self._running = True

            # Record source file mtime for dev-mode auto-restart (#1223)
            self.state.record_source_mtime()

            if self._enable_rest_api:
                self._start_rest_api()

            # Write PID file once with all info (pid, rest_port, name, tcp_port)
            self._write_pid_file()

            idle_thread = threading.Thread(
                target=self._idle_check_loop, daemon=True, name="idle-checker"
            )
            idle_thread.start()

            sock_info = self._socket_info()
            name_info = f", name={self._name}" if hasattr(self, "_name") else ""
            logger.info(f"Daemon started (pid {os.getpid()}, {sock_info}{name_info})")
            print(
                f"ai-guardian daemon started (pid {os.getpid()}, {sock_info}{name_info})"
            )
            if self._enable_rest_api and not self._rest_port:
                print(f"IPC: running; REST API: unavailable — {self._rest_error}")
            print("Use 'ai-guardian tray' to start the system tray client")

            self._ready_event.set()

            try:
                self._accept_loop()
            except Exception as e:
                logger.error(f"Daemon accept loop error: {e}")
        finally:
            if self._running:
                self.stop()
            else:
                # Startup failed before this instance became the daemon. Do
                # not remove state files belonging to an existing daemon.
                self._release_pid_lock()

    def stop(self):
        """Graceful shutdown (idempotent, thread-safe)."""
        with self._stop_lock:
            if not self._running:
                # start() may have created state files before setting
                # _running — clean them up even on the early-return path
                self._cleanup_state_files()
                return
            self._running = False

        self._shutdown_event.set()
        self._support_jobs.close()
        logger.info("Daemon shutting down...")

        from ai_guardian.daemon import set_daemon_state

        set_daemon_state(None)

        # Flush pending session state to disk before cleanup (#592)
        try:
            self.state.flush_sessions()
        except Exception as e:
            logger.debug(f"Error flushing session state: {e}")

        # Stop persistent listen-mode process (#1590)
        try:
            self.state.stop_listen_manager()
        except Exception as e:
            logger.debug(f"Error stopping listen manager: {e}")

        # Close all subscriber connections (#650)
        with self._subscribers_lock:
            for sock in self._subscribers:
                try:
                    sock.close()
                except OSError:
                    pass
            self._subscribers.clear()

        # Close server socket to unblock accept()
        if self._server_socket:
            try:
                self._server_socket.close()
            except OSError:
                pass  # intentionally silent — daemon comm best-effort
            self._server_socket = None

        # Stop REST API before removing files
        if self._rest_api:
            try:
                self._rest_api.stop()
            except Exception:
                pass  # intentionally silent — cleanup best-effort

        self._cleanup_state_files()
        logger.info("Daemon stopped")

    def _cleanup_state_files(self):
        """Remove socket, PID, and lock files (idempotent).

        PID is deleted first so that _cleanup_stale() in a concurrently starting
        daemon sees no PID file and skips the recycled-PID path. The client-side
        restart loop also uses PID existence as the authoritative "old daemon is
        fully gone" signal, so deleting it first narrows the race window.
        """
        get_pid_path().unlink(missing_ok=True)
        if not self._use_tcp:
            get_socket_path().unlink(missing_ok=True)
        self._release_pid_lock()

    def _release_pid_lock(self):
        """Release this process's startup lock without touching another lock."""
        lock_path = getattr(self, "_lock_path", None)
        if not lock_path:
            return
        try:
            lock_pid = int(Path(lock_path).read_text().strip())
        except (ValueError, OSError):
            lock_pid = None
        if lock_pid == os.getpid():
            try:
                os.unlink(lock_path)
            except OSError:
                pass  # intentionally silent — cleanup best-effort
        self._lock_path = None

    def _setup_socket(self):
        """Create and bind the server socket."""
        if self._use_tcp:
            return self._setup_tcp_socket()
        return self._setup_unix_socket()

    def _setup_unix_socket(self):
        """Create Unix domain socket."""
        sock_path = get_socket_path()
        make_private_directory(sock_path.parent)

        # Never unlink a socket that still answers. This protects a running
        # daemon when its PID file was removed or corrupted during shutdown
        # or an interrupted write.
        if sock_path.exists():
            if self._is_old_daemon_responsive():
                raise RuntimeError(
                    "Daemon is already running but its PID file is missing or invalid. "
                    "Stop it first with: ai-guardian daemon reset"
                )
            sock_path.unlink()

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(str(sock_path))
        sock.listen(5)
        sock.settimeout(1.0)  # Allow periodic shutdown checks

        # Owner-only permissions
        os.chmod(str(sock_path), 0o600)
        return sock

    def _setup_tcp_socket(self):
        """Create TCP socket on localhost (Windows fallback)."""
        try:
            self._ipc_support_token = self._ensure_auth_token()
        except (OSError, ValueError):
            # Keep ordinary IPC available, but deny diagnostics without a
            # private per-user token. This does not depend on REST startup.
            logger.warning("IPC support diagnostics unavailable: token storage failed")
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))  # OS assigns port
        sock.listen(5)
        sock.settimeout(1.0)

        self._tcp_port = sock.getsockname()[1]
        logger.info(f"TCP socket bound to 127.0.0.1:{self._tcp_port}")
        return sock

    def _accept_loop(self):
        """Main accept loop — blocks until stop() is called."""
        server_socket = self._server_socket
        if server_socket is None:
            return
        while self._running:
            try:
                client_sock, addr = server_socket.accept()
                thread = threading.Thread(
                    target=self._handle_client,
                    args=(client_sock,),
                    daemon=True,
                    name="client-handler",
                )
                thread.start()
            except socket.timeout:
                continue  # Check self._running
            except OSError:
                if self._running:
                    logger.error("Socket accept error")
                break

    def _handle_client(self, client_sock):
        """Handle a single client connection."""
        is_subscriber = False
        try:
            request = decode_message(client_sock, timeout=5.0)
            msg_type = request.get("type", "")

            if msg_type == "hook":
                response_data = self._handle_hook_request(request.get("data", {}))
                response = make_response(response_data)
            elif msg_type == "ping":
                response = make_pong()
            elif msg_type == "shutdown":
                response = make_response({"status": "shutting_down"})
                client_sock.sendall(encode_message(response))
                client_sock.close()
                self.stop()
                return
            elif msg_type == "subscribe":
                response = make_response({"status": "subscribed"})
                client_sock.sendall(encode_message(response))
                self._add_subscriber(client_sock)
                is_subscriber = True
                return
            elif msg_type == "status":
                stats = self.state.get_stats()
                stats.update(self._rest_status_fields())
                status_data = request.get("data") or {}
                if isinstance(status_data, dict) and status_data.get("project_dir"):
                    stats["middleware_pause"] = self.state.get_pause_status(
                        status_data["project_dir"]
                    )
                response = make_response(stats)
            elif msg_type in {"support_start", "support_get"}:
                import secrets

                data = request.get("data", {})
                token = request.get("auth_token")
                expected_token = self._ipc_support_token
                authorized = not self._use_tcp or (
                    isinstance(expected_token, str)
                    and bool(expected_token)
                    and isinstance(token, str)
                    and token.isascii()
                    and secrets.compare_digest(token, expected_token)
                )
                if not authorized:
                    response = make_response(
                        {"status": "error", "error_code": "unauthorized"}
                    )
                elif msg_type == "support_start" and data == {}:
                    self._support_jobs.name = getattr(
                        self, "_name", self._support_jobs.name
                    )
                    response = make_response(self._support_jobs.start())
                elif (
                    msg_type == "support_get"
                    and isinstance(data, dict)
                    and set(data) == {"job_id"}
                    and isinstance(data["job_id"], str)
                ):
                    response = make_response(self._support_jobs.get(data["job_id"]))
                else:
                    response = make_response(
                        {"status": "error", "error_code": "invalid_request"}
                    )
            elif msg_type == "pause":
                minutes = request.get("data", {}).get("minutes", 0)
                self.state.pause(minutes)
                response = make_response({"status": "paused", "minutes": minutes})
            elif msg_type == "resume":
                self.state.resume()
                response = make_response({"status": "resumed"})
            elif msg_type == "pause_dir":
                data = request.get("data", {})
                directory = data.get("dir", "")
                minutes = data.get("minutes", 0)
                if not directory:
                    response = make_response({"error": "dir is required"})
                else:
                    self.state.pause_dir(directory, minutes)
                    response = make_response(
                        {
                            "status": "dir_paused",
                            "dir": directory,
                            "minutes": minutes,
                        }
                    )
            elif msg_type == "resume_dir":
                data = request.get("data", {})
                directory = data.get("dir", "")
                if not directory:
                    response = make_response({"error": "dir is required"})
                else:
                    self.state.resume_dir(directory)
                    response = make_response(
                        {
                            "status": "dir_resumed",
                            "dir": directory,
                        }
                    )
            elif msg_type == "pause_session":
                data = request.get("data", {})
                session_key = data.get("session_key", "")
                minutes = data.get("minutes", 0)
                if not isinstance(session_key, str) or not session_key:
                    response = make_response(
                        {
                            "error": "session_key is required and must identify a stable hook session"
                        }
                    )
                elif (
                    not isinstance(minutes, (int, float))
                    or isinstance(minutes, bool)
                    or minutes < 0
                    or minutes > 1440
                    or not math.isfinite(minutes)
                ):
                    response = make_response(
                        {"error": "minutes must be a number between 0 and 1440"}
                    )
                elif not self.state.pause_session(session_key, minutes):
                    response = make_response(
                        {
                            "error": (
                                "session is not active; session-scoped pause requires "
                                "a stable session identity"
                            )
                        }
                    )
                else:
                    response = make_response(
                        {
                            "status": "session_paused",
                            "session_key": session_key,
                            "minutes": minutes,
                        }
                    )
            elif msg_type == "resume_session":
                data = request.get("data", {})
                session_key = data.get("session_key", "")
                if not isinstance(session_key, str) or not session_key:
                    response = make_response(
                        {
                            "error": "session_key is required and must identify a stable hook session"
                        }
                    )
                elif not self.state.resume_session(session_key):
                    response = make_response(
                        {
                            "error": (
                                "session is not active; session-scoped resume requires "
                                "a stable session identity"
                            )
                        }
                    )
                else:
                    response = make_response(
                        {"status": "session_resumed", "session_key": session_key}
                    )
            elif msg_type == "reload_config":
                self.state.force_reload_config()
                response = make_response({"status": "config_reloaded"})
            elif msg_type == "ml_detect":
                data = request.get("data", {})
                content = data.get("content", "")
                if not content:
                    response = make_response({"error": "content is required"})
                else:
                    manager = self.state.get_ml_engine_manager()
                    if manager is None:
                        ml_status = self.state.get_ml_status()
                        response = make_response(
                            {
                                "available": False,
                                "error": ml_status.get(
                                    "ml_load_error", "ML model not available"
                                ),
                            }
                        )
                    else:
                        result = manager.detect(content)
                        response = make_response(result)
            elif msg_type == "sdk_check":
                data = request.get("data", {})
                response_data = self._handle_sdk_check(data)
                response = make_response(response_data)
            elif msg_type == "engine_test":
                data = request.get("data", {})
                response_data = self._handle_engine_test(data)
                response = make_response(response_data)
            elif msg_type == "ml_status":
                response = make_response(self.state.get_ml_status())
            else:
                response = make_response({"error": f"Unknown message type: {msg_type}"})

            client_sock.sendall(encode_message(response))
        except (ConnectionError, ValueError, OSError) as e:
            logger.debug(f"Client connection error: {e}")
        except Exception as e:
            logger.error(f"Unexpected error handling client: {e}")
        finally:
            if not is_subscriber:
                try:
                    client_sock.close()
                except OSError:
                    pass  # intentionally silent — cleanup best-effort

    # --- Push notification subscribers (#650) ---

    _MAX_SUBSCRIBERS = 32

    def _add_subscriber(self, sock):
        """Register a socket for push event notifications."""
        sock.settimeout(5.0)
        with self._subscribers_lock:
            if len(self._subscribers) >= self._MAX_SUBSCRIBERS:
                logger.warning(
                    "Subscriber limit reached (%d), rejecting", self._MAX_SUBSCRIBERS
                )
                sock.close()
                return
            self._subscribers.append(sock)
            count = len(self._subscribers)
        logger.info("Subscriber connected (total: %d)", count)

    def _remove_subscriber(self, sock):
        """Remove a disconnected subscriber socket."""
        with self._subscribers_lock:
            try:
                self._subscribers.remove(sock)
            except ValueError:
                pass
        try:
            sock.close()
        except OSError:
            pass

    def _broadcast_event(self, event_type, data=None):
        """Send event to all subscribers, removing broken connections."""
        if not self._subscribers:
            return
        msg = encode_message(make_event(event_type, data))
        dead = []
        with self._subscribers_lock:
            for sock in list(self._subscribers):
                try:
                    sock.sendall(msg)
                except (OSError, socket.timeout):
                    dead.append(sock)
        for sock in dead:
            self._remove_subscriber(sock)

    def _handle_hook_request(self, hook_data):
        """Process a hook request through existing ai-guardian logic.

        Args:
            hook_data: Parsed JSON hook data from IDE

        Returns:
            dict: Response with 'output' and 'exit_code'
        """
        cwd = hook_data.pop("_daemon_cwd", None)
        workspace_unavailable = bool(
            hook_data.pop("_ai_guardian_workspace_unavailable", False)
        )
        try:
            self.state.check_project_config(cwd)
        except Exception:
            pass

        session_key = track_hook_session(self.state, hook_data, cwd)
        pause_cwd = cwd or self.state.get_session_project_dir(session_key)

        if self.state.paused:
            return self._paused_hook_response(hook_data, cwd)

        self.state.record_activity()

        # Per-directory pause (#958): skip scanning if this directory is paused
        if pause_cwd and self.state.is_dir_paused(pause_cwd):
            return self._paused_hook_response(hook_data, pause_cwd)
        if session_key and self.state.is_session_paused(session_key):
            return self._paused_hook_response(hook_data, pause_cwd)
        if workspace_unavailable:
            return {
                "output": "{}",
                "exit_code": 0,
                "_workspace_unavailable": True,
            }
        if cwd:
            from ai_guardian.config.utils import (
                set_project_dir_override,
                clear_project_dir_override,
            )

            set_project_dir_override(cwd)

        try:
            self.state.get_config()

            from ai_guardian import process_hook_data

            result = process_hook_data(hook_data, daemon_state=self.state)
        finally:
            if cwd:
                clear_project_dir_override()

        # Track stats
        exit_code = result.get("exit_code", 0)
        violation_type = result.get("_violation_type")
        if exit_code != 0 or result.get("_blocked"):
            self.state.record_blocked(violation_type=violation_type)
            # Also accept the camelCase spellings used by agents such as
            # Antigravity, whose sessions would otherwise never be marked for
            # security re-injection after a block.  Unlike derive_session_key,
            # this deliberately has no cwd/time-bucket fallback: a payload with
            # no session identity should still fall through as before.
            session_key = (
                hook_data.get("session_id")
                or hook_data.get("conversationId")
                or hook_data.get("transcript_path")
                or hook_data.get("transcriptPath")
            )
            if session_key:
                self.state.mark_security_reinject(session_key)
        elif result.get("_warning"):
            self.state.record_warning()
        elif result.get("_log_only"):
            for _ in range(result["_log_only"]):
                self.state.record_log_only()

        # Strip internal metadata before returning to client
        result.pop("_blocked", None)
        result.pop("_warning", None)
        result.pop("_log_only", None)
        result.pop("_violation_type", None)
        return result

    def _paused_hook_response(self, hook_data, cwd=None):
        """Return a paused response, still injecting security instructions.

        OTEL lifecycle events are tracked even while paused — pausing
        means stop scanning, not stop observing (#2034).
        """
        self._handle_paused_otel(hook_data, cwd)

        from ai_guardian.hook_processing import process_paused_omp_identity

        identity_response = process_paused_omp_identity(hook_data)
        if identity_response is not None:
            return identity_response

        from ai_guardian import inject_security_only

        result = inject_security_only(hook_data, daemon_state=self.state)
        return result if result is not None else {"output": "{}", "exit_code": 0}

    def _handle_paused_otel(self, hook_data, cwd):
        """Track session observability while daemon is paused (#2034, #2190)."""
        handle_paused_otel(self.state, hook_data, cwd)

    def _handle_sdk_check(self, data):
        """Process an SDK security check request.

        Calls the same detection functions as _DirectSession but within
        the daemon process, benefiting from cached config and state.

        Args:
            data: Dict with check_type and check-specific parameters

        Returns:
            dict: Result with blocked, detected, violation_type, message, details
        """
        return handle_sdk_check(
            self.state,
            data,
            middleware_handler=self._handle_middleware_check,
        )

    def _handle_middleware_check(self, data):
        """Run selected provider-content scanners for Rust middleware IPC."""
        from ai_guardian.scanners.pipeline import scan_content
        from ai_guardian.scanners.scanner_registry import ScannerName

        project_dir = data.get("project_dir")
        if project_dir:
            self.state.check_project_config(project_dir)
        pause_status = self.state.get_pause_status(project_dir)
        if pause_status.get("paused"):
            return self._middleware_paused_result(data, pause_status)

        check_to_scanner = {
            "injection": ScannerName.PROMPT_INJECTION,
            "context_poisoning": ScannerName.CONTEXT_POISONING,
            "secrets": ScannerName.SECRET,
            "pii": ScannerName.PII,
            "offensive": ScannerName.OFFENSIVE_LANGUAGE,
            "canary": ScannerName.CANARY_DETECTION,
        }
        raw_checks = data.get("checks") or []
        if not isinstance(raw_checks, list) or any(
            check not in check_to_scanner for check in raw_checks
        ):
            raise ValueError("invalid middleware scanner selection")
        selected = {check_to_scanner[check] for check in raw_checks}
        content = data.get("text", "")
        if not isinstance(content, str):
            raise ValueError("middleware content must be a string")
        config = self.state.get_config()
        scan_results = scan_content(
            content,
            config=config,
            filename="provider-content",
            source_type="provider_content",
            scanner_names=selected,
        )
        if any(result.extra.get("scan_error") for result in scan_results):
            raise RuntimeError("middleware scanner failed")
        type_aliases = {"jailbreak_detected": "jailbreak"}

        def finding_action(result):
            if result.should_block:
                return "block"
            section = (
                config.get(result.config_section, {})
                if isinstance(config, dict) and result.config_section
                else {}
            )
            if isinstance(section, dict) and isinstance(section.get("action"), str):
                return section["action"]
            extra_action = result.extra.get("action")
            if isinstance(extra_action, str):
                return extra_action
            return "warn"

        blocking = any(
            result.detected and result.should_block for result in scan_results
        )
        findings = [
            {
                "type": type_aliases.get(
                    str(result.violation_type), str(result.violation_type)
                ),
                "message": "AI Guardian finding",
                "should_block": bool(result.should_block),
                "action_taken": finding_action(result),
            }
            for result in scan_results
            if result.detected
        ]
        redacted = None
        if findings:
            from ai_guardian.scanners.sanitizer import sanitize_text

            pi_config = (
                config.get("prompt_injection") if isinstance(config, dict) else None
            )
            sanitized = sanitize_text(content, pi_config=pi_config)
            redacted = sanitized.get("sanitized_text") or sanitized.get("redacted")
        return {
            "clean": not findings,
            "blocked": blocking,
            "findings": findings,
            "redacted": redacted,
        }

    def _middleware_paused_result(self, data, pause_status):
        """Return an explicit pass-through decision for paused middleware.

        A daemon pause disables scanning; it does not disable the protected
        network path.  Middleware callers must therefore be able to continue
        clean traffic while retaining pause metadata for audit and diagnostics.
        """

        from ai_guardian.violations.decision import PolicyDecision

        project_dir = data.get("project_dir")
        correlation_id = data.get("correlation_id") or data.get("session_id")
        decision = PolicyDecision(
            event="middleware_check",
            decision="allow",
            reason="middleware_paused",
            severity="warning",
            source="daemon",
            agent="openshell-middleware",
            repository=project_dir,
            correlation_id=correlation_id,
        ).to_dict()
        audit_state = {
            key: value for key, value in pause_status.items() if value is not None
        }
        logger.warning(
            "OpenShell middleware check passed without scanning: "
            "reason_code=middleware_paused "
            "source=%s scope=%s project_dir=%s remaining_seconds=%s",
            pause_status.get("source"),
            pause_status.get("scope"),
            project_dir or "",
            pause_status.get("remaining_seconds", 0),
        )
        try:
            from ai_guardian.violations.logger import ViolationLogger

            ViolationLogger().log_violation(
                "middleware_paused",
                blocked={
                    "reason_code": "middleware_paused",
                    "pause": audit_state,
                },
                context={
                    "ide_type": "openshell-middleware",
                    "agent": "openshell",
                    "project_dir": project_dir,
                },
                severity="warning",
                policy_decision=decision,
            )
        except Exception:  # pragma: no cover - audit must not alter denial
            logger.critical(
                "Failed to persist middleware pause audit record", exc_info=True
            )
        return {
            "clean": True,
            "blocked": False,
            "findings": [],
            "redacted": None,
            "paused": True,
            "reason_code": "middleware_paused",
            "message": "AI Guardian middleware is paused",
            "pause": audit_state,
            "pause_source": pause_status.get("source"),
            "pause_scope": pause_status.get("scope"),
            "pause_remaining_seconds": pause_status.get("remaining_seconds", 0),
            "policy_decision": decision,
        }

    def _handle_engine_test(self, data):
        """Run an engine test inside the daemon process.

        Benefits from listen mode for engines that support it (e.g. leaktk),
        giving accurate latency measurements.
        """
        self.state.record_activity()
        engine_name = data.get("engine", "")
        text = data.get("text", "")
        use_pattern_server = data.get("use_pattern_server", False)

        if not engine_name or not text:
            return {"error": "engine and text are required"}

        try:
            from ai_guardian.scanners.engine_tester import (
                _result_to_dict,
                test_engine,
            )

            result = test_engine(engine_name, text, use_pattern_server)
            return _result_to_dict(result)
        except Exception as e:
            logger.error("Engine test failed: %s", e)
            return {"error": str(e)}

    def _idle_check_loop(self):
        """Background thread: check idle timeout and cleanup expired contexts."""
        while not self._shutdown_event.is_set():
            self._shutdown_event.wait(IDLE_CHECK_INTERVAL)
            if self._shutdown_event.is_set():
                break

            self.state.cleanup_expired_contexts()

            if self.state.is_idle_timeout_expired():
                logger.info("Idle timeout reached, shutting down daemon")
                self.stop()
                break

    def _setup_signals(self):
        """Set up signal handlers for graceful shutdown."""
        if threading.current_thread() is not threading.main_thread():
            return
        try:
            signal.signal(signal.SIGTERM, self._signal_handler)
            signal.signal(signal.SIGINT, self._signal_handler)
        except (OSError, ValueError):
            pass  # Signals not available (e.g., non-main thread on some platforms)

    def _signal_handler(self, signum, frame):
        """Handle SIGTERM/SIGINT for graceful shutdown."""
        logger.info(f"Received signal {signum}, shutting down...")
        self.stop()

    def _rest_status_fields(self):
        """Expose listener readiness separately from a responsive IPC server."""
        if self._rest_port:
            status = "available"
        elif self._enable_rest_api or self._rest_error:
            status = "unavailable"
        else:
            status = "disabled"
        fields = {
            "rest_status": status,
            "rest_error": self._rest_error,
            "rest_port": self._rest_port,
        }
        if self._rest_port:
            fields["rest_scheme"] = getattr(self, "_rest_scheme", "http")
        return fields

    def _write_pid_file(self):
        """Write PID file with process info."""
        pid_path = get_pid_path()
        make_private_directory(pid_path.parent)
        pid_info: Dict[str, Any] = {"pid": os.getpid()}
        # Preserve the actual installation, including arbitrary virtualenvs. This
        # is private SSH protocol metadata, not a workstation executable path.
        from ai_guardian.config.utils import get_config_dir, get_state_dir
        from ai_guardian.daemon import get_runtime_executable
        import platform

        pid_info["cli"] = {
            # SSH maintenance needs the interpreter, not a console-script
            # launcher that may now be the first argv element.
            "python": get_runtime_executable(),
            "config_dir": str(get_config_dir().absolute()),
            "state_dir": str(get_state_dir().absolute()),
            "system": platform.system().lower(),
        }
        pid_info.update(self._rest_status_fields())
        if self._use_tcp and self._tcp_port:
            pid_info["port"] = self._tcp_port
        if self._rest_port:
            pid_info["rest_scheme"] = getattr(self, "_rest_scheme", "http")
        if hasattr(self, "_name") and self._name:
            pid_info["name"] = self._name
        if self.state._source_mtime:
            pid_info["source_mtime"] = self.state._source_mtime
        try:
            from ai_guardian import __version__

            pid_info["version"] = __version__
        except ImportError:
            pass
        # Replace atomically so an interrupted write cannot leave a partially
        # written PID file for the tray or the next daemon start to consume.
        temp_path = pid_path.with_name(f".{pid_path.name}.{os.getpid()}.tmp")
        created = False
        try:
            descriptor = os.open(temp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created = True
            with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                json.dump(pid_info, handle)
            os.replace(str(temp_path), str(pid_path))
        finally:
            if created:
                temp_path.unlink(missing_ok=True)

    def _start_rest_api(self):
        """Start the REST API server for tray/remote queries."""
        self._rest_error = ""
        try:
            from ai_guardian.daemon.rest_api import DaemonRestAPI
            from ai_guardian.daemon import DEFAULT_REST_PORT
            from ai_guardian.config.loaders import _load_config_file

            full_cfg = {}
            daemon_cfg = {}
            try:
                cfg, _err = _load_config_file()
                if _err:
                    self._rest_error = (
                        "REST API not started: daemon configuration could not be loaded"
                    )
                    logger.error("%s", self._rest_error)
                    return
                if cfg:
                    full_cfg = cfg
                    daemon_cfg = cfg.get("daemon", {})
            except Exception:
                self._rest_error = (
                    "REST API not started: daemon configuration could not be loaded"
                )
                logger.error("%s", self._rest_error)
                return

            import socket as socket_mod

            self._name = full_cfg.get("name") or socket_mod.gethostname()
            self._support_jobs.name = self._name
            env_port = os.environ.get("AI_GUARDIAN_REST_PORT")
            selected_port = self._rest_port_override
            if selected_port is None:
                selected_port = (
                    env_port
                    if env_port is not None
                    else daemon_cfg.get("rest_port", DEFAULT_REST_PORT)
                )
            try:
                cfg_port = int(selected_port)
            except (TypeError, ValueError):
                logger.warning(
                    "Invalid REST API port override %r; using default port %s",
                    selected_port,
                    DEFAULT_REST_PORT,
                )
                cfg_port = DEFAULT_REST_PORT

            default_host = "127.0.0.1"
            if os.path.exists("/run/.containerenv"):
                if not (os.environ.get("TOOLBOX_PATH") or os.environ.get("DISTROBOX")):
                    default_host = "0.0.0.0"
            elif os.path.exists("/.dockerenv") or os.path.exists(
                "/var/run/secrets/kubernetes.io/serviceaccount"
            ):
                default_host = "0.0.0.0"
            env_host = os.environ.get("AI_GUARDIAN_REST_HOST")
            if self._rest_host_override is not None:
                host = self._rest_host_override
            elif env_host:
                host = env_host
            else:
                host = daemon_cfg.get("rest_host", default_host)
            auth_token = daemon_cfg.get("auth_token")
            if not auth_token:
                auth_token = self._ensure_auth_token()

            from ai_guardian.daemon.rest_transport import (
                DaemonConnectionError,
                TLS_CONFIG_ERROR,
            )

            tls_config = daemon_cfg.get("rest_tls", {})
            if not isinstance(tls_config, dict):
                raise DaemonConnectionError(TLS_CONFIG_ERROR)

            for port in range(cfg_port, cfg_port + 10):
                try:
                    self._rest_api = DaemonRestAPI(
                        state=self.state,
                        host=host,
                        port=port,
                        name=self._name,
                        auth_token=auth_token,
                        tls=tls_config,
                        support_jobs=self._support_jobs,
                    )
                    self._rest_port = self._rest_api.start()
                    self._rest_scheme = (
                        "https" if tls_config.get("enabled", False) is True else "http"
                    )
                    if port != cfg_port:
                        logger.warning(
                            f"REST API port {cfg_port} in use, bound to {port} instead"
                        )
                    else:
                        logger.info(f"REST API started on port {self._rest_port}")
                    return
                except OSError:
                    logger.debug(f"REST API port {port} in use, trying next")
                    self._rest_api = None

            self._rest_error = (
                f"REST API failed to bind on ports {cfg_port}-{cfg_port + 9}; "
                "REST features (cache status, violations, web console) will be unavailable"
            )
            logger.warning("%s", self._rest_error)
        except Exception as e:
            from ai_guardian.daemon.rest_transport import DaemonConnectionError

            self._rest_api = None
            self._rest_port = 0
            if isinstance(e, DaemonConnectionError):
                self._rest_error = str(e)
            else:
                self._rest_error = (
                    "REST API failed to start; check daemon listener configuration"
                )
            logger.error("%s", self._rest_error)

    def _acquire_pid_lock(self):
        """Atomically create a lock file to prevent concurrent daemon starts.

        Uses O_CREAT|O_EXCL for atomic creation — the first process wins,
        all others get FileExistsError immediately. This closes the TOCTOU
        race between _cleanup_stale() and _write_pid_file() that allowed
        multiple daemons to start simultaneously in containers.
        """
        pid_path = get_pid_path()
        make_private_directory(pid_path.parent)
        lock_path = str(pid_path) + ".lock"
        try:
            fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            self._lock_path = lock_path
        except FileExistsError:
            try:
                lock_content = open(lock_path).read().strip()
                lock_pid = int(lock_content) if lock_content else 0
            except (ValueError, OSError):
                raise RuntimeError(
                    "Another daemon start is in progress, but its lock is invalid. "
                    "Stop it first with: ai-guardian daemon reset"
                )
            if lock_pid and is_pid_active(lock_pid):
                raise RuntimeError(
                    f"Another daemon is starting (pid {lock_pid}). "
                    f"Stop it first with: ai-guardian daemon stop"
                )
            try:
                os.unlink(lock_path)
            except OSError:
                raise RuntimeError(
                    "Another daemon start is in progress. "
                    "Stop it first with: ai-guardian daemon stop"
                )
            fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.write(fd, str(os.getpid()).encode())
            os.close(fd)
            self._lock_path = lock_path

    def _cleanup_stale(self):
        """Clean up stale socket and PID files from crashed daemon.

        Handles PID recycling in containers: when the PID is alive but
        belongs to a different process (not our daemon), we verify via
        socket connectivity before concluding the daemon is running.

        NEVER deletes PID/socket files when the daemon process is alive
        and the socket exists — doing so orphans a hung but recoverable daemon.
        """
        pid_path = get_pid_path()
        sock_path = get_socket_path()

        if pid_path.exists():
            try:
                pid_info = json.loads(pid_path.read_text())
                old_pid = pid_info.get("pid", 0)
                if isinstance(old_pid, bool) or not isinstance(old_pid, int):
                    raise ValueError("invalid daemon PID")
                if old_pid and _is_pid_alive(old_pid):
                    if self._is_old_daemon_responsive():
                        raise RuntimeError(
                            f"Daemon already running (pid {old_pid}). "
                            f"Stop it first with: ai-guardian daemon stop"
                        )
                    # Process is alive but not responsive. Check if socket exists.
                    # If socket exists: daemon is hung, DO NOT delete files (orphans process)
                    # If socket missing: PID recycled (not our daemon), safe to clean up
                    if sock_path.exists():
                        raise RuntimeError(
                            f"Daemon process {old_pid} is alive but unresponsive "
                            f"(socket exists but ping failed). Kill it manually: kill {old_pid}"
                        )
                    # Socket doesn't exist — PID belongs to a different process (recycled)
                    logger.info(
                        f"Cleaned up stale PID file (pid {old_pid}, "
                        f"process exists but is not ai-guardian daemon)"
                    )
                else:
                    logger.info(f"Cleaned up stale PID file (pid {old_pid})")
                pid_path.unlink()
            except (json.JSONDecodeError, OSError, TypeError, ValueError):
                if sock_path.exists() and self._is_old_daemon_responsive():
                    raise RuntimeError(
                        "Daemon is running but its PID file is missing or invalid. "
                        "Stop it first with: ai-guardian daemon reset"
                    )
                pid_path.unlink(missing_ok=True)

        # Clean up stale lock file from crashed prior start (including zombies)
        lock_path = str(pid_path) + ".lock"
        if os.path.exists(lock_path):
            try:
                lock_content = open(lock_path).read().strip()
                lock_pid = int(lock_content) if lock_content else 0
                if not lock_pid or not is_pid_active(lock_pid):
                    os.unlink(lock_path)
                    logger.info("Cleaned up stale daemon lock file")
            except (ValueError, OSError):
                try:
                    os.unlink(lock_path)
                except OSError:
                    pass  # intentionally silent — stale lock cleanup

        # Only clean an untracked socket after proving it is not responsive.
        # This prevents a corrupt/missing PID file from orphaning a live daemon.
        if sock_path.exists() and not self._use_tcp and not pid_path.exists():
            if self._is_old_daemon_responsive():
                raise RuntimeError(
                    "Daemon is running but its PID file is missing or invalid. "
                    "Stop it first with: ai-guardian daemon reset"
                )
            sock_path.unlink()
            logger.info("Cleaned up stale socket file")

    def _is_old_daemon_responsive(self):
        """Check if an existing daemon responds on the socket."""
        from ai_guardian.daemon.protocol import make_ping

        try:
            sock_path = get_socket_path()
            if self._use_tcp:
                pid_path = get_pid_path()
                pid_info = json.loads(pid_path.read_text())
                port = pid_info.get("port")
                if not port:
                    return False
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1.0)
                sock.connect(("127.0.0.1", port))
            else:
                if not sock_path.exists():
                    return False
                sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                sock.settimeout(1.0)
                sock.connect(str(sock_path))
            try:
                from ai_guardian.daemon.protocol import decode_message, encode_message

                sock.sendall(encode_message(make_ping()))
                response = decode_message(sock, timeout=1.0)
                return response.get("type") == "pong"
            finally:
                sock.close()
        except Exception:
            return False

    @staticmethod
    def _ensure_auth_token():
        """Read or generate the auto-managed REST API auth token.

        When no auth_token is set in config, the daemon generates a random
        token on first start and persists it to the state directory with
        owner-only permissions. Subsequent starts reuse the same token.
        """
        import secrets

        from ai_guardian.daemon import get_auth_token_path
        from ai_guardian.daemon.rest_transport import (
            _material_file,
            DaemonConnectionError,
        )

        token_path = get_auth_token_path()
        try:
            check_storage_directory(token_path.parent, missing_ok=True)
            make_private_directory(token_path.parent)
            check_storage_directory(token_path.parent)
            if token_path.exists() or token_path.is_symlink():
                check_storage_file(token_path, private=True)
                token = (
                    _material_file(str(token_path), private=True)
                    .read_text(encoding="utf-8")
                    .strip()
                )
                if token:
                    return token

            token = secrets.token_urlsafe(32)
            temporary = token_path.with_name(
                f".{token_path.name}.{secrets.token_hex(8)}.tmp"
            )
            created = False
            try:
                descriptor = os.open(
                    temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600
                )
                created = True
                with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
                    _material_file(str(temporary), private=True)
                    handle.write(token)
                os.replace(temporary, token_path)
            finally:
                if created:
                    temporary.unlink(missing_ok=True)
        except FileExistsError:
            raise  # Preserve a pre-existing temporary collision, including its contents.
        except (OSError, ValueError) as e:
            detail = (
                e
                if isinstance(e, StorageError)
                else StorageError(token_path, "token could not be read or published")
            )
            raise DaemonConnectionError(
                f"{detail}. REST listener was not started."
            ) from None
        logger.info("Generated REST API auth token: %s", token_path)
        return token

    def _socket_info(self):
        """Get human-readable socket info string."""
        if self._use_tcp:
            return f"tcp://127.0.0.1:{self._tcp_port}"
        return f"unix://{get_socket_path()}"
