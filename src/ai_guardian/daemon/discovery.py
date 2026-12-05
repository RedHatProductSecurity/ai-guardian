"""
Multi-daemon discovery engine.

Discovers AI Guardian daemons across local, container (Podman/Docker),
Kubernetes, and manually configured targets. Used by the tray client
to manage multiple daemons from a single system tray icon.
"""

import json
import logging
import os
import re
import shutil
import subprocess
import threading
import time
from dataclasses import dataclass, field as dc_field, replace
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

try:
    import docker as docker_sdk

    HAS_DOCKER_SDK = True
except ImportError:
    HAS_DOCKER_SDK = False

try:
    from kubernetes import client as k8s_client, config as k8s_config
    from kubernetes.client.rest import ApiException as K8sApiException
    from kubernetes.stream import stream as k8s_stream

    HAS_K8S_SDK = True
except ImportError:
    HAS_K8S_SDK = False

_CONTAINER_ID_RE = re.compile(r"^[a-fA-F0-9]{12,64}$")
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OPENSHELL_SERVICE_URL_RE = re.compile(r"https?://[^\s<>\[\]{}\"']+")
_K8S_LABEL_KEY_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?/)?"
    r"[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$"
)
_K8S_LABEL_VALUE_RE = re.compile(
    r"^(?:[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$"
)

_OPEN_SHELL_RUNTIME = "openshell"
_OPEN_SHELL_MANAGED_LABEL = "openshell.managed"
_OPEN_SHELL_NAME_LABEL = "openshell.ai/sandbox-name"
_OPEN_SHELL_SERVICE_NAME = "ai-guardian"
_AI_GUARDIAN_RUNTIME_LABEL = "ai-guardian.runtime"
_OPEN_SHELL_RECOVERY_GRACE_SECONDS = 60.0

DOCKER_SOCKET = "/var/run/docker.sock"
PODMAN_ROOTFUL_SOCKET = "/run/podman/podman.sock"


def _normalize_container_name(value):
    """Normalize a Docker/Podman name returned with or without a slash."""
    if not isinstance(value, str):
        return None
    name = value.strip().lstrip("/")
    return name or None


def _extract_openshell_service_url(value: str) -> Optional[str]:
    """Extract a gateway-managed service URL from OpenShell CLI output."""
    for match in _OPENSHELL_SERVICE_URL_RE.finditer(
        _ANSI_ESCAPE_RE.sub("", value or "")
    ):
        return match.group(0).rstrip(".,;)")
    return None


def is_container_id(value):
    """Return whether a value has the shape of a container ID."""
    normalized = _normalize_container_name(value)
    return bool(normalized and _CONTAINER_ID_RE.fullmatch(normalized))


def should_use_container_api_name(container_name, api_name):
    """Return whether a daemon-reported name is useful for a container.

    Containerized daemons fall back to their hostname when no configured name
    exists. Docker and Podman commonly set that hostname to the container ID,
    which must not replace an explicit runtime container name.
    """
    normalized = _normalize_container_name(api_name)
    if not normalized:
        return False
    return not (container_name and is_container_id(normalized))


def should_update_target_name(target, reported_name):
    """Return whether a REST response may replace a discovered target name.

    Runtime container names and explicit discovery labels are stable identity
    values. Keep them when a status response only repeats a generated
    container name or hostname.
    """
    if target.runtime == "ssh":
        return False  # Saved destination identity also keys Web Console routes.
    normalized = _normalize_container_name(reported_name)
    if not normalized:
        return False

    if target.runtime != "container" or not target.container_name:
        return True

    if target.name != target.container_name:
        return False
    return not is_container_id(normalized)


def _get_podman_socket() -> Optional[str]:
    """Return the rootless Podman socket path.

    Prefers XDG_RUNTIME_DIR (the correct Linux runtime-dir variable) over a
    hardcoded uid-based path so non-standard configurations are handled.
    """
    xdg = os.environ.get("XDG_RUNTIME_DIR")
    if xdg:
        return f"{xdg}/podman/podman.sock"
    try:
        uid = os.getuid()
    except AttributeError:
        return None
    return f"/run/user/{uid}/podman/podman.sock"


def _engine_from_source(source: str) -> str:
    """Derive 'podman' or 'docker' from a socket path or URL."""
    return "podman" if "podman" in source else "docker"


def _detect_engine(client, source: str) -> str:
    """Detect container engine via API, falling back to socket path heuristic."""
    try:
        version_info = client.version()
        for comp in version_info.get("Components", []):
            if "podman" in comp.get("Name", "").lower():
                return "podman"
    except Exception:
        pass  # intentionally silent — daemon comm best-effort
    return _engine_from_source(source)


def _is_openshell_container(labels) -> bool:
    """Return whether container metadata identifies an OpenShell sandbox."""
    if not isinstance(labels, dict):
        return False
    return (
        labels.get(_OPEN_SHELL_MANAGED_LABEL) == "true"
        or labels.get(_AI_GUARDIAN_RUNTIME_LABEL) == _OPEN_SHELL_RUNTIME
    )


from ai_guardian.daemon import (
    DEFAULT_REST_PORT,
    get_pid_path,
    get_socket_path,
    get_tray_targets_path,
    is_pid_alive,
)

logger = logging.getLogger(__name__)


def _find_service_port(ports, target_port: int) -> int:
    """Return the service port number matching target_port, or 0."""
    if not ports:
        return 0
    for p in ports:
        if p.target_port == target_port or p.port == target_port:
            return p.port
    return ports[0].port if ports else 0


def _find_service_port_obj(ports, target_port: int):
    """Return the ServicePort object matching target_port, or None."""
    if not ports:
        return None
    for p in ports:
        if p.target_port == target_port or p.port == target_port:
            return p
    return ports[0] if ports else None


@dataclass
class DaemonTarget:
    """Represents a discovered AI Guardian daemon instance."""

    name: str
    runtime: str  # transport: "local", "container", "kubernetes", "manual", "ssh"
    runtime_type: Optional[str] = None  # logical runtime, e.g. "openshell"
    status: str = (
        "unknown"  # "running", "paused", "starting", "stopped", "error", "unknown"
    )
    host: str = "127.0.0.1"
    port: int = 0
    container_id: Optional[str] = None
    container_engine: Optional[str] = None  # "podman" or "docker"
    container_name: Optional[str] = None
    pod_name: Optional[str] = None
    namespace: Optional[str] = None
    context: Optional[str] = None
    socket_path: Optional[str] = None
    url: Optional[str] = None
    auth_token: Optional[str] = dc_field(default=None, repr=False)
    config_exists: bool = False
    stats: Optional[dict] = None
    last_seen: float = 0.0
    error_message: Optional[str] = None
    working_dir: Optional[str] = None
    tls: Optional[dict] = dc_field(default_factory=dict, repr=False)
    ssh_id: Optional[str] = None
    ssh_tunnel: Any = dc_field(default=None, repr=False, compare=False)
    ssh_commands: Any = dc_field(default=None, repr=False, compare=False)


class DaemonDiscovery:
    """Discovers AI Guardian daemons across multiple runtimes."""

    def __init__(self, config=None):
        self._config = config or {}
        self._targets: List[DaemonTarget] = []
        self._container_targets_cache: Dict[str, List[DaemonTarget]] = {}
        self._stopped_container_targets_cache: Dict[str, List[DaemonTarget]] = {}
        self._openshell_recovery_started: Dict[Tuple[str, Optional[str]], float] = {}
        self._lock = threading.Lock()
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._callback: Optional[Callable] = None
        self._refresh_event: Optional[threading.Event] = None
        self._last_refresh: float = 0.0
        self._pending_done: List[threading.Event] = []
        self._done_lock: Optional[threading.Lock] = None
        self._ssh_manager = None
        self._ssh_stopped = False
        self.allow_ssh_alias_discovery = True

    @property
    def ssh_manager(self):
        # Initialize once, including concurrent discovery/Web enrollment calls.
        with self._lock:
            if self._ssh_manager is None:
                from ai_guardian.daemon.ssh_connections import SSHConnectionManager

                self._ssh_manager = SSHConnectionManager()
                if self._ssh_stopped:
                    self._ssh_manager.close()
            return self._ssh_manager

    def discover_ssh(self):
        manager = self.ssh_manager
        targets = manager.refresh()
        if self.allow_ssh_alias_discovery:
            manager.refresh_aliases()
        return targets

    @property
    def ssh_alias_discovery(self):
        """Candidates are not daemon targets and never enter tray registration."""
        with self._lock:
            manager = self._ssh_manager
        return (
            manager.alias_discovery
            if manager is not None
            else {"enabled": False, "aliases": (), "notices": ()}
        )

    @property
    def targets(self) -> List[DaemonTarget]:
        with self._lock:
            return list(self._targets)

    @property
    def stopped_container_targets(self) -> List[DaemonTarget]:
        """Return managed stopped containers for tray start actions.

        Stopped containers are intentionally kept out of ``targets`` so they
        do not appear as inactive daemons in the main tray list.  They remain
        available here for the main-menu start action.
        """
        with self._lock:
            targets = [
                replace(target)
                for cached_targets in self._stopped_container_targets_cache.values()
                for target in cached_targets
            ]

        unique: Dict[object, DaemonTarget] = {}
        for target in targets:
            if target.container_id:
                unique.setdefault(target.container_id, target)
            else:
                unique.setdefault((target.name, target.container_engine), target)
        return sorted(unique.values(), key=lambda target: target.name.casefold())

    def discover_all(self) -> List[DaemonTarget]:
        """Run all discovery methods in parallel, return merged list."""
        from concurrent.futures import (
            ThreadPoolExecutor,
            as_completed,
            TimeoutError as FuturesTimeoutError,
        )

        daemon_cfg = self._config.get("daemon", {})
        tray_cfg = daemon_cfg.get("tray", {})

        tasks: Dict[
            str, Callable[[], Union[Optional[DaemonTarget], List[DaemonTarget]]]
        ] = {"local": self.discover_local}

        if tray_cfg.get("discover_containers", True):
            tasks["containers"] = self.discover_containers

        if tray_cfg.get("discover_kubernetes", False):
            tasks["kubernetes"] = self.discover_kubernetes

        tasks["manual"] = self.discover_manual
        tasks["ssh"] = self.discover_ssh

        results: List[DaemonTarget] = []
        overall_timeout = 5.0

        pool = ThreadPoolExecutor(max_workers=len(tasks))
        futures = {pool.submit(fn): name for name, fn in tasks.items()}
        try:
            for future in as_completed(futures, timeout=overall_timeout):
                name = futures[future]
                try:
                    result = future.result()
                    if name == "local":
                        if isinstance(result, DaemonTarget):
                            results.append(result)
                    elif isinstance(result, list):
                        results.extend(result)
                except Exception as e:
                    logger.debug("Discovery stage %s failed: %s", name, e)
        except FuturesTimeoutError:
            logger.debug(
                "Discovery timed out after %.1fs, returning partial results",
                overall_timeout,
            )
        finally:
            pool.shutdown(wait=False, cancel_futures=True)

        with self._lock:
            self._targets = results

        return results

    def discover_local(self) -> Optional[DaemonTarget]:
        """Check for a local ai-guardian installation via config file.

        Returns None if no ai-guardian.json config exists locally.
        When config exists but the daemon is not running, returns a
        target with status="stopped" so the tray can show a warning.
        """
        from ai_guardian.config.utils import get_config_dir

        config_path = get_config_dir() / "ai-guardian.json"

        if not config_path.exists():
            return None

        name = "local"
        config_data = {}
        try:
            config_data = json.loads(config_path.read_text(encoding="utf-8"))
            if not isinstance(config_data, dict):
                raise ValueError("Invalid local configuration object")
            daemon_settings = config_data.get("daemon", {})
            cfg_name = (
                daemon_settings.get("name")
                if isinstance(daemon_settings, dict)
                else None
            )
            if cfg_name:
                name = cfg_name
        except (ValueError, OSError):
            config_data = {}
            logger.warning(
                "Could not read local daemon configuration; explicit TLS trust may be unavailable"
            )

        daemon_settings = config_data.get("daemon", {})
        configured_token = (
            daemon_settings.get("auth_token")
            if isinstance(daemon_settings, dict)
            else None
        )

        local_auth_token = None
        try:
            from ai_guardian.daemon import get_auth_token_path

            token_path = get_auth_token_path()
            if token_path.exists():
                token_text = token_path.read_text(encoding="utf-8").strip()
                if token_text:
                    local_auth_token = token_text
        except Exception:
            pass  # intentionally silent — optional

        target = DaemonTarget(
            name=name,
            runtime="local",
            socket_path=str(get_socket_path()),
            config_exists=True,
            auth_token=configured_token or local_auth_token,
        )

        local_pid = 0
        pid_path = get_pid_path()
        if pid_path.exists():
            try:
                pid_info = json.loads(pid_path.read_text())
                rest_port = pid_info.get("rest_port", 0)
                if rest_port:
                    target.port = rest_port
                    if pid_info.get("rest_scheme", "http") == "https":
                        target.url = f"https://127.0.0.1:{rest_port}"
                        tls_settings = (
                            daemon_settings.get("rest_tls")
                            if isinstance(daemon_settings, dict)
                            else None
                        )
                        target.tls = (
                            tls_settings.get("client", {})
                            if isinstance(tls_settings, dict)
                            else None
                        )

                pid_name = pid_info.get("name")
                if pid_name:
                    target.name = pid_name

                local_pid = pid_info.get("pid", 0)
                if local_pid == os.getpid():
                    target.status = (
                        "paused" if self._check_pause_via_socket() else "running"
                    )
                    target.last_seen = time.monotonic()
                    return target
            except (json.JSONDecodeError, OSError) as e:
                logger.debug("Failed to read config: %s", e)

        from ai_guardian.daemon.client import is_daemon_running

        if is_daemon_running():
            paused = False
            if target.port:
                if target.url and target.url.startswith("https://"):
                    from ai_guardian.daemon.multi_client import MultiDaemonClient

                    api_data = MultiDaemonClient._rest_request(
                        target, "GET", "/api/health"
                    )
                else:
                    api_data = self._probe_daemon(target.port)
                if api_data is not None:
                    paused = api_data.get("paused", False)
                else:
                    paused = self._check_pause_via_socket()
            else:
                paused = self._check_pause_via_socket()
            target.status = "paused" if paused else "running"
            target.last_seen = time.monotonic()
        else:
            if local_pid and is_pid_alive(local_pid):
                target.status = "starting"
            else:
                target.status = "stopped"

        return target

    def discover_containers(self) -> List[DaemonTarget]:
        """Discover container daemons via docker SDK.

        Uses the docker Python SDK (compatible with both Docker and Podman)
        to scan available container engine sockets:
        1. DOCKER_HOST env var (if set)
        2. Well-known sockets (Docker, Podman rootless, Podman rootful)

        Per socket, uses cascading discovery:
        1. Label filter (primary): containers with ai-guardian.daemon=true label
        2. Port filter (fallback): containers with port mapping to rest_port
        3. Merge and deduplicate by container ID across all engines
        """
        if not HAS_DOCKER_SDK:
            logger.debug("docker SDK not available; skipping container discovery")
            return []

        clients = self._get_docker_clients()
        if not clients:
            with self._lock:
                cached_targets = [
                    replace(target)
                    for targets in self._container_targets_cache.values()
                    for target in targets
                ]
            if cached_targets:
                logger.debug(
                    "Container engine unavailable; retaining %d cached target(s)",
                    len(cached_targets),
                )
                return [
                    replace(
                        target,
                        status="unknown",
                        error_message=(
                            "Container engine unavailable; retrying discovery"
                        ),
                    )
                    for target in cached_targets
                ]
            return []

        rest_port = self._config.get("daemon", {}).get("rest_port", DEFAULT_REST_PORT)

        seen_ids: Dict[str, DaemonTarget] = {}
        stopped_ids: Dict[str, DaemonTarget] = {}

        for client, engine in clients:
            try:
                label_targets = self._sdk_discover_by_label(client, engine, rest_port)
                for t in label_targets:
                    if t.container_id and t.container_id not in seen_ids:
                        seen_ids[t.container_id] = t

                port_targets = self._sdk_discover_by_port(client, engine, rest_port)
                for t in port_targets:
                    if t.container_id and t.container_id not in seen_ids:
                        seen_ids[t.container_id] = t

                for t in self._sdk_discover_stopped(client, engine, rest_port):
                    if t.container_id and t.container_id not in stopped_ids:
                        stopped_ids[t.container_id] = t
            finally:
                try:
                    client.close()
                except Exception:
                    pass  # intentionally silent — cleanup best-effort

        targets = self._apply_openshell_recovery_state(list(seen_ids.values()))
        with self._lock:
            for _, engine in clients:
                self._container_targets_cache[engine] = [
                    replace(target)
                    for target in targets
                    if target.container_engine == engine
                ]
                self._stopped_container_targets_cache[engine] = [
                    replace(target)
                    for target in stopped_ids.values()
                    if target.container_engine == engine
                ]
        return targets

    def _apply_openshell_recovery_state(self, targets):
        """Keep transient OpenShell startup failures retryable in the tray.

        OpenShell can report a running container before its supervisor relay or
        gateway-managed service has recovered after a host restart. Treat the
        first short interval as startup so discovery can converge without
        showing a terminal error. Persistent failures remain actionable.
        """
        now = time.monotonic()
        active_keys = set()
        for target in targets:
            if target.runtime_type != _OPEN_SHELL_RUNTIME:
                continue

            key = (target.name, target.container_id)
            if target.status not in {"unknown", "starting", "error"}:
                self._openshell_recovery_started.pop(key, None)
                continue

            active_keys.add(key)
            started_at = self._openshell_recovery_started.setdefault(key, now)
            if target.status == "starting":
                if now - started_at >= _OPEN_SHELL_RECOVERY_GRACE_SECONDS:
                    target.status = "error"
                    target.error_message = (
                        "OpenShell sandbox remained in startup; use Manage sandbox "
                        "> Restart to retry"
                    )
                continue

            base_error = target.error_message or (
                "OpenShell sandbox did not become ready"
            )
            if now - started_at < _OPEN_SHELL_RECOVERY_GRACE_SECONDS:
                target.status = "starting"
                target.error_message = (
                    "OpenShell sandbox is recovering; retrying discovery"
                )
            else:
                target.status = "error"
                target.error_message = (
                    f"{base_error}; use Manage sandbox > Restart to retry"
                )

        for key in set(self._openshell_recovery_started) - active_keys:
            self._openshell_recovery_started.pop(key, None)
        return targets

    def _get_docker_clients(self) -> List[Tuple]:
        """Return (DockerClient, engine_name) for each reachable socket."""
        clients: List[Tuple] = []
        seen_sockets: set = set()

        docker_host = os.environ.get("DOCKER_HOST")
        if docker_host:
            try:
                client = docker_sdk.DockerClient(base_url=docker_host, timeout=10)
                client.ping()
                engine = _detect_engine(client, docker_host)
                clients.append((client, engine))
                seen_sockets.add(docker_host)
            except Exception:
                logger.debug("DOCKER_HOST=%s unreachable", docker_host)

        podman_socket = _get_podman_socket()
        sockets = [DOCKER_SOCKET]
        if podman_socket:
            sockets.append(podman_socket)
        sockets.append(PODMAN_ROOTFUL_SOCKET)

        for sock in sockets:
            if sock in seen_sockets or not os.path.exists(sock):
                continue
            try:
                url = f"unix://{sock}"
                client = docker_sdk.DockerClient(base_url=url, timeout=10)
                client.ping()
                engine = _detect_engine(client, sock)
                clients.append((client, engine))
                seen_sockets.add(sock)
            except Exception:
                logger.debug("Socket %s unreachable", sock)

        return clients

    def _sdk_discover_by_label(self, client, engine, rest_port):
        """Find containers with the ai-guardian.daemon=true label via SDK."""
        try:
            containers = client.containers.list(
                filters={"label": "ai-guardian.daemon=true"}
            )
            return self._sdk_containers_to_targets(
                engine,
                containers,
                rest_port,
                self._get_openshell_services(containers),
                self._get_openshell_phases(containers),
            )
        except Exception as e:
            logger.debug("SDK label discovery error: %s", e)
            return []

    def _sdk_discover_by_port(self, client, engine, rest_port):
        """Find containers with a port mapping to rest_port via SDK."""
        try:
            containers = client.containers.list()
            matching = []
            for c in containers:
                ports = c.ports or {}
                port_key = f"{rest_port}/tcp"
                if port_key in ports and ports[port_key]:
                    matching.append(c)
            return self._sdk_containers_to_targets(
                engine,
                matching,
                rest_port,
                self._get_openshell_services(matching) if matching else {},
                self._get_openshell_phases(matching) if matching else {},
            )
        except Exception as e:
            logger.debug("SDK port discovery error: %s", e)
            return []

    def _sdk_discover_stopped(self, client, engine, rest_port):
        """Find stopped managed containers for the tray start menu."""
        try:
            containers = client.containers.list(
                all=True,
                filters={"label": "ai-guardian.daemon=true"},
            )
            stopped = [
                container
                for container in containers
                if self._sdk_container_is_stopped(container)
            ]
            return self._sdk_containers_to_targets(
                engine,
                stopped,
                rest_port,
                stopped_only=True,
            )
        except Exception as e:
            logger.debug("SDK stopped-container discovery error: %s", e)
            return []

    @staticmethod
    def _sdk_container_is_stopped(container):
        """Return whether a Docker-compatible SDK container can be started."""
        status = getattr(container, "status", None)
        if not isinstance(status, str):
            attrs = getattr(container, "attrs", None)
            if isinstance(attrs, dict):
                state = attrs.get("State") or attrs.get("state")
                if isinstance(state, dict):
                    status = state.get("Status") or state.get("status")
        return isinstance(status, str) and status.lower() in {
            "created",
            "exited",
            "stopped",
            "dead",
        }

    @staticmethod
    def _get_openshell_services(containers):
        """Return gateway-managed AI Guardian service URLs by sandbox name.

        OpenShell service endpoints are durable gateway resources. Querying the
        endpoint for each discovered sandbox avoids host-side tunnel processes
        and, importantly, keeps multiple sandboxes independent even when they
        all expose the daemon on the same internal port.
        """
        sandbox_names = set()
        for container in containers:
            labels = getattr(container, "labels", {}) or {}
            if not _is_openshell_container(labels):
                continue
            name = _normalize_container_name(
                labels.get(_OPEN_SHELL_NAME_LABEL) or labels.get("ai-guardian.name")
            )
            if name:
                sandbox_names.add(name)
        openshell_cli = os.environ.get("OPENSHELL_CLI", "openshell")
        if not sandbox_names or not shutil.which(openshell_cli):
            return {}

        services = {}
        for name in sorted(sandbox_names):
            try:
                result = subprocess.run(
                    [
                        openshell_cli,
                        "service",
                        "get",
                        name,
                        _OPEN_SHELL_SERVICE_NAME,
                    ],
                    capture_output=True,
                    text=True,
                    timeout=3,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                logger.debug("OpenShell service discovery failed for %s: %s", name, exc)
                continue

            if result.returncode != 0:
                logger.debug(
                    "OpenShell service discovery returned %s for %s: %s",
                    result.returncode,
                    name,
                    (result.stderr or "").strip(),
                )
                continue

            service_url = _extract_openshell_service_url(result.stdout or "")
            if service_url:
                services[name] = service_url
        return services

    @staticmethod
    def _get_openshell_phases(containers):
        """Return control-plane phases for the OpenShell sandboxes in *containers*.

        The support container can keep serving the daemon REST API after the
        OpenShell sandbox itself has entered an ``Error`` phase.  Querying the
        OpenShell list once lets discovery distinguish that condition from a
        healthy running sandbox.  The JSON parser accepts the list-shaped and
        envelope-shaped responses used by OpenShell CLI versions.
        """
        sandbox_names = set()
        for container in containers:
            labels = getattr(container, "labels", {}) or {}
            if not _is_openshell_container(labels):
                continue
            name = _normalize_container_name(
                labels.get(_OPEN_SHELL_NAME_LABEL) or labels.get("ai-guardian.name")
            )
            if name:
                sandbox_names.add(name)
        openshell_cli = os.environ.get("OPENSHELL_CLI", "openshell")
        if not sandbox_names or not shutil.which(openshell_cli):
            return {}

        try:
            result = subprocess.run(
                [
                    openshell_cli,
                    "sandbox",
                    "list",
                    "--output",
                    "json",
                ],
                capture_output=True,
                text=True,
                timeout=3,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            logger.debug("OpenShell phase discovery failed: %s", exc)
            return {}
        if result.returncode != 0:
            logger.debug(
                "OpenShell phase discovery returned %s: %s",
                result.returncode,
                (result.stderr or "").strip(),
            )
            return {}

        try:
            payload = json.loads(result.stdout or "")
        except (TypeError, json.JSONDecodeError) as exc:
            logger.debug("OpenShell phase discovery returned invalid JSON: %s", exc)
            return {}

        records = payload
        if isinstance(payload, dict):
            for key in ("sandboxes", "items", "data", "results"):
                if isinstance(payload.get(key), list):
                    records = payload[key]
                    break
            else:
                records = [payload]
        if not isinstance(records, list):
            return {}

        phases = {}
        for record in records:
            if not isinstance(record, dict):
                continue
            name = _normalize_container_name(
                record.get("name")
                or record.get("sandbox_name")
                or record.get("sandboxName")
            )
            phase = record.get("phase") or record.get("status")
            if name and isinstance(phase, str) and name in sandbox_names:
                phases[name] = phase.strip()
        return phases

    @staticmethod
    def _openshell_phase_status(phase):
        """Map an OpenShell phase to the tray daemon status vocabulary."""
        if not isinstance(phase, str):
            return None
        normalized = phase.strip().lower()
        if normalized in {"running", "ready"}:
            return "running"
        if normalized == "paused":
            return "paused"
        if normalized in {"error", "failed", "failure", "crashed"}:
            return "error"
        if normalized in {"stopped", "terminated", "exited", "deleted"}:
            return "stopped"
        if normalized in {
            "pending",
            "creating",
            "starting",
            "provisioning",
            "updating",
        }:
            return "starting"
        return None

    def _sdk_containers_to_targets(
        self,
        engine,
        containers,
        rest_port,
        openshell_services=None,
        openshell_phases=None,
        stopped_only=False,
    ):
        """Convert SDK Container objects to DaemonTarget list."""
        openshell_services = openshell_services or {}
        openshell_phases = openshell_phases or {}
        targets = []
        for c in containers:
            container_id = c.id
            if not container_id or not _CONTAINER_ID_RE.match(container_id):
                continue

            labels = c.labels or {}
            orig_container_name = _normalize_container_name(c.name)
            is_openshell = _is_openshell_container(labels)
            openshell_name = None
            if is_openshell:
                openshell_name = _normalize_container_name(
                    labels.get(_OPEN_SHELL_NAME_LABEL) or labels.get("ai-guardian.name")
                )
            discovery_name = (
                _normalize_container_name(labels.get("ai-guardian.name"))
                or openshell_name
            )

            raw_name = discovery_name or orig_container_name or container_id[:12]
            name = raw_name[:128]

            label_port = labels.get("ai-guardian.rest-port")
            try:
                target_rest_port = int(label_port) if label_port else rest_port
            except (ValueError, TypeError):
                target_rest_port = rest_port

            sandbox_name = _normalize_container_name(
                labels.get(_OPEN_SHELL_NAME_LABEL)
                or labels.get("ai-guardian.name")
                or name
            )
            service_url = openshell_services.get(sandbox_name) if is_openshell else None
            # OpenShell's support container may advertise the internal daemon
            # port, but that port is not a host endpoint. Always use the
            # gateway-managed service URL for OpenShell sandboxes.
            host_port = (
                0 if is_openshell else self._sdk_find_host_port(c, target_rest_port)
            )
            service_host, service_port = self._parse_service_endpoint(service_url)
            if service_url:
                host_port = service_port

            status = "stopped" if stopped_only else "unknown"
            error_message = None
            container_tls = None
            invalid_transport = False
            target_url = service_url
            if not is_openshell:
                from ai_guardian.daemon.container_tls import container_tls_options
                from ai_guardian.daemon.rest_transport import DaemonConnectionError

                try:
                    container_tls = container_tls_options(engine, container_id)
                    if container_tls and host_port:
                        target_url = f"https://127.0.0.1:{host_port}"
                except DaemonConnectionError as exc:
                    invalid_transport = True
                    error_message = str(exc)
                    if not stopped_only:
                        status = "error"
            phase = (
                openshell_phases.get(sandbox_name)
                if is_openshell and not stopped_only
                else None
            )
            phase_status = self._openshell_phase_status(phase)
            if not stopped_only and not invalid_transport:
                if phase_status == "error":
                    # An OpenShell control-plane error is authoritative. Avoid
                    # probing a stale port and reporting a dead sandbox as live.
                    status = phase_status
                    error_message = f"OpenShell phase: {phase}"
                elif phase_status in {"stopped", "starting"}:
                    status = phase_status
                elif is_openshell and phase_status in {"running", "paused"}:
                    # OpenShell's Ready phase only describes its supervisor.
                    # The AI Guardian daemon has its own lifecycle and must
                    # answer on the gateway-managed service before the tray
                    # marks the target as running.
                    if not service_url:
                        status = "error"
                        error_message = "OpenShell AI Guardian service is unavailable"
                    else:
                        api_data = self._probe_daemon(url=service_url)
                        if api_data:
                            status = "paused" if api_data.get("paused") else "running"
                            api_name = api_data.get("name")
                            if not discovery_name and should_use_container_api_name(
                                orig_container_name, api_name
                            ):
                                name = _normalize_container_name(api_name)[:128]
                        else:
                            status = "error"
                            error_message = (
                                "AI Guardian daemon is not reachable through the "
                                "OpenShell AI Guardian service"
                            )
                elif phase_status:
                    status = phase_status
                elif service_url or host_port:
                    api_data = (
                        self._probe_daemon(url=target_url, tls=container_tls)
                        if container_tls
                        else (
                            self._probe_daemon(url=service_url)
                            if service_url
                            else self._probe_daemon(host_port)
                        )
                    )
                    if api_data:
                        status = "paused" if api_data.get("paused") else "running"
                        api_name = api_data.get("name")
                        if not discovery_name and should_use_container_api_name(
                            orig_container_name, api_name
                        ):
                            name = _normalize_container_name(api_name)[:128]

            if (
                not stopped_only
                and not discovery_name
                and status
                not in (
                    "running",
                    "paused",
                )
            ):
                exec_name = self._sdk_exec_instance_name(c)
                if exec_name:
                    name = exec_name

            container_token = (
                None if invalid_transport else self._sdk_exec_auth_token(c)
            )

            target = DaemonTarget(
                name=name,
                runtime="container",
                runtime_type=_OPEN_SHELL_RUNTIME if is_openshell else None,
                status=status,
                host=service_host or "127.0.0.1",
                port=0 if invalid_transport else host_port,
                container_id=container_id,
                container_engine=engine,
                container_name=orig_container_name,
                url=target_url,
                tls=container_tls or {},
                auth_token=container_token,
                last_seen=time.monotonic(),
                error_message=error_message,
            )
            targets.append(target)

        return targets

    @staticmethod
    def _parse_service_endpoint(url):
        """Return host and port metadata for a gateway-managed service URL."""
        if not isinstance(url, str) or not url:
            return None, 0
        from urllib.parse import urlparse

        try:
            parsed = urlparse(url)
            host = parsed.hostname
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError:
            return None, 0
        return host, port

    @staticmethod
    def _sdk_find_host_port(container, container_port):
        """Find the host-side port for a container port via SDK."""
        ports = container.ports or {}
        port_key = f"{container_port}/tcp"
        bindings = ports.get(port_key)
        if bindings and isinstance(bindings, list) and bindings:
            hp = bindings[0].get("HostPort")
            if hp:
                return int(hp)
        return 0

    @staticmethod
    def _sdk_exec_instance_name(container, timeout=3):
        """Read daemon name from container config via SDK exec_run."""
        try:
            exit_code, output = container.exec_run(
                [
                    "python3",
                    "-c",
                    "import json; "
                    "f=open('/etc/ai-guardian/ai-guardian.json'); "
                    "c=json.load(f); "
                    "n=c.get('name') or c.get('daemon',{}).get('name',''); "
                    "print(n)",
                ],
                demux=False,
            )
            if exit_code == 0:
                name = output.decode("utf-8", errors="replace").strip()
                if name:
                    return name
        except Exception:
            pass  # intentionally silent — best-effort operation

        try:
            exit_code, output = container.exec_run(
                ["ai-guardian", "config", "show", "--summary", "--json"],
                demux=False,
            )
            if exit_code == 0:
                data = json.loads(output.decode("utf-8", errors="replace"))
                return data.get("name") or data.get("daemon", {}).get("name")
        except Exception:
            pass  # intentionally silent — best-effort operation

        return None

    @staticmethod
    def _sdk_exec_auth_token(container, timeout=3):
        """Read auto-generated auth token from container via SDK exec_run."""
        # Docker/Podman exec may run as root even when the container's main
        # process runs as another user. OpenShell's sandbox image keeps HOME at
        # /sandbox, so prefer that path for managed sandboxes. For ordinary
        # containers retain the conventional root-first lookup.
        token_paths: Tuple[str, ...] = (
            "/root/.local/state/ai-guardian/daemon.token",
            "/sandbox/.local/state/ai-guardian/daemon.token",
        )
        labels = getattr(container, "labels", {}) or {}
        if _is_openshell_container(labels):
            token_paths = tuple(reversed(token_paths))

            # OpenShell gateway services may not expose the workload through
            # the local container SDK. Use the gateway exec path to retrieve
            # the daemon token without ever logging its value.
            sandbox_name = _normalize_container_name(
                labels.get(_OPEN_SHELL_NAME_LABEL) or labels.get("ai-guardian.name")
            )
            openshell_cli = os.environ.get("OPENSHELL_CLI", "openshell")
            if sandbox_name and shutil.which(openshell_cli):
                for token_path in token_paths:
                    try:
                        result = subprocess.run(
                            [
                                openshell_cli,
                                "sandbox",
                                "exec",
                                "--name",
                                sandbox_name,
                                "--no-tty",
                                "--",
                                "cat",
                                token_path,
                            ],
                            capture_output=True,
                            text=True,
                            timeout=timeout,
                            check=False,
                        )
                    except (OSError, subprocess.TimeoutExpired):
                        continue
                    if result.returncode == 0 and result.stdout.strip():
                        return result.stdout.strip()

        for token_path in token_paths:
            try:
                exit_code, output = container.exec_run(
                    ["cat", token_path],
                    demux=False,
                )
                if exit_code == 0:
                    token = output.decode("utf-8", errors="replace").strip()
                    if token:
                        return token
            except Exception:
                pass  # intentionally silent — best-effort operation

        try:
            exit_code, output = container.exec_run(
                [
                    "python3",
                    "-c",
                    "import json, os\n"
                    "from pathlib import Path\n"
                    "state_paths = []\n"
                    "state_dir = os.environ.get('AI_GUARDIAN_STATE_DIR')\n"
                    "if state_dir:\n"
                    "    state_paths.append(Path(state_dir) / 'daemon.token')\n"
                    "state_home = os.environ.get('XDG_STATE_HOME')\n"
                    "if state_home:\n"
                    "    state_paths.append(Path(state_home) / 'ai-guardian' / 'daemon.token')\n"
                    "state_paths.extend([\n"
                    "    Path('/sandbox/.local/state/ai-guardian/daemon.token'),\n"
                    "    Path('/root/.local/state/ai-guardian/daemon.token'),\n"
                    "    Path.home() / '.local' / 'state' / 'ai-guardian' / 'daemon.token',\n"
                    "])\n"
                    "config_paths = [\n"
                    "    Path('/sandbox/.config/ai-guardian/ai-guardian.json'),\n"
                    "    Path('/root/.config/ai-guardian/ai-guardian.json'),\n"
                    "]\n"
                    "for path in state_paths:\n"
                    "    try:\n"
                    "        token = path.read_text(encoding='utf-8').strip()\n"
                    "    except (OSError, UnicodeError):\n"
                    "        continue\n"
                    "    if token:\n"
                    "        print(token)\n"
                    "        break\n"
                    "else:\n"
                    "    for path in config_paths:\n"
                    "        try:\n"
                    "            config = json.loads(path.read_text(encoding='utf-8'))\n"
                    "            token = config.get('daemon', {}).get('auth_token')\n"
                    "        except (OSError, UnicodeError, json.JSONDecodeError, AttributeError):\n"
                    "            continue\n"
                    "        if isinstance(token, str) and token.strip():\n"
                    "            print(token.strip())\n"
                    "            break\n",
                ],
                demux=False,
            )
            if exit_code == 0:
                token = output.decode("utf-8", errors="replace").strip()
                if token:
                    return token
        except Exception:
            pass  # intentionally silent — best-effort operation

        return None

    @staticmethod
    def _probe_daemon(port=None, host="127.0.0.1", timeout=1.0, url=None, tls=None):
        """Probe a daemon's REST API via /api/health (unauthenticated).

        Returns dict with at least {"status", "paused", "name"} or None
        if unreachable.
        """
        import socket as _socket
        from urllib.parse import urlparse

        health_url = None
        if url:
            try:
                parsed = urlparse(url)
                if parsed.scheme not in {"http", "https"}:
                    return None
                host = parsed.hostname
                port = parsed.port or (443 if parsed.scheme == "https" else 80)
            except ValueError:
                return None
            health_url = f"{url.rstrip('/')}/api/health"

        if not host or not port:
            return None

        try:
            sock = _socket.socket(_socket.AF_INET, _socket.SOCK_STREAM)
            sock.settimeout(timeout)
            sock.connect((host, port))
            sock.close()
        except (OSError, _socket.timeout):
            return None

        try:
            import ipaddress as _ipaddr
            from urllib.request import urlopen
            import json as json_mod

            if host not in ("127.0.0.1", "localhost", "::1") and not (
                host == "openshell.localhost" or host.endswith(".openshell.localhost")
            ):
                try:
                    if not _ipaddr.ip_address(host).is_private:
                        logger.warning(
                            "Refusing HTTP probe to non-private host: %s", host
                        )
                        return None
                except ValueError:
                    pass  # intentionally silent — daemon comm best-effort
            health_url = health_url or f"http://{host}:{port}/api/health"
            if health_url.startswith("https://"):
                from urllib.request import Request
                from ai_guardian.daemon.rest_transport import (
                    open_daemon_request,
                    TLSOptions,
                )

                response = open_daemon_request(
                    Request(health_url),
                    timeout=timeout,
                    **({"tls": TLSOptions.from_config(tls)} if tls is not None else {}),
                )
            else:
                response = urlopen(health_url, timeout=timeout)
            with response as resp:
                return json_mod.loads(resp.read().decode("utf-8"))
        except Exception:
            return None

    @staticmethod
    def _check_pause_via_socket():
        """Check daemon pause state via Unix socket (fallback for REST probe)."""
        try:
            from ai_guardian.daemon.client import send_status_request

            stats = send_status_request() or {}
            return stats.get("paused", False)
        except Exception:
            return False

    def discover_kubernetes(self) -> List[DaemonTarget]:
        """Discover Kubernetes pod daemons via SDK or kubectl fallback."""
        daemon_cfg = self._config.get("daemon", {})
        tray_cfg = daemon_cfg.get("tray", {})
        k8s_cfg = tray_cfg.get("kubernetes", {})

        label_selector = k8s_cfg.get("label_selector", "app=ai-guardian")
        ownership = k8s_cfg.get("ownership", {})
        owner_label = ownership.get("label", "ai-guardian.owner")
        owner_value = (
            ownership.get("value")
            or os.environ.get("AI_GUARDIAN_K8S_OWNER")
            or os.environ.get("USER")
            or os.environ.get("USERNAME")
        )
        if not self._valid_k8s_label(owner_label, owner_value):
            logger.warning(
                "Kubernetes discovery requires a valid ownership label and owner value"
            )
            return []
        label_selector = f"{label_selector},{owner_label}={owner_value}"
        rest_port = daemon_cfg.get("rest_port", DEFAULT_REST_PORT)

        namespaces = k8s_cfg.get("namespaces")
        if namespaces is None:
            ns_single = k8s_cfg.get("namespace")
            namespaces = [ns_single or "ai-sdlc"]

        if HAS_K8S_SDK:
            return self._discover_kubernetes_sdk(
                k8s_cfg, namespaces, label_selector, rest_port
            )
        return self._discover_kubernetes_kubectl(
            namespaces, label_selector, rest_port, k8s_cfg.get("contexts")
        )

    @staticmethod
    def _valid_k8s_label(label: str, value: Optional[str]) -> bool:
        """Validate ownership metadata before sending it to the K8s API."""
        return bool(
            isinstance(label, str)
            and isinstance(value, str)
            and _K8S_LABEL_KEY_RE.fullmatch(label)
            and _K8S_LABEL_VALUE_RE.fullmatch(value)
        )

    def _discover_kubernetes_sdk(
        self,
        k8s_cfg: dict,
        namespaces: Optional[List[str]],
        label_selector: str,
        rest_port: int,
    ) -> List[DaemonTarget]:
        """Discover K8s pod daemons via the kubernetes Python SDK."""
        contexts_cfg = k8s_cfg.get("contexts")

        try:
            all_contexts, active_context = k8s_config.list_kube_config_contexts()
        except Exception as e:
            logger.debug("Failed to load kubeconfig: %s", e)
            return []

        if contexts_cfg:
            available = {c["name"] for c in all_contexts}
            context_names = [c for c in contexts_cfg if c in available]
            if not context_names:
                logger.debug(
                    "No configured K8s contexts found in kubeconfig: %s",
                    contexts_cfg,
                )
                return []
        else:
            context_names = [active_context["name"]] if active_context else []

        seen_keys: Dict[str, DaemonTarget] = {}
        for ctx_name in context_names:
            try:
                api_client = k8s_config.new_client_from_config(context=ctx_name)
                try:
                    targets = self._sdk_discover_k8s_context(
                        api_client,
                        namespaces,
                        label_selector,
                        rest_port,
                        ctx_name,
                    )
                    for t in targets:
                        key = f"{ctx_name}/{t.namespace}/{t.pod_name}"
                        if key not in seen_keys:
                            seen_keys[key] = t
                finally:
                    try:
                        api_client.close()
                    except Exception:
                        pass
            except Exception as e:
                logger.debug("K8s context %s failed: %s", ctx_name, e)

        return list(seen_keys.values())

    def _sdk_discover_k8s_context(
        self,
        api_client,
        namespaces: Optional[List[str]],
        label_selector: str,
        rest_port: int,
        context_name: str,
    ) -> List[DaemonTarget]:
        """Discover pods in a single kubeconfig context."""
        v1 = k8s_client.CoreV1Api(api_client)

        pods: List[Tuple[Any, str]] = []
        try:
            if namespaces:
                for ns in namespaces:
                    result = v1.list_namespaced_pod(
                        namespace=ns, label_selector=label_selector
                    )
                    pods.extend((pod, ns) for pod in result.items)
            else:
                result = v1.list_pod_for_all_namespaces(label_selector=label_selector)
                pods.extend((pod, pod.metadata.namespace) for pod in result.items)
        except K8sApiException as e:
            logger.debug("K8s API error in context %s: %s", context_name, e)
            return []

        targets = []
        for pod, ns in pods:
            pod_name = pod.metadata.name
            if not pod_name:
                continue

            labels = pod.metadata.labels or {}
            name = labels.get("ai-guardian.name", pod_name)

            phase = pod.status.phase if pod.status and pod.status.phase else "Unknown"
            pod_status = "running" if phase == "Running" else "unknown"

            host, port = self._sdk_k8s_resolve_pod_endpoint(
                v1, ns, labels, pod, rest_port
            )

            if host and port:
                api_data = self._probe_daemon(port, host=host)
                if api_data is not None:
                    pod_status = "paused" if api_data.get("paused") else "running"
                    if not labels.get("ai-guardian.name") and api_data.get("name"):
                        name = api_data["name"]

            k8s_token = self._sdk_k8s_auth_token(v1, pod_name, ns)

            target = DaemonTarget(
                name=name,
                runtime="kubernetes",
                status=pod_status,
                host=host or "127.0.0.1",
                port=port or rest_port,
                pod_name=pod_name,
                namespace=ns,
                context=context_name,
                auth_token=k8s_token,
                last_seen=time.monotonic(),
            )
            targets.append(target)

        return targets

    @staticmethod
    def _sdk_k8s_resolve_pod_endpoint(
        v1, namespace: str, pod_labels: dict, pod, rest_port: int
    ) -> Tuple[str, int]:
        """Find a routable host:port for a K8s pod daemon.

        Checks for a matching Service (LoadBalancer > NodePort > ClusterIP),
        then falls back to the pod IP.
        """
        try:
            services = v1.list_namespaced_service(namespace=namespace)
            for svc in services.items:
                selector = svc.spec.selector if svc.spec and svc.spec.selector else {}
                if not selector:
                    continue
                if not all(pod_labels.get(k) == v for k, v in selector.items()):
                    continue

                svc_type = svc.spec.type or "ClusterIP"

                if (
                    svc_type == "LoadBalancer"
                    and svc.status
                    and svc.status.load_balancer
                ):
                    ingresses = svc.status.load_balancer.ingress or []
                    if ingresses:
                        ingress = ingresses[0]
                        host = ingress.ip or ingress.hostname or ""
                        if host:
                            svc_port = _find_service_port(svc.spec.ports, rest_port)
                            return host, svc_port or rest_port

                if svc_type == "NodePort":
                    svc_port_obj = _find_service_port_obj(svc.spec.ports, rest_port)
                    if svc_port_obj and svc_port_obj.node_port:
                        return "127.0.0.1", svc_port_obj.node_port

                cluster_ip = svc.spec.cluster_ip
                if cluster_ip and cluster_ip != "None":
                    svc_port = _find_service_port(svc.spec.ports, rest_port)
                    return cluster_ip, svc_port or rest_port

        except Exception as e:
            logger.debug("Service lookup in %s failed: %s", namespace, e)

        pod_ip = (
            pod.status.pod_ip if pod.status and hasattr(pod.status, "pod_ip") else None
        )
        if pod_ip:
            return pod_ip, rest_port

        return "", 0

    @staticmethod
    def _sdk_k8s_auth_token(v1, pod_name: str, namespace: str) -> Optional[str]:
        """Read auth token from K8s pod via SDK exec."""
        try:
            resp = k8s_stream(
                v1.connect_get_namespaced_pod_exec,
                pod_name,
                namespace,
                command=[
                    "cat",
                    "/root/.local/state/ai-guardian/daemon.token",
                ],
                stderr=True,
                stdin=False,
                stdout=True,
                tty=False,
            )
            token = resp.strip() if isinstance(resp, str) else ""
            if token:
                return token
        except Exception:  # intentionally silent — K8s exec may fail for many reasons
            pass
        return None

    def _discover_kubernetes_kubectl(
        self,
        namespaces: Optional[List[str]],
        label_selector: str,
        rest_port: int,
        contexts: Optional[List[str]] = None,
    ) -> List[DaemonTarget]:
        """Discover K8s pod daemons via kubectl subprocess (fallback)."""
        if not shutil.which("kubectl"):
            return []

        target_namespaces = namespaces or ["ai-sdlc"]

        all_targets: List[DaemonTarget] = []
        context_values: List[Optional[str]] = []
        if contexts:
            context_values.extend(contexts)
        else:
            context_values.append(None)
        for context in context_values:
            for namespace in target_namespaces:
                if not re.fullmatch(r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?", namespace):
                    logger.debug("Invalid Kubernetes namespace: %s", namespace)
                    continue

                try:
                    command = [
                        "kubectl",
                        "get",
                        "pods",
                        "-l",
                        label_selector,
                        "-n",
                        namespace,
                        "-o",
                        "json",
                    ]
                    if context:
                        command[1:1] = ["--context", context]
                    result = subprocess.run(
                        command,
                        capture_output=True,
                        text=True,
                        timeout=15,
                    )
                    if result.returncode != 0:
                        logger.debug(
                            "kubectl discovery failed for %s/%s: %s",
                            context or "active",
                            namespace,
                            result.stderr,
                        )
                        continue

                    data = json.loads(result.stdout)
                    for pod in data.get("items", []):
                        metadata = pod.get("metadata", {})
                        status = pod.get("status", {})
                        phase = status.get("phase", "Unknown")

                        pod_name = metadata.get("name", "")
                        if not pod_name:
                            continue

                        labels = metadata.get("labels", {})
                        name = labels.get("ai-guardian.name", pod_name)
                        pod_status = "running" if phase == "Running" else "unknown"
                        k8s_token = self._kubectl_exec_auth_token(
                            pod_name, namespace, context
                        )

                        target = DaemonTarget(
                            name=name,
                            runtime="kubernetes",
                            status=pod_status,
                            port=rest_port,
                            pod_name=pod_name,
                            namespace=namespace,
                            context=context,
                            auth_token=k8s_token,
                            last_seen=time.monotonic(),
                        )
                        all_targets.append(target)

                except (
                    subprocess.TimeoutExpired,
                    OSError,
                    json.JSONDecodeError,
                ) as e:
                    logger.debug(
                        "kubectl discovery error for %s/%s: %s",
                        context or "active",
                        namespace,
                        e,
                    )

        return all_targets

    @staticmethod
    def _kubectl_exec_auth_token(pod_name, namespace, context=None):
        """Read auto-generated auth token from K8s pod via kubectl exec."""
        try:
            command = [
                "kubectl",
                "exec",
                pod_name,
                "-n",
                namespace,
                "--",
                "cat",
                "/root/.local/state/ai-guardian/daemon.token",
            ]
            if context:
                command[1:1] = ["--context", context]
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=5,
            )
            if result.returncode == 0:
                token = result.stdout.strip()
                if token:
                    return token
        except (subprocess.TimeoutExpired, OSError):
            pass  # intentionally silent — best-effort operation
        return None

    def discover_manual(self) -> List[DaemonTarget]:
        """Load manually configured daemon targets from tray-targets.json."""
        targets_path = get_tray_targets_path()
        if not targets_path.exists():
            return []

        from ai_guardian.daemon.rest_transport import _material_file

        storage_error = "Daemon target trust file has unsafe ownership or permissions; restrict it to the owning account before connecting."
        try:
            _material_file(str(targets_path))
            data = json.loads(targets_path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError) as e:
            logger.debug("Failed to load tray targets: %s", e)
            return []
        except ValueError:
            logger.warning("%s", storage_error)
            return [
                DaemonTarget(
                    name="manual",
                    runtime="manual",
                    status="error",
                    error_message=storage_error,
                )
            ]
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("daemons", []), list)
            or not all(isinstance(entry, dict) for entry in data.get("daemons", []))
        ):
            logger.warning(
                "Invalid daemon target configuration; expected a daemons list"
            )
            return []

        # Trust and token provisioning is an operator action, not discovery.
        # Never use credentials or pins from a file another user can substitute.
        try:
            _material_file(
                str(targets_path),
                private=any(entry.get("token") for entry in data.get("daemons", [])),
            )
        except (OSError, ValueError):
            logger.warning("%s", storage_error)
            return [
                DaemonTarget(
                    name="manual",
                    runtime="manual",
                    status="error",
                    error_message=storage_error,
                )
            ]

        targets = []
        for index, entry in enumerate(data.get("daemons", [])):
            name = entry.get("name", "manual")
            if not isinstance(name, str) or not name.strip():
                logger.warning(
                    "Skipping manual daemon target at index %d: "
                    "name must be a non-empty string",
                    index,
                )
                continue

            url = entry.get("url", "")
            token = entry.get("token")

            host = "127.0.0.1"
            port = 0
            if url:
                from urllib.parse import urlparse

                try:
                    parsed = urlparse(url)
                    host = parsed.hostname or host
                    port = parsed.port or 0
                except (ValueError, TypeError, AttributeError):
                    targets.append(
                        DaemonTarget(
                            name=name,
                            runtime="manual",
                            status="error",
                            error_message="Invalid daemon REST URL; check the configured endpoint.",
                        )
                    )
                    continue

            target = DaemonTarget(
                name=name,
                runtime="manual",
                status="unknown",
                host=host,
                port=port,
                url=url,
                auth_token=token,
                tls=entry.get("tls", {}),
            )
            targets.append(target)

        return targets

    def start_background_discovery(self, callback: Callable):
        """Start background discovery thread (event-driven, not periodic).

        Discovery runs on demand via request_refresh(), not on a timer.
        An initial discovery runs immediately on start.

        Args:
            callback: Called with updated targets list after each discovery cycle
        """
        if self._running:
            return

        self._running = True
        self._callback = callback
        refresh_event = threading.Event()
        done_lock = threading.Lock()
        self._refresh_event = refresh_event
        self._last_refresh = 0.0
        self._pending_done = []
        self._done_lock = done_lock

        def _loop():
            try:
                targets = self.discover_all()
                callback(targets)
                self._last_refresh = time.monotonic()
            except Exception as e:
                logger.debug("Initial discovery error: %s", e)
                callback([])

            while bool(self._running):
                refresh_event.wait()
                if not bool(self._running):
                    break
                refresh_event.clear()

                try:
                    targets = self.discover_all()
                    callback(targets)
                    self._last_refresh = time.monotonic()
                except Exception as e:
                    logger.debug("Background discovery error: %s", e)
                    callback([])
                finally:
                    with done_lock:
                        for evt in self._pending_done:
                            evt.set()
                        self._pending_done.clear()

        self._thread = threading.Thread(
            target=_loop, daemon=True, name="daemon-discovery"
        )
        self._thread.start()

    def request_refresh(self, wait=False, timeout=2.0):
        """Request an immediate discovery refresh.

        Args:
            wait: If True, block until discovery completes (up to timeout)
            timeout: Max seconds to wait when wait=True
        """
        refresh_event = self._refresh_event
        done_lock = self._done_lock
        if not self._running or refresh_event is None or done_lock is None:
            return

        done = None
        if wait:
            done = threading.Event()
            with done_lock:
                self._pending_done.append(done)

        refresh_event.set()

        if done:
            done.wait(timeout=timeout)

    def stop(self):
        """Stop background discovery and container event streaming."""
        with self._lock:
            self._ssh_stopped = True
            ssh_manager = self._ssh_manager
        if ssh_manager is not None:
            ssh_manager.close()
        self._running = False
        if self._refresh_event is not None:
            self._refresh_event.set()
        if self._thread:
            self._thread.join(timeout=3)
            self._thread = None
        self.stop_container_event_stream()

    # --- Container event streaming (#650) ---

    def start_container_event_stream(self, callback):
        """Start background threads streaming container lifecycle events.

        Opens docker SDK ``client.events()`` for each reachable engine
        socket, filtering for AI Guardian container start/stop events.
        Calls ``callback()`` (no args) when relevant events occur.
        """
        if not HAS_DOCKER_SDK:
            return

        self._event_stream_running = True
        self._event_threads = []
        self._event_clients = []

        clients = self._get_docker_clients()
        for client, engine in clients:
            self._event_clients.append(client)
            thread = threading.Thread(
                target=self._stream_container_events,
                args=(client, engine, callback),
                daemon=True,
                name=f"container-events-{engine}",
            )
            thread.start()
            self._event_threads.append(thread)

    def _stream_container_events(self, client, engine, callback):
        """Stream container events, triggering callback on relevant changes."""
        RECONNECT_DELAY = 10.0

        while bool(self._event_stream_running):
            try:
                events = client.events(
                    decode=True,
                    filters={
                        "type": ["container"],
                        "event": ["start", "stop", "die", "pause", "unpause"],
                    },
                )
                for event in events:
                    if not bool(self._event_stream_running):
                        break
                    attrs = event.get("Actor", {}).get("Attributes", {})
                    if attrs.get("ai-guardian.daemon") == "true":
                        logger.info(
                            "Container event [%s]: %s %s",
                            engine,
                            event.get("Action", "?"),
                            attrs.get("name", "?"),
                        )
                        callback()
            except Exception as e:
                if self._event_stream_running:
                    logger.debug(
                        "Container event stream [%s] error: %s, "
                        "reconnecting in %.0fs",
                        engine,
                        e,
                        RECONNECT_DELAY,
                    )
                    time.sleep(RECONNECT_DELAY)

    def stop_container_event_stream(self):
        """Stop container event streaming threads."""
        self._event_stream_running = False
        for client in getattr(self, "_event_clients", []):
            try:
                client.close()
            except Exception:
                pass  # intentionally silent — cleanup best-effort
        for thread in getattr(self, "_event_threads", []):
            thread.join(timeout=3)
        self._event_clients = []
        self._event_threads = []
