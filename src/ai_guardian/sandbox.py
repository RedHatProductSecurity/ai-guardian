"""Lifecycle management for AI Guardian container sandboxes.

The ``ai-guardian sandbox`` command is a small, runtime-neutral wrapper around
the native Docker/Podman and OpenShell CLIs.  Keeping the lifecycle operations
here means a sandbox can be created once and then stopped, started, inspected,
or connected to without re-running interactive setup.
"""

from __future__ import annotations

import os
import json
import logging
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from ai_guardian.daemon.discovery import DaemonTarget
from ai_guardian.daemon.rest_transport import DaemonConnectionError
from ai_guardian.ide_registry import (
    SANDBOX_CLI_IDE_TYPES_BY_RUNTIME,
    SUPPORTED_OPENSHELL_CLI_IDE_TYPES,
)
from ai_guardian.openshell_policy import (
    load_openshell_policy,
    validate_openshell_policy,
)

CONTAINER_RUNTIME = "container"
OPENSHELL_RUNTIME = "openshell"
SUPPORTED_RUNTIMES = (CONTAINER_RUNTIME, OPENSHELL_RUNTIME)

DEFAULT_CONTAINER_ENGINE = "podman"
DEFAULT_CONTAINER_IMAGE = "quay.io/redhatproductsecurity/ai-guardian:latest"
DEFAULT_OPENSHELL_IMAGE = "quay.io/redhatproductsecurity/ai-guardian-openshell:latest"
DEFAULT_CONTAINER_CLI = "codex"
DEFAULT_OPENSHELL_CLI = "codex"
DEFAULT_REST_PORT = "63152"
MANAGED_LABEL = "ai-guardian.managed=true"
DAEMON_LABEL = "ai-guardian.daemon=true"
MANAGED_LABEL_KEY = "ai-guardian.managed"
RUNTIME_LABEL_KEY = "ai-guardian.runtime"
DAEMON_LABEL_KEY = "ai-guardian.daemon"
OPENSHELL_ENTRYPOINT = "/usr/local/bin/entrypoint.sh"
OPENSHELL_SERVICE_NAME = "ai-guardian"
OPENSHELL_MODE_MANAGED = "ai-guardian"
OPENSHELL_MODE_NATIVE = "native"
OPENSHELL_PROVIDER_DOC_URL = (
    "https://github.com/RedHatProductSecurity/ai-guardian/blob/main/docs/Sandbox.md"
    "#openshell-provider-setup"
)
OPENSHELL_GCP_PROVIDER_TYPE = "google-cloud"
OPENSHELL_GCP_PROVIDER_NAME = "ai-guardian-google-cloud"
OPENSHELL_GCE_METADATA_HOST = "127.0.0.1:8174"
OPENSHELL_GCE_METADATA_ENVIRONMENT = (
    f"GCE_METADATA_HOST={OPENSHELL_GCE_METADATA_HOST}",
    f"GCE_METADATA_IP={OPENSHELL_GCE_METADATA_HOST}",
    "METADATA_SERVER_DETECTION=assume-present",
)
CONTAINER_GOOGLE_CREDENTIALS_PATH = (
    "/sandbox/.config/gcloud/application_default_credentials.json"
)
# Host configuration is staged outside the active sandbox config directory so
# an existing sandbox-local config can win over it at container startup.
CONTAINER_HOST_CONFIG_PATH = "/sandbox/.config/ai-guardian.host.json"
SANDBOX_CONFIG_STATE_DIRNAME = "sandboxes"
SANDBOX_CONFIG_FILENAME = "ai-guardian.json"
SANDBOX_CONFIG_METADATA_FILENAME = "metadata.json"

_OPENSHELL_BASE_POLICY_ENV = "AI_GUARDIAN_OPEN_SHELL_BASE_POLICY"
_OPENSHELL_AGENT_POLICY_DIR_ENV = "AI_GUARDIAN_OPEN_SHELL_AGENT_POLICY_DIR"
_OPENSHELL_GCP_CREDENTIAL_ENVIRONMENT = frozenset(
    {
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_SERVICE_ACCOUNT_KEY",
        "GOOGLE_CLOUD_KEYFILE_JSON",
        "GOOGLE_API_KEY",
        "GOOGLE_VERTEX_AI_TOKEN",
        "GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
        "VERTEX_AI_TOKEN",
        "VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
        "GCP_ADC_ACCESS_TOKEN",
        "GCP_SA_ACCESS_TOKEN",
        "GCP_ACCESS_TOKEN",
        "GCP_REFRESH_TOKEN",
        "GCP_PRIVATE_KEY",
        "GOOGLE_OAUTH_ACCESS_TOKEN",
        "GOOGLE_OAUTH_REFRESH_TOKEN",
        "GOOGLE_CLIENT_SECRET",
        "GOOGLE_REFRESH_TOKEN",
        "GCLOUD_SERVICE_KEY",
        "GCLOUD_AUTH_ACCESS_TOKEN",
    }
)
_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
_OPENSHELL_SERVICE_URL_RE = re.compile(r"https?://[^\s<>\[\]{}\"']+")

logger = logging.getLogger(__name__)

_KNOWN_CREDENTIAL_ENVIRONMENT = (
    "ANTHROPIC_API_KEY",
    "OPENAI_API_KEY",
    "OPENROUTER_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_API_KEY",
    "COPILOT_GITHUB_TOKEN",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GITLAB_TOKEN",
    "GITLAB_HOST",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
    "AZURE_OPENAI_API_KEY",
    "AZURE_OPENAI_ENDPOINT",
    "ACCEPT_PROPRIETARY_TOS",
)


def _requested_runtime(args) -> Optional[str]:
    """Return an explicitly selected runtime, if one was provided."""
    selected = (
        getattr(args, "runtime", None)
        or os.environ.get("AI_GUARDIAN_SANDBOX_RUNTIME")
        or None
    )
    if selected is None:
        return None
    if selected not in SUPPORTED_RUNTIMES:
        raise ValueError(
            f"unsupported sandbox runtime '{selected}'; "
            f"choose one of: {', '.join(SUPPORTED_RUNTIMES)}"
        )
    return selected


def _runtime(args) -> str:
    """Resolve the selected runtime, defaulting creation to OpenShell."""
    return _requested_runtime(args) or OPENSHELL_RUNTIME


def _container_engine(args) -> str:
    return (
        getattr(args, "container_engine", None)
        or os.environ.get("CONTAINER_ENGINE")
        or DEFAULT_CONTAINER_ENGINE
    )


def _container_userns_args(engine: str) -> List[str]:
    """Keep rootless Podman bind mounts owned by the invoking host user."""
    if Path(engine).name == "podman":
        return ["--userns=keep-id"]
    return []


def _container_engine_candidates(args) -> Tuple[str, ...]:
    """Return engines to probe when lifecycle selection is automatic."""
    selected = getattr(args, "container_engine", None) or os.environ.get(
        "CONTAINER_ENGINE"
    )
    if selected:
        return (selected,)
    return tuple(dict.fromkeys((DEFAULT_CONTAINER_ENGINE, "docker")))


def _container_runtime_name(args, name: str) -> str:
    """Return the native container name for a logical sandbox target."""
    return getattr(args, "container_name", None) or name


def _openshell_cli(args) -> str:
    return getattr(args, "openshell_cli", None) or os.environ.get(
        "OPENSHELL_CLI", "openshell"
    )


def _runtime_executable(args, runtime: str) -> str:
    """Return the native executable used by a sandbox runtime."""
    if runtime == CONTAINER_RUNTIME:
        return _container_engine(args)
    if runtime == OPENSHELL_RUNTIME:
        return _openshell_cli(args)
    raise ValueError(f"unsupported sandbox runtime: {runtime}")


def _missing_runtime_executable(args, runtime: str) -> Optional[str]:
    """Return a missing runtime executable, if one is not on ``PATH``."""
    if runtime == CONTAINER_RUNTIME:
        executables = _container_engine_candidates(args)
    else:
        executables = (_runtime_executable(args, runtime),)
    missing = [
        executable for executable in executables if shutil.which(executable) is None
    ]
    if len(missing) == len(executables):
        return ", ".join(missing)
    return None


def _command_args(args) -> List[str]:
    """Return arguments after an optional argparse ``--`` separator."""
    command = list(getattr(args, "command_args", None) or [])
    if command and command[0] == "--":
        return command[1:]
    return command


def _selected_cli(args, default: str) -> str:
    """Resolve the CLI executable selected for a sandbox."""
    return str(
        getattr(args, "cli", None) or os.environ.get("AI_GUARDIAN_CLI") or default
    ).strip()


def _opencode_agent(args, cli: str) -> Optional[str]:
    """Return the OpenCode agent profile selected for the CLI."""
    if cli != "opencode":
        return None

    selected = getattr(args, "opencode_agent", None)
    return (
        str(selected or os.environ.get("AI_GUARDIAN_OPENCODE_AGENT") or "").strip()
        or None
    )


def _agent_provider(args, cli: str) -> Optional[str]:
    """Return the model provider selected for the active CLI."""
    selected = getattr(args, "agent_provider", None)
    if selected is None and cli == "pi":
        selected = os.environ.get("AI_GUARDIAN_AGENT_PROVIDER")
    return str(selected or "").strip() or None


def _normalize_openshell_auth_mode(value: Any) -> Optional[str]:
    """Normalize an explicit OpenShell Codex authentication selection."""
    selected = str(value or "").strip().lower().replace("-", "_").replace(" ", "_")
    if not selected:
        return None
    if selected == "oauth":
        return "oauth"
    if selected in {"api_key", "apikey"}:
        return "api_key"
    raise ValueError(
        "unsupported OpenShell authentication mode "
        f"'{value}'; choose OAuth or API key"
    )


def _openshell_auth_mode(args) -> Optional[str]:
    """Return the explicit OpenShell authentication mode, if selected."""
    return _normalize_openshell_auth_mode(getattr(args, "openshell_auth", None))


def _openshell_mode(args) -> str:
    """Resolve the tray-only OpenShell creation mode."""
    selected = (
        str(getattr(args, "openshell_mode", None) or OPENSHELL_MODE_MANAGED)
        .strip()
        .lower()
        .replace("_", "-")
        .replace(" ", "-")
    )
    if selected in {OPENSHELL_MODE_NATIVE, "native-openshell"}:
        return OPENSHELL_MODE_NATIVE
    if selected in {
        OPENSHELL_MODE_MANAGED,
        "hooks",
        "ai-guardian-hooks",
        "managed",
    }:
        return OPENSHELL_MODE_MANAGED
    raise ValueError(
        "unsupported OpenShell creation mode "
        f"'{getattr(args, 'openshell_mode', None)}'; choose native or ai-guardian"
    )


def _openshell_explicit_command(args) -> List[str]:
    """Return the explicit command for the supported OpenShell CLI."""
    return _command_args(args)


def _image_for_runtime(args, runtime: str) -> str:
    """Resolve the selected image while preserving an explicit form value."""
    explicit = str(getattr(args, "image", None) or "").strip()
    if explicit:
        return explicit
    if runtime == CONTAINER_RUNTIME:
        return os.environ.get("AI_GUARDIAN_IMAGE", DEFAULT_CONTAINER_IMAGE)
    return os.environ.get(
        "AI_GUARDIAN_IMAGE",
        os.environ.get("AI_GUARDIAN_OPEN_SHELL_IMAGE", DEFAULT_OPENSHELL_IMAGE),
    )


def _validate_image_reference(image: Optional[str]) -> None:
    """Reject the common two-colon image typo before invoking a runtime.

    A single colon in an unqualified image is a tag (``image:tag``).  A colon
    before the repository path is a registry port and must be numeric
    (``localhost:5000/image:tag``).  This catches values such as
    ``localhost:ai-guardian:openshell`` instead of letting a runtime resolve
    or report them ambiguously.
    """
    value = str(image or "").strip()
    if not value:
        return

    first_component = value.split("/", 1)[0]
    if "/" not in value:
        if value.count(":") > 1:
            raise ValueError(
                f"invalid image reference '{value}'; use registry/name:tag, "
                "for example localhost/ai-guardian-openshell:dev"
            )
        return

    if ":" in first_component:
        port = first_component.rsplit(":", 1)[1]
        if not port.isdigit():
            raise ValueError(
                f"invalid image reference '{value}'; a registry port must be "
                "numeric, for example localhost:5000/image:tag"
            )


def _record_output(output: Optional[List[str]], text) -> None:
    """Append subprocess output to an optional programmatic log buffer."""
    if output is None or text is None:
        return
    if not isinstance(text, str):
        text = str(text)
    if text:
        output.append(text)


def _emit_output(
    message: str, *, output: Optional[List[str]] = None, error: bool = False
) -> None:
    """Write a command message to the CLI or an in-process log buffer."""
    if output is not None:
        output.append(f"{message}\n")
        return
    print(message, file=sys.stderr if error else sys.stdout)


def _run(
    command: Sequence[str],
    env: Optional[Dict[str, str]] = None,
    *,
    output: Optional[List[str]] = None,
) -> int:
    """Run a native runtime command, optionally capturing its output."""
    try:
        if output is None:
            return subprocess.run(list(command), env=env, check=False).returncode
        elif callable(getattr(output, "stream_callback", None)):
            process = subprocess.Popen(
                list(command),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            if process.stdout is not None:
                for line in iter(process.stdout.readline, ""):
                    output.append(line)
                process.stdout.close()
            return process.wait()
        else:
            result = subprocess.run(
                list(command),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            _record_output(output, result.stdout)
            _record_output(output, result.stderr)
    except FileNotFoundError:
        _emit_output(
            f"Error: required executable was not found: {command[0]}",
            output=output,
            error=True,
        )
        return 127
    except OSError as exc:
        _emit_output(f"Error running {command[0]}: {exc}", output=output, error=True)
        return 1
    return result.returncode


def _run_capture(
    command: Sequence[str], *, timeout: float = 10
) -> Optional[subprocess.CompletedProcess]:
    """Run a runtime probe without forwarding its output to the user."""
    try:
        return subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            check=False,
            timeout=timeout,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return None


def _parse_openshell_json_output(
    result: Optional[subprocess.CompletedProcess], description: str
) -> Any:
    """Decode a JSON response from the OpenShell CLI with safe diagnostics."""
    if result is None:
        raise ValueError(f"OpenShell {description} command was not available")
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        suffix = f": {detail}" if detail else ""
        raise ValueError(f"OpenShell {description} failed{suffix}")
    try:
        return json.loads(result.stdout or "")
    except (TypeError, json.JSONDecodeError) as exc:
        raise ValueError(f"OpenShell {description} returned invalid JSON") from exc


def list_openshell_sandboxes(args=None) -> List[Dict[str, Any]]:
    """Return live OpenShell sandboxes eligible for policy updates."""
    base_command = [_openshell_cli(args), "sandbox", "list", "--output", "json"]
    all_records = []
    page_token = ""
    while True:
        command = [*base_command]
        if page_token:
            command.extend(["--page-token", page_token])
        result = _run_capture(command)
        payload = _parse_openshell_json_output(result, "sandbox list")
        records = payload.get("sandboxes") if isinstance(payload, dict) else payload
        if not isinstance(records, list):
            raise ValueError("OpenShell sandbox list did not contain a sandbox array")
        all_records.extend(records)
        next_token = (
            payload.get("next_page_token", "") if isinstance(payload, dict) else ""
        )
        if (
            not isinstance(next_token, str)
            or not next_token
            or next_token == page_token
        ):
            break
        page_token = next_token

    sandboxes = []
    for record in all_records:
        if not isinstance(record, dict):
            continue
        name = record.get("name") or record.get("sandbox_name")
        if not isinstance(name, str) or not name.strip():
            continue
        phase = str(record.get("phase") or record.get("status") or "unknown")
        if phase.casefold() in {"deleted", "deleting"}:
            continue
        labels = record.get("labels")
        sandboxes.append(
            {
                "name": name.strip(),
                "phase": phase.strip(),
                "labels": dict(labels) if isinstance(labels, dict) else {},
                "record": record,
            }
        )
    return sorted(sandboxes, key=lambda item: item["name"].casefold())


def get_openshell_base_policy(args, name: str) -> Dict[str, Any]:
    """Read a round-trippable base policy from an existing sandbox."""
    result = _run_capture(
        [
            _openshell_cli(args),
            "policy",
            "get",
            name,
            "--base",
            "--output",
            "json",
        ]
    )
    payload = _parse_openshell_json_output(result, "policy get")
    policy = payload.get("policy") if isinstance(payload, dict) else None
    if not isinstance(policy, dict) and isinstance(payload, dict):
        policy = payload
    if not isinstance(policy, dict):
        raise ValueError("OpenShell policy get did not contain a base policy")
    return validate_openshell_policy(policy, Path(f"<sandbox:{name}>"))


def prepare_openshell_policy_update(
    args,
    name: str,
    policy_paths: Sequence[Path],
) -> Tuple[Path, Path, Dict[str, Any], Dict[str, Any]]:
    """Merge overlays into a sandbox base policy before confirmation.

    The returned temporary directory belongs to the caller, which must remove
    it after ``openshell policy set`` completes or the user cancels.
    """
    if not policy_paths:
        raise ValueError("select an OpenShell policy before applying it")

    current_policy = get_openshell_base_policy(args, name)
    updated_policy = dict(current_policy)
    for path in policy_paths:
        policy_path = Path(path).expanduser()
        if not policy_path.is_file():
            raise ValueError(f"OpenShell policy file not found: {policy_path}")
        updated_policy = _merge_openshell_policy_values(
            updated_policy, load_openshell_policy(policy_path)
        )

    # A policy update replaces the live policy.  Refuse an overlay that would
    # erase the existing sandbox's core controls instead of silently weakening
    # the sandbox while adding middleware.
    for required_section in ("filesystem_policy", "network_policies"):
        if required_section in current_policy and not isinstance(
            updated_policy.get(required_section), dict
        ):
            raise ValueError(
                f"selected policy would replace {required_section} with a non-mapping"
            )
    updated_policy = validate_openshell_policy(
        updated_policy, Path(f"<sandbox:{name}:updated>")
    )

    try:
        temporary_dir = Path(
            tempfile.mkdtemp(
                prefix="ai-guardian-openshell-policy-update.",
                dir=os.environ.get("TMPDIR") or None,
            )
        )
        policy_path = temporary_dir / "policy.yaml"
        import yaml

        policy_path.write_text(
            yaml.safe_dump(updated_policy, sort_keys=False), encoding="utf-8"
        )
        os.chmod(policy_path, 0o600)
    except (OSError, UnicodeError, ImportError) as exc:
        if "temporary_dir" in locals():
            shutil.rmtree(temporary_dir, ignore_errors=True)
        raise ValueError(f"unable to prepare OpenShell policy update: {exc}") from exc

    return policy_path, temporary_dir, current_policy, updated_policy


def _write_edited_openshell_policy(
    policy_path: Path,
    name: str,
    current_policy: Mapping[str, Any],
    policy_text: str,
) -> Dict[str, Any]:
    """Validate edited policy YAML and replace only the private prepared file."""
    import yaml

    try:
        value = yaml.safe_load(policy_text)
    except yaml.YAMLError as exc:
        raise ValueError(f"edited OpenShell policy has invalid YAML: {exc}") from exc

    updated_policy = validate_openshell_policy(value, Path(f"<sandbox:{name}:edited>"))
    for required_section in ("filesystem_policy", "network_policies"):
        if (
            required_section in current_policy
            and required_section not in updated_policy
        ):
            raise ValueError(
                f"edited policy must preserve {required_section} from the sandbox base"
            )

    try:
        policy_path.write_text(
            yaml.safe_dump(updated_policy, sort_keys=False), encoding="utf-8"
        )
        os.chmod(policy_path, 0o600)
    except (OSError, UnicodeError) as exc:
        raise ValueError(f"unable to save edited OpenShell policy: {exc}") from exc
    return updated_policy


def apply_openshell_policy(
    args,
    name: str,
    policy_path: Path,
    *,
    output: Optional[List[str]] = None,
) -> int:
    """Apply one complete prepared policy through the native OpenShell CLI."""
    return _run(
        [
            _openshell_cli(args),
            "policy",
            "set",
            name,
            "--policy",
            str(policy_path),
            "--wait",
        ],
        output=output,
    )


def _sandbox_name_exists(args, runtime: str, name: str) -> bool:
    """Return whether a native runtime resource already uses ``name``."""
    if runtime == CONTAINER_RUNTIME:
        command = [_container_engine(args), "inspect", name]
    elif runtime == OPENSHELL_RUNTIME:
        command = [_openshell_cli(args), "sandbox", "get", name, "--output", "json"]
    else:
        raise ValueError(f"unsupported sandbox runtime: {runtime}")

    result = _run_capture(command)
    return bool(result and result.returncode == 0)


def _is_ai_guardian_labels(labels) -> bool:
    """Return whether runtime metadata identifies an AI Guardian resource."""
    if not isinstance(labels, dict):
        return False
    return (
        labels.get(MANAGED_LABEL_KEY) == "true"
        or labels.get(DAEMON_LABEL_KEY) == "true"
        or labels.get(RUNTIME_LABEL_KEY) in SUPPORTED_RUNTIMES
    )


def _container_is_ai_guardian(args, name: str, *, engine: Optional[str] = None) -> bool:
    """Check an exact container name without printing a probe error."""
    result = _run_capture(
        [
            engine or _container_engine(args),
            "inspect",
            _container_runtime_name(args, name),
        ]
    )
    if not result or result.returncode != 0:
        return False
    try:
        payload = json.loads(result.stdout or "")
    except (TypeError, json.JSONDecodeError):
        return False

    records = payload if isinstance(payload, list) else [payload]
    for record in records:
        if not isinstance(record, dict):
            continue
        config = record.get("Config")
        labels = config.get("Labels") if isinstance(config, dict) else None
        if labels is None:
            labels = record.get("Labels")
        if _is_ai_guardian_labels(labels):
            return True
    return False


def _openshell_is_ai_guardian(args, name: str) -> bool:
    """Check an exact OpenShell sandbox name without printing probe errors."""
    result = _run_capture(
        [_openshell_cli(args), "sandbox", "get", name, "--output", "json"]
    )
    if not result or result.returncode != 0:
        return False
    try:
        payload = json.loads(result.stdout or "")
    except (TypeError, json.JSONDecodeError):
        return False
    if not isinstance(payload, dict):
        return False
    return _is_ai_guardian_labels(payload.get("labels") or payload.get("Labels"))


def _resolve_lifecycle_runtime(args, operation: str) -> Optional[str]:
    """Resolve a lifecycle runtime from an option or resource metadata."""
    requested = _requested_runtime(args)
    if requested:
        return requested

    if operation == "list":
        return None

    name = getattr(args, "name", None)
    if not name:
        raise ValueError(
            f"sandbox name is required to auto-detect the runtime for {operation}"
        )

    matches = []
    container_matches = [
        engine
        for engine in _container_engine_candidates(args)
        if _container_is_ai_guardian(args, name, engine=engine)
    ]
    if len(container_matches) > 1:
        raise ValueError(
            f"multiple AI Guardian container sandboxes named '{name}' were found; "
            "specify --container-engine"
        )
    container_match = bool(container_matches)
    if container_match:
        args.container_engine = container_matches[0]
    openshell_match = _openshell_is_ai_guardian(args, name)
    missing_executables = []
    if container_match:
        matches.append(CONTAINER_RUNTIME)
    if openshell_match:
        matches.append(OPENSHELL_RUNTIME)
    for runtime, matched in (
        (CONTAINER_RUNTIME, container_match),
        (OPENSHELL_RUNTIME, openshell_match),
    ):
        if not matched:
            executable = _missing_runtime_executable(args, runtime)
            if executable:
                missing_executables.append(f"{runtime} ({executable})")

    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        raise ValueError(
            f"multiple AI Guardian sandboxes named '{name}' were found; "
            "specify --runtime"
        )
    if missing_executables:
        raise ValueError(
            f"could not auto-detect runtime for sandbox '{name}'; "
            "required executable(s) not found: " + ", ".join(missing_executables)
        )
    raise ValueError(
        f"AI Guardian sandbox '{name}' was not found; "
        "specify --runtime for an unmanaged resource"
    )


def _parse_json_lines(output: str):
    """Parse either one JSON document or newline-delimited JSON."""
    try:
        return json.loads(output)
    except (TypeError, json.JSONDecodeError):
        records = []
        for line in (output or "").splitlines():
            try:
                records.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return records


def _run_all_lifecycle_lists(args, *, output: Optional[List[str]] = None) -> int:
    """List managed sandboxes from both runtimes when no runtime is given."""
    successes = []
    failures = []
    for runtime in SUPPORTED_RUNTIMES:
        result = _run_capture(_lifecycle_command(args, "list", runtime=runtime))
        if result is None:
            executable = _missing_runtime_executable(args, runtime)
            if executable:
                detail = f"required executable was not found: {executable}"
            else:
                detail = "runtime command was unavailable or timed out"
            failures.append((runtime, detail))
        elif result.returncode == 0:
            successes.append((runtime, result))
        else:
            failures.append((runtime, (result.stderr or "").strip()))

    if not successes:
        _emit_output(
            "Error: unable to list AI Guardian sandboxes in any supported runtime.",
            output=output,
            error=True,
        )
        for runtime, detail in failures:
            if detail:
                _emit_output(f"{runtime}: {detail}", output=output, error=True)
        return 1

    for runtime, detail in failures:
        if detail:
            _emit_output(f"Warning: {runtime}: {detail}", output=output, error=True)

    if getattr(args, "json_output", False):
        payload = {
            runtime: _parse_json_lines(result.stdout or "")
            for runtime, result in successes
        }
        _emit_output(json.dumps(payload, indent=2), output=output)
        return 0

    for index, (runtime, result) in enumerate(successes):
        if index:
            _emit_output("", output=output)
        if len(successes) > 1:
            _emit_output(f"{runtime} sandboxes:", output=output)
        if result.stderr:
            if output is None:
                print(result.stderr, end="")
            else:
                _record_output(output, result.stderr)
        if result.stdout:
            if output is None:
                print(result.stdout, end="")
            else:
                _record_output(output, result.stdout)
    return 0


def _config_dir(args) -> Path:
    configured = getattr(args, "config_dir", None)
    if configured:
        return Path(configured).expanduser()

    for environment_name in ("AI_GUARDIAN_CONFIG_DIR", "AI_GUARDIAN_HOME"):
        value = os.environ.get(environment_name)
        if value:
            return Path(value).expanduser()

    if os.environ.get("XDG_CONFIG_HOME"):
        return Path(os.environ["XDG_CONFIG_HOME"]).expanduser() / "ai-guardian"
    return Path.home() / ".config" / "ai-guardian"


def _sandbox_config_state_root() -> Path:
    """Return the host directory containing sandbox config snapshots."""
    from ai_guardian.config.utils import get_state_dir

    return get_state_dir() / SANDBOX_CONFIG_STATE_DIRNAME


def _safe_sandbox_name(name: str) -> str:
    """Convert a logical sandbox name into a safe state-directory component."""
    safe_name = re.sub(r"[^A-Za-z0-9_.-]", "_", name).strip(".")
    return safe_name or "sandbox"


def _sandbox_config_snapshot_root(name: str) -> Path:
    """Return the snapshot directory for a logical sandbox name."""
    return _sandbox_config_state_root() / _safe_sandbox_name(name)


def _atomic_write_json(path: Path, value: dict) -> None:
    """Write a JSON object atomically with user-only permissions."""
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    descriptor, temporary_path = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump(value, stream, indent=2)
            stream.write("\n")
        os.chmod(temporary_path, 0o600)
        os.replace(temporary_path, path)
    except Exception:
        try:
            os.unlink(temporary_path)
        except OSError:
            pass  # intentionally silent — cleanup of temporary state
        raise


def _snapshot_candidates(name: str, runtime: Optional[str] = None) -> List[Path]:
    """Return valid snapshots, optionally limited to one runtime."""
    snapshot_root = _sandbox_config_snapshot_root(name)
    try:
        candidates = [
            path / SANDBOX_CONFIG_FILENAME
            for path in snapshot_root.iterdir()
            if path.is_dir() and (path / SANDBOX_CONFIG_FILENAME).is_file()
        ]
    except OSError:
        return []
    if runtime:
        candidates = [
            path
            for path in candidates
            if (
                not _snapshot_metadata(path).get("runtime")
                or _snapshot_metadata(path).get("runtime") == runtime
            )
        ]
    return sorted(candidates, key=lambda path: path.parent.name, reverse=True)


def _snapshot_metadata(snapshot_path: Path) -> dict:
    """Read optional metadata for a configuration snapshot."""
    metadata_path = snapshot_path.parent / SANDBOX_CONFIG_METADATA_FILENAME
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    return metadata if isinstance(metadata, dict) else {}


def _load_snapshot_config(
    name: str, selector: str = "latest", runtime: Optional[str] = None
) -> Tuple[Path, dict]:
    """Load a saved snapshot selected by ``latest`` or timestamp."""
    if selector == "latest":
        candidates = _snapshot_candidates(name, runtime)
        snapshot_path = candidates[0] if candidates else None
    else:
        if not re.fullmatch(r"[0-9]{8}T[0-9]{6}\.[0-9]{6}Z(?:-[0-9]+)?", str(selector)):
            raise ValueError(
                "snapshot must be 'latest' or a timestamp returned by "
                "'ai-guardian sandbox config list'"
            )
        snapshot_path = (
            _sandbox_config_snapshot_root(name) / selector / SANDBOX_CONFIG_FILENAME
        )
        if snapshot_path.is_file() and runtime:
            stored_runtime = _snapshot_metadata(snapshot_path).get("runtime")
            if stored_runtime and stored_runtime != runtime:
                snapshot_path = None
        if snapshot_path is not None and not snapshot_path.is_file():
            snapshot_path = None

    if snapshot_path is None:
        raise ValueError(
            f"no configuration snapshot found for sandbox '{name}'; "
            "run 'ai-guardian sandbox config save' first"
        )

    try:
        config = json.loads(snapshot_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"unable to read sandbox config snapshot: {snapshot_path}"
        ) from exc
    if not isinstance(config, dict):
        raise ValueError(
            f"sandbox config snapshot is not a JSON object: {snapshot_path}"
        )
    return snapshot_path, config


def _write_sandbox_config_snapshot(name: str, runtime: str, config: dict) -> Path:
    """Persist a daemon configuration as a timestamped host snapshot."""
    saved_at = datetime.now(timezone.utc)
    timestamp = saved_at.strftime("%Y%m%dT%H%M%S.%fZ")
    snapshot_root = _sandbox_config_snapshot_root(name)
    snapshot_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    snapshot_dir = snapshot_root / timestamp
    suffix = 1
    while snapshot_dir.exists():
        snapshot_dir = snapshot_root / f"{timestamp}-{suffix}"
        suffix += 1
    snapshot_dir.mkdir(mode=0o700)

    config_path = snapshot_dir / SANDBOX_CONFIG_FILENAME
    _atomic_write_json(config_path, config)
    _atomic_write_json(
        snapshot_dir / SANDBOX_CONFIG_METADATA_FILENAME,
        {
            "sandbox_name": name,
            "runtime": runtime,
            "saved_at": saved_at.isoformat().replace("+00:00", "Z"),
        },
    )
    return config_path


def _list_sandbox_config_snapshots(
    name: Optional[str] = None, runtime: Optional[str] = None
) -> List[dict]:
    """Return saved snapshot metadata, newest snapshots first."""
    if name:
        snapshot_roots = [_sandbox_config_snapshot_root(name)]
    else:
        try:
            snapshot_roots = [
                path for path in _sandbox_config_state_root().iterdir() if path.is_dir()
            ]
        except OSError:
            snapshot_roots = []

    records = []
    for snapshot_root in snapshot_roots:
        discovered_name = name or snapshot_root.name
        for snapshot_path in _snapshot_candidates(discovered_name, runtime):
            metadata = _snapshot_metadata(snapshot_path)
            records.append(
                {
                    "sandbox_name": metadata.get("sandbox_name", discovered_name),
                    "runtime": metadata.get("runtime", "unknown"),
                    "saved_at": metadata.get("saved_at", snapshot_path.parent.name),
                    "snapshot": str(snapshot_path),
                }
            )
    return sorted(records, key=lambda record: record["snapshot"], reverse=True)


def _initial_config_source(args) -> Optional[Path]:
    """Return the host-side file to seed a new sandbox configuration from."""
    restore_selector = getattr(args, "restore_config", None)
    if restore_selector:
        name = getattr(args, "name", None)
        if not name:
            raise ValueError("--name is required with --restore-config")
        snapshot_path, _config = _load_snapshot_config(
            name,
            restore_selector,
            runtime=_requested_runtime(args) or _runtime(args),
        )
        return snapshot_path

    # Reusing a logical sandbox name should preserve its saved configuration
    # when one exists. Explicit profiles/config directories and the tray's
    # Host/default choice remain authoritative fresh-config sources.
    if (
        getattr(args, "name", None)
        and not getattr(args, "profile", None)
        and not getattr(args, "config_dir", None)
        and not getattr(args, "fresh_config", False)
    ):
        runtime = _requested_runtime(args) or _runtime(args)
        candidates = _snapshot_candidates(args.name, runtime)
        if candidates:
            args.restore_config = "latest"
            return candidates[0]

    config_path = _config_dir(args) / SANDBOX_CONFIG_FILENAME
    return config_path if config_path.is_file() else None


def _path_like_profile(profile: str) -> bool:
    return profile.startswith(("/", "./", "../")) or os.sep in profile


def _profile_source(
    profile: Optional[str], config_dir: Path
) -> Tuple[Optional[Path], str]:
    """Resolve a custom profile file and its sandbox-relative destination."""
    if not profile or profile.startswith("@"):
        return None, profile or ""

    if _path_like_profile(profile):
        source = Path(profile).expanduser()
    else:
        source = config_dir / "profiles" / profile
        if source.suffix != ".json":
            source = source.with_suffix(".json")

    if not source.is_file():
        raise ValueError(f"custom profile file not found: {source}")
    return source, f"/sandbox/.config/ai-guardian/profiles/{source.name}"


def _add_container_environment(
    command: List[str], args, *, child_env: Dict[str, str]
) -> None:
    """Add non-secret setup values and pass selected host credentials through."""
    cli = _selected_cli(args, DEFAULT_CONTAINER_CLI)
    values = [
        f"AI_GUARDIAN_AGENT={cli}",
        f"AI_GUARDIAN_IDE={cli}",
        f"AI_GUARDIAN_REST_PORT={DEFAULT_REST_PORT}",
        "AI_GUARDIAN_CONFIG_DIR=/sandbox/.config/ai-guardian",
        "AI_GUARDIAN_HOME=/sandbox/.config/ai-guardian",
        f"AI_GUARDIAN_SETUP_SCOPE={os.environ.get('AI_GUARDIAN_SETUP_SCOPE', 'selected')}",
    ]
    opencode_agent = _opencode_agent(args, cli)
    if opencode_agent:
        values.append(f"AI_GUARDIAN_OPENCODE_AGENT={opencode_agent}")
    if cli == "qwen":
        values.append("QWEN_HOME=/sandbox/.qwen")
    explicit_api_key = getattr(args, "api_key", None)
    vertex_project = os.environ.get("ANTHROPIC_VERTEX_PROJECT_ID") or os.environ.get(
        "VERTEX_AI_PROJECT_ID"
    )
    use_vertex = cli == "claude" and bool(vertex_project) and not explicit_api_key
    for value in values:
        command.extend(["--env", value])

    # Let the runtime read host credentials from the child environment instead
    # of putting their values in the engine command line.
    for name in _KNOWN_CREDENTIAL_ENVIRONMENT:
        if name == "ANTHROPIC_API_KEY" and use_vertex:
            continue
        if os.environ.get(name):
            command.extend(["--env", name])

    if cli == "qwen":
        for name in ("OPENAI_BASE_URL", "OPENAI_MODEL", "OPENAI_WIRE_API"):
            if os.environ.get(name):
                command.extend(["--env", name])

    api_key = explicit_api_key or (
        os.environ.get("ANTHROPIC_API_KEY") if not use_vertex else None
    )
    if api_key:
        child_env["ANTHROPIC_API_KEY"] = api_key
        command.extend(["--env", "ANTHROPIC_API_KEY"])

    if use_vertex:
        vertex_region = os.environ.get("CLOUD_ML_REGION") or os.environ.get(
            "VERTEX_AI_REGION", "global"
        )
        command.extend(
            [
                "--env",
                "CLAUDE_CODE_USE_VERTEX=1",
                "--env",
                f"ANTHROPIC_VERTEX_PROJECT_ID={vertex_project}",
                "--env",
                f"CLOUD_ML_REGION={vertex_region}",
            ]
        )
        adc_path = _container_google_adc_path()
        if adc_path and adc_path.is_file():
            command.extend(
                [
                    "--env",
                    f"GOOGLE_APPLICATION_CREDENTIALS={CONTAINER_GOOGLE_CREDENTIALS_PATH}",
                    "--volume",
                    f"{adc_path}:{CONTAINER_GOOGLE_CREDENTIALS_PATH}:ro,z",
                ]
            )
        else:
            logger.warning(
                "Vertex AI is configured for the container, but Google ADC "
                "credentials were not found; run 'gcloud auth "
                "application-default login' or set GOOGLE_APPLICATION_CREDENTIALS"
            )

    for value in getattr(args, "environment", None) or []:
        command.extend(["--env", value])


def _container_google_adc_path() -> Optional[Path]:
    """Return the host Google ADC path used by a container sandbox."""
    configured = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS")
    if configured:
        return Path(configured).expanduser()

    candidates = [
        Path.home() / ".config" / "gcloud" / "application_default_credentials.json"
    ]
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.insert(
            0,
            Path(appdata) / "gcloud" / "application_default_credentials.json",
        )
    return next((candidate for candidate in candidates if candidate.is_file()), None)


def _openshell_asset_roots() -> List[Path]:
    """Return source-tree and installed locations for OpenShell assets."""
    repository_root = Path(__file__).resolve().parents[2] / "container"
    installed_root = Path(__file__).resolve().parent / "sandbox_assets"
    return [repository_root, installed_root]


def _openshell_policy_assets(args, cli: str) -> Tuple[Path, Path]:
    """Resolve the baseline and selected-CLI OpenShell policy fragments."""
    base_override = os.environ.get(_OPENSHELL_BASE_POLICY_ENV)
    cli_policy_dir = os.environ.get(_OPENSHELL_AGENT_POLICY_DIR_ENV)
    roots = _openshell_asset_roots()

    if base_override:
        base_path = Path(base_override).expanduser()
    else:
        base_path = next(
            (
                root / "policies" / "base.yaml"
                for root in roots
                if (root / "policies" / "base.yaml").is_file()
            ),
            roots[0] / "policies" / "base.yaml",
        )

    if cli_policy_dir:
        cli_path = Path(cli_policy_dir).expanduser() / f"{cli}.yaml"
    else:
        cli_path = next(
            (
                root / "policies" / "agents" / f"{cli}.yaml"
                for root in roots
                if (root / "policies" / "agents" / f"{cli}.yaml").is_file()
            ),
            roots[0] / "policies" / "agents" / f"{cli}.yaml",
        )

    if not base_path.is_file():
        raise ValueError(f"OpenShell base policy not found: {base_path}")
    if not cli_path.is_file():
        raise ValueError(
            f"OpenShell policy fragment not found for CLI '{cli}': {cli_path}"
        )
    return base_path, cli_path


def _load_openshell_policy(path: Path) -> Dict[str, Any]:
    """Load one YAML OpenShell policy fragment as a mapping."""
    return load_openshell_policy(path)


def _merge_openshell_policy_values(base: Any, overlay: Any) -> Any:
    """Deep-merge policy mappings while replacing scalar and list values."""
    if isinstance(base, dict) and isinstance(overlay, dict):
        merged = dict(base)
        for key, value in overlay.items():
            merged[key] = (
                _merge_openshell_policy_values(merged[key], value)
                if key in merged
                else value
            )
        return merged
    return overlay


def _openshell_vertex_policy_overlay(
    cli: str, provider: str, region: str
) -> Dict[str, Any]:
    """Bind native Vertex endpoints to the selected gateway-owned GCP provider."""
    _validate_openshell_vertex_region(region)
    binaries = (
        [
            "/sandbox/.local/bin/claude",
            "/sandbox/.local/share/claude/versions/**",
            "/usr/local/bin/claude",
            "/usr/bin/claude",
            "/usr/local/bin/node",
            "/usr/bin/node",
        ]
        if cli == "claude"
        else ["/usr/local/bin/opencode", "/usr/bin/opencode"]
    )
    endpoints = [
        "aiplatform.googleapis.com",
        "aiplatform.us.rep.googleapis.com",
        "aiplatform.eu.rep.googleapis.com",
    ]
    if region != "global":
        endpoints.append(f"{region}-aiplatform.googleapis.com")
    return {
        "network_policies": {
            "ai_guardian_google_vertex": {
                "name": "ai-guardian-google-vertex",
                "endpoints": [
                    {
                        "host": host,
                        "port": 443,
                        "protocol": "rest",
                        "access": "read-write",
                        "enforcement": "enforce",
                        "credential_binding": {"provider": provider},
                    }
                    for host in endpoints
                ],
                "binaries": [{"path": path} for path in binaries],
            }
        }
    }


def _validate_openshell_vertex_region(region: str) -> None:
    """Reject values that cannot safely identify a Google Cloud location."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", region):
        raise ValueError("Vertex region must be a single Google Cloud location name")


def _compose_openshell_policy(
    args,
    cli: str,
    *,
    extra_overlays: Sequence[Path] = (),
    include_agent_policy: bool = True,
    vertex_provider: Optional[str] = None,
    vertex_region: str = "global",
) -> Tuple[Path, Path]:
    """Compose baseline, user overlays, and optional selected-CLI policy."""
    import yaml

    base_path, cli_path = _openshell_policy_assets(args, cli)
    overlay_paths = [
        Path(value).expanduser() for value in getattr(args, "policy", None) or []
    ]
    for policy_path in overlay_paths:
        if not policy_path.is_file():
            raise ValueError(f"OpenShell policy file not found: {policy_path}")

    policy: Dict[str, Any] = {}
    policy_paths = [base_path, *overlay_paths]
    if include_agent_policy:
        policy_paths.append(cli_path)
    policy_paths.extend(extra_overlays)
    for path in policy_paths:
        policy = _merge_openshell_policy_values(policy, _load_openshell_policy(path))
    if vertex_provider:
        policy = _merge_openshell_policy_values(
            policy,
            _openshell_vertex_policy_overlay(cli, vertex_provider, vertex_region),
        )
    policy.setdefault("version", 1)
    if policy["version"] != 1:
        raise ValueError("OpenShell policy version must be 1")
    network_policies = policy.get("network_policies")
    if network_policies is not None and not isinstance(network_policies, dict):
        raise ValueError("network_policies must be a YAML mapping")
    try:
        temporary_dir = Path(
            tempfile.mkdtemp(
                prefix="ai-guardian-openshell-policy.",
                dir=os.environ.get("TMPDIR") or None,
            )
        )
    except OSError as exc:
        raise ValueError(
            f"unable to create a temporary directory for the OpenShell policy: {exc}"
        ) from exc
    policy_path = temporary_dir / "policy.yaml"
    try:
        policy_path.write_text(
            yaml.safe_dump(policy, sort_keys=False), encoding="utf-8"
        )
        os.chmod(policy_path, 0o600)
    except (OSError, UnicodeError, yaml.YAMLError) as exc:
        shutil.rmtree(temporary_dir, ignore_errors=True)
        raise ValueError(f"unable to compose OpenShell policy: {exc}") from exc
    return policy_path, temporary_dir


def _openshell_host_home() -> Path:
    """Return the host home used for provider credential discovery."""
    configured = os.environ.get("HOME")
    return Path(configured).expanduser() if configured else Path.home()


def _openshell_environment_path(
    environment: Mapping[str, str], variable: str, *home_parts: str
) -> Path:
    """Resolve an environment path without probing the home directory unnecessarily."""
    configured = environment.get(variable)
    if configured:
        return Path(configured).expanduser()
    return _openshell_host_home().joinpath(*home_parts)


def _openshell_environment_values(args) -> Dict[str, str]:
    """Parse explicit KEY=VALUE values for provider discovery as well."""
    values = {}
    for raw_value in getattr(args, "environment", None) or []:
        key, separator, value = str(raw_value).partition("=")
        if separator and key:
            values[key] = value
    return values


def _openshell_provider_environment(args, cli: str) -> Dict[str, str]:
    """Build a temporary provider-process environment without command leaks."""
    environment = os.environ.copy()
    environment.update(_openshell_environment_values(args))

    if cli == "codex":
        codex_home = _openshell_environment_path(environment, "CODEX_HOME", ".codex")
        auth_path = codex_home / "auth.json"
        try:
            auth = json.loads(auth_path.read_text(encoding="utf-8"))
        except (OSError, UnicodeError, json.JSONDecodeError):
            auth = {}
        auth_api_key = auth.get("OPENAI_API_KEY") if isinstance(auth, dict) else None
        if (
            isinstance(auth_api_key, str)
            and auth_api_key
            and not environment.get("OPENAI_API_KEY")
        ):
            environment["OPENAI_API_KEY"] = auth_api_key
        tokens = auth.get("tokens", {}) if isinstance(auth, dict) else {}
        if isinstance(tokens, dict):
            for token_key, environment_name in (
                ("access_token", "CODEX_AUTH_ACCESS_TOKEN"),
                ("refresh_token", "CODEX_AUTH_REFRESH_TOKEN"),
                ("account_id", "CODEX_AUTH_ACCOUNT_ID"),
                ("id_token", "CODEX_AUTH_ID_TOKEN"),
            ):
                if not environment.get(environment_name) and tokens.get(token_key):
                    environment[environment_name] = str(tokens[token_key])
    return environment


def _openshell_vertex_context(args, cli: str) -> Tuple[Optional[str], str]:
    """Return non-secret Vertex project/region settings for supported agents."""
    explicit_environment = _openshell_environment_values(args)

    def configured_value(names: Sequence[str]) -> Optional[str]:
        # Explicit sandbox options take precedence over the tray/CLI process
        # environment even when they use a different accepted alias.
        for source in (explicit_environment, os.environ):
            for name in names:
                value = source.get(name)
                if value:
                    return value
        return None

    project: Optional[str] = None
    project = configured_value(
        (
            "ANTHROPIC_VERTEX_PROJECT_ID",
            "VERTEX_AI_PROJECT_ID",
            "GOOGLE_CLOUD_PROJECT",
            "GCP_PROJECT",
            "GCP_PROJECT_ID",
        )
    )
    region = (
        configured_value(("CLOUD_ML_REGION", "VERTEX_AI_REGION", "VERTEX_LOCATION"))
        or "global"
    )
    if cli not in {"claude", "opencode"}:
        return None, region
    if cli == "opencode" and _opencode_agent(args, cli) != "claude":
        return None, region
    if project:
        _validate_openshell_vertex_region(region)
    return project, region


def _openshell_google_adc_path(args) -> Path:
    """Resolve the host ADC file used only by the gateway provider command."""
    environment = os.environ.copy()
    environment.update(_openshell_environment_values(args))
    configured = environment.get("GOOGLE_APPLICATION_CREDENTIALS")
    if configured:
        return Path(configured).expanduser()
    appdata = environment.get("APPDATA")
    if appdata:
        candidate = Path(appdata) / "gcloud" / "application_default_credentials.json"
        if candidate.is_file():
            return candidate
    home = Path(environment.get("HOME") or _openshell_host_home())
    return home / ".config" / "gcloud" / "application_default_credentials.json"


def _openshell_provider_type(args, name: str) -> Optional[str]:
    """Read only the provider type, never credential/config values."""
    result = _run_capture([_openshell_cli(args), "provider", "get", name])
    if result is None or result.returncode != 0:
        return None
    provider_output = result.stdout or ""
    payload = _parse_json_lines(provider_output)
    if not isinstance(payload, dict):
        # OpenShell 0.1.3's provider-get command has no output-format flag and
        # prints a human-readable "Type: ..." row.
        type_line = re.search(r"(?m)^\s*Type:\s*(\S+)\s*$", provider_output)
        return type_line.group(1) if type_line else None
    provider = payload.get("provider", payload)
    if isinstance(provider, dict):
        provider_type = provider.get("type") or provider.get("provider_type")
        if provider_type:
            return str(provider_type)
    return None


def _run_openshell_provider_command(
    command: Sequence[str], environment: Mapping[str, str]
) -> Optional[int]:
    """Run a credential-bearing provider command without exposing its output."""
    try:
        return subprocess.run(
            list(command),
            env=dict(environment),
            capture_output=True,
            text=True,
            check=False,
            timeout=60,
        ).returncode
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return None


def _ensure_openshell_google_cloud_provider(
    args,
    project: str,
    region: str,
    *,
    output: Optional[List[str]] = None,
) -> str:
    """Create or refresh a gateway-owned Google Cloud ADC provider."""
    profiles = _openshell_provider_profiles(args)
    if OPENSHELL_GCP_PROVIDER_TYPE not in profiles:
        raise ValueError(
            _openshell_missing_profile_error(OPENSHELL_GCP_PROVIDER_TYPE, profiles)
        )
    exists = _openshell_provider_exists(args, OPENSHELL_GCP_PROVIDER_NAME)
    if exists:
        current_type = _openshell_provider_type(args, OPENSHELL_GCP_PROVIDER_NAME)
        if current_type != OPENSHELL_GCP_PROVIDER_TYPE:
            raise ValueError(
                f"OpenShell provider '{OPENSHELL_GCP_PROVIDER_NAME}' has an "
                "unavailable or unexpected type; verify it uses the imported "
                f"'{OPENSHELL_GCP_PROVIDER_TYPE}' profile"
            )
        command = [
            _openshell_cli(args),
            "provider",
            "update",
            OPENSHELL_GCP_PROVIDER_NAME,
            "--config",
            f"project_id={project}",
            "--config",
            f"region={region}",
            "--wait",
        ]
        _emit_output(
            "Updating the gateway-managed Google Cloud provider's project settings",
            output=output,
        )
        result = _run_openshell_provider_command(
            command, _openshell_provider_environment(args, "claude")
        )
        if result != 0:
            raise ValueError(
                "unable to update the gateway-managed Google Cloud provider; "
                "verify the active gateway and provider settings"
            )
        return OPENSHELL_GCP_PROVIDER_NAME

    adc_path = _openshell_google_adc_path(args)
    if not adc_path.is_file():
        raise ValueError(
            "Google Application Default Credentials were not found on the host; "
            "run `gcloud auth application-default login` or set "
            "GOOGLE_APPLICATION_CREDENTIALS before creating the sandbox"
        )

    provider_environment = _openshell_provider_environment(args, "claude")
    command = [
        _openshell_cli(args),
        "provider",
        "create",
        "--name",
        OPENSHELL_GCP_PROVIDER_NAME,
        "--type",
        OPENSHELL_GCP_PROVIDER_TYPE,
    ]

    command.extend(
        [
            "--from-gcloud-adc",
            "--config",
            f"project_id={project}",
            "--config",
            f"region={region}",
        ]
    )
    _emit_output("Creating the gateway-managed Google Cloud provider", output=output)
    result = _run_openshell_provider_command(command, provider_environment)
    if result != 0:
        raise ValueError(
            "unable to create the gateway-managed Google Cloud provider; verify "
            "host ADC, the imported google-cloud profile, and project access"
        )
    return OPENSHELL_GCP_PROVIDER_NAME


def _openshell_vertex_provider_names(args, providers: Sequence[str]) -> List[str]:
    """Return attached provider names verified as Google Cloud providers."""
    matches = []
    for name in providers:
        if _openshell_provider_type(args, name) == OPENSHELL_GCP_PROVIDER_TYPE:
            matches.append(name)
    return matches


def _openshell_sandbox_environment(args, *, vertex: bool) -> List[str]:
    """Remove host ADC and refresh credentials from workload environment flags."""
    blocked = set(_OPENSHELL_GCP_CREDENTIAL_ENVIRONMENT)
    if vertex:
        blocked.update(
            {
                "ANTHROPIC_API_KEY",
                "ANTHROPIC_AUTH_TOKEN",
                "CLAUDE_CODE_OAUTH_TOKEN",
                "GCE_METADATA_HOST",
                "GCE_METADATA_IP",
                "METADATA_SERVER_DETECTION",
                "ANTHROPIC_VERTEX_PROJECT_ID",
                "VERTEX_AI_PROJECT_ID",
                "GOOGLE_CLOUD_PROJECT",
                "GCP_PROJECT",
                "GCP_PROJECT_ID",
                "CLOUD_ML_REGION",
                "VERTEX_AI_REGION",
                "VERTEX_LOCATION",
            }
        )
    filtered = []
    for raw_value in getattr(args, "environment", None) or []:
        key, _separator, _value = str(raw_value).partition("=")
        normalized_key = key.upper()
        if normalized_key in blocked:
            continue
        if normalized_key.startswith(
            (
                "GOOGLE_",
                "GCP_",
                "GCLOUD_",
                "CLOUDSDK_",
                "VERTEX_",
                "VERTEX_AI_",
            )
        ) and any(
            marker in normalized_key
            for marker in ("TOKEN", "SECRET", "PRIVATE_KEY", "CREDENTIAL")
        ):
            continue
        filtered.append(str(raw_value))
    return filtered


def _openshell_provider_profiles(args) -> List[str]:
    """Return provider profile IDs advertised by the active gateway."""
    result = _run_capture(
        [_openshell_cli(args), "provider", "list-profiles", "--output", "json"]
    )
    if not result or result.returncode != 0:
        return []
    payload = _parse_json_lines(result.stdout or "")
    records = payload
    if isinstance(payload, dict):
        records = payload.get("profiles") or payload.get("provider_profiles") or []
    if not isinstance(records, list):
        return []
    profile_ids = []
    for record in records:
        if isinstance(record, str):
            profile_ids.append(record)
        elif isinstance(record, dict):
            profile_id = record.get("id") or record.get("name")
            if profile_id:
                profile_ids.append(str(profile_id))
    return profile_ids


def _openshell_provider_exists(args, name: str) -> bool:
    """Return whether a provider instance exists on the active gateway."""
    result = _run_capture([_openshell_cli(args), "provider", "get", name])
    return bool(result and result.returncode == 0)


def _openshell_providers_v2_enabled(args) -> Optional[bool]:
    """Return the gateway Providers v2 setting, or ``None`` if unavailable."""
    result = _run_capture(
        [_openshell_cli(args), "settings", "get", "--global", "--json"]
    )
    if not result or result.returncode != 0:
        return None
    payload = _parse_json_lines(result.stdout or "")
    if not isinstance(payload, dict):
        return None
    settings = payload.get("settings", payload)
    if not isinstance(settings, dict):
        return None
    value = settings.get("providers_v2_enabled")
    if isinstance(value, str):
        return value.lower() == "true"
    return value if isinstance(value, bool) else None


def _openshell_missing_profile_error(provider_type: str, profiles: List[str]) -> str:
    """Explain how to add a missing gateway profile without exposing credentials."""
    available = ", ".join(sorted(set(profiles))) or "none reported"
    return (
        f"the active OpenShell gateway has no provider profile for '{provider_type}' "
        f"(available profiles: {available}).\n"
        "Import the matching profile with the supported OpenShell CLI:\n"
        f"  openshell provider profile import --file /path/to/{provider_type}.yaml "
        "--global\n"
        f"See {OPENSHELL_PROVIDER_DOC_URL}.\n"
        "Alternatively, pass an existing provider with --provider NAME."
    )


def _ensure_openshell_cli_provider(
    args, cli: str, *, output: Optional[List[str]] = None
) -> str:
    """Create or reuse the default provider needed by staged CLI setup."""
    if cli != "codex":
        raise ValueError(
            f"the active OpenShell gateway has no automatic provider mapping for '{cli}'; "
            "create a compatible provider and pass it with --provider NAME"
        )

    provider_environment = _openshell_provider_environment(args, "codex")
    auth_mode = _openshell_auth_mode(args)
    if auth_mode == "oauth":
        # An API key in the host environment or Codex auth file must not
        # silently override an explicit OAuth selection from the tray.
        provider_environment.pop("OPENAI_API_KEY", None)
        provider_type = "codex"
    elif auth_mode == "api_key":
        provider_type = "openai"
    elif provider_environment.get("OPENAI_API_KEY"):
        # The OpenShell codex profile declares OAuth credentials only.
        # API-key Codex sessions must use the openai profile.
        provider_type = "openai"
    else:
        provider_type = "codex"

    profiles = _openshell_provider_profiles(args)
    if provider_type not in profiles:
        raise ValueError(_openshell_missing_profile_error(provider_type, profiles))

    # Keep OAuth and API-key credentials in separate provider instances. An
    # existing Codex provider cannot be updated with the OpenAI API-key
    # credential because its profile only accepts the OAuth credential set.
    provider_name = (
        "ai-guardian-openai" if provider_type == "openai" else f"ai-guardian-{cli}"
    )
    provider_exists = _openshell_provider_exists(args, provider_name)
    if provider_exists:
        if provider_environment.get("OPENAI_API_KEY"):
            # Keep API-key values in the provider subprocess environment;
            # OpenShell reads the named credential from that environment.
            refresh_command = [
                _openshell_cli(args),
                "provider",
                "update",
                provider_name,
                "--credential",
                "OPENAI_API_KEY",
            ]
        else:
            refresh_command = [
                _openshell_cli(args),
                "provider",
                "update",
                provider_name,
                "--from-existing",
            ]
        has_oauth_credentials = provider_type == "codex" and all(
            provider_environment.get(key)
            for key in (
                "CODEX_AUTH_ACCESS_TOKEN",
                "CODEX_AUTH_REFRESH_TOKEN",
                "CODEX_AUTH_ACCOUNT_ID",
            )
        )
        if provider_environment.get("OPENAI_API_KEY") or has_oauth_credentials:
            _emit_output(
                f"Refreshing existing OpenShell provider from local credentials: {provider_name}",
                output=output,
            )
            result = _run(
                refresh_command,
                env=provider_environment,
                output=output,
            )
            if result != 0:
                raise ValueError(
                    f"unable to refresh OpenShell provider '{provider_name}'; "
                    "refresh the local Codex credentials or pass a different provider"
                )
        _emit_output(
            f"Using existing OpenShell provider: {provider_name}", output=output
        )
        return provider_name

    if provider_type == "openai" and not provider_environment.get("OPENAI_API_KEY"):
        raise ValueError(
            "OpenShell API-key authentication was selected, but no OPENAI_API_KEY "
            "was found in the tray/CLI environment or local Codex auth state"
        )

    if provider_type == "codex":
        missing_oauth_credentials = [
            key
            for key in (
                "CODEX_AUTH_ACCESS_TOKEN",
                "CODEX_AUTH_REFRESH_TOKEN",
                "CODEX_AUTH_ACCOUNT_ID",
            )
            if not provider_environment.get(key)
        ]
        if missing_oauth_credentials:
            raise ValueError(
                "OpenShell OAuth authentication was selected, but local Codex OAuth "
                "credentials are incomplete; run `codex login` before creating the "
                "sandbox"
            )
        if _openshell_providers_v2_enabled(args) is False:
            raise ValueError(
                "Codex OAuth credentials were found, but OpenShell Providers v2 is "
                "disabled on the active gateway. Enable it with: openshell settings "
                "set --global --key providers_v2_enabled --value true"
            )

    _emit_output(
        f"Creating OpenShell provider from existing local credentials: {provider_name}",
        output=output,
    )
    provider_command = [
        _openshell_cli(args),
        "provider",
        "create",
        "--name",
        provider_name,
        "--type",
        provider_type,
    ]
    if provider_type == "openai":
        # Keep the key value out of argv; OpenShell resolves this name from
        # the provider subprocess environment.
        provider_command.extend(["--credential", "OPENAI_API_KEY"])
    else:
        provider_command.append("--from-existing")
    result = _run(
        provider_command,
        env=provider_environment,
        output=output,
    )
    if result != 0:
        raise ValueError(
            f"unable to create OpenShell provider '{provider_name}'; "
            "create a compatible provider and pass it with --provider NAME"
        )
    return provider_name


def _openshell_cli_has_credentials(args, cli: str) -> bool:
    """Return whether staged setup needs an explicit provider instance."""
    if cli != "codex":
        return False
    environment = dict(os.environ)
    environment.update(_openshell_environment_values(args))
    codex_home = _openshell_environment_path(environment, "CODEX_HOME", ".codex")
    return (codex_home / "auth.json").is_file() or bool(
        environment.get("OPENAI_API_KEY")
    )


def _openshell_entrypoint_args(args) -> List[str]:
    """Return the entrypoint command for an OpenShell-created sandbox."""
    return _command_args(args) or ["bash", "-l"]


def _generated_openshell_name(cli: str) -> str:
    """Generate the default logical name shared by both sandbox runtimes."""
    return f"ag-{cli[:8]}"


def _sandbox_base_name(args, runtime: str) -> str:
    """Return the requested name or the runtime's default logical name."""
    requested = getattr(args, "name", None)
    if requested:
        return str(requested)
    default_cli = (
        DEFAULT_OPENSHELL_CLI if runtime == OPENSHELL_RUNTIME else DEFAULT_CONTAINER_CLI
    )
    return _generated_openshell_name(_selected_cli(args, default_cli))


def _resolve_sandbox_name(args, runtime: str) -> str:
    """Choose a runtime name, preserving OpenShell's native name handling."""
    base_name = _sandbox_base_name(args, runtime)
    if runtime == OPENSHELL_RUNTIME:
        return base_name
    if not _sandbox_name_exists(args, runtime, base_name):
        return base_name

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    candidate = f"{base_name}-{timestamp}"
    disambiguator = 1
    while _sandbox_name_exists(args, runtime, candidate):
        candidate = f"{base_name}-{timestamp}-{disambiguator}"
        disambiguator += 1
    return candidate


def _extract_openshell_service_url(value: str) -> Optional[str]:
    """Extract a gateway-managed service URL from OpenShell CLI output."""
    for match in _OPENSHELL_SERVICE_URL_RE.finditer(
        _ANSI_ESCAPE_RE.sub("", value or "")
    ):
        return match.group(0).rstrip(".,;)")
    return None


def _get_openshell_service_url(args, name: str) -> Optional[str]:
    """Return the gateway-managed AI Guardian service URL for a sandbox."""
    result = _run_capture(
        [
            _openshell_cli(args),
            "service",
            "get",
            name,
            OPENSHELL_SERVICE_NAME,
        ]
    )
    if not result or result.returncode != 0:
        return None
    return _extract_openshell_service_url(result.stdout or "")


def _expose_openshell_service(
    args,
    name: str,
    *,
    output: Optional[List[str]] = None,
) -> int:
    """Expose the daemon through an OpenShell gateway-managed HTTP service."""
    if not name:
        _emit_output(
            "Error: exposing the OpenShell service requires a sandbox name; "
            "provide --name.",
            output=output,
            error=True,
        )
        return 1

    command = [
        _openshell_cli(args),
        "service",
        "expose",
        name,
        DEFAULT_REST_PORT,
        OPENSHELL_SERVICE_NAME,
    ]
    captured: List[str] = []
    result = _run(command, output=captured)
    if output is None:
        for chunk in captured:
            print(chunk, end="")
    else:
        output.extend(captured)
    if result != 0:
        return result

    service_url = _extract_openshell_service_url("".join(captured))
    if service_url is None:
        service_url = _get_openshell_service_url(args, name)
    if not service_url:
        _emit_output(
            "Error: OpenShell did not return a service URL for the AI Guardian "
            "daemon.",
            output=output,
            error=True,
        )
        return 1

    _emit_output(
        f"OpenShell AI Guardian service: {service_url}",
        output=output,
    )
    return 0


def _ensure_openshell_service(
    args, name: str, *, output: Optional[List[str]] = None
) -> int:
    """Ensure the durable AI Guardian service endpoint exists for a sandbox."""
    if _get_openshell_service_url(args, name):
        return 0
    return _expose_openshell_service(args, name, output=output)


def _delete_openshell_service(
    args, name: str, *, output: Optional[List[str]] = None
) -> int:
    """Delete the AI Guardian service endpoint before deleting its sandbox."""
    if not _get_openshell_service_url(args, name):
        return 0
    return _run(
        [
            _openshell_cli(args),
            "service",
            "delete",
            name,
            OPENSHELL_SERVICE_NAME,
        ],
        output=output,
    )


def _recover_stopped_openshell_container(
    args, *, output: Optional[List[str]] = None
) -> Optional[int]:
    """Start a stopped OpenShell container when its control-plane state is stale.

    A user can stop the generated container directly with Podman or Docker.
    OpenShell then still reports the sandbox as ready and rejects its native
    ``start`` operation.  Tray callers provide the underlying container ID so
    this recovery can repair that split state without changing the normal CLI
    behavior, which has no reliable way to map the logical name to a container.
    """
    if output is None:
        return None
    failure_text = "".join(output).lower()
    if "must be stopped to start" not in failure_text:
        return None
    container_id = getattr(args, "container_id", None)
    if not container_id:
        return None

    _emit_output(
        "OpenShell rejected the start because its control-plane state is not "
        "stopped; starting the underlying container instead.",
        output=output,
    )
    return _run(
        [_container_engine(args), "start", str(container_id)],
        output=output,
    )


def _ensure_openshell_daemon(
    args, name: str, *, output: Optional[List[str]] = None
) -> int:
    """Ensure the AI Guardian daemon is running after an OpenShell start.

    Upload-based OpenShell sandboxes use a persistent shell as their main
    process while setup runs in a separate entrypoint exec.  Restarting that
    shell therefore does not rerun the entrypoint, so explicitly start the
    daemon when it is not already responsive.
    """
    status = _runtime_exec_capture(
        args, OPENSHELL_RUNTIME, name, ["ai-guardian", "daemon", "status"]
    )
    if status is not None and status.returncode == 0:
        return 0

    _emit_output(
        f"Starting ai-guardian daemon in OpenShell sandbox '{name}'...",
        output=output,
    )
    return _run(
        _openshell_exec_command(
            args,
            name,
            ("ai-guardian", "daemon", "start", "--background"),
        ),
        output=output,
    )


def _runtime_exec_capture(
    args, runtime: str, name: str, command: Sequence[str]
) -> Optional[subprocess.CompletedProcess]:
    """Run a non-interactive command inside a sandbox runtime."""
    if runtime == CONTAINER_RUNTIME:
        native_command = [
            _container_engine(args),
            "exec",
            _container_runtime_name(args, name),
            *command,
        ]
    elif runtime == OPENSHELL_RUNTIME:
        native_command = [
            _openshell_cli(args),
            "sandbox",
            "exec",
            "--name",
            name,
            "--no-tty",
            "--",
            *command,
        ]
    else:
        raise ValueError(f"unsupported sandbox runtime: {runtime}")
    return _run_capture(native_command)


def _sandbox_auth_token(args, runtime: str, name: str) -> Optional[str]:
    """Read the optional REST token from a sandbox runtime."""
    token_paths = (
        "/sandbox/.local/state/ai-guardian/daemon.token",
        "/root/.local/state/ai-guardian/daemon.token",
    )
    for token_path in token_paths:
        result = _runtime_exec_capture(args, runtime, name, ["cat", token_path])
        if result and result.returncode == 0:
            token = (result.stdout or "").strip()
            if token:
                return token
    return None


def _container_rest_port(args, name: str) -> int:
    """Find the host-side REST port published by a container."""
    result = _run_capture(
        [
            _container_engine(args),
            "port",
            _container_runtime_name(args, name),
            f"{DEFAULT_REST_PORT}/tcp",
        ]
    )
    if result and result.returncode == 0:
        for line in (result.stdout or "").splitlines():
            match = re.search(r":(?P<port>[0-9]+)\s*$", line.strip())
            if match:
                port = int(match.group("port"))
                if 1 <= port <= 65535:
                    return port
    raise ValueError(
        f"sandbox '{name}' has no reachable published REST port; "
        "ensure the sandbox is running"
    )


def _container_id(args, name: str) -> str:
    inspected = _run_capture(
        [
            _container_engine(args),
            "inspect",
            "--format",
            "{{.Id}}",
            _container_runtime_name(args, name),
        ]
    )
    value = inspected.stdout.strip() if inspected and inspected.returncode == 0 else ""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise ValueError(
            "Unable to identify the sandbox container for verified REST access"
        )
    return value


def _sandbox_rest_target(args, runtime: str, name: str) -> DaemonTarget:
    """Build a REST target for a running sandbox daemon."""
    service_url = None
    tls = {}
    container_id = None
    if runtime == CONTAINER_RUNTIME:
        from ai_guardian.daemon.container_tls import container_tls_options

        port = _container_rest_port(args, name)
        container_id = _container_id(args, name)
        tls = container_tls_options(_container_engine(args), container_id) or {}
        if tls:
            service_url = f"https://127.0.0.1:{port}"
    elif runtime == OPENSHELL_RUNTIME:
        service_url = _get_openshell_service_url(args, name)
        if not service_url:
            raise ValueError(
                f"sandbox '{name}' has no OpenShell AI Guardian service endpoint; "
                f"run 'openshell service expose {name} {DEFAULT_REST_PORT} "
                f"{OPENSHELL_SERVICE_NAME}'"
            )
        port = 0
    else:
        raise ValueError(f"unsupported sandbox runtime: {runtime}")

    return DaemonTarget(
        name=name,
        runtime=runtime,
        host="127.0.0.1",
        port=port,
        url=service_url,
        tls=tls,
        container_id=container_id,
        auth_token=_sandbox_auth_token(args, runtime, name),
        container_engine=(
            _container_engine(args) if runtime == CONTAINER_RUNTIME else None
        ),
    )


def _fetch_sandbox_config(args, runtime: str, name: str) -> dict:
    """Retrieve the active global config from a running sandbox daemon."""
    from ai_guardian.daemon.multi_client import MultiDaemonClient

    target = _sandbox_rest_target(args, runtime, name)
    config = MultiDaemonClient().get_config_scoped(target, scope="global")
    if config is None:
        raise ValueError(
            f"unable to retrieve configuration from sandbox '{name}'; "
            "ensure the daemon is running and reachable"
        )
    if not isinstance(config, dict):
        raise ValueError(f"sandbox '{name}' returned an invalid configuration")
    return config


def _restore_sandbox_config(args, runtime: str, name: str, selector: str) -> Path:
    """Restore a saved config snapshot into a running sandbox daemon."""
    from ai_guardian.daemon.multi_client import MultiDaemonClient

    snapshot_path, config = _load_snapshot_config(name, selector, runtime=runtime)
    target = _sandbox_rest_target(args, runtime, name)
    result = MultiDaemonClient().write_config_bulk(target, "global", config)
    if not isinstance(result, dict) or result.get("status") != "ok":
        detail = result.get("message") if isinstance(result, dict) else None
        suffix = f": {detail}" if detail else ""
        raise ValueError(f"unable to restore configuration to sandbox '{name}'{suffix}")
    return snapshot_path


def _handle_sandbox_config_command(args, *, output: Optional[List[str]] = None) -> int:
    """Handle sandbox config snapshot commands."""
    config_operation = getattr(args, "sandbox_config_command", None)
    if config_operation is None:
        _emit_output(
            "Usage: ai-guardian sandbox config {save|list|restore}",
            output=output,
            error=True,
        )
        return 1

    name = getattr(args, "name", None)
    if config_operation == "list":
        requested_runtime = _requested_runtime(args)
        records = _list_sandbox_config_snapshots(name, requested_runtime)
        if getattr(args, "json_output", False):
            _emit_output(json.dumps(records, indent=2), output=output)
            return 0
        if not records:
            target = f" for sandbox '{name}'" if name else ""
            _emit_output(f"No configuration snapshots found{target}.", output=output)
            return 0
        if name:
            _emit_output(
                f"Configuration snapshots for sandbox '{name}':", output=output
            )
        for record in records:
            _emit_output(
                f"  {record['saved_at']} ({record['runtime']}): "
                f"{record['snapshot']}",
                output=output,
            )
        return 0

    if not name:
        raise ValueError(f"sandbox name is required for config {config_operation}")
    runtime = _resolve_lifecycle_runtime(args, f"config {config_operation}")
    if runtime is None:
        raise ValueError(f"unable to determine runtime for sandbox '{name}'")

    if config_operation == "save":
        config = _fetch_sandbox_config(args, runtime, name)
        snapshot_path = _write_sandbox_config_snapshot(name, runtime, config)
        if getattr(args, "json_output", False):
            _emit_output(
                json.dumps(
                    {
                        "sandbox_name": name,
                        "runtime": runtime,
                        "snapshot": str(snapshot_path),
                    },
                    indent=2,
                ),
                output=output,
            )
        else:
            _emit_output(
                f"Saved sandbox configuration snapshot: {snapshot_path}",
                output=output,
            )
        return 0

    if config_operation == "restore":
        selector = getattr(args, "snapshot", None) or "latest"
        snapshot_path = _restore_sandbox_config(args, runtime, name, selector)
        if getattr(args, "json_output", False):
            _emit_output(
                json.dumps(
                    {
                        "sandbox_name": name,
                        "runtime": runtime,
                        "snapshot": str(snapshot_path),
                        "status": "restored",
                    },
                    indent=2,
                ),
                output=output,
            )
        else:
            _emit_output(
                f"Restored sandbox configuration from: {snapshot_path}",
                output=output,
            )
        return 0

    raise ValueError(f"unsupported sandbox config operation: {config_operation}")


def _config_mount_args(command: List[str], args) -> None:
    """Stage a host config/profile as input for a writable sandbox copy.

    The host config is placed beside, rather than over, the active sandbox
    config.  The image entrypoint then applies the shared precedence rule:
    profile, existing sandbox-local config, selected host/snapshot config,
    generated default.
    """
    config_dir = _config_dir(args)
    profile = getattr(args, "profile", None)
    if profile:
        source, destination = _profile_source(profile, config_dir)
        if source:
            command.extend(["--volume", f"{source}:{destination}:ro,z"])
            profile_value = destination
        else:
            profile_value = profile
        command.extend(["--env", f"AI_GUARDIAN_PROFILE={profile_value}"])
        return

    config_path = _initial_config_source(args)
    if config_path:
        command.extend(
            [
                "--volume",
                f"{config_path}:{CONTAINER_HOST_CONFIG_PATH}:ro,z",
                "--env",
                "AI_GUARDIAN_HOST_CONFIG_MOUNTED=true",
                "--env",
                f"AI_GUARDIAN_HOST_CONFIG_PATH={CONTAINER_HOST_CONFIG_PATH}",
            ]
        )
        if getattr(args, "restore_config", None):
            command.extend(["--env", "AI_GUARDIAN_RESTORE_CONFIG=true"])
    else:
        command.extend(["--env", "AI_GUARDIAN_HOST_CONFIG_MOUNTED=false"])


def _container_create(args) -> Tuple[List[str], Optional[Dict[str, str]]]:
    engine = _container_engine(args)
    image = _image_for_runtime(args, CONTAINER_RUNTIME)
    command = [
        engine,
        "run",
        "--detach",
        "--interactive",
        "--tty",
        "--label",
        MANAGED_LABEL,
        "--label",
        DAEMON_LABEL,
        "--label",
        "ai-guardian.runtime=container",
    ]

    name = _sandbox_base_name(args, CONTAINER_RUNTIME)
    command.extend(["--name", name])

    for label in getattr(args, "label", None) or []:
        command.extend(["--label", label])
    # Discovery uses this stable label before probing the daemon, whose
    # hostname may otherwise be the runtime-generated container ID.
    command.extend(["--label", f"ai-guardian.name={name}"])
    command.extend(_container_userns_args(engine))

    port = getattr(args, "port", None)
    if port is None:
        # Match the sandbox create behavior: publish the internal daemon port on a
        # runtime-selected host port so multiple managed sandboxes can coexist.
        command.extend(["--publish", DEFAULT_REST_PORT])
    else:
        command.extend(["--publish", f"{port}:{DEFAULT_REST_PORT}"])

    container_network = getattr(args, "container_network", None)
    if container_network:
        command.extend(["--network", container_network])

    child_env = os.environ.copy()
    _add_container_environment(command, args, child_env=child_env)
    _config_mount_args(command, args)

    source = _initial_config_source(args)
    if getattr(args, "profile", None):
        source, _destination = _profile_source(args.profile, _config_dir(args))
    if source:
        try:
            selected_config = json.loads(Path(source).read_text(encoding="utf-8"))
            listener = selected_config.get("daemon", {}).get("rest_tls", {})
            if not isinstance(listener, dict) or not isinstance(
                listener.get("enabled", False), bool
            ):
                raise ValueError("Invalid TLS settings")
        except (OSError, UnicodeError, ValueError, AttributeError):
            raise ValueError("Unable to load sandbox daemon TLS settings") from None
        if listener.get("enabled"):
            from ai_guardian.daemon.container_tls import (
                CONTAINER_TLS_DIR,
                prepare_container_tls,
            )

            if Path(engine).name == "docker":
                # Rootless Docker maps host-owned bind mounts to container root.
                # Generate the private key inside the sandbox instead of making
                # it readable by every mapped UID or running the image as root.
                args._container_tls_generated = True
                command.extend(
                    [
                        "--env",
                        f"AI_GUARDIAN_CONTAINER_TLS_DIR={CONTAINER_TLS_DIR}",
                        "--env",
                        "AI_GUARDIAN_CONTAINER_TLS_GENERATE=true",
                    ]
                )
            else:
                bundle = prepare_container_tls()
                args._container_tls_bundle = bundle
                command.extend(
                    [
                        "--volume",
                        f"{bundle / 'server'}:{CONTAINER_TLS_DIR}:ro,z",
                        "--env",
                        f"AI_GUARDIAN_CONTAINER_TLS_DIR={CONTAINER_TLS_DIR}",
                    ]
                )

    repo = getattr(args, "repo", None)
    if repo:
        command.extend(["--volume", f"{Path(repo).expanduser()}:/sandbox/repo"])

    command.append(image)
    # The detached TTY keeps the default login shell alive until the sandbox
    # is explicitly stopped, while connect/exec can open additional sessions.
    command.extend(_command_args(args) or ["bash", "-l"])
    return command, child_env


def _openshell_exec_workdir(args) -> List[str]:
    """Return the OpenShell exec workdir option for an uploaded repository."""
    if getattr(args, "repo", None):
        return ["--workdir", "/sandbox/repo"]
    return []


def _openshell_exec_command(
    args,
    name: str,
    command: Sequence[str],
    *,
    tty: bool = False,
) -> List[str]:
    """Build an OpenShell exec command with an explicit terminal contract."""
    return [
        _openshell_cli(args),
        "sandbox",
        "exec",
        "--name",
        name,
        "--tty" if tty else "--no-tty",
        *_openshell_exec_workdir(args),
        "--",
        *command,
    ]


def _openshell_create(
    args, *, output: Optional[List[str]] = None
) -> Tuple[List[str], str, bool, Path]:
    """Build a managed OpenShell create command and its temporary policy."""
    cli = _openshell_cli(args)
    image = _image_for_runtime(args, OPENSHELL_RUNTIME)
    command = [cli, "sandbox", "create", "--from", image, "--detach"]

    command.extend(
        ["--label", MANAGED_LABEL, "--label", "ai-guardian.runtime=openshell"]
    )

    cli = _selected_cli(args, DEFAULT_OPENSHELL_CLI)
    if cli not in SUPPORTED_OPENSHELL_CLI_IDE_TYPES:
        raise ValueError(
            f"unsupported OpenShell CLI '{cli}'; supported CLIs: "
            + ", ".join(SUPPORTED_OPENSHELL_CLI_IDE_TYPES)
        )

    name = _sandbox_base_name(args, OPENSHELL_RUNTIME)
    for label in getattr(args, "label", None) or []:
        command.extend(["--label", label])
    command.extend(["--name", name, "--label", f"ai-guardian.name={name}"])

    environment = [
        f"AI_GUARDIAN_AGENT={cli}",
        f"AI_GUARDIAN_IDE={cli}",
        f"AI_GUARDIAN_REST_PORT={DEFAULT_REST_PORT}",
        "AI_GUARDIAN_CONFIG_DIR=/sandbox/.config/ai-guardian",
        "AI_GUARDIAN_HOME=/sandbox/.config/ai-guardian",
        f"AI_GUARDIAN_SETUP_SCOPE={os.environ.get('AI_GUARDIAN_SETUP_SCOPE', 'selected')}",
    ]
    opencode_agent = _opencode_agent(args, cli)
    if opencode_agent:
        environment.append(f"AI_GUARDIAN_OPENCODE_AGENT={opencode_agent}")
    environment.extend(
        [
            "CODEX_HOME=/sandbox/.codex",
            "AI_GUARDIAN_CODEX_SANDBOX_MODE=danger-full-access",
        ]
    )
    selected_model = getattr(args, "model", None) or os.environ.get(
        "AI_GUARDIAN_AGENT_MODEL"
    )
    if selected_model:
        environment.append(f"AI_GUARDIAN_AGENT_MODEL={selected_model}")

    vertex_project, vertex_region = _openshell_vertex_context(args, cli)
    vertex_mode = bool(vertex_project)
    if vertex_mode:
        environment.extend(
            [
                *OPENSHELL_GCE_METADATA_ENVIRONMENT,
                f"GCP_PROJECT_ID={vertex_project}",
                f"GOOGLE_CLOUD_PROJECT={vertex_project}",
                f"CLOUD_ML_REGION={vertex_region}",
                f"GCP_LOCATION={vertex_region}",
            ]
        )
    if vertex_mode and cli == "claude":
        environment.extend(
            [
                "CLAUDE_CODE_USE_VERTEX=1",
                f"ANTHROPIC_VERTEX_PROJECT_ID={vertex_project}",
            ]
        )
    elif vertex_mode and cli == "opencode":
        environment.extend(
            [
                f"VERTEX_LOCATION={vertex_region}",
            ]
        )

    profile = getattr(args, "profile", None)
    uploads_requested = False
    if profile:
        config_dir = _config_dir(args)
        source, destination = _profile_source(profile, config_dir)
        profile_value = destination if source else profile
        environment.append(f"AI_GUARDIAN_PROFILE={profile_value}")
        if source:
            command.extend(["--upload", f"{source}:{destination}"])
            uploads_requested = True
    else:
        config_path = _initial_config_source(args)
        if config_path:
            command.extend(
                [
                    "--upload",
                    f"{config_path}:{CONTAINER_HOST_CONFIG_PATH}",
                ]
            )
            environment.extend(
                [
                    "AI_GUARDIAN_HOST_CONFIG_MOUNTED=true",
                    f"AI_GUARDIAN_HOST_CONFIG_PATH={CONTAINER_HOST_CONFIG_PATH}",
                ]
            )
            if getattr(args, "restore_config", None):
                environment.append("AI_GUARDIAN_RESTORE_CONFIG=true")
            uploads_requested = True
        else:
            environment.append("AI_GUARDIAN_HOST_CONFIG_MOUNTED=false")

    repo = getattr(args, "repo", None)
    if repo:
        command.extend(["--upload", f"{Path(repo).expanduser()}:/sandbox/repo"])
        uploads_requested = True

    explicit_providers = list(getattr(args, "provider", None) or [])
    provider_names = explicit_providers[:]
    provider_attached = bool(provider_names)
    vertex_provider = None
    if vertex_mode:
        assert vertex_project is not None
        configured_vertex_providers = _openshell_vertex_provider_names(
            args, provider_names
        )
        if len(configured_vertex_providers) > 1:
            raise ValueError(
                "select only one Google Cloud provider for native Vertex access"
            )
        if configured_vertex_providers:
            vertex_provider = configured_vertex_providers[0]
        else:
            vertex_provider = _ensure_openshell_google_cloud_provider(
                args, vertex_project, vertex_region, output=output
            )
            if vertex_provider not in provider_names:
                provider_names.append(vertex_provider)
        provider_attached = True
    elif not provider_names:
        selected_auth_mode = _openshell_auth_mode(args)
        should_auto_create_provider = bool(
            cli == "codex"
            and (
                uploads_requested
                or _openshell_cli_has_credentials(args, cli)
                or selected_auth_mode is not None
            )
        )
        if should_auto_create_provider:
            provider_names = [_ensure_openshell_cli_provider(args, cli, output=output)]
            provider_attached = True

    for value in environment:
        command.extend(["--env", value])
    for value in _openshell_sandbox_environment(args, vertex=vertex_mode):
        command.extend(["--env", value])
    for provider in provider_names:
        command.extend(["--provider", provider])

    if provider_attached:
        environment_marker = "AI_GUARDIAN_OPEN_SHELL_PROVIDER=true"
        command.extend(["--env", environment_marker])

    if uploads_requested:
        command.extend(["--env", "AI_GUARDIAN_OPEN_SHELL_STAGING=true"])

    if provider_attached or uploads_requested:
        command.append("--no-auto-providers")
    else:
        command.append("--auto-providers")

    policy_path, policy_dir = _compose_openshell_policy(
        args,
        cli,
        vertex_provider=vertex_provider,
        vertex_region=vertex_region,
    )
    command.extend(["--policy", str(policy_path)])

    # A detached OpenShell sandbox with no upload still needs its entrypoint to
    # start the daemon and keep the main shell alive. Uploaded sandboxes are
    # bootstrapped through a separate exec after OpenShell transfers files.
    if not uploads_requested:
        command.extend(["--", OPENSHELL_ENTRYPOINT, "bash", "-l"])

    return command, name, uploads_requested, policy_dir


def _openshell_native_create(
    args, *, output: Optional[List[str]] = None
) -> Tuple[List[str], str, bool, Optional[Path]]:
    """Build a native OpenShell create command without AI Guardian coupling."""
    cli = _openshell_cli(args)
    command = [cli, "sandbox", "create", "--detach"]
    name = _sandbox_base_name(args, OPENSHELL_RUNTIME)
    command.extend(["--name", name])

    image = getattr(args, "image", None)
    if image:
        _validate_image_reference(image)
        command.extend(["--from", str(image).strip()])

    for label in getattr(args, "label", None) or []:
        command.extend(["--label", label])

    policy_dir = None
    if getattr(args, "policy", None):
        policy_path, policy_dir = _compose_openshell_policy(
            args,
            _selected_cli(args, DEFAULT_OPENSHELL_CLI),
            include_agent_policy=False,
        )
        command.extend(["--policy", str(policy_path)])

    repo = getattr(args, "repo", None)
    uploads_requested = bool(repo)
    if repo:
        command.extend(["--upload", f"{Path(repo).expanduser()}:/sandbox/repo"])

    explicit_providers = list(getattr(args, "provider", None) or [])
    provider_names = explicit_providers[:]

    for value in getattr(args, "environment", None) or []:
        command.extend(["--env", value])
    for provider in provider_names:
        command.extend(["--provider", provider])
    command.append("--no-auto-providers" if provider_names else "--auto-providers")

    explicit_command = _openshell_explicit_command(args)
    if explicit_command:
        command.extend(["--", *explicit_command])
    return command, name, uploads_requested, policy_dir


def _create(
    args,
    *,
    interactive: bool = True,
    output: Optional[List[str]] = None,
) -> int:
    """Create a sandbox using the selected runtime."""
    policy_dir = None
    try:
        _validate_create_options(args)
        runtime = _runtime(args)
        base_name = _sandbox_base_name(args, runtime)
        args.name = _resolve_sandbox_name(args, runtime)
        if args.name != base_name:
            message = (
                f"Sandbox name '{base_name}' is already in use; "
                f"using '{args.name}'."
            )
            _emit_output(message, output=output)
        if runtime == CONTAINER_RUNTIME:
            command, child_env = _container_create(args)
            result = _run(command, env=child_env, output=output)
            if result == 0 and (
                getattr(args, "_container_tls_bundle", None)
                or getattr(args, "_container_tls_generated", False)
            ):
                from ai_guardian.daemon.container_tls import (
                    CONTAINER_TLS_DIR,
                    enroll_container_tls,
                    prepare_container_tls_trust,
                )

                try:
                    inspected = _run_capture(
                        [
                            _container_engine(args),
                            "inspect",
                            "--format",
                            "{{.Id}}",
                            args.name,
                        ]
                    )
                    if not inspected or inspected.returncode != 0:
                        raise ValueError(
                            "Sandbox created, but its TLS identity could not be enrolled"
                        )
                    container_id = inspected.stdout.strip()
                    bundle = getattr(args, "_container_tls_bundle", None)
                    if getattr(args, "_container_tls_generated", False):
                        bundle = prepare_container_tls_trust()
                        copied = None
                        for _attempt in range(20):
                            copied = _run_capture(
                                [
                                    _container_engine(args),
                                    "cp",
                                    f"{container_id}:{CONTAINER_TLS_DIR}/server.pem",
                                    str(bundle / "trust.pem"),
                                ]
                            )
                            if copied and copied.returncode == 0:
                                break
                            time.sleep(0.1)
                        if not copied or copied.returncode != 0:
                            raise ValueError(
                                "Sandbox created, but its TLS certificate could not be collected"
                            )
                    if bundle is None:
                        raise ValueError(
                            "Sandbox created, but its TLS identity bundle is unavailable"
                        )
                    enroll_container_tls(bundle, _container_engine(args), container_id)
                except (OSError, ValueError, DaemonConnectionError):
                    _run(
                        [_container_engine(args), "rm", "--force", args.name],
                        env=child_env,
                        output=output,
                    )
                    raise
            return result
        if _openshell_mode(args) == OPENSHELL_MODE_NATIVE:
            command, name, _uploads_requested, policy_dir = _openshell_native_create(
                args, output=output
            )
            result = _run(command, output=output)
            if policy_dir is not None:
                shutil.rmtree(policy_dir, ignore_errors=True)
                policy_dir = None
            if result != 0:
                return result
            if interactive and not _openshell_explicit_command(args):
                return _run(
                    _openshell_interactive_shell_command(args, name),
                    output=output,
                )
            return result

        command, name, uploads_requested, policy_dir = _openshell_create(
            args, output=output
        )
        result = _run(command, output=output)
        shutil.rmtree(policy_dir, ignore_errors=True)
        policy_dir = None
        if result != 0:
            return result

        if uploads_requested:
            exec_command = _openshell_exec_command(
                args, name, (OPENSHELL_ENTRYPOINT, "/bin/true")
            )
            result = _run(exec_command, output=output)
            if result != 0:
                return result

        result = _expose_openshell_service(args, name, output=output)
        if result != 0:
            return result

        explicit_command = _openshell_explicit_command(args)
        if uploads_requested:
            # The detached OpenShell process already owns the persistent
            # login shell.  Bootstrap setup must return so create can start
            # the gateway-managed service; an explicitly supplied command is a separate
            # user-requested exec and may remain interactive.
            if explicit_command:
                result = _run(
                    _openshell_exec_command(
                        args,
                        name,
                        explicit_command,
                        tty=interactive and output is None and sys.stdin.isatty(),
                    ),
                    output=output,
                )
                if result != 0:
                    return result
        elif explicit_command:
            result = _run(
                _openshell_exec_command(
                    args,
                    name,
                    explicit_command,
                    tty=interactive and output is None and sys.stdin.isatty(),
                ),
                output=output,
            )
            if result != 0:
                return result

        # Match native OpenShell UX by opening a shell after setup, but use an
        # independent exec session rather than ``connect``.  In OpenShell
        # versions where ``connect`` attaches to the sandbox's main process,
        # exiting that shell terminates the sandbox.
        if interactive and runtime == OPENSHELL_RUNTIME and not explicit_command:
            return _run(
                _openshell_interactive_shell_command(args, name, bootstrap=True),
                output=output,
            )
        return result
    except ValueError as exc:
        _emit_output(f"Error: {exc}", output=output, error=True)
        return 2
    finally:
        if policy_dir is not None:
            shutil.rmtree(policy_dir, ignore_errors=True)


def create_sandbox(
    args,
    *,
    interactive: bool = True,
    output: Optional[List[str]] = None,
) -> int:
    """Create a sandbox for CLI or in-process tray callers.

    ``args`` uses the same attributes as the ``sandbox create`` parser.  The
    tray passes ``interactive=False`` so OpenShell setup returns after the
    daemon and gateway-managed service are ready instead of attaching a shell.
    When an output list is supplied, runtime output is captured there for a GUI
    log dialog; the normal CLI path keeps streaming to the caller's terminal.
    """
    return _create(args, interactive=interactive, output=output)


def _validate_create_options(args) -> None:
    """Validate create-only options before touching a runtime."""
    runtime = _requested_runtime(args) or _runtime(args)
    openshell_mode = _openshell_mode(args) if runtime == OPENSHELL_RUNTIME else None
    container_network = getattr(args, "container_network", None)
    if container_network is not None:
        if not isinstance(container_network, str) or not container_network.strip():
            raise ValueError("--container-network requires a non-empty network name")
        if runtime != CONTAINER_RUNTIME:
            raise ValueError(
                "--container-network is supported for container sandboxes only"
            )
    _validate_image_reference(getattr(args, "image", None))
    policy = getattr(args, "policy", None) or []
    providers = getattr(args, "provider", None) or []
    model = getattr(args, "model", None)
    default_cli = (
        DEFAULT_OPENSHELL_CLI if runtime == OPENSHELL_RUNTIME else DEFAULT_CONTAINER_CLI
    )
    cli = _selected_cli(args, default_cli)
    supported_cli_types = SANDBOX_CLI_IDE_TYPES_BY_RUNTIME.get(runtime, ())
    if cli not in supported_cli_types:
        raise ValueError(
            f"CLI '{cli}' is not supported for {runtime} sandboxes; supported CLIs: "
            + ", ".join(supported_cli_types)
        )
    opencode_agent = _opencode_agent(args, cli)
    if getattr(args, "opencode_agent", None) and cli != "opencode":
        raise ValueError(
            "--opencode-agent-profile/--agent is supported only with --cli opencode"
        )
    if cli == "opencode" and not opencode_agent:
        raise ValueError(
            "--opencode-agent-profile/--agent is required with --cli opencode"
        )
    openshell_auth = _openshell_auth_mode(args)
    if openshell_auth and runtime != OPENSHELL_RUNTIME:
        raise ValueError("--openshell-auth is supported for OpenShell sandboxes only")
    if openshell_auth and cli != DEFAULT_OPENSHELL_CLI:
        raise ValueError("--openshell-auth is supported with --cli codex only")
    agent_provider = _agent_provider(args, cli)
    if agent_provider and cli != "pi":
        raise ValueError("--agent-provider is supported only with --cli pi")
    if runtime == CONTAINER_RUNTIME:
        if policy:
            raise ValueError("--policy is supported for OpenShell sandboxes only")
        if providers:
            raise ValueError("--provider is supported for OpenShell sandboxes only")
        if model:
            raise ValueError("--model is supported for OpenShell sandboxes only")
    elif runtime == OPENSHELL_RUNTIME:
        if getattr(args, "api_key", None):
            raise ValueError("--api-key is supported for container sandboxes only")
        if getattr(args, "port", None) is not None:
            raise ValueError("--port is supported for container sandboxes only")
        if openshell_mode == OPENSHELL_MODE_NATIVE and (
            getattr(args, "profile", None)
            or getattr(args, "config_dir", None)
            or getattr(args, "restore_config", None)
        ):
            raise ValueError(
                "native OpenShell sandboxes cannot use AI Guardian profiles or "
                "configuration snapshots"
            )
    restore_selector = getattr(args, "restore_config", None)
    if not restore_selector:
        return
    if getattr(args, "profile", None):
        raise ValueError("--restore-config cannot be combined with --profile")
    if getattr(args, "config_dir", None):
        raise ValueError("--restore-config cannot be combined with --config-dir")
    if not getattr(args, "name", None):
        raise ValueError("--name is required with --restore-config")
    _load_snapshot_config(
        args.name,
        restore_selector,
        runtime=_requested_runtime(args) or _runtime(args),
    )


def _lifecycle_command(
    args, operation: str, *, runtime: Optional[str] = None, name: Optional[str] = None
) -> List[str]:
    runtime = runtime or _runtime(args)
    requested_name = getattr(args, "name", None) if name is None else name
    name = requested_name if isinstance(requested_name, str) else ""
    if runtime == CONTAINER_RUNTIME:
        engine = _container_engine(args)
        name = _container_runtime_name(args, name)
        if operation == "list":
            command = [
                engine,
                "ps",
                "--all",
                "--filter",
                f"label={MANAGED_LABEL}",
            ]
            if getattr(args, "json_output", False):
                command.extend(["--format", "{{json .}}"])
            return command
        if operation == "status":
            return [engine, "inspect", name]
        if operation == "start":
            return [engine, "start", name]
        if operation == "stop":
            return [engine, "stop", name]
        if operation == "restart":
            return [engine, "restart", name]
        if operation == "connect":
            return [engine, "exec", "--interactive", "--tty", name, "/bin/bash", "-l"]
        if operation == "exec":
            command_args = _command_args(args) or ["/bin/bash", "-l"]
            return [engine, "exec", "--interactive", "--tty", name, *command_args]
        if operation == "logs":
            command = [engine, "logs"]
            if getattr(args, "follow", False):
                command.append("--follow")
            if getattr(args, "tail", None) is not None:
                command.extend(["--tail", str(args.tail)])
            return [*command, name]
        if operation == "delete":
            return [engine, "rm", "--force", name]
    else:
        cli = _openshell_cli(args)
        if operation == "list":
            command = [cli, "sandbox", "list", "--selector", MANAGED_LABEL]
            if getattr(args, "json_output", False):
                command.extend(["--output", "json"])
            return command
        if operation == "status":
            command = [cli, "sandbox", "get", name]
            if getattr(args, "json_output", False):
                command.extend(["--output", "json"])
            return command
        if operation == "start":
            return [cli, "sandbox", "start", name]
        if operation == "stop":
            return [cli, "sandbox", "stop", name]
        if operation == "connect":
            return _openshell_interactive_shell_command(args, name)
        if operation == "exec":
            command_args = _command_args(args) or ["/bin/bash", "-l"]
            return [cli, "sandbox", "exec", "--name", name, "--", *command_args]
        if operation == "logs":
            command = [cli, "logs", name]
            if getattr(args, "follow", False):
                command.append("--tail")
            if getattr(args, "source", None):
                command.extend(["--source", args.source])
            if getattr(args, "level", None):
                command.extend(["--level", args.level])
            if getattr(args, "since", None):
                command.extend(["--since", args.since])
            return command
        if operation == "delete":
            return [cli, "sandbox", "delete", name]

    raise ValueError(f"unsupported sandbox operation: {operation}")


def _openshell_interactive_shell_command(
    args, name: str, *, bootstrap: bool = False
) -> List[str]:
    """Build an independent interactive shell session for an OpenShell sandbox."""
    command = (OPENSHELL_ENTRYPOINT, "bash", "-l") if bootstrap else ("/bin/bash", "-l")
    return _openshell_exec_command(args, name, command, tty=True)


def handle_sandbox_command(args, *, output: Optional[List[str]] = None) -> int:
    """Handle ``ai-guardian sandbox`` lifecycle subcommands.

    The optional ``output`` buffer is used by in-process callers such as the
    system tray.  The regular CLI leaves it unset so native runtime output
    continues to stream directly to the terminal.
    """
    operation = getattr(args, "sandbox_command", None)
    if operation is None:
        _emit_output(
            "Usage: ai-guardian sandbox {create|list|status|start|stop|restart|connect|exec|logs|config|delete}",
            output=output,
            error=True,
        )
        return 1

    try:
        if operation == "config":
            return _handle_sandbox_config_command(args, output=output)

        if operation == "create":
            return create_sandbox(args, output=output)

        runtime = _resolve_lifecycle_runtime(args, operation)
        if runtime is None:
            return _run_all_lifecycle_lists(args, output=output)

        if runtime == OPENSHELL_RUNTIME:
            name = getattr(args, "name", "")
            if operation == "stop":
                return _run(
                    _lifecycle_command(args, operation, runtime=runtime),
                    output=output,
                )
            if operation == "start":
                started = _run(
                    _lifecycle_command(args, operation, runtime=runtime),
                    output=output,
                )
                if started != 0:
                    recovered = _recover_stopped_openshell_container(
                        args, output=output
                    )
                    if recovered is None:
                        return started
                    if recovered != 0:
                        return recovered
                daemon_started = _ensure_openshell_daemon(args, name, output=output)
                if daemon_started != 0:
                    return daemon_started
                return _ensure_openshell_service(args, name, output=output)
            if operation == "restart":
                stopped = _run(
                    _lifecycle_command(args, "stop", runtime=runtime),
                    output=output,
                )
                if stopped != 0:
                    return stopped
                started = _run(
                    _lifecycle_command(args, "start", runtime=runtime),
                    output=output,
                )
                if started != 0:
                    return started
                daemon_started = _ensure_openshell_daemon(args, name, output=output)
                if daemon_started != 0:
                    return daemon_started
                return _ensure_openshell_service(args, name, output=output)
            if operation == "delete":
                service_deleted = _delete_openshell_service(args, name, output=output)
                if service_deleted != 0:
                    return service_deleted
                return _run(
                    _lifecycle_command(args, operation, runtime=runtime),
                    output=output,
                )

        return _run(
            _lifecycle_command(args, operation, runtime=runtime),
            output=output,
        )
    except ValueError as exc:
        _emit_output(f"Error: {exc}", output=output, error=True)
        return 2


def run_sandbox_command(args, *, output: Optional[List[str]] = None) -> int:
    """Run a sandbox lifecycle operation for a programmatic caller."""
    return handle_sandbox_command(args, output=output)


__all__ = [
    "CONTAINER_RUNTIME",
    "OPENSHELL_RUNTIME",
    "OPENSHELL_MODE_MANAGED",
    "OPENSHELL_MODE_NATIVE",
    "SUPPORTED_RUNTIMES",
    "apply_openshell_policy",
    "create_sandbox",
    "get_openshell_base_policy",
    "handle_sandbox_command",
    "list_openshell_sandboxes",
    "prepare_openshell_policy_update",
    "run_sandbox_command",
]
