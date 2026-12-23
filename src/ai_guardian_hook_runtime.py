"""Dependency-light hook launcher and failure-response boundary.

This module intentionally lives outside the ``ai_guardian`` package.  The
package imports most of the scanner stack during initialization, so an
editable-checkout syntax or import error can otherwise prevent the hook
process from reading stdin or applying its configured failure policy.
"""

import json
import os
import platform
import re
import socket
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, Optional, Tuple

try:
    from ai_guardian_hook_client import (
        is_daemon_running as _bootstrap_is_daemon_running,
        send_hook_request as _bootstrap_send_hook_request,
        stop_requested as _bootstrap_stop_requested,
        start_daemon_background as _bootstrap_start_daemon_background,
    )
except Exception:
    # Keep malformed or incomplete installations on the established direct
    # failure-policy path instead of failing before stdin can be handled.
    def _bootstrap_is_daemon_running() -> bool:
        return bool(False)

    def _bootstrap_send_hook_request(
        hook_data, timeout: float = 2.0, *, raise_errors: bool = False
    ) -> Any:
        return None

    def _bootstrap_stop_requested() -> bool:
        return bool(False)

    def _bootstrap_start_daemon_background() -> bool:
        return bool(False)


HOOK_FAILURE_MESSAGE = (
    "AI Guardian hook process failed; operation blocked by " "on_scan_error=block."
)
HOOK_FAILURE_REASON = "Operation blocked by ai-guardian: hook process failure"
HOOK_FAILURE_WARNING = (
    "AI Guardian hook process failed; operation allowed by on_scan_error=allow."
)
HOOK_FAILURE_CATEGORY = "hook_process_failure"
ASK_APPROVAL_TIMEOUT_SECONDS = 310.0


def _safe_correlation_id(hook_data: Optional[Dict[str, Any]]) -> Optional[str]:
    """Return a bounded, display-safe identifier for a hook invocation."""
    if not isinstance(hook_data, dict):
        return None
    for key in (
        "_ai_guardian_run_id",
        "run_id",
        "session_id",
        "tool_use_id",
        "message_id",
    ):
        value = hook_data.get(key)
        if (
            not isinstance(value, str)
            or not value
            or len(value) > 256
            or "\x00" in value
        ):
            continue
        safe = re.sub(r"[^A-Za-z0-9_.:-]", "_", value)[:128]
        if safe:
            return safe
    return None


def _failure_metadata(
    hook_data: Optional[Dict[str, Any]],
    failure_category: str = HOOK_FAILURE_CATEGORY,
) -> Dict[str, str]:
    metadata = {"failureCategory": failure_category}
    correlation_id = _safe_correlation_id(hook_data)
    if correlation_id:
        metadata["correlationId"] = correlation_id
    return metadata


@dataclass(frozen=True)
class HookDaemonDiagnostic:
    """Safe, structured explanation for a daemon-to-direct fallback."""

    reason: str
    remote: bool = False

    def as_dict(self) -> Dict[str, Any]:
        return {"reason": self.reason, "remote": self.remote}


@dataclass(frozen=True)
class HookDaemonAttempt:
    """Result of the optional daemon path before direct processing begins."""

    response: Optional[Dict[str, Any]]
    diagnostic: HookDaemonDiagnostic
    retryable_start: bool = False
    request_accepted: bool = False


def attempt_daemon_hook_request(
    hook_data: Dict[str, Any],
    *,
    remote_configured: bool,
    stop_requested: bool,
    is_running,
    start,
    request,
    normalize,
    timeout: float,
    ask_configured: bool = False,
    ask_fallback_action: Optional[str] = None,
    on_scan_error_action: Optional[str] = None,
) -> HookDaemonAttempt:
    """Try the daemon once, returning a safe reason when direct mode is needed.

    The callbacks keep this bootstrap component independent of the application
    package and make startup races and response failures directly testable.
    """

    def _uncertain_request(
        diagnostic: HookDaemonDiagnostic,
        *,
        request_accepted: bool,
        retryable_start: bool = False,
    ) -> HookDaemonAttempt:
        if not request_accepted:
            return HookDaemonAttempt(
                None,
                diagnostic,
                retryable_start=retryable_start,
                request_accepted=request_accepted,
            )

        # A request which may already be running in the daemon must never be
        # replayed in-process.  Resolve it once at this boundary instead.
        if _protocol_for_hook(hook_data) == "opencode":
            failure_action = (
                on_scan_error_action
                if on_scan_error_action in {"allow", "block"}
                else get_on_scan_error_action()
            )
        elif ask_configured:
            failure_action = (
                "block" if ask_fallback_action not in {"warn", "log-only"} else "allow"
            )
        else:
            return HookDaemonAttempt(
                None,
                diagnostic,
                retryable_start=retryable_start,
                request_accepted=request_accepted,
            )
        return HookDaemonAttempt(
            build_failure_response(
                hook_data,
                failure_action,
                failure_category="daemon_hook_failure",
            ),
            diagnostic,
            request_accepted=True,
        )

    def request_once() -> HookDaemonAttempt:
        try:
            response = request(hook_data, timeout=timeout)
        except (TimeoutError, socket.timeout) as exc:
            return _uncertain_request(
                HookDaemonDiagnostic(
                    (
                        "remote_request_timeout"
                        if remote_configured
                        else "request_timeout"
                    ),
                    remote=remote_configured,
                ),
                request_accepted=bool(getattr(exc, "request_accepted", True)),
            )
        except Exception as exc:
            retryable_start = bool(getattr(exc, "retryable_start", False))
            return _uncertain_request(
                HookDaemonDiagnostic(
                    (
                        "remote_request_failure"
                        if remote_configured
                        else "request_failure"
                    ),
                    remote=remote_configured,
                ),
                request_accepted=bool(
                    getattr(exc, "request_accepted", not retryable_start)
                ),
                retryable_start=retryable_start,
            )

        if response is None:
            return HookDaemonAttempt(
                None,
                HookDaemonDiagnostic(
                    "remote_unavailable" if remote_configured else "no_response",
                    remote=remote_configured,
                ),
                retryable_start=not remote_configured,
            )

        try:
            normalized = normalize(hook_data, response)
        except Exception:
            normalized = None
        if not isinstance(normalized, dict) or normalized.get("_hook_failure"):
            return _uncertain_request(
                HookDaemonDiagnostic(
                    (
                        "remote_malformed_response"
                        if remote_configured
                        else "malformed_response"
                    ),
                    remote=remote_configured,
                ),
                request_accepted=True,
            )
        return HookDaemonAttempt(
            normalized,
            HookDaemonDiagnostic("daemon_success", remote=remote_configured),
            request_accepted=True,
        )

    if stop_requested:
        return HookDaemonAttempt(
            None, HookDaemonDiagnostic("explicit_stop", remote=remote_configured)
        )

    # A remote request is the liveness check.  Avoid a separate health request
    # so a healthy remote hook performs exactly one authenticated round trip.
    if remote_configured:
        return request_once()

    # Send the real hook request first.  A healthy local daemon now avoids the
    # old PID/socket ping plus request sequence.
    first = request_once()
    if first.response is not None:
        return first
    if not first.retryable_start:
        return first

    try:
        running = bool(is_running())
    except Exception:
        return HookDaemonAttempt(None, HookDaemonDiagnostic("local_liveness_failure"))
    if running:
        # A daemon that is still alive returned a timeout or malformed response;
        # do not start a second daemon process in response to that failure.
        return first

    try:
        started = bool(start())
    except Exception:
        started = False
        start_failed = True
    else:
        start_failed = not started

    # start() waits for its own successful daemon readiness.  If it reports a
    # race or failure, one liveness check preserves the existing distinction.
    if not started:
        try:
            running = bool(is_running())
        except Exception:
            running = False
        if not running:
            return HookDaemonAttempt(
                None,
                HookDaemonDiagnostic(
                    "local_start_failure" if start_failed else "local_unavailable"
                ),
            )

    return request_once()


_JSON_PROTOCOLS = {
    "claude",
    "codex",
    "cursor",
    "copilot",
    "gemini",
    "qwen",
    "cline",
    "antigravity",
    "pi",
    "opencode",
    "augment",
    "crush",
    "goose",
    "unknown",
}


def _read_json_object(path: Path) -> Optional[Dict[str, Any]]:
    """Read a JSON object without importing the application package."""
    try:
        with path.open("r", encoding="utf-8") as config_file:
            value = json.load(config_file)
    except (OSError, ValueError):
        return None
    return value if isinstance(value, dict) else None


def _load_bootstrap_config() -> Dict[str, Any]:
    """Load only the global/overlay fields needed before package startup."""
    effective = _normalize_bootstrap_permissions(
        _read_json_object(_global_config_path()) or {}
    )

    project_path = _project_config_path()
    project = _read_json_object(project_path) if project_path is not None else None
    if project is not None:
        project = {
            key: value
            for key, value in project.items()
            if key
            not in {
                "daemon",
                "mcp_server",
                "support",
                "security_instructions",
                "on_scan_error",
                "remote_configs",
                "update_checking",
                "developer_session",
                "agent_config_protection",
                "self_protection",
                "password_likelihood",
                "command_credential_scanning",
                "http_request_credential_scanning",
                "violation_notifications",
            }
        }
        project = _normalize_bootstrap_permissions(project)
        effective = _deep_merge_config(effective, project)

    overlay_path = os.environ.get("AI_GUARDIAN_CONFIG_OVERLAY")
    if overlay_path:
        overlay = _read_json_object(Path(overlay_path).expanduser())
        if overlay is not None:
            effective = _deep_merge_config(
                effective, _normalize_bootstrap_permissions(overlay)
            )

    inline_overlay = os.environ.get("AI_GUARDIAN_CONFIG_INLINE")
    if inline_overlay:
        try:
            overlay = json.loads(inline_overlay)
        except (TypeError, ValueError):
            overlay = None
        if isinstance(overlay, dict):
            effective = _deep_merge_config(
                effective, _normalize_bootstrap_permissions(overlay)
            )
    return _normalize_bootstrap_permissions(effective)


def _deep_merge_config(base: Dict[str, Any], override: Dict[str, Any]):
    merged = dict(base)
    for key, value in override.items():
        if isinstance(merged.get(key), dict) and isinstance(value, dict):
            merged[key] = _deep_merge_config(merged[key], value)
        elif isinstance(merged.get(key), list) and isinstance(value, list):
            merged[key] = list(merged[key])
            for item in value:
                if item not in merged[key]:
                    merged[key].append(item)
        else:
            merged[key] = value
    return merged


def _normalize_bootstrap_permissions(config: Dict[str, Any]):
    permissions = config.get("permissions")
    if not isinstance(permissions, list):
        return config
    normalized = dict(config)
    normalized["permissions"] = {"enabled": True, "rules": permissions}
    return normalized


def _project_config_path() -> Optional[Path]:
    explicit = os.environ.get("AI_GUARDIAN_PROJECT_CONFIG")
    if explicit:
        path = Path(explicit).expanduser()
        return path if path.is_file() else None

    roots = []
    for variable in ("CURSOR_PROJECT_PATH", "VSCODE_CWD"):
        value = os.environ.get(variable)
        if value:
            roots.append(Path(value).expanduser())
    roots.append(Path.cwd())
    seen = set()
    for root in roots:
        if not root.is_dir():
            continue
        for candidate_root in (root, *root.parents):
            key = str(candidate_root)
            if key in seen:
                continue
            seen.add(key)
            for candidate in (
                candidate_root / ".ai-guardian" / "ai-guardian.json",
                candidate_root / "ai-guardian.json",
            ):
                if candidate.is_file():
                    return candidate
    return None


def _global_config_path() -> Path:
    config_dir = os.environ.get("AI_GUARDIAN_CONFIG_DIR")
    if not config_dir:
        config_dir = os.environ.get("AI_GUARDIAN_HOME")
    if config_dir:
        return Path(config_dir).expanduser() / "ai-guardian.json"

    xdg_config_home = os.environ.get("XDG_CONFIG_HOME")
    if xdg_config_home:
        return Path(xdg_config_home).expanduser() / "ai-guardian" / "ai-guardian.json"
    if platform.system() == "Windows":
        appdata = os.environ.get("APPDATA")
        if appdata:
            return Path(appdata).expanduser() / "ai-guardian" / "ai-guardian.json"
        return Path.home() / "AppData" / "Roaming" / "ai-guardian" / "ai-guardian.json"
    return Path.home() / ".config" / "ai-guardian" / "ai-guardian.json"


def get_on_scan_error_action(config: Optional[Dict[str, Any]] = None) -> str:
    """Return the configured process/scanner error policy.

    ``on_scan_error`` is global-only, so the bootstrap path reads the global
    file and the two supported SDK overlay environment variables.  Invalid or
    unreadable configuration preserves the established fail-open default.
    """
    if config is not None:
        value = config.get("on_scan_error")
        return value if value in ("allow", "block") else "allow"

    value = _load_bootstrap_config().get("on_scan_error")
    return value if value in ("allow", "block") else "allow"


def get_hook_client_timeout(config: Optional[Dict[str, Any]] = None) -> float:
    """Return the bounded daemon request timeout without importing the package."""
    config = config if isinstance(config, dict) else _load_bootstrap_config()
    daemon_config = config.get("daemon", {})
    if not isinstance(daemon_config, dict):
        timeout = 2.0
    else:
        try:
            timeout = float(daemon_config.get("client_timeout_seconds", 2.0))
        except (TypeError, ValueError):
            timeout = 2.0
    timeout = max(0.5, min(10.0, timeout))
    if config_uses_ask_action(config):
        return max(timeout, ASK_APPROVAL_TIMEOUT_SECONDS)
    return timeout


def _is_ask_action(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower().startswith("ask")


def _iter_ask_actions(value: Any) -> Iterator[str]:
    if isinstance(value, dict):
        if value.get("enabled") is False:
            return
        action = value.get("action")
        if _is_ask_action(action):
            yield str(action).strip().lower()
        for key, child in value.items():
            if key != "action" and isinstance(key, str) and not key.startswith("_"):
                yield from _iter_ask_actions(child)
    elif isinstance(value, list):
        for child in value:
            yield from _iter_ask_actions(child)


def config_uses_ask_action(config: Optional[Dict[str, Any]]) -> bool:
    """Return whether any configured policy can open the Ask UI.

    The bootstrap path intentionally walks nested policy and registry-shaped
    configuration rather than maintaining a second list of scanner sections.
    This covers permissions, directory rules, current scanners, and future
    registry entries without importing the application package.
    """
    return isinstance(config, dict) and any(_iter_ask_actions(config))


def get_ask_fallback_action(config: Optional[Dict[str, Any]]) -> Optional[str]:
    """Return the safe result for an unresolved Ask request.

    Plain ``ask`` and unknown Ask suffixes enforce a block.  The two explicit
    advisory modes continue without replaying the request.
    """
    actions = list(_iter_ask_actions(config)) if isinstance(config, dict) else []
    if not actions:
        return None
    if any(action == "ask:warn" or action == "ask:log-only" for action in actions):
        if all(action in {"ask:warn", "ask:log-only"} for action in actions):
            return "warn" if "ask:warn" in actions else "log-only"
    return "block"


def _config_uses_ask_action(config: Dict[str, Any]) -> bool:
    """Compatibility wrapper for callers that used the old private helper."""
    return config_uses_ask_action(config)


def _prepare_hook_data(hook_data: Dict[str, Any]) -> Dict[str, Any]:
    """Apply short-lived CLI context before forwarding to the daemon."""
    prepared = dict(hook_data)
    ide_type = os.environ.get("AI_GUARDIAN_IDE_TYPE")
    if ide_type and "_ide_type" not in prepared:
        prepared["_ide_type"] = "antigravity" if ide_type.lower() == "agy" else ide_type

    hook_event = os.environ.get("AI_GUARDIAN_HOOK_EVENT")
    if hook_event and "_hook_event" not in prepared:
        prepared["_hook_event"] = hook_event

    run_id = os.environ.get("AI_GUARDIAN_RUN_ID")
    if run_id:
        prepared["_ai_guardian_run_id"] = run_id
    return prepared


def _canonical_protocol(value: Any) -> Optional[str]:
    if not isinstance(value, str):
        return None
    key = value.strip().lower().replace("-", "_")
    aliases = {
        "agy": "antigravity",
        "antigravity_cli": "antigravity",
        "claude_code": "claude",
        "github_copilot": "copilot",
        "gemini_cli": "gemini",
        "zoocode": "cline",
        "aiderdesk": "kiro",
        "openclaw": "kiro",
    }
    return aliases.get(key, key) if key else None


def _compact(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(char for char in value.lower() if char.isalnum())


def _protocol_for_hook(hook_data: Optional[Dict[str, Any]]) -> str:
    """Identify a response protocol using only fields safe to inspect here."""
    hook_data = hook_data if isinstance(hook_data, dict) else {}

    for key in ("_ide_type", "ide_type"):
        protocol = _canonical_protocol(hook_data.get(key))
        if protocol:
            return protocol

    protocol = _canonical_protocol(os.environ.get("AI_GUARDIAN_IDE_TYPE"))
    if protocol:
        return protocol

    if "conversationId" in hook_data and (
        "workspacePaths" in hook_data or "toolCall" in hook_data
    ):
        return "antigravity"
    if "cursor_version" in hook_data or "hook_name" in hook_data:
        return "cursor"
    if "toolName" in hook_data or ("timestamp" in hook_data and "cwd" in hook_data):
        return "copilot"
    if "clineVersion" in hook_data:
        return "cline"
    if "agent_action_name" in hook_data:
        return "windsurf"
    if "kiro_hook_type" in hook_data or "kiro_version" in hook_data:
        return "kiro"

    source = _canonical_protocol(hook_data.get("hook_source"))
    if source in ("opencode", "pi"):
        return source
    if "opencode_version" in hook_data:
        return "opencode"
    if "pi_version" in hook_data:
        return "pi"
    if (
        hook_data.get("event")
        in (
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "PostToolUse",
            "SessionEnd",
            "Stop",
        )
        and isinstance(hook_data.get("session_id"), str)
        and "hook_event_name" not in hook_data
    ):
        return "goose"

    event = _compact(
        hook_data.get("hook_event_name")
        or hook_data.get("hookEventName")
        or hook_data.get("hookName")
    )
    if any(key in hook_data for key in ("model", "turn_id")) and event:
        return "codex"
    if "transcript_path" in hook_data and event not in {
        "userpromptsubmit",
        "pretooluse",
        "posttooluse",
        "sessionstart",
        "sessionend",
        "postcompact",
    }:
        return "gemini"

    return "claude"


def _event_kind(hook_data: Optional[Dict[str, Any]]) -> str:
    hook_data = hook_data if isinstance(hook_data, dict) else {}
    raw_event = (
        hook_data.get("hook_event_name")
        or hook_data.get("hookEventName")
        or hook_data.get("hook_name")
        or hook_data.get("hookName")
        or hook_data.get("agent_action_name")
        or hook_data.get("event")
        or hook_data.get("_hook_event")
        or os.environ.get("AI_GUARDIAN_HOOK_EVENT")
    )
    event = _compact(raw_event)

    if event in {"posttoolusefailure"}:
        return "failure"
    if event in {
        "pretooluse",
        "beforeshellexecution",
        "beforemcpexecution",
        "beforetool",
        "permissionrequest",
        "prereadcode",
        "prewritecode",
        "preruncommand",
    }:
        return "pre"
    if event in {"beforereadfile", "beforetabfileread"}:
        return "read"
    if event in {
        "posttooluse",
        "aftershellexecution",
        "aftermcpexecution",
        "aftertool",
        "postinvocation",
        "postruncommand",
        "postreadcode",
        "postwritecode",
        "postmcptooluse",
        "agentstop",
    }:
        return "post"
    if event in {
        "userspromptsubmit",
        "userpromptsubmit",
        "beforesubmitprompt",
        "beforeagent",
        "preinvocation",
        "preuserprompt",
    }:
        return "prompt"
    if event in {
        "sessionstart",
        "sessionend",
        "postcompact",
        "precompact",
        "stop",
        "interrupt",
        "subagentstart",
        "subagentstop",
        "afterfileedit",
        "aftertabfileedit",
        "afteragentresponse",
        "afteragentthought",
        "workspaceopen",
    }:
        return "lifecycle"
    if not event:
        if any(key in hook_data for key in ("tool_response", "tool_output")):
            return "post"
        if any(key in hook_data for key in ("toolName", "tool_name", "tool_use")):
            return "pre"
        if "toolCall" in hook_data:
            return "pre"
    return "prompt"


def _event_display_name(kind: str) -> str:
    return {
        "pre": "PreToolUse",
        "read": "PreToolUse",
        "post": "PostToolUse",
        "failure": "PostToolUseFailure",
        "prompt": "UserPromptSubmit",
        "lifecycle": "SessionStart",
    }.get(kind, "UserPromptSubmit")


def _json(value: Dict[str, Any]) -> str:
    return json.dumps(value, separators=(",", ":"))


def _base_failure_response(
    kind: str,
    blocked: bool,
    metadata: Optional[Dict[str, str]] = None,
) -> Tuple[Optional[str], int]:
    if not blocked:
        return None, 0
    event_name = _event_display_name(kind)
    if kind in ("pre", "read"):
        response = {
            "systemMessage": HOOK_FAILURE_MESSAGE,
            "hookSpecificOutput": {
                "hookEventName": event_name,
                "permissionDecision": "deny",
                "additionalContext": HOOK_FAILURE_REASON,
            },
        }
    else:
        response = {"decision": "block", "reason": HOOK_FAILURE_REASON}
    if metadata:
        response.update(metadata)
    return _json(response), 0


def build_failure_response(
    hook_data: Optional[Dict[str, Any]],
    action: Optional[str] = None,
    *,
    failure_category: str = HOOK_FAILURE_CATEGORY,
) -> Dict[str, Any]:
    """Build a protocol-safe result for an import, daemon, or pipeline failure."""
    action = action if action in ("allow", "block") else get_on_scan_error_action()
    blocked = action == "block"
    protocol = _protocol_for_hook(hook_data)
    kind = _event_kind(hook_data)
    result: Dict[str, Any] = {"output": None, "exit_code": 0, "_hook_failure": True}
    metadata = _failure_metadata(hook_data, failure_category)
    result["_failure_category"] = metadata["failureCategory"]
    if "correlationId" in metadata:
        result["_correlation_id"] = metadata["correlationId"]

    if protocol in {"goose", "qwen"}:
        # The installed Goose action promises fail-closed PreToolUse even when
        # the package cannot import or the global scan-error policy is allow.
        # Qwen likewise installs onFailure:block. Return an undecided failure
        # so the host enforces its event-specific failure contract. Passive
        # events do not gain result containment from this setting.
        if protocol == "qwen" and kind == "post":
            result.pop("_hook_failure", None)
            result["output"] = _json(
                {
                    "decision": "block",
                    "reason": HOOK_FAILURE_REASON,
                    "continue": False,
                    "stopReason": HOOK_FAILURE_REASON,
                }
            )
            result["_blocked"] = True
            return result
        result["exit_code"] = 1
        return result
    if protocol == "cursor":
        if kind in ("pre", "read"):
            payload: Dict[str, Any] = {"permission": "deny" if blocked else "allow"}
            if kind == "read":
                payload["continue"] = not blocked
            if blocked:
                payload["user_message"] = HOOK_FAILURE_MESSAGE
                payload["agent_message"] = HOOK_FAILURE_REASON
        elif kind == "failure" or kind == "lifecycle":
            payload = {}
        else:
            payload = {"continue": not blocked}
            if blocked:
                payload["user_message"] = HOOK_FAILURE_MESSAGE
        result["output"] = _json(payload)
    elif protocol == "codex":
        if blocked:
            result["output"], result["exit_code"] = _base_failure_response(
                kind, True, metadata
            )
        else:
            result["output"] = "{}"
    elif protocol == "copilot":
        if kind == "pre":
            payload = {}
            if blocked:
                payload = {
                    "permissionDecision": "deny",
                    "permissionDecisionReason": HOOK_FAILURE_MESSAGE,
                    "additionalContext": HOOK_FAILURE_REASON,
                }
            result["output"] = _json(payload)
        elif blocked:
            result["exit_code"] = 2
            result["_failure_message"] = HOOK_FAILURE_MESSAGE
    elif protocol == "gemini":
        result["output"] = (
            _json({"decision": "deny", "reason": HOOK_FAILURE_MESSAGE})
            if blocked
            else "{}"
        )
    elif protocol == "cline":
        result["output"] = (
            _json({"cancel": True, "errorMessage": HOOK_FAILURE_MESSAGE})
            if blocked
            else "{}"
        )
    elif protocol == "antigravity":
        if kind == "pre":
            result["output"] = _json(
                {
                    "decision": "deny" if blocked else "ask",
                    **({"reason": HOOK_FAILURE_MESSAGE} if blocked else {}),
                }
            )
        else:
            result["output"] = "{}"
    elif protocol in ("kiro", "windsurf"):
        if blocked:
            result["exit_code"] = 2 if kind in ("pre", "read") else 1
            result["_failure_message"] = HOOK_FAILURE_MESSAGE
    elif protocol == "opencode":
        if blocked:
            result["output"], result["exit_code"] = _base_failure_response(
                kind, True, metadata
            )
        else:
            result["output"] = _json(
                {
                    "systemMessage": HOOK_FAILURE_WARNING,
                    "hookSpecificOutput": {
                        "hookEventName": _event_display_name(kind),
                        "additionalContext": HOOK_FAILURE_REASON,
                        **metadata,
                    },
                    **metadata,
                }
            )
            result["_warning"] = True
    elif protocol in {"pi", "augment", "crush"}:
        result["output"], result["exit_code"] = _base_failure_response(kind, blocked)
        if not blocked:
            result["output"] = "{}"
    else:
        result["output"], result["exit_code"] = _base_failure_response(kind, blocked)

    if blocked:
        result["_blocked"] = True
    return result


def ensure_hook_response(
    hook_data: Optional[Dict[str, Any]],
    response: Any,
    action: Optional[str] = None,
) -> Dict[str, Any]:
    """Reject malformed daemon responses before they reach the host agent."""
    if not isinstance(response, dict):
        return build_failure_response(hook_data, action)

    exit_code = response.get("exit_code")
    if not isinstance(exit_code, int) or isinstance(exit_code, bool):
        return build_failure_response(hook_data, action)

    normalized = dict(response)
    output = normalized.get("output")
    protocol = _protocol_for_hook(hook_data)
    kind = _event_kind(hook_data)
    json_protocol = protocol in _JSON_PROTOCOLS

    if protocol == "goose" and response.get("_hook_failure"):
        return build_failure_response(hook_data, action)

    if protocol == "opencode" and (response.get("_hook_failure") or exit_code != 0):
        return build_failure_response(
            hook_data,
            action,
            failure_category="daemon_hook_failure",
        )

    if protocol == "qwen":
        if response.get("_hook_failure") or exit_code != 0:
            return build_failure_response(hook_data, action)
        if kind == "lifecycle" and output is None:
            normalized["output"] = output = "{}"
        if not isinstance(output, (dict, str)):
            return build_failure_response(hook_data, action)
        try:
            parsed_qwen = output if isinstance(output, dict) else json.loads(output)
        except (TypeError, ValueError):
            return build_failure_response(hook_data, action)
        if not isinstance(parsed_qwen, dict):
            return build_failure_response(hook_data, action)
        specific = parsed_qwen.get("hookSpecificOutput", {})
        if not isinstance(specific, dict):
            return build_failure_response(hook_data, action)
        if (
            ("continue" in parsed_qwen and type(parsed_qwen["continue"]) is not bool)
            or parsed_qwen.get("decision", "block") not in ("block", "allow", "deny")
            or specific.get("permissionDecision", "deny")
            not in ("allow", "deny", "ask")
        ):
            return build_failure_response(hook_data, action)
        denied = (
            specific.get("permissionDecision") == "deny"
            and specific.get("hookEventName") == "PreToolUse"
            if kind in {"pre", "read"}
            else parsed_qwen.get("decision") in ("block", "deny")
            and parsed_qwen.get("continue") is False
        )
        if response.get("_blocked") and not denied:
            return build_failure_response(hook_data, action)

    if protocol == "goose" and kind == "pre":
        if isinstance(output, dict):
            parsed_goose = output
        elif isinstance(output, str) and output.strip():
            try:
                parsed_goose = json.loads(output)
            except ValueError:
                return build_failure_response(hook_data, action)
        elif output is None and exit_code == 0:
            # Goose accepts empty stdout on successful allow (unlike {}).
            return normalized
        else:
            return build_failure_response(hook_data, action)
        if not isinstance(parsed_goose, dict) or parsed_goose.get("decision") not in (
            "allow",
            "block",
        ):
            return build_failure_response(hook_data, action)
        if exit_code != 0 and parsed_goose.get("decision") != "block":
            return build_failure_response(hook_data, action)

    if isinstance(output, dict):
        if not json_protocol:
            return build_failure_response(hook_data, action)
        normalized["output"] = _json(output)
        output = normalized["output"]
    elif output is not None and not isinstance(output, str):
        return build_failure_response(hook_data, action)

    if json_protocol and output:
        try:
            parsed = json.loads(output)
        except (TypeError, ValueError):
            return build_failure_response(hook_data, action)
        if not isinstance(parsed, dict):
            return build_failure_response(hook_data, action)
    elif json_protocol and output == "":
        return build_failure_response(hook_data, action)

    if protocol == "cursor" and output is None:
        return build_failure_response(hook_data, action)
    if protocol == "codex" and kind == "post" and not output:
        return build_failure_response(hook_data, action)
    if protocol in {"gemini", "cline", "antigravity"} and output is None:
        return build_failure_response(hook_data, action)

    return normalized


def _is_hook_invocation(argv: list) -> bool:
    if not argv:
        return True
    if any(arg in ("--help", "-h", "--version", "-v") for arg in argv):
        return False
    option_with_value = {"--ide", "--hook-event"}
    skip_value = False
    for arg in argv:
        if skip_value:
            skip_value = False
            continue
        if arg in option_with_value:
            skip_value = True
            continue
        if arg.startswith("-"):
            continue
        return False
    return True


def _set_hook_overrides(argv: list) -> None:
    for index, arg in enumerate(argv):
        if arg == "--ide" and index + 1 < len(argv):
            os.environ["AI_GUARDIAN_IDE_TYPE"] = argv[index + 1]
        elif arg == "--hook-event" and index + 1 < len(argv):
            os.environ["AI_GUARDIAN_HOOK_EVENT"] = argv[index + 1]


def _emit_result(result: Dict[str, Any]) -> int:
    failure_message = result.get("_failure_message")
    if failure_message:
        print(failure_message, file=sys.stderr)
    output = result.get("output")
    if isinstance(output, dict):
        output = _json(output)
    if output:
        print(output, flush=True)
    return int(result.get("exit_code", 0))


def main():
    """Run commands, keeping healthy hook invocations package-free."""
    argv = sys.argv[1:]
    if not _is_hook_invocation(argv):
        try:
            from ai_guardian.cli import main as cli_main
        except Exception:
            print("AI Guardian could not start.", file=sys.stderr)
            return 1
        return cli_main()

    _set_hook_overrides(argv)
    hook_data = None
    stdin_content = ""
    try:
        stdin_content = sys.stdin.read()
        parsed = json.loads(stdin_content)
        if isinstance(parsed, dict):
            hook_data = parsed
    except (OSError, TypeError, ValueError):
        hook_data = None

    try:
        config = _load_bootstrap_config()
    except Exception:
        config = {}
    action = get_on_scan_error_action(config)
    attempt = None
    if isinstance(hook_data, dict):
        hook_data = _prepare_hook_data(hook_data)
        timeout = get_hook_client_timeout(config)
        ask_configured = config_uses_ask_action(config)
        attempt = attempt_daemon_hook_request(
            hook_data,
            remote_configured=bool(os.environ.get("AI_GUARDIAN_DAEMON_URL")),
            stop_requested=_bootstrap_stop_requested(),
            is_running=_bootstrap_is_daemon_running,
            start=_bootstrap_start_daemon_background,
            request=lambda data, timeout: _bootstrap_send_hook_request(
                data, timeout=timeout, raise_errors=True
            ),
            normalize=lambda data, daemon_response: ensure_hook_response(
                data, daemon_response, action=action
            ),
            timeout=timeout,
            ask_configured=ask_configured,
            ask_fallback_action=get_ask_fallback_action(config),
            on_scan_error_action=action,
        )
        if attempt.response is not None:
            if attempt.response.get("_workspace_unavailable"):
                return _emit_result(
                    build_failure_response(
                        hook_data,
                        action,
                        failure_category="workspace_unavailable",
                    )
                )
            return _emit_result(attempt.response)

    try:
        from ai_guardian.cli import run_hook_direct

        diagnostic = attempt.diagnostic.as_dict() if attempt is not None else None
        return run_hook_direct(
            hook_data,
            stdin_consumed=True,
            config=config,
            daemon_diagnostic=diagnostic,
        )
    except Exception:
        return _emit_result(
            build_failure_response(
                hook_data,
                action,
                failure_category="direct_fallback_failure",
            )
        )


__all__ = [
    "ASK_APPROVAL_TIMEOUT_SECONDS",
    "HOOK_FAILURE_MESSAGE",
    "HOOK_FAILURE_CATEGORY",
    "HOOK_FAILURE_WARNING",
    "HookDaemonAttempt",
    "HookDaemonDiagnostic",
    "attempt_daemon_hook_request",
    "build_failure_response",
    "config_uses_ask_action",
    "ensure_hook_response",
    "get_ask_fallback_action",
    "get_hook_client_timeout",
    "get_on_scan_error_action",
    "main",
]
