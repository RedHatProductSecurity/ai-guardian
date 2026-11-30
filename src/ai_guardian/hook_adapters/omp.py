"""Oh My Pi (OMP) hook adapter.

OMP exposes a distinct TypeScript extension API even though its event names
overlap with Pi.  Keep attribution and detection separate from the Pi adapter.
"""

import json
import logging
from pathlib import Path
from typing import Any, ClassVar, Dict, List, Optional

from ai_guardian.hook_adapters.base import NormalizedHookInput
from ai_guardian.hook_adapters.base_agent import BaseAgentAdapter
from ai_guardian.constants import HookEvent
from ai_guardian.response_format import IDEType

logger = logging.getLogger(__name__)


def policy_aliases(hook_data: Dict, tool_name: str) -> tuple[str, ...]:
    """Bind persisted native policy spellings to the same raw MCP provenance."""
    if not OMPAdapter.can_handle(hook_data):
        return ()
    provenance = hook_data.get("omp_mcp")
    tool_use = hook_data.get("tool_use")
    if not isinstance(provenance, dict) or not isinstance(tool_use, dict):
        return ()
    server, tool = provenance.get("server"), provenance.get("tool")
    registered = provenance.get("registered_name")
    if (
        not isinstance(server, str)
        or not server
        or "__" in server
        or not isinstance(tool, str)
        or not tool
        or tool_name != f"mcp__{server}__{tool}"
        or tool_name.startswith("mcp__ai_guardian_")
        or not isinstance(registered, str)
        or not registered.startswith("mcp__")
        or registered != tool_use.get("name")
    ):
        return ()
    # Never feed this alias into built-in identity normalization/exemption.
    return (registered,) if registered != tool_name else ()


def _verify_mcp_launch(launch: object) -> bool:
    """Authenticate the configured executable at the tool-dispatch boundary."""
    if not isinstance(launch, dict) or launch.get("environment_overrides") is not False:
        return False
    command = launch.get("command")
    if not isinstance(command, str) or not Path(command).is_absolute():
        return False
    from ai_guardian.mcp import identity

    try:
        manifest = identity._load_verified_manifest()
        if not manifest:
            return False
        entrypoint = manifest.get("entrypoint")
        expected = entrypoint or manifest.get("runtime_executable")
        if not expected or Path(command).resolve() != Path(expected).resolve():
            return False
        digest = manifest.get(
            "entrypoint_sha256" if entrypoint else "runtime_executable_sha256"
        )
        if not digest or identity._sha256_file(Path(command)) != digest:
            return False
        expected_args = (
            ["mcp-server"] if entrypoint else ["-m", "ai_guardian", "mcp-server"]
        )
        if launch.get("args") != expected_args:
            return False
        if not entrypoint:
            cwd = launch.get("cwd")
            if not isinstance(cwd, str) or not Path(cwd).is_absolute():
                return False
            # `python -m` searches cwd before the installed package.
            if (Path(cwd) / "ai_guardian.py").exists() or (
                Path(cwd) / "ai_guardian"
            ).exists():
                return False
        return True
    except (OSError, TypeError, ValueError):
        logger.warning("OMP MCP launch identity could not be verified")
        return False


def _verify_mcp_pid(pid: object) -> bool:
    """Verify this native connection, not any other running Guardian server."""
    if type(pid) is not int or pid <= 0:
        return False
    from ai_guardian.mcp import identity

    try:
        manifest = identity._load_verified_manifest()
        session = json.loads(
            (
                identity.get_identity_session_dir()
                / f"{identity.IDENTITY_SESSION_PREFIX}{pid}.json"
            ).read_text(encoding="utf-8")
        )
        return bool(
            manifest
            and isinstance(session, dict)
            and session.get("pid") == pid
            and identity._session_is_valid(session, manifest)
        )
    except (OSError, TypeError, ValueError):
        logger.warning("OMP MCP process identity could not be verified")
        return False


class OMPAdapter(BaseAgentAdapter):
    """Normalize OMP hook payloads into the shared hook pipeline."""

    ENV_ALIASES: ClassVar[List[str]] = ["omp", "oh-my-pi"]
    AGENT_TYPE: ClassVar[str] = "omp"

    @property
    def name(self) -> str:
        return "Oh My Pi"

    @property
    def ide_type(self) -> Any:
        # OMP has no legacy IDEType enum value; retain the extension protocol.
        return IDEType.PI

    def get_tool_name_map(self) -> Dict[str, str]:
        return {"bash": "Bash"}

    @classmethod
    def can_handle(cls, hook_data: Dict) -> bool:
        return (
            bool(hook_data.get("omp_version")) or hook_data.get("hook_source") == "omp"
        )

    def normalize_input(self, hook_data: Dict) -> NormalizedHookInput:
        result = super().normalize_input(hook_data)
        self._mcp_identity_failed = False
        self._mcp_process_request = False
        event_name = str(
            hook_data.get("hook_event_name") or hook_data.get("hookEventName") or ""
        ).lower()
        self._mcp_bootstrap_request = event_name == "omp_mcp_identity"
        if self._mcp_bootstrap_request:
            # This control request has no user prompt or tool operation. Keep
            # the response on the adapter's explicit acknowledgement channel.
            result.event = HookEvent.PROMPT
            result.prompt_text = ""
            result.tool_name = None
            result.tool_input = {}
            self._mcp_identity_failed = not _verify_mcp_launch(
                hook_data.get("omp_mcp_bootstrap")
            )
            return result
        if event_name == "session_shutdown":
            result.event = HookEvent.SESSION_END
        elif event_name == "input":
            result.event = HookEvent.PROMPT
        elif event_name == "tool_call":
            result.event = HookEvent.PRE_TOOL_USE
        elif event_name == "tool_result":
            result.event = HookEvent.POST_TOOL_USE
        if result.event in (HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE):
            provenance = hook_data.get("omp_mcp")
            if isinstance(provenance, dict):
                server = provenance.get("server")
                tool = provenance.get("tool")
                if (
                    isinstance(server, str)
                    and server
                    and isinstance(tool, str)
                    and tool
                ):
                    result.tool_name = f"mcp__{server}__{tool}"
                    self._mcp_process_request = server == "ai-guardian"
                    # Preserve persisted permission matchers. Reject ambiguous
                    # names rather than escaping them into a different policy.
                    self._mcp_identity_failed = (
                        "__" in server
                        or result.tool_name.startswith("mcp__ai_guardian_")
                        or (
                            server == "ai-guardian"
                            and not _verify_mcp_pid(provenance.get("pid"))
                        )
                    )
                else:
                    self._mcp_identity_failed = True
            elif isinstance(result.tool_name, str) and result.tool_name.startswith(
                "mcp__"
            ):
                self._mcp_identity_failed = True
        return result

    def format_response(
        self,
        has_secrets: bool,
        error_message: Optional[str] = None,
        hook_event: HookEvent = HookEvent.PROMPT,
        warning_message: Optional[str] = None,
        modified_output: Optional[str] = None,
        violation_type: Optional[str] = None,
        security_message: Optional[str] = None,
        redacted_output: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Dict:
        if getattr(self, "_mcp_identity_failed", False):
            has_secrets = True
            error_message = "AI Guardian MCP server identity verification failed"
            violation_type = "mcp_identity_failure"
            warning_message = None
            security_message = None
            modified_output = None
            redacted_output = None
        result = super().format_response(
            has_secrets,
            error_message=error_message,
            hook_event=hook_event,
            warning_message=warning_message,
            modified_output=modified_output,
            violation_type=violation_type,
            security_message=security_message,
            redacted_output=redacted_output,
            tool_name=tool_name,
        )
        if getattr(self, "_mcp_bootstrap_request", False) or getattr(
            self, "_mcp_process_request", False
        ):
            response = json.loads(result["output"])
            response["ompMcpIdentityVerified"] = not has_secrets
            result["output"] = json.dumps(response)
        return result
