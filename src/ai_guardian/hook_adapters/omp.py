"""Oh My Pi (OMP) hook adapter.

OMP exposes a distinct TypeScript extension API even though its event names
overlap with Pi.  Keep attribution and detection separate from the Pi adapter.
"""

from typing import ClassVar, Dict, List

from ai_guardian.hook_adapters.base import NormalizedHookInput
from ai_guardian.hook_adapters.base_agent import BaseAgentAdapter
from ai_guardian.constants import HookEvent
from ai_guardian.response_format import IDEType


class OMPAdapter(BaseAgentAdapter):  # type: ignore[misc]
    """Normalize OMP hook payloads into the shared hook pipeline."""

    ENV_ALIASES: ClassVar[List[str]] = ["omp", "oh-my-pi"]
    AGENT_TYPE: ClassVar[str] = "omp"

    @property
    def name(self) -> str:
        return "Oh My Pi"

    @property
    def ide_type(self):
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
        event_name = str(
            hook_data.get("hook_event_name") or hook_data.get("hookEventName") or ""
        ).lower()
        if event_name == "session_shutdown":
            result.event = HookEvent.SESSION_END
        elif event_name == "input":
            result.event = HookEvent.PROMPT
        elif event_name == "tool_call":
            result.event = HookEvent.PRE_TOOL_USE
        elif event_name == "tool_result":
            result.event = HookEvent.POST_TOOL_USE
        return result
