"""Qwen Code v0.29.4 native command-hook protocol.

The payload overlaps Claude Code's but is not an agent identifier. Installed
commands select this adapter explicitly; ambiguous payloads stay ambiguous.
"""

import json
import os
from pathlib import PurePath
from typing import ClassVar, Dict, List, Optional

from ai_guardian.constants import HookEvent
from ai_guardian.hook_adapters.base import HookAdapter, NormalizedHookInput


class QwenCodeAdapter(HookAdapter):
    ENV_ALIASES: ClassVar[List[str]] = ["qwen"]
    AGENT_TYPE = "qwen"
    EVENTS: ClassVar[Dict[str, HookEvent]] = {
        "SessionStart": HookEvent.SESSION_START,
        "UserPromptSubmit": HookEvent.PROMPT,
        "PreToolUse": HookEvent.PRE_TOOL_USE,
        "PostToolUse": HookEvent.POST_TOOL_USE,
        "SessionEnd": HookEvent.SESSION_END,
    }
    TOOL_MAP: ClassVar[Dict[str, str]] = {
        "run_shell_command": "Bash",
        "read_file": "Read",
        "write_file": "Write",
        "edit": "Edit",
        "replace": "Edit",
        "list_directory": "LS",
        "grep_search": "Grep",
        "search_file_content": "Grep",
        "glob": "Glob",
        "web_fetch": "WebFetch",
        "web_search": "WebSearch",
    }

    @property
    def ide_type(self):
        from ai_guardian.response_format import IDEType

        return IDEType.QWEN

    @property
    def name(self) -> str:
        return "Qwen Code"

    @classmethod
    def can_handle(cls, hook_data: Dict) -> bool:
        return hook_data.get("_ide_type") == "qwen"

    def get_tool_name_map(self) -> Dict[str, str]:
        return dict(self.TOOL_MAP)

    @staticmethod
    def _string(value) -> Optional[str]:
        return value if isinstance(value, str) and value else None

    def normalize_input(self, hook_data: Dict) -> NormalizedHookInput:
        event_name = hook_data.get("hook_event_name")
        if not isinstance(event_name, str) or event_name not in self.EVENTS:
            raise ValueError("Unsupported or missing Qwen hook event")
        event = self.EVENTS[event_name]
        native_name = self._string(hook_data.get("tool_name"))
        arguments = hook_data.get("tool_input")
        if event in (HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE) and (
            not native_name or not isinstance(arguments, dict)
        ):
            raise ValueError("Qwen tool hooks require a tool name and object input")
        if event == HookEvent.PROMPT and not isinstance(hook_data.get("prompt"), str):
            raise ValueError("Qwen prompt hook requires a text prompt")

        tool_input = dict(arguments) if isinstance(arguments, dict) else {}
        tool_name = self.TOOL_MAP.get(native_name or "", native_name)
        working_dir = self._string(tool_input.get("directory")) or self._string(
            hook_data.get("cwd")
        )
        if "cwd" in hook_data and (
            not working_dir or not PurePath(working_dir).is_absolute()
        ):
            raise ValueError("Qwen working directory must be absolute")
        if native_name in {
            "read_file",
            "write_file",
            "edit",
            "replace",
        } and not self._string(tool_input.get("file_path")):
            raise ValueError("Qwen file tools require a text file_path")
        if native_name == "run_shell_command" and not self._string(
            tool_input.get("command")
        ):
            raise ValueError("Qwen shell tool requires a text command")
        if event == HookEvent.POST_TOOL_USE:
            response = hook_data.get("tool_response")
            if not isinstance(response, dict) or not isinstance(
                response.get("llmContent"), (str, list, dict)
            ):
                raise ValueError("Qwen post-tool hook requires native llmContent")
        path = self._string(tool_input.get("file_path")) or self._string(
            tool_input.get("path")
        )
        if path:
            target = PurePath(path)
            if not target.is_absolute():
                target = PurePath(working_dir or os.getcwd()) / target
            # Keep symlink/.. traversal for the shared guards to canonicalize.
            path = str(target)
            tool_input["file_path"] = path

        prompt = hook_data.get("prompt")
        submitted = hook_data.get("submitted_prompt")
        if (
            isinstance(prompt, str)
            and isinstance(submitted, str)
            and submitted != prompt
        ):
            prompt = submitted + "\n" + prompt

        return NormalizedHookInput(
            event=event,
            tool_name=tool_name,
            tool_input=tool_input,
            file_path=path,
            working_dir=working_dir,
            session_id=self._string(hook_data.get("session_id")),
            tool_use_id=self._string(hook_data.get("tool_use_id")),
            prompt_text=prompt if isinstance(prompt, str) else None,
            tool_response=hook_data.get("tool_response"),
            raw_data=hook_data,
        )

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
        blocked = bool(has_secrets) or (
            hook_event == HookEvent.POST_TOOL_USE and modified_output is not None
        )
        response: Dict = {}
        if blocked:
            # Qwen forwards reasons and context to the model. Never echo raw
            # scanner messages, original content, or a best-effort replacement.
            reason = self._sanitize_block_reason(violation_type)
            response["systemMessage"] = reason
            if hook_event in (HookEvent.PRE_TOOL_USE, HookEvent.BEFORE_READ_FILE):
                response["hookSpecificOutput"] = {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": reason,
                }
            else:
                response.update(
                    decision="block",
                    reason=reason,
                    **{"continue": False, "stopReason": reason},
                )
        elif warning_message:
            warning = self._sanitize_warn_reason(violation_type)
            response["systemMessage"] = warning
            response["hookSpecificOutput"] = {
                "hookEventName": hook_event.display_name,
                "additionalContext": warning,
            }
        return self._add_metadata(
            {"output": json.dumps(response), "exit_code": 0}, blocked, violation_type
        )
