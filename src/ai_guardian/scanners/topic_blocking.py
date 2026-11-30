"""User-configured sensitive-topic detection for prompts and tool content."""

import fnmatch
import logging
import re
from typing import Any, Dict, List, Optional

from ai_guardian.config.utils import is_feature_enabled

logger = logging.getLogger(__name__)


class TopicBlockingScanner:
    """Match configured topic regexes without shipping organization-specific rules."""

    def __init__(self, config: Optional[Dict[str, Any]] = None):
        config = config or {}
        self.enabled = is_feature_enabled(config.get("enabled"), default=False)
        self.action = config.get("action", "block")
        self.ignore_files = config.get("ignore_files", []) or []
        self.ignore_tools = config.get("ignore_tools", []) or []
        self.allowlist_patterns: List[re.Pattern[str]] = []
        self.topics: List[Dict[str, Any]] = []
        for pattern in config.get("allowlist_patterns", []) or []:
            if not isinstance(pattern, str) or not pattern:
                continue
            try:
                self.allowlist_patterns.append(re.compile(pattern))
            except re.error:
                logger.warning("Invalid topic-blocking allowlist pattern ignored")
        for topic in config.get("topics", []) or []:
            if not isinstance(topic, dict) or not topic.get("name"):
                continue
            compiled = []
            for pattern in topic.get("patterns", []) or []:
                if not isinstance(pattern, str) or not pattern:
                    continue
                try:
                    compiled.append((re.compile(pattern), pattern))
                except re.error:
                    logger.warning("Invalid topic-blocking pattern ignored")
            if compiled:
                self.topics.append({**topic, "compiled": compiled})

    @staticmethod
    def _ignored(value: Optional[str], patterns: Any) -> bool:
        if not value:
            return False
        target = value
        return any(
            isinstance(pattern, str) and fnmatch.fnmatch(target, pattern)
            for pattern in patterns
        )

    def scan(
        self,
        content: str,
        *,
        file_path: Optional[str] = None,
        tool_name: Optional[str] = None,
    ) -> Optional[Dict[str, Any]]:
        if not self.enabled or not content:
            return None
        if self._ignored(file_path, self.ignore_files) or self._ignored(
            tool_name, self.ignore_tools
        ):
            return None
        for allowlist in self.allowlist_patterns:
            if allowlist.search(content):
                return None
        action_priority = {"log": 0, "warn": 1, "ask": 2, "block": 3}
        finding = None
        highest_priority = -1
        for topic in self.topics:
            for compiled, source_pattern in topic["compiled"]:
                match = compiled.search(content)
                if not match:
                    continue
                action = topic.get("action", self.action)
                if action not in {"block", "warn", "log", "ask"}:
                    action = (
                        self.action
                        if self.action in {"block", "warn", "log", "ask"}
                        else "block"
                    )
                # Preserve configured order for ties, but never hide a stricter topic.
                if action_priority[action] <= highest_priority:
                    break
                highest_priority = action_priority[action]
                line = content.count("\n", 0, match.start()) + 1
                finding = {
                    "topic": topic["name"],
                    "pattern": source_pattern,
                    "matched_text": match.group(0),
                    "line_number": line,
                    "start_column": match.start()
                    - content.rfind("\n", 0, match.start())
                    - 1,
                    "end_column": match.end()
                    - content.rfind("\n", 0, match.start())
                    - 1,
                    "action": action,
                    "message": topic.get("message")
                    or f"Discussion of sensitive topic '{topic['name']}' is not allowed",
                }
                if action == "block":
                    return finding
                break
        return finding
