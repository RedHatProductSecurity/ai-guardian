"""
Multi-agent hook adapter registry.

Provides detect_adapter() to auto-detect the right adapter from hook
input JSON, and get_adapter_by_ide_type() for lookup by IDEType enum.
"""

import logging
import os
from typing import Dict, Optional

from ai_guardian.hook_adapters.base import HookAdapter, NormalizedHookInput
from ai_guardian.hook_adapters.antigravity import AntigravityAdapter
from ai_guardian.hook_adapters.cline import ClineAdapter
from ai_guardian.hook_adapters.gemini import GeminiCLIAdapter
from ai_guardian.hook_adapters.qwen import QwenCodeAdapter
from ai_guardian.hook_adapters.windsurf import WindsurfAdapter
from ai_guardian.hook_adapters.copilot import CopilotAdapter
from ai_guardian.hook_adapters.grok import GrokAdapter
from ai_guardian.hook_adapters.goose import GooseAdapter
from ai_guardian.hook_adapters.cursor import CursorAdapter
from ai_guardian.hook_adapters.kiro import KiroAdapter
from ai_guardian.hook_adapters.augment import AugmentAdapter
from ai_guardian.hook_adapters.codex import CodexAdapter
from ai_guardian.hook_adapters.chatgpt import ChatGPTAdapter
from ai_guardian.hook_adapters.base_agent import BaseAgentAdapter
from ai_guardian.hook_adapters.opencode import OpenCodeAdapter
from ai_guardian.hook_adapters.kilo import KiloAdapter
from ai_guardian.hook_adapters.pi import PiAdapter
from ai_guardian.hook_adapters.omp import OMPAdapter
from ai_guardian.hook_adapters.crush import CrushAdapter
from ai_guardian.hook_adapters.junie import JunieAdapter
from ai_guardian.hook_adapters.dummy_agent import DummyAgentAdapter
from ai_guardian.ide_registry import ALL_IDE_REGISTRY

logger = logging.getLogger(__name__)

# Ordered by detection specificity: most unique fields first.
# Claude Code is last because it is the default fallback.
ADAPTER_CLASSES = [
    QwenCodeAdapter,  # Explicit identity only; native payload overlaps Claude
    GooseAdapter,  # event + session_id; before Crush's generic event payload
    AntigravityAdapter,  # conversationId + workspacePaths (camelCase protojson)
    ClineAdapter,  # clineVersion field
    GeminiCLIAdapter,  # transcript_path field
    WindsurfAdapter,  # agent_action_name field
    GrokAdapter,  # hookEventName + Grok camelCase payload fields
    CopilotAdapter,  # toolName field or timestamp+cwd
    CursorAdapter,  # cursor_version or hook_name
    KiroAdapter,  # kiro_hook_type or kiro_version
    AugmentAdapter,  # is_mcp_tool + tool_name
    OpenCodeAdapter,  # opencode_version or hook_source
    KiloAdapter,  # Kilo plugin API/source marker
    PiAdapter,  # pi_version or hook_source
    OMPAdapter,  # omp_version or hook_source
    CrushAdapter,  # CRUSH env var or event+tool_input fields
    DummyAgentAdapter,  # dummy_agent field (simulated IDE)
    CodexAdapter,  # Codex protocol metadata or explicit Codex lifecycle fields
    BaseAgentAdapter,  # PascalCase hook_event_name (fallback)
]

# Env var value → adapter class (includes aliases like "copilot" → CopilotAdapter)
_ENV_ALIAS_MAP: Dict[str, type] = {}
for _cls in ADAPTER_CLASSES + [
    CodexAdapter,
    ChatGPTAdapter,
    JunieAdapter,
    DummyAgentAdapter,
]:
    for _alias in _cls.ENV_ALIASES:
        _ENV_ALIAS_MAP[_alias] = _cls

# The cross-cutting IDE registry is the source of truth for the public IDE
# keys.  Keep a direct lookup for callers that need an adapter for a known key
# without going through the legacy IDEType enum.  Multiple keys may point to
# one adapter class by design (for example Cline/ZooCode).
_ADAPTER_CLASSES_BY_NAME = {
    cls.__name__: cls
    for cls in (
        BaseAgentAdapter,
        CursorAdapter,
        CopilotAdapter,
        GrokAdapter,
        GooseAdapter,
        CodexAdapter,
        ChatGPTAdapter,
        WindsurfAdapter,
        GeminiCLIAdapter,
        QwenCodeAdapter,
        ClineAdapter,
        KiroAdapter,
        AugmentAdapter,
        AntigravityAdapter,
        OpenCodeAdapter,
        KiloAdapter,
        PiAdapter,
        OMPAdapter,
        CrushAdapter,
        JunieAdapter,
        DummyAgentAdapter,
    )
}
ADAPTERS_BY_IDE_TYPE: Dict[str, type] = {
    integration.key: _ADAPTER_CLASSES_BY_NAME[integration.adapter_class]
    for integration in ALL_IDE_REGISTRY
}

for _integration in ALL_IDE_REGISTRY:
    _adapter_cls = ADAPTERS_BY_IDE_TYPE[_integration.key]
    for _alias in _integration.adapter_aliases:
        _ENV_ALIAS_MAP.setdefault(_alias, _adapter_cls)


def _canonical_agent_key(alias: str) -> str:
    """Resolve an --ide / env alias to the registry integration key."""
    key = (alias or "").lower()
    for integration in ALL_IDE_REGISTRY:
        if key == integration.key or key in integration.adapter_aliases:
            return integration.key
    return key


def _adapter_for_alias(alias: str) -> HookAdapter:
    """Instantiate the adapter for an alias with canonical attribution."""
    return _ENV_ALIAS_MAP[alias](agent_type=_canonical_agent_key(alias))


def detect_adapter(hook_data: Dict) -> HookAdapter:
    """Detect and return the appropriate adapter for the given hook input.

    Priority:
    1. Explicit _ide_type field in hook_data (from --ide CLI parameter)
    2. AI_GUARDIAN_IDE_TYPE environment variable override
    3. Auto-detection via each adapter's can_handle() method
    4. BaseAgentAdapter as default fallback

    Args:
        hook_data: Parsed JSON hook input from the IDE

    Returns:
        An instantiated HookAdapter subclass
    """
    # 1. Check explicit _ide_type field (set by --ide CLI flag, survives daemon forwarding)
    explicit_ide = hook_data.get("_ide_type", "")
    if isinstance(explicit_ide, str):
        explicit_ide = explicit_ide.lower()
    if explicit_ide and explicit_ide in _ENV_ALIAS_MAP:
        adapter = _adapter_for_alias(explicit_ide)
        logger.debug("Adapter selected via --ide=%s: %s", explicit_ide, adapter.name)
        return adapter

    # 2. Check environment variable override
    ide_override = os.environ.get("AI_GUARDIAN_IDE_TYPE", "").lower()
    if ide_override and ide_override in _ENV_ALIAS_MAP:
        adapter = _adapter_for_alias(ide_override)
        logger.debug(
            "Adapter selected via AI_GUARDIAN_IDE_TYPE=%s: %s",
            ide_override,
            adapter.name,
        )
        return adapter

    # 3. Auto-detect from hook data structure
    for adapter_cls in ADAPTER_CLASSES:
        if adapter_cls.can_handle(hook_data):
            # The registry contains only concrete adapters, but mypy sees the
            # abstract base type because the classes are stored heterogeneously.
            adapter = adapter_cls()  # type: ignore[abstract]
            logger.debug("Adapter auto-detected: %s", adapter.name)
            return adapter

    # 4. Default fallback
    logger.debug("No adapter matched, falling back to unknown agent identity")
    # Keep Claude's response protocol as the safe fallback while preserving
    # the fact that the payload itself did not identify an agent.
    return BaseAgentAdapter(agent_type="unknown")


def get_adapter_by_ide_type(ide_type) -> HookAdapter:
    """Look up an adapter by IDEType enum value.

    Used by backward-compatible wrapper functions in response_format.py.

    Args:
        ide_type: IDEType enum value

    Returns:
        An instantiated HookAdapter subclass
    """
    from ai_guardian.response_format import IDEType

    _IDE_KEY_BY_TYPE = {
        IDEType.CLAUDE_CODE: "claude",
        IDEType.CURSOR: "cursor",
        IDEType.GITHUB_COPILOT: "copilot",
        IDEType.GROK: "grok",
        IDEType.GOOSE: "goose",
        IDEType.GEMINI_CLI: "gemini",
        IDEType.QWEN: "qwen",
        IDEType.CLINE: "cline",
        IDEType.KIRO: "kiro",
        IDEType.ANTIGRAVITY: "antigravity",
        IDEType.PI: "pi",
        IDEType.KILO: "kilo",
    }
    adapter_cls = ADAPTERS_BY_IDE_TYPE.get(
        _IDE_KEY_BY_TYPE.get(ide_type, ""), BaseAgentAdapter
    )
    if ide_type == IDEType.UNKNOWN:
        return BaseAgentAdapter(agent_type="unknown")
    return adapter_cls()


__all__ = [
    "HookAdapter",
    "NormalizedHookInput",
    "detect_adapter",
    "get_adapter_by_ide_type",
    "BaseAgentAdapter",
    "CursorAdapter",
    "CopilotAdapter",
    "GrokAdapter",
    "GooseAdapter",
    "CodexAdapter",
    "ChatGPTAdapter",
    "WindsurfAdapter",
    "GeminiCLIAdapter",
    "QwenCodeAdapter",
    "ClineAdapter",
    "KiroAdapter",
    "AugmentAdapter",
    "AntigravityAdapter",
    "OpenCodeAdapter",
    "KiloAdapter",
    "PiAdapter",
    "OMPAdapter",
    "CrushAdapter",
    "JunieAdapter",
    "DummyAgentAdapter",
    "ADAPTER_CLASSES",
    "ADAPTERS_BY_IDE_TYPE",
]
