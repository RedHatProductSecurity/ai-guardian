"""Optional LiteLLM integration; importing this package loads no LiteLLM code."""

from typing import Any

PINNED_VERSION = "1.112.2"
SUPPORTED_CALL_TYPES = (
    "completion",
    "acompletion",
    "text_completion",
    "atext_completion",
    "embedding",
    "aembedding",
    "responses",
    "aresponses",
    "anthropic_messages",
)


def create_guardrail(**kwargs: Any) -> Any:
    """Explicitly load the pinned optional dependency and construct a guardrail."""
    from .guardrail import AIGuardianGuardrail

    return AIGuardianGuardrail(**kwargs)


async def guarded_acompletion(**kwargs: Any) -> Any:
    """Run the explicitly guarded, no-retry SDK entry point."""
    from .guardrail import guarded_acompletion as invoke

    return await invoke(**kwargs)


def capabilities() -> dict[str, Any]:
    """Report the supported boundary without importing the optional dependency."""
    from importlib.metadata import PackageNotFoundError, version

    from ai_guardian import __version__

    try:
        installed = version("litellm")
    except PackageNotFoundError:
        installed = None
    return {
        "adapter_version": __version__,
        "litellm_version": PINNED_VERSION,
        "qualified_litellm_version": PINNED_VERSION,
        "installed_litellm_version": installed,
        "active": False,
        "registration_verified": False,
        "enabled_modes": [],
        "proxy_call_types": list(SUPPORTED_CALL_TYPES),
        "sdk_entry_point": "guarded_acompletion",
        "streaming": "buffered_single_choice_plain_text",
        "mcp": "unsupported",
        "excluded": [
            "unregistered_sdk_calls",
            "responses_streaming",
            "anthropic_messages_streaming",
            "nontext_embeddings",
            "media",
            "tool_streams",
            "batch",
            "passthrough",
        ],
    }
