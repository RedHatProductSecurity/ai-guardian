"""A complete-response gate for qualified chat/text completion chunks."""

import copy
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Any, cast

from .envelopes import UnsupportedContent, as_mapping, bounded_json


async def gate_stream(
    source: AsyncIterator[Any],
    inspect: Callable[[str], Awaitable[None]],
    *,
    content_limit: int,
    replay_limit: int,
) -> AsyncIterator[Any]:
    """Nothing is yielded until a complete, bounded upstream has been approved."""
    retained = []
    text = []
    content_size = 0
    replay_size = 0
    completed = False
    seen = False
    channel = None
    try:
        async for chunk in source:
            data = as_mapping(chunk)
            if set(data) - {
                "id",
                "object",
                "created",
                "model",
                "choices",
                "usage",
                "system_fingerprint",
                "service_tier",
            }:
                raise UnsupportedContent("unsupported_stream")
            replay_size += len(bounded_json(data, replay_limit).encode("utf-8"))
            if replay_size > replay_limit:
                raise UnsupportedContent("stream_replay_limit")
            choices = data.get("choices")
            if not isinstance(choices, list):
                raise UnsupportedContent("unsupported_stream")
            if not choices:
                if not completed or "usage" not in data:
                    raise UnsupportedContent("incomplete_stream")
            else:
                # Multiple choices and tool/event codecs need independent terminal tracking.
                if completed:
                    if len(choices) != 1 or "usage" not in data:
                        raise UnsupportedContent("unsupported_stream")
                    usage_choice = as_mapping(choices[0])
                    if (
                        set(usage_choice) - {"index", "delta"}
                        or "delta" not in usage_choice
                        or usage_choice.get("index", 0) != 0
                        or as_mapping(usage_choice.get("delta", {}))
                    ):
                        raise UnsupportedContent("unsupported_stream")
                    retained.append(copy.deepcopy(chunk))
                    continue
                if len(choices) != 1:
                    raise UnsupportedContent("unsupported_stream")
                choice = as_mapping(choices[0])
                if (
                    set(choice)
                    - {"index", "delta", "text", "finish_reason", "logprobs"}
                    or choice.get("logprobs") is not None
                    or ("delta" in choice and "text" in choice)
                    or choice.get("index", 0) != 0
                ):
                    raise UnsupportedContent("unsupported_stream")
                seen = True
                if "delta" in choice:
                    if channel == "text":
                        raise UnsupportedContent("unsupported_stream")
                    delta = as_mapping(choice["delta"])
                    if any(key not in ("role", "content", "refusal") for key in delta):
                        raise UnsupportedContent("unsupported_stream")
                    fragments = [delta.get("content"), delta.get("refusal")]
                    if any(
                        value is not None and not isinstance(value, str)
                        for value in fragments
                    ):
                        raise UnsupportedContent("unsupported_stream")
                    active = [
                        name for name in ("content", "refusal") if delta.get(name)
                    ]
                    if len(active) > 1 or (active and channel not in (None, active[0])):
                        # Consumers reconstruct these channels independently. Combining
                        # them would let one channel interrupt matches in the other.
                        raise UnsupportedContent("unsupported_stream")
                    if active:
                        channel = active[0]
                    fragment = delta.get(channel or "content", "") or ""
                else:
                    if channel not in (None, "text"):
                        raise UnsupportedContent("unsupported_stream")
                    # LiteLLM's native text wrapper omits text on its terminal
                    # chunk, after earlier text chunks established the codec.
                    terminal_text = channel == "text" and choice.get(
                        "finish_reason"
                    ) in ("stop", "length", "content_filter")
                    raw_text = choice.get("text", "" if terminal_text else None)
                    if not isinstance(raw_text, str):
                        raise UnsupportedContent("unsupported_stream")
                    channel = "text"
                    fragment = raw_text
                content_size += len(fragment.encode("utf-8"))
                if content_size > content_limit:
                    raise UnsupportedContent("stream_content_limit")
                text.append(fragment)
                finish = choice.get("finish_reason")
                if finish is not None:
                    if finish not in ("stop", "length", "content_filter"):
                        raise UnsupportedContent("unsupported_stream")
                    completed = True
            retained.append(copy.deepcopy(chunk))
        if not seen or not completed:
            raise UnsupportedContent("incomplete_stream")
        await inspect("".join(text))
        for chunk in retained:
            yield chunk
    finally:
        retained.clear()
        text.clear()
        close: Any = getattr(source, "aclose", None)
        if callable(close):
            await cast(Awaitable[Any], close())
