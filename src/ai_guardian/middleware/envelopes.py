"""Bounded application-content projections, not recursive credential filters."""

import json
import math
from collections.abc import Mapping
from typing import Any


class UnsupportedContent(ValueError):
    """The host payload has no qualified, complete content codec."""


REQUEST_FIELDS = (
    "messages",
    "prompt",
    "input",
    "instructions",
    "system",
    "tools",
    "functions",
    "tool_choice",
    "function_call",
    "response_format",
    "text",
)
CALL_TYPES = frozenset(
    {
        "completion",
        "acompletion",
        "text_completion",
        "atext_completion",
        "embedding",
        "aembedding",
        "responses",
        "aresponses",
        "anthropic_messages",
        "aanthropic_messages",
    }
)


def bounded_json(value: Any, limit: int) -> str:
    """Stop serialization as soon as the UTF-8 content budget is exhausted."""
    parts = []
    size = 0
    try:
        for part in json.JSONEncoder(ensure_ascii=True, allow_nan=False).iterencode(
            value
        ):
            size += len(part.encode("utf-8"))
            if size > limit:
                raise UnsupportedContent("payload_limit")
            parts.append(part)
    except (TypeError, ValueError, RecursionError) as exc:
        if isinstance(exc, UnsupportedContent):
            raise
        raise UnsupportedContent("unsupported_schema") from None
    return "".join(parts)


def as_mapping(value: Any) -> Mapping[str, Any]:
    if isinstance(value, Mapping):
        return value
    if callable(getattr(value, "model_dump", None)):
        result = value.model_dump(mode="json", exclude_none=True)
        if isinstance(result, Mapping):
            return result
    raise UnsupportedContent("unsupported_schema")


def _tools(value: Any) -> list[Any]:
    if not isinstance(value, list):
        raise UnsupportedContent("unsupported_tools")
    result = []
    for entry in value:
        tool = dict(as_mapping(entry))
        if tool.get("type") == "mcp":
            # These are remote MCP transport fields, not application arguments.
            for key in ("authorization", "headers", "server_url"):
                tool.pop(key, None)
        elif tool.get("type") == "namespace":
            tool["tools"] = _tools(tool.get("tools"))
        elif tool.get("type") not in (None, "function", "custom"):
            raise UnsupportedContent("unsupported_tool")
        result.append(tool)
    return result


def _text_content(value: Any) -> None:
    """Validate typed message blocks without altering function arguments/schemas."""
    if value is None or isinstance(value, str):
        return
    if not isinstance(value, list):
        raise UnsupportedContent("unsupported_content")
    for block in value:
        item = as_mapping(block)
        kind = item.get("type")
        if kind not in (
            "text",
            "input_text",
            "output_text",
            "refusal",
            "tool_use",
            "tool_result",
            "thinking",
            "redacted_thinking",
        ):
            raise UnsupportedContent("unsupported_content")
        if kind == "tool_result":
            _text_content(item.get("content"))


def request_envelope(data: Mapping[str, Any], call_type: str, limit: int) -> str:
    if call_type not in CALL_TYPES:
        raise UnsupportedContent("unsupported_operation")
    # Provider passthrough bodies can override the content inspected below.
    if data.get("extra_body"):
        raise UnsupportedContent("unsupported_passthrough_body")
    content = {key: data[key] for key in REQUEST_FIELDS if key in data}
    if not any(key in content for key in ("messages", "prompt", "input")):
        raise UnsupportedContent("missing_content")
    if "embedding" in call_type:
        value = content.get("input")
        if not isinstance(value, str) and not (
            isinstance(value, list)
            and value
            and all(isinstance(item, str) for item in value)
        ):
            raise UnsupportedContent("unsupported_embedding")
    if "messages" in content:
        if not isinstance(content["messages"], list):
            raise UnsupportedContent("unsupported_messages")
        for message in content["messages"]:
            record = as_mapping(message)
            if any(key in record for key in ("audio", "images", "video")):
                raise UnsupportedContent("unsupported_content")
            _text_content(record.get("content"))
    if "input" in content and "responses" in call_type:
        value = content["input"]
        if not isinstance(value, str):
            if not isinstance(value, list):
                raise UnsupportedContent("unsupported_input")
            for item in value:
                record = as_mapping(item)
                if record.get("type") not in (
                    None,
                    "message",
                    "function_call",
                    "function_call_output",
                    "reasoning",
                ):
                    raise UnsupportedContent("unsupported_input")
                if "content" in record:
                    _text_content(record["content"])
    if "tools" in content:
        content["tools"] = _tools(content["tools"])
    return bounded_json(
        {"kind": "request", "operation": call_type, "content": content}, limit
    )


def response_envelope(response: Any, call_type: str, limit: int) -> str:
    if call_type not in CALL_TYPES:
        raise UnsupportedContent("unsupported_operation")
    data = as_mapping(response)
    if data.get("error") is not None or (
        "output" in data and data.get("status") not in (None, "completed")
    ):
        raise UnsupportedContent("incomplete_response")
    if "embedding" in call_type:
        content = data.get("data")
        if not isinstance(content, list) or not content:
            raise UnsupportedContent("unsupported_embedding_output")
        for row in content:
            record = as_mapping(row)
            vector = record.get("embedding")
            if (
                set(record) - {"index", "object", "embedding"}
                or type(record.get("index")) is not int
                or record["index"] < 0
                or record.get("object", "embedding") != "embedding"
                or not isinstance(vector, list)
                or not vector
                or any(
                    type(value) not in (int, float)
                    or (isinstance(value, float) and not math.isfinite(value))
                    for value in vector
                )
            ):
                raise UnsupportedContent("unsupported_embedding_output")
    elif "choices" in data:
        choices = data["choices"]
        if not isinstance(choices, list) or not choices:
            raise UnsupportedContent("unsupported_response")
        for choice in choices:
            item = as_mapping(choice)
            if "message" in item:
                message = as_mapping(item["message"])
                if any(key in message for key in ("audio", "images", "video")):
                    raise UnsupportedContent("unsupported_content")
                _text_content(message.get("content"))
            elif not isinstance(item.get("text"), str):
                raise UnsupportedContent("unsupported_response")
        content = choices
    elif "output" in data:
        content = data["output"]
        if not isinstance(content, list):
            raise UnsupportedContent("unsupported_response")
        for item in content:
            record = as_mapping(item)
            if record.get("type") not in ("message", "function_call", "reasoning"):
                raise UnsupportedContent("unsupported_response")
            if "content" in record:
                _text_content(record["content"])
    elif "content" in data:
        content = data["content"]
        _text_content(content)
    else:
        raise UnsupportedContent("unsupported_response")
    return bounded_json(
        {"kind": "response", "operation": call_type, "content": content}, limit
    )


def mcp_envelope(
    data: Mapping[str, Any], result: Any, limit: int, *, output: bool = False
) -> str:
    operation = data.get("method")
    if operation not in ("tools/call", "prompts/get", "resources/read"):
        raise UnsupportedContent("unsupported_mcp_operation")
    params = as_mapping(data.get("params"))
    content = {
        key: params[key] for key in ("name", "arguments", "uri") if key in params
    }
    if output:
        record = as_mapping(result)
        if "content" in record:
            _text_content(record["content"])
        content["result"] = {
            key: value for key, value in record.items() if key != "_meta"
        }
    return bounded_json(
        {
            "kind": "mcp_response" if output else "mcp_request",
            "operation": operation,
            "content": content,
        },
        limit,
    )
