"""Content boundaries must preserve application data, not transport credentials."""

import json

import pytest

from ai_guardian.middleware.envelopes import (
    UnsupportedContent,
    bounded_json,
    mcp_envelope,
    request_envelope,
    response_envelope,
)


def test_request_credentials_excluded_without_recursive_filtering():
    data = {
        "messages": [{"role": "user", "content": "application secret to inspect"}],
        "api_key": "transport-only-value",
        "headers": {"Authorization": "transport-only-value"},
        "metadata": {"token": "transport-only-value"},
        "tools": [
            {
                "type": "function",
                "function": {"name": "inspect", "parameters": {"secret": "keep"}},
            },
            {
                "type": "mcp",
                "server_label": "tools",
                "authorization": "transport-only-value",
                "headers": {"key": "transport-only-value"},
                "server_url": "https://example.test/transport-only-value",
            },
        ],
    }
    result = request_envelope(data, "acompletion", 10000)
    assert "transport-only-value" not in result
    assert "application secret to inspect" in result
    assert json.loads(result)["content"]["tools"][0]["function"]["parameters"] == {
        "secret": "keep"
    }
    assert "authorization" in data["tools"][1]  # never mutate caller input


@pytest.mark.parametrize(
    "call",
    ["completion", "acompletion", "responses", "aresponses", "anthropic_messages"],
)
def test_text_requests(call):
    assert "inspect me" in request_envelope({"input": "inspect me"}, call, 1000)


@pytest.mark.parametrize("value", [[1, 2], [[1]], [], {"text": "x"}])
def test_tokenized_or_invalid_embedding_is_not_claimed_as_text(value):
    with pytest.raises(UnsupportedContent):
        request_envelope({"input": value}, "aembedding", 1000)


def test_embedding_batch_is_inspected_atomically():
    result = request_envelope({"input": ["first", "second"]}, "aembedding", 1000)
    assert json.loads(result)["content"]["input"] == ["first", "second"]


def test_embedding_numeric_output_is_bounded_and_transport_free():
    result = response_envelope(
        {
            "data": [{"index": 0, "object": "embedding", "embedding": [0.1, 0.2]}],
            "_hidden_params": {"api_key": "transport-only"},
        },
        "aembedding",
        1000,
    )
    assert "transport-only" not in result
    assert json.loads(result)["content"][0]["embedding"] == [0.1, 0.2]


@pytest.mark.parametrize("vector", [["uninspected text"], [True], [float("inf")], []])
def test_embedding_response_rejects_unqualified_vectors(vector):
    with pytest.raises(UnsupportedContent):
        response_envelope(
            {"data": [{"index": 0, "embedding": vector}]}, "aembedding", 1000
        )


@pytest.mark.parametrize(
    "call", ["batch", "realtime", "passthrough", "image_generation"]
)
def test_unknown_routes_rejected(call):
    with pytest.raises(UnsupportedContent, match="unsupported_operation"):
        request_envelope({"input": "test"}, call, 1000)


def test_media_content_rejected():
    with pytest.raises(UnsupportedContent):
        request_envelope(
            {"messages": [{"content": [{"type": "image_url", "image_url": "x"}]}]},
            "completion",
            1000,
        )


def test_unqualified_provider_body_cannot_override_inspected_messages():
    with pytest.raises(UnsupportedContent, match="unsupported_passthrough_body"):
        request_envelope(
            {
                "messages": [{"content": "visible"}],
                "extra_body": {"messages": [{"content": "uninspected"}]},
            },
            "completion",
            10000,
        )


def test_response_excludes_transport_metadata_and_keeps_tool_arguments():
    response = {
        "choices": [
            {
                "message": {
                    "role": "assistant",
                    "content": None,
                    "tool_calls": [
                        {"function": {"name": "f", "arguments": '{"token":"inspect"}'}}
                    ],
                }
            }
        ],
        "_hidden_params": {"api_key": "transport-only"},
    }
    result = response_envelope(response, "completion", 10000)
    assert "transport-only" not in result
    assert "token" in result and "inspect" in result


@pytest.mark.parametrize(
    "response",
    [
        {
            "output": [
                {
                    "type": "message",
                    "content": [{"type": "output_text", "text": "hello"}],
                }
            ]
        },
        {"content": [{"type": "text", "text": "hello"}]},
        {"choices": [{"text": "hello"}]},
    ],
)
def test_response_text_codecs(response):
    assert "hello" in response_envelope(response, "responses", 1000)


@pytest.mark.parametrize(
    "response",
    [
        {"output": [], "status": "failed", "error": {"message": "uninspected-error"}},
        {"output": [], "status": "in_progress"},
        {"choices": [{"message": {"content": None, "audio": {"data": "unsupported"}}}]},
    ],
)
def test_incomplete_error_and_media_outputs_are_not_released(response):
    with pytest.raises(UnsupportedContent):
        response_envelope(response, "responses", 1000)


def test_mcp_auth_excluded_application_arguments_preserved():
    request = {
        "method": "tools/call",
        "params": {"name": "f", "arguments": {"api_key": "inspect"}},
        "headers": {"Authorization": "transport-only"},
    }
    encoded = mcp_envelope(request, None, 1000)
    assert "transport-only" not in encoded
    assert json.loads(encoded)["content"]["arguments"] == {"api_key": "inspect"}


@pytest.mark.parametrize(
    "value", [{"x": "a" * 1000}, {"x": float("nan")}, {"x": object()}]
)
def test_bounded_json_rejects_oversize_or_invalid_json(value):
    with pytest.raises(UnsupportedContent):
        bounded_json(value, 100)
