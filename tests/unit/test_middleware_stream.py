import asyncio

import pytest

from ai_guardian.middleware.envelopes import UnsupportedContent
from ai_guardian.middleware.stream import gate_stream


def chunk(text="", finish=None):
    return {
        "choices": [{"index": 0, "delta": {"content": text}, "finish_reason": finish}]
    }


async def source(items):
    for item in items:
        yield item


@pytest.mark.asyncio
async def test_complete_response_inspected_before_first_delivery():
    original = [chunk("cross-"), chunk("chunk", "stop")]
    calls = []

    async def inspect(content):
        calls.append(content)

    stream = gate_stream(
        source(original), inspect, content_limit=1000, replay_limit=10000
    )
    first = await anext(stream)
    assert calls == ["cross-chunk"]
    assert [first] + [item async for item in stream] == original


@pytest.mark.asyncio
async def test_mixed_content_and_refusal_are_not_a_single_inspectable_channel():
    item = {
        "choices": [
            {
                "delta": {"content": "first", "refusal": "second"},
                "finish_reason": "stop",
            }
        ]
    }

    async def inspect(content):
        pytest.fail("mixed channels cannot be approved")

    with pytest.raises(UnsupportedContent):
        assert [
            value
            async for value in gate_stream(
                source([item]), inspect, content_limit=1000, replay_limit=10000
            )
        ] == []


@pytest.mark.asyncio
async def test_interleaved_refusal_cannot_interrupt_cross_chunk_content():
    items = [
        chunk("cross-"),
        {"choices": [{"delta": {"refusal": "interrupt"}}]},
        chunk("chunk", "stop"),
    ]
    delivered = []

    async def inspect(content):
        pytest.fail("mixed channels cannot be approved")

    with pytest.raises(UnsupportedContent):
        async for value in gate_stream(
            source(items), inspect, content_limit=1000, replay_limit=10000
        ):
            delivered.append(value)
    assert delivered == []


@pytest.mark.asyncio
async def test_native_text_terminal_chunk_may_omit_text_after_text_chunks():
    items = [
        {"choices": [{"index": 0, "text": "complete text"}]},
        {"choices": [{"index": 0, "finish_reason": "stop"}]},
    ]
    checked = []

    async def inspect(content):
        checked.append(content)

    assert [
        value
        async for value in gate_stream(
            source(items), inspect, content_limit=1000, replay_limit=10000
        )
    ] == items
    assert checked == ["complete text"]


@pytest.mark.asyncio
async def test_proxy_usage_chunk_with_empty_choice_is_replayed_after_completion():
    items = [
        chunk("complete", "stop"),
        {
            "id": "response",
            "object": "chat.completion.chunk",
            "created": 1,
            "model": "synthetic",
            "choices": [{"index": 0, "delta": {}}],
            "usage": {"prompt_tokens": 1, "completion_tokens": 1},
        },
    ]
    checked = []

    async def inspect(content):
        checked.append(content)

    assert [
        value
        async for value in gate_stream(
            source(items), inspect, content_limit=1000, replay_limit=10000
        )
    ] == items
    assert checked == ["complete"]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "extra",
    [
        {"logprobs": {"content": [{"token": "uninspected"}]}},
        {"logprobs": {"top_logprobs": [{"token": "uninspected"}]}},
        {"message": {"content": "uninspected"}},
    ],
)
async def test_unqualified_choice_text_is_never_replayed(extra):
    item = chunk("clean", "stop")
    item["choices"][0].update(extra)

    async def inspect(content):
        pytest.fail("unqualified choice fields cannot be approved")

    with pytest.raises(UnsupportedContent):
        assert [
            value
            async for value in gate_stream(
                source([item]), inspect, content_limit=1000, replay_limit=10000
            )
        ] == []


@pytest.mark.asyncio
async def test_denial_releases_nothing_and_closes_upstream():
    closed = []
    delivered = []

    async def upstream():
        try:
            yield chunk("cross-")
            yield chunk("chunk", "stop")
        finally:
            closed.append(True)

    async def inspect(content):
        assert content == "cross-chunk"
        raise ValueError("denied")

    with pytest.raises(ValueError, match="denied"):
        async for item in gate_stream(
            upstream(), inspect, content_limit=1000, replay_limit=10000
        ):
            delivered.append(item)
    assert delivered == [] and closed == [True]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "items,content_limit,replay_limit",
    [
        ([chunk("unfinished")], 1000, 10000),
        ([{"type": "response.output_text.delta", "delta": "x"}], 1000, 10000),
        ([chunk("large", "stop")], 2, 10000),
        ([chunk("x", "stop")], 1000, 10),
        ([chunk("done", "stop"), chunk("late")], 1000, 10000),
        (
            [
                {
                    "choices": [
                        {"delta": {"tool_calls": []}, "finish_reason": "tool_calls"}
                    ]
                }
            ],
            1000,
            10000,
        ),
        ([], 1000, 10000),
    ],
)
async def test_structural_errors_never_reach_daemon_or_client(
    items, content_limit, replay_limit
):
    async def inspect(content):
        pytest.fail("incomplete content must not be approved")

    with pytest.raises(UnsupportedContent):
        assert [
            item
            async for item in gate_stream(
                source(items),
                inspect,
                content_limit=content_limit,
                replay_limit=replay_limit,
            )
        ] == []


@pytest.mark.asyncio
async def test_cancellation_never_delivers_buffered_chunks():
    async def upstream():
        yield chunk("buffered")
        raise asyncio.CancelledError()

    async def inspect(content):
        pytest.fail("cancelled stream")

    with pytest.raises(asyncio.CancelledError):
        assert [
            item
            async for item in gate_stream(
                upstream(), inspect, content_limit=1000, replay_limit=10000
            )
        ] == []
