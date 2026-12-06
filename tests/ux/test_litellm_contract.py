"""User-visible LiteLLM boundary, using explicit isolated daemon verdicts.

Manual verification with the pinned optional extra and operator proxy registration:
send a blocked request, repeat without a guardrails selector, then trigger a retry
whose second attempt is blocked. No provider call/fallback may follow the denial.
For streaming, split a synthetic finding across chunks: no prefix may be emitted.
Stop the daemon: fail-closed returns 503, while explicitly configured fail-open
releases only otherwise supported, complete content. Never use real credentials.
"""

import asyncio
import importlib
import sys
from types import ModuleType, SimpleNamespace

import pytest

from ai_guardian.middleware.client import MiddlewareError, Verdict


@pytest.fixture
def guardrail(monkeypatch):
    """No user config, daemon, network, provider, or optional host is consulted."""

    class NativeGuardrail:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class NativeDenial(Exception):
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)
            super().__init__(kwargs["message"])

    hooks = ModuleType("litellm.integrations.custom_guardrail")
    hooks.CustomGuardrail = NativeGuardrail
    errors = ModuleType("litellm.exceptions")
    errors.GuardrailRaisedException = NativeDenial
    for name, module in (
        ("litellm", ModuleType("litellm")),
        ("litellm.integrations", ModuleType("litellm.integrations")),
        ("litellm.integrations.custom_guardrail", hooks),
        ("litellm.exceptions", errors),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr("importlib.metadata.version", lambda name: "1.112.2")
    name = "ai_guardian.middleware.litellm.guardrail"
    previous = sys.modules.pop(name, None)
    adapter = importlib.import_module(name)
    client = SimpleNamespace(
        max_payload=4096,
        fail_closed=True,
        check=lambda content: Verdict(True, False),
    )
    yield adapter.AIGuardianGuardrail(client=client), client, NativeDenial
    sys.modules.pop(name, None)
    if previous is not None:
        sys.modules[name] = previous


REQUEST = {"messages": [{"role": "user", "content": "synthetic private input"}]}


def test_caller_cannot_opt_out_of_security(guardrail):
    """USER EXPERIENCE: missing/empty caller selector does not disable protection."""
    guard, client, denial = guardrail
    client.fail_closed = False
    client.check = lambda content: Verdict(False, True)
    for metadata in ({}, {"guardrails": []}, {"guardrails": ["unrelated"]}):
        with pytest.raises(denial) as caught:
            asyncio.run(
                guard.async_pre_call_hook(
                    None, None, {**REQUEST, **metadata}, "completion"
                )
            )
        assert str(caught.value) == "ai_guardian_blocked"
        assert caught.value.status_code == 400
        assert caught.value.blocked_content is True


def test_operational_failure_is_safe_service_error(guardrail, caplog):
    """USER EXPERIENCE: unavailable daemon gives opaque 503, not a content accusation."""
    guard, client, denial = guardrail

    def unavailable(content):
        raise MiddlewareError("private daemon diagnostic")

    client.check = unavailable
    with pytest.raises(denial) as caught:
        asyncio.run(guard.async_pre_call_hook(None, None, REQUEST, "completion"))
    assert str(caught.value) == "ai_guardian_scan_error"
    assert caught.value.status_code == 503
    assert caught.value.blocked_content is False
    assert "private" not in caplog.text


def test_paused_daemon_allows_supported_content_with_audit(guardrail, caplog):
    """USER EXPERIENCE: operator pause passes content and emits a payload-free audit."""
    guard, client, _ = guardrail
    client.check = lambda content: Verdict(False, False, paused=True)
    with caplog.at_level("INFO"):
        result = asyncio.run(
            guard.async_pre_call_hook(None, None, REQUEST, "completion")
        )
    assert result is REQUEST
    assert "ai_guardian_paused" in caplog.text
    assert "synthetic private input" not in caplog.text


def test_split_stream_denial_emits_no_content(guardrail):
    """USER EXPERIENCE: a finding spanning chunks never exposes even the first chunk."""
    guard, client, denial = guardrail
    scanned = []

    def inspect(content):
        scanned.append(content)
        return Verdict(False, True)

    client.check = inspect

    async def source():
        yield {"choices": [{"delta": {"content": "synthetic "}}]}
        yield {"choices": [{"delta": {"content": "finding"}}]}
        yield {"choices": [{"delta": {}, "finish_reason": "stop"}]}

    async def consume():
        emitted = []
        with pytest.raises(denial, match="^ai_guardian_blocked$"):
            async for chunk in guard.async_post_call_streaming_iterator_hook(
                None, source(), REQUEST
            ):
                emitted.append(chunk)
        assert emitted == []

    asyncio.run(consume())
    assert scanned == ["synthetic finding"]


def test_unqualified_operation_is_never_silently_allowed(guardrail):
    """USER EXPERIENCE: unsupported native routes are rejected even under fail-open."""
    guard, client, denial = guardrail
    client.fail_closed = False
    with pytest.raises(denial) as caught:
        asyncio.run(guard.async_pre_call_hook(None, None, REQUEST, "call_mcp_tool"))
    assert str(caught.value) == "ai_guardian_unsupported_operation"
    assert caught.value.status_code == 503
    assert caught.value.blocked_content is False


@pytest.mark.parametrize(
    ("operation", "data"),
    [
        ("atext_completion", {"prompt": "synthetic private input"}),
        ("aembedding", {"input": ["synthetic private input"]}),
        ("aresponses", {"input": "synthetic private input"}),
        ("anthropic_messages", REQUEST),
    ],
)
def test_nonchat_findings_deny_each_native_attempt(guardrail, operation, data):
    """USER EXPERIENCE: nonchat text inputs get the same mandatory denial as chat."""
    guard, client, denial = guardrail
    client.fail_closed = False
    client.check = lambda content: Verdict(False, True)
    with pytest.raises(denial) as caught:
        asyncio.run(guard.async_pre_call_deployment_hook(data, operation))
    assert str(caught.value) == "ai_guardian_blocked"
    assert caught.value.blocked_content is True
    assert caught.value.status_code == 400


@pytest.mark.parametrize("modes", ["pre_call", "post_call", ["pre_call", "post_call"]])
def test_operator_modes_limit_denials_to_the_selected_phase(guardrail, modes):
    """USER EXPERIENCE: input-only does not deny output; output-only does not deny input."""
    original, client, denial = guardrail
    guard = type(original)(client=client, event_hook=modes)
    client.check = lambda content: Verdict(False, True)
    enabled = [modes] if isinstance(modes, str) else modes
    response = {"choices": [{"message": {"content": "synthetic private output"}}]}

    async def invoke():
        if "pre_call" in enabled:
            with pytest.raises(denial, match="^ai_guardian_blocked$"):
                await guard.async_pre_call_deployment_hook(REQUEST, "acompletion")
        else:
            assert (
                await guard.async_pre_call_deployment_hook(REQUEST, "acompletion")
                is REQUEST
            )
        if "post_call" in enabled:
            with pytest.raises(denial, match="^ai_guardian_blocked$"):
                await guard.async_post_call_success_deployment_hook(
                    REQUEST, response, "acompletion"
                )
        else:
            assert (
                await guard.async_post_call_success_deployment_hook(
                    REQUEST, response, "acompletion"
                )
                is response
            )

    asyncio.run(invoke())
    report = guard.capability_report()
    assert report["enabled_modes"] == enabled
    if modes == "pre_call":
        assert report["streaming"] == "disabled"
