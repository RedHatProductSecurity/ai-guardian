"""Isolated adapter contracts, without installing the optional LiteLLM dependency."""

import asyncio
import importlib
import json
import subprocess
import sys
import threading
from types import ModuleType, SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from ai_guardian.middleware.client import Finding, MiddlewareError, Verdict


@pytest.fixture
def adapter(monkeypatch):
    """Supply only the documented host API; never load operator configuration."""

    class CustomGuardrail:
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)

    class GuardrailRaisedException(Exception):
        def __init__(self, **kwargs):
            self.__dict__.update(kwargs)
            super().__init__(kwargs["message"])

    host = ModuleType("litellm")
    host.acompletion = AsyncMock()
    hooks = ModuleType("litellm.integrations.custom_guardrail")
    hooks.CustomGuardrail = CustomGuardrail
    exceptions = ModuleType("litellm.exceptions")
    exceptions.GuardrailRaisedException = GuardrailRaisedException
    for name, module in (
        ("litellm", host),
        ("litellm.integrations", ModuleType("litellm.integrations")),
        ("litellm.integrations.custom_guardrail", hooks),
        ("litellm.exceptions", exceptions),
    ):
        monkeypatch.setitem(sys.modules, name, module)
    monkeypatch.setattr("importlib.metadata.version", lambda name: "1.116.0")
    name = "ai_guardian.middleware.litellm.guardrail"
    previous = sys.modules.pop(name, None)
    module = importlib.import_module(name)
    yield module
    sys.modules.pop(name, None)
    if previous is not None:
        sys.modules[name] = previous


@pytest.fixture
def client():
    return SimpleNamespace(
        max_payload=4096,
        timeout=1,
        fail_closed=True,
        check=lambda content: Verdict(clean=True, blocked=False),
    )


REQUEST = {"model": "example", "messages": [{"role": "user", "content": "hello"}]}
RESPONSE = {"choices": [{"message": {"role": "assistant", "content": "hello"}}]}


def run(awaitable):
    return asyncio.run(awaitable)


def test_package_import_is_dependency_neutral():
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; import ai_guardian.middleware.litellm as m; "
            "assert 'litellm' not in sys.modules; "
            "assert m.capabilities()['litellm_version'] == '1.116.0'",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("installed", [None, "1.112.1", "1.112.2.dev0"])
def test_unqualified_dependency_is_rejected(adapter, monkeypatch, installed):
    from importlib.metadata import PackageNotFoundError

    def lookup(name):
        if installed is None:
            raise PackageNotFoundError(name)
        return installed

    monkeypatch.setattr("importlib.metadata.version", lookup)
    with pytest.raises(RuntimeError, match="^ai_guardian_litellm_version_unavailable$"):
        importlib.reload(adapter)


@pytest.mark.parametrize("installed", ["1.112.2", "1.113.0", "1.116.0"])
def test_each_qualified_dependency_is_accepted(adapter, monkeypatch, installed):
    monkeypatch.setattr("importlib.metadata.version", lambda name: installed)
    reloaded = importlib.reload(adapter)
    assert reloaded is adapter


def test_native_default_on_registration(adapter, client):
    guard = adapter.AIGuardianGuardrail(client=client)
    assert guard.default_on is True
    assert guard.use_native_lifecycle_hooks is True
    assert guard.event_hook == ["pre_call", "post_call"]
    assert guard.replay_limit == 4 * client.max_payload
    with pytest.raises(RuntimeError, match="operator_registration_required"):
        adapter.AIGuardianGuardrail(client=client, default_on=False)


def test_capability_report_never_equates_import_with_activation(adapter, client):
    report = adapter.capabilities()
    assert report["qualified_litellm_version"] == "1.116.0"
    assert report["qualified_litellm_versions"] == ["1.112.2", "1.113.0", "1.116.0"]
    assert report["installed_litellm_version"] == "1.116.0"
    assert report["adapter_version"]
    assert report["active"] is False
    assert report["registration_verified"] is False
    assert report["enabled_modes"] == []
    instance = adapter.AIGuardianGuardrail(client=client, event_hook="pre_call")
    configured = instance.capability_report()
    assert configured["enabled_modes"] == ["pre_call"]
    assert configured["active"] is False
    assert configured["failure_mode"] == "fail_closed"
    assert configured["replay_limit"] == 4 * client.max_payload


def test_broken_optional_install_has_safe_error(adapter, monkeypatch):
    monkeypatch.setitem(sys.modules, "litellm.integrations.custom_guardrail", None)
    with pytest.raises(RuntimeError, match="^ai_guardian_litellm_version_unavailable$"):
        importlib.reload(adapter)


@pytest.mark.parametrize("mode", [[], "during_call", "pre_mcp_call", "post_mcp_call"])
def test_unimplemented_hook_modes_rejected_at_registration(adapter, client, mode):
    with pytest.raises(RuntimeError, match="^ai_guardian_unsupported_hook_mode$"):
        adapter.AIGuardianGuardrail(client=client, event_hook=mode)


@pytest.mark.parametrize("value", ["0", "-1", "bad"])
def test_invalid_replay_configuration(adapter, client, monkeypatch, value):
    monkeypatch.setenv("AI_GUARDIAN_LITELLM_MAX_REPLAY_BYTES", value)
    with pytest.raises(RuntimeError, match="configuration_error"):
        adapter.AIGuardianGuardrail(client=client)


def test_deployment_checks_each_attempt_ignoring_selection_and_marker(adapter, client):
    seen = []
    client.check = lambda content: seen.append(content) or Verdict(True, False)
    guard = adapter.AIGuardianGuardrail(client=client)
    data = {
        **REQUEST,
        "guardrails": [],
        "metadata": {"guardrails": [], "ai_guardian_checked": True},
        "litellm_params": {"proxy_server_request": {"guardrails": []}},
    }
    for call_type in ("acompletion", SimpleNamespace(value="completion")):
        assert run(guard.async_pre_call_deployment_hook(data, call_type)) is data
    assert len(seen) == 2
    assert "hello" in seen[0]
    assert "proxy_server_request" not in seen[0]


@pytest.mark.parametrize("surface", ["proxy", "deployment"])
@pytest.mark.parametrize(
    ("modes", "expected"),
    [
        ("pre_call", ["request", "request"]),
        (["pre_call"], ["request", "request"]),
        ("post_call", ["response"]),
        (["post_call"], ["response"]),
        (["pre_call", "post_call"], ["request", "request", "response"]),
        (None, ["request", "request", "response"]),
    ],
)
def test_configured_modes_control_each_hook_phase(
    adapter, client, surface, modes, expected
):
    seen = []
    client.check = lambda content: seen.append(json.loads(content)["kind"]) or Verdict(
        True, False
    )
    guard = adapter.AIGuardianGuardrail(client=client, event_hook=modes)
    data = {**REQUEST, "guardrails": [], "metadata": {"ai_guardian_checked": True}}

    async def invoke():
        for _ in range(2):
            if surface == "proxy":
                assert (
                    await guard.async_pre_call_hook(None, None, data, "completion")
                    is data
                )
            else:
                assert (
                    await guard.async_pre_call_deployment_hook(data, "acompletion")
                    is data
                )
        if surface == "proxy":
            assert (
                await guard.async_post_call_success_hook(data, None, RESPONSE)
                is RESPONSE
            )
        else:
            assert (
                await guard.async_post_call_success_deployment_hook(
                    data, RESPONSE, "acompletion"
                )
                is RESPONSE
            )

    run(invoke())
    assert seen == expected
    report = guard.capability_report()
    assert (report["streaming"] != "disabled") is ("response" in expected)


@pytest.mark.parametrize("modes", ["pre_call", "post_call", ["pre_call", "post_call"]])
def test_stream_gate_only_runs_for_configured_output_mode(adapter, client, modes):
    seen = []
    client.check = lambda content: seen.append(content) or Verdict(False, True)
    guard = adapter.AIGuardianGuardrail(client=client, event_hook=modes)

    async def consume():
        emitted = []
        iterator = guard.async_post_call_streaming_iterator_hook(
            None, chunks("hello"), REQUEST
        )
        if modes == "pre_call":
            async for chunk in iterator:
                emitted.append(chunk)
            assert len(emitted) == 2
            assert seen == []
        else:
            with pytest.raises(
                adapter.GuardrailRaisedException, match="^ai_guardian_blocked$"
            ):
                async for chunk in iterator:
                    emitted.append(chunk)
            assert emitted == []
            assert seen == ["hello"]

    run(consume())


def test_sync_daemon_client_runs_off_event_loop(adapter, client):
    seen = []
    caller_thread = threading.get_ident()
    client.check = lambda content: seen.append(threading.get_ident()) or Verdict(
        True, False
    )
    run(adapter.AIGuardianGuardrail(client=client)._request(REQUEST, "acompletion"))
    assert seen and seen[0] != caller_thread


@pytest.mark.parametrize(
    ("call_type", "data", "response"),
    [
        ("atext_completion", {"prompt": "hello"}, {"choices": [{"text": "answer"}]}),
        (
            "aembedding",
            {"input": ["hello"]},
            {"data": [{"index": 0, "object": "embedding", "embedding": [0.1, 0.2]}]},
        ),
        (
            "aresponses",
            {"input": "hello", "instructions": "be concise"},
            {
                "output": [
                    {
                        "type": "message",
                        "content": [{"type": "output_text", "text": "answer"}],
                    }
                ]
            },
        ),
        (
            "anthropic_messages",
            REQUEST,
            {"content": [{"type": "text", "text": "answer"}]},
        ),
    ],
)
def test_nonchat_native_and_proxy_output_paths(
    adapter, client, call_type, data, response
):
    seen = []
    client.check = lambda content: seen.append(content) or Verdict(True, False)
    guard = adapter.AIGuardianGuardrail(client=client)
    assert run(guard.async_pre_call_deployment_hook(data, call_type)) is data
    assert (
        run(guard.async_post_call_success_deployment_hook(data, response, call_type))
        is response
    )
    assert run(guard.async_post_call_success_hook(data, None, response)) is response
    assert len(seen) == 3
    assert "hello" in seen[0]
    assert '"kind": "response"' in seen[1]


@pytest.mark.parametrize(
    "call_type", ["aembedding", "aresponses", "anthropic_messages"]
)
def test_nonchat_stream_rejected_before_provider(adapter, client, call_type):
    guard = adapter.AIGuardianGuardrail(client=client)
    with pytest.raises(adapter.GuardrailRaisedException) as caught:
        run(
            guard.async_pre_call_deployment_hook({**REQUEST, "stream": True}, call_type)
        )
    assert caught.value.status_code == 503
    assert str(caught.value) == "ai_guardian_unsupported_stream"


def test_input_only_stream_does_not_require_an_output_codec(adapter, client):
    seen = []
    client.check = lambda content: seen.append(json.loads(content)["kind"]) or Verdict(
        True, False
    )
    guard = adapter.AIGuardianGuardrail(client=client, event_hook="pre_call")
    data = {"input": "hello", "stream": True}
    assert run(guard.async_pre_call_deployment_hook(data, "aresponses")) is data
    assert seen == ["request"]
    assert guard.capability_report()["streaming"] == "disabled"


def test_embedding_response_cannot_smuggle_text(adapter, client):
    client.fail_closed = False
    guard = adapter.AIGuardianGuardrail(client=client)
    response = {"data": [{"embedding": ["unscanned private content"]}]}
    with pytest.raises(adapter.GuardrailRaisedException) as caught:
        run(guard.async_post_call_success_hook({"input": "hello"}, None, response))
    assert caught.value.status_code == 503
    assert caught.value.blocked_content is False


@pytest.mark.parametrize(
    "call_type", ["aimage_generation", "atranscription", "call_mcp_tool", None, []]
)
def test_unsupported_operations_are_terminal_even_fail_open(adapter, client, call_type):
    client.fail_closed = False
    guard = adapter.AIGuardianGuardrail(client=client)
    with pytest.raises(adapter.GuardrailRaisedException) as caught:
        run(guard.async_pre_call_hook(None, None, REQUEST, call_type))
    assert caught.value.blocked_content is False
    assert caught.value.status_code == 503
    assert str(caught.value) == "ai_guardian_unsupported_operation"


@pytest.mark.parametrize(
    "verdict",
    [
        Verdict(False, True),
        Verdict(False, False, findings=(Finding(True, "block"),)),
        Verdict(True, False, findings=(Finding(False, "redact"),)),
        Verdict(True, False, redacted="safe replacement"),
    ],
)
def test_denials_and_mandatory_redaction_are_terminal(adapter, client, verdict):
    client.fail_closed = False
    client.check = lambda content: verdict
    guard = adapter.AIGuardianGuardrail(client=client)
    with pytest.raises(adapter.GuardrailRaisedException) as caught:
        run(guard.async_post_call_success_hook(REQUEST, None, RESPONSE))
    assert caught.value.blocked_content is True
    assert caught.value.status_code == 400
    assert str(caught.value) == "ai_guardian_blocked"


@pytest.mark.parametrize("fail_closed", [False, True])
@pytest.mark.parametrize("structural", [False, True])
def test_failure_policy(adapter, client, fail_closed, structural, caplog):
    client.fail_closed = fail_closed

    def check(content):
        raise MiddlewareError("untrusted private payload", structural=structural)

    client.check = check
    guard = adapter.AIGuardianGuardrail(client=client)
    if fail_closed or structural:
        with pytest.raises(adapter.GuardrailRaisedException) as caught:
            run(guard._request(REQUEST, "acompletion"))
        assert caught.value.status_code == 503
        assert caught.value.blocked_content is False
        assert "untrusted" not in str(caught.value)
    else:
        run(guard._request(REQUEST, "acompletion"))
        assert "ai_guardian_fail_open" in caplog.text
    assert "private payload" not in caplog.text


def test_pause_passes_with_safe_audit(adapter, client, caplog):
    client.check = lambda content: Verdict(False, False, paused=True)
    guard = adapter.AIGuardianGuardrail(client=client)
    with caplog.at_level("INFO", logger=adapter.__name__):
        assert (
            run(guard.async_post_call_success_hook(REQUEST, None, RESPONSE)) is RESPONSE
        )
    assert "ai_guardian_paused" in caplog.text
    assert "hello" not in caplog.text


def test_request_credentials_excluded_application_fields_preserved(adapter, client):
    seen = []
    client.check = lambda content: seen.append(content) or Verdict(True, False)
    guard = adapter.AIGuardianGuardrail(client=client)
    data = {
        **REQUEST,
        "api_key": "provider credential",
        "headers": {"Authorization": "transport credential"},
        "messages": [{"role": "user", "content": "application credential"}],
    }
    run(guard._request(data, "acompletion"))
    assert "application credential" in seen[0]
    assert "provider credential" not in seen[0]
    assert "transport credential" not in seen[0]


def test_oversized_request_always_blocks(adapter, client):
    client.fail_closed = False
    client.max_payload = 5
    guard = adapter.AIGuardianGuardrail(client=client)
    with pytest.raises(adapter.GuardrailRaisedException, match="unsupported_content"):
        run(guard._request(REQUEST, "acompletion"))


def chunks(*texts, finish=True):
    async def source():
        for text in texts:
            yield {"choices": [{"index": 0, "delta": {"content": text}}]}
        if finish:
            yield {"choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}]}

    return source()


def test_stream_buffers_before_check_and_replays(adapter, client):
    checked = []
    client.check = lambda content: checked.append(content) or Verdict(True, False)
    guard = adapter.AIGuardianGuardrail(client=client)

    async def consume():
        result = []
        async for chunk in guard.async_post_call_streaming_iterator_hook(
            None, chunks("hel", "lo"), REQUEST
        ):
            assert checked == ["hello"]
            result.append(chunk)
        return result

    assert len(run(consume())) == 3


@pytest.mark.parametrize(
    "mode", ["denial", "redaction", "incomplete", "limit", "exception"]
)
def test_unsafe_stream_never_releases_a_prefix(adapter, client, mode):
    guard = adapter.AIGuardianGuardrail(client=client)
    if mode == "denial":
        client.check = lambda content: Verdict(False, True)
    elif mode == "redaction":
        client.check = lambda content: Verdict(True, False, redacted="replacement")
    elif mode == "limit":
        guard.replay_limit = 2

    async def broken():
        yield {"choices": [{"delta": {"content": "private"}}]}
        raise RuntimeError("upstream private payload")

    async def consume():
        emitted = []
        source = (
            broken()
            if mode == "exception"
            else chunks("private", finish=mode != "incomplete")
        )
        with pytest.raises(adapter.GuardrailRaisedException) as caught:
            async for chunk in guard._stream(source):
                emitted.append(chunk)
        assert not emitted
        assert "private" not in str(caught.value)

    run(consume())


@pytest.mark.parametrize("fail_closed", [True, False])
def test_stream_final_daemon_failure_honors_policy(adapter, client, fail_closed):
    client.fail_closed = fail_closed

    def check(content):
        raise MiddlewareError("ai_guardian_unavailable")

    client.check = check
    guard = adapter.AIGuardianGuardrail(client=client)

    async def consume():
        return [chunk async for chunk in guard._stream(chunks("hello"))]

    if fail_closed:
        with pytest.raises(adapter.GuardrailRaisedException) as caught:
            run(consume())
        assert caught.value.status_code == 503
    else:
        assert len(run(consume())) == 2


def test_sdk_helper_gates_input_and_output(adapter, client, monkeypatch):
    seen = []
    client.check = lambda content: seen.append(content) or Verdict(True, False)
    monkeypatch.setattr(adapter.DaemonClient, "from_environment", lambda: client)
    host = sys.modules["litellm"]
    host.acompletion.return_value = RESPONSE
    assert run(adapter.guarded_acompletion(**REQUEST)) is RESPONSE
    assert len(seen) == 2
    assert host.acompletion.call_args.kwargs["num_retries"] == 0


@pytest.mark.parametrize(
    "extra",
    [
        {"num_retries": 1},
        {"fallbacks": ["other"]},
        {"retry_policy": {}},
        {"content_policy_fallbacks": []},
        {"context_window_fallbacks": []},
    ],
)
def test_sdk_helper_rejects_unqualified_attempts(adapter, client, monkeypatch, extra):
    monkeypatch.setattr(adapter.DaemonClient, "from_environment", lambda: client)
    with pytest.raises(adapter.GuardrailRaisedException):
        run(adapter.guarded_acompletion(**REQUEST, **extra))
    sys.modules["litellm"].acompletion.assert_not_called()


@pytest.mark.parametrize("setting", ["num_retries", "retry_policy", "fallbacks"])
def test_sdk_helper_rejects_global_retries(adapter, client, monkeypatch, setting):
    monkeypatch.setattr(adapter.DaemonClient, "from_environment", lambda: client)
    monkeypatch.setattr(sys.modules["litellm"], setting, 1, raising=False)
    with pytest.raises(adapter.GuardrailRaisedException) as caught:
        run(adapter.guarded_acompletion(**REQUEST))
    assert caught.value.status_code == 503
    assert caught.value.blocked_content is False
    sys.modules["litellm"].acompletion.assert_not_called()


def test_sdk_helper_blocks_cache_like_output(adapter, client, monkeypatch):
    count = 0

    def check(content):
        nonlocal count
        count += 1
        return Verdict(count == 1, count != 1)

    client.check = check
    monkeypatch.setattr(adapter.DaemonClient, "from_environment", lambda: client)
    sys.modules["litellm"].acompletion.return_value = RESPONSE
    with pytest.raises(adapter.GuardrailRaisedException, match="ai_guardian_blocked"):
        run(adapter.guarded_acompletion(**REQUEST))
    assert count == 2


def test_sdk_helper_denial_never_invokes_provider(adapter, client, monkeypatch):
    client.check = lambda content: Verdict(False, True)
    monkeypatch.setattr(adapter.DaemonClient, "from_environment", lambda: client)
    with pytest.raises(adapter.GuardrailRaisedException, match="^ai_guardian_blocked$"):
        run(adapter.guarded_acompletion(**REQUEST))
    sys.modules["litellm"].acompletion.assert_not_called()


def test_sdk_helper_stream_gates_final_output(adapter, client, monkeypatch):
    checked = []

    def inspect(content):
        checked.append(content)
        return Verdict(len(checked) == 1, len(checked) != 1)

    client.check = inspect
    monkeypatch.setattr(adapter.DaemonClient, "from_environment", lambda: client)
    sys.modules["litellm"].acompletion.return_value = chunks("private")

    async def consume():
        stream = await adapter.guarded_acompletion(**REQUEST, stream=True)
        emitted = []
        with pytest.raises(
            adapter.GuardrailRaisedException, match="^ai_guardian_blocked$"
        ):
            async for chunk in stream:
                emitted.append(chunk)
        assert emitted == []

    run(consume())
    assert len(checked) == 2
    assert checked[-1] == "private"
