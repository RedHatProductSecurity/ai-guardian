#!/usr/bin/env python3
"""Optional credential-free qualification against the exact LiteLLM runtime.

Run in an environment with AI Guardian and one of the qualified LiteLLM versions
installed. The probe reports the exact selected runtime version.
This exercises the native Router and lifecycle APIs with built-in mock providers;
it is not a deployed proxy, real daemon, container, or cluster certificate.
"""

from __future__ import annotations

import asyncio
import importlib
import json
import logging
import os
from contextlib import ExitStack
from collections.abc import Awaitable
from importlib.metadata import version
from typing import Any, cast
from unittest.mock import patch

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")


async def run_probe() -> dict[str, Any]:
    import httpx
    import litellm
    from litellm import Router
    from litellm.exceptions import GuardrailRaisedException
    from litellm.types.guardrails import GuardrailEventHooks

    from ai_guardian.middleware.client import (
        DEFAULT_CHECKS,
        DaemonClient,
        MiddlewareError,
        Verdict,
    )
    from ai_guardian.middleware.litellm.guardrail import (
        AIGuardianGuardrail,
        guarded_acompletion,
    )
    from ai_guardian.middleware.litellm import SUPPORTED_LITELLM_VERSIONS

    class FakeDaemon(DaemonClient):
        def __init__(self, deny_at: int | None = None, unavailable: bool = False):
            super().__init__()
            self.deny_at = deny_at
            self.unavailable = unavailable
            self.calls: list[str] = []

        def check(
            self, content: str, checks: tuple[str, ...] = DEFAULT_CHECKS
        ) -> Verdict:
            self.calls.append(content)
            if self.unavailable:
                raise MiddlewareError("ai_guardian_unavailable")
            denied = self.deny_at == len(self.calls)
            return Verdict(clean=not denied, blocked=denied)

    saved_callbacks = litellm.callbacks
    saved_cache = litellm.cache
    saved_logging_disable = logging.root.manager.disable
    runtime_version = version("litellm")
    assert runtime_version in SUPPORTED_LITELLM_VERSIONS
    results: dict[str, Any] = {"litellm_version": runtime_version}
    network_attempts: list[bool] = []

    def deny_network(*args: Any, **kwargs: Any) -> None:
        network_attempts.append(True)
        raise AssertionError("live_network_not_allowed")

    network_guard = ExitStack()
    network_guard.enter_context(patch.object(httpx.Client, "send", deny_network))
    network_guard.enter_context(patch.object(httpx.AsyncClient, "send", deny_network))
    try:
        logging.disable(logging.CRITICAL)
        litellm.cache = None
        guardrail = AIGuardianGuardrail(client=FakeDaemon())
        eligibility_requests: tuple[dict[str, Any], ...] = (
            {},
            {"guardrails": []},
            {"guardrails": ["alternate"]},
            {"metadata": {"disable_global_guardrails": True}},
        )
        for request in eligibility_requests:
            assert guardrail.should_run_guardrail(request, GuardrailEventHooks.pre_call)
            assert guardrail.should_run_guardrail(
                request, GuardrailEventHooks.post_call
            )
        results["default_on_eligibility_ignores_caller_selection"] = True
        for modes, expected in (
            ("pre_call", ["request"]),
            ("post_call", ["response"]),
            (["pre_call", "post_call"], ["request", "response"]),
        ):
            daemon = FakeDaemon()
            litellm.callbacks = [AIGuardianGuardrail(client=daemon, event_hook=modes)]
            router = Router(
                model_list=[
                    {
                        "model_name": "mode-probe",
                        "litellm_params": {
                            "model": "openai/synthetic-mode",
                            "api_key": "synthetic-placeholder",
                            "mock_response": "synthetic output",
                        },
                    }
                ],
                num_retries=0,
            )
            await router.acompletion(
                model="mode-probe",
                messages=[{"role": "user", "content": "synthetic input"}],
                guardrails=[],
            )
            assert [json.loads(value)["kind"] for value in daemon.calls] == expected
        results["trusted_hook_modes_are_honored"] = True
        for name, deny_at, primary_response, expected_inputs in (
            ("denial_is_terminal", 1, "synthetic output", 1),
            ("response_denial_is_terminal", 2, "synthetic output", 1),
            ("retry_denial_is_terminal", 2, "litellm.RateLimitError", 2),
            (
                "ordinary_retry_and_fallback_are_gated",
                None,
                "litellm.RateLimitError",
                3,
            ),
        ):
            daemon = FakeDaemon(deny_at=deny_at)
            guardrail = AIGuardianGuardrail(client=daemon)
            litellm.callbacks = [guardrail]
            router = Router(
                model_list=[
                    {
                        "model_name": "primary",
                        "litellm_params": {
                            "model": "openai/synthetic-primary",
                            "api_key": "synthetic-placeholder",
                            "mock_response": primary_response,
                        },
                    },
                    {
                        "model_name": "secondary",
                        "litellm_params": {
                            "model": "openai/synthetic-secondary",
                            "api_key": "synthetic-placeholder",
                            "mock_response": "synthetic output",
                        },
                    },
                ],
                num_retries=1,
                retry_after=0,
                fallbacks=[{"primary": ["secondary"]}],
                content_policy_fallbacks=[{"primary": ["secondary"]}],
            )
            denied = False
            try:
                await router.acompletion(
                    model="primary",
                    messages=[{"role": "user", "content": "synthetic input"}],
                    guardrails=[],
                    metadata={"disable_global_guardrails": True},
                )
            except GuardrailRaisedException:
                denied = True
            inputs = [value for value in daemon.calls if '"kind": "request"' in value]
            assert len(inputs) == expected_inputs, name
            assert denied == (deny_at is not None), name
            results[name] = True

        daemon = FakeDaemon(unavailable=True)
        guardrail = AIGuardianGuardrail(client=daemon)
        try:
            await guardrail.async_pre_call_hook(
                None,
                None,
                {"messages": [{"role": "user", "content": "synthetic input"}]},
                "acompletion",
            )
        except GuardrailRaisedException as exc:
            assert exc.blocked_content is False and exc.status_code == 503
        else:
            raise AssertionError("daemon unavailability was released")
        results["unavailability_is_not_content_rejection"] = True

        for denied in (False, True):
            daemon = FakeDaemon(deny_at=1 if denied else None)
            guardrail = AIGuardianGuardrail(client=daemon)
            delivered = []

            async def upstream():
                yield {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": "cross-"},
                            "finish_reason": None,
                        }
                    ]
                }
                yield {
                    "choices": [
                        {
                            "index": 0,
                            "delta": {"content": "chunk"},
                            "finish_reason": "stop",
                        }
                    ]
                }

            try:
                async for item in guardrail.async_post_call_streaming_iterator_hook(
                    None, upstream(), {}
                ):
                    assert len(daemon.calls) == 1
                    delivered.append(item)
            except GuardrailRaisedException:
                assert denied
            assert len(delivered) == (0 if denied else 2)
            assert daemon.calls == ["cross-chunk"]
        results["complete_stream_is_gated_before_delivery"] = True

        litellm.callbacks = []
        for deny_at in (None, 1, 2):
            daemon = FakeDaemon(deny_at=deny_at)
            denied = False
            with (
                patch.object(DaemonClient, "from_environment", return_value=daemon),
                patch.object(
                    litellm, "acompletion", wraps=litellm.acompletion
                ) as provider,
            ):
                try:
                    await guarded_acompletion(
                        model="openai/synthetic-sdk",
                        api_key="synthetic-placeholder",
                        messages=[{"role": "user", "content": "synthetic input"}],
                        mock_response="synthetic output",
                    )
                except GuardrailRaisedException:
                    denied = True
                assert provider.call_count == (0 if deny_at == 1 else 1)
            assert denied == (deny_at is not None)
        results["sdk_opt_in_gates_request_and_response"] = True

        routes = (
            (
                "atext_completion",
                {"prompt": "synthetic input"},
                "synthetic output",
                "litellm.main",
                "_handle_mock_potential_exceptions",
                "openai",
                "TextCompletionResponse",
            ),
            (
                "aembedding",
                {"input": ["synthetic input", "second synthetic input"]},
                [0.1, 0.2],
                "litellm.main",
                "mock_embedding",
                "openai",
                "EmbeddingResponse",
            ),
            (
                "aresponses",
                {"input": "synthetic input", "instructions": "synthetic instruction"},
                "synthetic output",
                "litellm.responses.main",
                "mock_responses_api_response",
                "openai",
                "ResponsesAPIResponse",
            ),
            (
                "anthropic_messages",
                {
                    "messages": [{"role": "user", "content": "synthetic input"}],
                    "max_tokens": 16,
                },
                "synthetic output",
                "litellm.rust_bridge.host.routes.messages",
                "_mock_response",
                "anthropic",
                "dict",
            ),
        )
        for (
            operation,
            params,
            mock,
            module_name,
            mock_name,
            provider_name,
            output_type,
        ) in routes:
            cases = {}
            for case, deny_at, provider_failure, expected_models in (
                ("allow", None, False, ["primary"]),
                ("pre_denial", 1, False, ["primary"]),
                ("retry_fallback", None, True, ["primary", "primary", "secondary"]),
                ("retry_denial", 2, True, ["primary", "primary"]),
                ("post_denial", 2, False, ["primary"]),
            ):
                daemon = FakeDaemon(deny_at=deny_at)
                guardrail = AIGuardianGuardrail(client=daemon)
                litellm.callbacks = [guardrail]
                models_seen: list[str] = []
                provider_calls: list[str] = []
                pre_hook = guardrail.async_pre_call_deployment_hook
                module = importlib.import_module(module_name)
                native_mock = getattr(module, mock_name)

                async def observe_attempt(kwargs, call_type):
                    assert call_type.value == operation
                    models_seen.append(kwargs["model"].rsplit("-", 1)[-1])
                    return await pre_hook(kwargs, call_type)

                def mock_provider(*args, **kwargs):
                    provider_calls.append(models_seen[-1])
                    if provider_failure and models_seen[-1] == "primary":
                        raise litellm.RateLimitError(
                            message="synthetic provider failure",
                            model="synthetic-primary",
                            llm_provider=provider_name,
                        )
                    return native_mock(*args, **kwargs)

                router = Router(
                    model_list=[
                        {
                            "model_name": name,
                            "litellm_params": {
                                "model": f"{provider_name}/synthetic-{name}",
                                "api_key": "synthetic-placeholder",
                                "mock_response": mock,
                            },
                        }
                        for name in ("primary", "secondary")
                    ],
                    num_retries=1,
                    retry_after=0,
                    disable_cooldowns=True,
                    fallbacks=[{"primary": ["secondary"]}],
                    content_policy_fallbacks=[{"primary": ["secondary"]}],
                )
                denied = False
                with (
                    patch.object(
                        guardrail,
                        "async_pre_call_deployment_hook",
                        side_effect=observe_attempt,
                    ),
                    patch.object(module, mock_name, side_effect=mock_provider),
                ):
                    try:
                        response = await asyncio.wait_for(
                            getattr(router, operation)(model="primary", **params),
                            timeout=15,
                        )
                        assert type(response).__name__ == output_type
                    except GuardrailRaisedException as denial:
                        assert denial.blocked_content is True
                        assert denial.status_code == 400
                        denied = True
                assert models_seen == expected_models, (operation, case)
                assert denied == (deny_at is not None), (operation, case)
                expected_provider_calls = (
                    []
                    if case == "pre_denial"
                    else ["primary"] if case == "retry_denial" else expected_models
                )
                assert provider_calls == expected_provider_calls, (operation, case)
                envelopes = [json.loads(content) for content in daemon.calls]
                assert all(item["operation"] == operation for item in envelopes)
                assert sum(item["kind"] == "request" for item in envelopes) == len(
                    expected_models
                )
                assert sum(item["kind"] == "response" for item in envelopes) == (
                    0 if case in ("pre_denial", "retry_denial") else 1
                )
                cases[case] = True
            results[f"native_{operation}_router_cases"] = all(cases.values())

        # Raw SDK streams do not install the proxy's whole-iterator gate themselves.
        # Feed actual native mock iterators into that gate explicitly.
        litellm.callbacks = []
        for operation, stream_params in (
            (
                "acompletion",
                {"messages": [{"role": "user", "content": "synthetic input"}]},
            ),
            ("atext_completion", {"prompt": "synthetic input"}),
        ):
            for denied in (False, True):
                daemon = FakeDaemon(deny_at=1 if denied else None)
                guardrail = AIGuardianGuardrail(client=daemon)
                native_stream: Any = await getattr(litellm, operation)(
                    model="openai/synthetic-stream",
                    api_key="synthetic-placeholder",
                    mock_response="synthetic output",
                    stream=True,
                    num_retries=0,
                    **stream_params,
                )
                consumed = []
                delivered = []
                exhausted = False

                async def observe_stream():
                    nonlocal exhausted
                    try:
                        async for chunk in native_stream:
                            consumed.append(
                                chunk.model_dump(mode="json", exclude_none=True)
                            )
                            yield chunk
                        exhausted = True
                    finally:
                        close: Any = getattr(native_stream, "aclose", None)
                        if callable(close):
                            await cast(Awaitable[Any], close())

                caught = False
                try:
                    async for (
                        chunk
                    ) in guardrail.async_post_call_streaming_iterator_hook(
                        None, observe_stream(), {"stream": True, **stream_params}
                    ):
                        assert exhausted and len(daemon.calls) == 1
                        delivered.append(
                            chunk.model_dump(mode="json", exclude_none=True)
                        )
                except GuardrailRaisedException as stream_denial:
                    assert (
                        stream_denial.blocked_content is True
                    ), f"{operation}: native mock stream rejected structurally"
                    caught = True
                assert exhausted and consumed
                assert caught == denied
                assert delivered == ([] if denied else consumed)
                assert daemon.calls == ["synthetic output"]
            results[f"native_{operation}_stream_gate"] = True
        assert not network_attempts
        results["live_network_attempts_absent"] = True
        return results
    finally:
        network_guard.close()
        logging.disable(saved_logging_disable)
        litellm.callbacks = saved_callbacks
        litellm.cache = saved_cache


def main() -> None:
    print(json.dumps(asyncio.run(run_probe()), sort_keys=True))


if __name__ == "__main__":
    main()
