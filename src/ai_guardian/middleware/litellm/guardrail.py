"""Native, operator-owned hooks for the qualified LiteLLM release."""

from __future__ import annotations

import asyncio
import logging
import os
import secrets
from collections.abc import AsyncIterator
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from ai_guardian.middleware.client import DaemonClient, MiddlewareError
from ai_guardian.middleware.envelopes import (
    as_mapping,
    request_envelope,
    response_envelope,
)
from ai_guardian.middleware.stream import gate_stream

from . import SUPPORTED_CALL_TYPES, SUPPORTED_LITELLM_VERSIONS, capabilities

try:
    if version("litellm") not in SUPPORTED_LITELLM_VERSIONS:
        raise RuntimeError("ai_guardian_litellm_version_unavailable")
except PackageNotFoundError:
    raise RuntimeError("ai_guardian_litellm_version_unavailable") from None

try:
    from litellm.integrations.custom_guardrail import CustomGuardrail
    from litellm.exceptions import GuardrailRaisedException
except ImportError:
    raise RuntimeError("ai_guardian_litellm_version_unavailable") from None

logger = logging.getLogger(__name__)
_CALL_TYPES = frozenset(SUPPORTED_CALL_TYPES)


class AIGuardianGuardrail(CustomGuardrail):  # type: ignore[misc]
    """Enforce configured input/output phases independently of caller metadata."""

    def __init__(
        self,
        guardrail_name: str = "ai-guardian",
        event_hook: Any = None,
        default_on: bool = True,
        *,
        client: DaemonClient | None = None,
        **kwargs: Any,
    ) -> None:
        # Host configuration owns registration. A request's guardrails list is not policy.
        if default_on is not True:
            raise RuntimeError("ai_guardian_operator_registration_required")
        hooks = ["pre_call", "post_call"] if event_hook is None else event_hook
        modes = hooks if isinstance(hooks, list) else [hooks]
        if not modes or any(
            getattr(mode, "value", mode) not in ("pre_call", "post_call")
            for mode in modes
        ):
            raise RuntimeError("ai_guardian_unsupported_hook_mode")
        kwargs.pop("use_native_lifecycle_hooks", None)
        super().__init__(
            guardrail_name=guardrail_name,
            event_hook=hooks,
            default_on=True,
            use_native_lifecycle_hooks=True,
            **kwargs,
        )
        self._enabled_modes = tuple(getattr(mode, "value", mode) for mode in modes)
        self.client = client if client is not None else DaemonClient.from_environment()
        try:
            self.replay_limit = int(
                os.environ.get(
                    "AI_GUARDIAN_LITELLM_MAX_REPLAY_BYTES",
                    str(4 * self.client.max_payload),
                )
            )
            if self.replay_limit <= 0:
                raise ValueError
        except ValueError:
            raise RuntimeError("ai_guardian_configuration_error") from None

    def capability_report(self) -> dict[str, Any]:
        """Configured hooks are not evidence that a host registered this instance."""
        report = capabilities()
        report["enabled_modes"] = list(self._enabled_modes)
        if "post_call" not in self._enabled_modes:
            report["streaming"] = "disabled"
        report["failure_mode"] = (
            "fail_closed" if self.client.fail_closed else "fail_open"
        )
        report["content_limit"] = self.client.max_payload
        report["replay_limit"] = self.replay_limit
        return report

    def _raise(self, code: str, *, blocked: bool) -> None:
        raise GuardrailRaisedException(
            guardrail_name=self.guardrail_name,
            message=code,
            should_wrap_with_default_message=False,
            status_code=400 if blocked else 503,
            blocked_content=blocked,
        ) from None

    async def _inspect(self, content: str) -> None:
        correlation = secrets.token_hex(8)
        try:
            verdict = await asyncio.to_thread(self.client.check, content)
        except MiddlewareError as exc:
            logger.warning("ai_guardian_scan_error correlation=%s", correlation)
            if exc.structural or self.client.fail_closed:
                self._raise("ai_guardian_scan_error", blocked=False)
            logger.warning("ai_guardian_fail_open correlation=%s", correlation)
            return
        except Exception:
            # Do not include daemon exceptions: they can contain application payloads.
            logger.warning("ai_guardian_scan_error correlation=%s", correlation)
            if self.client.fail_closed:
                self._raise("ai_guardian_scan_error", blocked=False)
            logger.warning("ai_guardian_fail_open correlation=%s", correlation)
            return
        if verdict.blocks() or verdict.requires_redaction():
            logger.info("ai_guardian_blocked correlation=%s", correlation)
            self._raise("ai_guardian_blocked", blocked=True)
        if verdict.paused:
            logger.info("ai_guardian_paused correlation=%s", correlation)
        else:
            logger.info("ai_guardian_allowed correlation=%s", correlation)

    def _call_type(self, call_type: Any) -> str:
        value = getattr(call_type, "value", call_type)
        if not isinstance(value, str) or value not in _CALL_TYPES:
            self._raise("ai_guardian_unsupported_operation", blocked=False)
        return str(value)

    async def _request(self, data: dict[str, Any], call_type: Any) -> None:
        operation = self._call_type(call_type)
        if (
            "post_call" in self._enabled_modes
            and data.get("stream")
            and operation
            not in (
                "completion",
                "acompletion",
                "text_completion",
                "atext_completion",
            )
        ):
            self._raise("ai_guardian_unsupported_stream", blocked=False)
        try:
            content = request_envelope(data, operation, self.client.max_payload)
        except Exception:
            self._raise("ai_guardian_unsupported_content", blocked=False)
            return
        await self._inspect(content)

    async def _response(self, response: Any, call_type: Any = None) -> None:
        try:
            record = as_mapping(response)
            if call_type is None:
                if "choices" in record:
                    call_type = "acompletion"
                elif "output" in record:
                    call_type = "aresponses"
                elif "content" in record:
                    call_type = "anthropic_messages"
                elif "data" in record:
                    call_type = "aembedding"
            operation = self._call_type(call_type)
            content = response_envelope(record, operation, self.client.max_payload)
        except GuardrailRaisedException:
            raise
        except Exception:
            self._raise("ai_guardian_unsupported_content", blocked=False)
            return
        await self._inspect(content)

    async def async_pre_call_hook(
        self, user_api_key_dict: Any, cache: Any, data: dict[str, Any], call_type: Any
    ) -> dict[str, Any]:
        if "pre_call" in self._enabled_modes:
            await self._request(data, call_type)
        return data

    async def async_pre_call_deployment_hook(
        self, kwargs: dict[str, Any], call_type: Any
    ) -> dict[str, Any]:
        # Deliberately do not call the stock hook: its selection and proxy marker
        # deduplication skip retries/fallback attempts that must be checked again.
        if "pre_call" in self._enabled_modes:
            await self._request(kwargs, call_type)
        return kwargs

    async def async_post_call_success_hook(
        self, data: dict[str, Any], user_api_key_dict: Any, response: Any
    ) -> Any:
        if "post_call" in self._enabled_modes:
            await self._response(response)
        return response

    async def async_post_call_success_deployment_hook(
        self, request_data: dict[str, Any], response: Any, call_type: Any
    ) -> Any:
        if "post_call" in self._enabled_modes and not request_data.get("stream"):
            await self._response(response, call_type)
        return response

    async def _stream(self, response: AsyncIterator[Any]) -> AsyncIterator[Any]:
        if "post_call" not in self._enabled_modes:
            async for chunk in response:
                yield chunk
            return
        try:
            async for chunk in gate_stream(
                response,
                self._inspect,
                content_limit=self.client.max_payload,
                replay_limit=self.replay_limit,
            ):
                yield chunk
        except GuardrailRaisedException:
            raise
        except Exception:
            # An incomplete/unknown upstream must never release its buffered prefix.
            self._raise("ai_guardian_unsupported_stream", blocked=False)

    async def async_post_call_streaming_iterator_hook(
        self, user_api_key_dict: Any, response: AsyncIterator[Any], request_data: Any
    ) -> AsyncIterator[Any]:
        async for chunk in self._stream(response):
            yield chunk


async def guarded_acompletion(**kwargs: Any) -> Any:
    """Explicit SDK opt-in, with no internal retries or fallback provider attempts.

    The wrapper owns both sides of the call, so SDK callback exception swallowing
    cannot release an unchecked response. Raw SDK calls are not protected by it.
    """
    import litellm

    guardrail = AIGuardianGuardrail()
    if (
        any(
            key in kwargs
            for key in (
                "fallbacks",
                "context_window_fallback_dict",
                "context_window_fallbacks",
                "content_policy_fallbacks",
                "model_list",
                "retry_policy",
            )
        )
        or kwargs.get("num_retries", 0) != 0
    ):
        guardrail._raise("ai_guardian_unsupported_operation", blocked=False)
    if any(
        getattr(litellm, key, None)
        for key in ("fallbacks", "retry_policy", "num_retries")
    ):
        guardrail._raise("ai_guardian_unsupported_operation", blocked=False)
    kwargs["num_retries"] = 0
    await guardrail._request(kwargs, "acompletion")
    response = await litellm.acompletion(**kwargs)
    if kwargs.get("stream"):
        return guardrail._stream(response)
    await guardrail._response(response)
    return response
