"""Unified violation logging — one function for all scanner types.

Replaces 10 separate ``_log_*_violation()`` functions with a single
``log_violation()`` that accepts a ``ScanResult`` and lightweight
``ScanContext``.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, replace
from typing import Any, Dict, List, Optional, Union

from ai_guardian.scanners.scan_result import ScanResult
from ai_guardian.violations.decision import (
    PolicyDecision,
    action_taken_from_policy_decision,
    normalize_action_taken,
)

logger = logging.getLogger(__name__)


@dataclass
class ScanContext:
    """Lightweight context for violation logging.

    Unlike ``PostScanContext`` (which carries ask-mode callbacks and
    daemon state), this dataclass holds only the metadata written to
    ``violations.jsonl``.
    """

    ide_type: str = "unknown"
    hook_event: str = ""
    project_path: str = ""
    session_id: Optional[str] = None
    tool_use_id: Optional[str] = None
    tool_name: Optional[str] = None
    run_id: Optional[str] = None
    run_sequence: Optional[int] = None
    correlation_id: Optional[str] = None
    agent: Optional[str] = None
    repository: Optional[str] = None
    policy_version: Optional[str] = None
    latency_ms: Optional[float] = None
    # Private, in-memory source data used to build safe deferred-resolution
    # metadata.  These fields are deliberately excluded from ``to_dict``.
    allowlist_content: Optional[str] = None
    allowlist_file_path: Optional[str] = None
    allowlist_sensitive_values: Optional[List[str]] = None
    allowlist_context: Optional[Dict[str, Any]] = None
    # Raw command is invocation-only and is never included in serialized context.
    origin_command: Optional[str] = None
    source_url: Optional[str] = None
    source_context: Optional[str] = None

    @classmethod
    def from_hook_dicts(
        cls,
        context: Optional[Dict[str, Any]] = None,
        hook_context: Optional[Dict[str, Any]] = None,
    ) -> "ScanContext":
        """Build a ScanContext from the standard context/hook_context dict pair."""
        from ai_guardian.config.utils import get_project_dir

        ctx = context or {}
        hctx = hook_context or {}
        return cls(
            ide_type=ctx.get("ide_type", "unknown"),
            hook_event=ctx.get("hook_event", "unknown"),
            project_path=get_project_dir(),
            session_id=hctx.get("session_id"),
            tool_use_id=hctx.get("tool_use_id"),
            tool_name=hctx.get("tool_name"),
            run_id=ctx.get("run_id", hctx.get("run_id")),
            run_sequence=ctx.get("run_sequence", hctx.get("run_sequence")),
            correlation_id=ctx.get(
                "correlation_id",
                hctx.get("correlation_id", hctx.get("run_id")),
            ),
            agent=ctx.get("agent", ctx.get("agent_type", ctx.get("ide_type"))),
            repository=ctx.get(
                "repository", ctx.get("project_path") or get_project_dir()
            ),
            policy_version=ctx.get("policy_version", hctx.get("policy_version")),
            latency_ms=ctx.get("latency_ms", hctx.get("latency_ms")),
            source_url=ctx.get("source_url", hctx.get("source_url")),
            source_context=ctx.get("source_context", hctx.get("source_context")),
            allowlist_content=ctx.get(
                "_allowlist_content", hctx.get("_allowlist_content")
            ),
            allowlist_file_path=ctx.get(
                "_allowlist_file_path", hctx.get("_allowlist_file_path")
            ),
            allowlist_sensitive_values=ctx.get(
                "_allowlist_sensitive_values",
                hctx.get("_allowlist_sensitive_values"),
            ),
            allowlist_context=ctx.get(
                "_allowlist_context", hctx.get("_allowlist_context")
            ),
        )

    def to_dict(self) -> Dict[str, Any]:
        ctx: Dict[str, Any] = {
            "ide_type": self.ide_type,
            "hook_event": self.hook_event,
            "project_path": self.project_path,
        }
        if self.tool_use_id:
            ctx["tool_use_id"] = self.tool_use_id
        if self.session_id:
            ctx["session_id"] = self.session_id
        if self.tool_name:
            ctx["tool_name"] = self.tool_name
        if self.run_id:
            ctx["run_id"] = self.run_id
        if self.run_sequence is not None:
            ctx["run_sequence"] = self.run_sequence
        if self.correlation_id:
            ctx["correlation_id"] = self.correlation_id
        if self.agent:
            ctx["agent"] = self.agent
        if self.repository:
            ctx["repository"] = self.repository
        if self.policy_version:
            ctx["policy_version"] = self.policy_version
        if self.latency_ms is not None:
            ctx["latency_ms"] = self.latency_ms
        return ctx


def log_violation(
    result: ScanResult,
    context: ScanContext,
    *,
    violation_logger: Optional[Any] = None,
    blocked_overrides: Optional[Dict[str, Any]] = None,
    context_overrides: Optional[Dict[str, Any]] = None,
    suggestion: Optional[Dict[str, Any]] = None,
    source: str = "",
    allowlist_context: Optional[Dict[str, Any]] = None,
    policy_decision: Optional[Union[PolicyDecision, Dict[str, Any]]] = None,
    action_taken: Optional[str] = None,
    redaction_status: Optional[str] = None,
    allow_reason: Optional[str] = None,
) -> None:
    """Log a single violation to ``violations.jsonl``.

    Args:
        result: The scan result to log.
        context: Lightweight context (IDE type, hook event, project path, etc.).
        violation_logger: Optional ``ViolationLogger`` instance.
            Created internally when *None*.
        blocked_overrides: Extra keys merged into the ``blocked`` dict.
        context_overrides: Extra keys merged into the ``context`` dict.
        suggestion: Optional suggestion dict for resolving the violation.
        source: Source label (e.g. ``"prompt"``, ``"file"``, ``"transcript"``).
        allowlist_context: Pre-built safe source metadata, if available.
        policy_decision: Optional pre-built safe decision metadata.  When it is
            omitted, the record is derived from ``result`` and ``context``.
        action_taken: Effective outcome after policy overrides and replacement.
        redaction_status: Whether sensitive content was redacted.
        allow_reason: Fixed-vocabulary reason for an allowed finding.
    """
    if violation_logger is None:
        from ai_guardian.violations.logger import ViolationLogger

        violation_logger = ViolationLogger()

    sensitive_type = getattr(result.violation_type, "value", result.violation_type)
    try:
        decision_context = context.to_dict()
        if context_overrides:
            decision_context.update(context_overrides)
        canonical_decision = policy_decision or PolicyDecision.from_scan_result(
            result,
            decision_context,
            source=source,
        )
        effective_action = normalize_action_taken(action_taken)
        if effective_action == "unknown":
            effective_action = normalize_action_taken(
                decision_context.get("action_taken")
                or getattr(context, "action_taken", None)
                or getattr(context, "action", None)
            )
        if effective_action == "unknown":
            effective_action = action_taken_from_policy_decision(canonical_decision)
        if effective_action == "unknown" and result.should_block:
            effective_action = "block"

        if (
            sensitive_type == "secret_detected"
            or sensitive_type == "image_secret_detected"
            or sensitive_type == "pii_detected"
        ):
            overrides = blocked_overrides or {}
            from ai_guardian.violations.command_context import (
                normalize_sensitive_source_context,
            )

            safe_source_context = normalize_sensitive_source_context(
                context.source_context or source
            )
            if safe_source_context is None:
                safe_source_context = normalize_sensitive_source_context(
                    context.hook_event
                )
            source_url_kwargs: Dict[str, Any] = (
                {"source_url": context.source_url}
                if context.source_url is not None
                else {}
            )
            violation_logger.log_sensitive_finding(
                violation_type=sensitive_type,
                severity=result.severity,
                violation_id=result.id,
                file_path=result.file_path or overrides.get("file_path"),
                line_number=(
                    result.line_number
                    if result.line_number is not None
                    else overrides.get("line_number")
                ),
                end_line=(
                    result.end_line
                    if result.end_line is not None
                    else overrides.get("end_line")
                ),
                start_column=(
                    result.start_column
                    if result.start_column is not None
                    else overrides.get("start_column")
                ),
                end_column=(
                    result.end_column
                    if result.end_column is not None
                    else overrides.get("end_column")
                ),
                source_context=safe_source_context,
                action_taken=effective_action,
                redaction_status=(
                    redaction_status if redaction_status is not None else "not_redacted"
                ),
                allow_reason=allow_reason,
                **source_url_kwargs,
            )
            return

        private_candidate = result.violation_type in {
            "suspected_password",
            "command_credential_detected",
            "http_request_credential_detected",
        }
        blocked = result.to_blocked_dict(source=source)
        if context.source_url and not private_candidate:
            blocked["source_url"] = context.source_url
        if context.source_context and not private_candidate:
            blocked["source_context"] = context.source_context
        if blocked_overrides and not private_candidate:
            blocked.update(blocked_overrides)

        ctx = context.to_dict()
        if context_overrides and not private_candidate:
            ctx.update(context_overrides)

        if private_candidate:
            # No source snippets, candidate hashes, commands or arbitrary extra
            # payloads in this type's audit/retrieval/support paths.
            ctx.pop("tool_name", None)
            if isinstance(canonical_decision, PolicyDecision):
                canonical_decision = replace(canonical_decision, source="scanner")
            else:
                canonical_decision = dict(canonical_decision)
                canonical_decision["source"] = "scanner"
            source = "scanner"

        metadata = (
            None
            if private_candidate
            else allowlist_context or context.allowlist_context
        )
        if (
            not private_candidate
            and metadata is None
            and context.allowlist_content is not None
        ):
            from ai_guardian.violations.allowlist_context import (
                build_allowlist_context,
            )

            metadata = build_allowlist_context(
                context.allowlist_content,
                context.allowlist_file_path or result.file_path,
                result.line_number,
                rule_id=(
                    result.rule_id
                    or blocked.get("rule_id")
                    or blocked.get("secret_type")
                    or result.violation_type
                ),
                project_path=context.project_path,
                sensitive_values=(
                    context.allowlist_sensitive_values
                    or ([result.matched_text] if result.matched_text else None)
                ),
            )

        log_kwargs: Dict[str, Any] = {
            "violation_type": result.violation_type,
            "blocked": blocked,
            "context": ctx,
            "suggestion": (
                {}
                if private_candidate or result.extra.get("is_immutable") is True
                else suggestion or {}
            ),
            "severity": result.severity,
            "violation_id": result.id,
        }
        if not private_candidate and context.origin_command:
            log_kwargs["origin_command"] = context.origin_command
        if metadata:
            log_kwargs["allowlist_context"] = metadata
        log_kwargs["policy_decision"] = canonical_decision
        log_kwargs["action_taken"] = effective_action
        log_kwargs["redaction_status"] = (
            redaction_status if redaction_status is not None else "not_applicable"
        )
        log_kwargs["allow_reason"] = allow_reason
        violation_logger.log_violation(**log_kwargs)
    except Exception as e:
        if (
            sensitive_type == "secret_detected"
            or sensitive_type == "image_secret_detected"
            or sensitive_type == "pii_detected"
        ):
            logger.critical("Failed to persist sensitive finding; details withheld")
        elif result.violation_type in {
            "suspected_password",
            "command_credential_detected",
            "http_request_credential_detected",
        }:
            logger.critical(
                "Failed to persist suspected-password violation; details withheld"
                if result.violation_type == "suspected_password"
                else (
                    "Failed to persist command-credential violation; details withheld"
                    if result.violation_type == "command_credential_detected"
                    else "Failed to persist HTTP request credential finding; details withheld"
                )
            )
        else:
            logger.error("Failed to log %s violation: %s", result.violation_type, e)


def log_violations(
    results: List[ScanResult],
    context: ScanContext,
    *,
    violation_logger: Optional[Any] = None,
    source: str = "",
) -> None:
    """Log multiple violations (convenience wrapper around ``log_violation``)."""
    if violation_logger is None:
        from ai_guardian.violations.logger import ViolationLogger

        violation_logger = ViolationLogger()

    for result in results:
        if result.detected:
            log_violation(
                result,
                context,
                violation_logger=violation_logger,
                source=source,
            )
