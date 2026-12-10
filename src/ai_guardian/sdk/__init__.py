"""
AI Guardian SDK — programmatic security checking for Python agent programs.

Provides opt-in protection for programs where IDE hooks don't apply
(LangChain, custom scripts, direct LLM API calls, etc.).

This SDK is additive — it cannot bypass or weaken existing hook-based
enforcement. Hooks enforce only in supported integrations where installed and
active; integrations without hook support remain advisory.

Usage:
    from ai_guardian.sdk import monitor

    # Direct mode (default) — in-process, no daemon
    with monitor() as session:
        session.check_content(text)
        session.check_file("/path/to/file")
        session.check_command("curl http://example.com")

    # REST mode — delegates to daemon, auto-starts if needed
    with monitor(mode="rest") as session:
        session.check_content(text)

    # Config overlay — deep-merge on top of global + project config
    from ai_guardian import configure
    configure(overlay={"secret_scanning": {"enabled": True}})
    with monitor() as session:
        session.check_content(text)

    # Or via environment variables (CI/CD):
    #   AI_GUARDIAN_CONFIG_OVERLAY=/path/to/overlay.json
    #   AI_GUARDIAN_CONFIG_INLINE='{"preferred_ui":"headless"}'
"""

import logging
import base64
import warnings
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Any, Dict, List, Optional

from ai_guardian.sdk.run_context import RunContext  # noqa: F401
from ai_guardian.scanners.image_scanner import (
    ImageProcessingError,
    MAX_IMAGE_BYTES,
)

logger = logging.getLogger(__name__)


@dataclass
class CheckResult:
    """Result of a security check."""

    blocked: bool = False
    detected: bool = False
    violation_type: Optional[str] = None
    violation_id: Optional[str] = None
    message: Optional[str] = None
    details: Optional[Dict[str, Any]] = None


class SecurityViolation(Exception):
    """Raised when a blocked finding is detected."""

    def __init__(
        self,
        result: CheckResult,
        sanitized_text=None,
        response=None,
        sanitized_parsed=None,
    ):
        self.result = result
        self.sanitized_text = sanitized_text
        self.response = response
        self.sanitized_parsed = sanitized_parsed
        msg = result.message or "Security violation detected"
        if result.violation_id:
            msg += f" (Violation ID: {result.violation_id})"
        super().__init__(msg)


class _SecurityWarning(UserWarning):
    """Warning category for detected-but-not-blocked findings."""

    pass


class GuardSession:
    """Base session with shared action-handling logic."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        target_dir: Optional[str] = None,
    ):
        self._config = config
        self._target_dir = target_dir
        self._results: List[CheckResult] = []
        self._secret_redaction_enabled: bool = False

    @property
    def results(self) -> List[CheckResult]:
        """All results collected during this session."""
        return list(self._results)

    @property
    def secret_redaction_enabled(self) -> bool:
        """Whether to redact secrets in live content (not traces).

        SDK defaults to ``False`` — content flows unchanged between agent
        turns.  Set to ``True`` via config to sanitize content same as hooks.
        Trace sanitization is independent of this flag.
        """
        return self._secret_redaction_enabled

    def check_content(
        self,
        text: str,
        *,
        filename: str = "input",
        source_command: Optional[str] = None,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        """Check text for secrets, prompt injection, context poisoning."""
        raise NotImplementedError

    def check_file(
        self,
        file_path: str,
        content: Optional[str] = None,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        """Check file path access and optionally scan file content."""
        raise NotImplementedError

    def check_image(
        self,
        image_data: bytes,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        """Check image OCR content through the configured security scanners."""
        raise NotImplementedError

    def check_command(
        self,
        command: str,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        """Check a bash command for threats."""
        raise NotImplementedError

    def sanitize(
        self,
        text: str,
        *,
        context: Optional[RunContext] = None,
    ) -> Dict[str, Any]:
        """Sanitize text, redacting secrets and PII."""
        raise NotImplementedError

    def sanitize_image(
        self,
        image_data: bytes,
        *,
        redact_strategy: str = "blackout",
        context: Optional[RunContext] = None,
    ) -> Dict[str, Any]:
        """Sanitize sensitive OCR regions in an image."""
        raise NotImplementedError

    def sanitize_batch(self, texts: List[str]) -> List[str]:
        """Batch-sanitize texts, reusing compiled patterns across all entries.

        Returns sanitized strings in the same order as *texts*.
        Default implementation loops over :meth:`sanitize`; subclasses
        override to amortize pattern compilation.
        """
        results: List[str] = []
        for text in texts:
            if not text:
                results.append(text)
                continue
            try:
                result = self.sanitize(text)
                results.append(result.get("sanitized_text", text))
            except Exception:
                results.append(text)
        return results

    def get_violations(
        self,
        *,
        tool_use_id: Optional[str] = None,
        session_id: Optional[str] = None,
        violation_type: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        """Query hook-triggered violations with sanitized output.

        Returns violation records with secrets/PII redacted so results
        are safe to store in external databases.

        Args:
            tool_use_id: Filter by tool_use_id from hook context
            session_id: Filter by session_id from hook context
            violation_type: Filter by violation type. The legacy sensitive types
                ``secret_detected``, ``image_secret_detected``, and
                ``pii_detected`` match consolidated ``sensitive_finding`` records;
                that privacy-safe category does not retain the original subtype.
            limit: Maximum number of violations to return

        Returns:
            List of sanitized violation dicts with: violation_type, message,
            tool_name, tool_use_id, session_id, timestamp, severity
        """
        raise NotImplementedError

    def _handle_result(self, result: CheckResult) -> CheckResult:
        """Apply action policy to a result."""
        self._results.append(result)
        if result.blocked:
            raise SecurityViolation(result)
        if result.detected or (
            result.message
            and "suspected_password" in (result.violation_type or "").split(",")
        ):
            warnings.warn(
                result.message or "Security issue detected",
                _SecurityWarning,
                stacklevel=3,
            )
        return result

    @staticmethod
    def _sanitize_violation(v: Dict, sanitize_fn) -> Dict[str, Any]:
        """Extract and sanitize a single violation record."""
        from ai_guardian.constants import normalize_violation_severity
        from ai_guardian.violations.decision import (
            safe_policy_decision,
            safe_violation_outcome,
        )
        from ai_guardian.violations.command_context import (
            sanitize_source_url,
            sensitive_source_context_label,
        )

        blocked = v.get("blocked", {})
        if not isinstance(blocked, dict):
            blocked = {}
        ctx = v.get("context", {})
        if not isinstance(ctx, dict):
            ctx = {}

        violation_type = v.get("violation_type", "")
        legacy_sensitive_type = violation_type in {
            "secret_detected",
            "image_secret_detected",
            "pii_detected",
        }
        is_sensitive = violation_type in {
            "sensitive_finding",
            "secret_detected",
            "image_secret_detected",
            "pii_detected",
        }
        if is_sensitive:
            violation_type = "sensitive_finding"
        raw_message = (
            ""
            if is_sensitive
            else (
                v.get("message")
                or blocked.get("reason")
                or blocked.get("message")
                or ""
            )
        )
        if raw_message:
            result = sanitize_fn(raw_message)
            safe_message = result.get("sanitized_text", raw_message)
        else:
            safe_message = ""

        safe_violation = {
            "violation_type": violation_type,
            "message": safe_message,
            "tool_name": (
                ""
                if is_sensitive
                else (ctx.get("tool_name", "") or blocked.get("tool", ""))
            ),
            "tool_use_id": "" if is_sensitive else ctx.get("tool_use_id", ""),
            "session_id": "" if is_sensitive else ctx.get("session_id", ""),
            "timestamp": v.get("timestamp", ""),
            "severity": normalize_violation_severity(v.get("severity")),
            "policy_decision": (
                None if is_sensitive else safe_policy_decision(v.get("policy_decision"))
            ),
        }
        if is_sensitive:
            file_path = blocked.get("file_path")
            if legacy_sensitive_type:
                from ai_guardian.violations.command_context import (
                    sanitize_sensitive_file_path,
                )

                file_path = sanitize_sensitive_file_path(file_path)
            if (
                isinstance(file_path, str)
                and 0 < len(file_path) <= 4096
                and file_path.isprintable()
            ):
                safe_violation["file_path"] = file_path

        if "action_taken" in v or "redaction_status" in v:
            safe_violation.update(
                safe_violation_outcome(v.get("action_taken"), v.get("redaction_status"))
            )

        source_url = sanitize_source_url(blocked.get("source_url"))
        if source_url:
            safe_violation["source_url"] = source_url
        source_label = sensitive_source_context_label(blocked.get("source_context"))
        if is_sensitive or source_url or source_label == "Tool output":
            if source_label:
                safe_violation["source_context"] = source_label
            for key in ("line_number", "end_line", "start_column", "end_column"):
                coordinate = blocked.get(key)
                minimum = 0 if "column" in key else 1
                if type(coordinate) is int and minimum <= coordinate <= 2**31 - 1:
                    safe_violation[key] = coordinate
        return safe_violation

    @staticmethod
    def _merge_results(results: List[CheckResult]) -> CheckResult:
        """Merge multiple check results into one."""
        if not results:
            return CheckResult()
        blocked = any(r.blocked for r in results)
        detected = any(r.detected for r in results)
        messages = [r.message for r in results if r.message]
        types = [r.violation_type for r in results if r.violation_type]
        ids = [r.violation_id for r in results if r.violation_id]
        merged_details = (
            {
                "individual_results": [
                    {
                        "violation_type": r.violation_type,
                        "violation_id": r.violation_id,
                        "message": r.message,
                    }
                    for r in results
                    if r.detected
                ]
            }
            if len(results) > 1 and detected
            else (results[0].details if results else None)
        )
        return CheckResult(
            blocked=blocked,
            detected=detected,
            violation_type=(
                types[0] if len(types) == 1 else (",".join(types) if types else None)
            ),
            violation_id=ids[0] if len(ids) == 1 else None,
            message="; ".join(messages) if messages else None,
            details=merged_details,
        )


def _coerce_image_bytes(image_data: bytes) -> bytes:
    """Normalize SDK image input without retaining caller-owned buffers."""
    if not isinstance(image_data, (bytes, bytearray, memoryview)):
        raise ImageProcessingError("image data must be bytes")
    image_bytes = bytes(image_data)
    if len(image_bytes) > MAX_IMAGE_BYTES:
        raise ImageProcessingError("image payload exceeds the maximum size")
    return image_bytes


def _encode_image_payload(image_data: bytes) -> str:
    return base64.b64encode(_coerce_image_bytes(image_data)).decode("ascii")


def _decode_image_payload(encoded: Any) -> bytes:
    if not isinstance(encoded, str):
        raise ImageProcessingError("daemon returned an invalid image payload")
    try:
        image_data = base64.b64decode(encoded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError) as exc:
        raise ImageProcessingError("daemon returned an invalid image payload") from exc
    return _coerce_image_bytes(image_data)


def _image_check_result(metadata, image_result, scan_results) -> CheckResult:
    """Build a privacy-safe CheckResult from OCR scanner results."""
    from ai_guardian.scanners.image_pipeline import safe_image_scan_result

    detected_results = [result for result in scan_results if result.detected]
    safe_results = [safe_image_scan_result(result) for result in detected_results]
    types = [str(result.violation_type) for result in safe_results]
    blocked = any(result.should_block for result in safe_results)
    details = {
        "image": {
            "format": metadata.format.lower(),
            "media_type": metadata.media_type,
            "width": metadata.width,
            "height": metadata.height,
            "frame_count": metadata.frame_count,
            "text_regions": len(image_result.text_regions),
            "ocr_confidence": round(float(image_result.ocr_confidence), 4),
            "skipped": bool(getattr(image_result, "skipped", False)),
        },
        "findings": [
            {
                "violation_type": str(result.violation_type),
                "blocked": bool(result.should_block),
                "severity": str(result.severity),
            }
            for result in safe_results
        ],
    }
    return CheckResult(
        blocked=blocked,
        detected=bool(detected_results),
        violation_type=(types[0] if len(types) == 1 else ",".join(types) or None),
        violation_id=(safe_results[0].id if len(safe_results) == 1 else None),
        message=(
            "Image content security finding detected" if detected_results else None
        ),
        details=details,
    )


class _DirectSession(GuardSession):
    """In-process detection — calls detection functions directly."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        cwd: Optional[str] = None,
        target_dir: Optional[str] = None,
    ):
        super().__init__(config, target_dir=target_dir)
        self._cwd = cwd
        self._ensure_config()
        self._register_project_with_daemon()

    def _ensure_config(self):
        if self._config is None:
            from ai_guardian.config.loaders import (
                _load_config_file,
                _sdk_secret_redaction_enabled,
                _sdk_use_global_config,
            )
            from ai_guardian.config.utils import (
                clear_project_dir_override,
                set_project_dir_override,
                _clear_project_config_cache,
            )

            if self._cwd:
                set_project_dir_override(self._cwd)
                _clear_project_config_cache()

            try:
                if _sdk_use_global_config():
                    cfg, _ = _load_config_file()
                    self._config = cfg or {}
                else:
                    self._config = {}
                self._secret_redaction_enabled = _sdk_secret_redaction_enabled(
                    self._config
                )
            finally:
                if self._cwd:
                    clear_project_dir_override()
                    _clear_project_config_cache()
        else:
            from ai_guardian.config.loaders import _sdk_secret_redaction_enabled

            self._secret_redaction_enabled = _sdk_secret_redaction_enabled(self._config)

        if self._target_dir:
            from ai_guardian.config.target_config import merge_target_allowlists

            self._config = merge_target_allowlists(self._config, self._target_dir)

    def _register_project_with_daemon(self):
        """Register project CWD with daemon for project-scoped scanning."""
        import os as _os

        cwd = self._cwd or _os.getcwd()
        try:
            import json as _json

            from ai_guardian.daemon import get_pid_path

            pid_path = get_pid_path()
            if not pid_path.exists():
                return
            pid_info = _json.loads(pid_path.read_text())
            rest_port = pid_info.get("rest_port")
            if not rest_port:
                return

            from ai_guardian.daemon.rest_transport import local_daemon_request

            with local_daemon_request(
                "/api/register-project",
                data={"project_dir": cwd},
                timeout=2,
                pid_info=pid_info,
            ):
                pass  # intentionally silent — registration only needs acknowledgement
        except Exception:
            logger.debug("Failed to register project with daemon")

    def _log_scan_results(
        self,
        scan_results,
        *,
        run_id: Optional[str] = None,
        run_sequence: Optional[int] = None,
    ):
        """Log detected violations via unified log_violation (fixes #2019)."""
        detected = [r for r in scan_results if r.detected]
        if not detected:
            return
        try:
            import os

            from ai_guardian.violations.log_violation import (
                ScanContext,
                log_violations,
            )

            ctx = ScanContext(
                ide_type="sdk",
                project_path=self._cwd or os.getcwd(),
                agent="sdk",
                repository=self._cwd or os.getcwd(),
                correlation_id=run_id,
                run_id=run_id,
                run_sequence=run_sequence,
            )
            log_violations(detected, ctx, source="sdk")
        except Exception as e:
            logger.debug("SDK violation logging failed: %s", e)

    def _run_with_context(self, context, fn):
        """Run *fn* with RunContext sequence tracking if context is provided."""
        if context is None:
            return fn(run_id=None, run_sequence=None)
        seq = context.next_sequence()
        try:
            return fn(run_id=context.run_id, run_sequence=seq)
        finally:
            context.end_sequence(seq)

    def check_content(
        self,
        text: str,
        *,
        filename: str = "input",
        source_command: Optional[str] = None,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        def _do(*, run_id, run_sequence):
            from ai_guardian.scanners.pipeline import scan_content

            scan_results = scan_content(
                text,
                config=self._config,
                cwd=self._cwd,
                filename=filename,
                source_type="file_content",
                source_command=source_command,
            )
            self._log_scan_results(
                scan_results, run_id=run_id, run_sequence=run_sequence
            )
            results = [
                CheckResult(
                    blocked=r.should_block,
                    detected=r.detected,
                    violation_type=r.violation_type,
                    violation_id=r.id,
                    message=r.error_message,
                )
                for r in scan_results
            ]
            merged = self._merge_results(results)
            return self._handle_result(merged)

        return self._run_with_context(context, _do)

    def check_file(
        self,
        file_path: str,
        content: Optional[str] = None,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        def _do(*, run_id, run_sequence):
            from ai_guardian.scanners.pipeline import scan_file

            scan_results = scan_file(
                file_path,
                content=content,
                config=self._config,
                cwd=self._cwd,
            )
            self._log_scan_results(
                scan_results, run_id=run_id, run_sequence=run_sequence
            )
            results = [
                CheckResult(
                    blocked=r.should_block,
                    detected=r.detected,
                    violation_type=r.violation_type,
                    violation_id=r.id,
                    message=r.error_message,
                )
                for r in scan_results
            ]
            merged = self._merge_results(results)
            return self._handle_result(merged)

        return self._run_with_context(context, _do)

    def check_image(
        self,
        image_data: bytes,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        def _do(*, run_id, run_sequence):
            from ai_guardian.scanners.image_pipeline import (
                safe_image_scan_result,
                scan_image_content,
            )

            metadata, image_result, scan_results = scan_image_content(
                _coerce_image_bytes(image_data),
                config=self._config,
            )
            self._log_scan_results(
                [
                    safe_image_scan_result(result)
                    for result in scan_results
                    if result.detected
                ],
                run_id=run_id,
                run_sequence=run_sequence,
            )
            return self._handle_result(
                _image_check_result(metadata, image_result, scan_results)
            )

        return self._run_with_context(context, _do)

    def check_command(
        self,
        command: str,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        def _do(*, run_id, run_sequence):
            from ai_guardian.scanners.pipeline import scan_command

            scan_results = scan_command(command, config=self._config)
            self._log_scan_results(
                scan_results, run_id=run_id, run_sequence=run_sequence
            )
            results = [
                CheckResult(
                    blocked=r.should_block,
                    detected=r.detected,
                    violation_type=r.violation_type,
                    violation_id=r.id,
                    message=r.error_message,
                )
                for r in scan_results
            ]
            merged = self._merge_results(results)
            return self._handle_result(merged)

        return self._run_with_context(context, _do)

    def sanitize(
        self,
        text: str,
        *,
        context: Optional[RunContext] = None,
    ) -> Dict[str, Any]:
        from ai_guardian.scanners.sanitizer import sanitize_text

        config = self._config or {}
        pi_config = config.get("prompt_injection")
        if context is not None:
            seq = context.next_sequence()
            try:
                return sanitize_text(
                    text,
                    pi_config=pi_config,
                    password_config=config.get("password_likelihood")
                    or {"enabled": False},
                )
            finally:
                context.end_sequence(seq)
        return sanitize_text(
            text,
            pi_config=pi_config,
            password_config=config.get("password_likelihood") or {"enabled": False},
        )

    def sanitize_image(
        self,
        image_data: bytes,
        *,
        redact_strategy: str = "blackout",
        context: Optional[RunContext] = None,
    ) -> Dict[str, Any]:
        def _do(*, run_id, run_sequence):
            del run_id, run_sequence
            from ai_guardian.scanners.image_pipeline import sanitize_image_content

            return sanitize_image_content(
                _coerce_image_bytes(image_data),
                config=self._config,
                redact_strategy=redact_strategy,
            )

        return self._run_with_context(context, _do)

    def sanitize_batch(self, texts: List[str]) -> List[str]:
        from ai_guardian.scanners.sanitizer import sanitize_text_batch

        config = self._config or {}
        return sanitize_text_batch(
            texts,
            pi_config=config.get("prompt_injection"),
            password_config=config.get("password_likelihood") or {"enabled": False},
        )

    def get_violations(
        self,
        *,
        tool_use_id: Optional[str] = None,
        session_id: Optional[str] = None,
        violation_type: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        from functools import partial

        from ai_guardian.scanners.sanitizer import sanitize_text
        from ai_guardian.violations.logger import ViolationLogger

        limit = max(1, min(limit, 1000))
        config = self._config or {}
        vl = ViolationLogger(config=config.get("violation_logging") or {})
        raw = vl.get_recent_violations(
            limit=limit,
            violation_type=violation_type,
            tool_use_id=tool_use_id,
            session_id=session_id,
        )
        pi_config = config.get("prompt_injection")
        sanitize_fn = partial(sanitize_text, pi_config=pi_config)
        return [self._sanitize_violation(v, sanitize_fn) for v in raw]


class _RestSession(GuardSession):
    """Daemon-delegated detection via socket protocol."""

    def __init__(
        self,
        config: Optional[Dict[str, Any]] = None,
        cwd: Optional[str] = None,
        target_dir: Optional[str] = None,
    ):
        super().__init__(config, target_dir=target_dir)
        self._cwd = cwd
        if target_dir:
            logger.warning(
                "target_dir=%s not yet supported in REST mode — "
                "allowlists will not be merged",
                target_dir,
            )
        self._resolve_redaction_flag()
        self._ensure_daemon()

    def _resolve_redaction_flag(self):
        from ai_guardian.config.loaders import _sdk_secret_redaction_enabled

        self._secret_redaction_enabled = _sdk_secret_redaction_enabled(self._config)

    def _ensure_daemon(self):
        from ai_guardian.daemon.client import (
            is_daemon_running,
            start_daemon_background,
        )

        if not is_daemon_running():
            started = start_daemon_background()
            if not started:
                raise RuntimeError("Failed to start ai-guardian daemon")
            if not is_daemon_running():
                raise RuntimeError("Daemon started but not responding")

    @staticmethod
    def _add_run_context(data: Dict[str, Any], context) -> None:
        if context is not None:
            data["run_id"] = context.run_id
            data["run_sequence"] = context.next_sequence()

    def check_content(
        self,
        text: str,
        *,
        filename: str = "input",
        source_command: Optional[str] = None,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        data: Dict[str, Any] = {"text": text, "filename": filename}
        self._add_run_context(data, context)
        try:
            return self._send_check("content", data)
        finally:
            if context is not None and "run_sequence" in data:
                context.end_sequence(data["run_sequence"])

    def check_file(
        self,
        file_path: str,
        content: Optional[str] = None,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        data: Dict[str, Any] = {"file_path": file_path}
        if content is not None:
            data["content"] = content
        self._add_run_context(data, context)
        try:
            return self._send_check("file", data)
        finally:
            if context is not None and "run_sequence" in data:
                context.end_sequence(data["run_sequence"])

    def check_image(
        self,
        image_data: bytes,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        data: Dict[str, Any] = {"image_base64": _encode_image_payload(image_data)}
        self._add_run_context(data, context)
        try:
            return self._send_image_check(data)
        finally:
            if context is not None and "run_sequence" in data:
                context.end_sequence(data["run_sequence"])

    def check_command(
        self,
        command: str,
        *,
        context: Optional[RunContext] = None,
    ) -> CheckResult:
        data: Dict[str, Any] = {"command": command}
        self._add_run_context(data, context)
        try:
            return self._send_check("command", data)
        finally:
            if context is not None and "run_sequence" in data:
                context.end_sequence(data["run_sequence"])

    def sanitize(
        self,
        text: str,
        *,
        context: Optional[RunContext] = None,
    ) -> Dict[str, Any]:
        from ai_guardian.daemon.client import send_sdk_check

        data: Dict[str, Any] = {"text": text}
        self._add_run_context(data, context)
        try:
            response = send_sdk_check("sanitize", data, timeout=5.0)
            if response is None:
                return {"sanitized_text": text, "redactions": [], "stats": {}}
            return response.get("data", response)
        finally:
            if context is not None and "run_sequence" in data:
                context.end_sequence(data["run_sequence"])

    def sanitize_image(
        self,
        image_data: bytes,
        *,
        redact_strategy: str = "blackout",
        context: Optional[RunContext] = None,
    ) -> Dict[str, Any]:
        from ai_guardian.daemon.client import send_sdk_check

        data: Dict[str, Any] = {
            "image_base64": _encode_image_payload(image_data),
            "redact_strategy": redact_strategy,
        }
        self._add_run_context(data, context)
        try:
            response = send_sdk_check("sanitize_image", data, timeout=30.0)
            if response is None:
                raise ImageProcessingError("image sanitization daemon is unreachable")
            if not isinstance(response, dict):
                raise ImageProcessingError(
                    "image sanitization returned an invalid response"
                )
            if response.get("error"):
                raise ImageProcessingError("image sanitization failed in daemon")
            result = dict(response.get("data", response))
            result["sanitized_image"] = _decode_image_payload(
                result.get("sanitized_image")
            )
            return result
        finally:
            if context is not None and "run_sequence" in data:
                context.end_sequence(data["run_sequence"])

    def get_violations(
        self,
        *,
        tool_use_id: Optional[str] = None,
        session_id: Optional[str] = None,
        violation_type: Optional[str] = None,
        limit: int = 50,
    ) -> List[Dict[str, Any]]:
        from ai_guardian.daemon.client import send_sdk_check

        params: Dict[str, Any] = {"limit": limit}
        if tool_use_id is not None:
            params["tool_use_id"] = tool_use_id
        if session_id is not None:
            params["session_id"] = session_id
        if violation_type is not None:
            params["violation_type"] = violation_type

        response = send_sdk_check("violations", params, timeout=5.0)
        if response is None:
            return []
        if response.get("error") is not None:
            logger.debug("Daemon violations query failed: %s", response["error"])
            return []
        data = response.get("data", response)
        if isinstance(data, list):
            return data
        return data.get("violations", [])

    def _send_check(self, check_type: str, data: Dict[str, Any]) -> CheckResult:
        from ai_guardian.daemon.client import send_sdk_check

        response = send_sdk_check(check_type, data, timeout=5.0)
        if response is None:
            return self._handle_result(
                CheckResult(
                    blocked=False,
                    detected=False,
                    message="Daemon unreachable",
                )
            )
        resp_data = response.get("data", response)
        return self._handle_result(
            CheckResult(
                blocked=resp_data.get("blocked", False),
                detected=resp_data.get("detected", False),
                violation_type=resp_data.get("violation_type"),
                message=resp_data.get("message"),
                details=resp_data.get("details"),
            )
        )

    def _send_image_check(self, data: Dict[str, Any]) -> CheckResult:
        from ai_guardian.daemon.client import send_sdk_check

        response = send_sdk_check("image", data, timeout=30.0)
        if response is None:
            raise ImageProcessingError("image check daemon is unreachable")
        if not isinstance(response, dict):
            raise ImageProcessingError("image check returned an invalid response")
        if response.get("error"):
            raise ImageProcessingError("image check failed in daemon")
        resp_data = response.get("data", response)
        if not isinstance(resp_data, dict):
            raise ImageProcessingError("image check returned an invalid response")
        if not {"blocked", "detected"}.issubset(resp_data):
            raise ImageProcessingError("image check returned an invalid response")
        return self._handle_result(
            CheckResult(
                blocked=bool(resp_data.get("blocked", False)),
                detected=bool(resp_data.get("detected", False)),
                violation_type=resp_data.get("violation_type"),
                violation_id=resp_data.get("violation_id"),
                message=resp_data.get("message"),
                details=resp_data.get("details"),
            )
        )


@contextmanager
def monitor(
    mode: str = "direct",
    config: Optional[Dict[str, Any]] = None,
    cwd: Optional[str] = None,
    target_dir: Optional[str] = None,
    **kwargs,
):
    """Create a guarded session for security checks.

    Blocked findings raise ``SecurityViolation``; detected-but-not-blocked
    findings emit ``warnings.warn``.  Per-scanner actions in the global
    config control which findings are blocked vs. detected.

    Args:
        mode: "direct" (in-process, no daemon) or "rest" (daemon, auto-start)
        config: Optional config dict override. If None, loads from ai-guardian.json
                (respects ``sdk.use_global_config``).
        cwd: Project directory for config discovery and language detection.
             If None, falls back to os.getcwd().
        target_dir: Directory whose allowlists to trust.  When set,
            ai-guardian discovers ``.ai-guardian/ai-guardian.json``,
            ``.aiguardignore.toml``, and ``.gitleaks.toml`` in
            *target_dir* and merges their suppression data (allowlist
            patterns, ignore files/tools) into the running config.
            Separate from *cwd* — ``cwd`` is where to run tools,
            ``target_dir`` is whose allowlists to apply.

    Yields:
        GuardSession with check_content(), check_file(), check_command(),
        sanitize() methods.
    """
    if "action" in kwargs:
        import warnings as _w

        _w.warn(
            "monitor(action=...) is deprecated and ignored. "
            "Per-scanner actions in config control blocking.",
            DeprecationWarning,
            stacklevel=2,
        )
    if "scan" in kwargs:
        import warnings as _w

        _w.warn(
            "monitor(scan=...) is deprecated and ignored.",
            DeprecationWarning,
            stacklevel=2,
        )
    unknown = set(kwargs) - {"action", "scan"}
    if unknown:
        raise TypeError(
            f"monitor() got unexpected keyword argument(s): {', '.join(sorted(unknown))}"
        )
    if mode not in ("direct", "rest"):
        raise ValueError(f"mode must be 'direct' or 'rest', got {mode!r}")

    if mode == "direct":
        session: GuardSession
        session = _DirectSession(config=config, cwd=cwd, target_dir=target_dir)
    else:
        session = _RestSession(config=config, cwd=cwd, target_dir=target_dir)

    yield session
