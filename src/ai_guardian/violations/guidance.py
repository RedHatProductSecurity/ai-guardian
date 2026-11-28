"""Shared fix-guidance logic for violation resolution instructions.

This module is the single source of truth for the config snippets and
instructions shown to users in the Web Console and CLI.

IMPORTANT — self-protection rule (see AGENTS.md):
  These instructions must ONLY appear in user-facing channels.
  They must NEVER be returned via MCP tool responses or hook messages.
"""

import json
from typing import Tuple

from ai_guardian.violations.allowlist_context import get_annotation_target
from ai_guardian.violations.utils import is_immutable_violation, is_temp_path

IMMUTABLE_VIOLATION_NOTICE = "This protection is immutable and cannot be overridden."


def _type_placeholders(types: list) -> list:
    """Build per-type regex placeholder strings from a list of type names."""
    if not types:
        return ["<regex>"]
    return [f"<regex-for-{t}>" for t in types]


def _temp_file_notice(section: str, key: str) -> str:
    """Build the instructions text for a violation detected in a temp file."""
    verb = "pattern" if key == "allowlist_patterns" else "file"
    return f"Detection in temporary file. Add {verb} to {section}.{key}:"


def _is_temp_file_path(value: object) -> bool:
    """Check a dynamically loaded violation path before calling the utility."""
    return isinstance(value, str) and is_temp_path(value)


def get_resolution_instructions(violation: dict) -> Tuple[str, str]:
    """Return (instructions_text, config_snippet) for a violation type.

    instructions_text is plain text (no Rich markup) so it works in Web and
    CLI contexts. Callers can wrap with Rich/HTML formatting as needed.

    Returns generic review guidance for unknown violation types.
    """
    if is_immutable_violation(violation):
        return IMMUTABLE_VIOLATION_NOTICE, ""

    vtype = violation.get("violation_type", violation.get("type", ""))
    if vtype == "suspected_password":
        return (
            "Review the reported location privately. This is suspected password-like "
            "content, not a confirmed secret; candidate values are withheld. "
            "Use the trusted Console for policy review. No source or persistent "
            "exception is generated for this finding.",
            "",
        )
    if vtype == "command_credential_detected":
        return (
            "Review the command credential finding privately. Argument values and "
            "the full command are intentionally withheld. Replace inline literals "
            "with a credential reference or interactive authentication. No source "
            "or persistent exception is generated for this finding.",
            "",
        )
    if vtype == "http_request_credential_detected":
        return (
            "Review the HTTP request credential finding privately. Credential values "
            "and source snippets are intentionally withheld. Replace inline literals "
            "with an environment/configuration/secret-manager reference. No source or "
            "persistent exception is generated for this finding.",
            "",
        )
    if vtype == "sensitive_finding":
        from ai_guardian.violations.command_context import (
            sanitize_source_url,
            sensitive_source_context_label,
        )

        blocked = violation.get("blocked", {})
        blocked = blocked if isinstance(blocked, dict) else {}
        if blocked.get("file_path"):
            detail = (
                "A sanitized file path and any available position are retained "
                "below to help locate the finding."
            )
        elif sanitize_source_url(blocked.get("source_url")):
            detail = (
                "A sanitized request URL and any available response position are "
                "retained below. Positions refer to the scanned tool response, "
                "not the original remote document."
            )
        else:
            source_label = sensitive_source_context_label(blocked.get("source_context"))
            if source_label:
                detail = (
                    f"Source context ({source_label}) is retained, but the precise "
                    "location was not retained."
                )
            else:
                detail = (
                    "No safe source location or origin context was available, so "
                    "the precise location was not retained."
                )
        return (
            "A secret or personal-data finding was recorded. "
            f"{detail} Matched values and snippets are not retained.",
            "",
        )
    blocked = violation.get("blocked", {})
    if not isinstance(blocked, dict):
        blocked = {}
    verified_target = get_annotation_target(violation)
    if verified_target:
        # A temp scan can still be resolved to the original source line. Use
        # that path for guidance and config snippets instead of the scanner
        # copy, while the UI separately verifies source comment syntax.
        blocked = dict(blocked)
        blocked["file_path"] = verified_target[0]
    suggestion = violation.get("suggestion", {})
    if not isinstance(suggestion, dict):
        suggestion = {}

    if vtype == "tool_permission":
        rule = suggestion.get("rule", {})
        snippet = (
            json.dumps({"permissions": {"rules": [rule]}}, indent=2) if rule else ""
        )
        return "Add this rule to permissions.rules in ai-guardian.json:", snippet

    if vtype == "prompt_injection":
        file_path = blocked.get("file_path")
        if _is_temp_file_path(file_path):
            return _temp_file_notice("prompt_injection", "allowlist_patterns"), ""
        pattern = blocked.get("pattern", "<pattern>")
        snippet = json.dumps(
            {"prompt_injection": {"allowlist_patterns": [pattern]}}, indent=2
        )
        return "Add this pattern to prompt_injection.allowlist_patterns:", snippet

    if vtype == "jailbreak_detected":
        file_path = blocked.get("file_path")
        if _is_temp_file_path(file_path):
            return _temp_file_notice("prompt_injection", "allowlist_patterns"), ""
        pattern = blocked.get("pattern", blocked.get("matched_text", "<pattern>"))
        snippet = json.dumps(
            {"prompt_injection": {"allowlist_patterns": [pattern]}}, indent=2
        )
        return "Add this pattern to prompt_injection.allowlist_patterns:", snippet

    if vtype == "secret_detected":
        file_path = blocked.get("file_path")
        secret_type = blocked.get("rule_id", blocked.get("secret_type", "unknown"))
        placeholder = (
            f"<regex-for-{secret_type}>" if secret_type != "unknown" else "<regex>"
        )
        if _is_temp_file_path(file_path):
            snippet = json.dumps(
                {"secret_scanning": {"allowlist_patterns": [placeholder]}}, indent=2
            )
            return (
                _temp_file_notice("secret_scanning", "allowlist_patterns"),
                snippet,
            )
        from ai_guardian.scanners.secret_types import get_secret_type_display

        instructions = (
            f"Secret type: {get_secret_type_display(secret_type)}\n\n"
            "Option 1: Add a regex pattern to ai-guardian.json:\n"
            f'  "secret_scanning": {{"allowlist_patterns": ["{placeholder}"]}}\n\n'
            "Option 2: Add inline comment at the end of the line:\n"
            "  YOUR_SECRET_LINE # gitleaks:allow\n\n"
            "Option 3: Add to .gitleaks.toml allowlist\n\n"
            "Tip: Option 1 works for both file scanning and tool output scanning.\n"
            "Options 2-3 only work for file scanning (PreToolUse)."
        )
        snippet = json.dumps(
            {"secret_scanning": {"allowlist_patterns": [placeholder]}}, indent=2
        )
        return instructions, snippet

    if vtype == "directory_blocking":
        denied_dir = blocked.get("denied_directory", "<directory>")
        instructions = (
            "Add an allow rule to directory_rules.rules or remove the deny pattern.\n\n"
            f"To remove the deny file:\n  rm {denied_dir}/.ai-read-deny"
        )
        snippet = f"rm {denied_dir}/.ai-read-deny"
        return instructions, snippet

    if vtype == "pii_detected":
        file_path = blocked.get("file_path")
        if _is_temp_file_path(file_path):
            return _temp_file_notice("scan_pii", "allowlist_patterns"), ""
        pii_types = blocked.get("pii_types", [])
        placeholders = _type_placeholders(pii_types)
        cfg = {
            "scan_pii": {
                "allowlist_patterns": placeholders,
                "ignore_files": [file_path or "<file>"],
            }
        }
        snippet = json.dumps(cfg, indent=2)
        return (
            "Add pattern to scan_pii.allowlist_patterns or file to scan_pii.ignore_files:",
            snippet,
        )

    if vtype == "secret_redaction":
        redacted_types = blocked.get("redacted_types", [])
        placeholders = _type_placeholders(redacted_types)
        snippet = json.dumps(
            {"secret_scanning": {"allowlist_patterns": placeholders}}, indent=2
        )
        return "Add pattern to secret_scanning.allowlist_patterns:", snippet

    if vtype == "ssrf_blocked":
        tool_value = blocked.get("tool_value", "")
        domain = "<domain>"
        if tool_value:
            try:
                from urllib.parse import urlparse

                parsed = urlparse(tool_value)
                if parsed.hostname:
                    domain = parsed.hostname
            except Exception:
                pass  # intentionally silent — optional dependency
        snippet = json.dumps(
            {"ssrf_protection": {"additional_allowed_domains": [domain]}}, indent=2
        )
        return "Add domain to ssrf_protection.additional_allowed_domains:", snippet

    if vtype == "config_file_exfil":
        file_path = blocked.get("file_path")
        if _is_temp_file_path(file_path):
            return _temp_file_notice("config_file_scanning", "ignore_files"), ""
        snippet = json.dumps(
            {"config_file_scanning": {"ignore_files": [file_path or "<file>"]}},
            indent=2,
        )
        return "Add file to config_file_scanning.ignore_files:", snippet

    if vtype == "context_poisoning":
        pattern = blocked.get("pattern") or blocked.get("matched_text") or "<regex>"
        snippet = json.dumps(
            {"context_poisoning": {"allowlist_patterns": [str(pattern)]}},
            indent=2,
        )
        return (
            "Review the persistent instruction and remove it if it is unexpected. "
            "For a legitimate pattern, add it to "
            "context_poisoning.allowlist_patterns; for a trusted source, prefer "
            "context_poisoning.ignore_files or context_poisoning.ignore_tools:",
            snippet,
        )

    if vtype == "supply_chain":
        file_path = blocked.get("file_path") or "<file>"
        snippet = json.dumps(
            {"supply_chain": {"allowlist_paths": [str(file_path)]}}, indent=2
        )
        return (
            "Review hooks, MCP, and plugin content in this file before trusting it. "
            "If the file is verified safe, add its path to "
            "supply_chain.allowlist_paths:",
            snippet,
        )

    if vtype == "code_security":
        rule_id = blocked.get("rule_id") or blocked.get("pattern") or "<rule-id>"
        entry = {"rule_id": str(rule_id)}
        file_path = blocked.get("file_path")
        if file_path:
            entry["file"] = str(file_path)
        entry["reason"] = "Document why this finding is safe"
        snippet = json.dumps({"code_scanning": {"allowlist": [entry]}}, indent=2)
        return (
            "Fix insecure code first. For an intentional safe finding, use a "
            "narrowly scoped code_scanning.allowlist entry (or a source "
            "annotation); use code_scanning.ignore_files only for files that "
            "should not be inspected:",
            snippet,
        )

    if vtype == "offensive_language":
        pattern = blocked.get("matched_text") or blocked.get("pattern") or "<regex>"
        snippet = json.dumps(
            {"scan_offensive": {"allowlist_patterns": [str(pattern)]}},
            indent=2,
        )
        return (
            "Replace the flagged term with a neutral alternative when possible. "
            "For a documented, intentional use, add a narrowly scoped pattern to "
            "scan_offensive.allowlist_patterns; use scan_offensive.ignore_files "
            "or scan_offensive.ignore_tools only for broader exclusions:",
            snippet,
        )

    if vtype == "canary_detected":
        return (
            "Do not suppress this canary finding. Review "
            "canary_detection.tokens and the output source, trace any downstream "
            "exposure, and rotate or revoke any exposed secret before resolving "
            "the finding.",
            "",
        )

    if vtype == "exfil_detection":
        pattern = blocked.get("matched_text") or blocked.get("pattern") or "<regex>"
        snippet = json.dumps(
            {"exfil_detection": {"allowlist_patterns": [str(pattern)]}},
            indent=2,
        )
        return (
            "Review the command and remove credential access or network exfiltration "
            "behavior first. If the command is verified safe, add a narrowly "
            "scoped regex to exfil_detection.allowlist_patterns:",
            snippet,
        )

    if vtype == "topic_blocked":
        topic = blocked.get("topic") or "<topic-name>"
        pattern = blocked.get("pattern") or blocked.get("matched_text") or "<regex>"
        snippet = json.dumps(
            {
                "topic_blocking": {
                    "enabled": True,
                    "topics": [{"name": str(topic), "patterns": [str(pattern)]}],
                }
            },
            indent=2,
        )
        return (
            "Review the configured denied topic. If this is an approved exception, "
            "add a narrowly scoped regex to topic_blocking.allowlist_patterns; otherwise "
            "keep the denied-topic rule:",
            snippet,
        )

    if vtype == "secret_in_transcript":
        secret_type = blocked.get("secret_type", "")
        if secret_type:
            placeholder = f"<regex-for-{secret_type}>"
        else:
            placeholder = "<regex>"
        snippet = json.dumps(
            {"secret_scanning": {"allowlist_patterns": [placeholder]}}, indent=2
        )
        instructions = (
            "Secret found in transcript from '!' shell command.\n"
            "Add pattern to secret_scanning.allowlist_patterns "
            "or avoid using '!' to display secrets:"
        )
        return instructions, snippet

    if vtype == "pii_in_transcript":
        pii_types = blocked.get("pii_types", [])
        placeholders = _type_placeholders(pii_types)
        snippet = json.dumps(
            {"scan_pii": {"allowlist_patterns": placeholders}}, indent=2
        )
        instructions = (
            "PII found in transcript from '!' shell command.\n"
            "Add pattern to scan_pii.allowlist_patterns:"
        )
        return instructions, snippet

    if vtype == "prompt_injection_in_transcript":
        return (
            "Review the transcript entry and its originating shell command. "
            "Remove untrusted instructions from the source or transcript before "
            "continuing; transcript findings have no per-finding allowlist.",
            "",
        )

    if vtype == "annotation_suppressed":
        return (
            "This audit entry records an inline annotation suppression. No "
            "additional remediation is required; review the source annotation "
            "and remove it if the suppression was not intentional.",
            "",
        )

    if vtype in ("image_secret_detected", "image_pii_detected"):
        file_path = blocked.get("file_path")
        if _is_temp_file_path(file_path):
            return _temp_file_notice("image_scanning", "ignore_files"), ""
        snippet = json.dumps(
            {"image_scanning": {"ignore_files": [file_path or "<file>"]}}, indent=2
        )
        return "Add file to image_scanning.ignore_files:", snippet

    return "Review the violation details and update config as needed.", ""
