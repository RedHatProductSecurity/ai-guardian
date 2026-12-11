"""Default configuration creation for ai-guardian."""

import json
from importlib.resources import files
from pathlib import Path
from typing import Dict, Optional, Tuple

from ai_guardian.config.utils import get_cache_dir, get_config_dir, get_state_dir
from ai_guardian.setup.utils import _strip_deprecated_config_keys
from ai_guardian.storage import (
    check_storage_directory,
    make_private_directory,
    write_private_text,
)


def _write_default_config(config: Dict, *, force: bool = False) -> bool:
    """Shared human/JSON setup writer; never repair existing unsafe storage."""
    for directory in (get_config_dir(), get_state_dir(), get_cache_dir()):
        check_storage_directory(directory, missing_ok=True)
        make_private_directory(directory)
        check_storage_directory(directory)
    return write_private_text(
        get_config_dir() / "ai-guardian.json",
        json.dumps(config, indent=2) + "\n",
        overwrite=force,
    )


def create_default_config(
    permissive: bool = False,
    dry_run: bool = False,
    json_output: bool = False,
    profile: Optional[str] = None,
    force: bool = False,
) -> Tuple[bool, str]:
    """
    Create default ai-guardian.json config file.

    Args:
        permissive: If True, use permissive config (permissions disabled)
        dry_run: If True, show what would be created without writing
        json_output: If True, output only the raw JSON config
        profile: Optional security profile name to apply
        force: If True, overwrite existing config file

    Returns:
        tuple: (success: bool, message: str)
    """
    try:
        config_dir = get_config_dir()
        config_path = config_dir / "ai-guardian.json"

        # Generate config based on mode
        if profile:
            from ai_guardian.profile_manager import load_profile, ProfileNotFoundError

            try:
                config = load_profile(profile)
            except ProfileNotFoundError as e:
                return False, str(e)
            except json.JSONDecodeError as e:
                return False, f"Invalid JSON in profile: {e}"
        else:
            config = _get_default_config_template(permissive)

        config = _strip_deprecated_config_keys(config)

        if json_output:
            return True, json.dumps(config, indent=2)

        if dry_run:
            message = f"[DRY RUN] Would create {config_path}:\n\n"
            message += json.dumps(config, indent=2)
            return True, message

        if not _write_default_config(config, force=force):
            return True, f"✓ Config already exists, preserving: {config_path}"

        if profile:
            message = f"✓ Created config from profile '{profile}': {config_path}\n"
            pi_sensitivity = config.get("prompt_injection", {}).get(
                "sensitivity", "medium"
            )
            on_error = config.get("on_scan_error", "allow")
            perms = config.get("permissions", {}).get("enabled", True)
            message += "\n  Security settings:\n"
            message += f"  • Prompt injection sensitivity: {pi_sensitivity}\n"
            message += f"  • On scan error: {on_error}\n"
            message += f"  • Permissions: {'Enabled' if perms else 'Disabled'}\n"
        else:
            message = f"✓ Created default config: {config_path}\n"
            message += "\n  Security settings:\n"
            message += "  • Secret scanning: Enabled (LeakTK patterns)\n"
            message += "  • Prompt injection: Enabled (medium sensitivity)\n"
            message += "  • SSRF protection: Enabled (blocks private IPs, metadata endpoints)\n"

            if permissive:
                message += "  • Permissions: Disabled (all tools allowed)\n"
            else:
                message += "  • Permissions: Enabled (Skills/MCP blocked by default)\n"

        message += "\n  Next steps:\n"
        message += "  1. Run 'ai-guardian console' to configure allowed skills\n"
        message += f"  2. Or edit {config_path} manually\n"

        return True, message

    except Exception as e:
        return False, f"Error creating default config: {e}"


def _get_default_config_template(permissive: bool = False) -> Dict:
    """
    Get default config template based on mode.

    Args:
        permissive: If True, return permissive config (permissions disabled)

    Returns:
        dict: Default configuration
    """
    schema_path = files("ai_guardian") / "schemas" / "ai-guardian-config.schema.json"
    schema_uri = Path(str(schema_path)).as_uri()

    config = {
        "$schema": schema_uri,
        "_comment_project_overlay": "Project-level .ai-guardian/ai-guardian.json at repo root merges on top of this global config. Use immutable arrays to lock fields from project override.",
        "_comment_secret_scanning": "Scan for secrets (API keys, tokens, passwords). Detection always blocks — use allowlist_patterns for false positives. The default includes built-in toml-patterns and Gitleaks. Supported engines: toml-patterns, gitleaks, betterleaks, leaktk, trufflehog, detect-secrets, secretlint, gitguardian",
        "_comment_password_likelihood": "Optional local suspected-password heuristic. Global-only human opt-in; no vault access. Not proof of a password or universal leak prevention.",
        "password_likelihood": {
            "_comment_enabled": "Default off in every profile. Only explicit boolean true enables local analysis.",
            "enabled": False,
            "_comment_action": "ask (default) requests private Allow Once / Block approval for contextual candidates or incomplete analysis; unavailable approval blocks. warn is advisory; block requests denial. Ambiguous candidates remain advisory. Host model-boundary qualification is required.",
            "action": "ask",
        },
        "_comment_command_credential_scanning": "Default-on command-aware detection for literal credentials in supported curl, wget, and PowerShell web-request arguments. Values are never retained. References are advisory. Blocking execution cannot retract command text already seen by the model.",
        "command_credential_scanning": {
            "_comment_enabled": "Enabled by default. Set false only in global policy to disable this independent command scanner.",
            "enabled": True,
            "_comment_action": "Default block stops supported commands containing inline literal credentials before execution. ask provides one-operation approval and blocks if approval is unavailable. warn may proceed with a warning; log-only records a value-free finding silently. Credential references and interactive/no-value authentication are advisory; incomplete parsing follows this action and is not reported as a confirmed credential.",
            "action": "block",
        },
        "_comment_http_request_credential_scanning": "Default-on static analysis of Python, JavaScript, and TypeScript source written through supported Write/Edit hooks. It detects literal credentials in supported HTTP request authentication, header, and credential-named request fields. Language-aware parsers inspect source only; it is never imported or executed, and values/snippets are never retained. See docs/security/HTTP_REQUEST_CREDENTIAL_SCANNING.md for supported clients and limitations.",
        "http_request_credential_scanning": {
            "_comment_enabled": "Enabled by default. Set false only in global policy to disable this independent source scanner.",
            "enabled": True,
            "_comment_action": "Default block denies supported writes containing inline literals or relevant source that cannot be fully analyzed. ask permits only operation-scoped Allow Once / Block and denies if approval is unavailable. warn may proceed with a value-free warning; log-only records a value-free finding silently. Environment/config/secret-manager references and interactive retrieval are not treated as inline literals.",
            "action": "block",
        },
        "secret_scanning": {
            "enabled": True,
            "_comment_action": "Default block stops secret findings. Set to ask:block only for a user-only, operation-scoped Allow Once / Block prompt before the finding is exposed; post-tool output remains blocked/redacted. No persistent allowlist is written.",
            "action": "block",
            "ignore_files": [],
            "ignore_tools": [],
            "allowlist_patterns": [],
            "_comment_additional_patterns": "Custom regex rules augment bundled secret detection and run only with the built-in toml-patterns engine. External-only engine lists do not use these rules; see docs/security/SECRET_SCANNING.md.",
            "additional_patterns": [],
            "_comment_engines": "Default engines, in order: built-in toml-patterns then gitleaks. An explicit list replaces this default; omit toml-patterns to opt out. Other supported engines: betterleaks, leaktk, trufflehog, detect-secrets, secretlint, gitguardian. Python-based custom scanners: {type: python, module/path: ..., class: ...}. Cloud engines (gitguardian) require consent: ai-guardian engine consent gitguardian",
            "engines": [
                {"type": "toml-patterns"},
                {
                    "type": "gitleaks",
                    "binary": "gitleaks",
                    "pattern_server": {
                        "url": "https://raw.githubusercontent.com/leaktk/patterns/main/target",
                        "patterns_endpoint": "/patterns/gitleaks/8.27.0",
                        "warn_on_failure": True,
                        "cache": {
                            "refresh_interval_hours": 12,
                            "expire_after_hours": 168,
                        },
                    },
                },
            ],
            "_comment_strategy": "Strategies: first-match (default), any-match (block if ANY finds secrets), consensus (block only if N agree)",
            "execution_strategy": "first-match",
            "consensus_threshold": 2,
            "_comment_cache": "Result caching: skip re-scanning unchanged content (v1.7.0+)",
            "cache_results": False,
            "cache_ttl_hours": 24,
            "_comment_incremental": "Incremental scanning: only scan files whose content changed (v1.7.0+, requires cache_results)",
            "incremental": False,
            "_comment_audit": "Audit logging: log all scan operations for compliance (v1.7.0+)",
            "audit_logging": False,
            "_comment_validate_secrets": "Secret liveness validation: check if detected secrets are still active (v1.11.0+). PRIVACY: sends secrets to provider APIs. Requires explicit opt-in.",
            "validate_secrets": False,
            "validation_timeout_ms": 3000,
            "on_inactive": "warn",
            "_comment_entropy": "Minimum Shannon entropy for secret matches. Range: 0.0 (identical chars) to ~6.0 (fully random). 3.0 filters placeholders while keeping real secrets (4.0+). Set to null to disable.",
            "min_entropy": 3.0,
            "_comment_stopwords": "Additional stopwords MERGED with bundled list (example, test, sample, placeholder, etc.). Never replaces bundled words. Case-insensitive substring match. Min word length: 3.",
            "stopwords": [],
        },
        "_comment_prompt_injection": "Detect and block prompt injection attacks that try to manipulate AI behavior",
        "prompt_injection": {
            "enabled": True,
            "action": "block",
            "detector": "heuristic",
            "sensitivity": "medium",
            "max_score_threshold": 0.75,
            "allowlist_patterns": [],
            "custom_patterns": [],
            "jailbreak_patterns": [],
            "ignore_tools": [],
            "ignore_files": [],
            "unicode_detection": {
                "enabled": True,
                "detect_zero_width": True,
                "detect_bidi_override": True,
                "detect_tag_chars": True,
                "detect_homoglyphs": True,
                "allow_rtl_languages": True,
                "allow_emoji": True,
            },
            "_comment_auto_download_model": "Automatically download ML models when the daemon starts and ml_engines is configured. Set to false to disable outbound downloads.",
            "auto_download_model": True,
        },
        "_comment_secret_redaction": "Redact secrets from tool outputs instead of blocking (NEW in v1.5.0, Phase 4)",
        "secret_redaction": {
            "enabled": True,
            "action": "warn",
            "preserve_format": True,
            "log_redactions": True,
            "additional_patterns": [],
        },
        "_comment_scan_pii": "PII detection for GDPR/CCPA compliance (v1.6.0+). Phase 1: SSN, credit card, phone, US passport, IBAN, international phone. Phase 2 defaults (v1.10.0): medical_id, passport, uk_nin. Opt-in: canada_sin, india_aadhaar, address, email.",
        "scan_pii": {
            "enabled": True,
            "pii_types": [
                "ssn",
                "credit_card",
                "phone",
                "us_passport",
                "iban",
                "intl_phone",
                "medical_id",
                "passport",
                "uk_nin",
            ],
            "action": "block",
            "ignore_files": [],
            "ignore_tools": [],
            "allowlist_patterns": [],
            "pattern_server": None,
        },
        "_comment_scan_offensive": "Offensive language scanner (NEW in v1.13.0, Issue #1417). Detects profanity, slurs, and non-inclusive terminology. Disabled by default — opt in via enabled: true. Use categories to enable only the checks you need.",
        "scan_offensive": {
            "enabled": False,
            "action": "log",
            "categories": ["profanity", "slurs", "inclusive_language"],
            "ignore_files": [],
            "ignore_tools": [],
            "allowlist_patterns": [],
        },
        "_comment_image_scanning": "OCR-based image scanning for secrets and PII (NEW in v1.10.0, Issue #720). Uses rapidocr with onnxruntime to scan image files before they reach the AI model.",
        "image_scanning": {
            "enabled": True,
            "action": "block",
            "scan_types": ["secrets", "pii"],
            "max_processing_ms": 1500,
            "min_confidence": 0.5,
            "redaction_method": "blur",
            "qr_scanning": False,
            "face_detection": False,
            "ignore_files": [],
            "ignore_tools": [],
            "max_image_size_mb": 10,
        },
        "_comment_ssrf_protection": "Prevent SSRF attacks by blocking access to private/reserved networks, metadata endpoints, and dangerous URL schemes (NEW in v1.5.0)",
        "ssrf_protection": {
            "enabled": True,
            "action": "block",
            "additional_blocked_ips": [],
            "additional_blocked_domains": [],
            "allow_localhost": False,
            "allowed_domains": [],
            "_comment_allowed_domains": "Domain allow-list. Supports exact strings, subdomain matching, and regex patterns (e.g., '.*\\.example\\.com', 'localhost:19200')",
            "_comment_path_based_rules": "Path-based filtering for granular access control (NEW in v1.6.0) - Allow/block specific URL paths on domains",
            "path_based_rules": [],
            "ignore_files": [],
            "ignore_tools": [],
        },
        "_comment_config_file_scanning": "Detect credential exfiltration commands in AI config files (CLAUDE.md, AGENTS.md, GEMINI.md, and Copilot instruction files) - Phase 3 of Hermes integration (NEW in v1.5.0)",
        "config_file_scanning": {
            "enabled": True,
            "action": "block",
            "additional_files": [],
            "ignore_files": [],
            "ignore_tools": [],
            "additional_patterns": [],
        },
        "_comment_supply_chain": "Detect malicious patterns in agent config files — hooks, MCP servers, and plugin files (NEW in v1.11.0, Issue #1055)",
        "supply_chain": {
            "enabled": True,
            "action": "block",
            "scan_hooks": True,
            "scan_mcp_configs": True,
            "scan_plugins": True,
            "allowlist_paths": [],
        },
        "_comment_code_scanning": "Pluggable Python code security inspection — Bandit is enabled by default; the built-in AST inspector is optional (Issue #2303)",
        "code_scanning": {
            "enabled": True,
            "action": "warn",
            "inspectors": ["bandit"],
            "timeout_ms": 2000,
            "severity_threshold": "MEDIUM",
            "allowlist": [],
            "ignore_files": [],
        },
        "_comment_canary_detection": "Canary token detection — detects user-registered tripwire values in AI output to catch data exfiltration (NEW in v1.14.0, Issue #1392). Disabled by default — add your own tokens to enable.",
        "canary_detection": {
            "enabled": False,
            "action": "block",
            "tokens": [],
        },
        "_comment_topic_blocking": "Optional user-defined sensitive-topic blocking. Disabled by default and has no built-in topics; configure your own topics before enabling.",
        "topic_blocking": {
            "_comment_enabled": "Explicit opt-in switch. Editing topics does not enable scanning.",
            "enabled": False,
            "_comment_action": "Default action for matching topics: block, warn, log, or ask.",
            "action": "block",
            "_comment_topics": "Each denied topic has a name, one or more regex patterns, and optional action/message overrides.",
            "topics": [],
            "_comment_ignore_files": "File globs excluded from topic scanning.",
            "ignore_files": [],
            "_comment_ignore_tools": "Tool names or globs excluded from topic scanning.",
            "ignore_tools": [],
            "_comment_allowlist_patterns": "Explicit exception regexes that suppress configured denied-topic matches.",
            "allowlist_patterns": [],
        },
        "_comment_exfil_detection": "Exfiltration behavior detection — detects bash commands that steal credentials: curl/wget with token vars, base64 encoding of secrets, key file theft, cloud credential exfil (NEW in v1.14.0, Issue #1393).",
        "exfil_detection": {
            "enabled": True,
            "action": "block",
            "allowlist_patterns": [],
        },
        "_comment_self_protection": "Agent-originated host CLI execution is denied by default for the active supported integration. Only an explicit global boolean false disables this guard; project configs, SDK overlays, hook payloads, and command arguments cannot weaken it.",
        "self_protection": {
            "block_host_agent_cli": True,
        },
        "_comment_developer_session": "Trusted developer-session options are global-only. developer_session.enabled only allows agent-originated AI Guardian CLI execution. Set non_blocking_findings to true as a separate, default-off and dangerous opt-in to allow successful action=block findings as advisory only for content with a verifiable path inside the current project; it never relaxes user prompts. Sensitive project-file content is relaxed only where a verified host replacement can deliver sanitized text. It has no effect unless enabled is true. Scanner/hook errors remain subject to on_scan_error (block remains fail-closed). Project configs, SDK overlays, hook payloads, and command-line arguments cannot enable these options.",
        "developer_session": {
            "enabled": False,
            "non_blocking_findings": False,
        },
        "_comment_agent_config_protection": "Protect supported CLI/IDE configuration, hooks, MCP registrations, plugins, extensions, and project/workspace artifacts from agent-originated mutations. Missing or invalid values remain enabled; disable only as an explicit global user choice.",
        "agent_config_protection": {
            "enabled": True,
        },
        "_comment_permissions": "Control which tools (Skills, MCP servers, Bash, etc.) are allowed to run. Rules evaluated in order, last match wins.",
        "permissions": {
            "enabled": not permissive,
            "auto_directory_rules": {"enabled": False, "allow_symlinks": True},
            "rules": (
                [
                    {
                        "_comment": "Allow all tools — minimal profile has no restrictions",
                        "matcher": "*",
                        "mode": "allow",
                        "patterns": ["*"],
                    }
                ]
                if permissive
                else [
                    {
                        "_comment": "Allow all tools by default (built-in tools like Bash, Read, Write, Edit)",
                        "matcher": "*",
                        "mode": "allow",
                        "patterns": ["*"],
                    },
                    {
                        "_comment": "Warn on unknown MCP servers (new servers allowed with warning)",
                        "matcher": "mcp__*",
                        "mode": "deny",
                        "patterns": ["*"],
                        "action": "warn",
                    },
                    {
                        "_comment": "Allow ai-guardian MCP server (no warning needed)",
                        "matcher": "mcp__ai-guardian__*",
                        "mode": "allow",
                        "patterns": ["*"],
                    },
                    {
                        "_comment": "Warn on unknown Skills",
                        "matcher": "Skill",
                        "mode": "deny",
                        "patterns": ["*"],
                        "action": "warn",
                    },
                ]
            ),
        },
        "_comment_permissions_directories": "OPTIONAL/ADVANCED: Auto-discover tool permissions from directories/GitHub repos. Scans for permission files and merges discovered rules into permissions.rules. Most users should use remote_configs instead.",
        "_permissions_directories_example": [
            {
                "_comment": "Example: scan local skills directory to auto-allow discovered skills",
                "matcher": "Skill",
                "mode": "allow",
                "url": "~/.claude/skills",
            },
            {
                "_comment": "Example: scan GitHub repository for skills",
                "matcher": "Skill",
                "mode": "allow",
                "url": "https://github.com/your-org/skills/tree/main/skills",
                "token_env": "GITHUB_TOKEN",
            },
        ],
        "_comment_directory_rules": "OPTIONAL: Control AI access to specific directories (e.g., block ~/.ssh). Last-match-wins evaluation order. See ai-guardian-example.json for examples.",
        "directory_rules": {"action": "block", "rules": []},
        "_comment_remote_configs": "Load additional policies from remote URLs (for enterprise/team policies)",
        "remote_configs": {"urls": []},
        "_comment_console": "Console settings (editor theme, web console)",
        "console": {
            "editor_theme": "monokai",
            "preferred_theme": "default",
            "web": {"port": 0, "host": "127.0.0.1"},
        },
        "_comment_transcript_scanning": "Scan conversation transcript for secrets, PII, and prompt injection from ! shell commands (NEW in v1.7.0, Issue #430)",
        "transcript_scanning": {
            "enabled": True,
        },
        # ai-guardian:begin-allow
        "_comment_annotations": "Inline annotation suppression for file-content scanner findings. "
        "Unqualified ai-guardian:allow and ai-guardian:begin-allow/end-allow apply to all file scanners; "
        "scanner-qualified markers apply only to listed scanner types. "
        "Configurable aliases: inline_allow (all file scanners), inline_allow_secrets (secrets only). "
        "Submitted prompts and unrelated tool output do not honor file annotations. "
        "Set enabled to false for strict compliance environments.",
        # ai-guardian:end-allow
        "annotations": {
            "enabled": True,
            "inline_allow": [],
            "inline_allow_secrets": ["gitleaks:allow"],
            "block_begin": [],
            "block_end": [],
        },
        "_comment_latency_tracking": "Hook latency tracking — records per-hook timing to latency.jsonl for performance analysis. Disabled by default. (NEW in v1.11.0, Issue #1057)",
        "latency_tracking": {
            "enabled": False,
            "max_entries": 5000,
            "retention_days": 30,
        },
        "_comment_audit_logging": "Optional compliance audit trail for every final hook decision. Raw hook payloads and tool output are never persisted.",
        "audit_logging": {
            "enabled": False,
            "log_all_tool_calls": True,
            "include_context": {
                "user_id": True,
                "session_id": True,
                "timestamp": True,
                "tool_parameters": True,
                "decision_reason": True,
                "hook_type": True,
            },
            "compliance_mode": {
                "soc2": False,
                "gdpr": False,
                "hipaa": False,
            },
            "retention_days": 90,
            "max_entries": 10000,
            "export_format": "json",
            "sensitive_data_masking": True,
            "output_file": None,
        },
        "_comment_violation_logging": "Log blocked operations for audit and review (NEW in v1.1.0)",
        "violation_logging": {
            "enabled": True,
            "mirror_remote_violations": False,
            "max_entries": 1000,
            "retention_days": 30,
            "log_types": [
                "tool_permission",
                "directory_blocking",
                "secret_detected",
                "http_request_credential_detected",
                "command_credential_detected",
                "secret_redaction",
                "prompt_injection",
                "jailbreak_detected",
                "ssrf_blocked",
                "config_file_exfil",
                "pii_detected",
                "secret_in_transcript",
                "pii_in_transcript",
                "prompt_injection_in_transcript",
                "annotation_suppressed",
                "middleware_paused",
                "image_secret_detected",
                "image_pii_detected",
                "supply_chain",
                "topic_blocked",
            ],
        },
        "_comment_violation_notifications": "Privacy-safe per-violation-type alerts, independent of logging/detection. The minimum severity defaults to critical; lower levels include all higher severities. Missing types default to desktop enabled/email disabled, except annotation_suppressed audit records, which default to both channels disabled. Legacy disabled settings remain disabled and legacy channel defaults migrate on Console save. Alerts contain only a fixed category, severity, and daemon name.",
        "violation_notifications": {
            "minimum_severity": "critical",
            "by_type": {},
            "email": {"recipient": ""},
        },
        "_comment_daemon": "Background daemon for faster hook processing. Hooks use it when available, never start a configured remote daemon locally, and fall back to direct processing when startup, connectivity, timeout, or response validation fails.",
        "daemon": {
            "idle_timeout_minutes": 0,
            "client_timeout_seconds": 2.0,
            "rest_tls": {
                "_comment": "Optional HTTPS; preserves bind address and authentication. Provision certificates and independently verified client trust first. Restart required after changes.",
                "enabled": False,
                "cert_file": "",
                "key_file": "",
                "client": {"ca_file": "", "server_name": "", "certificate_sha256": ""},
            },
            "tray": {
                "enabled": True,
                "auto_install": True,
                "ssh_alias_discovery": {
                    "enabled": False,
                    "alias_prefix": "ai-guardian-",
                },
                "_comment_terminal_app": "Preferred terminal for tray menu actions. macOS: app name (iTerm, Warp, alacritty). Linux: binary (alacritty, kitty). Windows: exe (wt). Omit for auto-detect.",
            },
        },
        "_comment_on_scan_error": "Global behavior when a scanner or hook process encounters an error. Hook invocations retain direct processing when the daemon is unavailable; 'allow' (default, fail-open): log warning, allow operation. 'block' (fail-closed): block operation if scanning or hook processing fails. For strict compliance environments. (NEW in v1.7.0, Issue #461; process failures in #2434)",
        "on_scan_error": "allow",
        "_comment_security_instructions": "Security rule injection into AI context via systemMessage. Injected on first UserPromptSubmit per session and re-injected after blocks. Customize with custom_rules or replace_defaults. Disable only for ai-guardian development. (v1.7.0 #580, v1.8.0 #584, v1.13.0 #1460)",
        "security_instructions": {
            "inject_on_prompt": True,
            "inject_trigger": "first_per_session",
            "custom_rules": [],
            "replace_defaults": False,
        },
        "_comment_mcp_server": "MCP security advisor server. Exposes read-only advisory security tools for AI agents; MCP does not automatically enforce operations. Hook enforcement is host-dependent and applies only where supported hooks are installed and active; regular ChatGPT desktop mode has no AI Guardian hooks. Installed by default during setup. Use --no-mcp to skip or remove. Set proactive_level to low, medium, high, or paused; a daemon pause temporarily reports paused without changing the saved level. (NEW in v1.7.0, Issue #477)",
        "mcp_server": {
            "proactive_level": "low",
        },
        "_comment_support": "Prepare locally and review. Default: ~/support-bundles (local, not encrypted); public Discussions in RedHatProductSecurity/ai-guardian require explicit configuration and native final user approval. Select GitHub Discussions in Web Console, or use ai-guardian support prepare --destination github-discussions for one CLI bundle without changing saved settings. Only Bug Reports (default) and Q&A are supported. Missing/empty destinations use ~/support-bundles; explicit local/S3/GCS/email destinations are honored by tray, CLI and MCP. Logs/violations cover the last 12 hours; only logs may be truncated. Configurations and included violation records stay complete and fully viewable through pages.",
        "support": {
            "export_destination": "~/support-bundles",
            "github_category": "bug-reports",
            "auth": {
                "method": "none",
                "token_env": "",
            },
            "_comment_email": "SMTP email settings for mailto: destinations. Zero new dependencies (Python stdlib only).",
            "email": {
                "smtp_host": "",
                "smtp_port": 587,
                "smtp_tls": True,
                "from": "",
                "subject_prefix": "[AI Guardian Support]",
                "auth": {
                    "method": "none",
                    "username_env": "",
                    "password_env": "",
                },
            },
            "bundle_ttl_minutes": 30,
        },
        "_comment_otel": "OpenTelemetry trace export for SDK and hook sessions (NEW in v1.16.0). Requires 'pip install ai-guardian[otel]' for protobuf format.",
        "otel": {
            "enabled": False,
            "endpoint": "http://localhost:4318",
            "service_name": "ai-guardian",
            "export_format": "otlp-json",
            "headers": {},
            "resource_attributes": {},
        },
        "_comment_update_checking": "Version update checking and self-upgrade notification (NEW in v1.18.0, Issue #2155). Checks PyPI for new releases. Disable for air-gapped environments.",
        "update_checking": {
            "enabled": True,
            "check_interval_seconds": 300,
            "include_prerelease": False,
            "notify": True,
            "auto_check_on_doctor": True,
            "cache_ttl_days": 7,
        },
        "_comment_tracing": "Unified SDK and hook trace recording and Sessions viewer settings.",
        "tracing": {
            "enabled": True,
            "auto_refresh_interval_seconds": 5,
            "trace_cache_retention_days": 90,
        },
        "_comment_sdk": "SDK configuration for GuardedAgent and guarded() wrapper. Controls scanning, secret redaction, provider selection, and agent profiles.",
        "sdk": {
            "scanning": True,
            "use_global_config": True,
            "secret_redaction": {"enabled": False},
            "provider_config": {},
            "agents": {},
        },
    }

    return config
