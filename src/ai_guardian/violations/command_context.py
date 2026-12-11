"""Privacy-aware source context for violation history."""

import logging
import ntpath
import os
import re
import stat
from functools import lru_cache
from ipaddress import IPv6Address
from typing import Any, Dict, Optional
from urllib.parse import unquote, urlsplit, urlunsplit

logger = logging.getLogger(__name__)

MAX_ORIGIN_COMMAND_LEN = 500
_MAX_ORIGIN_COMMAND_SCAN_LEN = 65_536
MAX_SENSITIVE_FILE_PATH_LEN = 4096
MAX_SOURCE_URL_LEN = 4096
_ORIGIN_COMMAND_PII_TYPES = (
    "ssn",
    "credit_card",
    "phone",
    "email",
    "us_passport",
    "iban",
    "intl_phone",
    "medical_id",
    "passport",
    "canada_sin",
    "uk_nin",
    "india_aadhaar",
    "address",
)
_SENSITIVE_SOURCE_CONTEXTS = {
    "user_prompt": "User prompt",
    "tool_input": "Tool input",
    "tool_output": "Tool output",
    "file_content": "File content",
    "file_scan": "File scan",
    "command": "Command",
}


@lru_cache(maxsize=1)
def _origin_command_redactor():
    """Build the bundled secret/PII matcher used for source-metadata checks."""
    from ai_guardian.scanners.secret_redactor import SecretRedactor

    return SecretRedactor(
        config={"enabled": True, "log_redactions": False},
        pii_config={"enabled": True, "pii_types": list(_ORIGIN_COMMAND_PII_TYPES)},
    )


def _source_text_is_verified_safe(text: str) -> bool:
    """Verify source text has no detected secrets/PII and complete scanner coverage."""
    try:
        from ai_guardian.scanners.secret_scanning import check_secrets

        has_secrets, scan_error = check_secrets(text, filename="source_context")
        if has_secrets or scan_error:
            return False
    except Exception:
        logger.warning(
            "Could not verify source context; omitting it from violation history"
        )
        return False

    return _bundled_redactor_verifies_safe(text, source_name="source context")


def _bundled_redactor_verifies_safe(
    text: str, *, source_name: str, require_secret_patterns: bool = False
) -> bool:
    """Check bounded source metadata with bundled secret/PII rules in-process."""
    try:
        redactor = _origin_command_redactor()
        if (
            require_secret_patterns
            and getattr(redactor, "secret_patterns_complete", None) is not True
        ):
            logger.warning(
                "Secret rules unavailable; omitting %s from violation history",
                source_name,
            )
            return False
        compiled_pii_types = getattr(redactor, "compiled_pii_types", None)
        if not isinstance(compiled_pii_types, set) or not set(
            _ORIGIN_COMMAND_PII_TYPES
        ).issubset(compiled_pii_types):
            logger.warning(
                "PII rules unavailable; omitting %s from violation history",
                source_name,
            )
            return False

        redaction_result = redactor.redact(text)
        if not isinstance(redaction_result, dict):
            return False
        redactions = redaction_result.get("redactions")
        if (
            not isinstance(redactions, list)
            or redactions
            or redaction_result.get("redacted_text") != text
        ):
            return False
    except Exception:
        logger.warning(
            "Could not verify %s; omitting it from violation history", source_name
        )
        return False

    return True


def _source_path_is_verified_safe(file_path: str) -> bool:
    """Verify a file path with bundled rules without spawning scanner processes."""
    return _bundled_redactor_verifies_safe(file_path, source_name="source path")


def sanitize_origin_command(command: object) -> Optional[str]:
    """Return a bounded command only when secret and PII checks verify it safe.

    Commands that are too large to verify, contain detected sensitive values, or
    encounter any scanner error are omitted rather than persisted partially or raw.
    """
    if not isinstance(command, str) or not command.strip():
        return None
    if len(command) > _MAX_ORIGIN_COMMAND_SCAN_LEN:
        return None
    if any(not char.isprintable() and char not in "\t\r\n" for char in command):
        return None
    if not _source_text_is_verified_safe(command):
        return None

    flattened = " ".join(command.split())
    if not flattened:
        return None
    return flattened[:MAX_ORIGIN_COMMAND_LEN]


def has_usable_source_file(file_path: object) -> bool:
    """Accept locators, classifying directories only within the active project."""
    if not isinstance(file_path, str):
        return False
    normalized = file_path.strip()
    if not normalized or normalized.casefold() in {
        "unknown",
        "none",
        "null",
        "n/a",
        "<unknown>",
    }:
        return False
    if normalized.casefold().startswith("tool_result:"):
        return False
    if len(file_path) > MAX_SENSITIVE_FILE_PATH_LEN or not file_path.isprintable():
        return False
    # Foreign-runtime paths and network shares are locators, not permission to
    # query the local filesystem (or initiate a Windows network connection).
    if normalized.startswith(("\\\\", "//")) or (
        os.name != "nt" and (ntpath.splitdrive(normalized)[0] or "\\" in normalized)
    ):
        return True
    try:
        from ai_guardian.config.utils import get_project_dir

        project = get_project_dir()
        if project.startswith(("\\\\", "//")) or (
            os.name != "nt" and (ntpath.splitdrive(project)[0] or "\\" in project)
        ):
            return True
        root = os.path.abspath(project)
        # A drive/filesystem root is not a bounded workspace. Parent traversal
        # stays unresolved so normalization cannot erase a linked component.
        if (
            root == os.path.dirname(root)
            or root.startswith(("\\\\", "//"))
            or ".." in normalized.replace("\\", "/").split("/")
        ):
            return True
        candidate = os.path.abspath(os.path.join(root, normalized))
        if candidate != root and not candidate.startswith(root + os.sep):
            return True
        components = (
            [] if candidate == root else os.path.relpath(candidate, root).split(os.sep)
        )
        probe = root
        is_directory = False
        for component in ["", *components]:
            probe = os.path.abspath(os.path.join(probe, component))
            # Check the normalized value consumed by lstat, including the root
            # itself. The separator check rejects sibling-prefix matches.
            if not probe.startswith(root):
                return True
            if probe != root and not probe.startswith(root + os.sep):
                return True
            metadata = os.lstat(probe)
            if stat.S_ISLNK(metadata.st_mode) or (
                getattr(metadata, "st_file_attributes", 0)
                & stat.FILE_ATTRIBUTE_REPARSE_POINT
            ):
                return True
            is_directory = stat.S_ISDIR(metadata.st_mode)
        return not is_directory
    except (OSError, ValueError):
        logger.debug(
            "Source locator metadata unavailable; retaining unresolved locator"
        )
    return True


def sanitize_sensitive_file_path(file_path: object) -> Optional[str]:
    """Return a bounded printable path only when bundled secret/PII checks verify it."""
    if not isinstance(file_path, str) or not has_usable_source_file(file_path):
        return None
    candidate = file_path.strip()
    if len(file_path) > MAX_SENSITIVE_FILE_PATH_LEN or not file_path.isprintable():
        return None
    # PII warning text may contain a shortened display path (".../name"). It is
    # useful for a warning, but is not an exact locator suitable for history.
    if candidate.startswith(("...", "…")):
        return None
    if not _source_path_is_verified_safe(file_path):
        return None
    return file_path


def sanitize_source_url(value: object) -> Optional[str]:
    """Return a verified HTTP(S) locator, never userinfo, query or fragment data.

    This is display metadata, not network authorization. Validation stays offline
    and independent of user scanner exclusions. Ambiguous syntax, credential-like
    paths, sensitive matches and incomplete checks all omit the locator.
    """
    if (
        not isinstance(value, str)
        or not 0 < len(value) <= MAX_SOURCE_URL_LEN
        or not value.isascii()
        or not value.isprintable()
        or any(char.isspace() for char in value)
        or "\\" in value
    ):
        return None
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        port = parsed.port  # Validate even when the rest of the URL is omitted.
        if parsed.scheme not in {"http", "https"} or not host:
            return None
        if not re.fullmatch(r"[a-zA-Z0-9.:-]+", host):
            return None
        if ":" in host:
            IPv6Address(host)
        elif (
            host.endswith("..")
            or len(host) > 253
            or any(
                not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                for label in host.rstrip(".").split(".")
            )
        ):
            return None
        authority = f"[{host}]" if ":" in host else host
        if not re.fullmatch(
            re.escape(authority) + r"(?::[0-9]+)?",
            parsed.netloc.rsplit("@", 1)[-1],
            re.IGNORECASE,
        ):
            return None
        if port is not None:
            authority += f":{port}"
        candidate = urlunsplit((parsed.scheme, authority, parsed.path, "", ""))
        decoded_path = parsed.path
        for _ in range(4):
            if re.search(r"%(?![0-9a-fA-F]{2})", decoded_path):
                return None
            decoded = unquote(decoded_path, errors="strict")
            if decoded == decoded_path:
                break
            decoded_path = decoded
        else:
            return None
        if not re.fullmatch(r"[/a-zA-Z0-9._~-]*", decoded_path):
            return None
        if re.search(
            r"(?:^|/)(?:password|passwd|(?:client[-_]?)?secret|(?:access[-_]?)?token|"
            r"api[-_]?key|auth(?:orization)?|bearer|credentials?)(?:[/._-]|$)",
            decoded_path,
            re.IGNORECASE,
        ):
            return None
        for text in {
            candidate,
            urlunsplit((parsed.scheme, authority, decoded_path, "", "")),
        }:
            if not _bundled_redactor_verifies_safe(
                text, source_name="source URL", require_secret_patterns=True
            ):
                return None
        return candidate
    except (ValueError, UnicodeError):
        return None


def sanitize_source_url_metadata(data: Dict[str, Any]) -> Dict[str, Any]:
    """Revalidate optional URL metadata at persistence and safe-copy boundaries."""
    safe = dict(data)
    if "source_url" in safe:
        source_url = sanitize_source_url(safe.pop("source_url"))
        if source_url:
            safe["source_url"] = source_url
    pretool = safe.get("pretool_context")
    if isinstance(pretool, dict):
        # Correlation contexts have one fixed nesting level.
        pretool = dict(pretool)
        pretool.pop("pretool_context", None)
        safe["pretool_context"] = sanitize_source_url_metadata(pretool)
    return safe


def normalize_sensitive_source_context(value: object) -> Optional[str]:
    """Accept only fixed source-context labels suitable for sensitive history."""
    if not isinstance(value, str):
        return None
    normalized = value.strip().casefold().replace("-", "_").replace(" ", "_")
    aliases = {
        "prompt": "user_prompt",
        "userpromptsubmit": "user_prompt",
        "user_prompt_submit": "user_prompt",
        "pretooluse": "tool_input",
        "pre_tool_use": "tool_input",
        "permissionrequest": "tool_input",
        "permission_request": "tool_input",
        "beforereadfile": "tool_input",
        "before_read_file": "tool_input",
        "posttooluse": "tool_output",
        "post_tool_use": "tool_output",
        "afterfileedit": "tool_output",
        "after_file_edit": "tool_output",
        "file": "file_content",
        "scan": "file_scan",
    }
    normalized = aliases.get(normalized, normalized)
    return normalized if normalized in _SENSITIVE_SOURCE_CONTEXTS else None


def sensitive_source_context_label(value: object) -> Optional[str]:
    """Return a display label for a fixed source-context value."""
    normalized = normalize_sensitive_source_context(value)
    return _SENSITIVE_SOURCE_CONTEXTS.get(normalized) if normalized else None
