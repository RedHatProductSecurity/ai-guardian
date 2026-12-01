"""Display-safe, build-time provenance for development installations.

This module uses only the standard library: the build hook loads its helpers
without importing ai_guardian and triggering application startup.
"""

from __future__ import annotations

import json
import logging
import re
from importlib import metadata
from pathlib import Path
from typing import Mapping
from urllib.parse import urlsplit
from urllib.request import url2pathname

logger = logging.getLogger(__name__)

BUILD_INFO_PATH = "extra_metadata/build-info.json"
BUILD_INFO_LABELS = (
    ("source_owner", "Source owner"),
    ("source_branch", "Source branch"),
    ("source_commit", "Source commit"),
    ("wheel_filename", "Wheel"),
)
_FIELD_PATTERNS = {
    "source_owner": r"[A-Za-z0-9][A-Za-z0-9_.-]{0,99}",
    "source_branch": r"[A-Za-z0-9][A-Za-z0-9_./-]{0,199}",
    "source_commit": r"[0-9a-fA-F]{7,64}",
    "wheel_filename": (
        r"ai_guardian-[A-Za-z0-9_.+!]+-(?:[0-9][A-Za-z0-9_.]*-)?"
        r"[A-Za-z0-9_.]+-[A-Za-z0-9_.]+-[A-Za-z0-9_.]+\.whl"
    ),
}


def is_development_version(version: object) -> bool:
    """Recognize development versions, not stable/local-only or RC releases."""
    if not isinstance(version, str):
        return False
    return bool(
        re.fullmatch(
            r"v?(?:\d+!)?\d+(?:\.\d+)*(?:(?:a|b|rc)\d+)?"
            r"(?:\.post\d+)?[._-]?dev(?:[._-]?\d+)?",
            version.partition("+")[0],
            re.IGNORECASE,
        )
    )


def sanitize_build_info(info: Mapping[str, object]) -> dict[str, str]:
    """Keep bounded identifiers only; never return URLs or filesystem paths."""
    result = {}
    for key, pattern in _FIELD_PATTERNS.items():
        value = info.get(key)
        if not isinstance(value, str) or len(value) > 255:
            continue
        if not re.fullmatch(pattern, value):
            continue
        if key == "source_branch" and (
            ".." in value or "//" in value or value.endswith("/")
        ):
            continue
        result[key] = value.lower()[:12] if key == "source_commit" else value
    return result


def _matches_install(distribution: metadata.Distribution) -> bool:
    """Do not attribute another installation's metadata to a source checkout."""
    module = Path(__file__).resolve()
    if (
        Path(str(distribution.locate_file("ai_guardian/build_info.py"))).resolve()
        == module
    ):
        return True

    direct = json.loads(distribution.read_text("direct_url.json") or "{}")
    if not isinstance(direct, dict):
        return False
    directory = direct.get("dir_info")
    if not isinstance(directory, dict) or directory.get("editable") is not True:
        return False
    url = direct.get("url")
    if not isinstance(url, str):
        return False
    parsed = urlsplit(url)
    if parsed.scheme != "file" or parsed.netloc not in ("", "localhost"):
        return False
    root = Path(url2pathname(parsed.path))
    return (root / "src/ai_guardian/build_info.py").resolve() == module


def get_build_info(version: str) -> dict[str, str]:
    """Read this installation's frozen metadata without Git or network calls."""
    if not is_development_version(version):
        return {}
    try:
        distribution = metadata.distribution("ai-guardian")
        raw = distribution.read_text(BUILD_INFO_PATH)
        if not raw:
            return {}
        info = json.loads(raw)
        if (
            not isinstance(info, dict)
            or info.get("version") != distribution.version
            or not is_development_version(distribution.version)
            or not _matches_install(distribution)
        ):
            return {}
        return sanitize_build_info(info)
    except (metadata.PackageNotFoundError, OSError, ValueError) as exc:
        logger.debug("Build metadata unavailable (%s)", type(exc).__name__)
        return {}


def build_info_lines(version: str, info: Mapping[str, object]) -> list[str]:
    """Use the same optional development-only fields locally and remotely."""
    if not is_development_version(version):
        return []
    safe = sanitize_build_info(info)
    return [f"{label}: {safe[key]}" for key, label in BUILD_INFO_LABELS if key in safe]
