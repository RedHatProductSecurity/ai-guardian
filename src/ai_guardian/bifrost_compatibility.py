"""Strict validation and selection helpers for native Bifrost ranges."""

from __future__ import annotations

import re
from typing import Any, Mapping

PLUGIN_NAME = "ai-guardian-bifrost"
BIFROST_REPOSITORY = "maximhq/bifrost"
SCHEMA_VERSION = 3
EXPECTED_HOOK_CONTRACT = (
    "PreLLMHook/PostLLMHook/PreMCPHook/PostMCPHook/" "HTTPTransportStreamChunkHook"
)
_SEMVER = re.compile(r"(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\Z")
_GO_VERSION = _SEMVER
_REVISION = re.compile(r"[0-9a-f]{40}\Z")
_RANGE = re.compile(
    r">=(?P<minimum>(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)),"
    r"<=(?P<maximum>(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))\Z"
)
_ARTIFACT = re.compile(
    r"ai-guardian-bifrost-range-"
    r"[0-9]+\.[0-9]+\.[0-9]+-[0-9]+\.[0-9]+\.[0-9]+"
    r"-r[0-9a-f]{40}-go[0-9]+\.[0-9]+\.[0-9]+-linux-(?:amd64|arm64)\.so\Z"
)


class BifrostCompatibilityError(ValueError):
    """The maintained Bifrost compatibility contract is not safe to use."""


def _required_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value:
        raise BifrostCompatibilityError(f"invalid Bifrost compatibility field: {field}")
    return value


def normalize_version(value: Any) -> str:
    """Normalize a Bifrost version while rejecting non-semver input."""
    candidate = _required_string(value, "bifrost.version")
    if candidate.startswith("v"):
        candidate = candidate[1:]
    if _SEMVER.fullmatch(candidate) is None:
        raise BifrostCompatibilityError("invalid Bifrost compatibility version")
    return candidate


def _version_key(value: str) -> tuple[int, int, int]:
    return tuple(int(part) for part in value.split("."))  # type: ignore[return-value]


def _parse_range(value: Any) -> tuple[str, str]:
    candidate = _required_string(value, "compatibility_range")
    match = _RANGE.fullmatch(candidate)
    if match is None:
        raise BifrostCompatibilityError("invalid Bifrost compatibility range")
    minimum = normalize_version(match.group("minimum"))
    maximum = normalize_version(match.group("maximum"))
    if _version_key(minimum) > _version_key(maximum):
        raise BifrostCompatibilityError("Bifrost compatibility range is inverted")
    return minimum, maximum


def version_in_range(version: Any, compatibility_range: Any) -> bool:
    """Return whether a runtime version is covered by an inclusive range."""
    normalized = normalize_version(version)
    minimum, maximum = _parse_range(compatibility_range)
    return _version_key(minimum) <= _version_key(normalized) <= _version_key(maximum)


def _validate_revision(value: Any, field: str) -> str:
    revision = _required_string(value, field)
    if _REVISION.fullmatch(revision) is None or set(revision) == {"0"}:
        raise BifrostCompatibilityError(f"invalid Bifrost source revision: {field}")
    return revision


def _validate_go(value: Any, field: str) -> str:
    go_version = _required_string(value, field)
    if _GO_VERSION.fullmatch(go_version) is None:
        raise BifrostCompatibilityError(
            f"invalid Bifrost Go toolchain version: {field}"
        )
    return go_version


def validate_compatibility(metadata: Any) -> dict[str, Any]:
    """Validate a range matrix, failing closed on ambiguity or incomplete proof."""
    if not isinstance(metadata, dict):
        raise BifrostCompatibilityError(
            "Bifrost compatibility metadata must be an object"
        )
    if metadata.get("plugin") != PLUGIN_NAME:
        raise BifrostCompatibilityError(
            "Bifrost compatibility metadata names an unexpected plugin"
        )
    if metadata.get("schema_version") != SCHEMA_VERSION:
        raise BifrostCompatibilityError(
            "unsupported Bifrost compatibility schema version"
        )
    if metadata.get("source_repository") != BIFROST_REPOSITORY:
        raise BifrostCompatibilityError(
            "Bifrost compatibility source repository is invalid"
        )

    variants = metadata.get("variants")
    if not isinstance(variants, list) or not variants:
        raise BifrostCompatibilityError("Bifrost compatibility ranges are missing")

    ids: set[str] = set()
    build_revisions: set[str] = set()
    tested_versions: set[str] = set()
    artifacts: set[str] = set()
    ranges: list[tuple[tuple[int, int, int], tuple[int, int, int]]] = []
    host_keys: set[tuple[str, str, str, str]] = set()
    for variant in variants:
        if not isinstance(variant, dict):
            raise BifrostCompatibilityError("Bifrost compatibility range is invalid")
        range_id = _required_string(variant.get("id"), "id")
        if range_id in ids:
            raise BifrostCompatibilityError("duplicate Bifrost compatibility range id")
        ids.add(range_id)
        minimum, maximum = _parse_range(variant.get("compatibility_range"))
        range_key = (_version_key(minimum), _version_key(maximum))
        if any(
            range_key[0] <= other[1] and other[0] <= range_key[1] for other in ranges
        ):
            raise BifrostCompatibilityError(
                "overlapping Bifrost compatibility ranges are ambiguous"
            )
        ranges.append(range_key)

        bifrost = variant.get("bifrost")
        toolchain = variant.get("toolchain")
        platforms = variant.get("platforms")
        tested_hosts = variant.get("tested_hosts")
        unsupported = variant.get("unsupported")
        requirements = variant.get("runtime_requirements")
        if not isinstance(bifrost, dict) or not isinstance(toolchain, dict):
            raise BifrostCompatibilityError("Bifrost compatibility range is incomplete")
        if not isinstance(platforms, list) or not platforms:
            raise BifrostCompatibilityError(
                "Bifrost compatibility platforms are missing"
            )
        if not isinstance(tested_hosts, list) or not tested_hosts:
            raise BifrostCompatibilityError(
                "each Bifrost range needs at least one tested host"
            )
        if minimum != maximum and len(tested_hosts) < 2:
            raise BifrostCompatibilityError(
                "a non-exact Bifrost range needs at least two tested hosts"
            )
        if not isinstance(unsupported, list) or not isinstance(requirements, list):
            raise BifrostCompatibilityError(
                "Bifrost compatibility range lists are invalid"
            )

        build_version = normalize_version(bifrost.get("version"))
        build_revision = _validate_revision(bifrost.get("revision"), "bifrost.revision")
        go_version = _validate_go(toolchain.get("go"), "toolchain.go")
        if not version_in_range(build_version, variant["compatibility_range"]):
            raise BifrostCompatibilityError(
                "Bifrost build source is outside its compatibility range"
            )
        if bifrost.get("hook_contract") != EXPECTED_HOOK_CONTRACT:
            raise BifrostCompatibilityError("unsupported Bifrost hook contract")
        if bifrost.get("build_mode") != "dynamic-plugin":
            raise BifrostCompatibilityError("unsupported Bifrost build mode")
        if build_revision in build_revisions:
            raise BifrostCompatibilityError("duplicate Bifrost build revision")
        build_revisions.add(build_revision)

        local_hosts: set[str] = set()
        for host in tested_hosts:
            if not isinstance(host, dict):
                raise BifrostCompatibilityError("Bifrost tested host is invalid")
            host_version = normalize_version(host.get("version"))
            host_revision = _validate_revision(host.get("revision"), "host.revision")
            host_go = _validate_go(host.get("go"), "host.go")
            if not version_in_range(host_version, variant["compatibility_range"]):
                raise BifrostCompatibilityError(
                    "Bifrost tested host is outside its compatibility range"
                )
            if host_go != go_version:
                raise BifrostCompatibilityError(
                    "Bifrost host and plugin Go toolchains differ"
                )
            if minimum == maximum and (
                host_version != build_version or host_revision != build_revision
            ):
                raise BifrostCompatibilityError(
                    "an exact Bifrost range must test its exact build source"
                )
            if host_version in local_hosts or host_version in tested_versions:
                raise BifrostCompatibilityError("duplicate Bifrost tested host version")
            local_hosts.add(host_version)
            tested_versions.add(host_version)

        supported_keys: set[tuple[str, str, str]] = set()
        for platform in platforms:
            if not isinstance(platform, dict):
                raise BifrostCompatibilityError(
                    "Bifrost compatibility platform entry is invalid"
                )
            os_name = _required_string(platform.get("os"), "platform.os")
            architecture = _required_string(
                platform.get("architecture"), "platform.architecture"
            )
            libc = _required_string(platform.get("libc"), "platform.libc")
            host = (os_name, architecture, libc)
            if host not in {
                ("linux", "amd64", "glibc"),
                ("linux", "arm64", "glibc"),
            }:
                raise BifrostCompatibilityError(
                    "unsupported Bifrost platform combination"
                )
            if host in supported_keys:
                raise BifrostCompatibilityError("duplicate Bifrost host tuple")
            supported_keys.add(host)
            host_key = (range_id, os_name, architecture, libc)
            if host_key in host_keys:
                raise BifrostCompatibilityError("duplicate Bifrost host tuple")
            host_keys.add(host_key)
            artifact = _required_string(platform.get("artifact"), "platform.artifact")
            expected = (
                f"ai-guardian-bifrost-range-{minimum}-{maximum}-r{build_revision}-"
                f"go{go_version}-linux-{architecture}.so"
            )
            if artifact in artifacts:
                raise BifrostCompatibilityError("duplicate Bifrost artifact")
            if artifact != expected or _ARTIFACT.fullmatch(artifact) is None:
                raise BifrostCompatibilityError("invalid Bifrost artifact identity")
            artifacts.add(artifact)
            if "priority" in platform and not isinstance(platform["priority"], str):
                raise BifrostCompatibilityError("invalid Bifrost platform priority")

        unsupported_keys: set[tuple[str, str, str]] = set()
        for entry in unsupported:
            if not isinstance(entry, dict):
                raise BifrostCompatibilityError(
                    "Bifrost unsupported platform entry is invalid"
                )
            os_name = _required_string(entry.get("os"), "unsupported.os")
            architecture = _required_string(
                entry.get("architecture"), "unsupported.architecture"
            )
            libc = _required_string(entry.get("libc"), "unsupported.libc")
            host = (os_name, architecture, libc)
            if host in supported_keys or host in unsupported_keys:
                raise BifrostCompatibilityError(
                    "duplicate or overlapping Bifrost host tuple"
                )
            unsupported_keys.add(host)
            _required_string(entry.get("reason"), "unsupported.reason")

        if not requirements or any(
            not isinstance(requirement, str) or not requirement
            for requirement in requirements
        ):
            raise BifrostCompatibilityError("invalid Bifrost runtime requirements")

    if not tested_versions:
        raise BifrostCompatibilityError(
            "at least one independently tested Bifrost version is required"
        )
    return metadata


def artifact_bindings(metadata: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Return the complete release binding for every plugin and sidecar asset."""
    validated = validate_compatibility(dict(metadata))
    bindings: dict[str, dict[str, Any]] = {}
    for variant in validated["variants"]:
        bifrost = variant["bifrost"]
        toolchain = variant["toolchain"]
        common = {
            "range_id": str(variant["id"]),
            "compatibility_range": str(variant["compatibility_range"]),
            "bifrost_build_version": str(bifrost["version"]),
            "bifrost_build_revision": str(bifrost["revision"]),
            "go_version": str(toolchain["go"]),
            "tested_hosts": [dict(host) for host in variant["tested_hosts"]],
        }
        for platform in variant["platforms"]:
            artifact = str(platform["artifact"])
            binding = {
                **common,
                "os": str(platform["os"]),
                "architecture": str(platform["architecture"]),
                "libc": str(platform["libc"]),
                "artifact": artifact,
                "asset_kind": "bifrost",
            }
            bindings[artifact] = binding
            bindings[f"{artifact}.sha256"] = {
                **binding,
                "asset_kind": "bifrost-checksum",
            }
    return bindings


def select_variant(
    metadata: Mapping[str, Any], requested_version: str | None
) -> dict[str, Any]:
    """Select one non-overlapping range before architecture selection."""
    validate_compatibility(dict(metadata))
    variants = metadata["variants"]
    if requested_version is None or not str(requested_version).strip():
        raise BifrostCompatibilityError(
            "an explicit or verified Bifrost version is required; architecture cannot select a range"
        )
    version = normalize_version(str(requested_version).strip())
    matches = [
        variant
        for variant in variants
        if version_in_range(version, variant["compatibility_range"])
    ]
    if len(matches) != 1:
        raise BifrostCompatibilityError(
            f"Bifrost version {version} is unsupported or covered by ambiguous ranges"
        )
    return dict(matches[0])


__all__ = [
    "BIFROST_REPOSITORY",
    "BifrostCompatibilityError",
    "EXPECTED_HOOK_CONTRACT",
    "PLUGIN_NAME",
    "SCHEMA_VERSION",
    "artifact_bindings",
    "normalize_version",
    "select_variant",
    "validate_compatibility",
    "version_in_range",
]
