"""Strict versioned Bifrost compatibility matrix contracts."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest

from ai_guardian.bifrost_compatibility import (
    BifrostCompatibilityError,
    artifact_bindings,
    select_variant,
    validate_compatibility,
    version_in_range,
)

METADATA_PATH = (
    Path(__file__).resolve().parents[2] / "go/bifrost-middleware/compatibility.json"
)


@pytest.fixture()
def metadata():
    return json.loads(METADATA_PATH.read_text(encoding="utf-8"))


def test_matrix_has_one_qualified_range_and_unique_artifacts(metadata):
    validated = validate_compatibility(metadata)
    variants = validated["variants"]
    assert len(variants) == 1
    assert variants[0]["compatibility_range"] == ">=2.6.0,<=2.6.0"
    assert {item["version"] for item in variants[0]["tested_hosts"]} == {"2.6.0"}
    artifacts = [
        platform["artifact"]
        for variant in variants
        for platform in variant["platforms"]
    ]
    assert len(artifacts) == len(set(artifacts))


def test_selection_requires_version_before_architecture(metadata):
    with pytest.raises(BifrostCompatibilityError, match="explicit or verified"):
        select_variant(metadata, None)
    assert select_variant(metadata, "v2.6.0")["id"] == "bifrost-2.6.0"
    with pytest.raises(BifrostCompatibilityError, match="unsupported"):
        select_variant(metadata, "2.9.0")
    assert version_in_range("v2.6.0", ">=2.6.0,<=2.6.0")
    assert not version_in_range("2.7.0", ">=2.6.0,<=2.6.0")


def test_artifact_bindings_cover_every_plugin_and_sidecar(metadata):
    bindings = artifact_bindings(metadata)
    artifacts = [
        platform["artifact"]
        for variant in metadata["variants"]
        for platform in variant["platforms"]
    ]
    assert set(bindings) == {
        name for artifact in artifacts for name in (artifact, f"{artifact}.sha256")
    }
    assert {binding["bifrost_build_version"] for binding in bindings.values()} == {
        "2.6.0"
    }
    assert {
        host["version"]
        for binding in bindings.values()
        for host in binding["tested_hosts"]
    } == {"2.6.0"}


def test_range_with_one_tested_host_fails_closed(metadata):
    mutated = copy.deepcopy(metadata)
    mutated["variants"][0]["compatibility_range"] = ">=2.6.0,<=2.9.0"
    mutated["variants"][0]["tested_hosts"] = mutated["variants"][0]["tested_hosts"][:1]
    with pytest.raises(BifrostCompatibilityError, match="at least two"):
        validate_compatibility(mutated)


def test_exact_range_requires_the_exact_build_source(metadata):
    mutated = copy.deepcopy(metadata)
    mutated["variants"][0]["tested_hosts"][0]["revision"] = "a" * 40
    with pytest.raises(BifrostCompatibilityError, match="exact.*build source"):
        validate_compatibility(mutated)


@pytest.mark.parametrize(
    "mutation, message",
    [
        (
            lambda value: value["variants"][0]["tested_hosts"].append(
                copy.deepcopy(value["variants"][0]["tested_hosts"][0])
            ),
            "duplicate.*tested host",
        ),
        (
            lambda value: value["variants"][0]["platforms"].append(
                copy.deepcopy(value["variants"][0]["platforms"][0])
            ),
            "duplicate.*host tuple",
        ),
        (
            lambda value: value["variants"][0]["platforms"][1].update(
                artifact=value["variants"][0]["platforms"][0]["artifact"]
            ),
            "duplicate.*artifact",
        ),
    ],
)
def test_malformed_duplicate_entries_fail_closed(metadata, mutation, message):
    mutated = copy.deepcopy(metadata)
    mutation(mutated)
    with pytest.raises(BifrostCompatibilityError, match=message):
        validate_compatibility(mutated)


def test_unsupported_platform_cannot_overlap_supported_entry(metadata):
    mutated = copy.deepcopy(metadata)
    mutated["variants"][0]["unsupported"].append(
        {
            "os": "linux",
            "architecture": "amd64",
            "libc": "glibc",
            "reason": "ambiguous",
        }
    )
    with pytest.raises(BifrostCompatibilityError, match="overlapping"):
        validate_compatibility(mutated)


def test_overlapping_ranges_fail_closed(metadata):
    mutated = copy.deepcopy(metadata)
    overlapping = copy.deepcopy(mutated["variants"][0])
    overlapping["id"] = "overlap"
    overlapping["compatibility_range"] = ">=2.6.0,<=2.6.0"
    mutated["variants"].append(overlapping)
    with pytest.raises(BifrostCompatibilityError, match="overlapping"):
        validate_compatibility(mutated)
