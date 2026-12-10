"""Tests for the canonical persisted violation severity taxonomy."""

import pytest

from ai_guardian.constants import ViolationSeverity, normalize_violation_severity
from ai_guardian.violations.decision import PolicyDecision
from ai_guardian.violations.logger import ViolationLogger


def test_canonical_severity_values_are_ordered_and_public():
    assert tuple(severity.value for severity in ViolationSeverity) == (
        "critical",
        "high",
        "warning",
        "info",
        "none",
    )


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("critical", "critical"),
        ("fatal", "critical"),
        ("high", "high"),
        ("warning", "warning"),
        ("warn", "warning"),
        ("medium", "warning"),
        ("error", "warning"),
        ("info", "info"),
        ("notice", "info"),
        ("low", "info"),
        ("none", "none"),
        ("scanner supplied label", "warning"),
        (None, "warning"),
    ],
)
def test_normalize_violation_severity(value, expected):
    assert normalize_violation_severity(value) == expected


def test_normalize_violation_severity_supports_enum_and_default():
    assert normalize_violation_severity(ViolationSeverity.HIGH) == "high"
    assert normalize_violation_severity("unrecognized", default="none") == "none"


def test_policy_decision_serialization_normalizes_scanner_severity():
    decision = PolicyDecision(
        event="scan",
        decision="block",
        reason="security finding",
        severity="MEDIUM",
    ).to_dict()

    assert decision["severity"] == "warning"


def test_legacy_history_projection_normalizes_nested_severity():
    entry = {
        "severity": "low",
        "policy_decision": {"severity": "MEDIUM"},
    }

    projected = ViolationLogger._canonicalize_violation_entry(entry)

    assert projected["severity"] == "info"
    assert projected["policy_decision"]["severity"] == "warning"
    assert entry["severity"] == "low"

    nested_only = {"policy_decision": {"severity": "LOW"}}
    projected_nested_only = ViolationLogger._canonicalize_violation_entry(nested_only)
    assert projected_nested_only["policy_decision"]["severity"] == "info"
    assert nested_only["policy_decision"]["severity"] == "LOW"
