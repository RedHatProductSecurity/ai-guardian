"""UX contract for privacy-safe explanations of allowed findings (#3075)."""

from ai_guardian.violations.decision import safe_violation_outcome


def test_allowed_finding_exposes_reason_without_sensitive_context():
    """USER EXPERIENCE: allowed findings explain the policy path safely."""
    outcome = safe_violation_outcome(
        "allow",
        "redacted",
        context={"policy_downgrade": True},
    )

    assert outcome == {
        "action_taken": "allow",
        "redaction_status": "redacted",
        "allow_reason": "policy_downgrade",
    }
    assert "matched_text" not in outcome
    assert "command" not in outcome


def test_legacy_or_unknown_allow_provenance_is_explicit():
    """USER EXPERIENCE: records without provenance do not guess a reason."""
    assert (
        safe_violation_outcome("allow", allow_reason="untrusted text")["allow_reason"]
        == "unknown"
    )
