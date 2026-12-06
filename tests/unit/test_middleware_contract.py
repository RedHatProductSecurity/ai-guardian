"""Regression checks for the shared gateway middleware contract."""

import json
from pathlib import Path

ROOT = Path(__file__).parents[2]
CONTRACT = ROOT / "src/ai_guardian/middleware/contract.json"
FIXTURES = ROOT / "tests/fixtures/middleware_contract.json"


def test_contract_is_versioned_and_documents_adapter_boundaries():
    contract = json.loads(CONTRACT.read_text(encoding="utf-8"))

    assert contract["contract"] == "ai-guardian.middleware"
    assert contract["version"] == 1
    assert contract["failure"]["default"] == "block"
    assert contract["failure"]["explicit_daemon_denial_always"] == "block"
    assert contract["request"]["exclusion_scope"] == "transport_authentication_only"
    assert contract["verdicts"]["advisory_actions"] == ["warn", "log", "log-only"]
    assert contract["verdicts"]["findings_without_action_metadata"] == "block"
    assert set(contract["adapters"]) == {"openshell", "bifrost", "litellm"}


def test_shared_fixture_matrix_covers_required_outcomes():
    fixture = json.loads(FIXTURES.read_text(encoding="utf-8"))
    names = {case["name"] for case in fixture["cases"]}

    assert fixture["contract"] == "ai-guardian.middleware"
    assert fixture["version"] == 1
    assert names == {
        "allow",
        "deny",
        "pause",
        "daemon_unavailable",
        "malformed_verdict",
        "sensitive_field_exclusion",
    }


def test_content_fixture_preserves_application_fields_not_transport_credentials():
    fixture = json.loads(FIXTURES.read_text(encoding="utf-8"))
    boundary = next(
        case["request"]
        for case in fixture["cases"]
        if case["name"] == "sensitive_field_exclusion"
    )

    assert boundary["sanitized_content"] == boundary["content"]
    assert boundary["sanitized_content"]["client_secret"]
    assert set(boundary["transport"]).isdisjoint(boundary["sanitized_content"])
