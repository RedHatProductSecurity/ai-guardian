"""Offline format, redaction, and bounded false-positive coverage for #2943."""

import json
from pathlib import Path

import pytest

from ai_guardian.scanners.secret_redactor import SecretRedactor
from ai_guardian.scanners.toml_patterns import TomlPatternsScanner
from tests.fixtures.research_secret_tokens import ISSUE_2943_CASES


@pytest.fixture(scope="module")
def scanner():
    return TomlPatternsScanner()


@pytest.mark.parametrize("rule_id,description,token", ISSUE_2943_CASES)
@pytest.mark.parametrize(
    "template",
    (
        "{}",
        "'{}'",
        '"{}"',
        '{{"credential": "{}"}}',
        "credential: {}",
        "SERVICE_API_KEY={}",
    ),
)
def test_complete_detection_and_full_redaction(
    scanner, rule_id, description, token, template
):
    text = template.format(token)
    findings = [item for item in scanner.scan(text) if item.rule_id == rule_id]
    assert len(findings) == 1
    assert findings[0].matched_text == token
    assert findings[0].description == description
    assert findings[0].category == "secrets"

    redactor = SecretRedactor(
        config={"enabled": True, "log_redactions": False},
        pii_config={"enabled": False},
    )
    result = redactor.redact(text)
    assert token not in result["redacted_text"]
    assert token[8:-4] not in result["redacted_text"]
    # Generic assignment redaction runs first and retains its existing metadata.
    replacement = (
        "[HIDDEN]"
        if template == "SERVICE_API_KEY={}"
        else f"[HIDDEN {description.upper()}]"
    )
    assert result["redacted_text"] == template.format(replacement)


@pytest.mark.parametrize("rule_id,description,token", ISSUE_2943_CASES)
@pytest.mark.parametrize(
    "mutation",
    (
        "short",
        "long",
        "wrong-prefix",
        "invalid-character",
        "leading-letter",
        "leading-underscore",
        "leading-hyphen",
        "trailing-underscore",
        "trailing-hyphen",
        "unicode-identifier",
    ),
)
def test_malformed_or_embedded_tokens_are_not_detected(
    scanner, rule_id, description, token, mutation
):
    malformed = {
        "short": token[:-1],
        "long": token + "a",
        "wrong-prefix": "wrong_" + token.split("_", 1)[-1],
        "invalid-character": token[:-2] + "!" + token[-1],
        "leading-letter": "a" + token,
        "leading-underscore": "_" + token,
        "leading-hyphen": "-" + token,
        "trailing-underscore": token + "_",
        "trailing-hyphen": token + "-",
        "unicode-identifier": "\u00e9" + token,
    }[mutation]
    assert not any(item.rule_id == rule_id for item in scanner.scan(malformed))


@pytest.mark.parametrize(
    "prefix,length", (("cal_live_", 32), ("jina_", 60), ("dtn_", 64), ("tvly-", 32))
)
def test_documentation_placeholders_are_not_detected(scanner, prefix, length):
    placeholder = (
        "YOUR_KEY_" + "A" * (length - len("YOUR_KEY_"))
        if prefix in {"jina_", "tvly-"}
        else "0" * length
    )
    for body in ("<redacted>", "${API_KEY}", placeholder, "x" * length):
        assert scanner.scan(prefix + body) == []


@pytest.mark.parametrize("rule_id,description,token", ISSUE_2943_CASES[:3])
def test_case_sensitive_hex_and_prefixes(scanner, rule_id, description, token):
    assert not any(item.rule_id == rule_id for item in scanner.scan(token.upper()))
    if rule_id != "jina-ai-api-key":
        malformed = token[:-1] + "G"
        assert not any(item.rule_id == rule_id for item in scanner.scan(malformed))


def test_candidate_false_positive_rate_on_legitimate_corpus(scanner):
    """Measure matches on benign fixtures, source, and documentation files."""
    root = Path(__file__).parents[2]
    corpus = json.loads(
        (root / "tests/fixtures/nuget_sonar_benign.json").read_text(encoding="utf-8")
    )
    corpus.extend(
        {
            "name": str(path.relative_to(root)),
            "content": path.read_text(encoding="utf-8"),
        }
        for path in sorted(
            [
                *root.joinpath("src/ai_guardian").rglob("*.py"),
                root / "CHANGELOG.md",
                root / "docs/security/SECRET_SCANNING.md",
            ]
        )
    )
    rule_ids = {case[0] for case in ISSUE_2943_CASES}
    rules = [
        rule
        for rule in scanner._cache.get_rules(category="secrets")
        if rule.id in rule_ids
    ]
    assert len(rules) == 4
    false_positives = [
        item["name"]
        for item in corpus
        if any(rule.compiled.search(item["content"]) for rule in rules)
    ]
    assert len(corpus) >= 100
    print(f"Candidate corpus: {len(false_positives)}/{len(corpus)} documents matched")
    assert len(false_positives) / len(corpus) < 0.01, false_positives
    assert false_positives == []
