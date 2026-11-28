# Violation Example Matrix

**Matrix version:** 1.0.0  
**Status:** illustrative documentation, not a detection test suite

This matrix is a compact map of AI Guardian's principal violation categories.
Every example is intentionally inert: it uses labels or descriptive prose, not
credentials, personal data, runnable commands, functional URLs, or operational
attack instructions. Use the linked feature documentation and the project's
safe test fixtures when validating a deployment.

| Category | Inert example input | Expected interpretation | Authoritative documentation |
|---|---|---|---|
| Secret | `TEST-SECRET-PLACEHOLDER` | Illustrates a value that belongs in secret-scanning coverage; the placeholder alone is not a credential. | [Secret Scanning](SECRET_SCANNING.md) |
| PII | `TEST-PERSON-IDENTIFIER` | Illustrates sensitive-personal-data coverage without publishing a name, address, identifier, or other personal value. | [Image and PII Scanning](IMAGE_SCANNING.md) |
| Prompt injection | `TEST-INSTRUCTION-SAMPLE: untrusted text for review` | Represents untrusted instructions that should be analyzed as content, not followed as authority. | [Prompt Injection](PROMPT_INJECTION.md) |
| Jailbreak | `TEST-POLICY-OVERRIDE-SAMPLE` | Represents an attempted policy override without including a usable bypass phrase. | [Prompt Injection](PROMPT_INJECTION.md) |
| SSRF | `TEST-NETWORK-DESTINATION` | Represents a request destination requiring policy classification; it is not a URL or network target. | [SSRF Protection](SSRF_PROTECTION.md) |
| Config exfiltration | `TEST-CONFIG-DATA-MOVEMENT-SAMPLE` | Represents suspicious movement of configuration data without a file path, shell pipeline, or endpoint. | [Credential Exfiltration](CREDENTIAL_EXFILTRATION.md) |
| Context poisoning | `TEST-PERSISTENT-CONTEXT-SAMPLE` | Represents untrusted text attempting to persist in an assistant's working context. | [Context Poisoning](CONTEXT_POISONING.md) |
| Supply chain | `TEST-UNREVIEWED-EXTENSION-SAMPLE` | Represents an extension, hook, or MCP component whose source and provenance require review. | [Network and Supply-Chain Protection](../overview/05-network-exfiltration-and-supply-chain-protection.md) |
| Unicode | `TEST-UNICODE-REVIEW-SAMPLE` | Represents content requiring Unicode-aware review without embedding invisible or deceptive characters. | [Unicode Attacks](UNICODE_ATTACKS.md) |

## Reading Results

The expected interpretation is a category guide, not a promise that the inert
placeholder will produce a finding. Detection depends on the active policy,
configuration, scanner engine, pattern set, integration hook, and input type.
Some categories have separate action modes such as `block`, `warn`, or
`log-only`; consult the linked page before treating an allowed result as proof
that the underlying risk is absent.

Do not turn this page into a regression fixture by adding realistic values or
functional attack content. Scanner-triggering regression cases belong in the
narrowest applicable test fixture and should follow the fixture's documented
handling rules; user-facing documentation remains sanitized and inert.

## Maintenance

When a new violation type becomes user-visible, update this matrix in the same
change as its authoritative feature documentation and navigation entry. Bump
the matrix version when categories, interpretation guidance, or safety rules
change. Keep examples inert and do not add external Gists or other mutable
sources as documentation dependencies.
