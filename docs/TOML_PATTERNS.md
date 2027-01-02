# TOML Pattern Engine

AI Guardian ships with built-in detection rules stored in TOML files. Enabled
scanners load their bundled patterns automatically; no external pattern server
is required. Bundled rules do not imply that every scanner is enabled, and a
rule count is not a guarantee of coverage for every attack or credential.

## Zero-Config Usage

Enabled detection modules load the corresponding bundled patterns automatically:
- **Secret redaction** (PostToolUse) — loads `secrets.toml`
- **PII detection** — loads `pii.toml`
- **Prompt injection** — loads `prompt-injection.toml`
- **Unicode attacks** — loads `unicode.toml`
- **Config exfiltration** — loads `config-exfil.toml`
- **SSRF protection** — loads `ssrf.toml`
- **Context poisoning** - loads `context-poisoning.toml`
- **Supply-chain scanning** - loads `supply-chain.toml`
- **Offensive language** - loads the applicable `offensive-*.toml` files when enabled

## Scanner SDK Engine (Optional)

For the secret-scanning PreToolUse pipeline, `toml-patterns` is a built-in
Scanner SDK engine and is included by default when `secret_scanning.engines` is
omitted. An explicit engine list replaces that default; for example,
`["gitleaks"]` does not run `toml-patterns` in this pipeline. Use the engine
list to select it alone or alongside external scanners:

```json
{
  "secret_scanning": {
    "engines": ["toml-patterns"]
  }
}
```

Or use alongside external scanners:

```json
{
  "secret_scanning": {
    "engines": ["toml-patterns", "gitleaks"]
  }
}
```

## Bundled Pattern Files

The bundled files cover several scanners. The `toml-patterns` secret engine
loads `secrets.toml`, not every category in this table. Patterns are compiled
when loaded; the source files below are TOML, not precompiled artifacts.

| File | Category | Description |
|------|----------|-------------|
| `secrets.toml` | Secret detection | API keys, tokens, credentials, connection strings |
| `pii.toml` | PII detection | SSN, credit cards, phone numbers, email, passports |
| `prompt-injection.toml` | Prompt injection | Jailbreaks, instruction override, exfiltration |
| `unicode.toml` | Unicode attacks | Homoglyphs, zero-width chars, bidi overrides |
| `config-exfil.toml` | Config exfiltration | Credential theft via curl, wget, aws s3 |
| `ssrf.toml` | SSRF protection | Private/reserved IPs, cloud metadata, dangerous schemes |
| `context-poisoning.toml` | Context poisoning | Suspicious instructions in agent context files |
| `supply-chain.toml` | Supply-chain scanning | Dependency and installation risk patterns |
| `offensive-profanity.toml` | Offensive language | Profanity patterns |
| `offensive-slurs.toml` | Offensive language | Slur patterns |
| `offensive-inclusive-language.toml` | Offensive language | Inclusive-language checks |

`stopwords.toml` contains shared secret-filtering data rather than another
secret-detection engine. Use `ai-guardian patterns list` to inspect the current
pattern inventory instead of relying on a fixed total in this guide.

### StackRadar API tokens

The bundled secret engine recognizes StackRadar API tokens (`sr_api_` followed
by 43 base62 characters). The last six characters are the left-padded base62
encoding of the unsigned IEEE CRC32 of the first 37 body characters. The
`stackradar_checksum` post-match validator verifies that checksum locally, so
invalid checksum mutations are ignored without sending a token to StackRadar.
The same rule is used by normal PostToolUse redaction.

| Rule ID | Credential |
|---------|------------|
| `stackradar-api-token` | StackRadar API token |

**Source:** [StackRadar API token documentation](https://stackradar.com/docs/api-tokens/#what-a-token-looks-like).
The detection logic is independently authored; no live validation requests are
performed.

### NuGet V4 and prefixed Sonar credentials

The bundled secret engine recognizes standalone NuGet V4 API keys and Sonar
user, project-analysis, and global-analysis tokens (#2558). Assignment context
is not required. Each type has its own rule attribution:

| Rule ID | Credential |
|---------|------------|
| `nuget-api-key` | NuGet V4 API key |
| `sonar-user-token` | Sonar user token |
| `sonar-project-analysis-token` | Sonar project-analysis token |
| `sonar-global-analysis-token` | Sonar global-analysis token |

These rules use bounded service-specific formats, ASCII case handling, and
token boundaries rather than broadening generic hexadecimal/base64 detection.
NuGet recognition follows the separately encoded identifier/password layout
and fixed-bit constraints. Sonar recognition covers the three distinctive
prefixes and the compatible source's fixed-length extended alphabet. Existing
entropy and placeholder filtering remains in effect. The same bundled patterns
also mask these values in normal PostToolUse secret redaction.

Legacy unprefixed Sonar values and Kong Konnect formats are not added by this
change. Generic assignment rules and independently configured external engines
retain their existing behavior. No dependency, configuration option, or live
credential verifier is added.

**Sources and licenses:**

- NuGet layout: [NuGetGallery `ApiKeyV4.cs`](https://github.com/NuGet/NuGetGallery/blob/63b66c98287c61c7e00fe6aefaff86c0d73ba157/src/NuGetGallery.Services/Authentication/ApiKeyV4.cs)
  (Apache-2.0); [NuGet scoped API key documentation](https://learn.microsoft.com/en-us/nuget/nuget-org/scoped-api-keys).
- Compatible pattern research: [Betterleaks NuGet addition](https://github.com/betterleaks/betterleaks/commit/340b2455ac7e0409d97c85eadefa7c2035b59bda),
  [Sonar rule](https://github.com/betterleaks/betterleaks/blob/c613797a684337a014168063577bb6fa6e3b6296/cmd/generate/config/rules/sonar.go),
  and [alphabet definition](https://github.com/betterleaks/betterleaks/blob/c613797a684337a014168063577bb6fa6e3b6296/cmd/generate/config/utils/patterns.go)
  (MIT); [SonarSource token documentation](https://docs.sonarsource.com/sonarqube-server/user-guide/managing-tokens).
  No AGPL detector implementation or patterns were used.

**Regression evidence:** `tests/unit/test_nuget_sonar_patterns.py` uses
deterministic, unissued fixtures, including vendor-layout NuGet values, quoted
and CLI/configuration contexts, malformed alphabets, fixed bits, lengths, and
identifier boundaries. A committed corpus of 20 legitimate build, analysis,
code, and documentation samples plus 200 deterministic checksums/base32
identifiers produces **0/220 false positives** with the default bundled engine
(target: <1%). This is a bounded regression corpus, not a population-wide
false-positive estimate. The complete PostToolUse secret UX contract also
checks scanner-runner blocking and normal redaction with explicit isolated
configuration. Tests never issue credentials or send verification requests.
The smoke-test workflow and the Python 3.10–3.14 fresh-install release gate also
check all four synthetic standalone values against the installed bundled engine.

## Match Types

TOML rules support five match types:

| Type | Use Case | Example |
|------|----------|---------|
| `regex` | Secrets, PII, prompt injection | `regex = '''(sk-[A-Za-z0-9]{20,})'''` |
| `literal` | Homoglyph character mappings | `source = "а"`, `target = "a"` |
| `cidr` | SSRF IP ranges | `cidr = "10.0.0.0/8"` |
| `range` | Unicode codepoint ranges | `start = 917504`, `end = 917631` |
| `glob` | File ignore patterns | `glob = "**/node_modules/**"` |

## TOML Rule Format

```toml
[[rules]]
id = "openai-api-key"
match_type = "regex"
regex = '''(sk-[A-Za-z0-9]{20,})'''
redaction_strategy = "preserve_prefix_suffix"
description = "OpenAI API Key"
keywords = ["sk-"]
```

### Common Fields

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Unique rule identifier |
| `match_type` | Yes | One of: regex, literal, cidr, range, glob |
| `description` | No | Human-readable description |
| `tier` | No | `immutable` or `overridable` (for pattern server merge) |
| `redaction_strategy` | No | How to mask matched text (secrets/PII only) |
| `validation` | No | Post-match validator, such as `luhn`, `iban`, `token_not_placeholder`, or `stackradar_checksum` |
| `keywords` | No | Keyword pre-filter — rule only runs if content contains a keyword |
| `entropy` | No | Minimum Shannon entropy for matched text (rejects low-entropy matches) |
| `pii_type` | No | PII category for `scan_pii.types` filtering |
| `group` | No | Confidence group for prompt injection rules |
| `skip_file_types` | No | Array of file extensions to skip for this rule (e.g., `[".py", ".go"]`). The scanner executor skips the rule entirely when the scanned file matches any listed extension. |
| `token_prefixes` | No | Array of known token prefixes for prefix-based detection (e.g., `["sk-or-", "hvs.", "AIza"]`). Used for fast prefix matching separate from keyword pre-filtering. |

## Pattern Servers

Supported scanner sections can load remote patterns in addition to bundled
rules. Remote bundles are a supply-chain dependency: endpoint trust and the
configured SHA-256 pin must be verified before use. The examples below show
section structure, not a deployment-ready trusted server configuration. See
[Pattern Server configuration](PATTERN_SERVER.md#configuration-options) for the
supported fields and bundle-integrity requirements.

### Secret Scanning

```json
{
  "secret_scanning": {
    "pattern_server": {
      "url": "https://patterns.company.com/secrets",
      "auth": { "token_env": "PATTERN_TOKEN" }
    }
  }
}
```

### PII Detection (v1.9.0+)

PII patterns support the same pattern server architecture. The server must return a TOML file with `[[rules]]` in ai-guardian native format (with `pii_type` fields).

```json
{
  "scan_pii": {
    "pattern_server": {
      "url": "https://pii-patterns.company.com",
      "patterns_endpoint": "/patterns/pii/v1",
      "auth": { "method": "bearer", "token_env": "PII_PATTERNS_TOKEN" },
      "cache": { "refresh_interval_hours": 168, "expire_after_hours": 720 }
    }
  }
}
```

**Server response format** — the endpoint must return a TOML file with `[[rules]]`. Each rule needs `id`, `match_type`, `regex`, `pii_type`, and optionally `redaction_strategy` and `validation`:

```toml
# Example PII pattern server response
# Extends bundled pii.toml with locale-specific patterns

[[rules]]
id = "pii-french-phone"
match_type = "regex"
description = "French phone number"
regex = '''(?:(?:\+33|0033|0)\s?[1-9])(?:[\s.-]?\d{2}){4}'''
redaction_strategy = "full_redact"
pii_type = "phone"

[[rules]]
id = "pii-german-iban"
match_type = "regex"
description = "German IBAN"
regex = '''\bDE\d{2}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{4}\s?\d{2}\b'''
redaction_strategy = "iban"
pii_type = "iban"
validation = "iban"

[[rules]]
id = "pii-french-name-context"
match_type = "regex"
description = "French contextual name pattern"
regex = '''(?i)(?:je m'appelle|mon nom est|prénom|nom)\s*:?\s*([A-ZÀ-Ö][a-zà-ö]+)'''
redaction_strategy = "full_redact"
pii_type = "person"
re2_compat = false
```

**Key fields:**

| Field | Required | Description |
|-------|----------|-------------|
| `id` | Yes | Unique identifier — matching `id` overrides the bundled default |
| `match_type` | Yes | Must be `regex` for PII patterns |
| `regex` | Yes | Python regex pattern (use triple-quotes for readability) |
| `pii_type` | Yes | Category for `scan_pii.pii_types` filtering |
| `redaction_strategy` | No | `full_redact` (default), `credit_card`, `pii_email`, `iban`, `canada_sin` |
| `validation` | No | Post-match validator: `credit_card` (Luhn + IIN) or `iban` (mod-97) |
| `re2_compat` | No | Set `false` for patterns using lookbehinds or other Python-only features |

**Merge strategy**: Server rules with matching `id` override bundled defaults; new rules are appended. Set `metadata.override_mode` to `"replace"` in the server response to replace all defaults instead of extending.

**Note**: No public PII pattern servers exist today. Projects like [PrivAiTe](https://github.com/crp4222/PrivAiTe) provide contextual PII patterns in YAML format — these could be converted to the TOML format above and served via a custom endpoint, but PrivAiTe itself is not a pattern server. [privaite-bench](https://github.com/crp4222/privaite-bench) provides 75 test documents across 5 languages that could be used to validate detection quality.

### Supported Formats

| Format | Description |
|--------|-------------|
| `ai-guardian` | Native format (same as bundled TOML files) |
| `gitleaks` | Gitleaks TOML format (Go RE2 regex, auto-converted) |

The existing singular `pattern_server` key continues to work (treated as a single-entry array with `gitleaks` format).

## False Positive Reduction

Three built-in mechanisms reduce false positives in secret detection (v1.12.0+):

### Keyword Pre-filter

TOML rules can declare `keywords` — strings that must appear in the content for the rule to fire. If no keyword is found, the regex is skipped entirely. This improves performance and prevents spurious matches.

```toml
[[rules]]
id = "openai-api-key"
regex = '''(sk-[A-Za-z0-9]{20,})'''
keywords = ["sk-"]  # Only run regex if "sk-" appears in content
```

Keyword matching is case-insensitive. Rules without `keywords` run against all content.

### Entropy Filtering

Shannon entropy measures the randomness of a string. Real API keys and tokens are generated with high entropy (cryptographically random), while placeholders and test values have low entropy.

| Entropy | Meaning | Example |
|---------|---------|---------|
| 0.0 | All identical characters | `XXXXXXXXXXXXXXXXXXXX` |
| ~1.0 | Two characters, equal frequency | `abababababababababab` |
| ~3.3 | Lowercase alphabet, uniform | `abcdefghijklmnopqrst` |
| ~4.7 | Full alphanumeric, uniform | `aB3kQ9xLm7Zy2pR4wE6t` |
| ~5.2+ | Alphanumeric + special chars | `k#9Lm!xQ2@pR$w7&zN5` |

**Per-rule threshold** — set `entropy` in the TOML rule to reject low-entropy matches:

```toml
[[rules]]
id = "generic-api-key"
regex = '''(?i)api[_-]?key\s*[:=]\s*['"]?([A-Za-z0-9]{20,})['"]?'''
entropy = 3.0  # Reject matches below 3.0 bits/char
```

**Global threshold** — set `min_entropy` in `ai-guardian.json` to apply to all secret rules:

```json
{
  "secret_scanning": {
    "min_entropy": 3.0
  }
}
```

Default: `3.0`. Per-rule `entropy` fields in TOML rules are checked first (in the pattern cache). The global `min_entropy` is checked afterward (in the scanner). Both must pass for a finding to survive. Set to `null` to disable the global check.

### Stopwords

Stopwords are common placeholder words found in test values, documentation examples, and template code. When a matched secret contains a stopword (case-insensitive substring match), the finding is suppressed.

**Bundled stopwords** are always active and include:
`example`, `test`, `sample`, `placeholder`, `dummy`, `fake`, `mock`, `changeme`, `replace`, `insert`, `your`, `todo`, `fixme`, `temp`, `demo`, `default`, `undefined`, `REPLACE_ME`, `YOUR_API_KEY`, `YOUR_SECRET`, `YOUR_TOKEN`, and more.

**User-configured stopwords** are merged with (never replacing) the bundled list:

```json
{
  "secret_scanning": {
    "stopwords": ["mycompany_test", "staging_key"]
  }
}
```

Minimum word length: 3 characters. Words shorter than 3 characters are silently ignored.

Stopwords only filter **secret** findings — PII findings are never affected by stopwords.

### Configuration via Console

The Web Console (`ai-guardian console`, with `tui` retained as a CLI alias)
includes a **False Positive Filtering** section where you can:
- Set or disable the global minimum entropy threshold
- View the bundled stopwords count
- Add or remove user stopwords

## How It Works

1. **Load**: TOML files are parsed at startup (or on config reload)
2. **Compile**: All patterns are compiled into Python objects (regex, IP networks, dict lookups)
3. **Cache**: Compiled matchers are held in memory via `PatternCache`
4. **Scan**: Each hook call uses the pre-compiled cache — no parsing or compilation per request

The same compiled cache serves detection (PreToolUse), redaction (PostToolUse), and prompt scanning (UserPromptSubmit).

## RE2 Compatibility

Patterns are validated for Go RE2 compatibility at load time. Patterns using Python-only regex features are rejected with a warning:

- `\p{L}` (Unicode property escapes) — not supported in RE2
- `(?<=...)` (lookbehinds) — not supported in RE2
- `(?>...)` (atomic groups) — not supported in RE2

Rules can opt out of RE2 validation with `re2_compat = false` (used by some PII patterns that require lookbehinds).

## Performance

| Metric | toml-patterns | External scanner (gitleaks) |
|--------|---------------|----------------------------|
| Scan latency | ~1-5ms | ~50-100ms |
| Binary required | No | Yes |
| Startup cost | One-time TOML parse + compile | None per scan |
| Memory | Compiled regex cache | None |

## Relationship to Other Engines

The `toml-patterns` engine is **additive** — it does not replace gitleaks or betterleaks:

- **gitleaks**: Subprocess-based, uses its own pattern server, unchanged
- **betterleaks**: Subprocess-based, uses built-in rules, unchanged
- **toml-patterns**: In-process Python, uses bundled TOML + optional pattern servers

All engines can be used together via the `engines` list. The scanning strategy (`first-match`, `any-match`, `consensus`) determines how results are combined.
