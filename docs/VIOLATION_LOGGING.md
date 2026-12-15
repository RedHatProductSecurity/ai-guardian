# Violation Logging

AI Guardian records blocked operations in JSONL for security review. Sensitive
secret and personal-data findings use a minimal, privacy-preserving audit record;
other violation types retain their normal event details.

## What is Violation Logging?

**Violation Logging** automatically records when AI Guardian blocks an operation:
- 📝 **Privacy-aware audit trail** - Blocked actions are logged with sensitive findings minimized
- 🔍 **Security insights** - Understand attack patterns
- ✅ **Compliance proof** - Evidence of security controls
- 🐛 **Debug assistance** - Troubleshoot false positives

All logs use **JSONL format** (JSON Lines) - one JSON object per line for easy parsing and streaming.

> **Note:** SARIF format is available for secret scanning results via `ai-guardian scan --sarif-output`.

## Canonical Severity Taxonomy

Persisted violations and policy-decision projections use one canonical,
lowercase vocabulary:

| Severity | Meaning |
|----------|---------|
| `critical` | Immediate, highest-impact security finding |
| `high` | Significant security finding that normally requires blocking or prompt review |
| `warning` | Actionable finding with lower impact or a non-blocking policy outcome |
| `info` | Informational finding or advisory result |
| `none` | No finding; used for clean policy decisions and scan results only |

Scanner-specific labels are normalized at violation boundaries: `medium` and
`error` become `warning`, while `low` becomes `info`. Unknown labels also use
`warning`. Scanner threshold and audit-finding fields retain their own
scanner-specific vocabularies and are not persisted violation severities.

---

## What Gets Logged

Every time AI Guardian blocks something, it creates a log entry:

| Violation Type | What Triggered It | Log Details |
|----------------|-------------------|-------------|
| **Tool Permission** | Blocked command execution | Tool name and policy rule; a bounded, sanitized source command only when no usable file path is available |
| **Directory Blocking** | Restricted path access | File path, requested operation |
| **Secret / PII Finding** | Secret or personal data detected | Generic category, severity, effective action, redaction status, ID, timestamp, and an optional verified file path/position or fixed source-context label; no matched values, snippets, detector details, or original subtype |
| **Command Credential** | Literal credential in a supported command argument, or incomplete command analysis | Fixed option/classification labels and argument positions only; no argument values or full command |
| **Secret Redaction** | Secret masked in output | Effective action, redaction status, secret type, masking strategy, and an optional sanitized command fallback when no usable file path is available |
| **Prompt Injection** | Malicious prompt detected | Pattern matched, confidence score |
| **SSRF Protection** | Dangerous network request | URL, reason (private IP, metadata, etc.) |
| **Config File Threat** | Exfiltration in config file | Pattern, file, line/column number |
| **Unicode Attack** | Hidden characters detected | Character type, line/column position, Unicode code point |

---

## Log File Location

Logs are stored in your AI Guardian state directory:

```
~/.local/state/ai-guardian/violations.jsonl
```

**Format:** JSONL (one JSON object per line)

**Retention:** Last 1000 entries (configurable), 30 days max (configurable)

---

## Log Format

Each violation is logged as a single JSON object per line (JSONL format).

### Unified Policy Decision

Standard entries include a `policy_decision` object. Its versioned schema is defined
in `src/ai_guardian/schemas/policy-decision.schema.json` and is shared by hook,
MCP, SDK, daemon, scanner, and external-inspector paths.

```json
{
  "schema_version": "1.0",
  "timestamp": "2026-09-22T12:00:00Z",
  "event": "PreToolUse",
  "decision": "block",
  "reason": "secret detected",
  "severity": "high",
  "confidence": 0.99,
  "policy_version": "ai-guardian/1.19.0-dev",
  "source": "secret_scanning",
  "agent": "claude_code",
  "repository": "/home/user/projects/example",
  "correlation_id": "agent-run-123",
  "latency_ms": 12.4,
  "violation_id": "viol_1234abcd",
  "violation_type": "secret_detected",
  "rule_id": "generic-api-key"
}
```

The object contains policy metadata only. Raw commands, matched text, snippets,
and scanner payloads are excluded by default. The correlation ID uses an
explicit run ID when available, then the session ID or tool-use ID, so related
checks can be grouped without copying agent content.

New violation records also include two fixed-vocabulary top-level outcome fields:

| Field | Values | Meaning |
|-------|--------|---------|
| `action_taken` | `block`, `warn`, `log`, `allow`, `unknown` | Effective disposition after applicable policy and user decisions. `unknown` is used when the final disposition cannot be established. |
| `redaction_status` | `redacted`, `not_redacted`, `not_applicable`, `unknown` | Whether a sensitive value was replaced before the relevant content was passed on. |
| `allow_reason` | `ask_allow_once`, `ask_allow_always`, `source_annotation`, `ignore_file`, `allowlist`, `policy_downgrade`, `redacted_and_allowed`, `policy_allow`, `unknown` | Why an allowed finding continued. The value is fixed and contains no matched content or configuration text. |

These fields describe the completed hook outcome, not just the scanner's
configured mode. A PostToolUse finding that is successfully sanitized records
`action_taken: "allow"` and `redaction_status: "redacted"`; a blocked output
records `block` and `not_redacted`. Ask-mode approvals and non-blocking policy
 overrides are reflected in the effective action. `allow_reason` uses this
precedence when multiple signals apply: Ask-mode decision, source annotation,
ignore file, allowlist, policy downgrade, redaction-before-allow, then generic
policy allow. Sensitive records retain only these validated labels alongside
their existing minimal safe locators. The
Web Console list and Details views show non-interactive rounded badges; the
legacy `ai-guardian tui` command opens the same Console. The terminal
`ai-guardian violations` listing shows bracketed labels, with color only when
stdout is an interactive terminal. JSON/Markdown copies show the same outcome
metadata. Legacy records without these fields remain readable and do not display
invented outcomes.

Annotation suppression records are audit-only: they record that an inline
annotation changed scanner input, but they do not block, warn, or redact the
operation. New records use `action_taken: "log"`, `redaction_status:
"not_applicable"`, and a `policy_decision.decision` of `log`. Records written
before this classification was added retain their stored outcome rather than
being silently rewritten; they are historical data and are not evidence that a
new operation was blocked.

For detailed command-originated violations without a usable source file path,
history may include the optional `blocked.source_command` fallback. It is
normalized and capped at 500 characters, and is included only when secret and
PII checks verify the full command as safe. Detected sensitive values, scanner
errors, and commands too large to verify cause the command to be omitted. A usable
file path takes precedence; any available line/column data remains unchanged.
Sensitive secret/PII findings may retain a bounded printable file path and
validated line/column coordinates when the path passes the bundled secret and
PII checks. If no safe file path is available, history may retain a fixed source
context label such as `tool_output`; it never stores the scanned content, matched
value, snippet, detector subtype, or arbitrary scanner metadata. Source columns
are stored as zero-based offsets and displayed as one-based columns. Paths and
positions are exposed by Console/CLI/MCP/SDK views through bounded field
projections; malformed legacy locator values are omitted. Command-credential
findings retain only fixed labels and argument positions.

Directory classification is a bounded, best-effort metadata check within the
active project, not a filesystem authorization check. Relative paths are checked
against that project rather than a daemon's process directory. Known directories
in that scope are omitted as file locators; their positions refer to tool output.
Links and Windows reparse points are not followed. Outside-project, network-share,
foreign-runtime, parent-traversal, and inaccessible paths remain unresolved
locators, subject to the same privacy checks. Consequently, an outside-project
directory cannot be classified locally and may remain a locator. A filesystem or
drive root does not grant machine-wide probe scope. Stored locators retain their
original spelling; no local normalization is persisted.
The check is advisory classification: filesystem entries can change concurrently,
so subsequent reads, rescans, and annotations must enforce their own access policy.

For URL-backed `webfetch` / `WebFetch` responses, sensitive findings and redaction
events can additionally retain `blocked.source_url`. This is a sanitized **request
URL**, not a file path or a verified redirect destination. HTTP(S) locators are
bounded to 4096 characters; userinfo, query strings, and fragments are removed.
Ambiguous/malformed URLs, credential-like paths, detected secrets/PII (including
percent-encoded paths), and unavailable validation rules cause the URL to be
omitted. URL validation is offline and independent of scanner exclusions. No new
configuration is required. Pre/post-tool correlation caches only the safe locator.

The fixed `source_context: "tool_output"` label identifies the coordinate space,
including when no safe URL is available. **Response** line/column labels in the
Console and CLI refer to the exact scanned response, which may be converted
HTML/Markdown—not the original page, Gist, or raw file. History/SDK columns remain
zero-based (end offsets exclusive for the built-in scanner/redactor); REST/MCP
and human views use one-based columns. A zero-valued internal column is valid.
The URL survives Console details and safe copies, CLI, REST, MCP, SDK, and support
projections without changing existing file-path fields or processing-source
semantics. Older records and responses without URL metadata remain supported.

The existing top-level JSONL fields remain unchanged for standard violation
types, with the additive `action_taken` and `redaction_status` fields; sensitive
findings retain their minimal record plus these safe outcomes. Consumers that
read older entries can treat missing policy/outcome fields as legacy metadata.
Current REST, SDK, MCP, mirror, support-bundle, and Console projections preserve
their existing shapes and expose only validated outcome labels.

Severity and protection outcome answer different questions. **Severity** describes
the potential impact or urgency of the finding; it does not prove that the
operation was stopped. **Protection outcome** describes what actually happened:

| Protection outcome | Meaning | Typical action/redaction labels |
|--------------------|---------|----------------------------------|
| `Applied (operation blocked)` | The operation was stopped and detected content was withheld. | `Blocked` / `Not redacted (content withheld by blocking)` |
| `Applied (content redacted)` | Sensitive content was replaced before the operation continued. | `Allowed` / `Redacted` |
| `Not applied (warning only)` | A warning was recorded, but the operation was not blocked. | `Warned` |
| `Not applied (logged only)` | The finding was recorded without blocking or replacement. | `Logged` |
| `Not applied (allowed)` | The operation continued without a protective replacement. | `Allowed` / `Not redacted` or `Not applicable` |
| `Unknown` | The available legacy or remote metadata cannot establish the final outcome. | `Unknown` |

The Console, CLI, desktop alerts, email alerts, and safe support diagnostics use
this distinction. In particular, `Not redacted` on a blocked finding means that
the content was withheld by blocking; it does not mean that the content was
allowed through. Support reviewers should use the protection outcome together
with severity when deciding whether a finding represents a successful control,
a non-blocking observation, or an outcome that needs investigation.

### Tool Input Diagnostics

New tool-permission records add optional `blocked.input_diagnostics` with integer
`schema_version: 1`. This distinguishes validation failures from ordinary policy
denials without copying the native tool payload:

```json
{
  "schema_version": 1,
  "subreason": "missing_argument",
  "native_tool_name": "read",
  "canonical_tool_name": "Read",
  "expected_field": "path",
  "input_type": "object",
  "argument_shape": {"limit": "integer"},
  "unrecognized_argument_count": 0,
  "target_status": "unknown"
}
```

Subreasons are fixed labels: `missing_argument`, `empty_argument`,
`invalid_argument`, `conflicting_arguments`, `normalization_failure`,
`workspace_unavailable`, `immutable_protection`, or `permission_denied`.
Recognized keys depend on the tool schema; only JSON type labels are retained.
Unrecognized keys are counted, not persisted, and the count is capped at 10,000.
Argument values, arbitrary keys, file contents, credentials, and session titles
are excluded. A normalization failure can retain a recoverable target in the
existing `blocked.file_path`; unknown/ambiguous targets are `null`, with an empty
string `tool_value` rather than a fabricated file name.

The associated context preserves canonical `tool_name`, existing session/call
correlation, and available `message_id`, `host_version`, `integration_version`,
and `workspace_source`. `project_path` identifies the hook's workspace;
`policy_project_path` identifies the policy request context, while `plugin_cwd`
records an available plugin startup location separately. Missing workspace data
is not replaced by daemon startup CWD. OpenCode's bridge also starts its checker
in the session workspace so its daemon forwarding uses that same directory.

Console Details and copy views revalidate the added diagnostics. MCP returns
only vetted fields, bounded IDs/version strings, and fixed guidance; unavailable
values are `null` or `unknown`. Legacy records without these fields remain valid;
the exact old missing-parameter classification is recognized without treating
arbitrary stored reason text as agent-safe. The existing `policy_decision.reason`
remains the generic safe classification, not a channel for raw details.

Paths and IDs are operational metadata. Review diagnostic copies before sharing.
Immutable input failures remain blocked and do not gain override actions.

### Example Log Entry (Blocked Command)

```json
{
  "timestamp": "2024-04-27T08:30:15Z",
  "violation_type": "tool_permission",
  "severity": "warning",
  "blocked": {
    "tool_name": "Bash",
    "source_command": "rm -rf /tmp/*",
    "reason": "Destructive command pattern"
  },
  "context": {
    "project_path": "/home/user/projects/myapp",
    "ide_type": "vscode",
    "tool_name": "Bash",
    "source": "PreToolUse",
    "file_path": null
  },
  "suggestion": {
    "action": "add_allow_rule",
    "pattern": "rm -rf /tmp/myapp-cache/*"
  },
  "resolved": false,
  "resolved_at": null,
  "resolved_action": null
}
```

### Example Log Entry (Secret Detected)

```json
{
  "id": "viol_1234abcd",
  "timestamp": "2026-11-02T08:35:42Z",
  "violation_type": "sensitive_finding",
  "severity": "high",
  "blocked": {
    "file_path": "src/config.py",
    "line_number": 42,
    "start_column": 3,
    "end_column": 19
  },
  "resolved": false,
  "resolved_at": null,
  "resolved_action": null
}
```

For `secret_detected`, `image_secret_detected`, and `pii_detected`, JSONL always
uses the generic category, ID, timestamp, severity, and resolution state. It may
also retain a verified file path and source position, or a fixed source-context
label when an exact file location is unavailable. It never retains matched
values, snippets, detector metadata, arbitrary context, suggestions,
policy-decision details, or allowlist snippets. The original finding remains
available to the in-memory caller; persistent history does not distinguish
which sensitive type was detected. Aggregate secret counts remain available
separately. Older records without location fields remain readable and display
without a fabricated location.

Ask-mode history does not store the matched input or scanner error text; it keeps
a fixed description and available source position. CLI scan history stores the
rule ID and source position, but not the finding message or snippet. Hook findings
are recorded through the hook violation-logging path when logging is enabled.
Standalone `ai-guardian scan` findings are not added to this event history by
default; pass `--log-violations` to opt in. This means the history is not a
complete inventory of standalone scan results. The default terminal output shows
counts and relative file paths, not complete finding details. Explicit JSON or
SARIF reports may contain source-derived content and should be handled as sensitive
files. Original Ask inputs and complete CLI findings remain available to their
in-memory callers.
Generic records also persist only recognized violation/severity labels; unknown
labels are normalized rather than copied verbatim.

### Example Log Entry (Directory Blocked)

```json
{
  "timestamp": "2024-04-27T08:40:10Z",
  "violation_type": "directory_blocking",
  "severity": "warning",
  "blocked": {
    "file": "/home/user/.ssh/id_rsa",
    "operation": "read",
    "pattern": "~/.ssh/*"
  },
  "context": {
    "tool": "Read",
    "project_path": "/home/user/projects",
    "tool_name": "Read",
    "source": "PreToolUse",
    "file_path": "/home/user/.ssh/id_rsa"
  },
  "suggestion": {
    "action": "use_safe_location",
    "message": "SSH keys should not be accessed"
  },
  "resolved": false,
  "resolved_at": null,
  "resolved_action": null
}
```

---

## Configuration

Violation logging is enabled by default:

```json
{
  "violation_logging": {
    "enabled": true,
    "mirror_remote_violations": false,
    "max_entries": 1000,
    "retention_days": 30,
    "log_types": [
      "tool_permission",
      "directory_blocking",
      "secret_detected",
      "command_credential_detected",
      "secret_redaction",
      "prompt_injection",
      "ssrf_protection",
      "config_file_threat",
      "unicode_attack"
    ]
  }
}
```

## Violation notifications

Privacy-safe alerts are independent of violation history logging and detection.
Each supported violation type has separate desktop and email preferences. Types
without an explicit preference default to desktop enabled and email disabled,
except `annotation_suppressed`, which is a routine audit event and defaults to
both channels disabled. An explicit per-type choice always wins. Legacy global
`enabled`/`channels` settings retain their old defaults for omitted types until a
Console save migrates them to per-type settings.
Configure them in the Web Console's **Violation Notifications** card or under
`violation_notifications`:

```json
{
  "violation_notifications": {
    "minimum_severity": "critical",
    "by_type": {
      "secret_detected": {"desktop": true, "email": false},
      "prompt_injection": {"desktop": false, "email": false},
      "annotation_suppressed": {"desktop": false, "email": false}
    },
    "email": {"recipient": "security@example.org"}
  }
}
```

`minimum_severity` is global and defaults to `critical`. A notification is
delivered only when its canonical severity is at or above this level and its
per-type channel preference is enabled. The levels are ordered
`critical > high > warning > info`; selecting `high`, `warning`, or `info`
includes every higher level. `warning` is the persisted severity label, while
`warn` is an action name. `none` records are clean outcomes and are never
notification alerts. Changing this setting affects future delivery only; it
does not change detection, history, or per-type preferences. An omitted setting
in an older configuration uses the same `critical` default.

The Web Console migrates existing global settings when preferences are saved:
legacy `enabled: false` keeps every type disabled, while legacy `channels` values
are copied to each type that has no explicit preference. The deprecated legacy
keys remain accepted for older configurations and are removed by the next Console
save. A per-type email preference can be changed only after the alert recipient
and usable TLS SMTP transport (including any configured authentication) are ready.

Alerts include only a fixed violation category, severity, protection outcome,
effective action, redaction status, and originating daemon. Desktop violation
alerts also carry the opaque violation ID and sanitized daemon name as click
metadata; these values are used only to build the Console detail route. Alerts
never include detected secrets, PII, scanned content, file paths, commands, or
scanner details.
Email alerts use the SMTP host and authentication configured
under `support.email`, but use their own `violation_notifications.email.recipient`;
the support-bundle destination is not used. TLS is required (port 465 uses
implicit TLS; other ports use STARTTLS). Environment-variable SMTP credentials
are recommended; credentials and alert content are never written to notification
diagnostics. An email recipient and usable TLS SMTP settings are both required.

Each daemon first attempts its configured per-type channels. The local tray relays
remote events through this host's own preference for the exact violation type only
when a remote channel is known to be unconfigured or to have failed. Outbox events
from earlier daemons are joined to curated violation summaries by ID when they lack
the type field. A durable private event ledger deduplicates channel delivery across
daemon retries, tray polling, and restarts.
If the remote send outcome is ambiguous, the local host does not retry that
channel, avoiding a possible duplicate. Remote alert relay is separate from the
opt-in remote history mirroring setting. Events are kept in a private outbox for
up to 30 days so the tray can catch up after reconnecting. For older remote
daemons without a notification outbox, the tray uses a persisted overlapping
poll cursor and does not alert on the source's pre-existing history at first
connection.

When a hook falls back to direct processing because the daemon is unavailable,
it commits the privacy-safe event to the outbox before returning its response.
A detached worker delivers selected channels without keeping the short-lived IDE
hook open. Hooks handled by the long-running daemon retain asynchronous dispatch.

### View notification details

Action-capable providers request a native **View** button. Select that explicit
action to open the default browser at the originating daemon's violation-detail
page in the local Web Console. Notification-body activation is always inert and
never opens a detail route. OS presentation controls whether View appears
immediately, on hover/expansion, or in Notification Center. Action alerts include
a short hover/expand cue; plain fallbacks never promise View. A provider is used
for action delivery only when its result can distinguish the explicit action from
body activation; otherwise AI Guardian uses the plain fallback.
The cue is the first body line so a collapsed alert does not hide it behind
the summary. macOS **Banners** disappear after a few seconds but remain in
Notification Center during the action window. macOS **Alerts** style stays
onscreen until dismissed; AI Guardian does not change this OS preference.

| Platform | Action provider and prerequisites | Presentation and fallback |
|----------|-----------------------------------|---------------------------|
| macOS 10.14+ | Separately installed `terminal-notifier` **3.x**, a logged-in graphical session, and Notification Center permission for its app bundle. Discovery checks PATH, standard Homebrew bin locations, and `/Applications` or `~/Applications` app bundles. | Hover or expand for **View**; Alerts style can expose the button immediately. Only the button title `View` navigates; terminal-notifier's `@ACTIONCLICKED` body result, dismissal, timeout, and unrelated results remain inert. Missing, unsupported (including 2.x), or rejected providers fall back to plain `osascript` delivery. |
| Linux GNOME/KDE | `notify-send` with `--action` and `--wait` (libnotify **0.8+**), `gdbus` from GLib, DISPLAY/Wayland session, and a session notification server advertising `actions`. The CLI and server capabilities are checked before posting. | **View** is the only registered action; no default body action is registered. Only the exact `view` result navigates. Empty/default/unknown results remain inert; unsupported or ambiguous capabilities use a plain `notify-send` alert. |
| Windows 10/11 | `windows-toasts` **>=1.3.1,<2**, installed automatically on Windows with AI Guardian, usable WinRT bindings, an interactive desktop, and permission to register the current user's AI Guardian notification identity. Python 3.10 resolves 1.3.1; Python 3.11+ can resolve 1.4.x. | Native toast **View** button, also available on expansion. Only the registered `view` argument navigates; empty body activation, dismissal, timeout, and unrelated results remain inert. Uses AI Guardian's own app identity rather than Command Prompt's. Provider/registration/permission failure before delivery falls back to the existing plain balloon transport. |

`terminal-notifier` is an external MIT-licensed tool (not bundled); follow its
[installation instructions](https://github.com/julienXX/terminal-notifier#installation)
and verify `terminal-notifier -version` reports 3.x. Homebrew installations may
still provide an older version: check the installed version rather than assuming
installation implies button support. Windows-Toasts is Apache-2.0 licensed;
its PyWinRT bindings are MIT licensed. Linux system packages remain OS-managed.
AI Guardian never installs an OS provider, changes notification permissions, or
registers a shell/protocol activation handler during delivery. Windows registers
only a fixed per-user app identity/display name, not event content or a command.

All three platforms wait for actions in a **detached worker**, not in the hook
or tray producer. View remains live for **five minutes**, even after the producer
exits; a Windows popup fading into Notification Center does not end that wait.
The provider is asked to expire/withdraw the alert at the end of its lifetime.
Some Linux servers may retain a historical alert after expiration; its action is
no longer live. A tray/worker restart, removed Python environment, or terminated
provider can also end activation availability. This is not a permanent deep link.

Receipt, body activation, dismissal, expiration, failed/unknown action results,
and headless mode never launch a browser. The helper reads the Console port
**at activation time**;
an unavailable Console, invalid target, or failed browser launch does not re-alert
or expose content. Discovered daemon-name ambiguity fails closed in the Console
rather than showing another daemon's record. Routing uses only the sanitized
daemon label and opaque violation ID, never detected values, prompts, commands,
credentials, scanned content, or file paths. No provider stderr or exception
payload is included in notification diagnostics.

Plain fallback happens only when no action alert was submitted or the provider
reports a definite rejection. A timeout or uncertain post-submit failure is not
retried, preventing duplicate alerts. Successful handoff/delivery does **not**
prove native button visibility or browser activation. Existing outbox/channel
deduplication is unchanged; activation is never required for detection, history,
or delivery accounting. Explicit headless UI preference suppresses violation UI.

### Qualification evidence (#3013)

Development environment inspected on 2026-12-08: macOS 27.2.1 arm64, Python
3.12.11. The system interpreter reported installed AI Guardian 1.24.0-dev and a
transport with the optional macOS callback; this checkout reports 1.25.0-dev.
`terminal-notifier` was absent from PATH, standard Homebrew bins, and both standard
app-bundle locations. The inspected transport therefore selects plain
`osascript`, which has no detail callback; no registered native callback failure
was reproduced. This diagnoses the missing-provider path in this environment,
**not** the exact historical daemon/tray process or the user's original click.
No provider was installed and no permission settings were changed.

| Evidence | Status |
|----------|--------|
| Provider/version discovery, explicit View-only results, inert body activation/dismissal/timeouts, privacy, remote source routing, deduplication, and complete notification UX contract | Covered by focused unit/UX tests; see `tests/unit/test_tray_notifications.py`, `test_notification_action_worker.py`, `test_windows_notification.py`, `test_violation_notifications.py`, and `tests/ux/test_user_experience_contract_violation_notifications.py`. |
| Producer exit and changed Console port | Real detached-process unit test using synthetic provider/browser; not native qualification. |
| macOS Notification Center, Windows 10/11, Linux GNOME and KDE | **Pending graphical validation**; no screenshot or native action execution evidence collected. |

Before claiming native support qualified, record actual AI Guardian and running
daemon/tray versions, OS/build, architecture, provider version, installation
method and GUI session. For **each** desktop, capture View visibility (including
hover/expansion), then test View and body activation for local, detached direct
hook, and tray-relayed remote events after the producer exits. Change the Console
port before activation. Test dismissal, five-minute expiration, unavailable
Console/browser, unsupported/missing provider, and denied permission. Record
screenshots or equivalent observations using synthetic content only. A command
mock, successful process launch, or workflow definition is not this evidence.

## Remote violation history mirroring

Remote mirroring is **off by default**. Enable the receiving daemon's global
`violation_logging.mirror_remote_violations` setting in the Web Console's
**Remote Violation Mirroring** card
to import summaries from reachable container, Kubernetes, manual, or SSH daemons.
The tray polls while the option is enabled and violation logging is active.

Only the violation type, severity, timestamp, and available tool/file/action/line
summary fields are copied. Raw blocked content, tool context, session identifiers,
policy details, and suggestions are not copied. Each local entry retains the source
daemon, event ID, and original event timestamp. Each source daemon is stored separately in
`remote-violations/<sha256-source-key>.jsonl`; the key hashes runtime/endpoint
identity rather than the display name, so same-named daemons do not collide.
Native local entries remain in
`violations.jsonl`. A private local index prevents duplicate imports across polls,
tray restarts, and violation-log rotation. Mirroring does not alter
or delete the source record. Local copies are explicitly **read-only**: the Console
does not offer Always Allow, Ignore File, or Suppress in Source actions for them.
When the source daemon is available and the source record has an ID, the Console
links back to its authoritative detail page. Unavailable daemons do not prevent
other sources from syncing, and existing local mirrors remain visible.
The Violations page's **Filter by daemon** field filters the displayed history as
you type, matching source labels case-insensitively alongside the type and directory
filters. **Select exact source** retains the source options for identity-specific
selection; same-named daemons with different endpoint identities remain distinct.
Options show current **Running**, **Paused**, or **Offline** availability. A source
that is not currently discoverable, or whose status cannot be confirmed, is shown as
**Unknown** rather than inferred offline from its historical records. Refreshing
source/status information keeps the selected filters. Clearing the daemon search
returns to **All Sources** without resetting the type or directory filters. Sources
are listed with the local daemon first, then remote sources by most recent violation.
Each file is rotated independently by the configured
`max_entries` and `retention_days`; cleanup runs during history reads and tray sync,
removing an empty source file so inactive daemons age out of the filter list.

Entries older than the receiving daemon's configured retention window are not
imported. The receiver must also have violation logging enabled. Disable the
setting at any time to stop future imports; already mirrored records remain in
local history until ordinary retention or size rotation removes them. Clearing
violation history removes the local log and all per-daemon mirror logs; the opaque
dedup index remains so previously cleared remote events are not silently restored.

### Configuration Options

| Option | Description | Default |
|--------|-------------|---------|
| `enabled` | Enable violation logging | `true` |
| `mirror_remote_violations` | Import curated summaries from reachable remote daemons into this daemon's local history | `false` |
| `max_entries` | Maximum log entries to keep | `1000` |
| `retention_days` | Delete entries older than N days | `30` |
| `log_types` | Which violation types to log | All types |

Notification options are separate from that history configuration:

| Option | Description | Default |
|--------|-------------|---------|
| `violation_notifications.minimum_severity` | Global minimum canonical severity for both desktop and email alerts | `critical` |
| `violation_notifications.by_type.<type>.desktop` | Deliver OS desktop notifications for one supported violation type | `true` (`false` for omitted `annotation_suppressed`) |
| `violation_notifications.by_type.<type>.email` | Deliver email for one type when recipient and TLS SMTP settings are usable | `false` |
| `violation_notifications.email.recipient` | Alert recipient; SMTP transport/auth uses `support.email` | Empty |

The supported `<type>` keys are `tool_permission`, `directory_blocking`,
`secret_detected`, `image_secret_detected`, `pii_detected`, `image_pii_detected`,
`secret_in_transcript`, `pii_in_transcript`, `suspected_password`,
`command_credential_detected`, `secret_redaction`, `prompt_injection`,
`jailbreak_detected`, `ssrf_blocked`,
`config_file_exfil`, `prompt_injection_in_transcript`, `annotation_suppressed`,
`middleware_paused`, `bash_exfil`, `scan_finding`, `canary_detection`,
`context_poisoning`, `supply_chain`, `code_security`, `offensive_language`,
`canary_detected`, `exfil_detection`, and `sensitive_finding`.

---

## Use Cases

### Security Audits

**Question:** "What attacks were blocked last month?"

**Answer:** Query the violation log:
```bash
cat ~/.local/state/ai-guardian/violations.jsonl | \
  jq '.[] | select(.timestamp > "2024-03-01")'
```

**Results:**
- 15 SSRF attempts (metadata endpoint access)
- 8 prompt injection attempts (jailbreak patterns)
- 23 secret detections (API keys in commits)
- 3 credential exfiltration attempts (config files)

### Compliance Reporting

**Requirement:** Prove security controls are active

**Evidence:** Violation logs show:
- ✅ Security features are enabled and working
- ✅ Threats are being detected and blocked
- ✅ Audit trail exists for all security events
- ✅ Timestamps and details for each incident

### Troubleshooting False Positives

**Problem:** Legitimate operation blocked

**Solution:** Check violation log:
1. Find the blocked entry
2. Review the retained category, action, and any available safe location
3. Inspect the original content locally; sensitive history does not retain the detector rule or matched value
4. Verify the expected behavior with a synthetic regression test

**Example:**
```json
{
  "violation_type": "sensitive_finding",
  "blocked": {
    "file_path": "docs/SECURITY_EXAMPLES.md",
    "line_number": 42,
    "start_column": 7
  }
}
```

This excerpt illustrates a validated file location; it does not identify the
original sensitive subtype. MCP history withholds sensitive locations too.
Documentation files can contain real credentials, so the filename alone is not
evidence of a false positive.

### Attack Pattern Analysis

**Question:** "What types of attacks are most common?"

**Analysis:**
```bash
jq -r '
  .violation_type |
  if . == "secret_detected" or . == "image_secret_detected" or . == "pii_detected"
  then "sensitive_finding"
  else .
  end
' ~/.local/state/ai-guardian/violations.jsonl | \
  sort | uniq -c | sort -nr
```

Upgrades do not rewrite legacy JSONL records. This query normalizes the three
legacy sensitive type names before counting and leaves all other types unchanged.
Raw logs and violation exports can still contain fields stored by older writers;
history-view redaction does not sanitize those files in place.

**Results:**
```
23 sensitive_finding      ← Most common
15 ssrf_blocked
8  prompt_injection
5  context_poisoning
3  config_file_exfil
```

**Action:** Prioritize investigating sensitive-data handling. The consolidated
category does not distinguish secrets from PII; do not infer a subtype from
these counts.

---

## Viewing Logs

### Command Line (JSONL)

```bash
# View all violations
cat ~/.local/state/ai-guardian/violations.jsonl | jq '.'

# Filter by type
cat ~/.local/state/ai-guardian/violations.jsonl | \
  jq 'select(.violation_type == "directory_blocking")'

# Count by type
cat ~/.local/state/ai-guardian/violations.jsonl | \
  jq -r '.violation_type' | sort | uniq -c

# Recent violations (last 24 hours)
cat ~/.local/state/ai-guardian/violations.jsonl | \
  jq 'select(.timestamp > "'$(date -u -d '24 hours ago' +%Y-%m-%dT%H:%M:%SZ)'")'

# Unresolved violations only
cat ~/.local/state/ai-guardian/violations.jsonl | \
  jq 'select(.resolved == false)'
```

### AI Guardian CLI

```bash
# List recent unresolved violations; each row includes its ID
ai-guardian violations

# Filter the list and limit the number of records
ai-guardian violations --type ssrf_blocked --limit 5

# Emit the filtered list as JSON, without other stdout text
ai-guardian violations --type ssrf_blocked --limit 5 --json

# Display one violation by ID as labeled, human-readable details
ai-guardian violations viol_example123

# Emit the same detail as machine-readable JSON for scripts
ai-guardian violations viol_example123 --json

# Export persisted records to a JSON file or clear the log
ai-guardian violations --export violations.json
ai-guardian violations --clear
```

List mode supports `--type` and `--limit`. ID lookup includes resolved records
and defaults to labeled text with nested fields indented; `--json` emits only the
record as valid JSON. JSON list mode emits an array (including `[]` when there
are no matches). Both detail formats use persisted record fields, so handle them
with the same care as an exported violation log. Newly written sensitive
findings are minimized and do not include matched values or snippets, but legacy
records retain their stored fields. Neither ID-detail output nor CLI JSON output
applies the privacy projection used by the human-readable list summary.

---

## Integration with SIEM

Violation logs can be integrated with Security Information and Event Management (SIEM) systems:

### Export to Splunk

```bash
# JSONL is already line-delimited - copy directly
cp ~/.local/state/ai-guardian/violations.jsonl /var/log/splunk/ai-guardian.log
```

### Export to Elasticsearch

```bash
# Bulk upload to Elasticsearch
cat ~/.local/state/ai-guardian/violations.jsonl | \
  jq -c '{"index": {"_index": "ai-guardian-violations"}} , .' | \
  curl -X POST "localhost:9200/_bulk" -H 'Content-Type: application/json' -d @-
```

### Custom Scripts

```python
import json

# Read JSONL violations (one per line)
violations = []
with open('~/.local/state/ai-guardian/violations.jsonl') as f:
    for line in f:
        violations.append(json.loads(line))

# Process violations
for v in violations:
    if v['severity'] in ['high', 'critical']:
        # Send alert
        send_security_alert(v)
```

### SARIF Format (Secret Scanning Only)

For secret scanning results, you can generate SARIF format:

```bash
ai-guardian scan --sarif-output results.sarif
```

SARIF is useful for CI/CD integration with tools like GitHub Code Scanning.

---

## Log Rotation

AI Guardian automatically manages log rotation:

### By Entry Count

When `max_entries` is reached:
1. Oldest entries are removed
2. New entries are appended
3. Log file stays at max size

**Example:** `max_entries: 1000`
- Log has 1000 entries
- New violation occurs
- Oldest entry removed
- New entry added
- Total: still 1000 entries

### By Age

When `retention_days` is exceeded:
1. Entries older than N days are removed
2. Cleanup happens on startup
3. Log file size decreases

**Example:** `retention_days: 30`
- Entries older than 30 days deleted
- Recent entries kept
- Automatic cleanup daily

---

## Privacy Considerations

Violation logs may contain sensitive information:

⚠️ **Logs may include:**
- File paths (may reveal project structure)
- Partial command output
- Secret patterns (but not full secrets)
- URLs attempted

✅ **Logs do NOT include:**
- Actual secret values (redacted)
- Full file contents
- User credentials
- Sensitive environment variables

### Secure Log Storage

**Recommendations:**
1. **Restrict permissions:**
   ```bash
   chmod 600 ~/.local/state/ai-guardian/violations.jsonl
   ```

2. **Encrypt log files** (if needed):
   ```bash
   gpg -c violations.json
   ```

3. **Regular review and cleanup:**
   ```bash
   ai-guardian violations clear --older-than 30d
   ```

---

## Performance Impact

Violation logging is **extremely efficient**:

- **Log write:** ~0.1ms per violation (async, non-blocking)
- **Storage:** ~500 bytes per entry (1000 entries ≈ 500KB)
- **Impact:** Negligible - you won't notice any slowdown

**Logs are written asynchronously** - detection speed is not affected.

---

## See Also

- [Configuration Guide](CONFIGURATION.md) - Full configuration reference
- [Tool Policy](TOOL_POLICY.md) - Command execution controls
- [SSRF Protection](security/SSRF_PROTECTION.md) - Network attack prevention
- [Secret Scanning](security/SECRET_SCANNING.md) - Prevent secret commits

---

## Summary

**Violation Logging** provides:

📝 **Privacy-aware audit trail** - Sensitive finding details are intentionally omitted
🔍 **Security insights** - Understand attack patterns and trends  
✅ **Compliance proof** - Evidence that security controls are active  
🐛 **Debug assistance** - Troubleshoot false positives easily  
🔗 **SIEM integration** - Export to Splunk, Elasticsearch, etc.

**Automatic logging** of all security events for audit, compliance, and analysis.

---

## Version History

- **v1.1.0** - Initial violation logging (SARIF format)
- **v1.3.0** - Added retention policies and log rotation
- **v1.5.0** - Extended log types (SSRF, Unicode, config threats)
- **v1.6.0** - Enhanced SIEM integration and export formats
- **v1.12.0** - Added column-level position tracking across all scanner types (#1261)
- **v1.15.1** - Enriched violation context with `tool_name`, `source`, and `file_path` fields (#1717)
