# AI Guardian Middleware for Bifrost

> Shared semantic contract: [MIDDLEWARE_CONTRACT.md](MIDDLEWARE_CONTRACT.md)
> (`ai-guardian.middleware` v1). This document describes Bifrost-specific
> hook, plugin, and commitment-boundary behavior.

**Issue:** #2862 (architecture spike); implementation follow-up: #2861  
**Status:** Implemented native-plugin contract and runtime validation reference
**Updated:** 2026-11-28

## Decision Summary

AI Guardian Middleware for Bifrost should be an optional native Bifrost plugin,
implemented in Go and built against one pinned Bifrost core revision and Go
toolchain. The Bifrost plugin is an enforcement adapter; the AI Guardian Daemon
remains the authority for scanning, policy evaluation, redaction, and security
verdicts. The AI Guardian Broker is not on the mandatory data path and is only an
optional transport/discovery option for a remote daemon.

The implemented compatibility target is Bifrost OSS `v2.6.0`, represented by the
`transports/v2.6.0` tag (commit `172617bb045c6f43d697843c115e64f0155ed143`).
The runtime contract and dynamic loader checks qualify this pinned target. The
The plugin artifact must not be loaded into a host with a different compiled
hook contract; the pinned revision, toolchain, and dynamic-loader checks are the
compatibility gate.

The MVP should enforce:

- outbound request inspection before every provider attempt;
- embeddings, including each item in batched inputs, where the hook exposes them;
- non-streaming response inspection before delivery;
- authenticated local Unix-socket or explicitly configured remote daemon access;
- trusted, operator-configured project and policy mapping; and
- configured failure handling for daemon, timeout, and malformed-verdict errors,
  with terminal security denials and fail-closed structural stream checks.

Native realtime/WebSocket frames, OAuth exchange/passthrough, and unsupported MCP
connection paths remain outside the verified boundary. Buffered HTTP streaming,
generic MCP request/result hooks, and the daemon failure policy are implemented
and covered by the runtime contract tests described in
[Bifrost Compatibility](BIFROST_COMPATIBILITY.md).

## Repository and Artifact Layout

The implementation lives under `go/bifrost-middleware/` as an independent Go
module. Keeping the plugin module separate from the Python package and the
existing Rust OpenShell middleware prevents unrelated language toolchains from
participating in plugin builds while preserving one repository and release
version.

```text
go/bifrost-middleware/
├── compatibility.json       # pinned Bifrost revision/toolchain/artifacts
├── go.mod                   # Go 1.27.4 module boundary
├── client.go                # daemon transport and failure-mode policy
├── plugin.go                # exported Bifrost hooks and verdict mapping
├── websocket.go             # future realtime evaluator contract
└── *_test.go                # adapter and runtime contract tests
```

The first release artifacts are Linux AMD64 and ARM64 shared objects. macOS
AMD64 and ARM64 remain later targets. Windows is not a native `.so` target
because Go's standard `plugin` mechanism does not provide a supported Windows
implementation. Artifact names, target priority, and runtime requirements are
tracked in `go/bifrost-middleware/compatibility.json`.

Release filenames include all host-selection inputs, for example
`ai-guardian-bifrost-v2.6.0-go1.27.4-linux-amd64.so`. Users should select the
asset matching their installed Bifrost version, Go toolchain, operating system,
and architecture rather than choosing by CPU architecture alone.

The plugin is not independently portable merely because its CPU architecture
matches the host. Bifrost must be built with dynamic plugin loading enabled,
and the plugin and host must match the pinned Bifrost source, Go toolchain,
architecture, and relevant build settings. Until those inputs are available,
the repository metadata is a compatibility contract, not a claim that a
prebuilt `.so` is distributable. A compatible Bifrost executable or container
may be required for deployment and is a separate release artifact decision.

### Download Release Assets

Open the [AI Guardian GitHub releases](https://github.com/RedHatProductSecurity/ai-guardian/releases),
select the intended completed stable release, and expand **Assets**. The verified
installer downloads the Bifrost `.so`, its matching `.so.sha256` file, and the
release provenance record from that same release. These are separate release
assets, not files installed by `pip install ai-guardian` or included in GitHub's
automatically generated source archives.

For the current pinned Bifrost `v2.6.0` / Go `1.27.4` matrix:

| Bifrost Host Platform | Plugin Asset |
| --- | --- |
| Linux x86_64 / amd64 | `ai-guardian-bifrost-v2.6.0-go1.27.4-linux-amd64.so` |
| Linux aarch64 / arm64 | `ai-guardian-bifrost-v2.6.0-go1.27.4-linux-arm64.so` |

The AI Guardian release tag selects the release containing the files; the
Bifrost and Go versions in the filename describe host compatibility, not the
AI Guardian package version. Check the selected release's
`go/bifrost-middleware/compatibility.json` before choosing an asset. Older
releases may not contain Bifrost assets; their absence is not a reason to load a
plugin built for a different host tuple or to compile one on a deployment host.

For a manual fallback, replace `vX.Y.Z` with the selected AI Guardian release tag
and choose the matching asset name:

```bash
TAG=vX.Y.Z
ASSET=ai-guardian-bifrost-v2.6.0-go1.27.4-linux-amd64.so
gh release download "$TAG" --repo RedHatProductSecurity/ai-guardian \
  --pattern "$ASSET" --pattern "$ASSET.sha256" --pattern checksums.txt
sha256sum -c "$ASSET.sha256"
```

Keep the `.so` and its sidecar in the same directory when verifying. The release's
`checksums.txt` covers the full Python/OpenShell/Bifrost asset inventory; checking
that entire manifest requires downloading all files it lists. Use the individual
`.so.sha256` to verify just the selected plugin, then follow the installation
contract below. A checksum mismatch or missing sidecar must stop installation.

### Installation Contract

AI Guardian provides a bounded operator workflow for selecting and verifying the
native asset. It does not install Bifrost, replace its host binary, edit gateway
configuration, restart or reload a service, or claim that traffic is protected.
The release tag and destination are explicit; the CLI selects the host tuple from
the packaged `compatibility.json`, verifies the release provenance, GitHub asset
digests, and `.so.sha256` sidecar, then atomically installs the verified pair:

```bash
# Verify release, host tuple, checksum, and provenance without writing.
ai-guardian setup --middleware bifrost install \
  --release vX.Y.Z \
  --destination /opt/bifrost/plugins \
  --dry-run

# Perform the same verification and install the plugin and sidecar.
ai-guardian setup --middleware bifrost install \
  --release vX.Y.Z \
  --destination /opt/bifrost/plugins
```

The destination must be an absolute protected operator-owned directory outside
the active project and common user-content roots. Existing different bytes require
an explicit `--force`; an identical pair is idempotent. A dry run performs
verification but creates no destination or files.

The command reports three separate states: **installed**, **registered**, and
**protection verified**. Installation is the only state it can establish. The
operator must manually register the absolute plugin path in Bifrost's plugin
configuration and restart or reload Bifrost using its documented lifecycle command,
then independently verify that the plugin is loaded and the daemon endpoint is
reachable. The optional tray action opens the same workflow and never performs
privilege escalation or a separate download implementation.

The plugin must not be loaded from a writable project or user-content directory.
Daemon endpoint credentials belong in the deployment's protected environment or
secret store and must never be embedded in plugin configuration examples or logs.

The AI Guardian daemon is a prerequisite for enforcement. The operator must
install the normal AI Guardian package, create its configuration and scanners,
and start the daemon before starting Bifrost:

```bash
ai-guardian setup --create-config --install-scanner
ai-guardian daemon start -b
ai-guardian daemon status
```

The plugin uses the protected local Unix socket by default, normally
`~/.local/state/ai-guardian/daemon.sock`. `AI_GUARDIAN_DAEMON_SOCKET` can point
to an explicitly configured local socket. For remote deployments,
`AI_GUARDIAN_DAEMON_URL` selects an authenticated HTTPS daemon endpoint and
`AI_GUARDIAN_DAEMON_TOKEN_FILE` or the protected token configuration supplies
its credential. These values belong to the Bifrost service environment; they
are not accepted from client requests. Daemon connection and invalid-verdict
errors follow the global `on_scan_error` policy, with
`AI_GUARDIAN_BIFROST_FAILURE_MODE` as an explicit deployment override. Missing
or unreadable policy falls back to fail-closed; generated configuration uses
`on_scan_error: allow`. Initialization errors and explicit daemon security
denials still block; a denial never becomes an allow or provider fallback.

## Responsibilities

```mermaid
flowchart LR
    APP[AI application]
    BF[Bifrost gateway]
    PL[AI Guardian Middleware for Bifrost\noptional native plugin]
    DA[AI Guardian Daemon\nscanners + policy authority]
    BR[AI Guardian Broker\noptional remote connectivity]
    PR[Model provider]
    APP --> BF
    BF --> PL
    PL --> DA
    BR -. optional transport .-> DA
    PL --> PR
    PR --> PL
    PL --> BF
```

The plugin owns hook registration, bounded serialization, request correlation,
verdict validation, and conversion of verdicts into Bifrost short-circuits or
response mutations. It must not duplicate scanner engines, infer policy from
caller-controlled fields, or select an arbitrary daemon endpoint.

The AI Guardian Daemon owns scanner selection, policy evaluation, redaction,
violation persistence, and the final security decision. The Broker, if used,
only supplies an authenticated, authorized route to a daemon; it does not
become a scanner or policy authority.

### Enforcement flow

```mermaid
sequenceDiagram
    participant App as AI application
    participant Bifrost
    participant Plugin as Bifrost plugin
    participant Daemon as AI Guardian Daemon
    participant Provider
    App->>Bifrost: request
    Bifrost->>Plugin: PreLLMHook (attempt N)
    Plugin->>Daemon: bounded content + checks + correlation ID
    alt deny or fail-closed control-plane failure
        Daemon-->>Plugin: block or invalid/unavailable
        Plugin-->>Bifrost: security short-circuit
        Bifrost-->>App: denial; no provider call
    else continue under verdict or failure policy
        Daemon-->>Plugin: verdict or check error
        Plugin-->>Bifrost: continue
        Bifrost->>Provider: provider request
        Provider-->>Bifrost: response
        Bifrost->>Plugin: PostLLMHook
        Plugin->>Daemon: bounded response content
        Daemon-->>Plugin: allow, redact, or block
        Plugin-->>Bifrost: pass unchanged or delivery denial
        Bifrost-->>App: allowed response or denial
    end
```

### Provider-attempt invariant

```mermaid
sequenceDiagram
    participant Bifrost
    participant Plugin as PreLLMHook
    participant Daemon
    participant P1 as Provider A
    participant P2 as Provider B fallback
    Bifrost->>Plugin: logical request, attempt A
    Plugin->>Daemon: inspect for destination A
    Daemon-->>Plugin: security deny
    Plugin-->>Bifrost: terminal security denial
    Note over Bifrost,P2: Denial must not become an ordinary provider failure
    Bifrost--x P1: no provider call
    Bifrost--x P2: no fallback attempt
```

## OpenShell Precedent

The existing implementation is an architectural precedent, not a transport
contract. It is an external Rust service under
`rust/openshell-middleware/`, registered and policy-selected by OpenShell.

| Concern | OpenShell implementation | Bifrost adaptation |
| --- | --- | --- |
| Extension boundary | External Rust gRPC service | In-process Go `.so` plugin |
| Request gate | `EvaluateHttpRequest` at `PRE_CREDENTIALS` | `PreLLMHook` per provider attempt; HTTP pre-hook only where transport coverage is needed |
| Response gate | Streaming RPC with explicit body mode | `PostLLMHook` scans non-streaming responses and pauses HTTP streams for bounded end-of-stream inspection; `HTTPTransportStreamChunkHook` guards replay approval |
| Daemon transport | Protected Unix socket by default; authenticated HTTP alternative | Reuse the same daemon contract and credential rules through a Go client |
| Policy | Validated scanner ownership and explicit scan plan | Plugin configuration maps to daemon checks; unsupported mappings reject configuration |
| Failure | Request and response control-plane errors deny | Control-plane errors follow configured failure policy; explicit security denials are terminal and cannot trigger provider fallback |
| Payload safety | Bounded body/message sizes; no arbitrary stream retention | Equivalent limits; reject or fail closed when Bifrost cannot provide a complete inspectable unit |
| WebSocket | Text messages inspected; binary denied; session state rechecked | Defer until Bifrost native realtime/WebSocket hook semantics are verified |

Concrete precedent evidence:

- `daemon.rs` defaults to the protected daemon socket, requires an explicit URL
  and bearer token for remote REST, sends selected checks, `action=block`, a
  correlation ID, and optional project directory, and treats malformed or
  unavailable control-plane responses as errors.
- `policy.rs` rejects scanner ownership `both`, rejects unsupported
  `supply_chain` and `config_file_scanning` for this REST path, and makes
  redaction ownership explicit.
- `http.rs` binds request inspection to `PRE_CREDENTIALS`, enforces a payload
  limit, and returns a denial when the daemon is unavailable.
- `response.rs` requires `WHOLE_BODY_BYTES` for body-bearing responses because
  the protocol forbids retaining input across arbitrary stream units. It allows
  `HEADERS_ONLY` only for bodyless responses and blocks unavailable inspection.
- `websocket.rs` validates session ordering and sequence numbers, denies binary
  payloads and oversized messages, and rechecks daemon pause state per message.

These properties should be retained conceptually, but their Go/Bifrost
implementation must follow Bifrost's native types and error semantics.

## Bifrost Hook Reference

Official Bifrost plugin documentation describes Go shared-object plugins loaded
with `plugin.Open`. The plugin and gateway must match OS, architecture, and Go
version. The documented v2 hook order is:

1. `HTTPTransportPreAuthHook` (HTTP transport, before authentication)
2. `HTTPTransportPreHook` (HTTP transport, after authentication)
3. `PreRequestHook` once per logical request
4. `PreLLMHook` per provider attempt
5. Provider call
6. `PostLLMHook` per provider attempt
7. `HTTPTransportPostHook`
8. `HTTPTransportResponseHeadersHook`
9. `HTTPTransportStreamChunkHook`

The documentation explicitly says `PreRequestHook` errors are non-blocking and
that `PreLLMHook` is the short-circuit-capable per-attempt seam. Therefore
`PreRequestHook` must not be the sole security gate. It may record routing
metadata, but enforcement must happen in `PreLLMHook` before each provider call.

The plugin must pin and verify all of the following against the selected
`v2.6.0` source before implementation:

- exact exported function signatures and schema field availability;
- whether a `PreLLMHook` short-circuit is classified as a provider error;
- whether fallback selection runs after a plugin denial;
- whether `PostLLMHook` sees a response before any client-visible commitment;
- whether transport hooks run for every supported API surface and background
  operation;
- whether stream chunks can be withheld until a complete safe unit is known;
- whether native realtime/WebSocket setup and frames traverse these hooks; and
- whether OAuth passthrough and provider-native passthrough bypass core hooks.

The table below distinguishes hooks exported by this plugin from documented
Bifrost hook names that are not exported by the current adapter. Bifrost invokes
the exported hooks at the points shown; the plugin sends only bounded,
credential-free content to the daemon and applies the daemon verdict at the
gateway boundary.

| Hook or lifecycle symbol | Trigger | AI Guardian action | Gateway result |
| --- | --- | --- | --- |
| `Init` | Bifrost loads the shared object | Selects the protected daemon socket or authenticated HTTPS endpoint from the service environment and fails initialization on invalid configuration | Plugin is unavailable until initialization succeeds |
| `GetName` | Bifrost discovers the plugin | Returns the stable plugin name `ai-guardian-bifrost` | Bifrost identifies the loaded plugin |
| `PreRequestHook` | Once for a logical Bifrost request | Records no security decision and returns immediately; this hook is not an enforcement gate because Bifrost treats its errors as non-blocking | Request continues to the per-attempt gate |
| `PreLLMHook` | Before every provider attempt, including retries/fallback candidates | Serializes supported chat, text-completion, responses, and embedding input; removes credential fields; asks the daemon to scan injection, context poisoning, secrets, and PII | Nonblocking or daemon-paused verdict continues; daemon-check failures (including unavailability) and invalid verdicts continue under fail-open policy or deny terminally under fail-closed policy. Missing client state, malformed request content, and explicit daemon denials always short-circuit with no fallback |
| `PostLLMHook` | After each provider response or streaming delta, before the send gate | Scans supported non-streaming output without credentials; calls `inspectStream` to pause streaming delivery, bound retained content and replay storage, accumulate the response, and scan at completion | Nonblocking verdict returns or resumes delivery; blocks and required redaction deny; daemon and invalid-verdict errors follow configured failure policy; structural stream failures always deny; existing non-streaming provider errors are preserved |
| `PreMCPHook` | Before a generic MCP tool, prompt, resource, completion, list, or ping operation | Sends a bounded allowlisted MCP envelope containing operation metadata and content, excluding transport credentials and raw error text | Clean or paused operation continues; denial is a terminal MCP short-circuit; unknown operations fail closed |
| `PostMCPHook` | After a generic MCP result, including a stable existing error code, before return to the caller | Scans the bounded result envelope while excluding credentials and raw error messages | Nonblocking result returns; blocks and required redaction deny; daemon and invalid-verdict errors follow configured failure policy; existing MCP errors remain preserved when inspection allows |
| `HTTPTransportStreamChunkHook` | On each HTTP stream chunk delivered or replayed after the send gate | Requires approval recorded by `PostLLMHook`; it does not buffer or scan content | Approved chunks pass; cancellation, nil/error chunks, missing inspection state, and unapproved replay (including forced drains of incomplete streams) terminate delivery |
| `Cleanup` | Bifrost unloads the plugin | Drops the active daemon client | Plugin resources are released |

The following documented Bifrost transport hooks are not exported by the current
plugin and must not be described as protected surfaces: `HTTPTransportPreAuthHook`,
`HTTPTransportPreHook`, `HTTPTransportPostHook`, and
`HTTPTransportResponseHeadersHook`. HTTP authentication, OAuth exchange,
provider-native passthrough, and native realtime/WebSocket frames therefore do
not gain coverage merely because an HTTP or LLM hook exists.

The documented plugin contract is evidence of availability, not proof that every
Bifrost API surface reaches these hooks. Runtime qualification remains limited
to the pinned source revision and the scenarios listed in the compatibility
guide.

## Enforcement Contract

### Request path

For each hook invocation, the plugin creates an opaque correlation ID and sends
bounded content to the daemon using the existing middleware check shape. The
current adapter includes the normalized provider/model content and an optional
operator-configured project directory; it does not claim to receive Bifrost
gateway or provider-attempt IDs.

```json
{
  "content": "<bounded serialized request content>",
  "checks": ["injection", "context_poisoning", "secrets", "pii"],
  "action": "block",
  "correlation_id": "<opaque id>",
  "project_dir": "<operator-mapped canonical path>"
}
```

The payload omits provider credentials, authorization headers, and other
transport secrets. Embedding inputs are serialized through the same bounded
request path. Serialization failures deny the request. Content over the configured
payload limit is not sent to the daemon; this client-check error follows the
configured failure policy.

An explicit daemon block becomes a Bifrost short-circuit with a stable,
non-secret reason code such as `ai_guardian_denied`. It must be tagged as a
security denial in plugin context so Bifrost cannot classify it as an ordinary
provider failure eligible for fallback.

### Response path

For a complete non-streaming response, the plugin sends the response content to
the daemon before returning it to the caller. A block prevents delivery. The
current adapter does not apply daemon-provided replacement text: it denies when
`blocks()` or `requiresRedaction()` is true. Explicit advisory `warn`, `log`, and
`log-only` findings remain nonblocking even with best-effort `redacted` text.
Required `redact` actions and non-empty replacements without explicit advisory
action metadata deny delivery. Invalid verdicts and daemon errors follow the
configured failure policy.

For streaming, inspecting each chunk independently is insufficient for findings
that span chunks or split UTF-8. `PostLLMHook` calls `inspectStream` to pause the
Bifrost stream, retain chunks in the host gate, and inspect the final accumulated
response as the bounded unit. A nonblocking verdict resumes delivery; final
daemon check errors and invalid verdicts also permit resume when the configured
failure policy allows them. Structural stream failures and security denials
clear held content and terminate. The HTTP transport hook rejects replay without
recorded approval, including forced drains of incomplete streams.

### Retry and fallback invariant

The security decision is evaluated before every provider attempt. A denial is a
terminal security outcome for the logical request, not a retryable upstream
failure. The plugin must preserve a denial marker in request context and tests
must prove that configured fallback providers are not attempted after denial.

Clean verdicts may be evaluated again for each attempt because destination-aware
policy can differ by provider, region, or local/cloud classification.

## Identity, Policy, and Connectivity

The plugin uses operator-controlled configuration and authenticated daemon
transport:

- Local mode uses the permission-protected Unix socket by default.
- Remote mode requires an explicitly configured endpoint, TLS verification, and
  a protected bearer token or equivalent authenticated channel.
- The optional Broker is not used by the current plugin transport.
- `AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR`, when configured, is resolved to an
  absolute path and sent as daemon context; it is not caller authorization.
- The current plugin does not perform separate daemon identity, policy-version,
  scanner-ownership, or configuration-reload checks. Those remain deployment
  and daemon responsibilities.

No unredacted request, response, credential, or daemon token may be written to
plugin logs. Logs should contain only correlation IDs, operation/provider class,
bounded byte counts, decision, reason code, and audit-safe finding summaries.

## Coverage Matrix

| Traffic or operation | Proposed seam | Spike conclusion | MVP |
| --- | --- | --- | --- |
| Chat completions | `PreLLMHook` / `PostLLMHook` | Supported if schemas and short-circuit semantics verify | Yes |
| Responses API | Same hooks | Supported if typed content is fully serializable | Yes |
| Embeddings, batched | `PreLLMHook` | Required; item-level or whole-batch bounded inspection must be proven | Yes |
| Codebase indexing | Embedding hook path | Candidate coverage; verify Kilo request path reaches Bifrost | Yes if path is covered |
| Automatic memory generation | LLM hook path | Candidate coverage; verify independent background client configuration | Validate, then yes |
| Non-streaming response | `PostLLMHook` | Suitable for pre-delivery inspection if no earlier commitment | Yes |
| Streaming response | `PostLLMHook` plus `HTTPTransportStreamChunkHook` | Chat/text-completion streams require a single choice at index 0; Responses API stream events are also supported; both hooks and an active, clearable host stream gate are required | Bounded end-of-stream inspection before delivery; direct SDK consumers bypassing the HTTP guard are not verified |
| Native realtime/WebSocket | setup/session hooks | No verified v2.6.0 frame hook; HTTP setup alone does not cover frames | Unsupported; fail closed until adapter/harness proof |
| ChatGPT OAuth passthrough | transport/auth path | Unverified; must prove credentials are never sent to daemon and content still reaches gate | Defer |
| Gateway MCP operations | `PreMCPHook` / `PostMCPHook` | Generic request/result hooks provide bounded allowlisted content; connect/auth paths remain outside the seam | Yes for generic hooks; connect/auth unsupported |
| Provider retry/fallback | per-attempt `PreLLMHook` | Must be tested as a security invariant | Yes |

Coverage labels mean: **Supported** is source and harness verified;
**Partial** has a hook but lacks a safe complete-content contract;
**Unverified** has documentation evidence only; **Deferred** is outside MVP.

## Failure Matrix

| Condition | Required behavior |
| --- | --- |
| Daemon unavailable or timeout | Follow global `on_scan_error` or the explicit Bifrost override; fail-closed denies, fail-open continues or resumes a structurally valid held stream |
| Authentication/TLS failure | Invalid client configuration denies initialization; runtime daemon transport errors follow configured failure policy without selecting another daemon |
| Invalid verdict | Follow configured failure policy, including at the final stream check |
| Required redaction or ambiguous non-empty replacement | Deny delivery; explicit advisory action metadata does not require replacement |
| Structural stream failure | Missing/unclearable gate, unsupported schema/choice, incomplete or cancelled stream, oversized content/replay, or assembly failure always denies regardless of failure policy |
| Explicit security block | Terminal denial; no provider fallback |
| Payload exceeds configured limit | Do not send oversized content to the daemon; non-streaming client-check errors follow configured failure policy, while streaming limit failures always deny |
| Unsupported operation/schema | Deny or reject plugin configuration; never silently pass |
| Daemon paused | Follow explicit daemon pause contract; document whether request inspection skips or denies |
| Provider transport failure after clean verdict | Bifrost may retry according to its policy, but every new attempt re-enters the request gate |
| Plugin unavailable/disabled | Existing AI Guardian agent-only deployments remain independent; middleware-only mode must not advertise protection |

The client starts fail-closed, then reads the global `on_scan_error` policy
(`allow` or `block`); generated configuration uses `allow`. If no valid policy
can be read, it remains fail-closed. `AI_GUARDIAN_BIFROST_FAILURE_MODE`, when
set, overrides that policy with `fail_open` or `fail_closed`. This policy applies
to daemon check errors and invalid verdicts, including the final stream check,
not structural stream failures. Explicit security denials remain terminal in
both modes and must never become provider retries.

### Realtime/WebSocket enforcement boundary

The current Bifrost plugin does not claim native realtime/WebSocket coverage.
The v2.6.0 compatibility target verifies the HTTP and LLM hook surface, but it
does not establish that an upgrade hook observes the complete session or that
frame decisions occur before delivery. Therefore the native realtime path is
unsupported rather than implicitly allowed.

The Go middleware includes a bounded `webSocketSession` contract for a future
adapter. A compliant adapter must gate the upgrade, inspect complete text
frames in sequence, and release no frame before an allow decision. Per-session
state is bounded to 256 messages, the configured payload size, and five minutes
of inactivity. Query data is stripped before daemon inspection. Binary frames,
malformed input, cancellation, expiry, daemon failure, malformed verdicts, and
explicit denials terminate the session. Explicit security denials remain
terminal regardless of failure-open policy.

## Deployment Modes

- **Agent-only:** existing hooks and daemon behavior; Bifrost is absent.
- **Middleware-only:** Bifrost plugin plus authenticated daemon; protects traffic
  that traverses the configured gateway, including eligible background requests.
- **Hybrid:** agent hooks and Bifrost middleware share the daemon policy. Scanner
  ownership must be explicit to avoid duplicate redaction or conflicting
  decisions; the OpenShell `both` rejection is a useful precedent.

Bifrost and the Broker are optional. Installing or removing the plugin must not
  change standalone daemon, tray, Console, SDK, or agent integrations.

## MVP and Follow-up Issues

The #2861 MVP is implemented for the pinned Bifrost revision and covered by the
Go tests plus the reusable runtime-contract workflow. Maintenance of the MVP
means keeping the following invariants true: authenticated daemon access,
credential-free bounded payloads, per-attempt request checks, pre-delivery
non-streaming and buffered-stream checks, generic MCP request/result checks, and
terminal security denials that cannot trigger provider fallback.

### Separate follow-ups

- Qualify an incremental streaming state protocol if a future Bifrost release
  changes the current bounded pause/resume gate. `PostLLMHook` holds delivery
  until the final inspection decision; the HTTP chunk hook guards approved
  replay, and denied buffers are cleared before termination.
- Qualify native realtime/WebSocket session and frame hooks.
- Qualify OAuth passthrough and provider-native passthrough surfaces.
- Qualify MCP connection setup, OAuth credential exchange, and provider-native
  passthrough paths that bypass the generic `PreMCPHook`/`PostMCPHook` surface.
- The shared, versioned middleware semantics are now defined in
  [MIDDLEWARE_CONTRACT.md](MIDDLEWARE_CONTRACT.md) and covered by reusable
  fixtures. This is a data contract, not a generalized adapter framework; do
  not refactor OpenShell as part of #2861.
- Define Broker integration only through #2640 boundaries; do not make Broker a
  Bifrost prerequisite.

## Readiness Assessment

#2861 has a narrow, pinned MVP implementation. The remaining qualification work
is limited to unsupported transport surfaces and future Bifrost revisions. The
principal residual risk is a documented hook that runs after a response or
stream has already become client-visible; the current stream gate avoids that
risk by holding chunks until the final bounded decision.

## Evidence

- Bifrost plugin documentation: <https://docs.getbifrost.ai/plugins/getting-started>
- Bifrost Go plugin guide: <https://docs.getbifrost.ai/plugins/writing-go-plugin.md>
- Initial source target: `transports/v2.6.0`, commit
  `172617bb045c6f43d697843c115e64f0155ed143`
- OpenShell middleware README: `rust/openshell-middleware/README.md`
- OpenShell daemon contract: `rust/openshell-middleware/src/daemon.rs`
- OpenShell policy mapping: `rust/openshell-middleware/src/policy.rs`
- OpenShell request enforcement: `rust/openshell-middleware/src/http.rs`
- OpenShell response enforcement: `rust/openshell-middleware/src/response.rs`
- OpenShell WebSocket enforcement: `rust/openshell-middleware/src/websocket.rs`
- OpenShell protocol contract: `src/ai_guardian/middleware/openshell/v0_1_2/proto/supervisor_middleware.proto`
