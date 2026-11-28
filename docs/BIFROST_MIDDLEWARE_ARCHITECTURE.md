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
- fail-closed behavior for daemon, authentication, timeout, malformed-verdict,
  and response-inspection failures.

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

### Installation Contract

Installation is intentionally an operator action, not part of the AI Guardian
Python installer. The operator selects the release asset whose filename matches
the Bifrost version, Go toolchain, operating system, and architecture; verifies
the published SHA-256 checksum; and copies the shared object to a protected,
operator-owned Bifrost plugin directory. The absolute plugin path is then
registered in Bifrost's plugin configuration and Bifrost is restarted or
reloaded using its documented lifecycle command.

The plugin must not be loaded from a writable project or user-content
directory. Daemon endpoint credentials belong in the deployment's protected
environment or secret store and must never be embedded in plugin configuration
examples or logs. The Python installer does not install Bifrost, replace its
host binary, or automatically configure a gateway.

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
are not accepted from client requests. If the configured daemon cannot be
reached or returns an invalid verdict, the security-enforcing profile fails
closed. `AI_GUARDIAN_BIFROST_FAILURE_MODE=fail_open` is an explicit
monitoring-only mode for control-plane failures; it does not convert an
explicit daemon security denial into an allow or provider fallback.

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
    alt deny or control-plane failure
        Daemon-->>Plugin: block or invalid/unavailable
        Plugin-->>Bifrost: security short-circuit
        Bifrost-->>App: denial; no provider call
    else allow
        Daemon-->>Plugin: validated allow
        Plugin-->>Bifrost: continue
        Bifrost->>Provider: provider request
        Provider-->>Bifrost: response
        Bifrost->>Plugin: PostLLMHook
        Plugin->>Daemon: bounded response content
        Daemon-->>Plugin: allow, redact, or block
        Plugin-->>Bifrost: pass, replacement, or delivery denial
        Bifrost-->>App: protected response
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
| Response gate | Streaming RPC with explicit body mode | `PostLLMHook` for non-streaming responses; `HTTPTransportStreamChunkHook` pauses and buffers HTTP streams until bounded end-of-stream inspection |
| Daemon transport | Protected Unix socket by default; authenticated HTTP alternative | Reuse the same daemon contract and credential rules through a Go client |
| Policy | Validated scanner ownership and explicit scan plan | Plugin configuration maps to daemon checks; unsupported mappings reject configuration |
| Failure | Request and response control-plane errors deny | Deny provider attempt and prevent fallback from treating denial as ordinary provider failure |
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
| `PreLLMHook` | Before every provider attempt, including retries/fallback candidates | Serializes supported chat, text-completion, responses, and embedding input; removes credential fields; asks the daemon to scan injection, context poisoning, secrets, and PII | Clean or daemon-paused verdict continues; explicit denial, malformed content, unavailable daemon, or invalid verdict produces a terminal short-circuit and no fallback; configured fail-open applies only to control-plane failures |
| `PostLLMHook` | After a non-streaming provider response and before Bifrost returns it | Serializes supported chat, text-completion, responses, and embedding output without credentials and scans it | Clean result returns; blocked, malformed, unsupported, or unavailable inspection prevents delivery; an existing provider error is preserved |
| `PreMCPHook` | Before a generic MCP tool, prompt, resource, completion, list, or ping operation | Sends a bounded allowlisted MCP envelope containing operation metadata and content, excluding transport credentials and raw error text | Clean or paused operation continues; denial is a terminal MCP short-circuit; unknown operations fail closed |
| `PostMCPHook` | After a generic MCP result, including a stable existing error code, before return to the caller | Scans the bounded result envelope while excluding credentials and raw error messages | Clean or paused result returns; blocked, malformed, or unavailable inspection returns a terminal security error; existing MCP errors remain preserved when inspection allows |
| `HTTPTransportStreamChunkHook` | For each HTTP response stream chunk, with a final invocation marked by Bifrost's stream-end context | Pauses the stream, buffers chunks, and scans the bounded assembled response only at end of stream so findings spanning chunks and split UTF-8 are visible | Non-final chunks remain held; a clean final verdict resumes delivery; denial, cancellation, invalid chunks, unsupported stream context, oversized content, invalid verdict, or unavailable daemon clears the buffer and terminates the stream; explicit denial remains blocking in fail-open mode |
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
request path; if serialization or the configured payload limit cannot safely
represent the input, the request is denied.

An explicit daemon block becomes a Bifrost short-circuit with a stable,
non-secret reason code such as `ai_guardian_denied`. It must be tagged as a
security denial in plugin context so Bifrost cannot classify it as an ordinary
provider failure eligible for fallback.

### Response path

For a complete non-streaming response, the plugin sends the response content to
the daemon before returning it to the caller. A block prevents delivery. The
current adapter does not apply daemon-provided replacement text: any non-empty
`redacted` verdict is treated as a terminal denial. A malformed replacement,
invalid verdict, or daemon failure also blocks delivery.

For streaming, inspecting each chunk independently is insufficient for findings
that span chunks or split UTF-8. The current adapter pauses the Bifrost stream,
buffers chunks, and uses the final accumulated response as the bounded unit. It
resumes only after a clean verdict and clears the buffer before terminating on
denial or inspection failure.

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
| Streaming response | `HTTPTransportStreamChunkHook` | Bifrost pause/resume gate buffers chunks until the bounded assembled response is inspected; denied buffers are cleared before termination | Supported with bounded end-of-stream inspection; delivery begins after the final decision |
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
| Daemon unavailable or timeout | Deny before provider call or response delivery in the default `fail_closed` mode; explicit `fail_open` monitoring mode may resume the held stream |
| Authentication/TLS failure | Deny; do not fall back to another daemon or provider |
| Invalid verdict or replacement | Deny and record a protocol-error audit event |
| Explicit security block | Terminal denial; no provider fallback |
| Payload exceeds configured limit | Deny without scanning |
| Unsupported operation/schema | Deny or reject plugin configuration; never silently pass |
| Daemon paused | Follow explicit daemon pause contract; document whether request inspection skips or denies |
| Provider transport failure after clean verdict | Bifrost may retry according to its policy, but every new attempt re-enters the request gate |
| Plugin unavailable/disabled | Existing AI Guardian agent-only deployments remain independent; middleware-only mode must not advertise protection |

Fail-open may be offered only as an explicit, separately documented monitoring
mode (`AI_GUARDIAN_BIFROST_FAILURE_MODE=fail_open`). It is not acceptable as
the default for a security-enforcing profile and must never turn an explicit
security denial into a provider retry.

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
  changes the current bounded pause/resume gate. The current stream-chunk hook
  buffers until end-of-stream, delivers clean streams only after inspection, and
  clears denied buffers before termination.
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
