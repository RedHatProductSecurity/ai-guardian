# Shared Middleware Contract

**Contract:** `ai-guardian.middleware` **v1**

The machine-readable contract is `src/ai_guardian/middleware/contract.json`.
The regression matrix is `tests/fixtures/middleware_contract.json`. OpenShell,
Bifrost, and the optional LiteLLM adapter must preserve these semantics while
translating them into their native gateway APIs.

## Shared Semantics

- The daemon receives bounded content, selected checks, `action: block`, an
  opaque correlation ID, and trusted operator-mapped project context.
- Transport credentials, authorization headers, cookies, and bearer tokens are
  excluded at their known transport schema locations before the daemon boundary.
  Application arguments, tool schemas, instructions, and results remain subject
  to inspection even when their property names resemble credential fields.
- `allow`, `deny`, and `paused` are daemon-authoritative outcomes. A pause
  continues traffic without treating the request as clean evidence.
- A daemon denial is terminal and must not become a provider retry or fallback.
- Advisory findings with `should_block: false` or a nonblocking `action_taken`
  (`warn`, `log`, or `log-only`) do not become malformed verdicts. Findings from
  older daemons without action metadata remain blocking.
- The daemon may include best-effort `redacted` text for advisory findings.
  Explicit `warn`, `log`, and `log-only` findings do not require replacing the
  original output merely because that field is populated. Explicit blocking
  verdicts and required `redact` actions remain terminal when the host cannot
  safely apply a replacement; missing or ambiguous replacement-policy metadata
  is not treated as permission to release unsupported replacement content.
- Daemon unavailability and malformed verdicts follow adapter-specific failure
  policy. OpenShell denies control-plane failures. Bifrost reads global
  `on_scan_error` (generated configuration uses `allow`), with an explicit
  deployment override and a fail-closed fallback when no valid policy is read.
  LiteLLM uses `AI_GUARDIAN_LITELLM_FAILURE_MODE` (`fail_closed` or `fail_open`)
  when explicitly set; otherwise it reads global `on_scan_error`, with a closed
  fallback when no valid policy is available. Explicit daemon denials always
  block, even when failure handling allows errors.
- Payload limits, unsupported operations, and unavailable capability paths must
  be reported explicitly and fail closed unless the configured failure mode
  applies to a control-plane error.

## Adapter Boundaries

OpenShell maps allow, deny, pause, and redaction to protocol actions
(`Allow`/`PassThrough`, `Deny`, `Skip`, and `Transform`). Its capability
handshake and HTTP/WebSocket phase rules remain OpenShell-specific.

Bifrost maps the same outcomes to hook continuation, terminal security
short-circuits, stream resume/termination, and response handling. Hook ordering,
provider-attempt identity, fallback suppression, and native plugin loading remain
Bifrost-specific. The current Bifrost adapter does not apply replacement text:
request hooks enforce daemon blocking decisions without rewriting request
content. Response/output gates additionally deny required `redact` actions and
non-empty `redacted` fields without explicit advisory action metadata. This
additional redaction check is not implemented by the request hooks. Explicit advisory `warn`,
`log`, and `log-only` findings remain nonblocking even with best-effort redacted
text. Structural stream failures always deny; final daemon check errors and
invalid verdicts follow Bifrost's configured failure policy.
Unsupported Bifrost surfaces must remain explicitly reported, not silently
treated as protected.

LiteLLM's native class is
`ai_guardian.middleware.litellm.guardrail.AIGuardianGuardrail`. Its operator-owned
proxy registration uses `pre_call` and `post_call` modes with `default_on: true`,
as a mode list or separate instances. Each instance honors its configured phases
while independently checking each selected deployment attempt. There is no caller/admin
metadata disable switch. Supported nonstream callback types cover chat/text
completion, text embeddings, Responses, and `anthropic_messages`, including
supported tool schemas/arguments. Pinned synthetic Router probes and the
isolated #2998 HTTP run establish per-attempt retry/fallback gates and terminal
denials for the exercised local proxy; external deployed qualification remains
pending.

LiteLLM streaming is narrower: single-choice chat/text with one content or refusal
channel, without tool deltas, logprobs, or unqualified replay fields. It buffers through a valid finish marker and complete
upstream, then checks with the daemon before replay. The implemented replay cap
defaults to four times the inspection limit. Structural failures always deny;
final daemon errors follow failure policy. Required redaction terminates rather
than rewriting requests or responses. Daemon block/redaction uses native
`GuardrailRaisedException` status 400 with `blocked_content=True`; unsupported or
unverified content/errors use status 503 with `blocked_content=False`, not a
content-denial classification that could permit silent batch dropping.

The public async `guarded_acompletion` helper owns outer response/cache/stream
gates and disallows retry/fallback configuration. Raw/unregistered and synchronous
SDK calls are excluded. All MCP operations are excluded: neutral `mcp_envelope`
does not establish a native integration. Static and instance capability reports
describe version/configuration without claiming active registration. See
[LiteLLM Middleware](LITELLM_MIDDLEWARE.md) for the implemented/local/native versus
pending HTTP/deployment qualification matrix and remaining exclusions.

Adapters run the shared regression cases where their native seam supports
the scenario. The fixture is intentionally data-only so each implementation can
retain its own transport and gateway test harness.

## Capability Discovery

Adapters must advertise or verify the capabilities needed by their deployment
before claiming protection. A missing capability, unsupported operation, or
unverified commitment boundary is an unsupported path, not an implicit allow.
See the adapter-specific guides for OpenShell, Bifrost, and LiteLLM details.
