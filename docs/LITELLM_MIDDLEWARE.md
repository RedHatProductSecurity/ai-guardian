# LiteLLM Middleware

> Start with the common [Middleware Onboarding](MIDDLEWARE_ONBOARDING.md) guide
> for daemon, policy, credential, optional-package, setup-command, and
> operator-owned YAML/environment steps. This document retains LiteLLM's native
> adapter behavior, codec boundaries, and qualification evidence.

## Status and Scope

Issue #2985 adds an optional native LiteLLM guardrail against the shared
[`ai-guardian.middleware` v1 contract](MIDDLEWARE_CONTRACT.md). The default target
is **LiteLLM 1.116.0**, and the qualified support set is LiteLLM
**1.112.2**, **1.113.0**, and **1.116.0**, recorded in
`src/ai_guardian/middleware/litellm/compatibility.json`. A compatibility file or
configuration example is not a certificate that a running proxy is protected.
Focused tests and credential-free native probes against each qualified version provide
local evidence. An isolated installed-wheel HTTP proxy run against a real
isolated daemon now adds local request/response and streaming evidence; external
CI and operator deployment qualification remain separate gates in the matrix
below.

The native class path is
`ai_guardian.middleware.litellm.guardrail.AIGuardianGuardrail`. Protection applies
only to supported calls that actually traverse the registered guardrail and its
daemon check. It does not protect every application that imports LiteLLM, nor
does it replace IDE hooks, sandbox isolation, or network policy.

## Onboarding Boundary

Follow [Middleware Onboarding](MIDDLEWARE_ONBOARDING.md#configure-litellm) for
the optional installation, intended `ai-guardian setup --middleware litellm
install` entry point, separate YAML/environment configuration, and credential
placement. The default extra pins `litellm==1.116.0`; to select a qualified
older runtime, install base `ai-guardian` and the exact
`litellm[proxy]==1.112.2` or `litellm[proxy]==1.113.0` dependency explicitly. The base `ai-guardian`
installation does not depend on LiteLLM and must remain usable without it.
Choose one exact version per environment. Installing an extra does not register
a proxy guardrail, start a daemon, configure provider credentials, or install
all optional dependencies needed to operate a LiteLLM proxy. The operator owns
the proxy environment and its startup configuration.

The [pinned upstream LICENSE](https://github.com/BerriAI/litellm/blob/v1.116.0/LICENSE)
licenses content outside `litellm/enterprise/` under MIT. The
[`litellm/enterprise/` directory](https://github.com/BerriAI/litellm/tree/v1.116.0/litellm/enterprise)
has a separate commercial `LICENSE.md`. This integration targets the
non-enterprise guardrail API; it does not grant enterprise rights, import
enterprise modules, or redistribute enterprise code. A proxy installation using
`litellm[proxy]` may pull a separately licensed `litellm-enterprise` package;
operators must review that transitive dependency and the deployment image's
licenses independently.

## Registration Boundary

The proxy integration targets operator-owned LiteLLM guardrail configuration:
two named instances of the native class, one in `pre_call` mode and one in
`post_call` mode, each with `default_on: true`. Keep that configuration outside
requester control. The native adapter implements both input and output gates;
configure both proxy lifecycle modes to cover the proxy boundary as well as
deployment callbacks.

The canonical YAML registration is maintained in
[Middleware Onboarding](MIDDLEWARE_ONBOARDING.md#litellm-yaml-registration);
model/provider routing remains intentionally separate.

LiteLLM also accepts `mode: [pre_call, post_call]` on one instance. Each instance
honors its trusted configured modes: `pre_call` checks inputs and `post_call`
checks outputs. Configure both phases for bidirectional protection. The proxy
and per-deployment lifecycle can inspect content more than once; per-attempt
checks intentionally do not reuse a proxy-prechecked marker.

The adapter overrides stock deployment selection/deduplication: caller guardrail
lists and proxy-prechecked markers do not suppress its per-attempt input checks.
Pinned synthetic Router probes establish retry/fallback re-entry and terminal
denials for the qualified nonstream routes below. Installed-wheel HTTP and
rootless-container qualification add real-daemon request/response and stream
evidence for LiteLLM 1.116.0; those local runs are not proof of an external deployment. There is no
request-level disable switch, including through
purported admin fields. Operator disablement means removing trusted host
registration, not setting caller metadata. Project context, daemon address,
credentials, failure policy, and resource limits are operator-owned.

### Explicit Async SDK Helper

Use the public helper instead of raw SDK calls:

```python
from ai_guardian.middleware.litellm import guarded_acompletion

response = await guarded_acompletion(
    model="operator-configured-model",
    messages=[{"role": "user", "content": "Explain this example."}],
)
```

This helper supports async chat completion only. It checks input before invoking
`litellm.acompletion`, checks the returned response outside native callback
handling (including cache-return paths), and wraps streaming output in the full
buffered gate when `stream=True`. It forces `num_retries=0`, rejects nonzero
request retry counts and retry-policy/fallback arguments, and rejects active
global `litellm.num_retries`, `litellm.retry_policy`, or `litellm.fallbacks`.
It does not expose Router retry/fallback support.

Raw/unregistered SDK calls and synchronous SDK calls are excluded. Merely
registering a callback is not equivalent to using this helper: native SDK retry
handling can bypass decorated checks, cache paths can skip post callbacks, and
per-chunk callbacks can swallow errors. The helper's outer gates avoid relying
on those paths. Importing the package alone does not intercept any call.

### Capability Reports

`ai_guardian.middleware.litellm.capabilities()` reports the adapter version,
qualified pin, installed LiteLLM version (or `None`), supported call types,
helper entry point, streaming boundary, and exclusions without importing
LiteLLM. Its `enabled_modes=[]`, `active=False`, and
`registration_verified=False` deliberately do not certify activation.
An instance's `capability_report()` adds configured hook modes, failure mode,
content limit, and replay limit, but still does not claim host registration.
The native guardrail requires the exact installed pin; constructing it with a
missing or different LiteLLM version fails explicitly.

## Daemon Transport

Transport and trust are configured by the operator, not inferred from model
messages or request metadata. Use the shared transport table and LiteLLM-specific
environment in [Middleware Onboarding](MIDDLEWARE_ONBOARDING.md#shared-daemon-transport).
The native adapter uses the local Unix socket or verified HTTPS transport from
that configuration and does not use the Broker. The project variable is the
sole trusted project input; provider content cannot select or override it.

## Enforcement and Failure Policy

- Explicit daemon denials are terminal even under a fail-open error policy.
- A daemon pause allows continuation without claiming a clean scan.
- Advisory `warn`, `log`, and `log-only` findings remain nonblocking. Legacy
  findings without action metadata remain blocking under the shared contract.
- Required output redaction denies instead of releasing an unsupported partial
  replacement. Best-effort advisory redacted text alone is not a block.
- Unavailable daemons and malformed verdicts follow the explicit LiteLLM failure
  override when set; otherwise they follow global `on_scan_error`. If no valid
  policy is available, the fallback is closed. Generated global configuration
  may select `allow`; do not assume every deployment is fail-closed.
- Structural errors, unsupported codec shapes, and payload limits deny rather
  than silently becoming protected allows. A control-plane failure policy does
  not authorize an unsupported operation.

Required redaction also terminates input checks rather than rewriting requests.
The adapter returns safe error categories rather than raw scanned text,
provider credentials, or daemon exception bodies. Explicit daemon block or
required-redaction verdicts raise `GuardrailRaisedException` with status `400`
and `blocked_content=True`. Unsupported/unverified data and fail-closed scan
errors raise status `503` with `blocked_content=False`: they are terminal
inability-to-verify errors, not inspected content denials that a host might
silently drop from a batch. Batch operation itself remains excluded.

Pinned synthetic Router evidence establishes that both error classes remain
terminal rather than triggering retry/fallback. Deployed HTTP behavior remains
a qualification gate. The core logs bounded byte counts, opaque correlation
IDs, decisions, and stable error codes without raw content. Its HTTPS deadline
bounds transport phases; system DNS resolution remains outside socket timeout
control.

## Supported Nonstream Calls

| Native callback call types | Bounded content inspected |
|---|---|
| `completion`, `acompletion` | Chat messages, supported text/refusal blocks, tool schemas/arguments and response choices |
| `text_completion`, `atext_completion` | Text prompts and response choices |
| `embedding`, `aembedding` | String or nonempty string-list input; output must be strictly validated finite numeric embedding rows |
| `responses`, `aresponses` | Text input/instructions, supported message/function/reasoning items, tool schemas/arguments and output items |
| `anthropic_messages` | Text/system/message content, supported tool-use/results and response content blocks |

The async Anthropic Router alias also dispatches the native callback type
`anthropic_messages`; `aanthropic_messages` is not an additional advertised
native callback type. Nonstream tool schemas and arguments are supported content,
not blanket exclusions. Numeric embedding output is validated and bounded before
inspection; this does not imply detection of semantic secrets inside vectors.
Nontext embedding inputs, media blocks, passthrough bodies, and unknown shapes
are rejected. The neutral codec's broader accepted names do not independently
establish a native host integration.

## Streaming and Exclusions

The streaming codec, unlike nonstream calls, is narrowly scoped to
**single-choice chat/text plain content or refusal, without tool deltas**.
Supported streaming buffers the complete upstream through a valid finish marker,
checks one consistently reconstructed content or refusal channel with the daemon, and only then
replays retained chunks. It requires a supported finish reason (`stop`, `length`,
or `content_filter`); trailing usage-only chunks are allowed after completion.
Mixed content/refusal channels, logprobs, and unqualified chunk/choice fields are
rejected rather than replayed outside the inspected projection. Native text
terminal chunks may omit text only after earlier text chunks establish the codec.
No partial unapproved model text is released. This increases first-output latency
and requires bounded memory; it is not incremental scan-and-forward.

Incomplete, malformed, unsupported, or oversized streams must terminate without
replaying buffered content, regardless of fail-open policy. The implemented
`AI_GUARDIAN_LITELLM_MAX_REPLAY_BYTES` limit bounds replay storage separately from
the inspection payload limit and defaults to four times that limit. A final
daemon control-plane error follows the configured failure mode; a daemon denial
or required redaction always terminates. Source iterators are closed on exit.
Pinned synthetic iterator evidence is distinct from an HTTP client's final
framing, disconnect, cancellation, and no-leak behavior. The local host and
rootless-container HTTP runs covered supported final framing and no-leak cases;
external deployment behavior remains a separate gate.

The following are explicitly excluded from protection claims: Responses and
Anthropic streaming, embedding streaming/nontext inputs, tool streams, multiple
streaming choices, images/audio/video and other media, realtime, batch/files
endpoints, passthrough routes, raw/unregistered SDK calls, and synchronous SDK
helpers. Unsupported paths must be rejected at the registered
adapter or prevented by operator routing policy; traffic that never invokes the
adapter cannot be blocked by it. Native callback availability is not evidence
of endpoint coverage.

**All MCP operations are excluded.** Native guardrail construction rejects MCP
modes. Prompt/resource hooks are absent from the reviewed generic host seams,
and binary/no-text tool results can skip host guardrail handling. The neutral
`mcp_envelope` helper is not a LiteLLM MCP integration. Removing known MCP
transport fields from model tool schemas does not protect an MCP transaction.

## Deployment Ownership

| Deployment | Operator responsibilities | Qualification |
|---|---|---|
| Local process | Same-environment installation, protected configuration, socket ownership, daemon lifecycle, project mapping | Installed-wheel real-daemon HTTP request/response and streaming matrix passed for LiteLLM 1.116.0; operator deployment remains separate |
| Container | Install optional extra in proxy image; mount socket or use verified HTTPS; non-root credential/config ownership; explicit egress and provider routing | Rootless Podman image/runtime proof passed for LiteLLM 1.116.0; Kubernetes/OpenShift and external deployment remain separate |
| Kubernetes | Secret-backed token/CA mounts, service identity and DNS, network policy, readiness, daemon availability and policy context | Pending cluster run |
| OpenShift | Kubernetes requirements plus restricted security context, allowed UID/file permissions, mounted-secret access and service TLS trust | Pending cluster run |

Do not assume a container's loopback reaches a host daemon. Do not expose a Unix
socket or bearer credential to model-controlled workloads. Keep proxy admin
configuration and mounted Secrets read-only where practical, rotate credentials
through the operator's secret management, and restrict daemon and provider
network access. TLS trust must validate the actual service hostname. A Broker,
automatic cluster provisioning, and automatic trust enrollment are not part of
this adapter.

## CI And Release Workflows

LiteLLM has separate orchestration, reusable build/runtime qualification, and
compatibility monitoring workflows, analogous to the Bifrost workflow surfaces.
Its deliverable remains the normal AI Guardian Python wheel with the optional
`litellm` extra, not an independently published package or native plugin.

| Workflow | Trigger / caller | Responsibility |
|---|---|---|
| `litellm-middleware.yml` | Relevant pull requests, main pushes, manual dispatch | Read-only installed-wheel validation; fork PRs do not receive publication credentials |
| `litellm-build.yml` | Reusable workflow | Build the normal wheel at an exact source SHA; retain wheel, SHA-256 checksum and CI provenance |
| `litellm-runtime-contract.yml` | Standalone validation, Release Readiness, stable/TestPyPI, nightly RC and Early Bird qualification | Install the exact supplied wheel or build once if absent; run related unit/UX contracts and the native probe for every qualified runtime on Linux Python 3.10/3.12/3.14 |
| `litellm-compatibility-monitor.yml` | Monthly on the 1st at 09:15 UTC, manual dispatch | Compare the default exact pin with newer stable non-yanked PyPI releases and create a deduplicated review issue; never update the support set automatically |

The workflow was added after the December 1, 2026 schedule. Manual dispatch
[#48210363146](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48210363146)
passed on December 9, 2026; the first eligible scheduled verification is
January 1, 2027 at 09:15 UTC.

Runtime validation verifies installed package identity, packaged compatibility
metadata and the wheel hash, then runs outside the checkout without an editable
install or source-path override. Safe JSON reports contain source/wheel identity,
Python/runtime versions, test status/counts and native probe case results, not raw
prompts, responses, daemon credentials, or subprocess logs. Artifact names include
caller namespace, source SHA, run/attempt and Python version so nested readiness
and release gates cannot overwrite one another.
Original release distributions and their separate source-provenance artifact use
stable source/version names within the same run, preserving their bytes across
failed-job retries. The shared builder restores and validates both rather than
rebuilding or overwriting successful artifacts.

Stable and TestPyPI publication waits for qualification of the original Python
distribution artifact. Nightly promotion separately qualifies the final RC-version
wheel after readiness, not a rebuilt approximation of it. Early Bird qualifies
the selected source and the final versioned wheel before publishing those files.
These gates reuse existing publication/provenance flows; no second PyPI publisher,
post-tag LiteLLM release dispatcher, or artificial multi-architecture plugin
archive is added. Qualification reports are CI artifacts, not extra release assets
that change immutable release inventories.

The runtime matrix certifies only its executed Linux/Python/native-mock scope.
The 2027-01-02 local HTTP and rootless-container runs add evidence for LiteLLM
1.116.0 with an installed wheel, synthetic provider, and isolated daemon, but
workflow definitions and local runs do not establish an external deployed HTTP
proxy, Kubernetes, OpenShift, Windows, or macOS qualification.

## Release Qualification

Implementation, focused local validation, native synthetic runtime evidence, and
deployed HTTP evidence are separate gates. On 2027-01-02 one wheel built from
source HEAD `7abf99f2f9cbd75e08606fdec538643c5d8488ae` plus the working tree was
installed and qualified with LiteLLM 1.116.0. It passed 289 installed-wheel
tests with zero skips and all 16 fixed native probe cases. Installed-wheel host
HTTP and a rootless Podman image both exercised a synthetic local provider and
isolated daemon, covering clean request/response, terminal pre/post denial,
buffered stream allow/deny, and daemon-outage fail-closed behavior. The wheel
SHA-256 was
`12d1ad70c5efeaf0b9e6a30122f2c51f1c0ab7b07638eae934b46bc80117d91f`. This is
local working-tree evidence, not a published or CI release artifact or an
external deployment certificate. These counts are scoped evidence, not a
deployment certificate. The credential-free
`scripts/litellm_compatibility_probe.py` uses the real pinned Router/lifecycle APIs
with mock providers and an in-process fake daemon; it is not an HTTP proxy or a
real-daemon transport run. The fixed probe cases cover native chat/text,
embedding, Responses, Anthropic registration, retry/fallback terminality,
buffered streams, and forbidden network sends. The built wheel was installed in
an isolated pinned environment; package identity, dependency checks,
resource/native-import checks, the full probe, and the HTTP/container matrix
passed outside the source tree for 1.116.0.

Release Readiness invokes the reusable installed-wheel integration gate for Python
3.10/3.12/3.14 against all qualified runtimes, `litellm[proxy]==1.112.2`,
`litellm[proxy]==1.113.0`, and `litellm[proxy]==1.116.0`, and runs the related
contracts/native harness for each.
The workflow and release-integration contracts are validated locally;
matching-CI execution for this working-tree fix remains pending. Installing proxy
dependencies does not mean the job has certified a deployed HTTP proxy.
Documentation validation does not run MkDocs or adapter tests.

| Layer / case | Implemented / focused local evidence | Pinned native synthetic evidence | Pending deployed / CI qualification |
|---|---|---|---|
| Packaging | Optional default pin plus qualified exact-version support set, base-independent lazy package, compatibility metadata; wheel built successfully | LiteLLM 1.116.0 has 289 installed-wheel tests, zero skips, and a passing 16-case native probe | Matching-CI Python/runtime matrix and immutable release artifact pending |
| Daemon client | Unix/verified HTTPS, auth exclusion, trusted project, bounded payload/deadline; focused tests passed | Probe substitutes an in-process fake daemon | Installed-wheel host and rootless-container real-daemon allow/deny evidence passed; pause, timeout, TLS/auth, malformed-response and external deployment evidence pending |
| Neutral/shared semantics | Envelopes, buffered stream gate, shared verdict contract; 52 related tests passed | Optional native test skipped in base environment and passed in pinned environment | CI on optional pin pending; totals do not certify native routes |
| Native registration | Default-on configured pre/post modes, independent deployment checks, no caller-disable flag; capabilities do not claim activation | Chat Router/default-on eligibility and mode-specific native probes passed | Installed-wheel host and rootless-container startup, trusted config loading, request selection and correlated output gates passed; external deployment pending |
| Nonstream Router retries/fallbacks | Chat, text, text embeddings, Responses and Anthropic callback types implemented | Native probe covered each route, including primary retry then secondary, denial at retry prevents fallback, and post-denial terminality | Installed-wheel host and rootless-container clean and pre/post denial cases passed for 1.116.0; matching CI, HTTP fallback, and external deployment pending |
| Streaming | Single-channel chat/text, finish validation, replay cap, strict field qualification and cleanup implemented | Complete probe and actual native chat/text mock-stream allow/deny passed | Installed-wheel host and rootless-container clean and denied stream cases passed with no early release; external disconnect/cancellation deployment evidence pending |
| Async SDK helper | Public chat-only wrapper, outer response/cache/stream gates, no retries/fallbacks; complete adapter unit/UX files passed (88 tests across adapter scope) | Pinned helper probe passed | CI/helper lifecycle qualification pending; raw, unregistered and synchronous SDK excluded |
| Container / Kubernetes / OpenShift | Operator-owned environment, Secrets, network and TLS boundary documented | Rootless Podman image/runtime proof passed for LiteLLM 1.116.0 | Kubernetes, OpenShift, and external deployment remain independently pending |
| Unsupported surfaces | Explicit codec errors and constructor rejection of MCP modes | Not a supported-surface claim | Negative HTTP routing/rejection evidence pending; all MCP excluded |

Before release qualification, attach the exact installed AI Guardian and LiteLLM
versions, immutable image/source identity, sanitized configuration, exercised
case list, daemon/provider correlation, output-leak observations, failure-policy
results, and cleanup outcome. Do not include provider tokens, raw secret-bearing
prompts, or sensitive output. This matrix intentionally leaves unexecuted gates
pending rather than presenting a pin, implementation, or workflow as runtime
certification.
