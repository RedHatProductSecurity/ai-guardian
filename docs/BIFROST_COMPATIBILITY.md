# Bifrost Compatibility

**Issue:** [#3011](https://github.com/RedHatProductSecurity/ai-guardian/issues/3011)

**Validation status:** demonstrated compatibility only; this is not a certification
of every Bifrost provider, API, or deployment mode.

## Release Readiness Runtime Gate

Release Readiness invokes the reusable
`.github/workflows/bifrost-runtime-contract.yml` workflow once per qualified
compatibility range. The current contract advertises only the exact Bifrost
v2.6.0 source revision `172617bb045c6f43d697843c115e64f0155ed143` with Go
1.27.4, and loads that plugin against the matching v2.6.0 host on the canonical
Linux amd64 tuple. The architecture build workflow builds one artifact per
range for both Linux amd64 and arm64. Bifrost v2.7.0 through v2.9.0 are not
advertised: their host dependency graphs differed from the v2.6.0-built plugin
and require separately qualified host-aligned artifacts.
The test lane covers:

- clean allow and explicit daemon denial, including terminal 403 behavior;
- the real pinned Bifrost fallback loop: a clean Gemini transport failure reaches
  the configured OpenRouter fallback, while an explicit daemon block reaches
  neither provider;
- paused-daemon pass-through without a persisted violation;
- daemon-unavailable behavior in fail-open and fail-closed modes;
- buffered streaming enforcement and cancellation/failure handling;
- provider-native credential isolation; and
- supported MCP request, argument, and result enforcement.

Before the dynamic loader runs, the runtime workflow verifies the selected Go
toolchain and compares the build and host external module graphs. A mismatch
fails with the range, build/host versions and immutable revisions, plus a
sanitized module diff; it never prints service environment values or proceeds
to `plugin.Open`.

The workflow publishes only a value-free JSON test summary. Detailed synthetic
payloads remain inside the ephemeral runner. The architecture-specific
`bifrost-middleware.yml` matrix remains the authority for Linux amd64/arm64 range
artifact builds and dynamic host/plugin loading; this runtime gate does not
replace that matrix or claim unsupported Bifrost versions outside a tested range
or unsupported platforms.

## Monthly Compatibility Monitor

`.github/workflows/bifrost-compatibility-monitor.yml` runs on the first day of
each month at 09:00 UTC and can also be started manually. It invokes
`scripts/check_bifrost_compatibility.py` in review-only mode. The monitor reads
the qualified range/build-source/tested-host matrix from
`go/bifrost-middleware/compatibility.json`, then:

- compares stable `transports/vX.Y.Z` releases from the upstream Bifrost
  repository and resolves the exact annotated-tag commit;
- reads the candidate Bifrost `core/go.mod` requirement when a newer or
  retagged transport is available;
- checks the stable Go download list, including patch releases on the current
  Go minor line; and
- verifies that `go.mod`, both Bifrost build/runtime workflows, and
  `scripts/nightly_rc.py` consume ranges and tested hosts rather than carrying
  stale single-version pins.

When a release, toolchain, source requirement, revision, or local reference
changes, the workflow creates or updates one open issue titled **Bifrost
compatibility review** with the candidate versions, immutable source links, and
the manual qualification checklist. The `bifrost-compatibility` label is
created or refreshed for that issue. API failures fail the monitor with an
explicit error; they are never treated as a clean no-update result. The
monitor does not change pins, rebuild plugins, publish assets, close issues, or
advertise support.

The scheduled run [#46614289859](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/46614289859)
and the manual verification [#48210363249](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48210363249)
failed at upstream release discovery because the `maximhq` organization GitHub
IP allowlist rejects the hosted runner. This is an external access-policy
failure, not a clean no-update result or a tuple mismatch. Restore an approved
upstream API access path before treating a hosted monitor run as verified.

### Manual Qualification Sequence

1. Select a non-overlapping supported semver range, its build source revision
   and exact Go toolchain, then list every explicitly tested host version and
   revision in the range contract.
2. Build one Linux amd64 and arm64 plugin per range from its exact source/toolchain
   tuple and regenerate unique range artifact names, checksums, and provenance.
3. Run the Go unit tests and load the same artifact against every listed host
   source revision on both supported architectures where applicable.
4. Run the reusable Bifrost runtime contract once per range and inspect the
   per-host qualification evidence.
5. Update this guide and advertised support only after all gates pass. Do not
   use live credentials or live providers for qualification.

### Fallback Denial Qualification (#2997)

The reusable Go test `TestRuntimeContractUsesBifrostFallbackLoop` runs
`bifrost.Bifrost.ChatCompletionRequest` against the pinned Bifrost source rather
than calling `PreLLMHook` directly. It uses local HTTP fixtures for a Gemini
primary and OpenRouter fallback and asserts both sides of the invariant:

- a clean verdict followed by a controlled primary transport failure reaches the
  fallback, re-enters `PreLLMHook`, and scans the fallback response before
  returning it;
- a daemon block returns `ai_guardian_denied` with HTTP 403 and
  `AllowFallbacks=false`, with zero requests to both providers.

This is deterministic pinned-runtime evidence, not proof that a deployed TEST
gateway has the plugin loaded. Complete the following isolated TEST-gateway
sequence before treating the deployment as qualified:

1. Confirm the gateway uses the exact qualified Bifrost/plugin tuple and that
   the plugin-loaded status and daemon health are visible in operator logs.
2. Run a harmless request through the route whose configured primary is Gemini
   and fallback is OpenRouter. Use a controlled test-only primary transport
   failure, not a production outage. Record only correlation ID, provider
   route, status, and request counts. The clean request must reach OpenRouter
   after the Gemini failure.
3. Repeat the same logical route with the approved daemon synthetic-secret
   fixture. Do not use a real credential or place the fixture in shell history,
   source control, or shared logs. The client must receive a 403 security
   denial, and gateway/upstream logs must show no Gemini or OpenRouter provider
   request for that attempt.
4. Compare the gateway route/access logs with daemon decision records. Preserve
   only sanitized metadata and reason codes; omit prompts, credentials, tokens,
   and raw provider bodies from the qualification evidence.

The mock-runtime test and this deployed TEST sequence are separate evidence
layers. A passing unit or workflow run must not be reported as deployed
protection verification.

## Scope and Architecture

Bifrost is an inference gateway, not an AI coding-agent host. The existing AI
Guardian integrations remain attached to the agent that runs on the developer's
machine. They protect prompts, local tools, filesystem access, MCP calls, and
tool results through the host's hooks or plugin API. The model provider can be
Bifrost without changing those agent integrations.

```text
agent (AI Guardian hooks/plugins) -> Bifrost gateway -> model provider
              |                         |
       local tools and MCP       virtual key / OAuth routing
```

The tested arrangement therefore required no Bifrost-specific AI Guardian
adapter. Bifrost governance (virtual-key model access, provider routing, and
gateway policy) is complementary to, and does not replace, local agent
authorization and scanning.

The optional **AI Guardian Middleware for Bifrost** is a separate gateway-layer
integration. The implemented native plugin uses Bifrost hooks and the AI
Guardian daemon to inspect gateway traffic, including traffic from clients that
have no local AI Guardian integration. It is not required for the compatibility
configuration below and is not installed by the agent setup commands. See
[Bifrost Middleware Architecture](BIFROST_MIDDLEWARE_ARCHITECTURE.md) for the
hook-by-hook trigger and enforcement reference.

## Demonstrated Configurations

The following examples show the endpoint and credential placement used during
the investigation. Replace the example key with an operator-created Bifrost
virtual API key. Do not put provider credentials or OAuth tokens in AI Guardian
configuration, plugin logs, or source control.

### Codex CLI

Codex was validated through Bifrost using ChatGPT subscription OAuth passthrough.
The Bifrost provider was configured as an OpenAI-compatible provider at the
`/openai/v1` endpoint and authorized with a Bifrost virtual key. Codex's existing
ChatGPT login supplied the upstream OAuth authentication; an OpenAI API key was
not required by the tested path.

```toml
# ~/.codex/config.toml (representative provider entry)
[model_providers.bifrost]
name = "Bifrost"
base_url = "http://127.0.0.1:8080/openai/v1"
env_key = "BIFROST_API_KEY"

model_provider = "bifrost"
```

```bash
export BIFROST_API_KEY='<operator-created-bifrost-virtual-key>'
# Authenticate Codex using its normal ChatGPT OAuth flow.
codex
```

The exact Codex model/provider field names are upstream-version dependent; the
tested property is the named OpenAI-compatible provider and Bifrost endpoint,
not a new AI Guardian setting.

### OpenCode

OpenCode 2.0.22 was validated with a Bifrost virtual API key, streaming
responses, shell execution, prompt protection, native file-read blocking, and
the existing AI Guardian MCP integration. The tested provider used Bifrost's
OpenAI-compatible endpoint.

```jsonc
// OpenCode provider configuration (representative shape)
{
  "provider": {
    "bifrost": {
      "name": "Bifrost",
      "options": {
        "baseURL": "http://127.0.0.1:8080/openai",
        "apiKey": "{env:BIFROST_API_KEY}"
      }
    }
  }
}
```

```bash
export BIFROST_API_KEY='<operator-created-bifrost-virtual-key>'
opencode
```

Native ChatGPT OAuth endpoint override was unsuccessful in the tested OpenCode
version: OpenCode appeared to ignore the configured inference endpoint when
using its native ChatGPT OAuth authentication. Use the explicit Bifrost
OpenAI-compatible provider and virtual key for the demonstrated OpenCode path.

### Kilo CLI

Kilo CLI was validated through Bifrost using an OpenAI-compatible provider. The
same Bifrost endpoint and virtual-key pattern can be supplied through Kilo's
provider configuration; AI Guardian's Kilo plugin and MCP registration remain
unchanged.

```jsonc
// Kilo/OpenCode-compatible provider configuration (representative shape)
{
  "provider": {
    "bifrost": {
      "name": "Bifrost",
      "options": {
        "baseURL": "http://127.0.0.1:8080/openai",
        "apiKey": "{env:BIFROST_API_KEY}"
      }
    }
  }
}
```

```bash
export BIFROST_API_KEY='<operator-created-bifrost-virtual-key>'
kilo
```

This example describes the demonstrated provider-routing shape, not a claim
that every Kilo release accepts identical JSON fields. Kilo runtime/container
qualification remains separate from this host-level compatibility result.

### Pi Agent

Pi Agent 1.5.2 was validated through Bifrost using ChatGPT subscription OAuth
passthrough. As with Codex, the tested route used Bifrost's OpenAI-compatible
surface and Bifrost-side virtual-key authorization while Pi retained its normal
ChatGPT authentication flow.

```bash
# Supply the Bifrost OpenAI-compatible route through Pi's provider settings.
# The exact settings-file shape is Pi-version dependent.
export BIFROST_BASE_URL="http://127.0.0.1:8080/openai/v1"
export BIFROST_API_KEY='<operator-created-bifrost-virtual-key>'
pi
```

The environment example documents credential placement and endpoint intent;
consult the installed Pi release for the corresponding provider-settings key.
No Bifrost-specific AI Guardian Pi extension was needed.

The investigation also recorded a separate Pi internal MCP authorization issue.
It is not evidence that Bifrost routing failed and is not resolved by this
compatibility page.

## Validation Results

| Surface | Result | Evidence |
| --- | --- | --- |
| Codex CLI 0.165.0 | Demonstrated | Inference through Bifrost with ChatGPT OAuth passthrough |
| Pi Agent 1.5.2 | Demonstrated | Inference through Bifrost with ChatGPT OAuth passthrough |
| OpenCode 2.0.22 | Demonstrated | Virtual-key provider, streaming, shell and tool execution |
| Kilo CLI | Demonstrated | OpenAI-compatible Bifrost provider and existing AI Guardian integration |
| Claude Code | Untested | No compatibility result is claimed |

OpenCode security checks through Bifrost produced the following observed
results:

- sensitive prompt: rejected and replaced;
- shell output containing an API key: sanitized;
- native read of a sensitive file: blocked;
- harmless `pwd`: allowed;
- AI Guardian MCP scanner status: retrieved successfully.

Additional provider experiments demonstrated OpenRouter streaming/tool use,
Groq inference subject to its free-tier TPM limit, Gemini embeddings, and local
Ollama chat and embeddings. Gemini conversational requests also encountered
upstream availability errors, and Mistral was configured but not validated.
These provider outcomes are not claims of universal Bifrost provider support.

## Security Coverage Boundary

Existing agent-level protection is strongest for operations that traverse the
agent hook/plugin surface. The investigation also identified operations that
may happen outside that surface, including:

- background inference or embedding requests;
- Kilo codebase indexing and related embedding traffic; and
- automatic memory generation or maintenance.

Those operations may not produce the same prompt/tool callbacks as an
interactive turn. Their traffic must not be assumed protected merely because
interactive prompts and tools were protected. The Bifrost plugin covers the
gateway-visible request/response paths that reach its verified LLM, generic MCP,
and buffered HTTP stream hooks, but does not establish coverage for SDK calls
outside Bifrost, MCP connection setup, OAuth exchange/passthrough at every hook,
provider-native passthrough, or native realtime/WebSocket frames.

The implemented middleware addresses gateway-visible traffic where native
Bifrost hooks provide a verified enforcement point. Its pinned runtime behavior
is covered by the reusable runtime contract and architecture-specific build
workflow. The architecture document records the hook, daemon, identity, and
failure boundaries; it does not turn unverified paths into supported ones.

## Limitations and Unverified Configurations

The following were not certified by this investigation:

- Claude Code through Bifrost;
- standard standalone OpenAI API-key authentication in another environment;
- AI Guardian SDK use with Anthropic Messages, OpenAI Chat Completions, or
  OpenAI Responses through Bifrost;
- GuardedAgent against Bifrost's remote `/mcp` endpoint;
- complete Codex or Pi agent-enforcement matrices beyond the demonstrated
  inference paths;
- provider fallback behavior beyond the tested terminal-denial invariant;
- all streaming, tool-calling, WebSocket, realtime, and OAuth passthrough
  variants;
- remote HTTPS Bifrost deployments, sandbox/runtime integrations, and product
  container qualification; and
- exact configuration syntax across future Codex, OpenCode, Kilo, and Pi
  releases.

Provider quotas, upstream availability, and model-specific behavior can appear
as Bifrost errors without being AI Guardian failures. Bifrost content logging
was disabled during testing, so the original outbound sensitive payload was
not independently inspected; conclusions are based on observed agent behavior
and enforcement outcomes.

## Conclusion

Bifrost can be used as an inference gateway for the demonstrated Codex CLI,
OpenCode, Kilo CLI, and Pi Agent configurations without a dedicated
Bifrost-specific AI Guardian agent integration. Existing agent-level hooks,
plugins, MCP setup, and policy handling remain the supported protection layer.

Gateway-level protection is a separate optional capability, not a prerequisite
for using Bifrost. Deploy the pinned plugin only with the matching host build,
toolchain, architecture, daemon endpoint, and authentication. Do not infer
additional compatibility from this page.

Related tracking:

- [#2861: feat: Implement AI Guardian Middleware for Bifrost using native plugin hooks](https://github.com/RedHatProductSecurity/ai-guardian/issues/2861)
- [#2862: spike: Define AI Guardian Middleware for Bifrost architecture, compatibility and enforcement contracts](https://github.com/RedHatProductSecurity/ai-guardian/issues/2862)
- [Bifrost Middleware Architecture](BIFROST_MIDDLEWARE_ARCHITECTURE.md)
