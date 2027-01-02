# Middleware Onboarding

This is the common starting point for AI Guardian's optional gateway middleware.
Use it for the shared daemon, policy, transport, credential, and verification
steps, then follow the adapter guide for the gateway-specific contract.

Middleware protects traffic only when the selected adapter is installed, loaded,
and on the actual request path. Installing a package, registering a plugin, or
starting a daemon does not by itself prove that provider traffic is protected.
The AI Guardian daemon remains the scanner and policy authority; the gateway
adapter owns the native enforcement boundary.

| Adapter | Deployment shape | Adapter guide |
| --- | --- | --- |
| Bifrost | Optional Go shared-object plugin loaded by a Bifrost gateway | [Bifrost Middleware Architecture](BIFROST_MIDDLEWARE_ARCHITECTURE.md) and [Bifrost Compatibility](BIFROST_COMPATIBILITY.md) |
| LiteLLM | Optional Python guardrail registered by an operator-owned LiteLLM proxy or async helper | [LiteLLM Middleware](LITELLM_MIDDLEWARE.md) |
| OpenShell | External Rust supervisor service registered by the OpenShell gateway and selected by sandbox policy | [OpenShell Supervisor Middleware](OPENSHELL_MIDDLEWARE.md) |

## Prepare the Shared Daemon and Policy

Install AI Guardian in the environment that will own the daemon. If it is
already installed, retain the existing package-management workflow.

```bash
uv tool install ai-guardian
ai-guardian setup --create-config --install-scanner
ai-guardian daemon start -b
ai-guardian daemon status
ai-guardian doctor
```

The daemon configuration is global to the daemon process. Middleware adapters
send bounded content, selected checks, an opaque correlation ID, and an
operator-mapped project context to that daemon; they do not implement a second
scanner or policy authority. The shared contract is documented in
[MIDDLEWARE_CONTRACT.md](MIDDLEWARE_CONTRACT.md).

Choose the failure policy deliberately. The generated configuration may use
`on_scan_error: "allow"`, which permits continuation when a scan cannot be
completed. Use `"block"` for fail-closed control-plane handling when that is
required by the deployment:

```json
{
  "on_scan_error": "block"
}
```

`on_scan_error` is global policy and is not a project-controlled middleware
setting. Adapter-specific overrides are described below. An explicit daemon
security denial remains terminal in every adapter and must not become a
provider retry or fallback. Unsupported operations, malformed configuration,
and structural stream failures are not silently converted into protected
allows.

### Shared daemon transport

Set transport and trust settings in the middleware service environment, not in
model messages, caller-controlled request metadata, or provider configuration.

| Variable | Use |
| --- | --- |
| `AI_GUARDIAN_DAEMON_URL` | Explicit remote HTTPS daemon endpoint. When set, it takes precedence over the Unix socket. |
| `AI_GUARDIAN_DAEMON_SOCKET` | Operator-selected local Unix socket override. |
| `AI_GUARDIAN_DAEMON_TOKEN` | Bearer credential supplied directly by the protected service environment. |
| `AI_GUARDIAN_DAEMON_TOKEN_FILE` | Mounted file containing the daemon bearer credential. |
| `AI_GUARDIAN_DAEMON_CA_FILE` | CA file used to verify a remote HTTPS daemon where the adapter exposes an explicit CA override. |
| `AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR` | Absolute, operator-mapped project context sent to policy evaluation. |
| `AI_GUARDIAN_MIDDLEWARE_MAX_PAYLOAD_BYTES` | Maximum UTF-8 content sent for inspection; default `262144`. |
| `AI_GUARDIAN_MIDDLEWARE_TIMEOUT_SECONDS` | Daemon request deadline for the shared client; default `10`. |

The URL, socket, token, token-file, project, and payload settings are the shared
daemon identity contract. CA and deadline controls are client-specific extensions
of that contract: LiteLLM uses the shared Python client settings, while Bifrost
and OpenShell retain the TLS and deadline behavior documented in their adapter
guides.

With no explicit socket, the client uses `AI_GUARDIAN_STATE_DIR/daemon.sock`,
then `$XDG_STATE_HOME/ai-guardian/daemon.sock`, and finally
`~/.local/state/ai-guardian/daemon.sock`. Credential lookup prefers
`AI_GUARDIAN_DAEMON_TOKEN`, then `AI_GUARDIAN_DAEMON_TOKEN_FILE`, then the
state directory's `daemon.token`. The middleware client does not automatically
start a daemon.

Remote mode requires HTTPS certificate and hostname verification plus a
protected bearer credential. Do not configure a remote URL with an embedded
username, password, or token. A Broker is not a prerequisite for the Bifrost or
LiteLLM paths; use the adapter guide when a deployment has a separate remote
daemon design.

### Policy and project identity

`AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR` is context for policy selection, not an
authorization grant. It must be an absolute path that the operator has mapped
to the daemon's intended policy scope. A path inside a proxy or gateway
container does not automatically identify a host project, and provider content
cannot select or replace this value.

## Install the Bifrost Plugin

The qualified Bifrost compatibility range is `>=2.6.0,<=2.9.0`, built against
OSS `v2.6.0` with Go `1.27.4` and load-tested against v2.6.0, v2.7.0, v2.8.0,
and v2.9.0. Select the exact host Bifrost version first; the installer then
selects the range-qualified asset whose Go toolchain, operating system, and
architecture match the host. The shared-object release targets Linux amd64 and
arm64; Windows does not have a supported native Go `.so` target.

Use an exact completed AI Guardian release and an absolute protected,
operator-owned destination outside the active project and user-content roots:

```bash
ai-guardian setup --middleware bifrost install \
  --release vX.Y.Z \
  --bifrost-version 2.9.0 \
  --destination /opt/bifrost/plugins \
  --dry-run

ai-guardian setup --middleware bifrost install \
  --release vX.Y.Z \
  --bifrost-version 2.9.0 \
  --destination /opt/bifrost/plugins
```

The dry run verifies the selected version, immutable source revision, exact Go
toolchain, release provenance, host tuple, asset digest, and checksum sidecar
without writing. The real command atomically installs the versioned plugin and
sidecar, so multiple qualified Bifrost versions can coexist safely. A different
existing byte set requires the explicit `--force` option; an identical pair is
idempotent. Omitting the Bifrost version is rejected rather than inferred from
CPU architecture.

The installer establishes **installed** only. It does not install or replace a
Bifrost host, edit Bifrost configuration, restart or reload the gateway, or
establish **protection verified**. After installation:

1. Register the absolute plugin path in the operator-owned Bifrost plugin
   configuration.
2. Configure the applicable daemon transport variables in the Bifrost service
   environment using the shared table above and the Bifrost guide.
3. Restart or reload Bifrost using its documented lifecycle command.
4. Confirm that the plugin is loaded and run the Bifrost compatibility checks
   before relying on the gateway path.

Do not load the plugin from a writable project or user-content directory. The
asset naming matrix, hook behavior, and unsupported Bifrost transport surfaces
are maintained in [Bifrost Middleware Architecture](BIFROST_MIDDLEWARE_ARCHITECTURE.md).

## Configure LiteLLM

Install the optional dependency in the same environment that imports the
guardrail:

```bash
python -m pip install 'ai-guardian[litellm]'
```

The default extra pins the reviewed LiteLLM runtime to `1.116.0`. To select an
older independently qualified runtime, install AI Guardian without the optional
LiteLLM extra and install the exact LiteLLM proxy dependency explicitly:

```bash
python -m pip install ai-guardian 'litellm[proxy]==1.112.2'
python -m pip install ai-guardian 'litellm[proxy]==1.113.0'
python -m pip install 'ai-guardian[litellm]'  # LiteLLM 1.116.0 default
```

Choose exactly one qualified LiteLLM runtime in an environment. These installs do not start
the AI Guardian daemon, start a LiteLLM proxy, register a guardrail, or provision
provider credentials. The intended AI Guardian setup entry point is:

```bash
ai-guardian setup --middleware litellm install
```

The setup command is intended to create operator-owned, credential-free
LiteLLM configuration material. It must not be run with a project-local
destination, and it must not be treated as proof that a running proxy loaded
the generated files. The generated `litellm-config.yaml` and `ai-guardian.env`
are separate files: load the environment file through the proxy's protected
service environment and pass the YAML file to LiteLLM. Inspect their paths and
permissions, then connect them to the operator-managed LiteLLM service.

### LiteLLM YAML registration

Keep guardrail registration in the operator-owned LiteLLM YAML. Do not accept
this section from requesters or model-controlled configuration. Register both
phases for bidirectional protection:

```yaml
guardrails:
  - guardrail_name: ai-guardian-input
    litellm_params:
      guardrail: ai_guardian.middleware.litellm.guardrail.AIGuardianGuardrail
      mode: pre_call
      default_on: true
  - guardrail_name: ai-guardian-output
    litellm_params:
      guardrail: ai_guardian.middleware.litellm.guardrail.AIGuardianGuardrail
      mode: post_call
      default_on: true
```

LiteLLM also accepts `mode: [pre_call, post_call]` on one trusted instance.
Separate instances make the input and output phases explicit. Keep model and
provider routing in the proxy's normal configuration; it is intentionally not
part of this registration example.

### LiteLLM environment

Load daemon transport settings from the LiteLLM proxy's protected service
environment. Keep this environment separate from the YAML registration and
from request data.

| Variable | LiteLLM use |
| --- | --- |
| Shared daemon variables | Use the [shared daemon transport table](#shared-daemon-transport). |
| `AI_GUARDIAN_LITELLM_FAILURE_MODE` | `fail_closed` or `fail_open` override for daemon/control-plane errors; otherwise LiteLLM follows global `on_scan_error`. |
| `AI_GUARDIAN_LITELLM_MAX_REPLAY_BYTES` | Separate cap for buffered stream replay; defaults to four times `AI_GUARDIAN_MIDDLEWARE_MAX_PAYLOAD_BYTES`. |

The native class requires the exact reviewed LiteLLM pin. The operator-owned
registration and per-attempt checks cannot be disabled by caller metadata or a
purported admin field. See [LiteLLM Middleware](LITELLM_MIDDLEWARE.md) for the
async helper, supported codecs, stream boundary, and qualification matrix.

## OpenShell and Other Deployments

OpenShell uses an external Rust supervisor service. It is not installed by an
AI Guardian middleware subcommand, and `ai-guardian sandbox` does not attach,
start, stop, or pause that service. Complete the shared daemon and policy
preparation in this guide, then follow [OpenShell Supervisor Middleware](OPENSHELL_MIDDLEWARE.md)
for release assets, service lifecycle, gateway registration, sandbox policy,
and cleanup.

The same ownership rule applies to every adapter: the gateway or supervisor
owns registration and lifecycle, the daemon owns scanning and policy, and the
operator owns credentials and the execution environment.

## Credential and Trust Boundaries

- Keep daemon tokens, CA files, provider keys, and OAuth credentials in the
  protected service environment or a secret manager. Never put their values in
  this YAML, plugin paths, source control, command arguments, model content, or
  diagnostics.
- LiteLLM provider credentials remain LiteLLM/provider configuration. They are
  not AI Guardian daemon credentials and must not be copied into the guardrail
  registration.
- Bifrost plugin registration, LiteLLM guardrail modes, and OpenShell gateway
  policy are operator-owned. A request, model message, or caller-supplied field
  cannot opt out of a trusted registration.
- Known transport authentication fields are removed at their known schema
  locations before the daemon boundary. Application arguments, tool schemas,
  instructions, and results remain inspectable even when a property is named
  `token`, `authorization`, or similar.
- Project mapping supplies policy context; it is not proof of caller identity.
- Logs and reports should contain only opaque correlation IDs, bounded byte
  counts, safe decision/error codes, and audit-safe summaries. They must not
  contain raw prompts, provider responses, credentials, daemon tokens, or
  secret-bearing test payloads.

## Supported and Excluded Surfaces

The following is an onboarding summary, not a certification of every provider,
client, or deployment mode. A surface is supported only where the adapter guide
and its runtime evidence establish a complete enforcement boundary.

| Adapter | Supported onboarding scope | Do not assume coverage for |
| --- | --- | --- |
| Bifrost | Verified LLM request/response hooks, embeddings where exposed, buffered HTTP streams, and generic MCP request/result hooks for the pinned target | Native realtime/WebSocket frames, OAuth exchange, provider-native passthrough, MCP connection setup, or SDK traffic that bypasses Bifrost hooks |
| LiteLLM | Qualified nonstream chat/text, Responses, Anthropic message, and text embedding callback types; single-choice plain chat/text streams; the documented async helper | Raw or unregistered calls, synchronous helpers, Responses/Anthropic streaming, media, tool streams, multiple choices, realtime, batch/files, passthrough routes, and all MCP operations |
| OpenShell | Traffic selected by a registered supervisor and complete sandbox policy, including the documented whole-body HTTP boundary and qualified supervisor protocol paths | Traffic outside the selected policy, arbitrary agent filesystem/process/tool activity, middleware connection setup not covered by the protocol, or a sandbox that merely exists without the middleware policy |

All adapters remain separate from IDE hooks, sandbox isolation, provider network
policy, and ordinary daemon lifecycle. A clean daemon check does not prove that
the gateway used the check, and a registered adapter does not prove that every
endpoint or background operation traverses it.

## Test and Verify

Use synthetic, credential-free inputs in disposable test traffic. Do not use a
real provider token or a real secret to prove detection.

### Shared preflight

```bash
ai-guardian daemon status
ai-guardian doctor
```

Confirm the effective daemon policy, transport identity, project mapping, and
payload/deadline limits in the service environment. Verify that the gateway
process runs with permission to reach the selected socket or HTTPS endpoint.

### Adapter checks

- **Bifrost:** Run the Go middleware tests from `go/bifrost-middleware/`, check
  the pinned host tuple in its `compatibility.json`, and use the
  [Bifrost compatibility guide](BIFROST_COMPATIBILITY.md) for the runtime gate.
  Test clean allow, explicit denial with no provider fallback, pause behavior,
  daemon failure under the selected policy, buffered stream completion, and
  credential isolation.
- **LiteLLM:** Install the exact optional pin, run the focused middleware and
  LiteLLM unit/UX contracts, and run the credential-free
  [`litellm_compatibility_probe.py`](../scripts/litellm_compatibility_probe.py)
  with mock providers. The native probe is synthetic evidence; local HTTP and
  rootless-container qualification additionally require a real isolated daemon
  and credential-free provider. The adapter guide and
  `litellm-runtime-contract.yml` define the installed-wheel matrix; Kubernetes,
  OpenShift, and external deployment require separate evidence.
- **OpenShell:** Run
  [`check_openshell_compatibility.py`](../scripts/check_openshell_compatibility.py)
  and `cargo test --manifest-path rust/openshell-middleware/Cargo.toml`, then
  validate gateway registration, effective sandbox policy, clean traffic,
  denial, pause, response buffering, and service cleanup for the exact
  OpenShell version.

For every adapter, record the exact package/host versions, immutable image or
source identity, sanitized configuration, exercised case list, daemon/provider
correlation, output-leak observations, failure-policy results, and cleanup
outcome. Do not treat workflow definitions, a capability report, a config file,
or a passing synthetic probe as deployed qualification. See
[Security Design](SECURITY_DESIGN.md) for the wider defense-in-depth boundary.

## Further Reading

- [Shared Middleware Contract](MIDDLEWARE_CONTRACT.md)
- [Bifrost Middleware Architecture](BIFROST_MIDDLEWARE_ARCHITECTURE.md)
- [Bifrost Compatibility](BIFROST_COMPATIBILITY.md)
- [LiteLLM Middleware](LITELLM_MIDDLEWARE.md)
- [OpenShell Supervisor Middleware](OPENSHELL_MIDDLEWARE.md)
- [Configuration Guide](CONFIGURATION.md)
- [Security Design](SECURITY_DESIGN.md)
- [Bifrost plugin documentation](https://docs.getbifrost.ai/plugins/getting-started)
- [LiteLLM guardrails documentation](https://docs.litellm.ai/docs/proxy/guardrails)
- [OpenShell supervisor middleware documentation](https://docs.nvidia.com/openshell/latest/extensibility/supervisor-middleware/configure)
