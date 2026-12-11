# AI Guardian Middleware for Bifrost

This directory contains the optional native Go plugin for Bifrost. It protects
gateway-visible LLM traffic through the AI Guardian daemon; it does not replace
the existing agent integrations or require the AI Guardian Broker.

## Compatibility boundary

The initial target is Bifrost OSS `v2.6.0` at revision
`172617bb045c6f43d697843c115e64f0155ed143`, with Go `1.27.4`. The plugin must
be built against the same Bifrost source and toolchain as the host. A plugin
compiled with a different Go version, host architecture, or build settings is
not a supported artifact.

See `compatibility.json` for the machine-readable artifact contract.

## Content and credential boundary

The verified LLM hooks inspect normalized content from provider-native and
OAuth-backed requests without receiving provider credentials. Supported paths
are chat, text completion, responses, and embedding requests, plus their
non-streaming responses. The adapter sends provider/model identifiers,
normalized input or output content, Responses API instructions, and model-bound
tool definitions. Transport authentication is excluded only at its known schema
locations, including remote MCP tool authorization and headers. Application
arguments and schema properties are never removed merely because their names
resemble credentials. Fallbacks, raw request bodies, context headers,
passthrough headers, OAuth configuration, and provider response headers remain
excluded. The daemon remains the scanning and policy authority.

## Hook behavior

| Exported symbol | Trigger | AI Guardian action |
| --- | --- | --- |
| `Init` | Plugin load | Configures the daemon client from protected service environment variables. |
| `GetName` | Plugin discovery | Returns `ai-guardian-bifrost`. |
| `PreRequestHook` | Once per logical request | No-op; Bifrost treats errors from this hook as non-blocking, so enforcement occurs in `PreLLMHook`. |
| `PreLLMHook` | Before each provider attempt | Sends bounded request content without transport credentials to the daemon. Allows clean, paused, or advisory results; terminally denies explicit blocks and, in fail-closed mode, daemon or protocol failures. |
| `PostLLMHook` | After each provider response or streaming delta, before the send gate | Scans non-streaming output; pauses streaming delivery before its first chunk and checks the assembled response once at completion. Security denials return no application response. Current code does not replace output with `redacted` text. |
| `PreMCPHook` | Before a generic MCP operation | Scans bounded tool, prompt, resource, completion, list, or ping metadata/content. Unknown operations fail closed. |
| `PostMCPHook` | Before a generic MCP result is returned | Scans the result and preserves an existing MCP error only when inspection allows it. |
| `HTTPTransportStreamChunkHook` | On every HTTP stream chunk | Requires the upstream inspection to have approved delivery. Rejects mixed error/content chunks and forced buffer drains that occur without final approval. |
| `Cleanup` | Plugin unload | Releases the active daemon client. |

Streaming requires both the LLM and HTTP transport hooks and an active,
clearable Bifrost stream gate. Incomplete, unsupported, cancelled, or denied
streams do not release held content. Chat/text streams require a single choice
because the pinned accumulator only assembles the first choice. Direct SDK
stream consumers that bypass the HTTP delivery guard are not a verified path.
The configured payload limit bounds incremental model-bound content and the
final encoded scan envelope. Responses event metadata and full snapshots are
not charged repeatedly to the incremental content budget. Replay storage has a
separate limit of 64 times that payload limit, capped at 32 MiB, including
repeated metadata, snapshots, and per-chunk overhead. This preserves
many-small-delta streams without unbounded retention.

Advisory `warn`, `log`, and `log-only` output findings remain nonblocking even
when the daemon provides best-effort `redacted` text. Required `redact` actions
still deny delivery because this adapter cannot safely replace structured
responses. A nonempty replacement without explicit advisory action metadata is
handled conservatively, and explicit daemon blocks always remain terminal.

`HTTPTransportPreAuthHook`, `HTTPTransportPreHook`, `HTTPTransportPostHook`,
and `HTTPTransportResponseHeadersHook` are documented Bifrost hook names but are
not exported by this plugin. They do not provide coverage here. Native
realtime/WebSocket frames, OAuth exchange, provider-native passthrough, and MCP
connection setup remain outside the verified boundary.

Generic MCP request/result operations are covered by `PreMCPHook` and
`PostMCPHook`; connection setup and paths that bypass the generic pipeline are
unsupported. Native passthrough, OAuth exchange/refresh, and realtime or
WebSocket traffic are not given a parallel policy implementation and must not be
advertised as protected.

The current qualified compatibility range is the exact tuple
`>=2.6.0,<=2.6.0`, built against Bifrost v2.6.0 at
`172617bb045c6f43d697843c115e64f0155ed143` with Go 1.27.4. The plugin was
loaded successfully against the matching Bifrost v2.6.0 host. Bifrost v2.7.0
through v2.9.0 are not advertised until host-aligned artifacts are separately
qualified. Release filenames include the range, build revision, and Go
toolchain, for example:
`ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so`.
Select the explicit Bifrost version first; the installer then selects the
range-qualified asset for the host architecture.

## Installation

Use the bounded AI Guardian installer with an exact stable release and a protected
operator-owned destination. It selects the Linux host tuple from the packaged
compatibility matrix and verifies the release provenance, GitHub asset digest, and
checksum sidecar before writing either file:

```bash
ai-guardian setup --middleware bifrost install \
  --release vX.Y.Z \
   --bifrost-version 2.6.0 \
  --destination /opt/bifrost/plugins \
  --dry-run
ai-guardian setup --middleware bifrost install \
  --release vX.Y.Z \
  --bifrost-version 2.6.0 \
  --destination /opt/bifrost/plugins
```

The dry run writes nothing. Existing different bytes require `--force`; an
identical plugin and sidecar are idempotent. The CLI does not edit Bifrost
configuration, restart a gateway, or claim that traffic is protected. A manual
download fallback and the supported asset filenames are documented in
[Download Release Assets](../../docs/BIFROST_MIDDLEWARE_ARCHITECTURE.md#download-release-assets).
Older releases may not include these assets.

The plugin does not contain the AI Guardian scanners. An AI Guardian daemon
must be installed and running wherever the plugin can reach it.

Start and verify a local daemon before starting Bifrost:

```bash
ai-guardian setup --create-config --install-scanner
ai-guardian daemon start -b
ai-guardian daemon status
```

By default, the plugin connects to the permission-protected Unix socket at the
AI Guardian state directory (normally
`~/.local/state/ai-guardian/daemon.sock`). The Bifrost process must run as an
identity permitted to access that socket. Override the socket explicitly with
`AI_GUARDIAN_DAEMON_SOCKET` in the Bifrost service environment.

For a remote daemon, set an operator-controlled HTTPS endpoint and protected
credential in the Bifrost service environment:

```bash
AI_GUARDIAN_DAEMON_URL=https://guardian.example.internal:63152
AI_GUARDIAN_DAEMON_TOKEN_FILE=/etc/ai-guardian/bifrost-token
```

Remote mode requires TLS verification and authentication. The plugin never
accepts a daemon URL, token, or project mapping from an inference request.
`AI_GUARDIAN_DAEMON_URL` takes precedence over the local socket when set.

Failure handling follows the global `on_scan_error` value in
`ai-guardian.json`: `"block"` blocks on daemon timeouts, unavailable
connections, and malformed verdicts, while `"allow"` permits monitoring-only
operation. `AI_GUARDIAN_BIFROST_FAILURE_MODE` remains an explicit deployment
override for hosts that do not share the config directory; its `fail_closed`
value enforces blocking even when the global policy permits scan errors. Neither
setting can turn an explicit daemon security denial into an allow. Fail-open
applies only after the daemon client has initialized successfully; invalid
endpoint, token, or socket configuration still denies the hook invocation.
Explicit daemon security denials remain blocking in both modes.

After the daemon is ready, the installer reports **installed**, **registered**, and
**protection verified** separately. Only the first state is established by the
command. The operator must complete the documented Bifrost registration and
lifecycle steps:

    1. Identify the Bifrost host version, Go toolchain, operating system, and
    architecture. Select the range-qualified `.so` and checksum files from the
    GitHub Release. Do not select an artifact by architecture alone.
2. Download the plugin and verify its checksum before loading it:

   ```bash
     sha256sum -c ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so.sha256
   ```

3. Copy the verified `.so` to an operator-owned plugin directory readable by
   the Bifrost process. Keep the file outside writable project or user-content
   directories.
4. Register the absolute path in the Bifrost plugin configuration:

   ```json
   {
     "plugins": [
       {
           "path": "/opt/bifrost/plugins/ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so",
         "name": "ai-guardian-bifrost",
         "display_name": "AI Guardian Middleware",
         "enabled": true,
         "type": "llm"
       }
     ]
   }
   ```

5. Configure the AI Guardian daemon endpoint and authentication using the
   deployment's protected environment or secret store. Do not put daemon
   tokens in the plugin path, source tree, or logs.
6. Restart or reload Bifrost using its documented plugin lifecycle command.
   Confirm that the plugin is loaded before sending production traffic.

The exact Bifrost configuration-file location and reload command are
deployment-specific. A plugin load failure must not be interpreted as gateway
traffic protection; verify the loaded plugin status and run the middleware
integration checks before relying on it.

## Realtime and WebSocket boundary

Native Bifrost realtime/WebSocket interception is **unsupported in v2.6.0**.
The verified plugin contract exposes `PreLLMHook` and `PostLLMHook`, but this
repository does not have a verified Bifrost hook that observes the upgrade and
every complete frame. The plugin must not advertise WebSocket protection based
on the HTTP setup hook alone.

`websocket.go` contains the bounded enforcement contract for a future native
adapter. It requires a pre-upgrade decision, complete text frames, ordered
per-session checks, a 256-message limit, the configured payload limit, and a
five-minute idle expiry. Query data is removed before the target is sent to the
daemon. Binary frames, malformed targets, expired or cancelled sessions,
invalid verdicts, daemon failures, and explicit denials terminate the session
before delivery. A future adapter must apply an allowed decision before writing
the frame; this evaluator never forwards socket data itself.

Until a Bifrost-native adapter and harness prove these boundaries, deployments
must treat native realtime/WebSocket traffic as outside the middleware
protection boundary.

## MCP enforcement boundary

The plugin implements Bifrost's `PreMCPHook` and `PostMCPHook` for the generic
MCP request/response pipeline. Tool calls, prompt reads, resource reads,
completion requests, and list/ping envelopes are sent to the daemon as bounded,
allowlisted JSON containing only operation metadata and content. Transport
headers, cookies, transport authorization values, provider credentials, and raw
error messages are never forwarded. Application content remains inspectable
regardless of property names. Explicit daemon denials are terminal MCP
security errors; daemon pause responses are treated as authoritative pass-through
decisions, while unavailable or malformed responses follow the configured
failure policy.

MCP connection setup, OAuth credential exchange, provider-native passthrough,
and any MCP path that bypasses the generic hooks are unsupported. The plugin
does not claim coverage for those operations and fails closed when an unknown
MCP operation reaches the generic hook surface.

## Repository layout

```text
go/bifrost-middleware/
├── compatibility.json
├── go.mod
├── internal/                 # daemon client, policy mapping, hook logic
└── tests/                    # contract and harness tests
```

The implementation must keep Bifrost-specific hook adapters separate from the
daemon client. The daemon remains the authority for scanners, policy, redaction,
and verdicts.

## Artifact policy

Linux AMD64 and ARM64 are the first release targets. macOS artifacts are later
targets. Windows is not a native shared-object target; a future Windows
integration requires a different Bifrost extension mechanism and must not be
represented as a `.so` artifact.

Do not publish a plugin artifact until the matching Bifrost host build,
toolchain, revision, and SHA-256 metadata are available. A distributed Bifrost
binary or container image is a separate release decision and is not bundled by
this module.
