# MCP Security Advisor Server

AI Guardian includes an MCP (Model Context Protocol) server that exposes advisory security checks, queries, scanning, sanitization, and support tools to AI agents. It is not entirely read-only: some tools write sanitized copies, reports, or support exports, and reviewed support delivery can publish data with native user approval. Checks do not automatically enforce policy; the AI can use them **before** acting instead of being blocked by installed hooks and retrying.

## Three-Layer Security Model

| Layer | Role | Trust |
|-------|------|-------|
| **MCP server** | Tools the AI *can* use | Advisory — the agent chooses whether to use them; no automatic enforcement |
| **Skill (instructions)** | Guidance for *when* to use them | Loaded automatically on MCP connect |
| **Hooks** | Enforcement where a host supports and loads them | Host-dependent; regular ChatGPT desktop mode has no AI Guardian hooks |

## Setup

### Install with hooks

```bash
ai-guardian setup --ide claude
ai-guardian setup --ide cursor
ai-guardian setup --ide pi
```

The MCP server is installed by default during setup. Use `--no-mcp` to skip or
remove AI Guardian's managed MCP integration.
Cursor desktop and the local Cursor CLI share the local user configuration
(`~/.cursor/hooks.json` and `~/.cursor/mcp.json`). A project
`.cursor/mcp.json` is also supported for local Cursor workspaces, but it is not
the MCP registration mechanism for Cursor Cloud Agents. Cloud MCP servers must
be configured through Cursor's Cloud Agents dashboard/team settings or supplied
through the Cloud Agents API. For a Cursor Cloud workspace, select the project
explicitly to install only the project hooks:

```bash
ai-guardian setup --ide cursor --project /path/to/workspace
```

The tray exposes the same operation as **Cursor Cloud (project setup)...**;
it does not modify the project's `.cursor/mcp.json`. Without `--project`, setup
remains user/desktop-scoped.

Pi supports MCP servers through its extension API. Setup creates the managed
extension at `~/.pi/agent/extensions/ai-guardian/` (or the project
`.pi/extensions/ai-guardian/`), which registers the resolved local
`ai-guardian mcp-server` with Pi's native MCP support. The server then appears
in the in-session `/mcp` list with Pi's connection and tool diagnostics. This
requires Pi 0.99.0 or newer; older Pi versions keep hook protection and show an
upgrade notice instead of claiming MCP registration. The extension preserves
AI Guardian's signed identity/nonce attestation, and a failed attestation
exposes no usable MCP tools. No extension-local MCP SDK or npm install is needed.
`--no-mcp` installs the hook-only variant.

Pi's shell command `pi mcp list` does not load extensions; use `/mcp` inside the
active Pi session to inspect AI Guardian's extension-registered server.

### ChatGPT desktop (regular mode)

Regular ChatGPT desktop mode is separate from Codex mode and has no AI Guardian
hooks. Setup creates a desktop-only local plugin source at
`~/.agents/plugins/ai-guardian-chatgpt/` and merges its entry into the personal
marketplace at `~/.agents/plugins/marketplace.json`:

```bash
ai-guardian setup --ide chatgpt
```

Restart ChatGPT desktop to refresh the local marketplace, then install the
plugin from the personal Plugins Directory. Its local stdio MCP tools are
user-invoked and advisory; they do not automatically monitor or block prompts,
tool calls, or results. `ai-guardian doctor` verifies the local plugin and
marketplace configuration only. It cannot verify ChatGPT installation or load.
`ai-guardian setup --ide chatgpt --no-mcp` removes AI Guardian's plugin source
and marketplace entry while preserving unrelated entries; it does not remove a
host-cached plugin copy or stop a connection already open in ChatGPT.

The generated plugin manifest is stamped with the installed AI Guardian version.
After an upgrade, `doctor` can report `stale` for a version mismatch or
`executable_changed` when the generated MCP command/arguments no longer match
setup. Rerun `ai-guardian setup --ide chatgpt` to refresh the local source and
marketplace entry; refreshing MCP identity alone does not repair these files.
Then refresh/reinstall the plugin through ChatGPT's Plugins Directory as needed
and restart/reconnect the host. Setup and doctor do not verify or update the
installed host-cached copy, so local `healthy` status does not prove that ChatGPT
loaded the refreshed plugin.

### Manual setup

Existing manual registrations are migrated automatically the first time the
server starts after this security feature is installed. Package upgrades also
refresh a valid identity record; this is separate from refreshing generated
integration files such as ChatGPT's version-stamped plugin source.

`ai-guardian doctor` and IDE setup health checks report the local MCP
registration state for supported clients without starting the server. A
`healthy` registration means the client config contains an enabled
`ai-guardian` entry, or (for Pi) the managed extension and identity registration
are present. For ChatGPT, it means the local plugin source and marketplace entry
are configured; host installation/load remains unverified. `missing`,
`disabled`, and `invalid` states identify configuration problems separately from
runtime identity failures.

Add to `~/.claude.json` (`~/.claude/settings.json` is the hooks/settings file, not the MCP registration file):

```json
{
  "mcpServers": {
    "ai-guardian": {
      "command": "ai-guardian",
      "args": ["mcp-server"]
    }
  }
}
```

### Via uvx (no install needed)

```json
{
  "mcpServers": {
    "ai-guardian": {
      "command": "uvx",
      "args": ["ai-guardian", "mcp-server"]
    }
  }
}
```

For a manual Cursor registration, add the following to `~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "ai-guardian": {
      "type": "stdio",
      "command": "ai-guardian",
      "args": ["mcp-server"]
    }
  }
}
```

### Multi-IDE support

| IDE | MCP config file |
|-----|----------------|
| Claude Code | `~/.claude.json` → `mcpServers` |
| Cursor desktop / CLI | `~/.cursor/mcp.json` (`type: "stdio"`) |
| Windsurf | `~/.windsurf/mcp.json` |
| Kilo Code CLI | Kilo's `mcp` object in the selected global or project `kilo.json`/`kilo.jsonc` |
| Pi | Managed extension API (`registerMcpServer`; Pi 0.99.0+) |
| ChatGPT desktop (regular mode) | Desktop-only local plugin `~/.agents/plugins/ai-guardian-chatgpt/mcp.json`; host installation/load is not verified |

## Process lifecycle

The local AI Guardian MCP server is a foreground stdio process, not a daemon
service. For config-based registrations, the agent host launches the configured
command and owns its connection and child process. Pi's managed extension
registers the same local command through Pi's native MCP API, so Pi owns that
connection as well.

`ai-guardian mcp-server` runs the MCP SDK's stdio loop for one connection. It
has no idle-shutdown timer and is not started or supervised by the AI Guardian
daemon. The server exits when its stdio connection closes and the run loop
returns; it then revokes its process-bound identity attestation. The host decides
when to open, reuse, close, or restart that connection. Consequently, ending one
chat or agent session is **not** a reliable shutdown trigger: a host may retain
the connection for other sessions, or may create a new one per session. Fully
quitting the host normally closes its stdio connections, but exact cleanup and
reconnect behavior is host-specific.

One host process may therefore own more than one `ai-guardian mcp-server`
child. This is expected when the host opens separate connections for concurrent
sessions, workspaces, or reconnects. Kilo can also load a global MCP registration
and a project-local registration; each active registration is a separate
host-owned stdio connection. Multiple children are not evidence of duplicate
AI Guardian daemons, and AI Guardian must not deduplicate or terminate them by
process name. Check each child's full command line, parent PID, process group,
and start time before treating it as stale.

For Kilo, inspect the effective global file and the project-local candidates
(`.kilo/`, `.kilocode/`, and the project root) when counting registrations.
`ai-guardian doctor` reports registration health without starting a connection;
the host's MCP status and operating-system process manager are required to
confirm live ownership.

Stopping or restarting the AI Guardian daemon does not stop or restart the MCP
process. Pausing the daemon also leaves the process running; global and
applicable directory pauses are read by MCP action-gating checks and can make
those checks return `paused`. See [Proactive Level](#proactive-level). A pause
does not change hook configuration; hook enforcement applies only where a
supported host has AI Guardian hooks installed and active. Regular ChatGPT
desktop mode has no such hooks.

`setup --no-mcp` removes the locally managed host registration, or disables
registration in Pi's generated extension. It changes future launches; it does
not signal or terminate a process that the host has already started. Use the
host's MCP reload/reconnect control, or restart the host, so it reads the
updated registration and closes any old connection. Once that connection is
closed, the server process exits. For ChatGPT, `--no-mcp` also removes the local
source and marketplace entry, but setup does not manage or delete the app's
cached plugin copy; remove that separately in ChatGPT if needed. Cursor Cloud MCP is configured separately in
Cursor's dashboard/team settings or API; local project setup and `--no-mcp` do
not change that external registration.

### Verify or recover a connection

- Check the host's MCP status and logs. In Pi, use `/mcp` inside the active
  session; `pi mcp list` does not load extensions. `ai-guardian doctor` checks
  registration health without starting the server, so it does not prove that a
  live connection exists.
- If the host reports a disconnect, use its MCP reconnect/restart control if
  available, otherwise restart the host. If registration is missing or
  disabled, rerun `ai-guardian setup --ide <host>` and reload/restart the host.
- A process visible while its host connection is active is expected. If one
  remains after fully quitting the host, check the OS process manager for its
  parent host and any other active host sessions before treating it as an
  orphan. Avoid terminating a process still owned by a running host.

For a manual lifecycle check, connect from a supported host and confirm the
server/tools appear in its MCP status (Pi: `/mcp`). End only the current chat
while leaving the host open and observe whether that host reuses the connection;
then fully quit and relaunch the host and verify disconnect/reconnect. While
connected, stop, restart, or pause the AI Guardian daemon and confirm the MCP
process itself stays up (a pause may change action-check results). Finally,
run `setup --no-mcp`, reload/restart the host, and confirm the registration is
absent; an already-running process should exit only after the host closes its
existing stdio connection.

## Enable / Disable

The MCP server is controlled by the integration setup. Install/disable via:

```bash
ai-guardian setup --ide claude             # Install (default)
ai-guardian setup --ide claude --no-mcp   # Remove the managed registration
ai-guardian setup --ide pi --no-mcp       # Keep Pi hooks, omit MCP registration
```

## Proactive Level

Controls how aggressively the AI uses proactive security checks. Higher levels add latency and token usage (each check adds tool call/result pairs to the conversation context).

| Level | Behavior | Best for |
|-------|----------|----------|
| **low** (default) | Check only when user asks or after a block | Most users with supported hooks installed and active; no automatic enforcement in regular ChatGPT desktop mode |
| **medium** | Also check unfamiliar paths and suspicious commands | Teams wanting fewer blocked-and-retry cycles |
| **high** | Check every file access and command | High-security environments |
| **paused** | Skip proactive MCP action-gating checks without changing hook configuration; hooks enforce only where supported, installed, and active. Regular ChatGPT desktop mode has no AI Guardian hooks. | Temporarily paused daemon or explicit proactive pause |

Configure via:
- `ai-guardian.json`: `"mcp_server": {"proactive_level": "low"}`
- Tray menu: MCP submenu → Proactive radio buttons
- Web Console: MCP Servers panel -> Proactive Level selector

An active global daemon pause or applicable directory pause temporarily overrides
the configured `low`, `medium`, or `high` level and reports the effective level
as `paused`. The configured level is not changed and resumes automatically when
the pause expires or the daemon resumes. An MCP pause does not change hook
configuration or prove hooks are enforcing: enforcement exists only in supported
integrations where hooks are installed and active. Regular ChatGPT desktop mode
has no AI Guardian hooks or automatic enforcement.

MCP action-gating requests do not carry the daemon's stable hook-session key, so
session-scoped pauses do not affect MCP calls. Use a global pause or an applicable
directory-wide pause when MCP action-gating should be paused.

## Tools

### Security Checks (Proactive)

| Tool | Parameters | Returns | Purpose |
|------|-----------|---------|---------|
| `check_path` | `path`, `operation?`, `project_dir?` | `allowed` / `denied` / `not_found` / `paused` + policy decision | Is this path protected? |
| `check_command` | `command`, `project_dir?` | `allowed` / `blocked` / `paused` + reason + policy decision | Would this command be blocked? |
| `check_mcp_trust` | `server_name`, `project_dir?` | `trusted` / `untrusted` / `paused` + policy decision | Is this MCP server allowed? |
| `sanitize_text` | `text` | sanitized text + redaction count | Redact secrets/PII from text |
| `check_annotations` | `file_path` | valid/invalid + warnings | Are annotation pairs matched? |

`operation` (v1.12.0+): `"read"` (default), `"write"`, or `"edit"`. Checks whether the specific operation type is allowed on the path.

Security check and violation responses include the normalized `policy_decision`
object when available. Its versioned, redacted shape is documented in
[`VIOLATION_LOGGING.md`](VIOLATION_LOGGING.md#unified-policy-decision).

When an action-gating check returns `status: "paused"`, it also returns
`skipped: true`, `reason: "proactive_checks_paused"`, and a message explaining
that the pause does not change hook configuration; hooks apply only in supported
integrations where installed and active, not regular ChatGPT desktop mode.
No new allow/block/trust decision is evaluated. Query,
diagnostic, and reporting tools remain available while action-gating is paused.

`check_command` evaluates the project configuration used by the caller when
`project_dir` is supplied. Integrations may provide the same context through
`AI_GUARDIAN_PROJECT_DIR`. If neither is available, the MCP server's launch
directory is used. The MCP process captures the trusted developer-session
setting once at startup, matching the daemon's snapshot behavior rather than
rereading that setting for each request.

`get_config` accepts the same optional `project_dir` context when reporting the
effective proactive level, so directory-scoped pauses are reflected consistently
with action-gating checks.

Command-check reason categories are intentionally stable and do not expose
matched rules or patterns:

| Reason | Meaning |
|--------|---------|
| `command_policy_denied` | A command protection policy blocked the command |
| `permission_denied` | An ordinary tool permission blocked the command |
| `identity_failure` | The running built-in MCP process is not currently verified |
| `policy_check_error` | The policy check could not be completed |

Scanner-specific categories such as `secret_detected` and `ssrf_detected` may
also be returned. An MCP startup failure reports `startup_failure` or
`identity_failure` on stderr and exposes no tools.

### Directory Scanning and Sanitization

| Tool signature | Returns | Side effects |
|----------------|---------|--------------|
| `sanitize_directory(path, output_path=None, redact_strategy=None)` | Output path, processed/skipped file counts, redaction counts/details, errors | Writes sanitized text/image copies, preserving directory structure |
| `scan_directory(path=".", recursive=True)` | `scanned_files`, `violations`, `by_type`, `scan_time_ms`; no finding locations or content | Runs the same canonical directory scanner as the CLI and returns an aggregate summary |
| `scan_directory_report(path=".", format="json", recursive=True)` | `report_path`, `violations`, `format`, review message | Runs the canonical scanner and writes a detailed JSON or SARIF report in a protected temporary directory |

`path` is a string; `output_path` and `redact_strategy` are optional strings.
Sanitization defaults to a protected temporary output directory when
`output_path` is omitted; an explicit output directory cannot be inside the
source directory. Image strategies are `blur`, `blackout`, or `pixelate`, with
`blackout` used when omitted or unrecognized. Sanitization is not a guarantee
that all sensitive content has been removed.

`recursive` is a boolean. `True` scans nested directories; `False` scans only
files directly in the requested directory. CLI and MCP directory scans use the
same discovery defaults, scanner enablement, project configuration, and
`.aiguardignore.toml` resolution. Report `format` accepts only `json` or
`sarif`.

Use the summary scan first. Detailed reports may contain actual secret/PII
values and are for **human review only**. The report directory is protected by
`.ai-read-deny`; return the report path and counts to the user, never read or
quote the report through an agent. The default temporary sanitization output
is also protected and must be reviewed by the user, not opened by the agent.
Summary responses contain aggregate counts and rule-type counts only. They do
not include finding file paths, coordinates, URLs, snippets, matched values, or
detector details.

### Information (Query)

| Tool | Parameters | Returns | Purpose |
|------|-----------|---------|---------|
| `get_violations` | `violation_type?`, `limit?` | violation list; non-sensitive entries may include locations, policy decisions, and optional safe input diagnostics/correlation | Recent security violations |
| `get_version` | — | installed AI Guardian package version | Check package/runtime version |
| `get_config` | `project_dir?` | feature enabled/disabled map | Current security posture |
| `get_scanner_status` | — | installed scanners + versions | Scanner inventory |
| `get_scanner_supported` | — | all available scanners | What can be installed |
| `get_metrics` | `since_days?` | stats by type/severity | Violation statistics |
| `doctor` | — | check results with fix hints | Health check |

Use `sensitive_finding` to query the consolidated, privacy-safe sensitive
category. The legacy filters `secret_detected`, `image_secret_detected`, and
`pii_detected` remain supported and match consolidated records; a current record
does not retain which sensitive subtype produced it. MCP responses omit all
sensitive-finding location fields, including file paths, URLs, and line/column
coordinates, even when present in legacy or mirrored history. The same rule
applies to the canonical filter and all legacy aliases; locationless records
remain locationless. A fixed source-context label may be included, but matched
values, snippets, detector metadata, and sensitive context are never returned.
Non-sensitive violation types may still include safe location metadata. The
canonical filter also includes type-specific sensitive records from older history.

Tool-permission entries can include `input_diagnostics` with fixed validation
subreasons and schema-recognized argument names/types, never payload values or
arbitrary key strings. Available `id`, `session_id`, `tool_use_id`, `message_id`,
`host_version`, `integration_version`, and `workspace_source` are additive bounded
metadata; unavailable values are explicit. Tool identity also falls back to the
stored `blocked.tool_name` used by the policy logger. Missing/invalid input gets
validation guidance, not advice to obtain admin permission. Raw stored reasons,
session titles, rule patterns, and protection-suppression instructions are not
forwarded through these diagnostics. See
[Tool input diagnostics](VIOLATION_LOGGING.md#tool-input-diagnostics).

### Support Bundle

| Tool | Parameters | Returns | Purpose |
|------|-----------|---------|---------|
| `prepare_support_bundle` | `title?`, `description?`, `category?` | bundle_id, temp_path, destination, file list/redaction counts | Prepare locally; never publish |
| `send_support_bundle` | `bundle_id` | delivery status (`local_only`, `zip_only`, or public-delivery outcome); `discussion_url` on GitHub success | Export/deliver through configured flow; native final public approval, no agent approval parameter |

## Resources

| URI | Content |
|-----|---------|
| `ai-guardian://security-posture` | Feature status, action modes, scanner status |
| `ai-guardian://protected-paths` | Directories with `.ai-read-deny` markers |
| `ai-guardian://recent-violations` | Last 10 violations |

## Security Model

The MCP server is a **security advisor, not a security map**. It answers yes/no — it does not expose rules, patterns, or allowlists that could be used to find gaps.

| Tool | Exposes | Does NOT expose |
|------|---------|-----------------|
| `check_path` | allowed/denied for operation | Which rule matched, full rules list |
| `check_command` | allowed/blocked + reason category | Which pattern matched, the deny list |
| `get_config` | Feature on/off, action mode | Allowlist patterns, regex, rule details |
| `get_violations` | Type, timestamp, action; non-sensitive locations, normalized policy decisions, vetted input diagnostics/correlation | Sensitive-finding locations, matched pattern internals, raw input/content, arbitrary stored reasons |

### Self-protection

- The `mcp__ai-guardian__*` namespace is not an identity proof. A same-name or
  otherwise unverified MCP registration is blocked before permission rules are
  evaluated.
- Setup records the canonical AI Guardian package, executable, entry point, and
  installation hash in a signed local identity record. Existing, manual, and
  `uvx` registrations create or migrate that record automatically at startup.
- Each AI Guardian MCP process performs a nonce-based attestation and receives a
  short-lived process-bound session. Hook policy checks require a live verified
  session before allowing built-in MCP tools. Once verified, the built-in
  security advisor is allowed independently of ordinary host MCP permission
  rules, including when Pi routes a bridge call through its tool hook.
- Tampered, invalid, expired, or orphaned identity data fails closed with an
  MCP identity verification error. Missing records and valid stale records are
  migrated automatically; permission rules cannot override this gate or block a
  successfully verified built-in server.
- All other MCP servers require explicit allow rules in the permissions config
- The MCP server process runs separately from the daemon — if the daemon is unavailable, MCP tools still work. Project context is supplied explicitly when the client can provide it; otherwise the server launch directory is used.

## Support Bundle Flow

The support bundle uses local preparation and native user approval:

1. **Prepare**: `prepare_support_bundle()` creates a sanitized temp directory (protected by `.ai-read-deny`)
2. **Review**: AI shows the file list with redaction counts and the temp path — the user reviews and deletes unwanted files
3. **Send**: After the user's local file review, `send_support_bundle(bundle_id)` opens the configured delivery flow. GitHub has a **Destination** dropdown and **Next**, offering **Create ZIP only** (default; no authentication/upload) or **Gist + Discussion** (Next disabled without GitHub credentials). Public delivery first requires native approval of the exact files uploaded to an unlisted, user-owned Gist, then separate approval of the exact Discussion containing the actual Gist link. Unlisted is not private. The account, fixed repository/category, and exact title/body/files are backend-verified; the agent cannot approve either step on the user's behalf.

Files are alphabetical with **doctor.json** first and checked by default on new
lists; saved selections, including deselections, are retained. The title starts
blank unless supplied. GitHub review requires a title and message, ZIP/legacy
review requires a message, and both need at least one selected diagnostic.

Sanitized files include: AI Guardian config, individual CLI settings/hooks/MCP config copies (not auth stores or conversations), all violation records from the last 12 hours (paths redacted, no count/size cap), metrics (aggregate only), doctor results, system info, and the last 12 hours of logs (secrets/PII redacted, newest text retained). Only the log may be visibly truncated; collected configuration and other structured files remain complete and fully viewable through next/previous pages. The user can delete any unwanted prepared files from the printed review directory before sending; original CLI settings remain unchanged.

A local destination is **export only**, not a support submission. Results identify
`delivery_status: local_only`, give the retained directory, and state that no
Discussion was created. That reviewed copy remains available across CLI processes
within the original bundle lifetime; removed files are not restored.

**Create ZIP only** results use `delivery_status: zip_only` and return `zip_path`.
Show that local path and explain that nothing was uploaded/sent, no Discussion
was created, and the ZIP is not encrypted. The user arranges any later sharing;
there is no automatic email or Gist upload. The original bundle remains available
to `support send` until expiry, with its configured destination unchanged.

Successful public results return `discussion_url` and `gist_url`. If Discussion
publication is cancelled or fails after Gist upload, show `gist_url` so the user
can manage/delete it; `delivery_status: gist_only` is not a completed support
submission. Deleting a Gist cannot retract copies or forks. Retries reuse a verified
Gist rather than uploading a duplicate, and uncertain upload/publication outcomes
must never be blindly retried. There is no automatic login or scope upgrade.

Default: a local folder export under `~/support-bundles` with
`delivery_status: local_only`, not a ZIP. It does not authenticate, upload, or
send data to support. The **Create ZIP only** action is a separate option in
the explicitly configured GitHub delivery flow. Public **GitHub Discussions** in
`RedHatProductSecurity/ai-guardian` must be explicitly configured, with **Bug
Reports** (`bug-reports`) preselected and **Q&A** (`q-a`) the only alternative.
Sanitization is not a confidentiality guarantee. Preparation stays local; only
the user may inspect protected contents. Successful publication returns
`discussion_url`; direct the user there, not to a separate support contact.
Empty/missing destinations use the default local folder; explicit
GitHub/local/S3/GCS/email destinations remain available. Only the prepared log
uses a marked size-bounded excerpt from
the last 12 hours; View and Send never apply different size crops. Complete files
that exceed the final GitHub limit require fewer selected files or a separate
private channel, not hidden truncation. Headless public approval is not supported.
Unsupported binary or still-oversized edited/imported files remain local for manual delivery;
uncertain publication outcomes must not be blindly retried. See
[Support bundles](SUPPORT.md) for authentication, consent, limits, and migration.

### CLI Alternative

The same prepare/send workflow is available via the CLI for direct use without an AI agent:

If the agent CLI or MCP is broken, run `ai-guardian support send --prepare`
from your own terminal. It requires neither MCP nor a running daemon and does
not auto-start the daemon. The native final public-consent dialog still applies;
see [the standalone support recipe](SUPPORT.md#if-your-agent-cli-or-mcp-is-unavailable).

```bash
ai-guardian support prepare                    # Prepare bundle, show file summary
ai-guardian support send                       # Send last prepared bundle (with confirmation)
ai-guardian support send --prepare --yes       # Legacy exports only; never skips public approval
ai-guardian support status                     # Show destination, auth, pending bundles
ai-guardian support prepare --output ./bundle  # Save to specific directory
ai-guardian support prepare --no-log           # Exclude log file
```

Both interfaces share the same underlying logic — same sanitization, same destinations, same bundle format.

## Configuration

```json
{
  "mcp_server": {
    "proactive_level": "low"
  },
  "support": {
    "export_destination": "",
    "auth": {
      "method": "none",
      "token_env": ""
    },
    "bundle_ttl_minutes": 30
  }
}
```

## Requirements

- **Direct install** (`ai-guardian mcp-server`): Python >=3.10.
- **Via uvx** (`uvx ai-guardian mcp-server`): uvx manages an isolated Python environment. This can be used when the host runtime cannot be upgraded, but the `1.19.x` release line is the last AI Guardian release compatible with Python 3.9.
- For S3 export: `uv pip install boto3` (or `pip install boto3`)
- For GCS export: Google Application Default Credentials (`gcloud auth application-default login`) or `GOOGLE_APPLICATION_CREDENTIALS` env var. No extra packages needed.

## MCP Security Scanning

Audit MCP server configurations and source code for security issues. This is separate from the MCP security *advisor* server above — scanning is a CLI/Console feature for reviewing the security of your MCP server setup.

### CLI Commands

```bash
ai-guardian mcp list              # List servers with trust status
ai-guardian mcp audit             # Config audit (credential exposure, npx -y, unpinned packages)
ai-guardian mcp scan              # Deep source code scan (all servers)
ai-guardian mcp scan server-name  # Deep scan specific server
```

### Trust Model

Trust is derived from `permissions.rules` — MCP servers with a matching `allow` rule are trusted. No separate trust configuration needed.

| MCP Server | Permission | Has credentials | Result |
|---|---|---|---|
| `mcp-atlassian` | allow | Yes | OK — trusted, needs credentials |
| `unknown-server` | not listed | Yes | **Warning** — untrusted server receiving credentials |
| `unknown-server` | not listed | No | OK — no credentials at risk |

### Config Audit Checks

| Check | Severity | Description |
|-------|----------|-------------|
| Credential exposure | Critical | Credential env vars (KEY, TOKEN, SECRET, PASSWORD) on untrusted servers |
| npx auto-install | Medium | `npx -y` auto-installs packages without review |
| Unpinned versions | Medium | Packages without version pins (`pkg` instead of `pkg@1.2.3`) |
| Suspicious URLs | High | Raw IPs, localhost, ngrok/tunneling services |

### Deep Source Scan Checks

| Check | Severity | Description |
|-------|----------|-------------|
| Outbound HTTP | Medium | `requests.get()`, `fetch()`, `axios` calls |
| Sensitive file reads | High | Access to `~/.ssh`, `~/.aws`, `/etc/shadow` |
| Subprocess/exec | High | `subprocess.run()`, `os.system()`, `eval()` |
| Base64 encoding | Medium | `base64.b64encode()`, `btoa()` (exfiltration pattern) |
| Environment harvesting | High | `dict(os.environ)`, `os.environ.copy()` |

### Console Panel

The MCP Security panel is available in the Console under **Permissions > MCP Security**. It shows the same config audit results as `ai-guardian mcp audit`.

## Skill Instructions

The MCP server automatically loads skill instructions (from the bundled `SKILL.md`) during the MCP initialize handshake. The AI receives these instructions when the server connects — no separate skill installation needed.

The instructions teach the AI:
- When to use each tool based on the proactive level
- How to handle annotation protection
- The support bundle review workflow
- That MCP checks are advisory; hooks enforce only in supported integrations
  where installed and active. Regular ChatGPT desktop mode has no AI Guardian
  hooks or automatic enforcement.
