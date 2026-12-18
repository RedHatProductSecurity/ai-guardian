# Configuration Guide

AI Guardian uses a flexible configuration system with multiple sources and cascading priority rules.

## Tracing

Unified SDK and hook trace recording is configured at the top level:

```json
{
  "tracing": {
    "enabled": true,
    "auto_refresh_interval_seconds": 5,
    "trace_cache_retention_days": 90
  }
}
```

`enabled` defaults to `true`. Setting it to `false` stops new trace recording
but does not disable security scanning, violation logging, OTEL export, or
browsing existing traces. The deprecated `sdk.trace_viewer` location remains a
1.x compatibility fallback; top-level `tracing` values take precedence. It is
scheduled for removal in 2.x (#2194).

## Configuration Files

The experimental [password-likelihood heuristic](security/PASSWORD_LIKELIHOOD.md)
is global-only, default-off in every profile and controlled separately from secret
engine selection. Its Secrets-page controls auto-save human changes to the selected
daemon's global policy, even when a project is selected; viewing the page or
changing the outcome does not enable analysis. `ask` is the
default enabled outcome, reusing local/remote private Allow Once / Block approval
and denying when approval is unavailable. `warn` is advisory and `block` requests
denial only for contextual candidates or incomplete analysis. Ambiguous findings
remain advisory; SDK checks deny unresolved Ask without opening a UI.
Real-host pre-model prevention remains unqualified. Project overlays,
tool payloads and project exclusions cannot activate or weaken this policy.

[Command credential scanning](security/COMMAND_CREDENTIAL_SCANNING.md) is a
separate global-only, default-on policy. Project-local overlays cannot disable
or weaken it; the default action blocks supported inline literal credentials and
applies the configured action to incomplete command analysis. Credential
references remain advisory.

### Topic Blocking

Topic blocking is opt-in through `topic_blocking.enabled` (default `false`),
with no built-in topics. This synthetic example enables a rule for a fictional
project name; patterns are Python regular expressions:

```json
{
  "topic_blocking": {
    "enabled": true,
    "action": "block",
    "topics": [
      {"name": "Demo project", "patterns": ["(?i)\\bproject orchid\\b"]}
    ]
  }
}
```

When several eligible topics match the same content, the strongest action wins:
`block` before `ask`, then `warn`, then `log`. Configuration order breaks ties
only; moving an advisory topic earlier cannot override a matching blocking
topic. Each topic requires a `name` and nonempty `patterns` list; its optional
`action` overrides the section's action, and `message` overrides the finding's
message. Omitted per-topic actions inherit the section's action (default `block`).

The topic scanner returns the following action-specific results:

| Action | `should_block` | Message behavior |
| --- | --- | --- |
| `block` | `true` | Returns the configured topic message, or the default topic finding message, as `error_message`. |
| `ask` | `true` | Returns the same finding message; the initial result is blocking pending a supported approval flow, not an automatic allow. |
| `warn` | `false` | Returns the finding message without requesting a block. Visibility depends on the host's notification support. |
| `log` | `false` | Returns an empty `error_message`; the finding remains available for violation recording. |

These are topic-scanner results, not a guarantee of an interactive prompt on
every host. Other security checks can still block the operation.

Exceptions apply before topic matching: `ignore_files` and `ignore_tools` are
file/tool globs, and a match in any `allowlist_patterns` regex skips topic scanning
for the entire content, not just one topic. All three lists default to empty.
These settings affect only topic scanning, not other security checks. The
[Console's Topic Blocking page](CONSOLE.md#topic-blocking) provides the enable
switch, action selector, topic JSON editor and exception lists; editing rules
does not itself enable scanning.

### Configuration Sources

AI Guardian loads configuration from multiple sources in a specific priority order:

### 1. User Configuration (Default)

**Location**: `~/.config/ai-guardian/ai-guardian.json`

This is where most users configure AI Guardian. It contains:
- Tool/Skill permission rules
- Secret scanning settings
- Prompt injection detection
- SSRF protection rules
- Remote config URLs (user-defined)

### 2. Project-Level Config Overlay (NEW in v1.8.0)

**Location**: `.ai-guardian/ai-guardian.json` in the repository root

A project-level config that merges on top of the global config. Discovered via git root, then CWD. Commit the `.ai-guardian/` directory to version control so the whole team shares the same scanning rules.

**Discovery order**:
1. `AI_GUARDIAN_PROJECT_CONFIG` env var (explicit override)
2. Git repo root / `.ai-guardian/ai-guardian.json`
3. CWD / `.ai-guardian/ai-guardian.json`

**What can be overridden**: Prompt injection, secret scanning, PII, SSRF, permissions, directory rules, annotations, and more.

**Global-only sections** (cannot be overridden): `daemon`, `mcp_server`, `support`, `security_instructions`, `on_scan_error`, `remote_configs`, `update_checking`, `developer_session`, `agent_config_protection`, `self_protection`, `password_likelihood`, `command_credential_scanning`, `http_request_credential_scanning`, `violation_notifications`.

### Sensitive Finding Action Modes

`sensitive_finding` is the privacy-safe history category for secret and PII
events. It is not a configuration key and is not an action mode. Configure the
source scanner instead:

- Secret findings: `secret_scanning.action` (default `block`; also supports
  `ask:block` for the documented pre-exposure approval flow).
- PII findings: `scan_pii.action` (the default depends on the selected profile;
  supported values include `block`, `redact`, `warn`, `log-only`, `ask`, and
  explicit `ask:*` fallbacks).

The history field `action_taken` reports the effective completed outcome for
the event, such as `block`, `warn`, `log`, or `allow`. It does not identify a
different configuration section. `secret_redaction.action` is separate: it
controls the warning or log-only behavior after a secret is redacted from
PostToolUse output and does not replace either scanner action setting.

The Console Violations view links to both scanner settings because privacy-safe
history intentionally cannot recover the original secret-versus-PII subtype for
legacy records. Do not infer a subtype from `sensitive_finding` alone.

### Daemon REST TLS

**Trying HTTPS on a single Linux PC?** Start with
[Test HTTPS on your own PC](MULTI_DAEMON_TRAY.md#test-https-on-your-own-pc):
four steps for the local daemon REST API, without VMs, SSH, private-CA
administration or system-wide certificate installation. This does not change
the Web Console webpage to HTTPS.

**Setting up a headless Ubuntu VM from PyPI?** Follow the ordered
[Ubuntu VM HTTPS/SSH guide](UBUNTU_VM.md) for setup, private certificates,
VM Console bootstrap and workstation enrollment. These features are published
in **AI Guardian 1.21.0 and newer**; the complete fresh-PyPI VM/desktop walkthrough
still has pending [release qualification](UBUNTU_VM.md#release-qualification).
Published availability is not full walkthrough qualification.

`daemon.rest_tls` enables optional native HTTPS without changing existing bind
addresses, localhost HTTP defaults, REST fields or daemon-token authentication.
Configure `enabled` (default `false`), `cert_file` and `key_file`; local REST
callers use `client.ca_file`, `client.server_name` and the optional additional
`client.certificate_sha256` leaf pin (all empty by default). Empty CA/name use
system trust and the connection hostname/IP. Certificate SAN/expiry/chain
verification is always required; a pin never replaces it.

All built-in profiles include these same disabled TLS defaults; selecting a
security profile does not provision certificates, enroll trust, or enable HTTPS.

These are global-only settings, exposed under **Global Settings → Daemon REST
HTTPS**. Paths refer to the selected daemon's host, not the browser/Console host.
The form stores paths, never key contents. Saving does not restart the listener:
certificate/key/listener changes require an explicit daemon restart. Invalid TLS
prevents REST startup rather than selecting HTTP. Existing local IPC remains
independent of this listener.

For a one-time listener override, pass `--host HOST` and/or `--port PORT` to
`ai-guardian daemon start` or `ai-guardian daemon restart`. Values resolve
independently in this order: command-line option, `AI_GUARDIAN_REST_HOST` /
`AI_GUARDIAN_REST_PORT`, `daemon.rest_host` / `daemon.rest_port`, then the
default (port `63152`; host remains container-aware). CLI options do not modify
the saved daemon configuration.

Manual targets store equivalent client-only `tls` trust in `tray-targets.json`.
Remote hook/SDK clients accept `AI_GUARDIAN_DAEMON_CA_FILE`,
`AI_GUARDIAN_DAEMON_SERVER_NAME`, and `AI_GUARDIAN_DAEMON_CERT_SHA256` alongside
their existing URL/token settings. See [native HTTPS, private-VM provisioning,
pairing and rotation](MULTI_DAEMON_TRAY.md#native-https-and-explicit-certificate-trust)
for all fields, file protection, tunnel identity and certificate lifecycle.

### SSH alias discovery

`daemon.tray.ssh_alias_discovery` is workstation-global and off by default in setup,
the example and every built-in profile. Set `enabled: true` once to offer local SSH
aliases at tray startup/refresh and in the loopback Web Console picker. The optional
`alias_prefix` defaults to `"ai-guardian-"`; `""` discovers concrete existing aliases
without renaming. Save these settings in the **workstation Console home `/` → SSH
daemon connections** card (from a dashboard, click the **AI Guardian** header),
not a remote daemon/project settings page. The released tray (1.21.0 and newer)
also offers **SSH → Discover SSH aliases...**; see the VM guide's qualification
limits for the full walkthrough. Discovery never probes hosts or grants
trust; review and explicit identity confirmation remain mandatory. See
[SSH config locations, bounded Includes, Match behavior and persistent dismissal](MULTI_DAEMON_TRAY.md#discover-ssh-aliases).

For `support`, the default `export_destination` is `"~/support-bundles"`.
Empty/missing destinations also use this local path. Export creates a retained
folder at `~/support-bundles/<bundle-id>/` (`delivery_status: local_only`),
not a ZIP, and does not upload or send anything to support. Explicit
local/S3/GCS/email settings remain in effect for tray, CLI and MCP.
With an explicitly configured `"github-discussions"` destination,
**Contact supports** offers **Create ZIP only** (local, no upload) or
**Gist + Discussion**, without changing the saved destination. The GitHub category
defaults to `"bug-reports"`; only `"q-a"` is an alternative. Preparation is local,
and public upload/publication require separate native user-only approvals.
GitHub Discussions is also available for one CLI preparation without changing the
saved destination: `ai-guardian support prepare --destination github-discussions`.
See [Support bundles](SUPPORT.md) for migration,
authentication, public-visibility warnings, and content/attachment limits.

### Hook Process Failure Policy

The existing top-level `on_scan_error` setting controls both scanner failures
and failures of the hook process itself. This includes daemon startup or
response failures, direct fallback exceptions, package import or syntax errors
in an editable checkout, and malformed hook responses. Hook invocations always
retain a direct in-process fallback when the daemon is stopped, unavailable,
times out, or returns an invalid response. A configured remote daemon is never
started locally. The hook logs a structured, privacy-safe fallback reason for
diagnostics; the reason does not change the configured allow/block policy.

```json
{
  "on_scan_error": "allow"
}
```

- `allow` (default) is fail-open. The launcher returns a valid host-specific
  no-op response, including JSON for Cursor and Codex PostToolUse, so a
  temporary development error does not strand the agent.
- `block` is fail-closed. The launcher returns a host-specific denial or
  blocking exit status where the host exposes one. Successful security
  detections continue to use their normal scanner deny response in either mode.

The bootstrap fallback reads this global setting before importing the scanner
package. After fixing a source error in an editable install, reinstall the
checkout with `uv tool install --editable .`; hooks do not need to be removed
or disabled while recovering.

**Immutable fields**: Add `immutable` to sections in the global config to lock fields from project override:

```json
{
  "prompt_injection": {
    "enabled": true,
    "immutable": ["enabled"],
    "action": "block"
  }
}
```

Projects cannot override `enabled` but can change `action`.

**Self-protection**: The agent is blocked from reading this file (same protection as the global config).

### Trusted Developer Sessions

Agent-originated `ai-guardian` CLI execution is denied by default, including
read-only commands. For AI Guardian development only, set
`developer_session.enabled` to `true` in the protected global
`~/.config/ai-guardian/ai-guardian.json` before the daemon/session starts. The
daemon captures this value at startup; a missing or malformed value denies
access.

This CLI-access setting does not change scanner enforcement. The separate,
default-off `developer_session.non_blocking_findings` option is a dangerous
project-development exception: successful findings whose configured action is
`block` may appear as advisory diagnostics only when the finding is in content
under the current project directory. Scanning and violation logging continue,
and the user sees the finding diagnostic. Non-sensitive findings also include an
explicit note that the trusted developer-session option allowed the operation.
The option is effective only when `developer_session.enabled` is also `true`.

User prompts are never eligible for this override, even when a host reports a
project directory alongside the prompt. Tool inputs and outputs without a
verifiable in-project file path remain blocking. Sensitive project-file output
is relaxed only when the host safely replaces it with verified sanitized content;
otherwise it remains blocking. For supported PostToolUse secret and PII results,
AI Guardian redacts the output and preserves the scanner's existing diagnostic
message. Prompt protection remains blocking on every host, including OpenCode
V1/V2. See the [agent support matrix](AGENT_SUPPORT.md) for host-specific
limits.

Configured `warn`, `log-only`, and `ask` actions are unchanged. Scanner and hook
failures are not findings and are never relaxed by this option;
`on_scan_error: block` remains fail-closed. Enabling non-blocking findings can
allow content that a finding would otherwise have withheld, so use it only in a
trusted development session.

This is a global-only session setting, not a project permission. It is not read
from project configuration, SDK overlays, hook payloads, or AI Guardian
command-line arguments. The non-blocking-findings option has the same protected
global-only scope. CLI access remains limited to its existing boundary; the
findings option does not disable protected-file, hook, cache, MCP identity, or
other immutable protections.

The Web Console exposes this setting under **Configuration & CLI
Protection** in Global Settings. Both developer-session options are displayed
but not editable while the project configuration scope is selected. Restart the
daemon/session after changing either option.

### Host CLI Self-Protection

`self_protection.block_host_agent_cli` is a global-only boolean that defaults to
`true`. It blocks agent-originated attempts to launch the active supported host
CLI before a child process starts. The active CLI is resolved from the detected
adapter/session identity and the canonical supported-integration registry.

The guard covers direct, path-qualified, package-launcher, and supported
shell-wrapper forms while allowing ordinary documentation text, filenames,
repository paths, unrelated commands, parent host startup, trusted hook/daemon
operations, verified AI Guardian MCP operations, and human terminal use.

Missing or malformed values remain enabled. Only an explicit global boolean
`false` disables this dedicated host-CLI guard; ordinary permission rules,
project overlays, SDK overlays, hook payloads, and command arguments cannot
weaken it. Disabling host-CLI protection does not disable the existing
agent-originated `ai-guardian` CLI guard or other immutable protections.

The Web Console exposes this setting under **Configuration & CLI
Protection**. It is inherited and read-only while project scope is selected.

### Supported Agent Configuration Protection

`agent_config_protection.enabled` is a global-only boolean that defaults to
`true`. It blocks agent-originated writes, edits, notebook edits, shell
mutations, deletion, and rename/move operations targeting supported CLI/IDE
configuration at user or active project/workspace scope. The inventory includes
native settings, hooks, MCP registrations, plugins, extensions, generated
bridges, and documented relocated or explicitly selected configuration paths.

Missing or malformed values remain enabled. An explicit global `false` opts out
of this new broad protection only; immutable AI Guardian configuration, cache,
package, hook, MCP identity, and agent-originated CLI protections remain active.
Project overlays cannot weaken a globally enabled value, and the Web Console
Console display the project-scope value as inherited/read-only.

### 3. Legacy Local Configuration

**Location**: `.ai-guardian.json` (in project directory, hidden file)

Legacy project-specific overrides. Used only when no global config exists. For new setups, use the project-level overlay above instead.

### Project-level .aiguardignore.toml

**Location**: `.aiguardignore.toml` in the project root (next to `.gitleaks.toml`)

A TOML file for declaring which files to skip during scanning, using a structure consistent with `.gitleaks.toml`. Unlike the JSON config's `ignore_files`, this file is designed to be committed to version control so the whole team shares the same ignore rules.

**Format**:

```toml
# Global allowlist — applies to ALL scanners
[allowlist]
    paths = [
        "tests/fixtures/**",
        "tests/unit/test_ai_guardian.py",
    ]

# Per-scanner allowlists
[secret_scanning.allowlist]
    paths = ["tests/integration/test_scanner.py"]

[scan_pii.allowlist]
    paths = ["tests/unit/test_pii_detection.py"]

[prompt_injection.allowlist]
    paths = ["docs/security-patterns.md"]

[config_file_scanning.allowlist]
    paths = ["examples/*.json"]
```

**Behavior**:
- Global `[allowlist]` paths are merged into every scanner's `ignore_files`
- Per-scanner paths only apply to that scanner
- Paths from `.aiguardignore.toml` are **additive** with JSON config `ignore_files` (both apply)
- Cached by mtime — no performance cost for unchanged files
- Paths with `..` are blocked for security

**Relationship to `.gitleaks.toml`**: `.aiguardignore.toml` skips entire files across all scanners. `.gitleaks.toml` filters individual secret findings (regex, stopwords, per-rule allowlists). They are complementary.

**VS Code / Taplo validation**: A [JSON schema](https://github.com/RedHatProductSecurity/ai-guardian/blob/main/src/ai_guardian/schemas/aiguardignore.schema.json) is available for autocompletion and validation. New files created by AI Guardian include a `#:schema` header that Taplo detects automatically. For existing files, add to `.vscode/settings.json`:

```json
{
  "evenBetterToml.schema.associations": {
    ".aiguardignore.toml": "https://raw.githubusercontent.com/RedHatProductSecurity/ai-guardian/main/src/ai_guardian/schemas/aiguardignore.schema.json"
  }
}
```

### 3. Remote Configurations

**Location**: Fetched from URLs defined in `remote_configs`

Remote configurations enable centralized policy management. Enterprises can deploy security policies that users automatically receive.

## Code Security Inspection

The `code_scanning` section runs pluggable inspectors for Python content during
Write/Edit hooks and `ai-guardian scan`. The default configuration preserves the
existing Bandit behavior:

```json
{
  "code_scanning": {
    "enabled": true,
    "action": "warn",
    "inspectors": ["bandit"],
    "timeout_ms": 2000,
    "severity_threshold": "MEDIUM",
    "allowlist": []
  }
}
```

Supported inspectors:

| Inspector | Availability | Coverage |
|-----------|--------------|----------|
| `bandit` | Requires the installed Bandit package | Broad Python security rules, including injection, weak cryptography, unsafe subprocess use, and insecure imports |
| `ast` | Built in, no extra dependency | High-risk Python API calls such as dynamic execution, unsafe deserialization, unsafe YAML loading, and shell execution |

Set `inspectors` to `["bandit", "ast"]` to combine both implementations.
Every inspector returns the same normalized finding fields, so action handling,
violation logging, SARIF output, and latency reporting are shared.

`timeout_ms` applies independently to each inspector. A value of `0` disables
the timeout. A timed-out, unavailable, or failed inspector is logged and skipped
without blocking the operation; findings from other available inspectors still
flow through the configured `block`, `warn`, or `log-only` policy.

Limitations:

- Both built-in inspectors currently analyze Python source files only.
- AST inspection is syntax-based and does not perform data-flow or type analysis.
- Bandit-specific `# nosec Bxxx` behavior applies to Bandit findings; the AST
  inspector honors a same-line `# nosec` or `# ai-guardian:allow` annotation.
- The default remains `bandit` only to avoid duplicate findings and preserve
  existing deployments; enable `ast` explicitly when its complementary checks
  are desired.

## Security Profiles

Built-in profiles let you apply a complete security posture in one command:

```bash
ai-guardian setup --create-config --profile @minimal        # Personal projects, low friction
ai-guardian setup --create-config --profile @standard       # Team development (default)
ai-guardian setup --create-config --profile @strict         # Enterprise SOC2/compliance
ai-guardian setup --create-config --profile @moderator      # Human-in-the-loop review
ai-guardian setup --list-profiles                           # List all available profiles
```

On first run, the tray's automatic IDE setup prompt shows the same built-in
profiles when the global user config is missing. `@standard` is preselected,
and **Skip configuration for now** installs only the selected IDE hooks. To
open the setup flow later, use the tray's **IDE/CLI Setup → Create Config...**
entry. To change an existing global profile from the CLI, choose a profile and
explicitly pass `--force`, for example:

```bash
ai-guardian setup --create-config --profile @strict --force
```

The automatic tray flow never passes `--force` and therefore never overwrites
an existing global config or a project-local overlay.

| Profile | Secrets | PII | Prompt Injection | SSRF | Use case |
|---------|---------|-----|------------------|------|----------|
| `@minimal` | block | warn | low | warn | Personal projects, low friction |
| `@standard` (default) | block | block | medium | block | Team development |
| `@strict` | block | block | high | block | Enterprise SOC2/compliance |
| `@moderator` | ask | ask | medium | ask | Human review, training, onboarding |

### @moderator Profile

The `@moderator` profile sets every scanner action to `ask`, routing each finding through an interactive dialog where the user decides allow or block. It is designed for:

- **New users** learning what ai-guardian catches — see every finding, decide case by case
- **Teams evaluating** detection accuracy before committing to block/allow policies
- **Compliance review** where each finding needs explicit human sign-off
- **Training and onboarding** — understand the tool's coverage interactively

> **Note:** `ask` mode requires an available interactive approval path. With the
> daemon and tray running, a supported hook pauses before the protected operation
> and shows the Ask dialog. Plain `ask` (including `ask:block`) denies when the
> dialog cannot be shown, including cancellation, timeout, missing tray/UI, or
> explicit headless mode; it never silently approves. `ask:warn` and
> `ask:log-only` are explicit advisory fallbacks for unavailable approval, not
> successful Allow Once decisions. SDK and static scans do not open a dialog;
> enforcing SDK checks deny unresolved Ask. Run `ai-guardian daemon start` before
> using this profile for the full moderator experience.

## Remote Config URL Cascading Priority (Security Feature)

**⚠️ IMPORTANT**: Remote config URLs use **cascading priority** to prevent users from bypassing enterprise policies.

### How Cascading Priority Works

AI Guardian checks remote config sources in order and **stops at the first one found**:

1. **System Config** (Highest Priority)
   - **Linux/macOS**: `/etc/ai-guardian/remote-configs.json`
   - **Windows**: `C:\ProgramData\ai-guardian\remote-configs.json`
   - **Requires**: Root/Administrator access to create
   - **Effect**: If exists, user/local remote URLs are **completely ignored**

2. **Environment Variable**
   - `AI_GUARDIAN_REMOTE_CONFIG_URLS` (comma-separated URLs)
   - **Effect**: If set, user/local remote URLs are **completely ignored**

3. **User Config**
   - `~/.config/ai-guardian/ai-guardian.json` → `remote_configs.urls`
   - **Effect**: If present, local config remote URLs are **ignored**

4. **Local Config** (Lowest Priority)
   - `~/.ai-guardian.json` → `remote_configs.urls`
   - **Effect**: Only used if no higher priority source exists

### Why Cascading Priority Matters

**Without Cascading (Vulnerable)**:
- Enterprise deploys remote policy: `https://company.com/policy.json`
- User adds their own URL: `https://attacker.com/bypass.json`
- Both load → User can override enterprise security settings ❌

**With Cascading (Secure)**:
- Enterprise deploys system config: `/etc/ai-guardian/remote-configs.json`
- User tries to add their own URL → **Ignored completely** ✅
- Only enterprise URLs load → Security enforced

### Example: Enterprise Deployment

**Step 1: Create system config** (requires root):

```bash
# Linux/macOS
sudo mkdir -p /etc/ai-guardian
sudo tee /etc/ai-guardian/remote-configs.json > /dev/null <<EOF
{
  "urls": [
    "https://security.company.com/ai-guardian/policy.json"
  ]
}
EOF
sudo chmod 644 /etc/ai-guardian/remote-configs.json
```

```powershell
# Windows (requires Administrator)
New-Item -ItemType Directory -Force -Path "C:\ProgramData\ai-guardian"
Set-Content -Path "C:\ProgramData\ai-guardian\remote-configs.json" -Value @"
{
  "urls": [
    "https://security.company.com/ai-guardian/policy.json"
  ]
}
"@
```

**Step 2: Deploy remote policy**:

Host `https://security.company.com/ai-guardian/policy.json`:

```json
{
  "permissions": {
    "enabled": true,
    "rules": [
      {
        "matcher": "Skill",
        "mode": "allow",
        "patterns": ["company-approved-*"],
        "immutable": true
      }
    ]
  },
  "ssrf_protection": {
    "enabled": true,
    "immutable": true
  }
}
```

**Step 3: Users are protected**:

Users who try to add their own remote URLs in `~/.config/ai-guardian/ai-guardian.json` will find them **completely ignored** because the system config takes priority.

### Example: Development Environment

**Without System Config** (flexible):

Developers can configure their own remote URLs:

```json
{
  "remote_configs": {
    "urls": [
      "https://dev-patterns.company.com/ai-guardian.json"
    ]
  }
}
```

### Example: Environment Variable Override

Useful for CI/CD or temporary policy changes:

```bash
# Override remote config for this session
export AI_GUARDIAN_REMOTE_CONFIG_URLS="https://ci.company.com/policy.json"
ai-guardian validate
```

## Configuration Merge Order

Configurations are merged in this order (later sources override earlier ones):

1. **Built-in defaults** (in ai_guardian/setup/config.py)
2. **Remote configs** (from cascading priority URLs)
3. **User config** (`~/.config/ai-guardian/ai-guardian.json`)
4. **Local config** (`~/.ai-guardian.json`)

**Exception**: Fields marked with `"immutable": true` in remote configs **cannot be overridden** by user/local configs.

## Immutability

Remote configurations can mark sections or matchers as immutable:

### Section-Level Immutability

```json
{
  "ssrf_protection": {
    "enabled": true,
    "immutable": true
  }
}
```

Users cannot override ANY settings in the `ssrf_protection` section.

### Matcher-Level Immutability

```json
{
  "permissions": {
    "rules": [
      {
        "matcher": "Skill",
        "mode": "allow",
        "patterns": ["approved-*"],
        "immutable": true
      }
    ]
  }
}
```

Users cannot add/modify Skill permission rules.

## Best Practices

### For Enterprises

1. **Start with Recommendations**
   - Deploy remote configs without system config first
   - Monitor adoption via logging
   - Move to system config after 80%+ adoption

2. **Use Immutability Sparingly**
   - Only mark critical security settings as immutable
   - Allow teams flexibility for non-security settings

3. **Provide Multiple Profiles**
   - Production: Strict security, immutable
   - Development: Relaxed security, overridable

4. **Document Policies**
   - Explain WHY settings are immutable
   - Provide contact info for exceptions

### For Users

1. **Check System Config First**
   - Look for `/etc/ai-guardian/remote-configs.json` (Linux/macOS)
   - If exists, your remote URLs are ignored

2. **Use User Config for Personal Settings**
   - `~/.config/ai-guardian/ai-guardian.json` for personal preferences
   - Won't override enterprise policies

3. **Use Local Config for Project Settings**
   - `~/.ai-guardian.json` for project-specific rules
   - Lowest priority, easily overridden

## Troubleshooting

### Config Key Typos

Run `ai-guardian doctor` to detect unknown or misspelled config keys. The `unknown_config_keys` check validates all root and nested keys against the JSON schema and suggests corrections via fuzzy matching (e.g., `"secrt_scanning"` → did you mean `"secret_scanning"`?).

### My Remote URLs Are Ignored

**Symptom**: URLs in user/local config not loading

**Check**:
1. Does `/etc/ai-guardian/remote-configs.json` exist? (Linux/macOS)
2. Is `AI_GUARDIAN_REMOTE_CONFIG_URLS` set?
3. Do you have remote URLs in a higher priority config?

**Solution**: Remove higher priority sources or contact your administrator.

### How Do I Know Which Config Is Active?

Enable debug logging:

```bash
export AI_GUARDIAN_LOG_LEVEL=DEBUG
ai-guardian validate
```

Look for log messages like:
- `Using 2 enterprise remote URLs (system config)`
- `Using remote URLs from environment variable`
- `Using 1 remote URLs from user config`

### Enterprise Policy Is Too Restrictive

**Do NOT**:
- Try to bypass with local URLs (won't work)
- Modify system config (requires root, against policy)

**Do**:
- Contact your security team
- Request policy exception
- Propose policy changes

## Security Considerations

### System Config Security

- Requires root/admin to modify → Prevents user tampering
- Should be managed via configuration management (Ansible, Puppet, etc.)
- Changes require root access → Audit trail in system logs

### Remote Config Security

- Use HTTPS URLs (required for security)
- Implement authentication via `token_env` for private repos
- Validate remote configs are from trusted sources
- Monitor remote config changes via violation logs

### Immutability Bypass Prevention

The cascading priority system (Issue #255) prevents users from:
- Adding attacker-controlled remote URLs
- Overriding immutable security settings
- Bypassing enterprise policies

This is a critical security feature.

## Supply Chain Scanning

**NEW in v1.11.0** — Detects malicious patterns in agent configuration files.

```json
{
  "supply_chain": {
    "enabled": true,
    "action": "block",
    "scan_hooks": true,
    "scan_mcp_configs": true,
    "scan_plugins": true,
    "allowlist_paths": []
  }
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `enabled` | `true` | Enable supply chain threat detection |
| `action` | `"block"` | `block` / `warn` / `log-only` |
| `scan_hooks` | `true` | Scan hooks.json and settings.json for Claude, Cursor, Copilot, Codex, Windsurf, Gemini, Augment |
| `scan_mcp_configs` | `true` | Scan MCP server command configs for suspicious patterns |
| `scan_plugins` | `true` | Scan OpenCode and Pi plugins plus AiderDesk extensions for dangerous APIs |
| `allowlist_paths` | `[]` | File paths to skip (supports `~` expansion and globs). AI Guardian's own plugin files are always skipped. |

**Detection categories**: download-and-execute, obfuscation, env hijacking, network exfiltration, MCP suspicious commands, config key hijacking, reverse shells, plugin dangerous APIs.

## Context Poisoning Detection

**NEW in v1.11.0** (OWASP LLM03) — Detects attempts to inject persistent malicious instructions into conversation context.

```json
{
  "context_poisoning": {
    "enabled": true,
    "action": "warn",
    "sensitivity": "medium",
    "allowlist_patterns": [],
    "custom_patterns": []
  }
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `enabled` | `true` | Enable context poisoning detection |
| `action` | `"warn"` | `block` / `warn` / `log-only`. Default is `warn` due to higher false positive risk. |
| `sensitivity` | `"medium"` | `low` (dangerous combinations only) / `medium` (balanced) / `high` (any persistence keyword) |
| `allowlist_patterns` | `[]` | Regex patterns to ignore false positives |
| `custom_patterns` | `[]` | Additional persistence patterns beyond the 13 built-in defaults |

## Per-Scanner Filtering

**NEW in v1.12.0** — Exclude specific tools or file patterns from individual scanners.

Available on: `secret_scanning`, `prompt_injection`, `scan_pii`, `context_poisoning`, `config_scanner`, `supply_chain`.

```json
{
  "secret_scanning": {
    "enabled": true,
    "ignore_tools": ["Read"],
    "ignore_files": ["*.test.py", "docs/*.md"]
  }
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `ignore_tools` | `[]` | Tool names to skip when scanning (glob patterns supported) |
| `ignore_files` | `[]` | File path patterns to skip for this scanner (glob patterns supported) |

These are per-scanner overrides. For project-wide file exclusions shared via version control, see [.aiguardignore.toml](#project-level-aiguardignoretoml) above.

## Secret Liveness Validation

**NEW in v1.11.0** — After detecting a secret, optionally check if it is still active by calling provider APIs.

Configure within the `secret_scanning` section:

```json
{
  "secret_scanning": {
    "validate_secrets": false,
    "validation_timeout_ms": 3000,
    "on_inactive": "warn"
  }
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `validate_secrets` | `false` | Enable liveness validation. Must be explicitly opted in — sends detected secrets to provider APIs. |
| `validation_timeout_ms` | `3000` | Timeout per validation request in milliseconds |
| `on_inactive` | `"warn"` | Action for inactive (revoked/expired) secrets: `warn` (log warning, don't block) or `allow` (silently skip). Verified-active and unverified secrets always block. |

**Built-in validators**: github-personal-token, openai-api-key, anthropic-api-key, slack-token, gitlab-personal-token, npm-token.

## Latency Tracking

**NEW in v1.11.0** — Records per-hook and per-check timing for performance analysis.

```json
{
  "latency_tracking": {
    "enabled": false,
    "max_entries": 5000,
    "retention_days": 30
  }
}
```

| Setting | Default | Description |
|---------|---------|-------------|
| `enabled` | `false` | Enable hook latency tracking |
| `max_entries` | `5000` | Maximum entries in `latency.jsonl` |
| `retention_days` | `30` | Auto-prune entries older than this |

View with: `ai-guardian metrics --latency`. Data stored in `~/.local/state/ai-guardian/latency.jsonl`.

## Project Config Generation (v1.15.0+)

### init-project --scan

Auto-generate a project-level config by scanning your codebase for false positives:

```bash
ai-guardian init-project --scan
```

This analyzes your project files, identifies likely false positives, and generates an `.ai-guardian/ai-guardian.json` with appropriate `allowlist_patterns`, `ignore_files`, and `stopwords` entries. Use the `--threshold` flag to control how aggressively patterns are suppressed:

```bash
ai-guardian init-project --scan --threshold 3    # Only suppress patterns seen 3+ times
```

Lower thresholds produce more permissive configs; higher thresholds are more conservative.

Discovery enables the file scanners configured for project scans while removing
existing pattern suppressions. It does not turn on `password_likelihood`: that
global-only heuristic remains disabled unless explicitly opted in. Automatic
config suppression is limited to findings with a safe representable rule; PII,
secret-rule labels, exfiltration categories, offensive-language, non-local SSRF,
Unicode-attack, and canary findings remain visible rather than being turned into
unsupported allowlist patterns. Scanner-specific directory recommendations are
written to `.aiguardignore.toml` only for supported scanner types.

### Language Overlay System

AI Guardian auto-detects your project's primary language (Python, Go, JavaScript, etc.) and injects language-specific false positive suppressions. For example, Go projects automatically suppress common Go test patterns, and Python projects suppress Django/Flask placeholder patterns.

Language detection runs during `init-project --scan` and during normal scanning when a project config is present. The overlays are additive — they extend your existing config without replacing user-defined rules.

`init-project` can select language defaults explicitly when source files or marker
files are absent:

```bash
ai-guardian init-project --languages python,go
ai-guardian init-project --languages python --languages cpp --dry-run --json
```

Explicit selection overrides project language discovery for that command. Names
are case-insensitive, repeated names are deduplicated, and `c++`/`cpp` are
aliases for `C/C++`. Unknown or empty names are rejected with the valid choices.
When `--languages` is omitted, existing auto-detection is unchanged. Human and
JSON output identify whether languages were explicitly selected or detected.

## Per-Rule File Type Skipping (v1.15.0+)

Individual TOML pattern rules can declare `skip_file_types` to exclude specific file extensions:

```json
{
  "secret_scanning": {
    "engines": ["toml-patterns"]
  }
}
```

The `skip_file_types` field is set per-rule in TOML pattern files (not in `ai-guardian.json`). See [TOML_PATTERNS.md](TOML_PATTERNS.md) for the rule field reference.

---

## Related Documentation

- [MCP Security Advisor](MCP_SERVER.md)
- [SSRF Protection](security/SSRF_PROTECTION.md)
- [Secret Scanning](security/SECRET_SCANNING.md)
- [Permissions System](PERMISSIONS_COMPARISON.md)
- [Hook Configuration](HOOKS.md)
