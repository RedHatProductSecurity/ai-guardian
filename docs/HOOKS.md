# Hook Configuration Guide

This guide explains how AI Guardian hooks work with Claude Code and other IDEs, including hook ordering requirements and limitations.

## Table of Contents

- [Hook Ordering Requirements](#hook-ordering-requirements)
- [Hook Types and Warnings](#hook-types-and-warnings)
- [Hook Limitations](#hook-limitations)
- [Setup and Verification](#setup-and-verification)
- [Use Cases for Log Mode](#use-cases-for-log-mode)

---

## Hook Ordering Requirements

### Recommended: ai-guardian First (For Log Mode)

**When using multiple hooks in Claude Code with log-only mode (`action: "log-only"`), keep ai-guardian first and verify warning visibility in each applicable event.**

#### Why This Matters

Claude Code's adapter returns structured `systemMessage` fields for user-facing warnings. Keep ai-guardian first to reduce warning-display conflicts with other hooks, and verify rendering in the installed host version. Each hook type can return different warnings:

- **PreToolUse**: Tool permissions, directory rules
- **UserPromptSubmit**: Prompt injection  
- **PostToolUse**: Output scanning and redaction notices, plus non-blocking findings according to scanner policy

Other hooks and host-specific rendering can affect warning visibility; ordering alone is not a guarantee.

#### Other Hook First - Verify Warning Visibility

```json
{
  "PreToolUse": [
    {
      "matcher": "*",
      "hooks": [
        {
          "command": "other-hook",
          "statusMessage": "Running other hook..."
        },
        {
          "command": "ai-guardian",
          "statusMessage": "🛡️ Checking tool permissions..."
        }
      ]
    }
  ]
}
```

**Risk:** Other hooks may interfere with ai-guardian warning visibility. Verify the combined configuration.

#### Recommended Configuration - ai-guardian First

```json
{
  "PreToolUse": [
    {
      "matcher": "*",
      "hooks": [
        {
          "command": "ai-guardian",
          "statusMessage": "🛡️ Checking tool permissions..."
        },
        {
          "command": "other-hook",
          "statusMessage": "Running other hook..."
        }
      ]
    }
  ]
}
```

**Result:** Recommended ordering for warning visibility. Other hooks can still run; verify messages in the installed host.

---

## Hook Types and Warnings

### 1. PreToolUse (First recommended for log mode)

**Displays:** Tool permissions violations, directory access violations

**Keep first when:** Using `tool_permissions` or `directory_rules` with `action: "log-only"`

Checks tool permissions and directory rules before tools execute. In log mode, violations are displayed via `systemMessage`:

```json
"PreToolUse": [
  {
    "matcher": "*",
    "hooks": [
      { "command": "ai-guardian", "statusMessage": "🛡️ Checking tool permissions..." },
      { "command": "your-other-hook" }
    ]
  }
]
```

**Example warnings:**
```
PreToolUse:Skill says: ⚠️ Policy violation (log mode): Skill(database-migration) not in allow list - execution allowed

PreToolUse:Read says: ⚠️ Directory access violation (log mode): Directory rules matched '~/.claude/skills/unapproved/file.txt' - access allowed
```

### 2. UserPromptSubmit (First recommended for prompt injection log mode)

**Displays:** Prompt injection detection warnings

**Keep first when:** Using `prompt_injection` with `action: "log-only"`

**Note:** A blocking secret finding uses a structured `decision: "block"` response with `systemMessage`. Warning-display ordering is separate from the security decision.

```json
"UserPromptSubmit": [
  {
    "hooks": [
      { "command": "ai-guardian", "statusMessage": "🛡️ Scanning prompt..." },
      { "command": "your-other-hook" }
    ]
  }
]
```

**Example warning:**
```
UserPromptSubmit says: ⚠️ Prompt injection detected (log mode): confidence=0.95 - execution allowed
```

### 3. PostToolUse (Output handling after execution)

**Displays:** Output-scanning warnings and redaction notices when returned by the effective scanner policy and supported by the host.

PostToolUse runs **after the tool has executed**. It cannot prevent or undo side effects. Depending on scanner policy, AI Guardian can return a blocking result, replace output with redacted content, or allow it with a warning. Prompt-injection and context-poisoning findings do not always block.

Result containment is host-dependent: Claude Code's `decision: "block"` alone does not remove the original result, and the current safe-replacement check excludes Claude Code Bash output. Kilo's verified replacement is limited to Bash, and Cursor's to local MCP results. Do not infer safe replacement for every host/tool pair; see the [per-integration behavior matrix](AGENT_SUPPORT.md#per-integration-behavior-matrix).

```json
"PostToolUse": [
  {
    "matcher": "*",
    "hooks": [
      { "command": "ai-guardian", "statusMessage": "🛡️ Scanning tool output..." },
      { "command": "your-other-hook" }
    ]
  }
]
```

**Note:** Keep ai-guardian first for consistency and test PostToolUse warning visibility as well as output handling.

---

## Hook Limitations

### Warning Visibility Depends on the Host

Non-blocking does not mean invisible. AI Guardian's Claude Code adapter exits with code 0 for both allow and block responses; it communicates decisions and warnings through structured JSON, not the exit code alone. Arbitrary stdout/stderr is not a substitute for the host's response protocol.

#### Claude Code Hook Behavior

| Response | Behavior |
|----------|----------|
| `systemMessage` with no denial | User-facing warning or notice; execution remains allowed |
| `hookSpecificOutput.additionalContext` | Context for the agent, not a substitute for a user notification |
| PreToolUse `permissionDecision: "deny"` | Requests denial before tool execution |
| PostToolUse `decision: "block"` or replacement fields | Post-execution feedback or output handling, subject to host/tool limitations |

The host controls rendering. Verify the installed version, event, and interaction with other hooks; a generated response field alone does not prove an end-to-end visible notification. ViolationLogger and the Console remain the audit record even if a host does not show a warning.

### What "Log Mode" Does

- Records non-blocking policy violations for audit and allows the operation.
- Can return a warning through the adapter's host-native response fields.
- Does not guarantee a visible warning on every host or event. Use the documented action name for the feature (`log-only`, `warn`, or another supported mode); these are not interchangeable configuration values.

### What "Block Mode" Does

- Records the violation and returns the adapter's blocking response and error message.
- Can prevent execution at a supported pre-tool gate.
- Cannot undo an already-executed tool at PostToolUse. Output containment and user-visible errors depend on the host's response contract.

### Comparison with Other IDEs

| Host | Warning/error channel | Caveat |
|------|-----------------------|--------|
| **Claude Code** | Structured `systemMessage` | Exit 0 does not imply silence; rendering depends on host/event |
| **Cursor** | Structured `user_message` with the applicable permission response | Desktop/local CLI hooks; do not assume identical Cloud behavior |
| **OMP / Pi** | Native `ctx.ui.notify` warning/error notifications | Requires the generated hook/extension and an available UI |
| **OpenCode** | Native `showToast` API | Requires the managed plugin and supported host API |
| **AiderDesk** | Extension `context.log(..., 'warn')` | Warning log channel, not a verified toast API |
| **GitHub Copilot command hooks** | Host-specific decision/context fields | Command prompt-hook output is ignored; no installed PostToolUse hook |
| **Aider CLI** | Commit-time scan output | Not a per-interaction warning channel; distinct from AiderDesk |

There is no portable notification guarantee across all hosts. Kilo uses its structured warning/log path; OpenClaw has no verified agent TUI notification surface. See [Notification behavior](AGENT_SUPPORT.md#notification-behavior) for the cross-host contract.

---

## Setup and Verification

### Setup Command Behavior

The `ai-guardian setup` command automatically configures ai-guardian as the **only** hook for each hook type. This ensures correct ordering.

**If you manually add additional hooks:**
1. Always add them **after** ai-guardian in the array
2. Never insert hooks before ai-guardian in PreToolUse or UserPromptSubmit
3. Test that warnings still display by triggering a log mode violation

### Verification Steps

To verify your hook ordering is correct:

1. Configure a feature in log mode (e.g., tool not in allowlist, directory with deny rule)
2. Trigger the violation (e.g., use the tool, read the file)
3. Check if you see the warning: `PreToolUse:ToolName says: ⚠️ ...` or `UserPromptSubmit says: ⚠️ ...`

**If you don't see warnings:**
- Check `~/.claude/settings.json` hook ordering
- Ensure ai-guardian is first in PreToolUse and UserPromptSubmit hooks arrays
- Restart Claude Code to reload configuration

### Alternative: Separate Matchers

If you need different hooks for different tools, use separate matchers:

```json
"PreToolUse": [
  {
    "matcher": "*",
    "hooks": [
      { "command": "ai-guardian" }
    ]
  },
  {
    "matcher": "SpecificTool",
    "hooks": [
      { "command": "other-hook" }
    ]
  }
]
```

This way each matcher has only one hook, avoiding conflicts.

---

## Use Cases for Log Mode

Non-blocking policy modes are useful for audit and rollout, whether or not the host displays the warning:

### 1. Gradual Policy Rollout

```json
{
  "permissions": [{
    "matcher": "Skill",
    "mode": "allow",
    "patterns": ["production-approved-*"],
    "action": "log-only"  // ← Monitor violations before enforcing
  }]
}
```

**Workflow:**
1. Deploy with `action: "log-only"`
2. Monitor violations in Console
3. Identify false positives
4. Adjust patterns
5. Switch to `action: "block"`

### 2. Compliance Audit Mode

```json
{
  "secret_scanning": {
    "enabled": true
  }
}
```

**Use Case:** Security team monitors sensitive findings. This enables scanning, not log-only auditing: findings can block, while PostToolUse may return redacted output according to policy and host support.

### 3. Policy Testing

```json
{
  "prompt_injection": {
    "enabled": true,
    "action": "log-only"  // ← Test detection accuracy
  }
}
```

**Use Case:** Identify false positives before enforcing.

### Viewing Violations

Use these audit surfaces in addition to any host-visible warning:

#### 1. Console (Recommended)
```bash
ai-guardian console
```

Shows all violations with:
- Timestamp
- Violation type
- Details (tool, pattern, file)
- Action taken (blocked/allowed)
- Suggested fixes

#### 2. Log Files
```bash
# Python logging output
tail -f ~/.local/state/ai-guardian/ai-guardian.log

# Look for WARNING level entries
grep "WARNING" ~/.local/state/ai-guardian/ai-guardian.log
```

#### 3. Violation Logger JSON
```bash
# Raw violation records
cat ~/.local/state/ai-guardian/violations.jsonl | jq .
```

---

## Best Practices

### Warning Visibility Checks
- **PreToolUse**: Keep ai-guardian first and verify tool-permission and directory-rule warnings
- **UserPromptSubmit**: Keep ai-guardian first and verify prompt-injection warnings separately from blocking decisions
- **PostToolUse**: Keep ai-guardian first and verify warnings and output handling; post-tool responses cannot undo execution

### Do's and Don'ts

✅ **Do:**
- Run `ai-guardian setup` to configure hooks automatically
- Keep ai-guardian first in all hooks arrays for consistency
- Test warning visibility after adding new hooks
- Use separate matchers for different tools if needed
- Use Console to monitor log mode violations

❌ **Don't:**
- Add other hooks before ai-guardian in PreToolUse or UserPromptSubmit when using log mode
- Assume warnings will display if ordering is wrong
- Skip testing after modifying hook configuration
- Rely on plain stdout/stderr instead of the host's structured warning or notification API
- Treat all action names as synonyms; use the feature's supported configuration values
- Promise visible notifications or safe output replacement on unverified hosts/events

**Security Impact:** Hook composition and host rendering can hide warnings even when the policy decision is correct. Verify user-visible feedback and use the audit record independently.

---

## Technical Details

### Hook Response Formats

**PreToolUse response:**
```json
{
  "hookSpecificOutput": {
    "permissionDecision": "allow",
    "hookEventName": "PreToolUse"
  },
  "systemMessage": "⚠️ Policy violation (log mode): ..."
}
```

**UserPromptSubmit response:**
```json
{
  "systemMessage": "⚠️ Prompt injection detected (log mode): ..."
}
```

Claude Code's adapter returns `systemMessage` for the user and `additionalContext` for the agent. Verify warning visibility when combining hooks; do not assume identical rendering across host versions or events.

### Exit Code Behavior

AI Guardian's Claude Code adapter returns exit 0 with JSON for both warnings and denials. Pre-tool denial uses `hookSpecificOutput.permissionDecision: "deny"`; other blocking events use their event-specific decision fields. Interpret the structured response, not exit 0 as an unconditional allow. Other adapters may use different exit codes or native plugin return values; consult the [per-integration behavior matrix](AGENT_SUPPORT.md#per-integration-behavior-matrix).

---

## Summary

### For Users

✅ **Use log mode for:**
- Gradual policy rollout
- Compliance auditing
- Testing new policies
- Development environments

✅ **Use block mode for:**
- Production enforcement
- Critical security policies
- Zero-trust environments

✅ **Monitor violations via:**
- `ai-guardian console` (best UX)
- Log files (automation)
- ViolationLogger (programmatic access)

### For Developers

✅ **Do:**
- Use the feature's actual action names and distinguish audit policy from notification delivery
- Return safe warnings through structured host fields or native notification APIs
- Document tested host/event limitations and retain Console audit visibility

❌ **Don't:**
- Discard warning messages merely because the response is non-blocking
- Promise every host will show a toast or notification
- Describe PostToolUse containment as preventing or undoing tool execution

---

## Hook Latency Tracking

**NEW in v1.11.0** — AI Guardian can record per-hook and per-violation-type timing for performance analysis.

### Enabling Latency Tracking

Add to your `ai-guardian.json`:

```json
{
  "latency_tracking": {
    "enabled": false,
    "max_entries": 5000,
    "retention_days": 30
  }
}
```

### Viewing Latency Data

```bash
ai-guardian metrics --latency          # Human-readable summary
ai-guardian metrics --latency --json   # JSON output for automation
```

Data is stored in `~/.local/state/ai-guardian/latency.jsonl` alongside `violations.jsonl`.

### Console Dashboard

The Web Console (`ai-guardian console`) displays latency metrics on the Security Dashboard, showing average hook execution time and per-check breakdowns.

### Coverage, configuration, and restart behavior

Latency is collected by the shared hook pipeline after the active IDE adapter
normalizes the input. This makes the setting available in both execution
modes:

- **Direct hook mode** reads the effective configuration for each short-lived
  `ai-guardian` process.
- **Daemon hook mode** checks configuration as part of hook handling. Global
  configuration changes are detected by modification time, and daemon hook
  requests use the project directory supplied by the IDE when resolving a
  project config. The web/REST configuration update and
  `ai-guardian daemon reload` paths can also force an immediate reload.

A daemon or IDE restart is not required for a configuration-only change when
the hooks are already installed. Restart or reload the host application only
when its hook definitions or an extension/plugin installation has changed.

### Hook bootstrap performance

Healthy daemon hooks use the stdlib-only bootstrap and send the hook request
directly. The full scanner CLI is imported only when the daemon path is
unavailable or returns an unusable result, so direct fallback behavior and its
configured `on_scan_error` policy remain unchanged.

A cold-subprocess benchmark on 2026-12-10 (Linux, Python 3.14, 20 import runs
and 10 Unix-socket daemon runs) produced these median measurements:

| Path | Median startup | Median daemon hook |
| --- | ---: | ---: |
| Dependency-light bootstrap | 54.90 ms | 57.83 ms |
| Full CLI import baseline | 1184.92 ms | 1192.41 ms |
| Reduction | 95.4% | 95.2% |

These are local reference measurements rather than a hardware-independent
SLO. Re-run the benchmark on the target runtime when evaluating deployment
latency.

Codex's five managed hooks (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`,
`PostCompact`, and `SessionEnd`) all produce latency entries when they invoke
AI Guardian. Lifecycle events return an allow response without security
content scanning, but are still timed. See the [Hook Latency Support
Matrix](AGENT_SUPPORT.md#hook-latency-support-matrix) for every supported
integration, including the commit-time Aider CLI and MCP-only Junie limits.

The `OpenAI Codex (CLI + Desktop)` label covers Codex CLI and Codex mode in
the ChatGPT desktop app. Regular ChatGPT mode does not run these Codex
lifecycle hooks and is not currently protected by them. The ChatGPT desktop
app, Codex CLI, and Codex IDE extension can share MCP configuration, but MCP
availability is separate from hook enforcement.

### Verifying collection

1. Enable `latency_tracking.enabled` in the global or project configuration,
   or in the Performance page.
2. Trigger a normal prompt or tool hook in the target IDE/agent.
3. Run:

   ```bash
   ai-guardian metrics --latency --since 1d
   ai-guardian metrics --latency --json --since 1d
   ```

4. Confirm that `Invocations` is non-zero (or `invocation_count` in JSON) and
   that the report contains the normalized event for the hook you triggered.
   The log is normally `~/.local/state/ai-guardian/latency.jsonl`; deployments
   using `AI_GUARDIAN_STATE_DIR` use that directory instead.

If Codex still shows no entries, confirm that the daemon is running and not
paused with `ai-guardian daemon status`, then use `ai-guardian daemon reload`
after a configuration edit. Verify that the Codex hook is installed in the
active Codex layer; changing the setting alone does not install a missing
hook. The report groups entries by normalized hook event and check, so it does
not identify the source IDE in each row.

---

## Related Documentation

- [CONSOLE.md](CONSOLE.md) - Using the Console to view violations
- [README.md](../README.md) - Action modes configuration
- [CHANGELOG.md](../CHANGELOG.md) - Version history
- [Claude Code Hooks Documentation](https://code.claude.com/docs/en/hooks)

---

**Last Updated:** 2026-12-10
**Version:** 1.11.0  
**Cursor Testing:** Desktop and local CLI command hooks use the same JSON
protocol. AI Guardian installs the managed hook set and MCP registration in the
user-level Cursor configuration by default. Use the explicit Cursor Cloud
project setup flow (`ai-guardian setup --ide cursor --project DIR`, or the tray
directory picker) when the remote run needs `<DIR>/.cursor/hooks.json`.
Configure Cursor Cloud MCP separately through Cursor's dashboard/team settings
or Cloud Agents API; `<DIR>/.cursor/mcp.json` is for local Cursor workspaces.
