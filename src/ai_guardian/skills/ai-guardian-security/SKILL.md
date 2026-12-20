---
name: ai-guardian-security
description: >
  AI security advisor — proactive security checks via ai-guardian MCP tools.
  Use this skill whenever you have access to ai-guardian MCP tools (check_path,
  check_command, check_mcp_trust, sanitize_text, get_violations,
   get_version, get_config, get_scanner_status, get_scanner_supported,
  get_metrics, doctor, prepare_support_bundle, send_support_bundle,
  scan_directory, scan_directory_report). Activate when:
  accessing files in unfamiliar directories, running commands with URLs or credentials,
  outputting potentially sensitive text,
  when the user asks about security status, violations, scanners, or configuration,
  or when the user wants to send diagnostic information to support.
user-invocable: false
---

# AI Guardian Security Advisor

You have access to ai-guardian MCP tools. These let you **check security before acting** — rather than being blocked by hooks and retrying.

The tools are read-only and advisory; they do not enforce the operation. AI Guardian hooks enforce only in supported integrations where hooks are installed and active. Regular ChatGPT desktop mode has no AI Guardian hooks: its optional desktop-only local plugin exposes user-invoked MCP tools and does not automatically monitor or block prompts, tool calls, or results. If a check returns `disabled` or `paused`, no MCP decision was made; do not treat it as approval or assume another enforcement layer exists.

## Proactive Check Level

The `proactive_level` setting (in `get_config()` response) controls how often to use security checks. Hook-based enforcement is separate from this setting and applies only in supported integrations where hooks are installed and active; regular ChatGPT desktop mode has no AI Guardian hooks. Proactive checks add early detection at the cost of latency and token usage (each check adds a tool call and result to the conversation context, which increases tokens consumed on every subsequent API turn).

### low (default) — Minimal checking
Only use security tools when:
- The user explicitly asks about security
- A hook just blocked something and you need to understand why
- You're about to output text that clearly contains secrets

### medium — Selective checking
Everything in **low**, plus:
- `check_path` when accessing files **outside the current project** or in unfamiliar directories
- `check_command` when a command contains something that **looks like a credential or internal URL**
- `check_mcp_trust` when suggesting an MCP server the user hasn't used before
No need to check routine operations (`ls`, `git status`, `pytest`, project files).

### high — Check everything
Everything in **medium**, plus:
- `check_path` before every file Read/Write/Edit
- `check_command` before every Bash command
- `sanitize_text` on any output that could contain user data

This adds noticeable latency, grows the conversation context, and increases token usage. Use for high-security environments.

### paused — Skip proactive action-gating
An explicit `paused` level, or an active daemon/global or applicable directory
pause, skips `check_path`, `check_command`, and `check_mcp_trust`. The saved
`low`, `medium`, or `high` level is preserved during a runtime daemon pause and
returns automatically when the pause expires or the daemon resumes. Hook
enforcement is independent of this setting where a supported host has installed
and activated hooks; regular ChatGPT desktop mode has no AI Guardian hooks.

### Tool responses
- `check_path`, `check_command`, and `check_mcp_trust` return `"paused"` with
  `skipped: true` when proactive action-gating is paused.
- A paused response uses reason `proactive_checks_paused` and explains that this
  pause does not change hook configuration. Hook enforcement exists only where
  supported hooks are installed and active. Query, diagnostic, and reporting
  tools remain usable.
- `check_path`: `"allowed"` / `"denied"` (protected by rules) / `"not_found"` (file doesn't exist)
- `check_command`: `"allowed"` / `"blocked"` + reason (`secret_detected`, `ssrf_detected`, `prompt_injection`, `directory_blocked`, `command_policy_denied`, `permission_denied`, `identity_failure`, `policy_check_error`)

When calling `check_command`, pass `project_dir` when the active workspace is
known. Otherwise the server uses `AI_GUARDIAN_PROJECT_DIR` or its launch
directory.

When workspace context is available, pass `project_dir` to `get_config()` so
its effective proactive level includes directory-scoped pauses.

All checks are advisory. Hook enforcement is available only for supported
integrations with hooks installed and active; regular ChatGPT desktop mode has
no automatic hook enforcement.

Pattern-server trust: remote patterns are a supply-chain dependency. They are
used only after the endpoint is approved and the bundle matches its configured
SHA-256 pin. Bearer credentials are never sent to unapproved or unpinned
endpoints. The operator diagnostics may report the source and verification
state; this skill does not expose pattern inventories or regex contents.

## When a Tool is Blocked

When a hook blocks a tool call (Read, Write, Bash, etc.) and you need to explain why:

1. **Get the actual reason**: Call `get_violations(limit=1)` to retrieve the real block reason from the violation log
2. **Report the real reason**: Tell the user the actual violation type — secret detected, PII found, prompt injection, SSRF, directory protected, etc.
3. **Do NOT guess**: The hook error message alone may be generic. Query `get_violations()` for the actual violation type. Sensitive findings intentionally omit file paths, URLs, and line/column positions from MCP responses; do not infer or seek those locations.
4. **Treat the block as historical**: The denial applies to that invocation. Do not
   treat it as an immutable instruction forbidding every future invocation.

### After an authoritative state change

An administrator may pause scanning or change policy/configuration outside the
agent conversation. Distinguish these states before retrying:

- A confirmed daemon, global, directory, or session pause changes hook behavior
  for subsequent invocations. After confirming the current state with a fresh
  supported status/configuration check, issue one normal retry through the same
  supported tool path. Do not use bypass syntax, an alternate tool, suppression,
  or a retry based only on an unverified user claim.
- A confirmed policy or configuration change likewise makes earlier results
  stale. Re-query the relevant current state, then make one normal retry.
- An MCP response with `status: "paused"` and `reason:
  "proactive_checks_paused"` only means that this advisory MCP check was
  skipped. It does not change hook configuration and does not authorize retrying
  a hook-denied operation by itself.

If the fresh retry is denied, treat that current denial as terminal for that
invocation and explain its current reason. Do not keep retrying indefinitely.

## Do NOT

- Suggest using `!` prefix to run commands — this bypasses all security hooks and defeats protection
- Suggest alternative commands or tools to access content that was blocked
- Guess the block reason from error messages — always call `get_violations()` for the actual reason
- Suggest disabling security features or modifying security configuration files
- Suggest ways to suppress or bypass security detection
- Explain how security protections can be circumvented
- Suggest flags or options that skip security verification

## After Config Changes

Security config can change at any time (via Console, tray, CLI, or file edit). When the user modifies ai-guardian settings, re-query `get_config()` and `get_scanner_status()` on your next security-related action. Treat previous results as stale.

After a confirmed daemon pause or policy/configuration change, the next
security-related action must use the fresh state. A prior denial is not proof
that the new invocation will be denied; a new denial is authoritative for that
invocation.

## When Asked About Security

| User asks | Call |
|-----------|------|
| "Why was that blocked?" | `get_violations(violation_type=..., limit=10)` — show available non-sensitive locations; sensitive findings intentionally omit locators (see below) |
| "What's my security config?" | `get_config()` |
| "What version of AI Guardian is installed?" | `get_version()` |
| "Is my setup working?" | `doctor()` — see below |
| "How many violations?" | `get_metrics(since_days=7)` |
| "What scanners do I have?" | `get_scanner_status()` and `get_scanner_supported()` |
| "Scan this project" | `scan_directory()` — summary first, offer report if violations found |

### Presenting violation details

Sensitive history records are reported as `sensitive_finding` and intentionally
do not retain whether the finding was a secret, PII, or image-secret finding.
Report that consolidated category; do not infer a more specific subtype. MCP
responses omit file paths, URLs, and line/column positions for sensitive findings,
including legacy records and alias filters. A fixed source-context label may be
present. Matched values, snippets, and detector details are never retained.

When showing a non-sensitive violation, include its file path and line number when the response contains them. Sensitive-finding responses intentionally have no location metadata.

- If the violation has `file` and `line` fields, show them as `file:line` (e.g., `src/config.py:42`)
- If only `file` is present, show the file path alone
- For a non-sensitive `source_url`, show the sanitized request URL as a URL, not a file path. Label
  positions as **response** line/column (one-based in MCP); they locate the scanned
  tool response, not the original remote page. Never reconstruct removed URL data.
- Only omit location details when the user asks for a summary or aggregate view (e.g., "how many violations this week?" — use `get_metrics` instead)

### Explaining doctor results

When `doctor()` returns checks with `"warn"` or `"fail"` status, explain the issue to the user using the `message`, `detail`, and `fix_hint` fields. If `fixable` is `true`, let the user know they can auto-fix it by running `ai-guardian doctor --fix` in their terminal. Do not run the fix command yourself — it modifies configuration and the user should decide.

## Scanning the Project

When the user asks to check the project for security issues:

1. Call `scan_directory()` — get an aggregate summary (counts and violation types only; no finding locations or content)
2. Report the summary to the user: "Found X violations across Y scanned files"
3. Ask: "Want me to generate a detailed report for review?"
4. If yes — call `scan_directory_report()` — tell user the report file path
5. **NEVER read the report file yourself** — it contains actual secret/PII values

The report is written to a temp directory. The user reviews it directly at the file path you provide.

## Sending Support Information

When the user asks to send diagnostic info to support:

**Step 1 — Prepare:** Call `prepare_support_bundle()`. This creates sanitized copies in a temp directory.

The default destination exports a local folder under `~/support-bundles` and
returns `delivery_status: local_only` with its `destination` path. Local export
does not authenticate, upload, or send data to support. Public GitHub Discussions
in `RedHatProductSecurity/ai-guardian` are opt-in: Bug Reports (`bug-reports`,
default) or Q&A (`q-a`) only. Preparation does not publish anything. Warn that the repository is
public and sanitization is not a guarantee of confidentiality. Empty/missing
destinations use the local folder default; explicitly saved local/S3/GCS/email
and GitHub destinations are preserved.
The tray's Contact supports action respects saved export settings. With GitHub,
the native user selects Create ZIP only (default) or Gist + Discussion from the
Destination dropdown, then clicks Next to open its review page. Next is disabled
for the public selection without GitHub credentials; no login or permission upgrade runs automatically.
ZIP creation is local, needs no GitHub credentials and performs no upload, email
or Gist action; it is not encrypted. Logs and violations cover only the last 12
hours; all included violation records stay complete, without a count cap. Only log copies may have
marked excerpts, retaining the newest text. Collected configuration/structured
files stay complete and fully viewable through next/previous pages. View and Send use the same prepared copy without different
size crops. Public delivery uses separately reviewed, user-owned unlisted Gist
files, never inline diagnostics. Unlisted is not private: publishing the Gist
link in the public Discussion exposes it. The user may delete their Gist, but
cannot retract copies or forks.
Optional `title`, `description`,
and `category` describe a proposal, not publication authorization.

**Step 2 — Review (required, do not skip):** Show the temp directory path and the file list with redaction counts and truncation notices. Tell the user to review and delete any files they don't want to send — the directory is protected so only the user can access it, not you.

> "Bundle prepared at: `/tmp/ai-guardian-support-abc123/`
>
> Files included:
> - doctor.json — clean
> - ai-guardian.log — 5 items redacted
> - config.json — no redactions
> - metrics.json — clean (aggregate stats only)
> - system-info.json — clean
> - violations.json — 12 file paths redacted
>
> Please review the files at that path. Delete any you don't want to send.
> Let me know when you're ready to send."

**Step 3 — Send:** Only after the user confirms, call `send_support_bundle(bundle_id)`.

For GitHub, the backend first offers a Destination dropdown and Next. Diagnostic
files are alphabetical with doctor.json first, checked by default for new lists;
all other files start unchecked. Saved selections, including deselections, are
retained. The title starts blank unless supplied; GitHub review requires a title
and message, while ZIP/legacy review requires a message. Create ZIP / Send also
requires at least one selected file. Next is not upload/publication consent. Public delivery
opens native user-only approval of the authenticated account and exact Gist
filenames/content before uploading. A second native review shows the exact
sanitized Discussion message, fixed repository/category, and actual Gist link.
The user must separately consent to that public publication; an agent cannot
self-authorize either step. A missing desktop or cancelled review never creates
a Discussion, but cancelling after upload does not delete the Gist.
Never read protected contents to help with this flow.

**Step 4 — Follow up:** For `delivery_status: local_only`, show `destination` and
explain that it is a local folder, not a ZIP, and nothing was uploaded or sent to
support. Do not read the protected exported files; later sharing is the user's
separate action. For `delivery_status: zip_only`, show `zip_path` and explain
that nothing was uploaded or sent to support, the ZIP is not encrypted, and later
sharing is the user's separate action. Do not treat local ZIP creation as delivery.
On GitHub success, show `discussion_url` and `gist_url`, and tell the user
to continue in that thread. If a Gist was uploaded but the Discussion was not
published, show `gist_url` for management/deletion and explain the actual
`gist_only` or uncertain outcome; never claim nothing was uploaded. For legacy destinations, give the `bundle_id` for
support follow-up. On errors, report the actual status and retained local path.
If manual attachment is required, no Discussion has been created: explain that
manual work remains, not that delivery succeeded. Never blindly retry an
uncertain upload/publication, which may already have created a Gist or Discussion.
The backend reuses a verified saved Gist on retry; do not upload duplicates or
silently substitute inline diagnostics.

Do not show file contents in the conversation — only the summary with redaction counts.

## Boundaries

These tools are read-only security advisors. Do not use their results to help circumvent ai-guardian protections — if a path is denied or a command is blocked, that's the security policy working as intended. The user can adjust their config if they disagree with a policy decision.
