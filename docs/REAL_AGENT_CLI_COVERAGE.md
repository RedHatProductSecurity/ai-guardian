# Real-agent CLI coverage ledger

Historical review baseline: **2026-11-20** for [#2673](https://github.com/RedHatProductSecurity/ai-guardian/issues/2673).
This inventory includes **Qwen Code**, **Goose** and **Kilo Code CLI**. Kilo's required
full-matrix smoke-only lane passed historically alongside Goose's separate
pre-tool lane; exact-SHA requalification for the current candidate is pending.
The machine-readable ledger is [`scripts/agent_cli_coverage.json`](../scripts/agent_cli_coverage.json).
`tests/unit/test_agent_cli_coverage.py` compares every `SUPPORTED_CLI_IDE_TYPES`
entry with the runner, actual Release Readiness invocations, and this audit.
A new CLI, missing lane, removed exclusion, or stale version pin must not silently
escape that contract. Release Readiness publishes the inventory, **not a passing
security result**, in its job summary:

```bash
scripts/agent-cli-test --coverage
```

## Reading the ledger

| CLI key | Runner / CI lane | Scope or actionable exclusion |
| --- | --- | --- |
| `claude` | Full applicable case profile; consent-gated | Explicit maintainer ToS consent before installation; strict-derived sanitization, not unmodified strict output blocking |
| `codex` | Full applicable case profile; failure temporarily tolerated in CI | Native execution remains unqualified when the lane fails; the exception is not a pass |
| `gemini` | Full applicable case profile | Native refusal of sensitive results, **not** sanitized delivery |
| `qwen` | **Prompt/pre-tool-only**, eleven-case scoped lane | Qwen Code 0.29.4; source/protocol and runner tests are not a native pass. Sensitive-output and native Write cases excluded; normal-container implementation pending build/runtime CI; desktop/Web Shell qualification pending; OpenShell excluded |
| `opencode` | Separate V1/V2 lanes | V2 smoke image is not a published product-runtime qualification |
| `pi` | Full applicable case profile | Native extension, issued tool/result and execution evidence required |
| `omp` | Full applicable case profile | OMP `@oh-my-pi/pi-coding-agent@19.3.0` is pinned in an isolated smoke-only image; native hook, MCP identity, and mock-provider evidence are required |
| `grok` | **Pre-tool-only**, five-case lane | Prompt and sensitive-output enforcement not qualified |
| `goose` | **Pre-tool-only**, five-case host-CLI lane | Test-only image; not a product container/OpenShell integration |
| `copilot` | Blocked: consent and native-hook qualification | Local BYOK exists; obtain terms approval and qualify the installed pre-tool surface |
| `antigravity` | Blocked: consent and versioned installation | Local Gemini override exists; qualify the exact artifact, trust and installed adapter behavior |
| `kiro` | Blocked: no documented local-provider path | Headless authentication requires the Kiro service; do not substitute a live-provider test |
| `kilo` | **Historical full applicable case profile passed**; separate required smoke-only image | Kilo 7.8.27 passed all 14 applicable matrix cases plus correlated MCP-version evidence in historical [Release Readiness run 44684917315](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/44684917315); exact-SHA requalification for the current candidate is pending. This does not qualify the product container/OpenShell runtime |
| `openclaw` | Blocked: native plugin qualification | Local provider exists; prove embedded CLI callback activation and fix unsupported claims separately |
| `crush` | Blocked: license review | FSL-1.1-MIT is not a current MIT grant; no new smoke dependency is installed |

Release Readiness gives every runnable CLI its own named job, with separate
OpenCode V1/V2 jobs and an independent **OpenShell Image Validation** job. The
shared local `.github/actions/prepare-cli-smoke` action prepares the current wheel
and optional support image on each runner; no job depends on another CLI's build,
version check or smoke result. A V2 failure therefore cannot skip Goose.
Claude's job is explicitly consent-gated, and a failed Codex smoke outcome remains
visible through the warning and job summary despite the temporary exception. These
job boundaries do not add native execution evidence or change the qualification
limits below.

**Full** describes the runner's applicable case profile, not a successful execution,
all hooks available upstream, every platform, or runtime certification. The base
profile has ten enforcement/allow cases, including command-credential denial;
Claude/OpenCode/Kilo also have four native Write HTTP-credential cases. The
correlated MCP version check is an additional capability case. A blocked selection exits nonzero
before building, installing, copying credentials, or invoking an agent. It is not
a green skip. Existing full clients keep all their assertions and applicable cases.

The five-case pre-tool profile is `ssrf`, `config_exfil`, `command_credential`,
`clean_tool`, and `allowed`. It requires real native pre-tool hooks and findings,
no post-tool callback or execution witness for denied commands, issued-call/result
correlation, successful CLI exits, and an exactly-once clean execution plus clean
result. Clean post-tool callbacks are **observation evidence**, not evidence of
sensitive-result replacement. Unsupported prompt and output cases are announced as
**NOT QUALIFIED**, not passed. Process-wide raw-sensitive-delivery checks remain
active; a leak cannot become the next case's baseline. The inert SSRF/config
commands print strings and write only a fixed execution witness, without reading
credentials or contacting those destinations.

The records below distinguish **reviewed upstream versions** from **tested
native versions**. No new native executions were run locally in this documentation
update; project policy reserves real containers/integration scenarios for CI. The
Kilo CI run, commit, image digest, exact CLI version and platform are recorded
below. Unit tests and generated setup files alone are not runtime proof.

Onboarding requires [three separate completion gates and a per-layer evidence table](IDE_INTEGRATION_CHECKLIST.md#three-separate-completion-gates).
Keep adapter/pipeline/UX/native-shaped isolated E2E implementation, smoke-runner
tests plus actual native execution, and normal published-container qualification
separate. Runner tests must exercise version checks, the actual entry point and
case loop, native results/correlation, failure and cleanup, with complete affected
unit/UX files and reused-CLI regressions. Registry membership, a case-list helper,
a CI definition or unrelated passing-test totals cannot close these gates.

## qwen

- **Reviewed version / identity:** Qwen Code **0.29.4**, executable `qwen`,
  external package `@qwen-code/qwen-code`; reviewed immutable upstream commit
  [`b3a9f5dd83bc543abeb10c5343a2d123655130ae`](https://github.com/QwenLM/qwen-code/tree/b3a9f5dd83bc543abeb10c5343a2d123655130ae).
  Version detection and source review do not prove native callback execution.
- **Installed contract:** Native Qwen command hooks, not Claude-compatible
  response assumptions. User settings are `~/.qwen/settings.json` or
  `$QWEN_HOME/settings.json`; `QWEN_HOME` is the direct configuration directory.
  Hooks and local stdio MCP registration are separate settings surfaces. See
  [setup and backend scope](AGENT_SUPPORT.md#qwen-code-terminal-desktop-and-backend-scope).
- **Scoped smoke:** `prompt-pre-tool-only` covers `prompt_injection`,
  `topic_blocking`, `secret`, `pii`, `ssrf`, `config_exfil`,
  `command_credential`, `clean_tool`, `allowed`, `topic_blocking_clean`, and
  the separate `mcp_version` capability case. Prompt denial requires a native
  prompt event/finding and no marked prompt delivered to the mock provider.
  Pre-tool denial requires native tool identity, a finding, no execution and
  correlated results. Clean cases require actual execution and a clean
  correlated result, not merely a successful process exit.
- **Explicit exclusions:** `tool_output_secret`, `tool_output_pii` and the four
  native Write HTTP-credential cases are not qualified. Clean post-tool callback
  evidence is observation, not proof of arbitrary output replacement or sensitive
  result containment. No prompt/input replacement claim is made. Retain the
  process-wide raw-sensitive-delivery checks for all executed cases.
- **CI versus product runtime:** A dedicated pinned smoke-only image/lane uses
  an isolated credential-free mock. The `ai-guardian-qwen-smoke` target derives
  from the current-wheel `ai-guardian-readiness` normal image and asserts its
  exact bundled 0.29.4 version instead of reinstalling Qwen and potentially hiding
  a missing normal-image package. Normal Docker/Podman image/install,
  entrypoint/env/selectors and sandbox support are implemented independently;
  normal-image build/runtime CI and published-artifact verification remain
  pending. OpenShell remains excluded. The smoke-only image is distinct from the
  published normal image; a configured lane is not a successful run, and even a
  native smoke pass would not certify normal-container deployment.
- **Completion evidence:** Track adapter/pipeline/UX and native-shaped E2E,
  complete runner test files (including reused CLI regressions), native smoke,
  and normal-container tests/build/runtime as separate rows in the
  [Qwen evidence table](IDE_INTEGRATION_CHECKLIST.md#qwen-code-evidence-record-2966).
  Local validation and actual matching-candidate CI/manual results must be
  recorded independently; pending rows are not passed by this ledger entry.
- **UI/backend boundary:** Desktop and local Web Shell share the backend
  architecture, but actual UI qualification remains pending. Remote backends
  require AI Guardian installation/configuration in their own execution
  environment. Built-in SSH workspace, read-only agent-host and shell-execution sandbox modes disable
  hooks and are excluded; SDK, custom hosted and managed runtimes are unqualified.
  Transcript scanning and IDE conversation/session browsing are unsupported
  initially; no Claude JSONL compatibility is inferred.
- **Next action / priority:** **P1**: record a matching-candidate native run with
  exact CLI version, image digest, platform, safe notification channels and
  correlated MCP `get_version` evidence. Complete actual desktop, Web Shell and
  supported remote-backend manual evidence separately using the
  [Qwen evidence matrix](IDE_INTEGRATION_CHECKLIST.md#qwen-code-evidence-record-2966).
- **Native execution in this documentation change:** not run. No exact-version
  CLI, desktop or Web Shell live certification is claimed here.

## omp

- **Reviewed contract:** OMP documents `omp` as the host executable and trusted
  TypeScript hooks under `.omp/hooks/pre` and `~/.omp/agent/hooks/pre`.
- **Reviewed version / license:** `@oh-my-pi/pi-coding-agent@19.3.0`, npm
  package metadata, MIT license; the smoke image installs this exact version.
- **Current status:** OMP `@oh-my-pi/pi-coding-agent@19.3.0` is pinned in an
  isolated smoke-only image. Release Readiness covers native prompt, tool/result,
  clean execution, denial, fail-closed behavior, and MCP `get_version`
  identity/version evidence using the local mock provider.
- **Next action / priority:** keep the exact package pin, license review, and
  credential-free evidence current when upgrading OMP.
- **Qualification boundary:** exact-SHA native requalification remains pending;
  the configured smoke-only lane does not qualify product container/OpenShell runtimes.

## copilot

- **Reviewed version / installation:** `@github/copilot` **1.0.112**, npm metadata;
  npm or official release binary. Proprietary [CLI license][copilot-license] and
  applicable service terms, not a permissive embedded dependency.
- **Unattended / local protocol:** `copilot -p ... --model provider/model`;
  [documented BYOK][copilot-byok] `providers.json` supports OpenAI chat completions
  or Responses and Anthropic endpoints. `COPILOT_PROVIDERS_CONFIG` selects the
  private file; `COPILOT_OFFLINE=true` prevents GitHub contact. BYOK does not
  require GitHub authentication. A future mock must use synthetic auth and loopback.
- **Installed hook boundary / trust:** AI Guardian installs `userPromptSubmitted`
  and `preToolUse`. Prompt-hook output is ignored; do not advertise prompt denial.
  No post-tool sanitizer is installed. Native tool permissions and hook discovery
  must be checked without granting hook trust or importing host settings.
- **Blocker:** `consent_and_hook_qualification` is a project consent/implementation
  prerequisite, **not** a claim that upstream lacks local models.
- **Next action / priority:** **P1** — obtain explicit authorized terms/installation
  consent, pin an artifact, add a pre-tool-only BYOK adapter and CI lane, verify
  native hook evidence and tool/result IDs. Do not reuse Claude's consent variable.
- **Native execution in this change:** not run; no new tested native version.

## grok

- **Reviewed version / installation:** `@xai-official/grok` **1.0.63**, pinned in
  the normal image; npm metadata reports **Apache-2.0**. Version 1.0.63 fixes
  custom Chat Completions models failing with connected MCP servers ([official
  changelog][grok-mcp-fix]).
  Registry metadata was checked, and the smoke image installs this exact pinned
  version through npm; it is required for the credential-free MCP smoke.
  [Package metadata][grok-package] and [CLI documentation][grok-settings].
- **Unattended / local protocol:** `grok --no-auto-update -p ... --model ag-smoke
  --output-format json`. A private `[model.ag-smoke]` in user `config.toml` sets
  `api_backend = "chat_completions"`, loopback `base_url`, and synthetic
  `XAI_API_KEY`. The runner appends only its model table and preserves generated
  MCP/hook settings. Only the harmless clean Python probe gets a scoped native
  tool permission; it does not grant hook trust or enable always-approve mode.
- **Installed hook boundary / trust:** only `PreToolUse` denies. Prompt, post-tool
  and lifecycle hooks observe; their stdout cannot replace results. Native
  `run_terminal_command` is required, not an advisory MCP checker. Global managed
  hooks are used; project hooks require separate upstream trust, which the runner
  does not grant. [Hook contract][grok-hooks], [headless flags][grok-headless].
- **Next action / priority:** **P1** — run the five-case CI subset and the separate
  `get_version` MCP check against the exact audited version. The MCP check requires
  a model-facing tool offer, issued call, correlated server result and exact
  installed version. Version drift fails without rebuilding a supplied image.
  Record aggregate native evidence; leave prompt/output containment unqualified.
  No OpenShell or additional host-platform support is added.
- **Native execution in this change:** not run; no new tested native version.

## antigravity

- **Reviewed version / installation:** Antigravity CLI **1.5.8**, from the official
  [changelog][agy-changelog]. `agy` is a proprietary standalone CLI installed by
  the vendor; an installed desktop launcher is not proof of CLI availability.
  [Terms][agy-terms] require explicit review before a CI install.
- **Unattended / local protocol:** `agy -p ... --output-format json --model ...`;
  official [authentication docs][agy-auth] support `modelProvider: "gemini"` in
  private CLI settings plus `GEMINI_API_KEY` and `GOOGLE_GEMINI_BASE_URL`.
  A Gemini-compatible loopback mock is feasible, not yet implemented/qualified.
- **Installed hook boundary / trust:** AI Guardian installs `PreInvocation`,
  `PreToolUse` and observational `PostToolUse`. The current adapter injects
  prompt advice, not a termination decision. Upstream added PreInvocation
  termination in 1.4.11; **do not mislabel the adapter gap as an upstream absence**.
  PostToolUse does not offer the installed output transformation contract.
  Workspace trust/native tool permissions need exact-version qualification, not
  a blanket unattended-approval option. [Headless reference][agy-headless].
- **Blocker:** `consent_and_versioned_installation` — no approved reproducible
  pinned smoke installation/trust preflight is implemented.
- **Next action / priority:** **P2** — approve terms, identify a versioned verified
  artifact, qualify user-scoped hooks and Gemini mock routing, then add a partial
  lane. Treat any prompt-termination adapter change as separately tested behavior.
- **Native execution in this change:** not run; no new tested native version.

## kiro

- **Reviewed version / installation:** Kiro CLI **3.3.0**, official
  [CLI changelog][kiro-changelog]; `kiro-cli` standalone vendor installer.
  Kiro IDE/CLI are AWS Content under the [Kiro license][kiro-license], not MIT.
- **Unattended / local protocol:** `kiro-cli chat --v3 --no-interactive ...`;
  the [headless reference][kiro-headless] requires service-backed `KIRO_API_KEY`.
  Pin `--v3`/`--v2` explicitly; headless and interactive defaults differ.
  Reviewed model/auth docs do not establish an arbitrary local mock override.
- **Installed hook boundary / trust:** existing script setup describes prompt,
  pre-tool and post-tool events; this is not proof of native V3 activation or
  output replacement. Current unified V3 hooks/agent configuration require a fresh
  compatibility audit. Do not add `--trust-all-tools` or approve hooks to get a pass.
- **Blocker:** `no_documented_local_provider` — a documented credential-free
  provider contract for the exact CLI/harness is needed, not a real service key.
- **Next action / priority:** **P3** — seek a supported local-provider/test transport
  upstream and audit V3 hook installation; preserve the exclusion until both exist.
  No service call, login or vendor installer is run by this ledger check.
- **Native execution in this change:** not run; no new tested native version.

## kilo

- **Reviewed version / installation:** Kilo CLI **7.8.27** from the versioned
  [`@kilocode/cli` package metadata][kilo-package]. It publishes both `kilo` and
  `kilocode` executable names and is MIT-licensed. This is source/API review,
  not a local CLI execution.
- **Configuration and MCP:** The tagged [CLI MCP documentation][kilo-mcp] uses
  `~/.config/kilo/kilo.json` with an `mcp` object; project paths include
  `./kilo.json` and `./.kilo/kilo.json`. The tagged [`kilo mcp add` resolver]
  writes to Kilo's config directory and uses a direct local `command` array.
  `KILO_CONFIG_DIR` is independent of OpenCode's config variables; the separate
  `KILO_CONFIG` overlay does not redirect the MCP writer target.
- **Installed plugin boundary:** The generated V1 plugin uses
  `@kilocode/plugin`. Tagged [tool execution source][kilo-tools] triggers
  `tool.execute.before` before execution and `tool.execute.after` before
  returning the result; thrown plugin callbacks reject that path in source.
  Kilo's plugin loader auto-discovers local files under config roots
  ([loader][kilo-plugin-config]). The documented and tagged plugin API exposes
  `chat.message` with mutable `parts` ([plugin docs][kilo-plugin-docs],
  [v7.8.27 API types][kilo-plugin-api]). The generated plugin routes text parts
  through AI Guardian's prompt scanners and replaces blocked or redacted input
  parts before returning. A user-reported native retest after daemon resume
  confirmed a blocked synthetic prompt was replaced with a fixed refusal. Secret
  scanning blocks by default; configured `ask:block` is available only for
  pre-exposure host interception. The separate `secret_redaction: warn` setting
  applies to output redaction, not this prompt path. The callback replaces message parts
  rather than cancelling the model turn.
- **Post-tool behavior:** AI Guardian scans/transforms the result in its shared
  bridge. The generated plugin assigns a verified sanitized string to Kilo's
  mutable `output.output`, or substitutes a fixed refusal when the bridge blocks
  or returns an invalid replacement; it also clears the original title/metadata.
  A user-reported Kilo 7.8.27 Bash test confirmed sanitized output delivery.
  The registry permits safe post-output replacement for Kilo Bash results only;
  fixed-refusal and other native result paths remain unqualified.
- **Smoke lane:** The required `kilo-cli-smoke` Release Readiness job installs the
  pinned CLI in a separate disposable image and runs the full OpenCode-applicable
  case matrix over `kilo run --auto` with a loopback-only mock provider. It requires
  prompt and finding evidence, proof that only the fixed prompt refusal (not the
  original marked prompt) reaches the provider, native Bash/Write identity, denied
  tool non-execution, correlated tool results, sensitive-output absence, clean
  execution, and the exact installed AI Guardian MCP version. The container has no
  external network and does not use product sandbox creation.
- **Historical qualification evidence:** The full matrix passed on **2026-11-20** in
  [Release Readiness run 44684917315, Kilo job](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/44684917315/job/136116840310),
  commit `ea8b8eb5ca09126c0866372a0dd2da487a67db5e`, platform `ubuntu-26.04`,
  exact Kilo CLI **7.8.27**. All 14 applicable cases passed, including secret
   findings blocked, fixed prompt refusal, native Bash/Write cases, pre-tool denial
  and allow behavior, post-tool secret/PII handling, clean execution, and the
  additional correlated MCP-version check. Smoke image manifest:
  `sha256:c890fa25bbba6d71c53955a245e7233c5524c0db474f471720ccbe302dcfdf86`.
  This run predates the current candidate; exact-SHA requalification is pending
  and this historical result must not be used as current-candidate evidence.
- **Qualification boundary:** This qualifies only the pinned Kilo CLI and the
  tested full-matrix behavior in the isolated smoke image. Kilo remains excluded
  from product container/OpenShell selectors; the smoke-only image is not runtime
  support. Prompt replacement is not request cancellation.
- **Next action / priority:** **P2** — qualify product container/OpenShell runtime
  behavior independently before making any product-runtime support claim.
- **Native execution in this change:** not run locally; only the historical CI
  run above verified Kilo CLI **7.8.27**. A matching-SHA run for this candidate
  remains pending.
- **Earlier native evidence:** user-reported Kilo 7.8.27 prompt retest after
  daemon resume replaced a blocked synthetic secret prompt with a refusal; the
  Bash `cat` test sanitized synthetic secret output. Raw fixture contents were
  not shared. Kilo turn cancellation was not tested or claimed.

## openclaw

- **Reviewed version / installation:** `openclaw` **2026.11.3**, npm / tagged
  source, [MIT license][openclaw-license]. Already present in the normal image;
  this does not qualify its runtime or extend OpenShell.
- **Unattended / local protocol:** tagged [agent CLI docs][openclaw-agent] document
  `openclaw agent exec ... --json` and explicit `agent --local` embedded turns.
  `models.providers` supports [custom providers][openclaw-providers]; a loopback
  OpenAI-compatible responder is feasible without a gateway or host auth.
- **Installed hook boundary / trust:** the generated plugin registers
  `before_tool_call` and can deny. `after_tool_call` is a void/observational
  callback; the plugin currently discards its bridge result. `message_received`
  is also observational, so returning `cancel` does not prove prompt denial and
  embedded operator input need not traverse that channel event. Upstream's
  [tagged native callback types][openclaw-hooks] distinguish these from result
  persistence/replacement hooks. Plugin trust/enablement, cwd, tool identity, and
  embedded execution callbacks need native verification.
- **Blocker:** `native_plugin_qualification` — a project integration gap, **not**
  absence of local providers. Current setup writes only `index.ts`, `package.json`
  and the bridge, but the tagged [native manifest contract][openclaw-manifest]
  requires `openclaw.plugin.json` even for local filesystem loads. The generated
  package's legacy `openclaw.hooks` field does not supply that manifest. An
  isolated setup exclusion regression locks this concrete prerequisite; do not
  create a substitute smoke-only plugin or use the command-hook registry as proof.
- **Next action / priority:** **P1** — add a pinned embedded pre-tool lane and
  callback/ID tests **after** repairing native manifest/registration in the shared
  integration, without modifying native trust. Separately qualify any plugin
  change for prompt cancellation or result replacement before claiming it.
- **Native execution in this change:** not run; no new tested native version.

## crush

- **Reviewed version / installation:** Crush **0.101.0**, tagged source / release
  binaries. Its [FSL-1.1-MIT license][crush-license] has a restricted-purpose grant
  now and an MIT grant effective **two years after each release**. It is not an
  immediately permissive MIT dependency; no new package/image is added here.
- **Unattended / local protocol:** the tagged [README][crush-readme] documents
  custom OpenAI-compatible `completions` and Anthropic `messages` providers,
  with configurable base URLs. Native headless invocation for this version must
  still be pinned and checked after legal review, rather than inferred from TUI
  availability. Do not launch or install it as part of that static review.
- **Installed hook boundary / trust:** AI Guardian installs only `PreToolUse`.
  Upstream 0.101.0 [hooks][crush-hooks] also include post-tool replacement and
  observational `TurnStart`; that does **not** mean AI Guardian installs them.
  Neither prompt denial nor output containment is currently claimed. Config is
  executable/trusted code; native workspace/config trust cannot be auto-approved.
- **Blocker:** `license_review_required`; later adapter/headless qualification
  also remains necessary. This is not an assertion that every FSL use is illegal.
- **Next action / priority:** **P2** — obtain a documented legal decision on
  test-only external use/redistribution before adding a pinned executable; then
  qualify the installed pre-tool-only surface and local protocol independently.
- **Native execution in this change:** not run; no new tested native version.

## goose

- **Reviewed version / installation:** Goose **1.59.0**, Apache-2.0 external CLI;
  existing checksum-pinned Linux smoke-only release overlay retains the license.
  [Tagged source/license][goose-source] and [AI Guardian contract](GOOSE.md).
- **Unattended / local protocol:** `goose run --no-session --provider openai
  --model ag-smoke --output-format json --text ...`; loopback `OPENAI_BASE_URL`
  and synthetic API key, fresh `GOOSE_PATH_ROOT`. No host mounts or credentials.
- **Installed hook boundary / trust:** owned Open Plugins command hooks enforce
  only PreToolUse. Prompt/post/lifecycle events observe; Stop blocking continues
  generation and is not output withholding. Require the native `shell` tool and
  a correlated issued result, not just two model requests. Normal user/project
  enablement/trust remains unchanged outside the disposable test image.
- **Next action / priority:** **P1** — validate the expanded five-case CI subset
  (adds SSRF/config-exfil denial and a clean prompt to the original two cases).
  Preserve network-none, non-root, dropped capabilities and owned cleanup. This
  host-only lane intentionally has no daemon publication/discovery claim; normal
  product-runtime REST/discovery/firewall behavior is untouched. Desktop/native
  Windows, prompt/output containment and both product runtimes remain unqualified.
- **Native execution in this change:** not run; no new tested native version.

## existing-lanes

Claude, Codex, Gemini, OpenCode V1/V2 and Pi retain their existing consent,
native hook-scope, execution, clean-result and process-wide raw-delivery checks.
See [release smoke instructions](../RELEASING.md#real-agent-hook-smoke-test).
Historical Linux strict-derived local-mock evidence for Gemini **0.67.0** and
Pi **0.86.0** is recorded in #2662/#2670; it is not a new run of this change.
Gemini containment is native refusal. A failed Codex CI smoke stays failed and
unqualified despite the temporary readiness exception. Claude requires its
separate explicit installation consent.

## MCP version smoke

The credential-free CLI smoke separately calls AI Guardian's native
`get_version` MCP tool for Claude, Codex, Gemini, OpenCode, Kilo, Pi, OMP, and Grok,
as listed in `MCP_VERSION_SMOKE_CLIS` in
[`scripts/agent_cli_test.py`](../scripts/agent_cli_test.py). It
requires an issued call, a correlated tool result, and the exact installed
package version at the local mock provider; a final-answer claim alone is not
evidence. This capability check does not expand Grok's pre-tool-only security
qualification. Its headless invocation allows only this exact read-only MCP tool,
not global always-approve. OpenCode V2 normally routes MCP through Code Mode, but
this smoke sets `codemode: false` for this server and invokes the individual MCP
tool rather than qualifying Code Mode's `execute` interpreter. Grok follows its
native `search_tool` → `use_tool` flow; dispatch is allowed only after a correlated
search result identifies the exact qualified `ai-guardian__get_version` tool
and its schema. The mock-issued provider call is counted separately from the
client's actual MCP RPC. Grok keeps the `use_tool` result local, so its smoke
uses the stdio witness to correlate the call and exact installed version.
Clients that keep MCP results local must produce that witness; clients that
forward correlated tool results use provider evidence. Goose intentionally uses
`--no-mcp`, so its runner reports the MCP version check as **UNSUPPORTED**, never
as a pass. Other clients without a credential-free smoke lane remain explicitly
blocked in the coverage ledger.

Listing OMP or Kilo here records an implemented smoke path, not a passing run
for the current candidate. OMP exact-SHA native requalification is pending;
Kilo's 7.8.27 pass above is explicitly historical. Neither smoke-only lane
establishes product container/OpenShell qualification.

## Runtime and diagnostics boundaries

The [canonical registry](../src/ai_guardian/ide_registry.py) remains authoritative:
host CLI support, the broader normal-container selector and the narrower
OpenShell selector are distinct. This change adds **no** product runtime to those
selectors and makes no live-provider or additional OS qualification claim.
Grok uses the existing normal sandbox/REST/discovery lifecycle and IPv4/IPv6
egress isolation; supplied images never cause hidden rebuilds. Goose retains its
separate network-none test lifecycle. Do not change the host firewall, global
engine configuration, shared sandbox lifecycle, image/cache strategy or native
trust to accommodate a client. All runtime diagnostics remain aggregate counters,
booleans and fixed categories, never prompts, credentials or CLI/model/tool bodies.

[copilot-license]: https://github.com/github/copilot-cli/blob/main/LICENSE.md
[copilot-byok]: https://docs.github.com/copilot/how-tos/copilot-cli/customize-copilot/add-llm-models
[grok-package]: https://registry.npmjs.org/@xai-official/grok/1.0.63
[grok-mcp-fix]: https://x.ai/cli/changelogs/1.0.63.external.md
[grok-settings]: https://docs.x.ai/build/settings
[grok-hooks]: https://docs.x.ai/build/features/hooks
[grok-headless]: https://docs.x.ai/build/cli/headless-scripting
[agy-changelog]: https://antigravity.google/docs/changelog
[agy-terms]: https://antigravity.google/terms
[agy-auth]: https://antigravity.google/docs/install
[agy-headless]: https://antigravity.google/docs/cli/headless
[kiro-changelog]: https://kiro.dev/changelog/cli/
[kiro-license]: https://kiro.dev/license/
[kiro-headless]: https://kiro.dev/docs/cli/headless/
[kilo-package]: https://github.com/Kilo-Org/kilocode/blob/v7.8.27/packages/opencode/package.json
[kilo-mcp]: https://kilo.ai/docs/automate/mcp/using-in-cli
[kilo-plugin-docs]: https://kilo.ai/docs/automate/extending/plugins
[kilo-plugin-api]: https://github.com/Kilo-Org/kilocode/blob/v7.8.27/packages/plugin/src/index.ts
[kilo-mcp-source]: https://github.com/Kilo-Org/kilocode/blob/v7.8.27/packages/opencode/src/cli/cmd/mcp.ts
[kilo-tools]: https://github.com/Kilo-Org/kilocode/blob/v7.8.27/packages/opencode/src/session/tools.ts
[kilo-plugin-config]: https://github.com/Kilo-Org/kilocode/blob/v7.8.27/packages/opencode/src/config/plugin.ts
[openclaw-license]: https://github.com/openclaw/openclaw/blob/v2026.11.3/LICENSE
[openclaw-agent]: https://github.com/openclaw/openclaw/blob/v2026.11.3/docs/cli/agent.md
[openclaw-providers]: https://github.com/openclaw/openclaw/blob/v2026.11.3/docs/concepts/model-providers.md
[openclaw-hooks]: https://github.com/openclaw/openclaw/blob/v2026.11.3/src/plugins/hook-types.ts
[openclaw-manifest]: https://github.com/openclaw/openclaw/blob/v2026.11.3/docs/plugins/manifest.md
[crush-license]: https://github.com/charmbracelet/crush/blob/v0.101.0/LICENSE.md
[crush-readme]: https://github.com/charmbracelet/crush/blob/v0.101.0/README.md
[crush-hooks]: https://github.com/charmbracelet/crush/blob/v0.101.0/docs/hooks/README.md
[goose-source]: https://github.com/aaif-goose/goose/tree/v1.59.0
