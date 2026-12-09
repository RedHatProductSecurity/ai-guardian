# IDE/Agent Integration Checklist

Use this checklist when adding a new AI coding agent or changing an existing
IDE/agent integration. It is the implementation and verification companion to
the [Agent Support](AGENT_SUPPORT.md) capability reference.

The checklist applies to hook adapters, plugin or extension integrations,
MCP-only integrations, transcript readers, and the dummy-agent test harness.
Mark an item complete only when it is applicable and verified; record the
reason for items that do not apply in the issue or pull request.

The canonical production registry is
[`SUPPORTED_IDE_REGISTRY`](../src/ai_guardian/ide_registry.py). Its current
keys are `claude`, `cursor`, `copilot`, `grok`, `codex`, `chatgpt`, `windsurf`, `gemini`,
`qwen`, `antigravity`, `cline`, `zoocode`, `kiro`, `aiderdesk`, `openclaw`, `opencode`,
`kilo`, `pi`, `omp`, `augment`, `crush`, `junie`, and `goose`. Add a new IDE there
first. The parity contract in
[`tests/unit/test_ide_registry.py`](../tests/unit/test_ide_registry.py) then
requires setup, adapter aliases, MCP/rules capability, transcript/session
registries, installer text, support documentation, and the release-readiness
matrices to stay synchronized. The separate [per-integration behavior
matrix](AGENT_SUPPORT.md#per-integration-behavior-matrix) records whether each
prompt/pre-tool/post-tool stage blocks, observes, transforms, is conditional,
or is unverified; the registry parity test requires one row for every key.
Keep the [README summary](https://github.com/RedHatProductSecurity/ai-guardian/blob/main/README.md#per-integration-behavior-and-limitations)
aligned with that detailed matrix, including materially different host surfaces.

## Support model

Classify the integration before making changes. An agent can have more than
one integration mode.

| Mode | Typical surfaces | Result to document |
|------|------------------|--------------------|
| Hook adapter | `hook_adapters/`, `setup/hooks.py` | Which lifecycle events are normalized and enforced |
| Plugin or extension | Agent plugin/extension source and registration | Installation, update, and removal behavior |
| MCP-only | `setup/mcp.py`, MCP server | Advisory capabilities and the absence of hook enforcement |
| Transcript reader | `scanners/transcript/` | Format, path discovery, and incremental scanning support |
| Pre-commit guard | `setup/hooks.py`, `examples/aider/` | Commit-time coverage and its relationship to real-time agent protection |
| Test harness | `dummy_agent.py`, scenario files | Scenarios that provide repeatable hook regression coverage |

For products with multiple host modes, document the boundary for each mode.
For OpenAI Codex, lifecycle hooks cover Codex CLI and Codex mode in the
ChatGPT desktop app. Regular ChatGPT mode is not currently protected by those
Codex hooks. Shared MCP configuration must be documented independently; MCP
availability does not imply hook enforcement.

Regular ChatGPT desktop mode has a distinct optional desktop-only local plugin
under the personal marketplace. Use the official root `plugin.json` and
`mcp.json` format; preserve unrelated marketplace entries and back up files
before changing them. Local source health is not proof that the user installed
or loaded the plugin in ChatGPT, and its user-invoked MCP tools are advisory,
not automatic prompt/tool/result enforcement. `--no-mcp` removes AI Guardian's
source and marketplace entry, not a host-cached plugin copy.

## New-agent issue checklist

Use this shorter checklist in the tracking issue before adding a new agent. The
sections below link the issue to the detailed implementation and runtime gates;
an agent must not be added to a selector or support table before its applicable
evidence exists.

- [ ] Define the stable agent key, display name, executable, aliases, and the
  distinction between the agent, its model provider, and any profile selector.
- [ ] Record the upstream specifications, supported versions, platforms,
  license, service terms, telemetry, and redistribution/consent requirements.
- [ ] Classify the integration as hooks, plugin/extension, MCP-only, transcript,
  pre-commit, CLI/runtime, or a combination of these modes.
- [ ] Add the canonical registry row and document lifecycle events, matchers,
  input/output contracts, exit codes, timeouts, and fail-open/fail-closed rules.
- [ ] Implement adapter detection, normalization, tool mappings, response
  formatting, precedence, and malformed-input handling.
- [ ] Add setup, verification, reconciliation, auto-detection, installer,
  MCP, rules, transcript, console, tray, doctor, and REST surfaces that apply.
- [ ] Record user, project, cloud/team, and remote scope boundaries; preserve
  unrelated settings and keep setup idempotent.
- [ ] For ChatGPT desktop regular mode, test local plugin package and marketplace
  setup, backup/preservation, verification, dry-run, and `--no-mcp` removal;
  report host installation/load as unverified and do not imply Codex hook
  coverage or automatic enforcement.
- [ ] Decide support separately for Docker/Podman and OpenShell. Add an agent
  to a runtime selector only when the image contains or explicitly installs it.
- [ ] Add image/version checks, runtime home/config paths, workdir behavior,
  package dependencies, startup modes, signals, exit handling, and lifecycle
  commands for every supported runtime.
- [ ] Define authentication modes, credential discovery, provider/profile
  mapping, refresh behavior, gateway prerequisites, and explicit-provider
  behavior without exposing secrets in argv, images, logs, labels, or policies.
- [ ] Compose and validate the least-privilege filesystem and network policy;
  test model requests, authentication refresh, package/catalog access, and
  explicit denials separately.
- [ ] Add focused unit tests for parsing, command construction, environment
  propagation, auth redaction, provider selection, policy composition, setup,
  and configuration reconciliation.
- [ ] Add adapter, hook/UX, MCP, transcript, installer, platform, and isolated
  E2E coverage, or record a tested exclusion for each non-applicable surface.
- [ ] Complete the [three separate completion gates](#three-separate-completion-gates)
  and attach the per-layer evidence table. Registry parity, test counts and a
  workflow definition cannot complete the hook, smoke and container gates together.
- [ ] Build and smoke-test every claimed image/runtime with disposable HOME,
  configuration, repository, provider, and sandbox state.
- [ ] Verify at least one authenticated request, one security denial, one tool
  operation, one repository operation, and one lifecycle operation.
- [ ] Update support matrices, runtime selectors, policies, image docs,
  troubleshooting, README links, changelog, version monitoring, and release
  readiness workflows.
- [ ] Attach reproducible commands, versions, image digest, gateway version,
  host platform, known limitations, and the related test/CI evidence to the
  issue before marking the agent supported.

### CLI/runtime onboarding

The normal container and OpenShell are separate distribution targets. Adding
an integration to the canonical AI Guardian registry does not automatically
add it to either runtime. For CLI, image, provider, policy, authentication,
or runtime lifecycle work, complete the
[CLI/Runtime Integration Checklist](CLI_RUNTIME_CHECKLIST.md). It records
support separately for Docker/Podman and OpenShell, including explicit
unsupported or runtime-only decisions. Keep the host hook, plugin, MCP,
transcript, and IDE setup coverage in this checklist.

### CLI self-protection and configuration onboarding

For every CLI-capable integration, treat configuration mutation protection and
CLI execution protection as separate gates. These checks apply to host CLIs
even when the integration also has GUI, plugin, or MCP surfaces.

- [ ] Record canonical executable names, aliases, path-qualified forms,
  package launchers, and supported shell wrappers in the integration registry;
  identify the active adapter/session identity used to select the protected
  host CLI.
- [ ] Inventory user/global and project/workspace CLI configuration, hooks, MCP
  registrations, plugins/extensions, bridges, and generated artifacts. Verify
  `agent_config_protection.enabled` defaults to `true` when missing or
  malformed, is global-only, and cannot be weakened by project config,
  overlays, hook payloads, or ordinary permission rules.
- [ ] Verify agent-originated mutations of those artifacts are denied before
  the file or process mutation, including normalized file tools and shell
  redirection/edit/delete/move forms, when ordinary permissions are disabled.
- [ ] Verify an explicit global disable of configuration protection does not
  disable immutable AI Guardian configuration, hook, cache, MCP identity, or
  CLI protections.
- [ ] Verify `self_protection.block_host_agent_cli` defaults to `true` and
  denies direct, path-qualified, package-launcher, and supported shell-wrapper
  invocations of the active host CLI before a child process starts. Include
  OpenCode as an explicit regression case.
- [ ] Verify documentation text, filenames, repository paths, unrelated CLI
  names, and human terminal invocations remain allowed. Parent host startup,
  plugin/bridge startup, trusted hook/daemon operations, and verified AI
  Guardian MCP operations must remain functional.
- [ ] Verify the existing agent-originated `ai-guardian` CLI guard remains
  active and independent of ordinary permissions. Test its global-only
  `developer_session.enabled` opt-in, fail-closed missing/invalid behavior,
  and daemon/session restart requirement without allowing project or payload
  values to enable it.
- [ ] Add unit, UX contract, and isolated integration evidence for default,
  disabled, invalid, permissions-disabled, adapter-specific, wrapper-form,
  scope/lock, and false-positive cases. Record any unsupported executable or
  launcher with a tested exclusion.

## 1. Scope and capability record

- [ ] Choose a stable CLI key and display name. Keep aliases consistent with
  the agent's documented name.
- [ ] Record the supported agent versions, operating systems, and installation
  scope. AI Guardian installs hooks and MCP at the local user/desktop level by
  default. Project-level files are read-only discovery/health inputs unless an
  explicit, user-selected project setup flow is part of the supported design.
- [ ] If the agent has local and remote/cloud execution modes, document each
  configuration layer separately. Never imply that a local user config protects
  a remote run; provide an explicit project/team/enterprise target when the
  upstream contract requires one.
- [ ] Review the agent's hook, plugin, extension, MCP, and transcript
  contracts as applicable. Record upstream links and the applicable license
  decision before distributing integration code.
- [ ] Inventory the agent's lifecycle events and map them to the canonical
  events used by AI Guardian: `SessionStart`, `UserPromptSubmit`,
  `PreToolUse`, `PostToolUse`, `PostCompact`, and `SessionEnd`.
- [ ] Record event-specific matchers, timeouts, input channels, output
  channels, exit-code behavior, and whether the agent accepts modified output.
- [ ] Record the response contract for allow, block, warning, and redaction
  paths, including which messages reach the user and the agent.
- [ ] Define the notification contract for every installed event: blocked errors
  must be visible through the host's native TUI/user channel, and non-blocking
  warnings must be visible without changing the allow decision. For plugin or
  extension hosts, use the documented native toast/notification API. For
  stdin/stdout hook hosts, use the documented user/error fields or stderr and
  verify that the target CLI actually renders them. Never assume a shared JSON
  field creates a TUI notification. If the host has no verified notification
  surface, record that limitation explicitly rather than silently dropping the
  message.
- [ ] For `UserPromptSubmit`, `PreToolUse`, and `PostToolUse`, distinguish host
  enforcement from event presence: record gate, observation, advice, rewrite,
  replacement/withholding, unsupported, and unverified behavior separately.
- [ ] Record each relevant host variant (for example local vs cloud, CLI vs
  IDE, or plugin generation), the hook protocol/timing, timeout and process
  failure defaults, required trust/configuration, upstream references, and any
  limits on output replacement or post-action side effects.
- [ ] Add a row for the canonical registry key to the per-integration behavior
  matrix in `docs/AGENT_SUPPORT.md`; add/extend its registry-to-matrix contract
  in `tests/unit/test_ide_registry.py`. Add the corresponding user-facing README
  summary row(s), separating materially different local/cloud, CLI/IDE, and
  plugin-generation surfaces or explicitly qualifying them.
- [ ] Identify configuration files, environment-variable overrides, project
  files, and whether the integration must preserve unrelated user settings.
- [ ] Identify transcript format and path behavior, including whether the
  agent supplies a path in hook data or requires default-path discovery.
- [ ] Record known limitations, unsupported events, platform differences, and
  a confidence level. Do not label an integration complete without evidence.

## Agent Contract

This is the shared behavior contract for every supported agent CLI, regardless
of whether it uses command hooks, a plugin, or an extension:

- Clean operations remain unmodified and produce no security notification.
- Blocked errors are visible through the host's documented user/TUI channel and
  prevent the protected operation.
- Non-blocking warnings are visible through that same documented channel while
  preserving the allow decision.
- Agent-facing context and user-facing notifications are tested separately;
  neither may contain matched secrets, PII, or other sensitive payloads.
- If the host has no verified notification surface, the limitation, fallback
  channel, and tested exclusion are recorded in `docs/AGENT_SUPPORT.md`.
- Native CLI qualification additionally requires an exact host version pin, an
  isolated credential-free launch, native clean/deny/fail-closed evidence, and
  an MCP `get_version` offer, call, correlated result, and exact installed
  AI Guardian version match. Generated hook tests alone are not qualification.

## 2. Runtime and setup implementation

### Hook adapter and registry

- [ ] Add or update the adapter in
  `src/ai_guardian/hook_adapters/<agent>.py`.
- [ ] Implement detection, input normalization, and response formatting for
  every supported event. Use the shared `NormalizedHookInput` contract.
- [ ] Add tool-name mappings when the agent uses names that differ from the
  canonical names consumed by the scanning pipeline.
- [ ] Add default transcript-path discovery when the agent does not provide a
  path in hook data.
- [ ] Register the adapter in
  `src/ai_guardian/hook_adapters/__init__.py`: imports, detection order,
  environment aliases, and public exports as applicable.
- [ ] Check detection precedence against every existing adapter so a new
  format cannot be claimed by the wrong adapter or by the fallback adapter.
- [ ] Update the legacy `IDEType` mapping when the adapter is used by a
  compatibility path.

### Setup, reconciliation, and optional surfaces

- [ ] Add or update the entry in `IDESetup.IDE_CONFIGS` in
  `src/ai_guardian/setup/hooks.py`, including display name, config path,
  environment override, hook schema, and script/plugin/extension flags.
- [ ] Define the required managed-hook manifest once in
  `MANAGED_HOOK_EVENTS_BY_IDE` and verify that setup, verification,
  reconciliation, doctor, tray health, and integration tests all consume it.
  Keep upstream events that an adapter can recognize but AI Guardian does not
  install separate from this manifest; they must not be reported as missing.
- [ ] Confirm `--ide <key>`, auto-detection, dry-run, forced update, and hook
  verification behavior for the integration.
- [ ] Preserve unrelated configuration and existing user-owned hooks during
  installation and reconciliation.
- [ ] Keep `scripts/ai_guardian_recovery.py`'s standalone inventory aligned with
  setup: selected user/project scopes, relocated homes, current/owned legacy
  registrations and generated artifacts. Never depend on importing the package.
- [ ] Verify independent POSIX and native Windows recovery after package-first
  removal: preview, unique backups with documented access controls, third-party preservation,
  safe malformed/unwritable handling, partial-failure exit status and idempotency.
- [ ] Update [the missing-runtime lifecycle matrix](UNINSTALL.md#missing-runtime-lifecycle-matrix)
  separately from application startup-failure tests. Record live host version,
  event/platform evidence or explicitly mark it unverified; do not weaken strict
  denials, automatically remove protections, or expose cleanup as an agent tool.
- [ ] Add the MCP client registration in `src/ai_guardian/setup/mcp.py` when
  the agent supports the MCP advisor.
- [ ] For every local/remote or desktop/cloud variant, verify the MCP
  registration source independently from hooks. Test that user-level files do
  not get reported as protecting a remote run, and that project files are only
  used when the upstream agent explicitly supports them; otherwise document
  the required dashboard/team/API registration.
- [ ] Add guidelines or rules setup in `src/ai_guardian/setup/rules.py` when
  the agent has a supported context-file mechanism.
- [ ] Add plugin or extension installation, update, and removal handling when
  the integration is not command-hook based.
- [ ] Add or update pre-commit setup, templates, and documentation when the
  integration relies on commit-time scanning rather than agent hooks.
- [ ] Add transcript registration in
  `src/ai_guardian/scanners/transcript/__init__.py` and the appropriate
  transcript module when transcript scanning is supported.
- [ ] Update auto-detection in `src/ai_guardian/daemon/auto_setup.py` and the
  installer scripts when fresh installation should discover the agent.
- [ ] Update console, tray, or status surfaces only when the integration adds
  a user-visible status or setup flow.
- [ ] Trace every setup and health entry point, not only the setup function:
  tray **Check hooks/MCP installation...**, tray **Manual setup (specific
  IDE** (including any explicit remote/project variant), `ai-guardian doctor`,
  `ai-guardian ide-setup`, and any REST/daemon setup-state view. They must use
  the same verification result, preserve the user installation scope by
  default, inspect effective user/project scope without silently modifying
  project files, and report incomplete hook or MCP state consistently.
- [ ] For proactive tray setup prompts, verify that Tkinter/Linux and the
  macOS native fallback expose the same per-integration install/never choices,
  a `Submit` action (without a redundant global Never button), visible snooze
  selection, and dismissal semantics. Verify that the native macOS path
  foregrounds one dialog and has no legacy multi-dialog fallback cascade.
  Ensure a startup check and a manual check cannot show competing snapshots or
  duplicate prompts; verify that an expired snooze and a newly detected
  integration both re-enter the automatic prompt flow.

## 3. Tests and validation

Run directly related unit tests locally. The full suite, integration tests,
and dummy-agent scenarios are exercised by CI according to `AGENTS.md`.

### Required onboarding test gate

Every new IDE must have an explicit test or a documented, tested exclusion for
each applicable row below. A shared parametrized test is sufficient when the
behavior is truly identical, but the test output and evidence must identify the
new IDE. “The adapter is similar to another IDE” is not an exclusion. Keep
fixtures synthetic and isolated from the user's configuration.

For a canonical host CLI, also synchronize the [real-agent CLI coverage
ledger](REAL_AGENT_CLI_COVERAGE.md), its runner and Release Readiness steps. Retain
an exact-version audit and actionable exclusion when native execution is blocked;
generated bridge/unit evidence is not a real-agent pass. Pre-tool-only and
observation-only scopes must remain explicit.

### Three separate completion gates

These gates are mandatory for CLI-capable onboarding. Complete each separately;
for an intentionally unsupported runtime, record and test its exclusion rather
than omitting the gate. Adding an agent to a registry or a shared test parameter
list is not completion evidence.

1. **Adapter, pipeline, UX and isolated E2E implementation.** Add focused
   adapter/response and pipeline failure tests plus a complete affected UX
   contract. Implement native-shaped isolated E2E fixtures, not another host's
   payload with a renamed IDE: invoke every installed event with a valid native
   payload and assert its event-specific response. Keep malformed/wrong-type and
   unknown-event cases separate, so rejection of an invalid fixture cannot be
   mistaken for a security denial. Cover explicit project scope and user scope,
   allow/block/warning behavior, missing executable/module, timeout and invalid
   responses where applicable. Isolate HOME, agent config-home overrides, system
   config overrides, project files and AI Guardian config; fixtures must not read
   real user settings. Run directly related complete unit/UX files locally and
   leave actual E2E execution to CI under `AGENTS.md`.
2. **Smoke runner implementation and validation.** Test the real runner entry
   point, exact-version preflight, native argv/config/environment, actual case
   loop and scope/exclusions, not only a case-list helper or coverage ledger.
   Test native tool offers, issued-call/result correlation, execution and
   non-execution witnesses, clean continuation/exit, MCP identity/version,
   missing evidence, failures and cleanup on every exit path. Run the entire
   affected runner, tool-result, MCP-proxy, coverage and smoke UX test files,
   including regressions for every reused CLI path. Keep consent, credentials
   and raw-sensitive-delivery protections intact. A runner or dedicated CI job
   definition is implementation evidence, not proof that native smoke passed.
3. **Normal published-container implementation and qualification.** Decide
   Docker/Podman support independently of the host integration and smoke image.
   For a supported normal image, implement and test the package install/pin and
   version check, non-root config ownership, effective home, hooks and independent
   MCP setup, provider/auth environment, selectors, startup and lifecycle paths.
   Record actual normal-image build/version/runtime results separately from
   shell/command unit tests and smoke-only image results. Verify the published
   artifact/digest when claiming published-image availability. OpenShell requires
   its own support decision, tests and runtime evidence; normal-image support
   never implicitly enables it. See the [runtime gate](CLI_RUNTIME_CHECKLIST.md#7-tests-and-evidence).

Attach an evidence table to the issue or PR using these separate columns:

| Layer / gate | Implemented (files and cases) | Local validation (command and result) | Actual CI/manual result (candidate SHA, run link, version/image/platform) | Pending / excluded (reason) |
|---|---|---|---|---|
| 1: Adapter / pipeline / UX / isolated E2E | | | | |
| 2: Smoke runner tests / native execution | | | | |
| 3: Normal published container / OpenShell decision | | | | |

Split rows further whenever evidence differs, especially E2E implementation vs
execution, runner tests vs native smoke, and normal-container vs OpenShell.
Use **pending**, **passed**, **failed** or **excluded** explicitly. A passed
local file does not turn pending runtime rows green. Record complete file results
and applicable cases, not an unrelated aggregate test count. Historical runs must
not be presented as a matching-candidate pass.

When a test imports the installed standalone `ai_guardian_hook_runtime` module,
check its import origin against the candidate under test. An editable install
may leave a copied standalone module stale; refresh the development installation
using the project's normal install workflow if needed and record the origin and
rerun. This is environment diagnosis, not a required workaround or substitute
for testing the packaged candidate.

| Test group | Tests that must be implemented | Minimum scenarios and evidence |
|------------|--------------------------------|--------------------------------|
| Canonical registration and parity | Add the IDE to `SUPPORTED_IDE_REGISTRY`; extend `tests/unit/test_ide_registry.py` for registry-to-capability-matrix coverage | Stable key/display name, all aliases, adapter class, setup mode, managed event manifest, transcript/session declaration, capability behavior row, and release-readiness/docs/installer parity must pass |
| Adapter detection and normalization | Focused adapter unit tests plus shared registry/precedence tests | Explicit `--ide` and environment-alias detection, auto-detection precedence, every supported lifecycle event, tool-name mapping, missing fields, wrong types, malformed JSON, and unknown events normalize safely or return the documented error |
| Response contract | Adapter and hook-pipeline tests | Benign allow, security block, warning/log-only, post-tool redaction/output transform, user-facing and agent-facing fields, exit codes, stdout/stderr shape, invalid response handling, timeout, missing executable, non-zero process failure, and fail-open/fail-closed behavior |
| Hook lifecycle and UX | `tests/unit/test_hook_processing.py` and an applicable `tests/ux/` contract | Invoke every event AI Guardian installs. Test clean input, a blockable threat, warning, output transformation, malformed input, and the exact permission/message flow. If the upstream exposes an event that AI Guardian does not install, record the exclusion and test that it is not reported as missing |
| Setup and configuration reconciliation | Setup unit tests, including shared `tests/unit/test_setup.py` coverage | Fresh setup, pre-existing config, unrelated user hooks/settings preserved, repeated setup idempotence, removed or drifted AI Guardian entry restored, `--force`, dry-run, custom paths/environment variables, permissions, and upgrade from the prior config shape |
| Scope and health | Setup verification, doctor, tray, and REST/daemon health tests where exposed | User/desktop scope, explicit project scope, cloud/team/API scope, MCP-only behavior, missing or partial installation, verification, doctor output, tray **Check hooks/MCP installation...**, manual setup, and no silent project-file mutation |
| Host CLI and configuration self-protection | Integration-specific self-protection and agent-configuration tests plus an applicable `tests/ux/` contract | Active CLI direct/path-qualified/package-wrapper invocations are denied before child start; global and project configuration mutations are denied before execution, including with ordinary permissions disabled; missing/invalid defaults, explicit global opt-outs, false positives, and documented runtime exclusions are covered |
| MCP registration and advisor | MCP setup/server integration tests when MCP is supported | Fresh registration, existing server merge, duplicate/idempotent registration, malformed config, custom scope/path, unrelated entries preserved, registration health, and advisory-only behavior for MCP-only integrations. Document and test N/A when the host has no MCP path |
| Transcript scanning | A focused transcript test module for every declared format/path branch | Format parsing, default and explicit path discovery, malformed/truncated records, incremental offsets, duplicate suppression, append, rotation/truncation, multiple sessions, and safe behavior when the transcript is unavailable. Document why no transcript exists when unsupported |
| Plugin/extension bridge | Bridge/setup tests and generated-source contract | Install, update, removal/reconciliation, package/manifest registration, command/environment propagation, every bridge lifecycle callback, response conversion, and runtime smoke test when the host SDK is available. Structural CI coverage is required when the SDK is not a dependency |
| Auto-detection and installers | `tests/unit/test_auto_setup.py`/CLI tests and `tests/test_install_script.py` | Fresh unconfigured IDE marker discovery, explicit `--ide`, repeated installer runs, `--no-setup`, `--dry-run`, help/choice text, Linux/macOS shell behavior, Windows PowerShell structure, and failure reporting without claiming a successful setup |
| Platform and process behavior | OS-parametrized tests or a documented CI contract | Linux and macOS path/permission/process behavior, Windows path/quoting/`.bat` or PowerShell generation and runtime when available, executable resolution, timeout, signal/non-zero exit, and platform-specific upstream exclusions |
| Isolated E2E and release gate | Add the IDE to `tests/integration/test_ide_hooks_e2e.py` through the registry and to release-readiness | Temporary HOME/project/config, setup and verification, MCP/bridge health, every installed event with allow/block/post cases, project/cloud checks, and a matrix job that names the IDE/event on failure |

For hook-capable integrations, the required event cases are: allow, block,
warning, redaction/output transform, malformed input, timeout/process failure,
and response-contract assertions. For script, plugin, or extension bridges,
exercise the equivalent host callback or generated command boundary. For
MCP-only integrations, replace enforcement cases with registration, advisor,
health, and explicit “no hook enforcement” assertions. For a shared adapter
(Cline/ZooCode or Kiro/AiderDesk/OpenClaw), retain one row and one evidence
set per public IDE key so aliases cannot hide a missing setup or documentation
path.

For `kilo`, OpenCode-compatible payload normalization must still preserve Kilo's
own adapter identity and `KILO_CONFIG_DIR` root. The generated V1 plugin uses
`chat.message` to submit user text to the prompt pipeline and mutate message
parts with the resulting refusal or verified redaction. Historical user-reported
Kilo 7.8.27 native tests confirmed a blocked synthetic prompt was replaced with a
fixed refusal and Bash PostToolUse output was redacted. Prompt replacement does not
establish that Kilo cancels the model turn. Keep pre-tool enforcement, post-tool
fixed-refusal delivery, and broader result qualification separate from those
tested paths; do not infer complete runtime enforcement. See the
[historical full-matrix evidence](REAL_AGENT_CLI_COVERAGE.md#kilo) for the
2026-11-20 CI run; current-candidate exact-SHA requalification remains pending.

For CLI-capable integrations, the evidence must identify the integration's
actual executable and configuration roots. The Grok Build reference case uses
`grok`, the relocated `GROK_HOME` root, and project `.grok/` artifacts; its
OpenShell exclusion is recorded and tested separately from normal-container
support.

### Minimum test-file inventory

The onboarding pull request should link the applicable cases in this inventory:

- [ ] `tests/unit/test_ide_registry.py` — canonical row and parity checks.
- [ ] `tests/unit/test_<ide>_support.py` or the existing adapter support file —
  detection, normalization, lifecycle mapping, response contract, malformed
  input, timeout/process failure, and platform-specific behavior.
- [ ] `tests/unit/test_setup.py` or a focused setup file — fresh/merge/
  idempotence/reconciliation, verification, project/cloud scope, and MCP/rules.
- [ ] `tests/unit/test_<ide>_transcript.py` — every transcript format and path
  branch, incremental/duplicate/rotation behavior; record a tested exclusion
  when no transcript is supported.
- [ ] `tests/unit/test_auto_setup.py`, `tests/unit/test_cli_ide_setup.py`,
  and `tests/test_install_script.py` — applicable discovery, installer, and
  command-line behavior.
- [ ] `tests/unit/test_hook_processing.py` and `tests/ux/` — shared pipeline,
  exact user/agent messages, permission flow, and any new security behavior.
- [ ] `tests/integration/test_ide_hooks_e2e.py` — isolated setup, verification,
  all managed events, response cases, and bridge/MCP health.
- [ ] `.github/workflows/release-readiness.yml` — setup and E2E matrix entries,
  synchronized with the canonical registry.

| Behavior | Minimum evidence | Common test locations |
|----------|------------------|-----------------------|
| Detection and normalization | Agent-shaped input selects the intended adapter and produces canonical fields | `tests/unit/test_hook_adapters.py`, `tests/unit/test_<agent>_support.py` |
| Response formatting | Allow, block, warning, and output-transform cases match the agent contract | Adapter tests and `tests/unit/test_hook_adapters.py` |
| Setup and config merge | Fresh setup, existing config, repeated setup, and drift reconciliation behave correctly | `tests/unit/test_setup.py` |
| Auto-detection and prompts | Installed-agent discovery and setup choices are stable | `tests/unit/test_auto_setup.py`, `tests/unit/test_proactive_prompt.py`, `tests/unit/test_cli_ide_setup.py` |
| Transcript scanning | Format parsing, path discovery, incremental positions, and duplicate handling work | `tests/unit/test_<agent>_transcript.py` |
| Hook pipeline | The normalized events reach the shared scanning pipeline | `tests/unit/test_hook_processing.py` and the relevant UX contract test |
| MCP integration | MCP registration and applicable advisor behavior work | `tests/unit/test_mcp_server.py`, `tests/integration/test_integration_mcp.py` |
| Installer behavior | Help, detection, and setup flags include the integration when applicable | `tests/test_install_script.py` |
| User experience | User-facing and agent-facing messages, setup choices, and status reporting are documented and tested | `tests/ux/` |
| Cross-platform behavior | Paths, permissions, process I/O, and executable selection work on supported platforms | Platform parametrization and CI matrix |

Complete the applicable checks:

- [ ] Add focused adapter tests for detection, normalization, event mapping,
  tool mapping, and response formatting.
- [ ] Add setup tests for config creation, merge behavior, verification, and
  reconciliation. Include both a fresh file and a pre-existing config.
- [ ] Add transcript tests for every supported format and path-discovery
  branch. If transcript scanning is not supported, document why.
- [ ] Add hook-pipeline or UX contract coverage for each newly user-visible
  behavior, including the expected permission and message flow.
- [ ] Add installer and auto-detection coverage when the integration is
  discoverable during installation.
- [ ] Use safe, synthetic fixtures only; never include real credentials or
  customer data in tests, docs, screenshots, or issue comments.
- [ ] Update `.github/workflows/release-readiness.yml` when the supported-agent
  setup list or its verification requirements change.
- [ ] Run the related unit tests, then run formatting and lint checks required
  by `AGENTS.md` for code changes.

### Isolated IDE hook matrix

`tests/integration/test_ide_hooks_e2e.py` installs each supported external IDE
integration from the canonical registry into a temporary home and project,
verifies the generated hook manifest and MCP registration, and invokes every
managed lifecycle event with its registry-defined allow, directory-block, and
post-output-redaction cases where the host exposes command hooks. Malformed
input, timeout/process failure, and the complete response contract are covered
by the focused adapter and hook-pipeline tests listed above.
For Cursor, the local matrix verifies user-level MCP registration separately
from the cloud-project hook flow; project setup must not create a local MCP
file because Cloud Agent MCP is externally registered.
The `ide-hook-e2e` release-readiness matrix runs one IDE per job so failures
identify the IDE and event.

Plugin and extension integrations are verified through their generated
TypeScript bridge and registration because their host runtimes and SDKs are
not dependencies of this repository. Junie is MCP-only, so its test verifies
registration and records that no enforcement hook can be invoked. Windows
setup is structurally checked; the runtime command matrix runs on Ubuntu
because executing generated `.bat` hooks requires a Windows command host.

## 4. Documentation and release bookkeeping

- [ ] Update every applicable reference table in `docs/AGENT_SUPPORT.md`:
  Supported Agents, Hook Capability Matrix, per-integration behavior matrix,
  Violation Type Coverage Matrix,
  Agent Confidence Levels, Hook Event Name Mapping, Response Format
  Differences, and Config File Locations.
- [ ] Update the architecture, setup, transcript, and known-limitations
  sections in `docs/AGENT_SUPPORT.md`.
- [ ] Add or update a focused deep-dive guide when setup or troubleshooting
  cannot be explained clearly in the shared support reference.
- [ ] Update `docs/README.md` and `mkdocs.yml` when creating a new document or
  adding a new integration guide.
- [ ] Keep `README.md` at approximately 300 lines or fewer. Synchronize its
  **Per-integration behavior and limitations** summary whenever prompt handling,
  pre-tool enforcement, result handling, prerequisites, or execution scope changes.
  Preserve its legend and limitations; keep protocol, timing, version, and failure
  details in the linked `docs/AGENT_SUPPORT.md` reference rather than copying the
  full matrix. Keep `docs/AGENT_SUPPORT.md#per-integration-behavior-matrix` stable.
- [ ] Verify summary/reference links and anchors on GitHub and on the documentation
  homepage, which includes `README.md` through `docs/index.md`; included relative
  links are resolved from the homepage, not automatically from the source README.
- [ ] Update `AGENTS.md`, `docs/DEVELOPER_GUIDE.md`, or contributor guidance
  when the integration workflow changes.
- [ ] Add a `[Unreleased]` entry to `CHANGELOG.md` for notable integration or
  documentation changes.
- [ ] Link relevant upstream specifications and issue references, and make
  sure confidence and limitation claims match the available test evidence.
- [ ] Let CI/CD and Read the Docs generate the documentation when source or
  navigation files change. A local preview is optional; see `docs/README.md`
  for on-demand commands. Do not commit the generated `site/` directory.

## 5. Manual acceptance

Use an isolated test configuration and a disposable project where possible.

- [ ] Run setup in dry-run mode and verify that the proposed changes match the
  documented config path and event inventory.
- [ ] Run setup against a fresh configuration, then repeat it to confirm
  idempotence and verify the installed hook status.
- [ ] Exercise a benign prompt and tool call through the real agent or its
  documented simulator. Confirm the expected user and agent message channels.
- [ ] Exercise each applicable warning, block, and output-transform path with
  approved synthetic fixtures. Confirm that the observed result matches the
  documented protection level.
- [ ] For every warning and block fixture, capture the exact user-visible
  notification/error channel separately from the agent-facing context. Confirm
  that messages contain sanitized reasons only and never the matched secret,
  PII, or sensitive payload. Test prompt, pre-tool, and post-tool paths where
  the host exposes them.
- [ ] For every supported Ask hook path, verify the operation-scoped dialog
  contract with synthetic content: Allow Once and Block appear before the
  operation, Allow Once prompts again on a later matching hook, and no
  allowlist/annotation/ignore rule is written. Exercise Allow Always through
  its separate explicit pattern/configuration review flow.
- [ ] Repeat Ask qualification for local daemon/tray and remote daemon-to-host
  tray paths. Exercise cancellation, timeout, missing tray/UI, and explicit
  headless mode; plain `ask` must deny when approval is unavailable. Test
  `ask:warn` and `ask:log-only` fallback behavior as separate advisory cases.
- [ ] Record that SDK/static scans do not open a UI and that mocked response
  tests do not establish host notification or model-boundary enforcement.
- [ ] Change or remove an AI Guardian-owned hook in the disposable config and
  verify that reconciliation restores the expected manifest without removing
  unrelated settings.
- [ ] Restart the agent and daemon, if used, and verify that sessions,
  transcript positions, and setup status remain consistent.
- [ ] If the agent supports transcripts, confirm that a new conversation is
  discoverable and that incremental scanning does not duplicate findings.
- [ ] Verify upgrade behavior from the previous supported configuration shape
  and record any upstream limitation that prevents full validation.
- [ ] Attach test commands, CI links, or manual evidence to the issue or pull
  request.

## Existing integration changes

For a change to an existing agent, start with the smallest applicable set and
expand it when a shared component is touched:

- [ ] Classify the change as adapter, setup, transcript, MCP, installer,
  console/tray, documentation, or upstream-contract change.
- [ ] Re-check the capability and limitation record against the current agent
  documentation.
- [ ] Run the focused tests for the changed surface and all tests that cover
  shared adapter or hook-processing code.
- [ ] Re-check every row in the support matrix affected by the change, rather
  than updating only the Supported Agents table. Update the matching README
  summary rows and limitations in the same change.
- [ ] Re-check independent health renderers and launchers (doctor and tray
  menu actions) when setup paths, config scopes, or MCP registration change.
  Verify that setup remains user/desktop-scoped by default even when a
  project-level configuration is present, and test every explicit project
  setup action (CLI flag, directory picker, and resulting config paths).
- [ ] Re-run the manual acceptance items for installation, verification, and
  the affected user-visible behavior.
- [ ] Update the confidence level and release-readiness coverage when the
  evidence or support level changes.

## Qwen Code evidence record (#2966)

The canonical integration is `qwen`, display name **Qwen Code**, executable
`qwen`. The reviewed upstream version is **0.29.4**, commit
`b3a9f5dd83bc543abeb10c5343a2d123655130ae`. See the
[operational scope](AGENT_SUPPORT.md#qwen-code-terminal-desktop-and-backend-scope)
and [native CLI ledger](REAL_AGENT_CLI_COVERAGE.md#qwen). This record distinguishes
implementation evidence from acceptance evidence; no row completes the issue's
acceptance criteria merely because a test or CI lane exists.

| Surface / requirement | Evidence boundary | Qualification still required |
|---|---|---|
| Terminal CLI command hooks | Exact-version upstream contract plus adapter/setup/protocol tests; native execution is recorded separately in the ledger | Matching-candidate native prompt denial, pre-tool deny/no-execution, clean execution/result, safe block/warning channels and MCP version evidence |
| Desktop and local Web Shell | Shared Qwen backend architecture, not proof that either UI loaded the managed hooks | Record UI and backend versions, OS, effective backend settings, fresh setup, clean and denied operations, warnings, restart and upgrade behavior separately in each actual UI |
| Remote Qwen backend | Install/configure AI Guardian where the backend process and hook commands run; local desktop installation is insufficient | Verify backend executable/interpreter access, daemon reachability, settings scope, MCP connection and sanitized user-facing messages from the actual remote UI |
| Built-in SSH workspace / read-only agent-host / shell-execution sandbox | Excluded: hooks are disabled in these upstream modes | Do not count a remote backend installation or local MCP availability as restoring hook enforcement |
| Hook responses | Native Qwen decisions, exit codes and event-specific failure policy; no inherited Claude response assumptions. General pre/post `systemMessage` warnings have no verified user-visible channel | Check rendered block/warning channels in the exact version; model-facing context is not user notification. Do not advertise input/prompt replacement or arbitrary post-result redaction without independent live evidence |
| Transcript / session browser | Unsupported initially; no Qwen reader or conversation-browser registration | Audit Qwen's actual persistence/rotation format before implementing a reader; a `transcript_path` field or `.jsonl` suffix is not Claude compatibility |
| MCP | Separate local-backend stdio advisor registration | Prove native offer, call, correlated result and exact installed version; advisor availability is not hook activation |
| Normal Docker/Podman | Qwen 0.29.4 image/install, entrypoint, environment, selector and sandbox implementation; build/runtime CI evidence pending | Verify the normal image and published artifact independently: pin/version, config ownership, hooks/MCP, provider/auth, startup, discovery and lifecycle; smoke-only image results do not certify it |
| OpenShell | Excluded from the product selector/image | Independent support decision, image, policy/provider and lifecycle evidence required before inclusion; normal Docker/Podman implementation does not enable it |
| SDK / custom hosted or managed runtime | Unqualified; shared backend code alone does not establish hook loading or notifications | Audit the exact deployment and execution path independently |

The three gates currently have the following evidence boundaries. The owning
implementation work must attach exact complete-file commands/results and actual
run links before changing pending cells; this documentation change runs no tests.

| Layer / gate | Implemented evidence | Local validation | Actual CI/manual result | Pending / excluded |
|---|---|---|---|---|
| 1: Adapter / pipeline / UX | `tests/unit/test_qwen_support.py`, `tests/ux/test_user_experience_contract_qwen.py` and related setup/registry tests | 545 passed across complete directly affected adapter/pipeline/setup/registry and UX files; subsequent native E2E assertion regressions also pass locally | Pending matching-candidate evidence | Preserve general visible-warning limitations and source-only post-refusal boundary |
| 1: Native-shaped isolated E2E | Qwen-specific payload, all-managed-event, explicit-project and invalid-input cases in `tests/integration/test_ide_hooks_e2e.py` | Not run locally under project policy | Pending matching-candidate E2E CI | Require valid native payloads for all five installed events and isolated config-home overrides |
| 2: Runner tests | Runner/version/case-loop/result/correlation/failure/cleanup and reused-CLI regressions in the complete smoke test files listed below | Implementation worker reports 685 passed, no skips/failures, across those four unit files and complete smoke UX contract | Runner tests are not native execution evidence | No ledger-only completion; native CI still pending |
| 2: Native smoke | Independent `qwen-cli-smoke` / `qwen_smoke`, pinned 0.29.4 smoke-only image, eleven-case `prompt-pre-tool-only` profile | Not run locally | Pending matching-candidate native CI | Sensitive-output and four native Write cases excluded; no full native Write content-scan qualification |
| 3: Normal published Docker/Podman image | Install/pin/config/entrypoint/env/selectors/sandbox paths plus complete container/sandbox test files listed below | Implementation worker reports 404 passed across three unit files and complete sandbox-create/connect UX; no local build/runtime run | Pending normal-image build/runtime and published-artifact evidence | Implemented is not certified; smoke-only image is distinct |
| 3: OpenShell | Explicit selector/image exclusion | Exclusion covered in the reported container/sandbox validation; not an OpenShell runtime test | Excluded | Separate support decision needed |
| Terminal / desktop / local Web Shell / remote backend | Reviewed source/operational contracts | Not a UI/manual pass | Pending per-surface manual evidence | Keep each host, notification channel, restart and upgrade result separate |

Reported local validation on 2026-12-04 is scoped to these complete files, not
native execution. Attach the exact commands/results to the issue or PR along
with the tested candidate identity:

- Adapter/pipeline/setup/registry: `tests/unit/test_qwen_support.py`,
  `tests/unit/test_qwen_setup.py`, `tests/unit/test_hook_adapters.py`,
  `tests/unit/test_hook_processing.py`, `tests/unit/test_hook_failure_boundary.py`,
  `tests/unit/test_ide_registry.py`, `tests/ux/test_user_experience_contract_qwen.py`,
  `tests/ux/test_user_experience_contract_ide_setup.py`, and
  `tests/ux/test_agent_cli_notifications.py`. Run the complete files with
  `uv run --extra dev python -m pytest <paths-above> -q`; the E2E-fixture tests
  inspect native payloads and verdict assertions, not the integration subprocess matrix.
- Smoke runner: `tests/unit/test_agent_cli_test.py`,
  `tests/unit/test_agent_cli_coverage.py`,
  `tests/unit/test_agent_cli_tool_results.py`,
  `tests/unit/test_agent_cli_mcp_proxy.py`, and
  `tests/ux/test_user_experience_contract_agent_cli_smoke.py`. Includes the two
  reused Kilo launch regressions, Qwen auth/config preservation, actual scoped
  case loop, correlated results, missing evidence and uncertain-create cleanup.
- Normal container: `tests/unit/test_container_scripts.py`,
  `tests/unit/test_sandbox_command.py`, `tests/unit/test_sandbox_tray.py`, and
  `tests/ux/test_user_experience_contract_sandbox_create_connect.py`. Includes
  exact-version/nonzero-exit rejection, home/config ownership, provider/env,
  hooks/MCP preservation, normal selectors and OpenShell exclusion.

Pending manual acceptance remains explicit:

- [ ] Capture terminal CLI version/platform, candidate SHA and native results;
  link the actual run rather than only its workflow definition.
- [ ] Exercise desktop and local Web Shell separately with synthetic fixtures;
  record user-visible errors/warnings separately from model-facing context.
- [ ] Verify a supported remote backend deployment separately from the excluded
  built-in SSH workspace and read-only agent-host modes.
- [ ] Verify restart and upgrade/reconciliation in each claimed UI/backend;
  configuration health must not be reported as runtime activation.
- [ ] Verify missing executable, interpreter and module behavior in disposable
  environments before changing any unverified lifecycle rating.

## Definition of done

An integration is ready when all applicable checklist items are complete,
focused tests pass, documentation and code agree on capabilities and limits,
release-readiness coverage is synchronized, and the issue or pull request
contains the three separate completion gates and per-layer evidence table with
enough detail for another contributor to reproduce the result. Pending native,
container or manual evidence remains pending even when registry/setup tests pass.
