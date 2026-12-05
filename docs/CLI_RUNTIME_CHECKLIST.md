# CLI/Runtime Integration Checklist

Use this checklist when adding or changing a CLI-capable AI integration in the
normal Docker/Podman container, the NVIDIA OpenShell image, or the
`ai-guardian sandbox` runtime selection. It is the companion to the
[IDE/Agent Integration Checklist](IDE_INTEGRATION_CHECKLIST.md): that checklist
covers host hooks, plugins, MCP, transcripts, and IDE setup; this one covers
distribution, authentication, policies, image contents, and runtime behavior.
The shared user-visible behavior contract remains canonical in the
[Agent Contract](IDE_INTEGRATION_CHECKLIST.md#agent-contract); do not duplicate
or redefine adapter message semantics in this runtime checklist.
Every runnable CLI must also have an independent Release Readiness job with an
exact version pin, a disposable credential-free image, native clean/deny/failure
evidence, and MCP `get_version` identity/version evidence where MCP is supported.
The ledger records the implemented lane's applicable profile separately from
its execution result; a runnable lane must not be reported as blocked inventory,
but its definition alone is not a pass. A generated hook or configuration test
cannot substitute for native qualification.

Adding an integration to the canonical IDE registry does not automatically add
it to either container runtime. Complete the applicable items below and mark
every non-applicable item with a reason in the issue or pull request.
Complete the [three separate completion gates and evidence table](IDE_INTEGRATION_CHECKLIST.md#three-separate-completion-gates):
adapter/pipeline/UX/native-shaped E2E implementation, actual smoke-runner tests
and native evidence, and normal published-container implementation/qualification.
Keep OpenShell's support decision independent. Routine local validation runs
only related unit/UX files; container builds, native smoke and integration
execution below belong in CI or separately authorized manual qualification,
not routine local agent validation (`AGENTS.md`).

## Runtime support record

Create or update this record for every CLI/agent. A runtime may be supported,
runtime-installed, experimental, or explicitly unsupported.

| Field | Container | OpenShell |
| --- | --- | --- |
| Support status |  |  |
| CLI key and display name |  |  |
| Invocation (`--cli`, profile/provider options if applicable) |  |  |
| Image source and version |  |  |
| Installation mode (bundled/runtime/inherited) |  |  |
| Authentication and provider profile |  |  |
| Policy and network requirements |  |  |
| Config/home/environment paths |  |  |
| Interactive and automated invocation |  |  |
| Linux/macOS/Windows support |  |  |
| Evidence and known limitations |  |  |

For OpenCode, keep the concepts separate: `--cli opencode` selects the
executable and `--opencode-agent-profile NAME` selects its profile (`--agent`
is the legacy alias). Do not use an agent profile name as a provider name. For
other CLIs, document whether `--agent-provider NAME`, an additional profile, or
a model selector exists.

For OpenShell, keep the selector limited to the clients present in the
image or explicitly installed at runtime. The current selector is `codex`,
`claude`, and `opencode`, as defined by `SUPPORTED_OPENSHELL_CLI_IDE_TYPES` in
[`ide_registry.py`](../src/ai_guardian/ide_registry.py) and the OpenShell branch
of [`container/entrypoint.sh`](../container/entrypoint.sh). The OpenShell Dockerfile
bundles Codex and OpenCode; Claude Code is installed at runtime only after
explicit ToS consent. Selector presence is not live runtime qualification;
image, policy, authentication, and lifecycle evidence must be recorded separately.
Host/container-only integrations and custom-image agents are not automatically
part of this list.

### Current Grok Build boundary

Grok Build is supported in the normal Docker/Podman image only. The image pins
`@xai-official/grok` through `GROK_VERSION`, verifies the `grok` executable at
build time, and forwards `XAI_API_KEY` when supplied. Grok is intentionally not
part of the OpenShell selector or image until its image, provider/network
policy, and runtime authentication path are validated.

### Current Goose boundary

`goose` is a host CLI integration pinned to v1.59.0 on Linux/macOS, not a normal
Docker/Podman or OpenShell runtime. `SUPPORTED_CONTAINER_CLI_IDE_TYPES` excludes it
from product selectors/image parity; the general CLI registry identifies its
executable for host self-protection. Desktop/native Windows are unqualified. The
Release Readiness smoke-only image is separate: no host mounts, external network,
credentials, or product sandbox creation; it must prove native pre-tool denial
and a clean tool/result round-trip using a loopback mock. Prompt denial, Stop
withholding, redaction, and transcripts/sessions are tested exclusions. See
[Goose support](GOOSE.md).

### Current Kilo boundary

Kilo Code CLI 7.8.27 has [historical full-matrix evidence from 2026-11-20](REAL_AGENT_CLI_COVERAGE.md#kilo)
in a separate Release Readiness image that installs the pinned MIT package;
current-candidate exact-SHA requalification remains pending. Its required lane
runs the same applicable prompt, pre-tool, native Write, post-tool, clean/allow,
and MCP cases as OpenCode against a
loopback mock with container networking disabled. The full matrix must pass its
provider-boundary, hook, native-tool, execution/non-execution, correlated-result,
and clean-exit evidence gates. This smoke-only image bypasses product sandbox
creation intentionally: it does not add Kilo to the normal container or OpenShell
selectors, and a passing host-CLI matrix alone does not qualify either runtime.

### Current OMP boundary

OMP is included in `SUPPORTED_CONTAINER_CLI_IDE_TYPES` and the normal-container
selection/setup arrays in `container/run.sh` and `container/entrypoint.sh`.
However, its `platform_contract` in
[`ide_registry.py`](../src/ai_guardian/ide_registry.py) explicitly says
Docker/OpenShell is unsupported. Selection or generated configuration does not
establish image availability, native hook activation, or product-runtime
qualification. OMP is absent from the OpenShell selector.

The pinned OMP 19.3.0 Release Readiness lane uses a separate smoke-only image
and a credential-free mock provider. Exact-SHA native requalification and
separate product image, authentication/policy, and lifecycle validation remain
required before changing the unsupported product-runtime status. See the
[coverage ledger](REAL_AGENT_CLI_COVERAGE.md#omp) and
[Agent Support](AGENT_SUPPORT.md#coverage-to-test-matrix); do not treat the
normal-container selector inclusion as a qualification pass.

### Current Qwen Code boundary

`qwen` identifies the **Qwen Code** integration reviewed against
`@qwen-code/qwen-code` **0.29.4**. Normal Docker/Podman image/install, entrypoint,
environment, selector and sandbox support is implemented, with normal-image
build/runtime CI and published-artifact verification **pending**, not certified.
Test package pin/version, config ownership, hooks, independent MCP, provider/env,
selector, startup, daemon discovery and lifecycle paths independently. The
Release Readiness smoke-only image/lane remains a distinct credential-free
native test target; a pass there would not qualify the published normal image.
**OpenShell remains excluded** from its selector/image and needs a separate
support decision. See the [native CLI ledger](REAL_AGENT_CLI_COVERAGE.md#qwen).

Desktop and local Web Shell share the Qwen backend architecture, but actual UI
qualification remains pending. A remote backend must have AI Guardian installed
and configured in that backend's execution environment; a local desktop setup
does not protect it. Qwen's built-in SSH workspace, read-only agent-host and
shell-execution sandbox modes disable hooks and are excluded. SDK, custom hosted and managed runtimes are
unqualified. These are distinct boundaries, not additional supported sandbox
selectors. Track exact-version UI/backend manual evidence in the
[Qwen checklist record](IDE_INTEGRATION_CHECKLIST.md#qwen-code-evidence-record-2966).

## 1. Scope, support, and legal classification

- [ ] Choose a stable CLI key and display name. Keep the key consistent across
  the CLI parser, sandbox labels, entrypoint variables, policy filenames,
  provider helpers, tray controls, and documentation.
- [ ] Classify the integration separately for the normal container and
  OpenShell: bundled, inherited from a base image, runtime-installed,
  custom-image-only, experimental, or unsupported.
- [ ] Record supported CLI versions, host operating systems, image
  architectures, upstream account requirements, and known limitations.
- [ ] Review the CLI license, service terms, telemetry, authentication terms,
  and any required Terms-of-Service consent before bundling or redistributing
  it. Record the decision and source links.
- [ ] Decide whether a proprietary CLI requires an interactive or explicit
  runtime consent flow. Do not silently bundle it because it is available in
  the normal container.
- [ ] State whether the integration is expected to run interactively, through
  `exec`, through an automated/print mode, or in all of those modes.

## 2. Shared command and setup contract

- [ ] Add or update the CLI parser and validation in
  [`src/ai_guardian/cli.py`](../src/ai_guardian/cli.py), including help text,
  defaults, invalid combinations, and environment-variable overrides.
- [ ] Add or update runtime selection and command construction in
  [`src/ai_guardian/sandbox.py`](../src/ai_guardian/sandbox.py). Verify that
  the selected CLI, profile, model, provider, policy, image, repository, and
  workdir remain distinct values.
- [ ] Verify the CLI-to-setup mapping in `container/entrypoint.sh`, including
  selected-only, all-CLI, and all-integration setup scopes.
- [ ] Verify the command's home-directory variable, config paths, writable
  directories, temporary files, and cache paths in a clean temporary HOME.
- [ ] Verify startup environment values and ensure credentials are not placed
  in command arguments, image layers, logs, labels, or policy files.
- [ ] Verify that configuration preserves unrelated user settings and is
  idempotent on repeated startup.
- [ ] Verify repository and working-directory behavior for an uploaded or
  mounted repository, including spaces, missing paths, and a home-directory
  default where applicable.
- [ ] Verify interactive startup, explicit command execution, `--print` or
  other automated modes, exit behavior, signals, non-zero exits, and timeout
  handling.
- [ ] If the CLI has a special non-interactive authentication flag or wrapper
  requirement, implement it only at the appropriate command boundary and
  document the difference. Do not install a persistent wrapper without an
  explicit reason and test.

## 3. Normal Docker/Podman container

- [ ] Update the normal image and startup path only when the CLI is intended
  to be available there. Relevant surfaces include `container/Dockerfile`,
  `container/run.sh`, `container/entrypoint.sh`, and the source-wheel/vendor
  installation path.
- [ ] Add the CLI key to these shell arrays (they are not auto-derived from
  the Python registry):
  - `SUPPORTED_AGENTS` in `container/run.sh`
  - `SUPPORTED_AGENT_IDES` in `container/entrypoint.sh`
  - `CLI_AGENT_IDES` in `container/entrypoint.sh` (if the agent is CLI-based)
- [ ] Add the CLI to the normal container's supported setup list, or document
  why it is intentionally GUI/editor-only or unavailable in this runtime.
- [ ] For a bundled CLI, add a reproducible version pin and build-time
  `--version` verification. Avoid mutable `latest` package installation.
- [ ] For a runtime-only CLI, document the installer, consent, authentication,
  custom-image boundary, and the reason it is not included in the published
  image.
- [ ] Verify normal-container behavior with a temporary HOME/config directory,
  a clean repository, an existing user configuration, and a second startup.
- [ ] Repeat daemon startup with a TLS-enabled host configuration. Inherited
  host certificate paths must not strand the sandbox listener or cause reuse
  of the host private key. Verify independent identity/token provisioning,
  exact-container host trust, authenticated HTTPS through the published port,
  rejection of missing credentials and bad pins, and tray rediscovery after
  restart. Diagnose listener startup before adding bind-address overrides.
- [ ] In isolated-tool images, run package-dependent entrypoint helpers with
  the installed tool's interpreter, not the base image's system Python. Test
  startup with the package unavailable to system Python and verify a newly
  created sandbox, not only an in-place repair of an existing container.
- [ ] Build the normal image for each supported architecture and run the CLI's
  version/help check inside it.
- [ ] Update the normal container's policy/configuration documentation if the
  CLI needs environment variables, files, or a different daemon startup mode.

## 4. OpenShell image and sandbox

- [ ] Add the CLI to the OpenShell selector only if it is terminal-capable and
  supported by the OpenShell image. Keep GUI/editor-only integrations out of
  the selector and image.
- [ ] Update the selected-CLI setup list and command mapping in
  `container/entrypoint.sh`. Verify selected-only, `cli`, and `all` setup
  scopes, plus the installed-package compatibility check.
- [ ] For a bundled CLI, add an explicit version `ARG`, reproducible install,
  and build-time `--version` verification to
  `container/Dockerfile.openshell`. Record whether the CLI is inherited from
  the OpenShell base image or deliberately refreshed by AI Guardian.
- [ ] For an inherited or runtime-only CLI, document the base-image contract,
  custom-image boundary, consent flow, and version-monitoring limitation.
- [ ] Add or update `container/policies/agents/<cli>.yaml` when the CLI needs a
  selected-CLI policy. Keep the baseline, selected-CLI policy, provider-owned
  policy, and optional GitHub overlays separate.
- [ ] Verify the minimum filesystem and network permissions. Deny unrelated
  agent endpoints by default and document every required egress exception.
- [ ] Verify repository upload/mount behavior, `/sandbox/repo` workdir,
  OpenShell `exec`, connect, logs, start/restart, and daemon service exposure.
- [ ] Verify tray and NiceGUI discovery, authentication headers, service URL
  lookup, and failure output for a running and a stopped sandbox.
- [ ] Build the OpenShell image in CI or authorized manual qualification, record
  its base/image digest and CLI versions, and recreate the sandbox after image changes.
- [ ] Verify the OpenShell image publishing workflow uses the dedicated image
  repository and correct tag behavior. Do not accidentally mirror the image to
  the normal container repository.

## 5. Authentication, providers, and inference

Provider configuration and policy configuration are separate requirements: a
provider supplies credentials, endpoints, or binaries; a policy grants the
filesystem and network access needed to use them. A provider profile does not
automatically make the CLI usable, and a policy does not provide credentials.

- [ ] Identify every supported auth mode: API key, OAuth, local auth file,
  cloud ADC, workload identity, provider refresh, or custom gateway auth.
- [ ] Verify auth discovery on Linux and macOS, including HOME overrides,
  config paths, symlinks, permissions, and absent/partial credential files.
- [ ] Verify the provider profile type, name, credential variable, endpoint,
  model/inference route, refresh behavior, and gateway prerequisites.
- [ ] Verify both implicit provider selection and explicit `--provider NAME`.
  A missing compatible provider must fail with an actionable message.
- [ ] Verify provider-backed credentials are not copied into sandbox arguments,
  uploaded repositories, image layers, logs, or ordinary environment values
  that the CLI can read when a provider abstraction is required.
- [ ] Verify placeholder environment values used by a gateway route are clearly
  non-secret and do not trigger misleading plain-credential warnings.
- [ ] Verify the required gateway settings, such as Providers v2, are checked
  or documented before sandbox creation.
- [ ] For Vertex or another gateway route, verify the base URL, model, region,
  project, provider type, and CLI-specific endpoint format independently.
- [ ] Test the actual CLI request through the provider route; a successful
  provider creation alone is not sufficient evidence.

## 6. Policies and runtime security

- [ ] Compose the shared baseline, selected-CLI policy, provider-owned policy,
  and explicit user overlays in the documented order.
- [ ] Validate the resulting policy with the runtime's schema/tooling and test
  that unrelated endpoints remain denied.
- [ ] Test the minimum required filesystem access, repository access, home
  directory behavior, and nested-sandbox settings.
- [ ] Test the minimum required network access for model requests, auth refresh,
  package/plugin/catalog access, and GitHub operations when those features are
  explicitly enabled.
- [ ] Verify that adding a provider does not silently grant broad network or
  filesystem access, and adding a policy does not silently expose credentials.
- [ ] Document optional overlays separately from the default policy. In
  particular, GitHub read-only/read-write access must be explicit.

### CLI self-protection gates

Configuration protection and CLI execution protection are independent runtime
requirements. Complete these checks for every CLI selected for the normal
container, OpenShell, or sandbox runtime, and record unsupported cases rather
than leaving them implicit.

- [ ] Inventory the selected CLI's user/global and project/workspace
  configuration, hooks, MCP registrations, plugins/extensions, bridges, and
  generated artifacts for each runtime. Verify that the inventory is used by
  `agent_config_protection` and that mutations are denied before the file or
  process mutation, including shell redirection, in-place editing, deletion,
  and rename/move forms.
- [ ] Verify `agent_config_protection.enabled` defaults to `true` when missing
  or malformed, is global-only, cannot be weakened by project configuration,
  overlays, hook payloads, or ordinary permission rules, and remains effective
  when ordinary permissions are disabled.
- [ ] Verify an explicit global disable of configuration protection removes
  only that configurable guard; immutable AI Guardian configuration, hooks,
  cache, package, MCP identity, and CLI protections remain active.
- [ ] Record the canonical executable, aliases, path-qualified forms, package
  launchers, and supported shell wrappers for the selected CLI. Verify
  `self_protection.block_host_agent_cli` defaults to `true` and denies
  agent-originated invocation of the active host CLI before a child process
  starts, including an explicit OpenCode case.
- [ ] Test direct, path-qualified, package-launcher, and shell-wrapper forms
  without blocking documentation text, filenames, repository paths, unrelated
  commands, or human terminal use. Parent host startup, plugin/bridge startup,
  trusted hook/daemon operations, and verified AI Guardian MCP operations must
  remain functional.
- [ ] Preserve the existing agent-originated `ai-guardian` CLI restriction.
  Verify its global-only `developer_session.enabled` opt-in, fail-closed
  missing/invalid behavior, startup snapshot/restart requirement, and
  independence from ordinary permissions and runtime policy overlays.
- [ ] Add unit, UX contract, container, sandbox, and isolated integration
  evidence for enabled, disabled, invalid, permissions-disabled, scope/lock,
  adapter-specific, wrapper-form, and false-positive cases. Record every
  unsupported executable or launcher with a tested exclusion.

## 7. Tests and evidence

- [ ] Attach the [completion evidence table](IDE_INTEGRATION_CHECKLIST.md#three-separate-completion-gates)
  with implemented files/cases, complete local file results, actual matching-SHA
  CI/manual results, and pending/excluded items separately for all three gates.
  Normal-container tests must cover install/pin/version, config ownership and
  effective home, hooks/MCP, provider/env, selectors, startup and lifecycle;
  command/shell tests do not establish an image build or published availability.
- [ ] Test the actual smoke runner entry point and case loop, exact-version
  preflight, native results/correlation, missing evidence, failure and cleanup.
  Run complete affected runner/tool-result/MCP-proxy/coverage unit files and the
  entire smoke UX contract, including existing CLIs whose launch paths are reused.
  A new CLI's focused tests cannot hide a regression in another CLI's Namespace,
  configuration or cleanup path. Record native execution separately from these tests.
- [ ] Update the [real-agent CLI coverage ledger](REAL_AGENT_CLI_COVERAGE.md)
  and `scripts/agent_cli_coverage.json` for every canonical host CLI. Each entry
  needs a matching runner/Release Readiness lane or a versioned capability/terms
  audit with an actionable blocker and priority. Run
  `tests/unit/test_agent_cli_coverage.py`; inventory is not runtime qualification.
  A pre-tool-only lane cannot qualify prompt denial or output containment.
- [ ] Give each runnable CLI/version a dedicated Release Readiness job containing
  only that client's prerequisites and smoke. Share wheel/image preparation through
  `.github/actions/prepare-cli-smoke`, not cross-CLI job dependencies or gates.
  Keep OpenShell image validation separate, Claude's maintainer consent explicit,
  and any tolerated smoke failure visible and unqualified.

- [ ] Add focused unit tests for parser defaults, invalid combinations,
  command construction, environment propagation, provider selection, policy
  composition, and credential redaction.
- [ ] Update `tests/unit/test_container_scripts.py` for image arguments,
  entrypoint setup, selector scope, installation/version checks, and workflow
  coverage.
- [ ] Update the related sandbox and tray tests, including OpenCode profile
  handling when applicable.
- [ ] Run the directly affected unit tests with an isolated HOME/config and
  without relying on the developer's credentials.
- [ ] Build and smoke-test the normal container with a disposable repository
  and the selected CLI.
- [ ] Build and smoke-test a disposable OpenShell sandbox with the selected
  policy and provider. Test both implicit and explicit provider selection.
- [ ] Test at least one authenticated model request, one denied network or
  filesystem operation, one repository operation, and one lifecycle operation.
- [ ] Test Linux and macOS host paths when authentication, gateway behavior,
  or process handling differs. Record unsupported platforms explicitly.
- [ ] Update the relevant CI jobs, including container build, scenario tests,
  CLI version health, and release-readiness checks.
- [ ] Keep the real-agent hook smoke matrix in sync when adding/changing a CLI or
  hook scanner: extend `scripts/agent_cli_test.py` and its local mock-protocol
  adapter/cases, cover the violation and clean-allow paths in
  `tests/unit/test_agent_cli_test.py` and `test_agent_cli_tool_results.py`, and wire
  the CLI into `.github/workflows/release-readiness.yml`. Use synthetic inputs and a local
  mock only; preserve explicit ToS/credential gates. If the scanner cannot be
  exercised through a supported CLI hook, record why this check is not applicable.
- [ ] Verify hook stages, not just findings: prompt probes need prompt events;
  pre-tool deny probes need native tool offers and pre-tool events; output probes
  need real execution, pre/post events, and provider-boundary containment. Require
  a correlated clean tool result too. Cover the smoke UX contract in
  `tests/ux/test_user_experience_contract_agent_cli_smoke.py`; client limitations
  and unapproved hooks must fail rather than silently qualify.
- [ ] Verify notification parity for every supported CLI: blocked errors and
  non-blocking warnings must each produce the host's documented TUI/user-facing
  message channel without leaking sensitive values. Plugin/extension CLIs must
  exercise their native toast/log API; command-hook CLIs must assert the exact
  rendered `systemMessage`, `user_message`, reason/error, stdout, or stderr
  path. A response field alone is insufficient evidence; record an explicit
  tested limitation when the CLI does not render hook messages.
- [ ] The Python, JavaScript, and TypeScript HTTP request credential scanner has
  real-agent native Write violation and environment-reference clean cases for
  Claude Code and OpenCode; other CLI lanes are not claimed by this Write-specific
  smoke probe.
- [ ] Keep release-readiness runtime coverage explicit about image/version lanes:
  Gemini CLI runs in the normal support image; OpenCode runs against the bundled
  V1 image and a separate V2 smoke-only image. The V2 image must not be described
  as bundled or deployment-qualified without a separate support decision.
- [ ] Record the tested image digest, CLI versions, provider/model/region,
  gateway version, host OS, and known failures in the issue or pull request.

## 8. Documentation and release gate

- [ ] Update `README.md`, `container/README.md`, `docs/Sandbox.md`, and the
  applicable capability/support tables.
- [ ] State whether the OpenShell integration is experimental and list the
  exact CLI/profile combinations that were tested.
- [ ] Document required environment variables, provider setup, policy setup,
  image rebuild requirements, and the difference between interactive and
  automated launch modes.
- [ ] Update tray/create-modal help or choices when the new CLI is user-visible.
- [ ] Update version-monitoring sources for every explicitly managed bundled
  version. Document any native installer without a stable release endpoint.
- [ ] Add the integration to release-readiness matrices or record a tested
  exclusion. Confirm the checklist itself remains discoverable from the docs
  index.

For an existing CLI, rerun the applicable sections whenever its command,
profile, image/base image, version pin, provider, auth bridge, policy, model
route, lifecycle behavior, or real-agent smoke adapter/case changes. Runtime support is not complete until
the normal container and OpenShell status are both documented, even when one
of them is explicitly unsupported.
