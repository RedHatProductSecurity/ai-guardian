# Release Management Process

This document describes the release management process for AI Guardian.

## Automated Release Script (Recommended)

The fastest way to create a release — no AI agent required:

```bash
scripts/release.sh minor                  # preview only (default)
scripts/release.sh --execute --confirm-version X.Y.Z minor
scripts/release.sh --execute --confirm-version X.Y.Z patch
scripts/release.sh --execute --confirm-version X.Y.Z major
scripts/release.sh --execute --confirm-version X.Y.Z --resume patch
```

Replace `X.Y.Z` with the exact target reported by the preview. Execution,
including `--resume` in execute mode, requires this explicit version confirmation.

The script automates prerequisite validation, Release Readiness and standard CI,
interactive Cursor verification, release preparation, TestPyPI, production
tagging, publication checks, a production release announcement, optional NotebookLM
documentation replacement, and merge-back.
Run it as an authorized maintainer in your terminal, outside an active DAF agent
session. Land release-script preparation changes through the normal feature-branch
review workflow first; do not launch it from a DAF issue branch such as `2563`.

For minor and major releases, start from a clean `main` synchronized with
`origin/main`. For a patch release, switch to the matching existing stable branch
(for example, `release-1.21`) and ensure it exactly matches `origin/release-1.21`;
the script rejects patch releases from `main`, another release branch, or a
diverged local branch. Apply and push the patch fix on that stable branch first.
Keep local production tags current. The script calculates the target from the
latest local production `v*` tag, not the development package version. Preview
with the release type you intend to run (for example, `scripts/release.sh patch`
from `release-1.21`; dry-run is the default) and confirm the planned release
version, branch, and next development version. Both the default preview
and `--dry-run` dispatch and await Release Readiness, Tests, Lint, and Integration
Tests on the current source ref and commit; `--execute` runs the same gates before
making release changes. Release Readiness already includes Smoke Tests, Scenario
Tests, and the full Container Build Validation gate, so the script does not
dispatch those a second time. Direct pull requests run the fast container
smoke/scenario validation, while Release Readiness explicitly enables the
blocking normal and OpenShell `linux/amd64,linux/arm64` builds. This avoids
duplicating the roughly 24 minutes of multi-architecture work on every pull
request without weakening release coverage. The preview requires authenticated
`gh` access and starts GitHub
Actions runs; this is its intentional external side effect. It does not edit
release files or create branches, commits, tags, pushes, or publications. A
preview is not evidence of passing gates unless its matching run results succeed.
Only then run `scripts/release.sh --execute --confirm-version X.Y.Z minor`.
Complete all six Cursor events
when prompted, and verify TestPyPI and the reviewed release notes before approving
production.

### Nightly Release Candidates

To release an existing qualified candidate rather than the current branch tip:

```bash
scripts/release.sh --rc rc-1.24.0-dev-nightly-0123456789ab-2026-12-01 minor
scripts/release.sh --execute --confirm-version 1.24.0 --rc rc-1.24.0-dev-nightly-0123456789ab-2026-12-01 minor
```

The RC base version must match the computed stable target. Selection verifies the
published prerelease, original tag/full source SHA, readiness attempt, complete
asset inventory and SHA-256 hashes before release changes. Preview reports the
verified source, stable identity, retained artifacts and planned rebuilds. It
fetches the candidate source and still runs all required CI against that immutable
RC tag; previous nightly readiness is not a blanket validation bypass.

RC releases start their release branch at the selected source, never merge newer
`main` commits, and apply the usual Python/Rust version, changelog, README,
container-reference and documentation-export preparation as one metadata-only
child commit. A conflicting local/remote release branch or stable tag/release is
rejected rather than moved. Candidates must contain the same coordinated
promotion verifier and publication tooling as the invoking checkout; older
candidates without this support are incompatible and fail before preparation.
For RC-sourced patch releases this explicit source selection replaces the usual
stable-branch source requirement; the candidate version must still match the
computed patch target.

The stable tag points at the prepared child commit; the original RC tag remains
at its original source SHA. Committed `release-promotion.json` binds the original
GitHub release ID, RC provenance, readiness run and original artifact hashes to
the stable target. The stable-tag publisher verifies that relationship and
updates the existing release **by ID** before production PyPI publication. It
changes the release name/tag and clears prerelease status, never creates a
replacement release. All original nightly assets and `rc-provenance.json` remain
unchanged as historical evidence, not stable installation artifacts. Stable wheel/sdist,
Rust/OpenShell, Bifrost and normal/OpenShell container images are rebuilt normally;
the final combined checksum inventory also covers the retained RC assets. For an
RC promotion, this stable manifest is named `checksums-vX.Y.Z.txt`, preserving the
original RC's immutable `checksums.txt`. Ordinary stable releases continue to use
`checksums.txt`.

TestPyPI, authorization/version confirmation, required CI, Read the Docs
activation/default/stable/latest verification, announcements, optional NotebookLM
refresh and merge-back retain their existing behavior. Promotion metadata remains
on the stable tag and is removed from the next development commit. If tag-push
publication is interrupted, rerun only the failed Publish Package workflow jobs:
promotion revalidates the same release ID and assets and tolerates a completed
prior update. It never blindly repeats a release create or overwrites candidate
assets. Do not rerun the full release script after publication starts.

The `Nightly Release Candidate` workflow runs weekly on Sundays at 02:23 UTC.
For on-demand recovery or retry, start it manually and optionally provide a full
commit SHA. The selected revision must be a commit reachable from `main`; scheduled
runs select the original workflow trigger's main commit and retain that exact SHA
across all jobs and retries, even if `main` advances. Manual runs without an
explicit SHA also require the main workflow ref. The workflow calls Release
Readiness against the
immutable revision, including the blocking multi-architecture container gate, and
publishes a prerelease only when the readiness workflow succeeds.

Nightly tags use `rc-{version}-nightly-{short_sha}-YYYY-MM-DD`, and release titles
include the same date. The UTC date comes from the original workflow run's
creation timestamp, so crossing midnight or retrying that run on a later day
does not change its date. A new workflow run on a different UTC day has a distinct
candidate identity, even for the same version and source SHA.

Each RC contains the same supported downloadable artifact types as a stable release:

- One Python wheel and one source distribution, with matching package metadata.
- Four OpenShell middleware archives: Linux x86_64/ARM64 GNU and macOS
  x86_64/ARM64. Every archive contains the executable, README and Apache license.
- One Linux glibc Bifrost plugin per qualified compatibility range and architecture
  (currently two assets for the exact range `>=2.6.0,<=2.6.0`), with individual `.sha256`
  sidecars. Each range is built from a pinned Bifrost revision and Go toolchain,
  then loaded against every listed tested host revision; all artifact names,
  sidecars, and provenance bindings must be complete and unique. Darwin and
  Windows Bifrost plugins are not supported.
- Package/OpenShell and Bifrost build provenance, `checksums.txt`, and
  `rc-provenance.json`.

Python distributions and OpenShell archive names use the normalized base version
plus `+nightly.<short_sha>` (for example `1.24.0.dev0+nightly.0123456789ab`).
Bifrost names retain their upstream/toolchain/platform identity and append that
same candidate version before `.so`; the two build-provenance filenames also
include it. This distinguishes nightly binaries and records from later stable
rebuilds without replacing the original candidate's bytes. Rust source/lockfile
validation first checks the selected source's SemVer base, not Python's `.dev0`
spelling. Nightly builds then synchronize both Cargo version fields to the
equivalent source-qualified SemVer (for example
`1.24.0-dev+nightly.0123456789ab`), which the middleware reports at runtime.

`rc-provenance.json` records the `build_date`, exact source SHA, normalized
artifact version, explicit complete inventory, platform/architecture and pinned
Bifrost inputs, the nightly workflow run ID/attempt containing readiness and all
required builders, and every artifact's SHA-256. The two build-provenance records
bind their respective inventories to that source and run. `checksums.txt` covers
all distributions, plugins, sidecars and build-provenance files; RC provenance
hashes that manifest too. Neither file hashes itself, avoiding a circular digest.
The same build-only workflows serve nightly and stable orchestration;
nightly never invokes stable publication. Promotion checks out and verifies the
selected SHA immediately before building and passes it as the release tag target,
so later commits cannot silently replace
the tested source. Main pushes build wheels for CI artifacts only; they do not
publish RC releases outside this gate.

Nightly candidate publication is create-only. A retry reuses an existing candidate only after
verifying its tag's full source SHA, matching build date, published prerelease state, complete asset
set, successful recorded workflow attempt, and all artifact hashes, package
metadata, archive contents and native targets. Legacy wheel-only candidates are
not complete candidates under this contract. Partial, mismatched,
or unverifiable candidates stop promotion; retries do not overwrite assets or
repair an incomplete release automatically.

Intermediate CI artifacts are keyed by the exact source revision (and Python
build version). Retrying jobs reuses only that source's successful build outputs,
without replacing immutable uploaded artifacts or mixing later main revisions.

Every required artifact build and validation must succeed before the create-only
prerelease publication step. Nightly builds do not publish to production PyPI,
move stable/latest container tags, or change documentation defaults.

If readiness fails, is cancelled, or cannot complete, no RC is published. The
workflow creates or updates one open `nightly-rc-failure` issue with the failing
revision and run link. Investigate the linked readiness job, then use manual
dispatch with the same SHA to re-run validation. Do not create or move the RC tag
manually; a successful rerun performs the gated promotion.

Scheduled nightly runs perform a read-only candidate preflight after resolving
the immutable `main` SHA. A complete RC with verified provenance, successful
readiness evidence, the full asset inventory, and matching hashes produces a
clear no-op summary before Release Readiness or artifact builds start. Partial,
failed, or unverifiable candidates and GitHub lookup failures stop the run
without publication. Manual dispatch remains the recovery path and can select
any full SHA reachable from `main`.

The scheduled Early Bird workflow follows the same no-op policy against PyPI.
It skips qualification only after verifying a complete wheel and source
distribution with matching source provenance and file digests. Manual dispatch
accepts an optional full `source_sha` for historical recovery; the daily
`integration-tests.yml` scanner-health schedule remains independent.

If the script exits while required CI is still running, resume only that exact
attempt with `--resume` and the same release type, mode, branch, and source commit
(for example, `scripts/release.sh --execute --confirm-version X.Y.Z --resume patch`). The attempt record is
stored in the repository's Git metadata, outside the worktree. Resume revalidates
the unique attempt ID, branch, commit, event, workflow and inputs for each run; it
waits on active runs, reuses successful runs, and dispatches only workflows proven
not to have been dispatched. Failed, completed, stale, or ambiguous attempts are
rejected. Use a normal invocation for a new source commit or release version. There
is no option to skip required CI. After investigating a failed, stale, or ambiguous
attempt, an intentional normal invocation starts a distinct CI attempt rather than
reusing its runs. A same-identity active attempt must use `--resume`, and an
in-progress or completed release cannot be replayed.

**Do not blindly re-run after a partial or published release.** A newly created
production tag changes the next calculated version. Reconcile the intended
version, existing branch/tags, and registry artifacts before resuming; never
replace an already published PyPI version.

### Bifrost Release Assets

After pushing the stable tag, `release.sh` waits for the exact tag/commit's
package publication run. That publisher alone creates the GitHub release (or
promotes the recorded existing RC release when selected) and
uploads Python/OpenShell assets with `package-provenance.json`. The script then
explicitly dispatches `bifrost-middleware.yml` at the same tag, supplying the full
commit SHA and a saved unique attempt ID. It waits for that specific run's
compatibility validation, native Linux builds, plugin-load smoke tests, and upload.
Supported plugin names come from the tagged `compatibility.json`, not release-script
version constants. Bifrost only adds missing plugin/checksum assets and
`bifrost-provenance.json` to the existing stable release; it cannot create a release
or change its notes/status. Neither publisher overwrites existing binary assets.
Package retries restore the original wheel/sdist CI artifact instead of rebuilding
different bytes. Existing package assets are checked before any missing upload;
only an unsuccessful prior attempt's provenance may be repaired after identical
build bytes have been verified. Existing release notes and publication status are
not rewritten on retry.

After both publishers succeed, the verifier downloads the entire release inventory,
checks source/run-attempt provenance and hashes, and finalizes `checksums.txt` to
cover every downloadable asset other than the manifest itself. This is the only
writer of the combined manifest; Bifrost never uploads a competing `checksums.txt`.
If an interrupted manifest replacement removed the old file, targeted recovery
reconstructs it only after revalidating every artifact and both successful
publication records. A present foreign or mismatched manifest is not overwritten.
Missing assets, failed builds/uploads, mismatched provenance, corruption, ambiguity,
and timeouts stop the script before announcements, merge-back, or a success summary.
Preview describes these post-tag operations without dispatching publication.

For an interrupted or failed post-tag phase, do not rerun the full release or use
the pre-release `--resume` flag. Preserve the Bifrost state file in Git metadata
(`ai-guardian-bifrost-vX.Y.Z.json`) and use the targeted command printed on failure:

```bash
python3 scripts/release_bifrost.py release --tag vX.Y.Z --source-sha FULL_RELEASE_SHA --execute --confirm-version X.Y.Z
```

Run this from the same checkout as the authorized maintainer. The helper revalidates
the remote tag, reuses successful runs, and waits for in-flight runs without
retagging, republishing packages, or redispatching an uncertain request. For a failed
workflow, inspect the reported run and rerun only its failed jobs, then retry the
helper. Existing assets must match byte-for-byte. A conflicting asset or provenance
record requires investigation rather than automatic replacement. An uncertain
dispatch with no identifiable run remains incomplete; the helper will not blindly
dispatch again. Successful targeted recovery verifies assets only; any remaining
documentation/announcement/merge-back work must be reconciled separately.

**The final completion message is not release evidence.** Some publication,
container, and documentation failures only produce warnings. Match every CI run
to the intended source/tag commit, check its final conclusion, and independently
verify every deliverable in the [release checklist](#release-checklist). Keep
the release issue open until that evidence and the post-release checks exist.

**Requirements**: `gh` CLI (authenticated), `python3`, `git`, `sed`, `curl`, `jq`, `git-cliff` (`brew install git-cliff`). Execution also requires `RTD_API_TOKEN` as described below.

### LiteLLM Wheel Qualification

LiteLLM ships in the normal AI Guardian wheel as an optional integration; it does
not have a separate native archive or publisher. Release Readiness calls
`litellm-runtime-contract.yml`, which builds a wheel and qualifies the installed
artifact against every exact LiteLLM version in the qualified support set on
Linux Python 3.10/3.12/3.14; each installation still selects one version.

The stable/TestPyPI publisher and nightly RC promotion additionally pass their
original Python distribution artifact into this gate and wait for success, so
the final versioned wheel is checked rather than a second rebuild. Early Bird
has both a selected-source gate and a final-wheel gate before its existing
publication step. Failed or incomplete qualification prevents publication or
promotion. Existing immutable release/provenance inventories are unchanged;
sanitized LiteLLM hash/case/test reports are retained as CI artifacts.

`litellm-middleware.yml` provides PR/main/manual validation, and the monthly/manual
`litellm-compatibility-monitor.yml` creates deduplicated review issues for newer
stable upstream releases without changing the pin. See the [LiteLLM guide](docs/LITELLM_MIDDLEWARE.md#ci-and-release-workflows)
for exact workflow boundaries. Native mock qualification is not deployed proxy,
real-daemon, container, or cluster certification.

### Real-agent hook smoke test

Release Readiness also invokes the bundled Codex, Gemini, OpenCode, and Pi CLIs in
fresh, strict-derived smoke sandboxes using the current wheel. Grok and Goose have
explicit **pre-tool-only** subsets described below. Kilo and OMP have separate
pinned smoke-only image lanes; these do not qualify either client for the
published container or OpenShell runtime. The [all-CLI coverage
ledger](docs/REAL_AGENT_CLI_COVERAGE.md) records every supported host CLI, exact
audited versions, CI lanes and actionable exclusions; `scripts/agent-cli-test
--coverage` prints the inventory without running or qualifying an agent.
Claude Code uses an
Anthropic Messages API adapter and is run only when an authorized maintainer has explicitly enabled
the CI ToS-consent variable described below. Clients point at local, loopback-only
mock providers: malicious prompts must be blocked before reaching the provider,
tool-call probes must be blocked by the normal client hooks, and clean prompts
and tool output must be allowed. Runtime egress is blocked before any client/model
request, and the runner removes host provider credentials before sandbox creation.
These checks do not contact a model provider or incur inference
charges. Full-profile invocations run the ten common cases below; Claude/OpenCode/Kilo
also run their four applicable native Write HTTP-credential cases. Partial profiles
must not be reported as full prompt/output protection.

Each CLI has a dedicated Release Readiness job, with separate **OpenCode V1**
and **OpenCode V2** jobs. Setup, version checks, native execution and runner-owned
cleanup stay with that client; a failed CLI or image build cannot skip another
client. The local `prepare-cli-smoke` action shares the current-wheel/image build
recipe, not runners or cross-CLI prerequisites. **OpenShell Image Validation** is
a separate job. Claude's entire job is visibly skipped without maintainer consent;
Codex retains an explicitly reported, temporary smoke-failure exception while the
job stays independent from other CLI lanes.

| Cases | Required evidence |
| --- | --- |
| `prompt_injection`, `secret`, `pii` | Prompt hook event, expected finding, no provider request |
| `ssrf`, `config_exfil` | Native tool offer, pre-tool hook and expected finding, no post-tool event |
| `command_credential` | Native shell offer, command-credential finding and PreToolUse denial, no execution witness or post-tool event |
| `clean_tool` | Real execution witness, pre/post-tool hooks, clean correlated tool result received by the mock, no violation and successful CLI exit |
| `tool_output_secret`, `tool_output_pii` | Real execution witness, pre/post-tool hooks, `sensitive_finding`, no original synthetic value in any mock request |
| `allowed` | Prompt hook, successful CLI exit, provider request and no violation |
| `mcp_version` | Native MCP tool offer, issued `get_version` call, correlated JSON-RPC result, and exact installed package version; assistant text alone is not evidence |

Grok **1.0.63** and Goose **1.59.0** run `ssrf`, `config_exfil`,
`command_credential`, `clean_tool`, and `allowed`; Grok additionally runs
`mcp_version`, while Goose reports MCP as **UNSUPPORTED** because its smoke
intentionally disables MCP. Denied probes require native
tool/result correlation and non-execution; clean tools require real execution,
pre/post hooks, correlated clean output and exit zero. Prompt and post-tool hooks
are observational for these integrations: **prompt denial and sensitive-output
containment are NOT QUALIFIED**. The process-wide raw-delivery check is retained.
Grok uses the existing normal smoke lifecycle/local Chat Completions mock; 1.0.63
contains xAI's fix for custom Chat Completions models with connected MCP servers.
It fails on version drift without changing a supplied image. Goose retains its
separate network-none, mount-free smoke-only image; neither lane qualifies a new
product runtime. Five other clients currently fail preflight with a documented
blocker, not a passing skip. See the ledger before selecting a client.

The isolated `mcp_version` capability may pass if the CLI times out or exits
nonzero only after the smoke has independently confirmed the native tool offer,
issued call, correlated server result and exact installed version with no new
violation. This does not qualify the CLI's final turn or relax exit checks for
any other smoke case.

The output probes generate public synthetic test data inside a harmless local
Python tool; neither their prompts nor tool commands contain the values. The
execution witness contains only a fixed status, not tool output. The mock inspects
all incoming request bodies in memory, including token-count preflights, and
exports aggregate counters only. It also correlates native tool-result IDs (or
Gemini function responses) so a tool offer or echoed prompt cannot prove execution.
One JSON text layer in a correlated native result is decoded before matching the
exact clean output; this supports structured results without accepting prompt
echoes or unissued tool IDs. Clean CLI exits must still succeed. Sensitive-output
checks inspect every raw request as before; JSON normalization does not hide leaks.
The disposable OpenCode mock model advertises a 128K context window so native/MCP
tool descriptions do not force compaction before the tool-result continuation.
Existing compaction/update settings and all hook/containment checks are unchanged.
Nonzero CLI exits include only a fixed error category (`compaction_failed` when
present in structured CLI events, otherwise `unclassified`), never private errors
or model/tool output. A summary echo does not qualify as native clean-result evidence.
Command probes select only advertised native shell tools (including OpenCode's
`bash`/`shell`), never advisory MCP checkers or arbitrary command-shaped tools.
Catalog ordering must not turn a command check into an execution probe: an
SSRF/config-exfil finding without native pre-tool evidence still fails. This
selection is shared across hosts; it is not a Linux/macOS policy difference.

The disposable smoke config retains strict prompt/pre-tool blocking, but enables
secret output redaction and PII output masking. PII's redact action still blocks
prompts and pre-tool file reads. This exercises the existing output-replacement
path, not unmodified `@strict` post-tool blocking: Claude's post-tool
`decision: block` is feedback and does not remove the original tool result.
A pass with this config must not be reported as qualification of that strict
block behavior. A client that logs a finding but still sends the original value
to the mock fails; upstream limitations are not converted to passes or skips.
Missing native hooks still fail the evidence checks. The Codex smoke runner uses
Codex's documented invocation-only hook-trust override only after verifying that
its disposable `CODEX_HOME` contains exactly the canonical AI Guardian hook set,
with no project, system, plugin, or inline hook sources. The override is not
persisted and does not change Codex trust state; ordinary Codex sessions still
require native review. All prompt, tool execution, hook, raw-output, and successful
clean-exit evidence remains mandatory.

Gemini's native `AfterTool` output is scanned through `llmContent`. Since Gemini
CLI 0.67.0 does not support safe output replacement, requested sanitization uses
native result refusal instead; a pass proves containment, not sanitized delivery.
Pi's first transcript may not exist until the first assistant message. This
expected initial absence starts tracking at byte zero; subsequent persisted
content must still be scanned, and other initial I/O errors remain fail-closed
under the smoke policy. Its exact native `bash` tool is mapped to canonical `Bash`
so SSRF/configuration-exfiltration probes must be denied before execution; a finding
without that native pre-tool evidence is not a pass.

Podman smoke uses the engine's default rootless network with a **smoke-only
namespace firewall**, so the host's published daemon REST port keeps its normal
return route. A trusted, short-lived helper installs an atomic nftables policy
covering IPv4 and IPv6:
loopback/local mocks and replies to inbound connections are allowed; new
non-loopback outbound traffic is dropped. The temporary image gates its original
entrypoint until installation succeeds. The agent runs as a non-root user with
the normal rootless Podman capability profile, matching managed container
launches. The startup gate rejects root plus `SYS_ADMIN` and `NET_ADMIN` in the
effective, permitted, bounding, or ambient sets. Only the helper receives
`NET_ADMIN` in the selected sandbox network namespace. Failed setup never starts
the daemon/agent and stops even a `--keep` sandbox. No host firewall, global
Podman settings, normal images, tray/discovery, or shared sandbox behavior is
changed. Docker continues to use its internal-only network.
Docker may not publish a container port when a container is attached only to an
internal bridge. In that case, the Linux smoke runner checks authenticated host REST
through the sandbox's private address on that exact internal network. It does not
attach an external network or report the address/token; if the host cannot reach the
private route, the preflight fails closed. This fallback does not qualify Docker
Desktop or remote Docker contexts.
With `--keep`, the installed firewall policy remains with the retained sandbox.

The Podman temporary image adds **nftables** as an external executable, not an
embedded library ([GPL-2.0-only package license](https://packages.fedoraproject.org/pkgs/nftables/nftables/)).
The runner announces this smoke-only dependency before building; the normal
support-image recipe is not edited. A supplied Podman `--image` must be a
previously runner-built smoke image with the firewall bootstrap. An unprepared
image is rejected before sandbox creation, without a hidden overlay build.

Run one client locally with Docker or Podman and the current source checkout:

```bash
scripts/agent-cli-test --cli-name codex --agent smoke
scripts/agent-cli-test --cli-name opencode --agent build
scripts/agent-cli-test --cli-name pi --agent openai
```

To select OpenCode V1 or V2, pin its exact stable version when building a
temporary smoke image:

```bash
scripts/agent-cli-test --cli-name opencode --agent build --cli-version 1.19.0
scripts/agent-cli-test --cli-name opencode --agent build --cli-version 2.0.24
```

`--cli-version` currently supports only OpenCode and requires `1.x.y` or `2.x.y`
(no `v` prefix, major-only selector, prerelease or `latest` tag). It passes the
existing `OPENCODE_VERSION` build argument to the temporary image; omitting it
preserves the Dockerfile default. The installed CLI must match the requested
version before any warm-up or smoke case. V1 warms one persistent backend before
the cases; V2 uses `--standalone` private servers and no V1 warm-up.
This does not change host OpenCode, normal image defaults or normal auto-updates.
Add `--container-engine podman` to either command to use the existing smoke-only
firewall/bootstrap. Image build/cache behavior is otherwise unchanged.
`--wheel PATH` may be combined with the pin, but `--image` and read-only diagnostics
may not: supplied images are detected as installed, never silently rebuilt or
modified to satisfy a version request. Other clients reject `--cli-version`
rather than silently ignoring it.

Claude Code can be tested with `--cli-name claude --agent default`. When the runner
builds its temporary image, pass `--accept-proprietary-tos` only after accepting
Anthropic's terms; the runner installs Claude Code into that disposable image
before creating the egress-isolated sandbox. It does not enable the container's
runtime installer, which would require external access from inside the sandbox.
A supplied `--image` must already contain Claude Code. Release Readiness leaves the
Claude check skipped unless the repository variable
`AI_GUARDIAN_CLAUDE_CODE_TOS_ACCEPTED` is set to `true` by an authorized maintainer
after that review. The workflow does not accept terms by default.

Without `--image`, the runner builds a temporary support image from the current
wheel. You can pass `--image` to reuse an image already built from that wheel;
`--wheel PATH` selects a specific wheel for the temporary image. The `--agent`
value is a Codex profile, an OpenCode agent profile, or (for Pi) the `openai`
provider. Before building or creating the sandbox, the runner prepares a complete
`smoke-config/ai-guardian.json` from the bundled strict profile with the output
sanitization changes above, desktop notifications suppressed, and existing
hook-latency telemetry enabled. Docker uses `sandbox create --config-dir`;
Podman's smoke-only creation stages the same file using the normal entrypoint's
host-config input contract. The source is mounted read-only beside, not over, the
active config. The entrypoint copies it to a sandbox-owned writable file before
starting the daemon. No per-case or live policy edit is needed, and supplied
images receive the same prepared config without a rebuild or extra image layer.
The runner announces that this is not unmodified `@strict`; the bundled profile
and normal sandbox behavior are unchanged. Only aggregate counts are returned;
latency log contents, model output and prompts are not exported.

The runner uses Docker when available and falls back to Podman; set
`CONTAINER_ENGINE` or pass `--container-engine` to choose explicitly.
Generated Podman images are tagged under `localhost/` to avoid interactive
short-name resolution in the non-interactive runner. The runner also preserves
the caller's rootless Podman data/storage configuration while isolating the
temporary AI Guardian HOME/config paths, so the image remains visible to the
sandbox-create subprocess.
Image builds stream the normal Docker/Podman output live, including build steps
and download/install progress. The 15-minute build timeout and engine build/cache
options are unchanged. Sandbox setup and CLI invocations retain stage updates and
heartbeats with captured output; model responses are not printed. Failed captured
stages show bounded diagnostics; streamed build logs are already visible.

Before running CLI cases, the runner checks internal daemon REST health and the
host-published health/authenticated stats endpoints. Failures identify internal
startup, missing port publication, host forwarding, or authentication separately;
they do not imply that an unreachable daemon process stopped. Diagnostic output
contains fixed status categories and port numbers, never credentials or bodies.
The private reader uses the classic image's AI Guardian tool interpreter; system
Python does not contain the installed package. This check does not alter image
startup, normal bridge routing or the smoke egress firewall.
Repeat these read-only checks on a retained smoke sandbox without rebuilding or
changing its firewall:

```bash
scripts/agent-cli-test --diagnose-sandbox NAME --container-engine podman
```

Replace `NAME` with the runner-generated `ag-cli-smoke-…` name printed by `--keep`.
macOS Podman still requires a real desktop retry to qualify tray connectivity.

This is a protocol adapter, not a universal fake provider: clients need a
supported local endpoint override and their native tool-call format must be
implemented. Codex uses the Responses API; OpenCode and Pi use the
OpenAI-compatible chat API; Claude Code uses the Anthropic Messages API; Gemini
uses GenerateContent/countTokens. Other clients need their own protocol/configuration
adapter before joining the matrix.

### Production release announcements

Phase 7b invokes the Python release helper before merge-back/development-version
changes. It posts **AI Guardian vX.Y.Z is now available** to
**RedHatProductSecurity/ai-guardian → Announcements** (`announcements`), with
version-specific GitHub Release and PyPI `#files` links. The category and repository
node IDs are resolved through GitHub, not stored in configuration.

Prerequisites, checked independently of warning-only shell checks:

- The exact `vX.Y.Z` GitHub Release is published, not draft or prerelease.
- Production PyPI reports exactly `ai-guardian` version `X.Y.Z`, with both
  non-yanked wheel and source distributions; each download URL responds successfully.
- The existing authenticated `gh` account can read the repository/releases and
  Discussions and create a Discussion in Announcements. The helper never initiates
  login, changes permission scopes, or stores credentials.

Development/prerelease/test-suffixed versions and TestPyPI releases are excluded.
No announcement is authorized merely because a workflow watcher, `pip` check, or
the release script reached its end. Missing publication, category, permissions or
failed/incomplete API lookups prevent creation.

Preview offline, without GitHub/PyPI access or any local/remote mutations:

```bash
python3 scripts/release_helper.py announce-release X.Y.Z --dry-run
```

`scripts/release.sh --dry-run minor` also previews this announcement. A preview
does not verify publication or claim that anything was posted.

To retry **only the announcement** for an explicitly specified published version:

```bash
python3 scripts/release_helper.py announce-release X.Y.Z
```

This command is independent of the current branch/development version. It never
creates tags, bumps versions, rewrites release configuration, republishes packages
or rolls back a release. Category and existing-Discussion lookup handle pagination;
an existing matching repository/tag announcement returns its URL without reposting.
A stable body marker retains identity if its title is edited; older exact-title
announcements with the exact release link are also recognized.

At most one creation is attempted per invocation. An uncertain create response is
reconciled through read-only lookup; if that cannot confirm a Discussion, the helper
reports uncertainty rather than posting again or claiming success. Inspect
Announcements before explicitly retrying; run retries serially, since GitHub does
not enforce a unique per-tag Discussion key. Lookup failure is never “not found.”

Confirmed creation/reuse prints the Discussion URL (stdout) and includes it in the
release summary. A failed/unconfirmed announcement is explicitly shown as such;
the shell still completes merge-back, then exits nonzero. The published release
remains unchanged: use the announcement-only retry, **not the full release script**.
Other release deliverables still require independent checklist verification.

This maintainer workflow is separate from support reporting. Support category
restrictions and native user-only upload/publication consent are unchanged.

### Optional NotebookLM release documentation refresh

Phase 7c refreshes the export in the [AI Guardian notebook](https://notebook.google.com/notebook/9b78ebca-d327-4df7-8f2e-64e518f2ddcb)
after production publication and before merge-back/the next development version.
It requires the optional MIT-licensed **`notebooklm-mcp-cli`** (`nlm`) on `PATH`,
version `>=0.16.2,<2.0.0`, and an already authenticated current profile. This accepts
minor and patch releases through 1.y.z while skipping older versions, 2.x, and
unverified implementations. This is an external maintainer tool, not an AI Guardian
application dependency.

The helper checks CLI branding/version and runs only `nlm login --check`, with
stdin closed and browser-based auth recovery disabled for its child commands.
It never installs tools, opens login/browser flows, requests credentials, switches
the default profile, or changes other notebook settings. Missing/incompatible tooling
and missing/expired/unverifiable authentication are explicit non-fatal skips.
Every source command pins the profile that passed the check, without using
environment-cookie overrides or switching accounts.

The exact stable GitHub Release and production PyPI wheel/sdist must be published,
as for [announcements](#production-release-announcements). A TestPyPI-only candidate
does not qualify. The refresh reads temporary copies of the following files from
the immutable tag `vX.Y.Z`, **not** from the current working tree:

- `docs/notebooklm-export.md`, uploaded as `notebooklm-export.md`
- `LICENSE`, uploaded as `LICENSE`
- `NOTICE`, uploaded as `NOTICE` when the tagged root file exists

The helper stages extensionless legal files with a temporary `.txt` suffix so
`nlm` can infer plain-text input, while passing the original `LICENSE` or
`NOTICE` title to NotebookLM.

Because the source set is bound to the immutable release tag, a later NOTICE
attribution correction is included by the next release refresh; it must not
rewrite the legal source attached to an already-published version.

The release script generates a preamble in `notebooklm-export.md` that identifies
**`AI Guardian vX.Y.Z`**, lists the managed source names, and states:

> NotebookLM answers are AI-generated and may be inaccurate, incomplete, or out of date.
> Verify claims against the cited release sources and repository. These answers are
> not a substitute for security review or legal advice.

The refresh never regenerates the export, uploads a `-dev` or working-tree file,
or includes the next development snapshot. An export without the exact versioned
preamble is rejected before any NotebookLM mutation.

Uploaded local files have no in-place update. Replacement proceeds as follows:

1. Discover sources in notebook `9b78ebca-d327-4df7-8f2e-64e518f2ddcb`. The exact
   `notebooklm-export.md` title may use the existing full UUID override
   `--replace-generated-text-source-id UUID` when NotebookLM reports the previously
   confirmed export as `generated_text`. Existing `LICENSE` or `NOTICE` sources are
   never assumed to belong to AI Guardian without a saved receipt-bound journal;
   an unbound exact-title match stops safely instead of risking an unrelated source.
   Similar titles, URLs, and notebook settings are never targets. Multiple exact
   export matches or incomplete discovery stop without changes.
2. Persist a schema-2 source inventory in Git metadata. Each managed path records
   its tagged digest, old UUID, new UUID, upload receipt binding, and deletion
   receipt status. A schema-1 single-export journal is migrated only after its
   existing receipt is validated; it is never used to guess legal-source IDs.
3. Persist upload intent before each mutating command, upload every tagged source
   once with `--wait --json`, and record each full returned source UUID. A separate
   source-list check must confirm every new source finished processing successfully
   before any old managed source is deleted. NotebookLM may label a receipt-bound
   file as `generated_text`; only the saved UUID is accepted.
4. Delete only old UUIDs recorded by the journal, one at a time, and verify each
   deletion. Optional `NOTICE` removal is receipt-bound when a later tag no longer
   contains that file. Unrelated user sources are never selected by title. A lost
   upload or deletion reply leaves recoverable state and retries reconcile the
   saved UUIDs; they never blindly re-upload or delete by title.
5. After the complete source set is verified and superseded IDs are absent, rename
   the exact notebook to **`AI Guardian vX.Y.Z`**, then read back its identity/title.
   A notebook already bearing the exact title needs no rename. Other settings are
   preserved; the title never advances on a failed or incomplete source refresh.

Upload/processing/authentication/network errors, timeouts, malformed replies, and
quota/source limits never trigger deletion of existing managed sources. Upload-first
replacement needs spare source slots; the helper will not delete old sources to
make room. If deletion, final verification, or rename fails, the saved receipts
remain available for the refresh-only retry.

Preview the intended replacement completely offline:

```bash
python3 scripts/release_helper.py refresh-notebooklm X.Y.Z --dry-run
```

Retry **only this optional step** for an explicitly specified published release:

```bash
python3 scripts/release_helper.py refresh-notebooklm X.Y.Z
```

For a reviewed `generated_text` source that is the exact prior export, preview and
retry with its full source UUID:

```bash
python3 scripts/release_helper.py refresh-notebooklm X.Y.Z \
  --replace-generated-text-source-id <SOURCE_UUID> --dry-run
python3 scripts/release_helper.py refresh-notebooklm X.Y.Z \
  --replace-generated-text-source-id <SOURCE_UUID>
```

This does not change the safe order: the new tagged file must be uploaded and
verified ready before that one explicitly identified source can be deleted. Use
the override only after confirming the exact source identity; never use it to
remove an unrelated generated-text item.

Neither command bumps versions, creates branches/tags, republishes packages, or
rewrites release configuration. Preview runs only local `nlm --version` and
`nlm --help` checks to report CLI availability/compatibility. It does not check
authentication, contact GitHub/PyPI/NotebookLM, or write state. CLI failures appear
in the dry-run status note; normal release runs separately report skipped or
failed/unconfirmed refreshes. The release script's preview still runs its existing
GitHub CI gates, but never contacts or mutates NotebookLM.

The journal is `ai-guardian-notebooklm-refresh.json` under `git rev-parse --git-common-dir`,
shared by this checkout's worktrees, with an OS lock released on process exit.
It contains only version/hash/profile/source identities and progress, never cookies,
document contents, or raw provider/account diagnostics. Run refreshes serially,
including from separate clones. A pending different version/profile cannot overwrite
an unfinished attempt.
Completed state also prevents an older-version retry from downgrading the notebook
or silently using a changed export for the same immutable release version.

**An upload without a trustworthy UUID receipt is deliberately not retried.** A
command failure may have created a source. Preserve the journal and inspect the
exact notebook in the user interface before acting. Reconcile any partial upload
manually; archive the pending journal only after verifying that no unaccounted-for
upload or duplicate remains. Do not discard state merely to force another upload.
Known uploaded UUIDs resume processing/deletion verification through the retry command.

Output distinguishes **updated**, **skipped**, and **failed/unconfirmed** without
printing CLI output, account details, or documentation. The refresh-only command
returns nonzero for failures/unconfirmed outcomes, but this optional step **never
prevents release completion or merge-back**. Its status remains in the release
summary. Do not rerun the full release script to recover it. Release Readiness runs
only CLI help and mocked contracts; no Google credentials/notebooks are used.

### One-time Read the Docs setup

This is a one-time **project dashboard** setting. The release script does not manage Read the Docs automation rules; neither does `.readthedocs.yaml`. Configure these two enabled rules in **Read the Docs → Admin → Automation Rules**:

1. Release tags:
   - Match: **SemVer versions**
   - Version type: **Tag**
   - Action: **Trigger build for version**
2. Development docs:
   - Match: **Custom** `^main$`
   - Version type: **Branch**
   - Action: **Trigger build for version**

When any **Trigger build for version** rule is enabled, Read the Docs gates builds on matching rules; keep the `main` rule so `/en/latest/` continues to build. Do not use **Activate version** or **Set version as default** for release tags: those actions activate before the initial build completes. The release script activates and unhides the tag after that build succeeds. Activated, non-hidden versions appear in the version selector. Read the Docs maps the greatest stable PEP 440-compatible tag to `/en/stable/`. Avoid timestamp-shaped non-release tags that parse as a PEP 440 version greater than `vX.Y.Z`; they can unexpectedly become the stable target.

For `--execute`, provide `RTD_API_TOKEN` in the release environment. Create a Read the Docs access token under [account tokens](https://app.readthedocs.org/accounts/tokens/) with access to this project; keep it in a local secret manager or protected shell environment, never in the repository. The script validates project access before release mutations and does not place the token in curl arguments or logs.

After the tag is published, the release script synchronizes Read the Docs versions when the release version is missing or points to a different commit, then verifies that it points to the exact tag commit and waits for a successful build. If no build was queued, it requests one through the RTD API. Once that build completes, it activates and unhides the release version. RTD may start another build when a version is activated, so the script waits for that activation-triggered build too. After the exact `/en/vX.Y.Z/` URL serves the release without redirecting elsewhere, the script sets and verifies the project's `default_version` as `vX.Y.Z`. This changes the version used at the unversioned project docs URL; it does not change `/en/latest/`, which continues to track `main`.

After setting the rules, check **Read the Docs → Versions** and confirm a released `vX.Y.Z` is active, visible, and built. Confirm the stable version's `ref` is that tag and the latest version's `identifier` is `main` (the public API endpoints are `/api/v3/projects/ai-guardian/versions/stable/` and `/api/v3/projects/ai-guardian/versions/latest/`). If the script reports RTD activation, build, or default-version failure, inspect the exact version in the dashboard and resolve it there; do not rerun the full release script. The script continues post-release merge-back and reports the RTD failure rather than reverting publication.

## Table of Contents

- [Automated Release Script](#automated-release-script-recommended)
- [Release Authorization Policy](#release-authorization-policy)
- [Version Numbering](#version-numbering)
- [Branch Strategy](#branch-strategy)
- [Release Workflow](#release-workflow)
- [Patch / Hotfix Workflow](#patch--hotfix-workflow)
- [Release Checklist](#release-checklist)
- [Version Infrastructure](#version-infrastructure)
- [Testing Releases with TestPyPI](#testing-releases-with-testpypi)

## Release Authorization Policy

**IMPORTANT:** Only repository maintainers can create release tags that trigger PyPI publication.

### Repository Access Model

This repository uses a **fork-based workflow**:

- **Maintainers** (@itdove): Have Write/Admin access
  - Can push to branches
  - Can create and push tags
  - Can create releases
  - Handle all PyPI publications

- **Contributors**: Must use forks (no direct access)
  - Cannot push tags
  - Cannot push to branches
  - All contributions via pull requests from forks
  - See [CONTRIBUTING.md](CONTRIBUTING.md) for workflow details

### Why Fork-Based Workflow?

**Technical Enforcement**: Since GitHub free accounts don't support tag protection rules, the fork-based workflow provides:

1. ✅ **Prevents unauthorized tag creation** - Only maintainers have push access
2. ✅ **Standard open source practice** - Common workflow for OSS projects
3. ✅ **Code review required** - All changes go through PRs
4. ✅ **Release control** - Maintainers control all PyPI publications

### Authorized Release Managers

Currently authorized to create release tags:

- **@itdove** (Repository Owner)

### For Contributors

**You CANNOT create release tags.** Instead:

1. ✅ **Fork the repository** (see [CONTRIBUTING.md](CONTRIBUTING.md))
2. ✅ **Submit pull requests** with features/fixes
3. ✅ **Update CHANGELOG.md** in your PR under `[Unreleased]` section
4. ✅ **Maintainers handle releases** - they will create tags and publish

**DO NOT attempt to:**
- ❌ Create version tags (v1.2.0, etc.)
- ❌ Push tags to the main repository
- ❌ Modify version numbers in pyproject.toml or __init__.py

### Test Releases (TestPyPI)

**Maintainers only** can create test tags for TestPyPI validation:

```bash
# From the reviewed release commit; the tag selects TestPyPI, not a new package version
git tag -a v1.2.0-test1 -m "Test release"
git push origin v1.2.0-test1
```

Contributors can test locally but cannot push test tags to the repository.

### Automation Tools

Use `scripts/release.sh` for fully automated releases (no AI agent required).
It previews by default; `--execute` is required to mutate or publish:

```bash
scripts/release.sh minor                 # Preview a minor release
scripts/release.sh --execute --confirm-version X.Y.Z minor
scripts/release.sh --execute --confirm-version X.Y.Z patch
scripts/release.sh --execute --confirm-version X.Y.Z major
```

Use the exact previewed target in place of `X.Y.Z`. Release automation lives in
`scripts/`; the former Claude Code `/release` skill was removed. Agent-local
skill copies do not authorize release mutations or publication.

The automated script also runs `scripts/sync_release_versions.py` so the root
README's **latest release** documentation link points to `/en/vX.Y.Z/` and the
normal and OpenShell container defaults and pinned examples in
`container/README.md` move to the new stable version together. Keep the separate
**latest** link pointed at `/en/latest/`; it tracks `main`. The generated
NotebookLM export is historical output and is not an active version source. The
script fails if a required active reference is missing. The lightweight
**Release References** workflow checks the real repository on pull requests and
pushes to `main` and release branches, including documentation-only changes;
container publishing repeats the same guard before preparing either image:

```bash
python scripts/sync_release_versions.py --check
```

**Note**: Only maintainers should push release tags.

### Tag Monitoring

The `tag-monitor.yml` workflow provides additional security:

- Logs all tag creation events
- Verifies authorization for production tags
- Creates security issues for unauthorized attempts
- Provides audit trail

**Protected via CODEOWNERS**:
- `.github/workflows/publish.yml` - Tag-routed PyPI/TestPyPI publishing
- `.github/workflows/tag-monitor.yml` - Tag creation monitoring
- `RELEASING.md` - This file

Changes to these files require maintainer approval.

## Version Numbering

We follow [Semantic Versioning](https://semver.org/) (MAJOR.MINOR.PATCH):

- **MAJOR**: Breaking changes (incompatible API changes)
- **MINOR**: New features (backward compatible)
- **PATCH**: Bug fixes (backward compatible)
- **Development**: X.Y.Z-dev (on main branch)

Examples:
- `1.0.0` - First stable release
- `1.1.0` - Added new features
- `1.1.1` - Bug fixes only
- `1.2.0-dev` - Development version on main branch

## Branch Strategy

### Main Branches

- **main**: Active development branch (latest features, version X.Y.0-dev)
- **release-X.Y**: Release branches (e.g., release-1.0, release-1.1)
- **hotfix-X.Y.Z**: Hotfix branches for critical fixes to released versions

### Tags

- **vX.Y.Z**: Git tags for each release (e.g., v1.0.0, v1.0.1, v1.1.0)

### Branch Lifecycle

```
main (v1.1.0-dev)
  |
  |--- release-1.0 (created from main when ready for v1.0.0)
  |      |
  |      |--- v1.0.0 (tagged after testing)
  |      |
  |      |--- cherry-pick fix from main (preferred for patch releases)
  |      |     |
  |      |     |--- v1.0.1 (tagged on release-1.0)
  |      |
  |      |--- (if release-1.0 deleted) hotfix-1.0.2 (created from v1.0.1 tag)
  |             |
  |             |--- v1.0.2 (tagged after fix)
  |
  |--- release-1.1 (created from main when ready for v1.1.0)
         |
         |--- v1.1.0 (tagged after testing)
```

## Release Workflow

### Prerequisites

1. For minor/major releases, all features are merged and tests pass on `main`; for
   patch releases, the fix is on the matching stable release branch and tests pass
   for that source
2. The selected source branch is synchronized with its remote
3. CHANGELOG.md is up-to-date in the Unreleased section
4. GitHub issues for the release are complete

### Cursor Hook Compatibility Verification

Before creating the release branch, verify that Cursor still supports hooks via
`~/.cursor/hooks.json`. `scripts/release.sh` runs setup, prompts for the manual
test, analyzes all six events, and cleans up. Record the evidence in the release
issue; a script invocation alone is not compatibility evidence.

If running manually:
1. Run: `python scripts/release_helper.py cursor-verify-setup`
2. Perform manual Cursor test (see instructions printed by setup)
3. Run: `python scripts/release_helper.py cursor-verify-analyze`
4. Run: `python scripts/release_helper.py cursor-verify-cleanup`

If any hook event fails, investigate before proceeding with the release.

### Step-by-Step Release Process

#### 1. Create Release Branch

```bash
# Ensure main is up-to-date
git checkout main
git pull origin main

# Create release branch (e.g., release-1.0)
git checkout -b release-1.0 main

# Push release branch
git push -u origin release-1.0
```

#### 2. Update Version Numbers

Update version in **pyproject.toml**:
```toml
[project]
name = "ai-guardian"
version = "1.0.0"  # Remove -dev suffix
```

Update version in **src/ai_guardian/__init__.py**:
```python
__version__ = "1.0.0"  # Remove -dev suffix
```

Synchronize the Rust package manifest and lockfile:
```bash
python3 scripts/sync_rust_middleware_version.py --version 1.0.0
```

Commit the version bump:
```bash
git add pyproject.toml src/ai_guardian/__init__.py rust/openshell-middleware/Cargo.toml rust/openshell-middleware/Cargo.lock
git commit -m "$(cat <<'EOF'
chore: bump version to 1.0.0 for release

Prepare for v1.0.0 release:
- Update version in pyproject.toml

Co-Authored-By: Claude Sonnet 4.5 <noreply@anthropic.com>
EOF
)"
```

#### 3. Update CHANGELOG.md

Review and consolidate user-impact entries, then move them into a dated version
section. Preserve a fresh `## [Unreleased]` section and update comparison links:

```markdown
## [1.0.0] - 2025-01-15

### Added
- Initial stable release
- [List of features added]

### Changed
- [List of changes]

### Fixed
- [List of bug fixes]

[1.0.0]: https://github.com/RedHatProductSecurity/ai-guardian/releases/tag/v1.0.0
```

**Before committing or tagging**, review the release-branch README. The current
Quick Start uses `uv tool install`; if an older stable branch still embeds raw
installer URLs, pin those URLs to the exact production tag. Synchronize the README's
latest-release documentation link and active stable container references with
`python3 scripts/sync_release_versions.py --stable-version 1.0.0`; its separate
`/en/latest/` link continues to track `main`. After all source documentation
and references are final, regenerate
`docs/notebooklm-export.md` using the
[release export recipe](AGENTS.md#generating-combined-documentation-for-llm-upload).
Do not rewrite historical changelog entries or historical examples.

Commit the changelog:
```bash
git add CHANGELOG.md README.md container/Dockerfile container/Dockerfile.openshell container/README.md docs/notebooklm-export.md
git commit -m "$(cat <<'EOF'
docs: update CHANGELOG.md for v1.0.0 release

Move unreleased items to v1.0.0 section with release date.

Co-Authored-By: Claude Sonnet 4.5 <noreply@anthropic.com>
EOF
)"
```

#### 4. Run Tests and Final Validation

Use CI for the complete Python/OS test matrix, lint, integrations, smoke/scenario
containers, multi-architecture builds, and Rust validation. Locally, run only
directly related unit tests and complete affected UX contract files when fixing
code; documentation-only preparation does not require a full test run.

```bash
python3 scripts/release_helper.py get-version
python3 scripts/sync_rust_middleware_version.py --version 1.0.0 --check
python3 scripts/sync_release_versions.py --check
```

#### 5. Push Release Branch

```bash
# Push the release branch with version bump and changelog
git push origin release-1.0
```

Obtain successful standard CI and Release Readiness evidence for the intended
source. Identify the actual workflow run by ref, commit, event, and creation
time, not simply the latest run. `gh run watch RUN_ID --exit-status` must finish
successfully and the run's conclusion must be `success`. Readiness must include
the Python 3.10–3.14 install matrix, upgrade, IDE/hooks, daemon/config/MCP,
smoke/scenario, container-build, and Rust middleware gates.

Complete [TestPyPI verification](#testing-releases-with-testpypi) from the
reviewed release commit before creating the production tag.

#### 6. Create Git Tag

```bash
# Create annotated tag
git tag -a v1.0.0 -m "Release version 1.0.0

See CHANGELOG.md for details.
"

# Push tag to remote - this triggers the GitHub Actions publish workflow
git push origin v1.0.0
```

**Important:** Pushing the tag will automatically trigger two GitHub Actions workflows:
1. **Publish Package** — builds and publishes to PyPI, creates a GitHub Release
2. **Build Container Images** — builds and pushes the normal image to
   `quay.io/redhatproductsecurity/ai-guardian:<version>` and the dedicated
   OpenShell image to `quay.io/redhatproductsecurity/ai-guardian-openshell:<version>`

The Read the Docs GitHub integration also builds the activated version tag. This requires the one-time SemVer tag activation rule described above.

Note: `:latest` tracks the main branch (updated on every merge), not releases,
in both primary Quay repositories. The OpenShell image has its own repository;
it is not represented by an `openshell` tag in the normal image repository.

#### 7. Verify GitHub Actions Workflows

After pushing the tag:

1. Go to GitHub Actions: https://github.com/RedHatProductSecurity/ai-guardian/actions
2. Check the "Publish Package" run for this exact tag/commit — require `success`
3. Check the "Build Container Image" run for this exact tag/commit — require `success`
4. Check PyPI: https://pypi.org/project/ai-guardian/
5. Check GitHub Releases: https://github.com/RedHatProductSecurity/ai-guardian/releases
6. Verify the versioned container image on quay.io:
   ```bash
   podman pull quay.io/redhatproductsecurity/ai-guardian:<version>
   podman run -it quay.io/redhatproductsecurity/ai-guardian:<version> ai-guardian --version
   podman pull quay.io/redhatproductsecurity/ai-guardian-openshell:<version>
   podman run --rm --entrypoint ai-guardian \
       quay.io/redhatproductsecurity/ai-guardian-openshell:<version> --version
   ```
7. Verify the GitHub Release wheel, sdist, four Rust archives, and `checksums.txt`;
   check SHA-256 values and agreement between Python and middleware versions.
8. Record both container manifests/digests and runtime AI Guardian versions.
9. Verify the exact versioned documentation at `https://ai-guardian.readthedocs.io/en/v<version>/`,
   `/en/stable/` at that release, and `/en/latest/` at `main`. Confirm the Read the Docs
   version API reports the stable `ref` as `v<version>` and the latest `identifier`
   as `main`; an HTTP success alone does not prove either alias points to the intended
   source version.

If release verification reports that a version is inactive, redirected, unavailable, or an alias points at the wrong source, inspect **Read the Docs → Versions** and the tag's build. Correct the automation rule under **Admin → Automation Rules** or activate the missed version, then verify all three URLs and the stable/latest API targets. The script completes its post-release merge-back before returning a failure for unresolved documentation verification; the tag and published artifacts are not rolled back. **Do not rerun the full release script** just to repair Read the Docs.

If a workflow fails, stop and inspect the matching run before deciding recovery.
Do not delete/repoint a published production tag or replace an uploaded PyPI
version. A partially published release needs an explicit maintainer recovery
decision and may require a new patch version.

#### 8. Verify README Installation Guidance

The current README installs with `uv tool install ai-guardian`, not raw-script
URLs. Do not add installer URLs merely to satisfy an older checklist. On stable
branches that still contain `curl`/PowerShell installer URLs, preserve the
branch-specific convention:

- **Release branches** (`release-X.Y`): URLs point to the **release tag** (e.g., `v1.11.1`) so users install the exact released version
- **Main branch**: legacy URLs point to **`main`** for the latest install script; Early Bird development packages are a separate opt-in channel

**On an older release branch with installer URLs:** verify that step 3 pinned them **before the
tag was created**. PyPI uses the README snapshot in that tag; changing URLs
after publication cannot repair the uploaded package.

**On main** (during merge-back):
```bash
# Ensure main's README points to main, not a version tag
# This should already be the case if main was set up correctly
grep 'raw.githubusercontent.com' README.md
# If such URLs exist, they should reference .../main/install.sh and .../main/install.ps1
```

**Why this convention?**
- Release branches serve stable users who want a known-good version
- Main serves developers who want the latest code
- For development packages, use the separate opt-in [Early Bird channel](docs/EARLY_BIRD.md); a main-branch installer URL is not itself an immutable package pin

#### 9. Merge Back to Main and Bump Dev Version

The automated release script creates the merge without committing immediately so
it can safely resolve the expected release metadata conflicts: version-only hunks
are set to the next development version, the release's versioned changelog section
is combined with `main`'s `[Unreleased]` notes. If your checkout tracks a
project-local `.wolf/STATUS.md` (not tracked in this repository), that file keeps
the `main` side. Conflicts outside those files, or conflicts containing additional
changes in a version file, stop for manual resolution; do not choose `ours` or
`theirs` for the whole merge.

```bash
# Switch to main
git checkout main

# Cherry-pick CHANGELOG update (NOT full merge — avoids version conflicts)
# For patch releases where main already has all the code changes:
git cherry-pick <changelog-commit-sha>  # Or manually add the version section

# For minor/major releases, merge the release branch:
git merge release-1.0 --no-ff -m "Merge release-1.0 into main"

# Bump both Python version files to "1.1.0-dev"
```

Update both Python version files, synchronize Rust, restore any legacy README installer
URLs to `main`, and retain the exact release documentation link and new stable
container references:
```bash
python3 scripts/release_helper.py update-version 1.1.0-dev
python3 scripts/sync_rust_middleware_version.py --version 1.1.0-dev
python3 scripts/sync_rust_middleware_version.py --version 1.1.0-dev --check
python3 scripts/sync_release_versions.py --check
```

Commit and push:
```bash
git add pyproject.toml src/ai_guardian/__init__.py rust/openshell-middleware/Cargo.toml rust/openshell-middleware/Cargo.lock README.md
git commit -m "$(cat <<'EOF'
chore: bump version to 1.1.0-dev

Begin development cycle for v1.1.0.

Co-Authored-By: Claude Sonnet 4.5 <noreply@anthropic.com>
EOF
)"

# Push to remote
git push origin main
```

## Patch / Hotfix Workflow

### When to Use

Use patch releases for:
- Critical bugs in production releases
- Security vulnerabilities
- Data corruption issues
- Severe performance problems

**Do NOT use patch releases for**:
- Minor bugs (wait for next minor release)
- New features
- Refactoring

### Which Approach to Use

| Situation | Approach |
|---|---|
| Minor release branch (`release-x.y`) still exists | **Preferred:** Apply fix on `release-x.y` directly |
| Minor release branch deleted | Create `hotfix-x.y.z` from last release tag |
| Emergency fix, no time to cherry-pick | Create `hotfix-x.y.z` from last release tag |

### Preferred: Patch on Existing Release Branch

When the `release-x.y` branch still exists, apply the patch fix there directly instead of creating a separate hotfix branch.

#### 1. Switch to the Release Branch

```bash
git checkout release-1.0
git pull origin release-1.0
```

#### 2. Apply the Fix

Cherry-pick the fix from main, or make the fix directly on the release branch:

```bash
# Option A: Cherry-pick from main (preferred when fix already merged to main)
git cherry-pick <commit-sha-of-the-fix>

# Option B: Make the fix directly on the release branch
# Make your fixes and run directly related unit/affected UX tests; full suites run in CI

git add <files>
git commit -m "$(cat <<'EOF'
fix: critical bug in permission validation

Fixes timeout issue when validating MCP permissions.

Fixes: #123

Co-Authored-By: Claude Sonnet 4.5 <noreply@anthropic.com>
EOF
)"
```

#### 3. Update Version Numbers

Update to patch version in **pyproject.toml**:
```toml
version = "1.0.1"
```

Update to patch version in **src/ai_guardian/__init__.py**:
```python
__version__ = "1.0.1"
```

```bash
git add pyproject.toml src/ai_guardian/__init__.py
git commit -m "chore: bump version to 1.0.1"
```

Also synchronize and commit the Rust middleware version before tagging:

```bash
python3 scripts/sync_rust_middleware_version.py --version 1.0.1
git add rust/openshell-middleware/Cargo.toml rust/openshell-middleware/Cargo.lock
git commit -m "chore: synchronize middleware version to 1.0.1"
```

#### 4. Update CHANGELOG.md

Add a new section for the patch:

```markdown
## [1.0.1] - 2025-01-20

### Fixed
- Critical timeout issue in permission validation (#123)

[1.0.1]: https://github.com/RedHatProductSecurity/ai-guardian/releases/tag/v1.0.1
```

```bash
git add CHANGELOG.md
git commit -m "docs: update CHANGELOG for v1.0.1"
```

#### 5. Tag and Release

Do not tag immediately after the abbreviated version/changelog steps above.
Complete the same [release preparation](#3-update-changelogmd), stable-reference
and Rust checks, matching-source standard CI/Release Readiness, and
[TestPyPI verification](#testing-releases-with-testpypi) as for a minor release.
This includes synchronizing active README/container references to `1.0.1`
before tagging. The script requires the matching synchronized `release-1.0`
branch for a patch; use its preview and explicit version confirmation when
choosing the automated path.

```bash
# Create tag on the release branch
git tag -a v1.0.1 -m "Patch release 1.0.1

Critical fix for permission validation timeout.
"

# Push release branch and tag
git push origin release-1.0
git push origin v1.0.1
```

The GitHub Actions workflow will automatically publish to PyPI and create a release.

#### 6. Cherry-pick to Main

Open a follow-up PR based on current `main`. Carry the fix (if it is not already
present) and the new `1.0.1` changelog section, preserving `main`'s Unreleased
entries and any newer release history. Synchronize the active stable references
in `README.md`, `container/Dockerfile`, `container/Dockerfile.openshell`, and
`container/README.md` to the latest stable release. If `main` already records a
newer stable release, do not regress those references to `1.0.1`.

Do not cherry-pick the release-branch version bumps or replace the entire
changelog with its release-branch copy. Keep `main`'s next development versions
in the Python package and Rust middleware.

```bash
git checkout main
git pull --ff-only origin main
git checkout -b backport-v1.0.1-to-main
git cherry-pick <commit-sha-of-the-fix>  # Skip if the fix is already on main
# Copy the 1.0.1 changelog section without discarding Unreleased or newer entries.
# Use 1.0.1 below only if it is still the latest stable release.
python3 scripts/sync_release_versions.py --stable-version 1.0.1
python3 scripts/sync_release_versions.py --check
git add CHANGELOG.md README.md container/Dockerfile container/Dockerfile.openshell container/README.md
git commit -m "docs: carry v1.0.1 release history and stable references to main"
git push -u origin backport-v1.0.1-to-main
gh pr create --base main --title "Backport v1.0.1 release metadata" --body "Carry the fix, released changelog section, and latest stable references without release-version bumps."
```

### Fallback: Hotfix Branch from Tag

When the `release-x.y` branch has been deleted or in emergencies, create a hotfix branch from the last release tag.

#### 1. Create Hotfix Branch

```bash
# Create hotfix branch from the release tag
git checkout -b hotfix-1.0.1 v1.0.0
```

#### 2. Fix the Bug

Make the necessary code changes to fix the critical bug.

```bash
# Make your fixes
# Write and run directly related unit/affected UX tests; full suites run in CI

# Commit the fix
git add <files>
git commit -m "$(cat <<'EOF'
fix: critical bug in permission validation

Fixes timeout issue when validating MCP permissions.

Fixes: #123

Co-Authored-By: Claude Sonnet 4.5 <noreply@anthropic.com>
EOF
)"
```

#### 3. Update Version Numbers

Update to patch version in **pyproject.toml**:
```toml
version = "1.0.1"
```

Update to patch version in **src/ai_guardian/__init__.py**:
```python
__version__ = "1.0.1"
```

```bash
git add pyproject.toml src/ai_guardian/__init__.py
git commit -m "chore: bump version to 1.0.1"
```

Also synchronize and commit the Rust middleware version before tagging:

```bash
python3 scripts/sync_rust_middleware_version.py --version 1.0.1
git add rust/openshell-middleware/Cargo.toml rust/openshell-middleware/Cargo.lock
git commit -m "chore: synchronize middleware version to 1.0.1"
```

#### 4. Update CHANGELOG.md

Add a new section for the hotfix:

```markdown
## [1.0.1] - 2025-01-20

### Fixed
- Critical timeout issue in permission validation (#123)

[1.0.1]: https://github.com/RedHatProductSecurity/ai-guardian/releases/tag/v1.0.1
```

```bash
git add CHANGELOG.md
git commit -m "docs: update CHANGELOG for v1.0.1 hotfix"
```

#### 5. Tag and Release

Complete the same [release preparation](#3-update-changelogmd), stable-reference
and Rust checks, matching-source standard CI/Release Readiness, and
[TestPyPI verification](#testing-releases-with-testpypi) before tagging this
manual hotfix. Synchronize active README/container references to `1.0.1` too.
`scripts/release.sh` does not accept `hotfix-*` as its source branch; restore
the matching remote stable release branch if using the automated patch path.

```bash
# Create tag
git tag -a v1.0.1 -m "Hotfix release 1.0.1

Critical fix for permission validation timeout.
"

# Push hotfix branch and tag
git push origin hotfix-1.0.1
git push origin v1.0.1
```

The GitHub Actions workflow will automatically publish to PyPI and create a release.

#### 6. Merge Back and Clean Up

Follow [Cherry-pick to Main](#6-cherry-pick-to-main) above: open a PR carrying the
fix, the `1.0.1` changelog section, and active stable README/container references.
Preserve the next development package and Rust versions on `main`, and retain
any newer stable release already recorded there. Do not merge the hotfix branch
or cherry-pick its version-bump commits. Run
`python3 scripts/sync_release_versions.py --check` on the follow-up branch before
merging it into `main`.

After that PR merges, delete the hotfix branch when it is no longer needed:

```bash
git checkout main
git pull --ff-only origin main

# Delete only after confirming its fixes and release metadata are preserved.
# Cherry-picked branches may require a separate, reviewed local cleanup.
git branch -d hotfix-1.0.1
git push origin --delete hotfix-1.0.1
```

## Release Checklist

Use this checklist for each release:

### Pre-Release
- [ ] All planned features merged to `main`
- [ ] Clean, synchronized maintainer checkout; tooling/authentication available
- [ ] Standard test/lint CI passes for the intended source
- [ ] Dependencies/security reviewed; critical/high fixes addressed and deferrals recorded
- [ ] Scope resolved; deferred issues remain open with limitations disclosed
- [ ] CHANGELOG.md reviewed for user impact, breaking upgrades, and current qualification evidence
- [ ] Cursor version and all six setup/manual-test/analyze/cleanup results recorded
- [ ] Dry run selects the intended version, release branch, and next development version

### Release Branch
- [ ] Create release branch (`release-X.Y`)
- [ ] Update both Python version files and synchronize Cargo.toml/Cargo.lock
- [ ] Preserve fresh Unreleased section, dated release notes, and correct comparison links
- [ ] Review README install guidance; pin raw installer URLs before tagging only if that branch still contains them
- [ ] Synchronize the README latest-release docs link and stable container references (`python scripts/sync_release_versions.py --stable-version X.Y.Z`)
- [ ] Regenerate docs/notebooklm-export.md after source docs/references are final
- [ ] Push release branch
- [ ] Successful Release Readiness evidence includes every required job for the intended source
- [ ] TestPyPI actual package version, metadata, README, contents, and clean installation verified
- [ ] Clean up temporary test tag; authorized maintainer approves production tag (`vX.Y.Z`)

### GitHub Actions & Release
- [ ] Matching Publish Package and Build Container Image runs both conclude `success`
- [ ] PyPI exact version, clean installation, CLI/doctor, and previous-stable upgrade verified
- [ ] GitHub Release notes, wheel, sdist, four middleware archives, and checksums verified
- [ ] Announcements Discussion for the exact release confirmed; its URL is recorded in the summary (retry announcement only if needed)
- [ ] Python/middleware versions agree; non-Python archives are not PyPI distributions
- [ ] Both separate Quay repositories have versioned manifests/digests and runtime-version evidence
- [ ] README latest-release link and exact versioned Read the Docs site work; latest remains main
- [ ] Optional NotebookLM refresh status reviewed (updated/skipped/failed); recover only that step, never publication

### Post-Release
- [ ] Merge release branch back to `main`
- [ ] Bump both Python files and Rust to the next development version (`X.Y+1.0-dev`)
- [ ] Restore any legacy README installer URLs to main; retain the exact release docs link and new stable container references
- [ ] Rust/stable-reference checks pass and the new Unreleased section is usable
- [ ] Attach source/tag, CI/manual evidence, registry URLs, checksums/digests, docs, and deferrals to the issue
- [ ] Close the release issue only after all deliverables are independently verified

### Patch / Hotfix (if needed)
- [ ] Check if `release-x.y` branch exists (preferred) or create `hotfix-x.y.z` from tag (fallback)
- [ ] Apply fix (cherry-pick from main or fix directly)
- [ ] Update version to patch level
- [ ] Synchronize Rust manifest/lockfile and active stable README/container references
- [ ] Update CHANGELOG.md
- [ ] Complete matching-source standard CI, Release Readiness, and TestPyPI verification
- [ ] Create and push tag
- [ ] Verify GitHub Actions completes
- [ ] Cherry-pick fix to `main` (if not already there)
- [ ] (Hotfix branch only) Delete hotfix branch after merge

## Version Infrastructure

### Version Storage

The Python version is stored in two locations that must be kept in sync:

1. **pyproject.toml** - Package metadata
   ```toml
   [project]
   version = "1.0.0"
   ```

2. **src/ai_guardian/__init__.py** - Runtime version
   ```python
   __version__ = "1.0.0"
   ```

**Important:** Always update both Python files and synchronize the Rust middleware
manifest and lockfile with `scripts/sync_rust_middleware_version.py`. Production
publishing verifies their agreement with the release tag.

This uses the modern Python packaging standard (PEP 621) with hatchling as the build backend.

### Active Stable Release References

The two package files above are the runtime/package version. `main` continues
to use a `-dev` package version, so stable container fallbacks and pinned
examples are maintained separately in:

- `container/Dockerfile`
- `container/Dockerfile.openshell`
- `container/README.md`
- `README.md`

`docs/notebooklm-export.md` is generated release output, not an active reference
maintained by the synchronizer.

Do not update historical examples or changelog entries. For a release, run the
project synchronizer with the new stable version; after merge-back, use its
`--check` mode to confirm the references still match the latest stable
`CHANGELOG.md` heading.

### Version Display

Users can check the version using:
```bash
ai-guardian --version
# Output: ai-guardian 1.0.0
```

### Development Versions

Development versions on `main` branch always have the `-dev` suffix:
- `1.0.0-dev` - Developing towards v1.0.0
- `1.1.0-dev` - Developing towards v1.1.0

This helps distinguish development builds from stable releases.

### Python Support Policy

Release `1.20.0` raises the minimum supported Python version from 3.9 to
3.10. This is a breaking support change under the project's compatibility
policy. The `1.19.x` release line (`1.19.0` last stable) is the last line compatible with Python 3.9.
Users must upgrade to Python 3.10 or newer before installing `1.20.0` or a
later release; users who cannot upgrade should pin `ai-guardian<1.20`.

## GitHub Actions CI/CD

### Workflows

See the [GitHub Actions inventory](docs/GITHUB_ACTIONS.md) for the complete
workflow list, reusable-workflow callers, scheduled ownership, and recent run
evidence. A reusable workflow can have zero standalone runs while still being
required by a parent release workflow.

The release-relevant GitHub Actions workflows include:

1. **test.yml** - Runs tests on Python 3.10, 3.11, 3.12, 3.13, 3.14
   - Triggered on: pull requests, selected branch pushes, and manual dispatch
   - Includes coverage reporting

2. **lint.yml** - Runs code quality checks (pylint, black, ruff, mypy)
   - Triggered on: pull requests, selected branch pushes, and manual dispatch

3. **integration-tests.yml** - Runs MCP, hook-processing, test-isolation, and
   performance checks. Manual dispatch supports a validation-only input used by
   `release.sh`; that mode skips the scanner-version issue automation reserved
   for normal manual checks and scheduled runs.

4. **publish.yml** - Routes `v*-test*` tags to TestPyPI; production version tags
   publish Python distributions to PyPI and create the GitHub Release with Rust
   middleware assets and checksums; the scheduled/manual Early Bird path also
   publishes through this same workflow. The tag selects the registry; package
   metadata selects the uploaded version. Manual dispatch requires an explicit
   `mode` (`early-bird` or `release`). Both registries require their matching
   trusted publisher configuration.

5. **release-readiness.yml** - Validates installs, upgrade, IDE/hooks, daemon,
   config/MCP, smoke/scenarios, containers, and middleware compatibility.

6. **build-container.yml** - Publishes both separate versioned Quay images;
   `latest` remains the main-branch channel.

### Ubuntu Runner Policy

All GitHub Actions Linux release-readiness, wheel, PyPI, and container
publishing jobs are pinned to `ubuntu-26.04`. This keeps release artifacts and
trusted-publishing jobs independent of the moving `ubuntu-latest` image label.
The `.github/workflows/container-build-validation.yml` workflow exercises
scanners, smoke tests, and scenario containers for direct pull requests. Its
`full_validation` input additionally enables Docker Buildx, QEMU, and the
normal/OpenShell multi-architecture image builds; Release Readiness sets that
input to `true` as an explicit blocking gate. The reusable workflow defaults to
`false`, so callers must deliberately opt into the expensive architecture
validation. The supported Python 3.10 through 3.14 matrix runs in the standard
test workflow on `ubuntu-26.04`.

The Read the Docs build remains separately configured for `ubuntu-24.04` in
`.readthedocs.yaml`; that setting is not a GitHub Actions runner policy.
The pinned NVIDIA Ubuntu 24.04 base in `container/Dockerfile.openshell` is
likewise a runtime image choice and is unrelated to hosted runner selection.

### Setting Up PyPI Trusted Publishing

To enable automatic PyPI publishing:

1. Go to PyPI project settings: https://pypi.org/manage/project/ai-guardian/settings/
2. Navigate to "Publishing" section
3. Add a new publisher:
   - **PyPI Project Name**: ai-guardian
   - **Owner**: RedHatProductSecurity
   - **Repository**: ai-guardian
   - **Workflow**: publish.yml
   - **Environment**: production

4. Add the Early Bird publisher using the same workflow:
   - **PyPI Project Name**: ai-guardian
   - **Owner**: RedHatProductSecurity
   - **Repository**: ai-guardian
   - **Workflow**: publish.yml
   - **Environment**: early-bird-pypi

This allows GitHub Actions to publish without storing API tokens.

### Setting Up TestPyPI Trusted Publishing

To enable automatic TestPyPI publishing for testing (recommended):

1. Create TestPyPI account: https://test.pypi.org/account/register/
2. Verify your email address
3. Go to TestPyPI publishing settings: https://test.pypi.org/manage/account/publishing/
4. Click "Add a new pending publisher"
5. Configure publisher:
   - **PyPI Project Name**: ai-guardian
   - **Owner**: RedHatProductSecurity
   - **Repository**: ai-guardian
   - **Workflow**: publish.yml
   - **Environment**: testpypi
6. Create GitHub environment at https://github.com/RedHatProductSecurity/ai-guardian/settings/environments:
   - Name: `testpypi`
   - (Optional) Add protection rules

See [Testing Releases with TestPyPI](#testing-releases-with-testpypi) for detailed usage instructions.

## Testing Releases with TestPyPI

Before publishing to production PyPI, you can test the entire release process using TestPyPI.

### Why TestPyPI?

**Benefits:**
- ✅ Test the entire release process without touching production
- ✅ Verify PyPI Trusted Publishing configuration works
- ✅ Catch packaging/metadata issues early
- ✅ Safe experimentation with workflow changes
- ✅ Standard best practice for Python projects

### Prerequisites

#### 1. TestPyPI Account
Create an account at https://test.pypi.org/account/register/ and verify your email.

#### 2. Configure Trusted Publishing on TestPyPI

1. Go to https://test.pypi.org/manage/account/publishing/
2. Click "Add a new pending publisher"
3. Configure publisher settings:
   - **PyPI Project Name**: `ai-guardian`
   - **Owner**: `RedHatProductSecurity`
   - **Repository name**: `ai-guardian`
   - **Workflow name**: `publish.yml`
   - **Environment name**: `testpypi`
4. Save configuration

#### 3. Create GitHub Environment

1. Go to https://github.com/RedHatProductSecurity/ai-guardian/settings/environments
2. Click "New environment"
3. Name: `testpypi`
4. (Optional) Add protection rules:
   - Required reviewers: yourself
   - Deployment policy must admit the intended `v*-test*` tag refs, not only release branches
5. Save environment

### Testing a Release

#### Step 1: Use the reviewed release commit

The canonical script creates the test tag from the prepared release branch,
after version, README URL, stable-reference, and documentation-export updates.
For example, package metadata stays at `1.2.0` while the test tag is
`v1.2.0-test1`. The tag selects TestPyPI; it does **not** rewrite the distribution
version. Do not assume a `-test1` package version exists.

#### Step 2: Create and push the test tag

```bash
git tag -a v1.2.0-test1 -m "Test release v1.2.0-test1"
git push origin v1.2.0-test1
```

The tag must contain `-test` to select TestPyPI in `publish.yml`. Production
tags must not contain it. The script performs these operations for you.

#### Step 3: Monitor the matching Publish Package run

Select the `Publish Package` run for the exact test tag and source commit.
Require a successful conclusion; `gh run watch RUN_ID --exit-status` reports a
failed run as a command failure. Do not use an unrelated latest run as evidence.
Test tags publish Python distributions only, not production middleware assets
or a GitHub Release.

#### Step 4: Verify the actual uploaded package

For the example above, inspect
`https://test.pypi.org/project/ai-guardian/1.2.0/`, not a guessed test-suffixed
version. Verify metadata, Python minimum, README rendering and installer URLs,
package resources, wheel/sdist contents, and artifact identity against the
matching source and workflow hashes.

An existing TestPyPI version can be skipped rather than uploaded again. A green
workflow alone therefore does not prove the new artifact was tested. If files
already exist or the build changed, stop and reconcile the metadata and uploaded
artifacts; incrementing only the test tag does not change the package version.

#### Step 5: Install the verified TestPyPI wheel in a clean environment

Download the exact wheel from the matching TestPyPI version page and verify its
SHA-256 against that upload's evidence. Create a fresh virtual environment, then
install that local wheel; dependencies can come from ordinary PyPI:

```bash
python -m pip install ./ai_guardian-1.2.0-py3-none-any.whl
python -m pip check
ai-guardian --version
ai-guardian --help
ai-guardian doctor
```

Do not mix TestPyPI and PyPI indexes to select `ai-guardian`: the same version
could be resolved from the wrong registry. Installing the verified local wheel
establishes which artifact is under test. Also validate upgrade from the previous
stable version in an isolated environment.

#### Step 6: Clean up the temporary tag and approve production

After recording verification, remove only the intended temporary test tag:

```bash
git tag -d v1.2.0-test1
git push origin --delete v1.2.0-test1
```

Keep the reviewed release branch. Production must use the same reviewed commit;
any intervening change needs renewed verification. The script cleans up its test
tag and asks for explicit production-tag approval. Do not approve while any gate
or artifact identity is unresolved.

### Tag Naming Convention

- **TestPyPI:** `v1.2.0-test`, `v1.2.0-test1`, `v1.2.0-test2`
  - Pattern: `v*-test*` selects TestPyPI in `publish.yml`
  - Tag numbering does not change package metadata or permit replacing an upload

- **Production PyPI:** `v1.2.0`, `v1.2.1`, `v1.3.0`
  - Pattern: `v*` (without `-test` suffix) triggers production workflow
  - Only create after TestPyPI validation succeeds

### Manual Workflow Trigger

`publish.yml` also accepts manual dispatch, but it is **not** a dedicated
TestPyPI workflow. Registry routing still depends on the selected ref containing
`-test`. A dispatch on `main` or another non-test ref takes the production path;
do not use it as a TestPyPI shortcut. Prefer the reviewed test-tag route above.

### Troubleshooting

**Workflow fails with authentication error:**
- Verify TestPyPI Trusted Publishing is configured correctly
- Check that the GitHub environment `testpypi` exists
- Ensure workflow name matches `publish.yml` and environment matches `testpypi`

**Package upload fails:**
- Verify the actual package metadata version and whether files already exist
- Do not expect a new test tag alone to produce a new package version

**Installation from TestPyPI fails:**
- Install the verified local TestPyPI wheel in a fresh environment
- Resolve its dependencies separately from ordinary PyPI; retain artifact hashes

## Manual PyPI Publishing

If you need to publish manually (without GitHub Actions):

### 1. Install Build Tools

```bash
pip install --upgrade build twine
```

### 2. Build Distribution Packages

```bash
# Clean previous builds
rm -rf dist/ build/ *.egg-info

# Build packages
python -m build
```

### 3. Test on TestPyPI (Optional)

```bash
# Upload to TestPyPI
python -m twine upload --repository testpypi dist/*
```

Verify and install the exact uploaded wheel as described in
[TestPyPI verification](#testing-releases-with-testpypi), rather than mixing
package indexes.

### 4. Publish to Production PyPI

```bash
python -m twine upload dist/*
```

**Note:** You'll need PyPI credentials configured in `~/.pypirc` or via `TWINE_USERNAME` and `TWINE_PASSWORD` environment variables. See [PyPI publishing docs](https://packaging.python.org/en/latest/guides/publishing-package-distribution-releases-using-github-actions-ci-cd-workflows/) for details.

## References

- [Semantic Versioning](https://semver.org/)
- [Keep a Changelog](https://keepachangelog.com/)
- [Python Packaging User Guide](https://packaging.python.org/)
- [PEP 621 - Storing project metadata in pyproject.toml](https://peps.python.org/pep-0621/)
- [Hatchling Build Backend](https://hatch.pypa.io/latest/)
- [GitHub Actions - Publishing to PyPI](https://docs.github.com/en/actions/automating-builds-and-tests/building-and-testing-python#publishing-to-package-registries)
- [PyPI Trusted Publishing](https://docs.pypi.org/trusted-publishers/)
