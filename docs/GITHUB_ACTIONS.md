# GitHub Actions Inventory

This inventory records the repository workflows and their intended ownership.
The snapshot was taken on 2026-12-09 from the workflow definitions and GitHub
Actions run history. Latest-run entries are evidence from that audit, not a
promise that a workflow will continue to run on the same cadence.

## Ownership And Run History

The repository-wide owner is `@itdove` through
[`.github/CODEOWNERS`](../.github/CODEOWNERS). The category in the owner column
identifies the operational responsibility for triage; it does not replace the
CODEOWNERS rule.

GitHub listed 27 repository workflow files and three GitHub-managed dynamic
workflows (`Dependabot Updates`, `Dependency Graph`, and `CodeQL`). Dynamic
workflows are not files under `.github/workflows/` and are outside this
inventory.

A reusable workflow with only `workflow_call` is expected to have no standalone
run history. Its jobs appear inside the parent workflow run that invokes it.
Do not remove a zero-run reusable workflow until every `uses:` caller and every
release or validation path has been checked.

The `Latest observed run` column uses direct workflow history. `none (reusable)`
is an expected result, not evidence of an orphan. Scheduled workflows should be
manually dispatched after material changes and their result recorded here or in
the linked issue. For event-driven and reusable workflows, cadence is
event-driven or caller-driven; the trigger/caller column is the cadence record.

## Workflow Inventory

### Reusable And Orchestration Workflows

| Workflow | Trigger or caller | Latest observed run | Owner / decision |
|---|---|---|---|
| [`bifrost-build.yml`](../.github/workflows/bifrost-build.yml) | `workflow_call`; called by `bifrost-middleware.yml` and `nightly-release-candidate.yml` | none (reusable) | @itdove / Bifrost release; keep |
| [`bifrost-runtime-contract.yml`](../.github/workflows/bifrost-runtime-contract.yml) | `workflow_call`, manual; called by `release-readiness.yml` | none (reusable) | @itdove / Bifrost qualification; keep |
| [`bifrost-middleware.yml`](../.github/workflows/bifrost-middleware.yml) | Path-filtered pull requests and pushes, manual; `scripts/release_bifrost.py` dispatches release runs | [#48200775501](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48200775501), 2026-12-09, success | @itdove / Bifrost release; keep |
| [`container-build-validation.yml`](../.github/workflows/container-build-validation.yml) | `workflow_call`, manual, path-filtered pull requests; called by `release-readiness.yml` | [#48200784879](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48200784879), 2026-12-09, success | @itdove / container validation; keep |
| [`litellm-build.yml`](../.github/workflows/litellm-build.yml) | `workflow_call`; called by `litellm-middleware.yml` | none (reusable) | @itdove / LiteLLM release; keep |
| [`litellm-runtime-contract.yml`](../.github/workflows/litellm-runtime-contract.yml) | `workflow_call`; called by `litellm-middleware.yml`, `publish.yml`, `release-readiness.yml`, and `nightly-release-candidate.yml` | none (reusable) | @itdove / LiteLLM qualification; keep |
| [`openshell-build.yml`](../.github/workflows/openshell-build.yml) | `workflow_call`; called by `publish.yml` and `nightly-release-candidate.yml` | none (reusable) | @itdove / OpenShell release; keep |
| [`orphan-recovery.yml`](../.github/workflows/orphan-recovery.yml) | `workflow_call`, manual; called by `smoke-tests.yml` | none (reusable) | @itdove / cross-platform cleanup; keep |
| [`python-distributions-build.yml`](../.github/workflows/python-distributions-build.yml) | `workflow_call`; called by `publish.yml`, `release-readiness.yml`, and `nightly-release-candidate.yml` | none (reusable) | @itdove / release artifacts; keep |
| [`release-readiness.yml`](../.github/workflows/release-readiness.yml) | `workflow_call`, manual, `release-*` push; called by `nightly-release-candidate.yml` and `scripts/release_ci_gate.py` | [#47817101178](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/47817101178), 2026-12-07, failure | @itdove / release gate; keep and investigate failures per release runbook |
| [`scenario-tests.yml`](../.github/workflows/scenario-tests.yml) | `dev/*` pushes, path-filtered pull requests, `workflow_call`, manual; called by `publish.yml` and `release-readiness.yml` | [#48200784833](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48200784833), 2026-12-09, success | @itdove / container scenarios; keep |
| [`smoke-tests.yml`](../.github/workflows/smoke-tests.yml) | `dev/*` and `release-*` pushes, pull requests, `workflow_call`, manual; called by `publish.yml` and `release-readiness.yml`, with nested `orphan-recovery.yml` | [#48200784841](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48200784841), 2026-12-09, success | @itdove / CI smoke; keep |
| [`test.yml`](../.github/workflows/test.yml) | `workflow_call`, manual, `dev/*` and `release-*` pushes, pull requests; called by `publish.yml` and `scripts/release_ci_gate.py` | [#48200784818](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48200784818), 2026-12-09, success | @itdove / Python tests; keep |

### Event Workflows

| Workflow | Trigger or dependency | Latest observed run | Owner / decision |
|---|---|---|---|
| [`build-container.yml`](../.github/workflows/build-container.yml) | Completed `Build Wheel` `workflow_run`, `v*` tag push, manual; `scripts/release.sh` watches the release run | [#48204760229](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48204760229), 2026-12-09, success | @itdove / container publication; keep |
| [`build-wheel.yml`](../.github/workflows/build-wheel.yml) | Main pull requests and pushes, manual; `build-container.yml` consumes successful main runs | [#48204712223](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48204712223), 2026-12-09, success | @itdove / development wheel; keep |
| [`lint.yml`](../.github/workflows/lint.yml) | `workflow_call`, manual, `dev/*` and `release-*` pushes, pull requests; called by `publish.yml` and `scripts/release_ci_gate.py` | [#48200784877](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48200784877), 2026-12-09, success | @itdove / code quality; keep |
| [`litellm-middleware.yml`](../.github/workflows/litellm-middleware.yml) | Path-filtered pull requests and main pushes, manual; calls LiteLLM build/runtime workflows | [#48204712120](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48204712120), 2026-12-09, success | @itdove / LiteLLM integration; keep |
| [`release-references.yml`](../.github/workflows/release-references.yml) | Main and `release-*` pull requests or pushes, manual | [#48204712117](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48204712117), 2026-12-09, success | @itdove / documentation and release references; keep |
| [`tag-monitor.yml`](../.github/workflows/tag-monitor.yml) | `v*` and `v*-test*` tag pushes | [#46995911774](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/46995911774), 2026-12-02, success | @itdove / release security; keep |

### Scheduled Maintenance And Release Monitors

| Workflow | Cadence and handling | Latest observed run | Owner / decision |
|---|---|---|---|
| [`bifrost-compatibility-monitor.yml`](../.github/workflows/bifrost-compatibility-monitor.yml) | Monthly on day 1 at 09:00 UTC, manual recovery; compares the pinned tuple and creates or updates one review issue | [#48210363249](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48210363249), 2026-12-09, failure at the comparison step. The prior [#46614289859](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/46614289859) log identifies the cause: the upstream `maximhq` organization IP allowlist rejected the hosted runner's GitHub API request. | @itdove / Bifrost; keep, restore approved upstream API access or an approved read-only discovery path, then rerun |
| [`cli-version-health.yml`](../.github/workflows/cli-version-health.yml) | Twice monthly on days 1 and 15 at 09:00 UTC, manual candidate override; creates or updates the support-image CLI issue and fails manual candidate smoke failures | [#46614722544](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/46614722544), 2026-12-01, success | @itdove / OpenShell image maintenance; keep |
| [`integration-tests.yml`](../.github/workflows/integration-tests.yml) | Daily at 02:00 UTC; version-health job creates or comments on scanner update issues, while release validation disables that automation | [#48209932887](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48209932887), 2026-12-09, success | @itdove / scanner maintenance; keep |
| [`litellm-compatibility-monitor.yml`](../.github/workflows/litellm-compatibility-monitor.yml) | Monthly on day 1 at 09:15 UTC, manual recovery; compares the exact pin with non-yanked stable PyPI releases and creates a review issue | No scheduled run: the workflow was added after the 2026-12-01 slot. Manual verification [#48210363146](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48210363146) completed successfully on 2026-12-09; first eligible scheduled run is 2027-01-01 09:15 UTC. | @itdove / LiteLLM; keep |
| [`nightly-release-candidate.yml`](../.github/workflows/nightly-release-candidate.yml) | Weekly Sunday at 02:23 UTC, manual source recovery; validates readiness before publishing a candidate | [#47972565116](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/47972565116), 2026-12-08, success (manual recovery); scheduled [#47598629291](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/47598629291) failed in the Qwen smoke lane | @itdove / release engineering; keep and use targeted recovery for failed lanes |
| [`parser-compat.yml`](../.github/workflows/parser-compat.yml) | Weekly Monday at 03:00 UTC, manual recovery; checks parser compatibility and creates or updates format-version issues | [#47739653970](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/47739653970), 2026-12-07, success | @itdove / pattern maintenance; keep |
| [`pattern-research-reminder.yml`](../.github/workflows/pattern-research-reminder.yml) | Twice monthly on days 1 and 15 at 09:00 UTC, manual recovery; comments on or creates one research reminder issue | [#46613251868](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/46613251868), 2026-12-01, success | @itdove / security research; keep |
| [`publish.yml`](../.github/workflows/publish.yml) | Daily Early Bird schedule at 03:17 UTC, `v*` tag pushes, manual release/Early Bird modes; gates publication on reusable qualification workflows | [#47978371652](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/47978371652), 2026-12-08, success | @itdove / release engineering; keep |

## Audit Decisions

- No repository workflow file was obsolete. All seven zero-standalone-run
  reusable workflows have live callers and remain required by release or smoke
  paths.
- The stale `.github/CODEOWNERS` entry for `publish-test.yml` was removed. The
  historical changelog entry remains because it records the earlier merge into
  `publish.yml`.
- Checkout jobs in the issue-writing pattern, parser, and scanner-health
  workflows now declare `contents: read`; only the issue-writing jobs receive
  `issues: write`.
- The Bifrost manual verification [#48210363249](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48210363249)
  reproduced the comparison-step failure. The upstream network-policy
  limitation is not evidence that tuple comparison or issue deduplication is
  broken. The monitor must remain failed rather than treating an unavailable
  upstream API as a clean result. Rerun after the upstream access path is
  approved.
- LiteLLM had no zero-run defect: its workflow did not exist for the December
  1 schedule. Manual dispatch [#48210363146](https://github.com/RedHatProductSecurity/ai-guardian/actions/runs/48210363146)
  passed; the first scheduled verification point is January 1.

The versioned `docs/notebooklm-export.md` file is generated from the release
tag and is intentionally not edited during development. The next release
refresh will include these source-document corrections.
