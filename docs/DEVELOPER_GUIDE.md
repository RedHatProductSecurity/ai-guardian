# Developer Guide

This guide covers everything you need to contribute to AI Guardian: architecture, development setup, testing, and workflows.

## Architecture Overview

AI Guardian protects AI-assisted coding tools through multiple layers:

For the architecture of local, container, SSH-managed, and Kubernetes daemon
targets, plus the proposed optional secure broker, see the
[Remote Broker Architecture](REMOTE_BROKER_ARCHITECTURE.md). That document is
the canonical source for remote-management boundaries and broker rollout state.

```
┌─────────────────────────────────────────────────────┐
│  AI IDE (Claude Code, Cursor, GitHub Copilot, etc.) │
│                                                     │
│  ┌───────────────┐   ┌──────────────────────────┐   │
│  │  PreToolUse   │   │  PostToolUse             │   │
│  │  Hook         │──▶│  Hook                    │   │
│  └───────┬───────┘   └──────────┬───────────────┘   │
└──────────┼──────────────────────┼───────────────────┘
           │                      │
           ▼                      ▼
┌──────────────────────────────────────────────────────┐
│                  AI Guardian                         │
│                                                      │
│  Hooks ──▶ Daemon (optional) ──▶ Scanner engines     │
│                                                      │
│  ┌────────────────────┐  ┌─────────────────────────┐ │
│  │ Detection layers   │  │ Management interfaces   │ │
│  │ • Secret scanning  │  │ • CLI (ai-guardian)      │ │
│  │ • Prompt injection │  │ • Web Console (NiceGUI)  │ │
│  │ • SSRF protection  │  │ • MCP Server             │ │
│  │ • Directory rules  │  │ • System tray            │ │
│  │ • Tool policy      │  │ • Profiles               │ │
│  │ • Secret redaction │  │                           │ │
│  │ • Unicode attacks  │  │                           │ │
│  │ • Config exfil     │  │                           │ │
│  │ • PII detection    │  │                           │ │
│  └────────────────────┘  └─────────────────────────┘ │
└──────────────────────────────────────────────────────┘
```

### Key Components

| Component | Path | Purpose |
|-----------|------|---------|
| Hooks entry point | `src/ai_guardian/__init__.py` | PreToolUse / PostToolUse hook handlers |
| CLI | `src/ai_guardian/cli.py` | Command-line interface |
| Daemon | `src/ai_guardian/daemon/` | Background service for faster hook responses |
| Web Console | `src/ai_guardian/web/` | Browser UI for configuration and daemon management |
| MCP Server | `src/ai_guardian/mcp/` | MCP security advisor tools |
| Scanner engines | `src/ai_guardian/scanners/` | Multi-engine secret scanning and pinned scanner installation |
| Custom Scanner SDK | `src/ai_guardian/scanners/sdk.py` | Python-based scanner base class |
| Prompt injection | `src/ai_guardian/scanners/prompt_injection.py` | Heuristic prompt injection detection |
| SSRF protection | `src/ai_guardian/scanners/ssrf.py` | Private IP / metadata endpoint blocking |
| Tool policy | `src/ai_guardian/tools/policy.py` | Allow/deny lists for tools and skills |
| Profiles | `src/ai_guardian/profile_manager.py` | Named configuration profiles |
| Annotations | `src/ai_guardian/annotations.py` | Inline false-positive suppression |
| Violation logging | `src/ai_guardian/violations/logger.py` | JSON audit trail |
| System tray | `src/ai_guardian/tray/` | macOS/Linux menu bar icon |

## Development Setup

### Prerequisites

- Python 3.10-3.14 (CI lint/type checking uses Python 3.12)
- Git
- [uv](https://docs.astral.sh/uv/) (recommended) or pip

### Install for Development

```bash
# Clone your fork
gh repo fork RedHatProductSecurity/ai-guardian --clone
cd ai-guardian

# Install in editable mode with dev dependencies
pip install -e ".[dev]"

# Or using uv
uv pip install -e ".[dev]"
```

### Type Checking

The project runs Mypy with `strict = true` on Python 3.12. Strict body
checking, unreachable-code detection, unused-ignore reporting, and all
annotated-code checks are enforced in CI. The legacy `ui`, `web`, and `tray`
integration modules have an explicit module-level exception for untyped
function bodies because their callback/widget boundaries are still dynamic;
annotated functions in those modules remain checked. The codebase also has
explicit transitional exceptions for legacy untyped JSON and CLI boundaries;
do not add per-line `type: ignore` comments when a real annotation or narrow
cast can express the contract.

Run the same check locally:

```bash
uv run --extra dev mypy src/ai_guardian/ src/ai_guardian_hook_runtime.py
```

### Development build identity

Development versions (`1.24.0-dev`, `1.24.0.dev1`, or development versions with a
local suffix) show available build identifiers after the unchanged first line:

```text
ai-guardian 1.24.0-dev
Source owner: example-org
Source branch: feature/build-info
Source commit: 0123456789ab
Wheel: ai_guardian-1.24.0.dev0-py3-none-any.whl
```

The tray About modal uses the same separate lines. Its menu label remains compact.
Web Console About includes the same local build details. Long identifiers wrap;
the tray's Tk message body scrolls independently of its OK button.
Stable versions, stable versions with a local suffix, and alpha/beta/RC versions
without a development suffix show **no source or wheel details**, even if stale
metadata is present. Scripts should consume only the first `--version` line.

The Hatch build hook records metadata in
`*.dist-info/extra_metadata/build-info.json`. Its `version` is the distribution's
metadata version; optional string fields are `source_owner`, `source_branch`,
`source_commit` (up to 12 hexadecimal characters), and `wheel_filename` (basename
only). `/api/about` includes these same optional fields for development versions.
Formatters tolerate older responses without them and never substitute the tray's
local provenance for a remote daemon's missing fields.

Source identifiers come from the build root's own Git checkout, including
worktrees, not the runtime working directory. No Git or network access is needed
at runtime. Only a hosted `origin` URL's owner is retained; its hostname,
credentials, full URL, and local filesystem paths are not included. An unknown
owner, detached branch, missing Git executable, or missing metadata is omitted.
Source archives retain frozen source identifiers for wheel rebuilds without Git;
an unrelated enclosing checkout is ignored. JSON output has stable key ordering
and no build timestamp or machine-specific path.

For detached CI checkouts or builds from exported trees, these **build-time**
environment variables provide explicit source context:

| Variable | Value |
|---|---|
| `AI_GUARDIAN_BUILD_OWNER` | Repository owner, such as `example-org` |
| `AI_GUARDIAN_BUILD_BRANCH` | Branch, such as `feature/build-info` |
| `AI_GUARDIAN_BUILD_COMMIT` | Hexadecimal commit ID, shortened for display |

Overrides and archived identifiers are validated before inclusion. Invalid values
are omitted, not echoed. Changing these variables at runtime does not change the
installed build identity. This information is descriptive, not a signed provenance
or source-authenticity guarantee.

Standard wheel builds record their exact generated filename, including normalized
version and compatibility tags. Editable installs record source identifiers but
omit the wheel filename. Older/non-wheel installs may have no metadata at all.
An installer-renamed archive is still identified by its original build filename;
no download URL or installation path is displayed. Runtime loading verifies that
metadata belongs to the imported installation, not another checkout on the machine.

### Keep Your Fork in Sync

```bash
git remote add upstream https://github.com/RedHatProductSecurity/ai-guardian.git
git fetch upstream
git checkout main && git merge upstream/main
```

## Working with AI Guardian Source Code

### Self-Protection and Blocked Files

AI Guardian protects itself. When you have it installed and active, it may block reads of certain files in this repository -- **this is expected behavior**.

**Files that may be blocked:**
- `tests/test_prompt_injection.py` -- contains actual attack patterns for testing
- `src/ai_guardian/prompt_injection.py` -- contains detection patterns
- Other test files with injection test cases

**Solutions for local development:**

1. **Temporarily disable prompt injection detection:**
   ```json
   // ~/.config/ai-guardian/ai-guardian.json
   { "prompt_injection": { "enabled": false } }
   ```

2. **Add an allowlist pattern** (use with caution):
   ```json
   {
     "prompt_injection": {
       "allowlist_patterns": [".*/ai-guardian/.*"]
     }
   }
   ```

3. **Lower sensitivity:**
   ```json
   { "prompt_injection": { "sensitivity": "low" } }
   ```

### AI-Assisted Development

You can use Claude or other AI assistants to edit source code, tests, documentation, and configuration. The following files remain protected regardless:

- `~/.config/ai-guardian/ai-guardian.json` (user config)
- `~/.claude/settings.json` (IDE hooks)
- `~/.cache/ai-guardian/*` (cache files)
- `.ai-read-deny` marker files
- pip-installed `site-packages/ai_guardian/*`

## Testing

### Running Tests

Run only directly related unit-test files locally. For user-facing changes,
also run the complete affected UX contract file. CI runs the full Python/OS
matrix, integration tests, and container scenarios; do not run those suites as
routine local validation. Documentation-only changes do not require tests.

```bash
# Example: scanner installer changes
pytest tests/unit/test_scanner_installer.py -v
```

Or using uv:

```bash
uv run --extra dev python -m pytest tests/unit/test_scanner_installer.py -v
```

When coverage is needed, limit it to the same related tests and install the
optional `pytest-cov` test tool; it is not part of the declared `dev` extra.

### Test Structure

```
tests/
├── unit/           # Single-component tests (fast, mocked dependencies)
├── integration/    # Multi-component tests (may use real files/subprocess)
├── ux/             # User-facing behavior validation
├── fixtures/       # Shared test data and mock utilities
│   ├── attack_constants.py   # Fake test credentials
│   └── mock_mcp_server.py    # MCP hook data helpers
└── conftest.py     # Shared pytest fixtures
```

### Writing Tests

**Unit tests** (`tests/unit/`): Test single components in isolation. Mock external dependencies. No file I/O, network calls, or subprocess.

**Integration tests** (`tests/integration/`): Test multiple components together. May use real files, subprocess, or external tools.

**UX contract tests** (`tests/ux/`): Validate user-facing behavior -- CLI output, error messages, permission flow.

### UX Contract Tests

When adding or modifying security features that affect what users see, create UX contract tests:

```python
@patch('ai_guardian._load_secret_scanning_config')
@patch('ai_guardian._load_pattern_server_config')
def test_user_experience_feature_name(self, mock_pattern_config, mock_scan_config):
    """
    USER EXPERIENCE: [Brief description] -> [Expected outcome]

    Scenario:
    1. User asks Claude: "[Example user request]"
    2. Claude tries to [action]
    3. ai-guardian [hook] runs
    4. [Threat/condition detected]

    Expected User Experience:
    X/OK [What happens]
    User sees: "[Exact message]"
    """
    mock_pattern_config.return_value = None
    mock_scan_config.return_value = ({"enabled": True}, None)
    # Test implementation...
```

**Test isolation**: UX tests must NOT use the user's `~/.config/ai-guardian/ai-guardian.json`. Mock all `_load_*_config()` functions.

### Adding Integration Tests for MCP Tools

1. Add attack constants to `tests/fixtures/attack_constants.py`
2. Use `tests/fixtures/mock_mcp_server.py` for hook data
3. Create test file in `tests/integration/`

```python
from tests.fixtures.mock_mcp_server import create_hook_data

hook_data = create_hook_data(
    tool_name="mcp__notebooklm-mcp__notebook_create",
    tool_input={"title": "Test Notebook"}
)
```

### Test Coverage

- Target: >70% code coverage
- Run coverage reports before submitting PRs
- Add tests for all new features and bug fixes

## New Feature Checklist

When adding a new feature, check whether it needs any of these surfaces:

| Surface | When to add | Location |
|---------|-------------|----------|
| MCP tool | Read-only/query operation AI would benefit from calling | `src/ai_guardian/mcp/` |
| Console panel | Feature has configurable settings | `src/ai_guardian/web/pages/` |
| System tray | Feature produces a quick status or count | `src/ai_guardian/tray/` |
| CLI command | Feature needs a standalone command | `src/ai_guardian/cli.py` |

For any new or changed IDE/agent integration, use the
[IDE/Agent Integration Checklist](IDE_INTEGRATION_CHECKLIST.md). It combines
the runtime, setup, transcript, MCP, test, documentation, and
release-readiness checks that must stay synchronized across an integration.

For any new or changed scanner engine or built-in security detector, use the
[Scanner Integration Checklist](SCANNER_INTEGRATION_CHECKLIST.md). If the work
changes container images or runtime behavior, also use the
[CLI/Runtime Integration Checklist](CLI_RUNTIME_CHECKLIST.md).

### Configuration Schema Changes

When adding new configuration options, update all of these:

1. **JSON Schema**: `src/ai_guardian/schemas/ai-guardian-config.schema.json`
2. **Setup defaults**: `src/ai_guardian/setup/config.py` (`_get_default_config_template()`)
3. **Example config**: `ai-guardian-example.json`
4. **Console**: Verify auto-generation from schema (most panels auto-generate)
5. **Code**: Implement reading the new config
6. **Tests**: Cover the new options
7. **Documentation**: Update relevant `docs/` file and CHANGELOG.md
8. **Verify**: Run `ai-guardian setup --create-config` to confirm output

## Code Quality

### Required Linting

CI requires Black, Ruff, Pylint's configured error checks, and Mypy. The `dev`
extra includes Mypy; install the other lint tools separately in the development
environment. Run commands from the repository root:

```bash
black --target-version py310 --check src/ai_guardian/ tests/
ruff check src/ai_guardian/ tests/
pylint src/ai_guardian/ --disable=all --enable=E \
  --disable=E1101,E0611,E2515,E2502,E0602,E0601,E1123,E1120,E0213,E0102,E0203,E1129,E0401 \
  --output-format=text
mypy src/ai_guardian/ src/ai_guardian_hook_runtime.py
```

### Pre-Commit Checks

**For code changes:**
1. Run directly related unit tests and the complete affected UX contract files.
2. Check coverage for those tests when needed and run the required linters.
3. Update CHANGELOG.md under `[Unreleased]` for notable changes.

**For documentation-only changes:**
1. Update CHANGELOG.md if the change is notable
2. Tests are not required

## Security Model for Contributors

### Standard Open-Source Workflow

1. You edit code with AI assistance in your local fork
2. Submit a pull request
3. Maintainers review (looking for backdoors, vulnerabilities)
4. CI/CD tests run automatically
5. Community review on the public PR
6. Maintainer merges after approval

Pip-installed ai-guardian on users' systems stays protected even if malicious code appears in a PR.

### What's Protected

- Config files and IDE hooks are always protected, even for maintainers
- This defense-in-depth approach prevents accidental security bypasses
- See [SECURITY_DESIGN.md](SECURITY_DESIGN.md) for architecture details

## CI/CD

### GitHub Actions Workflows

See the [GitHub Actions inventory](GITHUB_ACTIONS.md) for every workflow's
trigger, caller, latest observed run, cadence, owner, and keep/retire decision.
Reusable `workflow_call` files commonly have zero standalone runs because their
jobs appear inside the parent workflow run.

| Workflow | Trigger | Purpose |
|----------|---------|---------|
| Tests | Reusable/manual, pushes to `dev/*` and `release-*`, PRs to main/dev/release | Python 3.10-3.14, coverage to Codecov |
| Lint | PRs, dev/release branch pushes, manual/reusable calls | pylint, black, ruff, mypy |
| Publish | Version tags, daily Early Bird schedule, manual modes | Build, publish to PyPI, create GitHub Release |
| Integration Tests | Daily 2 AM UTC, manual validation, dev/release pushes, path-filtered PRs | Scanner version checks, MCP integration, test isolation |

#### Ubuntu Runner Policy

- GitHub Actions Linux CI, release-readiness, wheel, PyPI, container, smoke, and scheduled maintenance jobs use the pinned `ubuntu-26.04` runner unless a workflow documents a compatibility exception.
- Bifrost native middleware build and contract jobs intentionally use `ubuntu-24.04` (including the ARM64 matrix); keep that exception aligned with the Bifrost toolchain until its compatibility qualification moves.
- `ubuntu-latest` is not used by repository Linux workflow jobs, so the Ubuntu image migration cannot change release artifacts or coverage behavior unexpectedly.
- GitHub-hosted Ubuntu 26.04 availability and the required Buildx toolchain are confirmed by the upstream [runner-images migration notice](https://github.com/actions/runner-images/issues/14748).
- `container-build-validation.yml` runs scanner, CLI smoke, and scenario-container checks on relevant PRs using `ubuntu-26.04`.
- Docker Buildx, QEMU, and the blocking normal/OpenShell `linux/amd64,linux/arm64` builds require `full_validation`. Release Readiness explicitly passes `true`; ordinary PR runs omit this expensive gate.
- The supported Python 3.10-3.14 matrix runs in both the standard test workflow and the fresh-install Release Readiness checks.
- `windows-latest` and `macos-latest` remain only in their platform-specific compatibility matrices.
- `.readthedocs.yaml` remains on `ubuntu-24.04` because it configures the separate Read the Docs build environment, not a GitHub Actions runner.
- The pinned NVIDIA Ubuntu 24.04 base in `container/Dockerfile.openshell` is a runtime image choice, not a GitHub Actions runner.

### Dependabot

- GitHub Actions: monthly updates, grouped PRs
- Python packages: monthly updates, grouped PRs
- See `.github/dependabot.yml` for configuration

## Project Structure

```
ai-guardian/
├── src/ai_guardian/         # Main package
│   ├── config/              # Configuration loading, writing, display
│   ├── daemon/              # Background daemon service
│   ├── hook_adapters/       # IDE-specific hook adapters
│   ├── hook_events/         # Per-event hook handlers
│   ├── mcp/                 # MCP security advisor server
│   ├── patterns/            # Detection patterns and validators
│   ├── reporting/           # Audit, metrics, SARIF, support bundles
│   ├── scanners/            # Multi-engine scanner framework + SDK
│   ├── schemas/             # JSON config schema
│   ├── setup/               # IDE hook setup and config creation
│   ├── templates/           # Config templates
│   ├── tools/               # Tool policy and patterns
│   ├── tray/                # macOS/Linux system tray
│   ├── ui/                  # Shared dialog and UI helpers
│   ├── violations/          # Violation tracking and guidance
│   └── web/                 # Web console (NiceGUI)
├── tests/
│   ├── unit/                # Fast isolated tests
│   ├── integration/         # Cross-component tests
│   ├── ux/                  # UX contract tests
│   └── fixtures/            # Test data and helpers
├── docs/                    # Detailed documentation
│   └── security/            # Security feature docs
├── .github/
│   └── workflows/           # CI/CD pipelines
├── pyproject.toml           # Package metadata
├── CHANGELOG.md             # Version history
├── RELEASING.md             # Release procedures
└── ai-guardian-example.json # Example configuration
```

## Further Reading

- [Configuration Guide](CONFIGURATION.md)
- [Security Design](SECURITY_DESIGN.md)
- [Tool Policy](TOOL_POLICY.md)
- [MCP Server](MCP_SERVER.md)
- [Console Guide](CONSOLE.md)
- [Annotations](ANNOTATIONS.md)
- [Releasing](../RELEASING.md)
- [Agent Instructions](../AGENTS.md) -- detailed coding guidelines and patterns
