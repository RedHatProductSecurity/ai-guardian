# Scanner Installation Guide

> **No external scanner required.** ai-guardian includes a built-in `toml-patterns` engine with bundled secret rules, implemented in pure Python. External scanners like gitleaks and betterleaks are optional: they add different coverage but are not required. No engine guarantees detection of every secret.

AI Guardian provides automated installation and management of secret scanner engines to make setup as easy as possible.

## Supported Scanners

| Scanner | Speed | License | Installation |
|---------|-------|---------|--------------|
| Gitleaks | Standard | MIT | `ai-guardian scanner install gitleaks` |
| BetterLeaks | 20-40% faster | MIT | `ai-guardian scanner install betterleaks` |
| LeakTK | Standard | Apache-2.0 | `ai-guardian scanner install leaktk` |
| TruffleHog | Local detectors; verification disabled by the preset | AGPL-3.0, acknowledgement required | `ai-guardian scanner install trufflehog` |
| detect-secrets | Local Python plugins | Apache-2.0 | `ai-guardian scanner install detect-secrets` |
| Secretlint | Local rules | MIT | `ai-guardian scanner install secretlint` |
| GitGuardian (`ggshield`) | Cloud service | MIT CLI | `ai-guardian scanner install gitguardian` |

The built-in `toml-patterns` engine needs no separate installation. The table
lists optional external tools; `scanner supported` lists their bundled pins.
The detect-secrets installer uses an available `pip3`/`pip`; its direct-download
fallback is not available.

GitGuardian is an optional cloud service, not an offline scanner. Using the
engine requires explicit consent, `GITGUARDIAN_API_KEY`, and network access;
scanned content is sent to GitGuardian's service. The `ggshield` CLI is MIT
licensed, separately from the service's terms and account requirements. Eligible
free workspaces currently include 10,000 scan API calls per rolling 30-day
period, shared across API keys in the workspace. Check GitGuardian's current
[pricing](https://www.gitguardian.com/pricing) and
[API quota documentation](https://docs.gitguardian.com/api-docs/usage-and-quotas)
for eligibility and current limits. A quota or service failure is an unsuccessful
scan and follows `on_scan_error`; it is never reported as a clean scan.

The default Docker/Podman and OpenShell images omit the GitGuardian CLI. Build a
derived image with `--build-arg INCLUDE_GITGUARDIAN=true` to bundle it; this is
particularly important for OpenShell, where scanner binaries cannot be fetched
at sandbox startup. Packaging the CLI does not provide consent, credentials,
quota, or network access. See [container image scanner details](../container/README.md#bundled-scanner-engines)
and [Multi-Engine Support](MULTI_ENGINE_SUPPORT.md) for data-flow and consent
details.

## Quick Start

### During Initial Setup

The easiest way to install a scanner is during initial setup:

```bash
uv tool install ai-guardian                # recommended
# or: pip install ai-guardian
ai-guardian setup --install-scanner --ide claude
```

This automatically:
1. Detects your platform (macOS, Linux, Windows)
2. Selects the scanner version and an eligible installation method
3. Uses an eligible package manager for fresh installs or downloads upstream assets; Linux binary scanners use direct downloads
4. Verifies the installation
5. Configures IDE hooks

### Add Scanner Later

If you already have ai-guardian set up, you can install a scanner at any time:

```bash
# Install default scanner (gitleaks)
ai-guardian scanner install gitleaks

# Install faster alternative
ai-guardian scanner install betterleaks
```

## Installation Methods

Installation depends on the scanner, platform, and whether a working version
already exists. Existing binary installations are updated through direct
download rather than another package-manager invocation.

### 1. Eligible Package Managers

For fresh installs, the installer can use Homebrew on macOS or Chocolatey on
Windows, then verify the requested version. A version mismatch or installation
failure falls back to direct download for binary scanners. Secretlint and
GitGuardian always use upstream assets instead.

**macOS (Homebrew):**
```bash
brew install gitleaks
brew install betterleaks
brew install leaktk/tap/leaktk
```

**Linux:** AI Guardian deliberately skips apt/dnf/yum for Gitleaks,
BetterLeaks, LeakTK, TruffleHog, Secretlint, and GitGuardian and downloads their
upstream assets. Distro packages installed manually are separate from this
automatic installation path.

**Windows (Chocolatey):**
```bash
choco install gitleaks
```

### 2. Direct Download

For binary scanners, direct download is used when package-manager installation
is ineligible, unavailable, or does not provide the requested version:

1. Detects your platform and architecture (e.g., darwin_arm64, linux_x64)
2. Downloads the appropriate binary from GitHub releases
3. Installs under the platform's default directory or the requested `--path`
4. Makes the binary executable (chmod +x on Unix-like systems)

Secretlint and GitGuardian always use their upstream release assets directly so
`--use-pinned` cannot be replaced by a package manager's different version.
Their release assets are checksum-verified before installation.

### 3. Air-Gapped Deployment

There is no `scanner download` command or `scanner install --from-file` option.
For an air-gapped host, use the built-in engine or have an administrator obtain
and verify the appropriate upstream release assets on a connected machine,
transfer them through the organization's approved process, and install the
complete tool on `PATH`. Scanner bundles may contain supporting files as well
as a launcher. Verify the installed version on the target platform.

## Version Management

AI Guardian uses a hybrid version management strategy:

### Default: Latest from GitHub

By default, `scanner install` fetches the latest version from GitHub releases:

```bash
ai-guardian scanner install gitleaks
# Automatically installs latest version (e.g., 8.30.1)
```

### Fallback: Pinned Versions

When the latest-release API lookup fails, ai-guardian falls back to pinned
versions in `pyproject.toml`. Installing missing assets still requires network
access:

```toml
[tool.ai-guardian.scanners]
gitleaks = "8.30.1"
betterleaks = "1.10.1"
leaktk = "0.3.4"
trufflehog = "3.88.0"
detect-secrets = "1.5.0"
secretlint = "13.0.5"
gitguardian = "1.54.0"
```

Container builds install these exact pins. CI checks GitHub release assets for
both Linux container targets (`linux_x64` and `linux_arm64`); it checks the
`detect-secrets` package release on PyPI. Update the pins deliberately when
reviewing scanner releases.

### Override: Explicit Version

Install a specific version:

```bash
ai-guardian scanner install gitleaks --version 8.30.1
```

### Skip Latest-Version Lookup: Use Pinned Version

To select the bundled pin without querying the latest-release API:

```bash
ai-guardian scanner install gitleaks --use-pinned
```

This selects the pin from `pyproject.toml`; it does not make installation
offline. Missing assets still come from upstream, and a newer installed version
is retained. For binary scanners, use an explicit `--version` when an exact
reinstall or downgrade is required, then verify with `scanner info`. The
detect-secrets package-manager path does not enforce the requested package
version; use its Python package tooling for an exact pin.

### Custom Installation Path

Specify a custom installation directory:

```bash
# Install to /opt/bin
ai-guardian scanner install gitleaks --path /opt/bin

# Install to user's bin directory
ai-guardian scanner install gitleaks --path ~/bin
```

**Default Paths:**
- **Unix primary**: `/usr/local/bin` (system-wide, requires write permission)
- **Unix fallback**: `~/.local/bin` (user-only, no sudo needed)
- **Windows**: `%LOCALAPPDATA%\ai-guardian\bin` (or `~/AppData/Local/ai-guardian/bin` when that variable is absent)

On Unix, permission-denied or read-only filesystem errors preparing the primary
directory trigger the user-directory fallback. If the fallback is also
unavailable, installation reports an actionable error; an explicitly requested
unwritable `--path` fails rather than silently selecting a different directory.
For image-managed hosts, see [bootc installation and validation](BOOTC.md).

## Managing Scanners

### List Installed Scanners

```bash
ai-guardian scanner list
```

Output:
```
Installed scanners:

  • gitleaks 8.30.1 (default)
  • betterleaks 1.10.1

Use --verbose to show installation paths
```

### Show Scanner Details

```bash
ai-guardian scanner info gitleaks
```

Output:
```
Scanner: gitleaks
Version: 8.30.1
Path:    /usr/local/bin/gitleaks
Default: Yes
GitHub:  https://github.com/gitleaks/gitleaks
```

### Verify Installation

After installation, verify the scanner works:

```bash
gitleaks version
```

If the scanner is not in your PATH, add `~/.local/bin` to your PATH:

```bash
# Add to ~/.bashrc or ~/.zshrc
export PATH="$HOME/.local/bin:$PATH"
```

## Platform Support

The installer recognizes the following platform/architecture names. This is
not a guarantee that every scanner publishes an asset for every combination.
For example, the Secretlint and GitGuardian Windows assets support x64 only;
check the selected scanner's upstream release before deployment.

### macOS
- ARM64 (Apple Silicon)
- x64 (Intel)

### Linux
- x64
- ARM64 (aarch64)
- ARMv7
- ARMv6
- x32

### Windows
- x64
- ARM64
- x32

### WSL2 (Experimental)

AI Guardian has experimental support when installed and run inside a WSL2 Linux
distribution. From that distribution, install AI Guardian as on Linux:

```bash
uv tool install ai-guardian
# or: pip install ai-guardian
```

Install any optional scanners from WSL as well, using the Linux instructions
and corresponding Linux packages or binaries; this does not add Windows scanner
binaries to the WSL environment. Optional scanner availability still depends on
each engine's Linux package and release support.

This is not a guarantee for every Linux distribution, scanner, or architecture,
and WSL2 does not have comprehensive CI or platform-test coverage. WSL1 is not
included. See the [Console Guide](CONSOLE.md#wsl2-experimental) for browser and
desktop-integration caveats. [WSL2 troubleshooting](TROUBLESHOOTING.md#wsl2-console-troubleshooting)
covers manual browser and localhost checks.

## Troubleshooting

### Scanner Not Found After Installation

If `gitleaks version` fails after installation:

1. Check which path was used:
   ```bash
   ai-guardian scanner info gitleaks
   ```

2. If installed to `~/.local/bin`, add it to your PATH:
   ```bash
   # Add to ~/.bashrc or ~/.zshrc
   export PATH="$HOME/.local/bin:$PATH"
   
   # Reload your shell
   source ~/.bashrc  # or ~/.zshrc
   ```

3. If installed to `/usr/local/bin`, it should already be in your PATH. Verify:
   ```bash
   echo $PATH | grep "/usr/local/bin"
   ```

### Download Failures

If direct download fails:

1. Check your internet connection
2. Use `--use-pinned` if only the latest-release API lookup failed; it cannot fix unavailable release-asset downloads
3. Manually download from GitHub:
   - Gitleaks: https://github.com/gitleaks/gitleaks/releases
   - BetterLeaks: https://github.com/betterleaks/betterleaks/releases
   - LeakTK: https://github.com/leaktk/leaktk/releases

### Package Manager Timeout

If package manager installation times out:

```bash
# Try direct download instead
ai-guardian scanner install gitleaks
# Will automatically fall back to direct download
```

### Permission Denied

If you get permission errors installing to `/usr/local/bin`:

```bash
# Install to user directory instead
ai-guardian scanner install gitleaks --path "$HOME/.local/bin"
```

## Configuration

After installing a scanner, update your configuration to use it:

```json
{
  "secret_scanning": {
    "enabled": true,
    "engines": ["betterleaks", "gitleaks"]
  }
}
```

The default `first-match` strategy tries available engines in order until one
finds secrets. A clean result or scanner error advances to the next engine;
errors remain attached to the result and follow `on_scan_error`. Use `any-match`
to combine findings from all available engines, or `consensus` to require
agreement. An explicit engine list replaces the default
`["toml-patterns", "gitleaks"]` list.

## Enterprise Deployment

For enterprise environments:

1. **Centralized Installation**:
   ```bash
    # Stage the binary under a known user-owned directory
    ai-guardian scanner install gitleaks --path "$HOME/.local/bin"
    # Distribute only to compatible OS/architecture targets after verification
   ```

2. **Air-Gapped Networks**:
    Use the built-in engine or the administrator-managed upstream-asset process
    described under [Air-Gapped Deployment](#3-air-gapped-deployment). There is
    no CLI archive-export/import interface.

3. **Version Control**:
    Use `--use-pinned` to select this AI Guardian release's tested version, and
    verify the actual installed version; the flag does not downgrade newer tools:
   ```bash
   ai-guardian scanner install gitleaks --use-pinned
   ```

## CI/CD Integration

For CI/CD pipelines:

```yaml
# GitHub Actions example
steps:
  - name: Setup AI Guardian
    run: |
      uv tool install ai-guardian          # or: pip install ai-guardian
      ai-guardian setup --create-config --install-scanner --use-pinned --yes
      
  - name: Scan repository
    run: |
      ai-guardian scan . --sarif-output results.sarif
```

The example assumes `uv` is already available. Installation repeats on a fresh
CI runner; reuse across workflow runs requires an explicitly managed image or
cache. Standalone scans are report-only by default, not hook-history events.

## Performance Comparison

| Scanner | Speed | Memory | Pattern Updates |
|---------|-------|--------|-----------------|
| Gitleaks | Standard | ~50MB | Manual |
| BetterLeaks | 20-40% faster | ~40MB | Manual |
| LeakTK | Standard | ~30MB | Automatic |

**Recommendation**: Use BetterLeaks for best performance, or LeakTK for automatic pattern updates.

## ML Prompt Injection Setup (v1.15.0+)

AI Guardian supports ML-based prompt injection detection using a local model. One command downloads and configures the engine:

```bash
ai-guardian ml setup
```

This downloads the ML model, verifies integrity, and updates your config to enable ML-based detection. No external API calls are made — inference runs locally.

For details on model architecture, performance benchmarks, and advanced configuration, see [ML_ENGINE_SUPPORT.md](ML_ENGINE_SUPPORT.md).

## Next Steps

- See [README.md](../README.md) for general AI Guardian setup
- See [CONFIGURATION.md](CONFIGURATION.md) for scanner configuration options
- See [MCP_SERVER.md](MCP_SERVER.md) for programmatic scanner management
