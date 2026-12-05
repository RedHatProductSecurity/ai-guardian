#Requires -Version 5.1
<#
.SYNOPSIS
    AI Guardian — One-line installer for Windows.

.DESCRIPTION
    Installs ai-guardian, creates configuration, and optionally sets up IDE hooks.

.PARAMETER Venv
    Create a virtual environment at $HOME\.ai-guardian-venv\

.PARAMETER IDE
    Setup hooks for a specific IDE. When omitted, installed IDEs are detected
    and their hooks are set up automatically.
    Choices: claude, cursor, copilot, grok, codex, windsurf, gemini, qwen, cline,
              antigravity, zoocode, kiro, aiderdesk, openclaw, opencode, kilo, pi, augment, crush, junie, chatgpt
    Goose command hooks are POSIX-only; native Windows setup is not qualified.

.PARAMETER Profile
    Security profile: @minimal, @standard (default), @strict

.PARAMETER Version
    Install a specific version or a local .whl file.

.PARAMETER NoSetup
    Install only, don't auto-detect or update existing IDE hooks.

.PARAMETER Tkinter
    Verify tkinter availability (included with python.org installers).

.EXAMPLE
    irm https://raw.githubusercontent.com/RedHatProductSecurity/ai-guardian/main/install.ps1 | iex

.EXAMPLE
    .\install.ps1 -IDE claude -Profile @strict -Venv
#>
[CmdletBinding()]
param(
    [switch]$Venv,
    [string]$IDE = "",
    [string]$Profile = "@standard",
    [string]$Version = "",
    [switch]$NoSetup,
    [switch]$Tkinter,
    [switch]$Help,
    [Parameter(ValueFromRemainingArguments)]
    [string[]]$SetupArgs
)

$ErrorActionPreference = "Stop"

function Log($msg) { Write-Host "==> $msg" -ForegroundColor Blue }
function Ok($msg)  { Write-Host "  ✓ $msg" -ForegroundColor Green }
function Err($msg) { Write-Host "Error: $msg" -ForegroundColor Red; exit 1 }

if ($Help) {
    Get-Help $MyInvocation.MyCommand.Path -Detailed
    exit 0
}

# --- Step 1: Find Python 3.10+ ---

Log "Checking Python version..."

$Python = $null
foreach ($candidate in @("python", "python3", "py")) {
    $found = Get-Command $candidate -ErrorAction SilentlyContinue
    if ($found) {
        $versionOk = & $found.Source -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $Python = $found.Source
            break
        }
    }
}

if (-not $Python) {
    # Try the Windows Python Launcher
    $py = Get-Command "py" -ErrorAction SilentlyContinue
    if ($py) {
        & py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>$null
        if ($LASTEXITCODE -eq 0) {
            $Python = "py"
        }
    }
}

if (-not $Python) {
    Err "Python 3.10+ is required but not found. Install from https://www.python.org/downloads/"
}

$PyVersion = & $Python -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')"
Ok "Python $PyVersion ($Python)"

# --- Step 2: Create venv (optional) ---

$VenvDir = Join-Path $HOME ".ai-guardian-venv"

if ($Venv) {
    Log "Creating virtual environment at $VenvDir..."
    & $Python -m venv $VenvDir
    $Python = Join-Path $VenvDir "Scripts\python.exe"
    Ok "Virtual environment created"
}

# --- Step 3: Install ai-guardian ---

Log "Installing ai-guardian..."
$Pkg = "ai-guardian"
if ($Version) {
    if ($Version -like "*.whl") {
        if (-not (Test-Path $Version)) {
            Err "Wheel file not found: $Version"
        }
        $Pkg = $Version
    } else {
        $Pkg = "ai-guardian==$Version"
    }
}
& $Python -m pip install --quiet $Pkg
if ($LASTEXITCODE -ne 0) { Err "pip install failed" }

$AgVersion = & $Python -m ai_guardian --version 2>&1 | Select-Object -First 1 | ForEach-Object { ($_ -split ' ')[-1] }
Ok "ai-guardian $AgVersion installed"

# --- Step 3b: Verify tkinter (optional) ---

if ($Tkinter) {
    & $Python -c "import tkinter" 2>$null
    if ($LASTEXITCODE -eq 0) {
        Ok "tkinter available"
    } else {
        Write-Host "  tkinter not found. Reinstall Python from https://www.python.org/downloads/"
        Write-Host "  and check 'tcl/tk and IDLE' during installation."
        Write-Host "  Continuing without tkinter (NiceGUI browser or headless fallback)"
    }
}

# --- Step 3c: Auto-detect installed IDEs and update/install their hooks ---

function Detect-InstalledAgents {
    $agents = @()

    # Detect the IDE's configuration directory, not an ai-guardian hook marker.
    # A fresh IDE installation has no ai-guardian entry yet, which is exactly
    # the case this installer must configure.
    $claudeDir = if ($env:CLAUDE_CONFIG_DIR) { $env:CLAUDE_CONFIG_DIR } else { Join-Path $HOME ".claude" }
    if (Test-Path $claudeDir -PathType Container) { $agents += "claude" }

    $cursorDir = if ($env:CURSOR_CONFIG_DIR) { $env:CURSOR_CONFIG_DIR } else { Join-Path $HOME ".cursor" }
    if (Test-Path $cursorDir -PathType Container) { $agents += "cursor" }

    $copilotDir = if ($env:COPILOT_HOME) { $env:COPILOT_HOME } else { Join-Path $HOME ".github\hooks" }
    if (Test-Path $copilotDir -PathType Container) { $agents += "copilot" }

    $grokDir = if ($env:GROK_HOME) { $env:GROK_HOME } else { Join-Path $HOME ".grok" }
    if ((Test-Path $grokDir -PathType Container) -or (Get-Command grok -ErrorAction SilentlyContinue)) { $agents += "grok" }

    $codexDir = if ($env:CODEX_HOME) { $env:CODEX_HOME } else { Join-Path $HOME ".codex" }
    if (Test-Path $codexDir -PathType Container) { $agents += "codex" }

    $windsurfDir = Join-Path $HOME ".codeium\windsurf"
    if (Test-Path $windsurfDir -PathType Container) { $agents += "windsurf" }

    $geminiDir = if ($env:GEMINI_CLI_HOME) { $env:GEMINI_CLI_HOME } else { Join-Path $HOME ".gemini" }
    if (Test-Path $geminiDir -PathType Container) { $agents += "gemini" }
    $qwenDir = if ($env:QWEN_HOME) { $env:QWEN_HOME } else { Join-Path $HOME ".qwen" }
    if ((Test-Path (Join-Path $qwenDir "settings.json") -PathType Leaf) -or (Get-Command qwen -ErrorAction SilentlyContinue)) { $agents += "qwen" }

    $antigravityDir = Join-Path $HOME ".gemini\config"
    $antigravityHooks = Join-Path $antigravityDir "hooks.json"
    if ((Test-Path $antigravityHooks -PathType Leaf) -or (Get-Command agy -ErrorAction SilentlyContinue)) { $agents += "antigravity" }

    $augmentDir = Join-Path $HOME ".augment"
    if (Test-Path $augmentDir -PathType Container) { $agents += "augment" }

    # Project-local integrations are detected from their marker directory or
    # file. Cline and ZooCode share the .clinerules hook layout; select Cline
    # for automatic setup and leave an explicit -IDE zoocode path available
    # when the project is known to use ZooCode.
    $clineDir = Join-Path (Get-Location) ".clinerules"
    if (Test-Path $clineDir -PathType Container) {
        $agents += "cline"
    } elseif ($env:CLINE_DATA_DIR -or $env:CLINE_STORAGE_DIR) {
        $clineHome = if ($env:CLINE_DATA_DIR) { $env:CLINE_DATA_DIR } else { $env:CLINE_STORAGE_DIR }
        if (Test-Path $clineHome -PathType Container) {
            $agents += "cline"
        }
    }

    $kiroProjectDir = Join-Path (Get-Location) ".kiro"
    if (Test-Path $kiroProjectDir -PathType Container) {
        $agents += "kiro"
    } elseif ($env:KIRO_HOME -and (Test-Path $env:KIRO_HOME -PathType Container)) {
        $agents += "kiro"
    }

    $junieProjectDir = Join-Path (Get-Location) ".junie"
    if (Test-Path $junieProjectDir -PathType Container) {
        $agents += "junie"
    } elseif ($env:JUNIE_HOME -and (Test-Path $env:JUNIE_HOME -PathType Container)) {
        $agents += "junie"
    }

    $crushProjectFile = Join-Path (Get-Location) ".crush.json"
    if (Test-Path $crushProjectFile -PathType Leaf) {
        $agents += "crush"
    } elseif ($env:CRUSH_GLOBAL_CONFIG -and (Test-Path $env:CRUSH_GLOBAL_CONFIG -PathType Leaf)) {
        $agents += "crush"
    }

    # Plugin/extension agents are detected from their parent configuration
    # directory so the installer can create the integration on first setup.
    $opencodeDir = if ($env:OPENCODE_CONFIG) { Split-Path -Parent $env:OPENCODE_CONFIG } elseif ($env:OPENCODE_CONFIG_DIR) { $env:OPENCODE_CONFIG_DIR } else { Join-Path $HOME ".config\opencode" }
    if (Test-Path $opencodeDir -PathType Container) { $agents += "opencode" }

    # Kilo's config/plugin root is independent from OpenCode's. The package
    # publishes both `kilo` and `kilocode` executable names.
    $kiloDir = if ($env:KILO_CONFIG_DIR) { $env:KILO_CONFIG_DIR } elseif ($env:XDG_CONFIG_HOME) { Join-Path $env:XDG_CONFIG_HOME "kilo" } else { Join-Path $HOME ".config\kilo" }
    $kiloExplicitDir = if ($env:KILO_CONFIG) { Split-Path -Parent $env:KILO_CONFIG } else { $null }
    $kiloCommand = Get-Command kilo -ErrorAction SilentlyContinue
    if (-not $kiloCommand) { $kiloCommand = Get-Command kilocode -ErrorAction SilentlyContinue }
    if ((Test-Path $kiloDir -PathType Container) -or ($kiloExplicitDir -and (Test-Path $kiloExplicitDir -PathType Container)) -or $kiloCommand) { $agents += "kilo" }

    $aiderdeskDir = if ($env:AIDER_DESK_DIR) { $env:AIDER_DESK_DIR } elseif ($env:AIDER_DESK_HOME_DIR) { $env:AIDER_DESK_HOME_DIR } else { Join-Path $HOME ".aider-desk\extensions" }
    if (Test-Path $aiderdeskDir -PathType Container) { $agents += "aiderdesk" }

    $openclawDir = if ($env:OPENCLAW_CONFIG_PATH) { Split-Path -Parent $env:OPENCLAW_CONFIG_PATH } elseif ($env:OPENCLAW_STATE_DIR) { $env:OPENCLAW_STATE_DIR } elseif ($env:OPENCLAW_HOME) { $env:OPENCLAW_HOME } else { Join-Path $HOME ".openclaw\plugins" }
    if (Test-Path $openclawDir -PathType Container) { $agents += "openclaw" }

    $piAgentDir = if ($env:PI_CODING_AGENT_DIR) { $env:PI_CODING_AGENT_DIR } else { Join-Path $HOME ".pi\agent" }
    $piCommand = Get-Command pi -ErrorAction SilentlyContinue
    if ((Test-Path $piAgentDir -PathType Container) -or $piCommand) { $agents += "pi" }

    return $agents
}

if (-not $IDE -and -not $NoSetup) {
    $DetectedAgents = Detect-InstalledAgents
    if ($DetectedAgents.Count -gt 0) {
        Log "Detected installed IDEs, setting up hooks..."
        $UpdatedAgents = @()
        foreach ($agent in $DetectedAgents) {
            & $Python -m ai_guardian setup --ide $agent --install-scanner --force --yes @SetupArgs 2>&1 | Out-Null
            if ($LASTEXITCODE -eq 0) {
                $UpdatedAgents += $agent
            }
        }
        if ($UpdatedAgents.Count -gt 0) {
            Ok "Updated hooks for: $($UpdatedAgents -join ', ')"
        }
    } else {
        Write-Host ""
        Write-Host "  No supported IDE installations detected. Run setup explicitly:"
        Write-Host "    ai-guardian setup --ide claude"
        Write-Host "    ai-guardian setup --ide opencode"
        Write-Host "    ai-guardian setup --ide pi"
        Write-Host "    ai-guardian setup --ide cursor"
        Write-Host ""
    }
}

# --- Step 4: Create config ---

Log "Creating configuration (profile: $Profile)..."
& $Python -m ai_guardian setup --create-config --profile $Profile --yes 2>&1 | Select-Object -Last 1
$ConfigPath = Join-Path $env:APPDATA "ai-guardian\ai-guardian.json"
if (-not (Test-Path $ConfigPath)) {
    $ConfigPath = Join-Path $HOME ".config\ai-guardian\ai-guardian.json"
}
Ok "Config at $ConfigPath"

# --- Step 5: Setup IDE hooks (only when -IDE is provided) ---

if ($IDE) {
    Log "Setting up hooks for $IDE..."
    $setupCmd = @("-m", "ai_guardian", "setup", "--ide", $IDE, "--install-scanner", "--yes")
    if ($SetupArgs) { $setupCmd += $SetupArgs }
    $SetupOutput = & $Python @setupCmd 2>&1 | Out-String
    $SetupOutput -split "`n" | Where-Object { $_ -ne "" } | Select-Object -Last 3
    if ($SetupOutput -match "already configured") {
        Ok "Hooks already configured for $IDE"
    } else {
        Ok "Hooks installed for $IDE"
    }
}

# --- Step 6: Verify installation ---

Log "Verifying installation..."
& $Python -m ai_guardian doctor 2>&1 | Select-Object -Last 5

# --- Step 7: Summary ---

Write-Host ""
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
Write-Host "  AI Guardian $AgVersion installed successfully"
Write-Host "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
Write-Host ""
Write-Host "  Version:  $AgVersion"
Write-Host "  Config:   $ConfigPath"
Write-Host "  Profile:  $Profile"
if ($Venv) {
    Write-Host "  Venv:     $VenvDir"
}
if ($IDE) {
    Write-Host "  IDE:      $IDE"
} elseif ($UpdatedAgents -and $UpdatedAgents.Count -gt 0) {
    Write-Host "  Updated:  $($UpdatedAgents -join ', ')"
}

& $Python -c "import tkinter" 2>$null
if ($LASTEXITCODE -eq 0) {
    Write-Host "  Popups:   tkinter (native dialogs)"
} else {
    & $Python -c "import nicegui" 2>$null
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  Popups:   NiceGUI (browser-based form)"
    } else {
        Write-Host "  Popups:   NiceGUI dependency unavailable (installation incomplete)"
    }
}

Write-Host ""
Write-Host "  Popup override env vars:"
Write-Host '    $env:AI_GUARDIAN_NO_TKINTER=1   skip tkinter, use NiceGUI'
Write-Host ""
Write-Host "  Next steps:"
if (-not $IDE -and (-not $UpdatedAgents -or $UpdatedAgents.Count -eq 0)) {
    Write-Host "    ai-guardian setup --ide <NAME>  # setup hooks for your IDE"
}
Write-Host "    ai-guardian doctor         # verify setup"
Write-Host "    ai-guardian daemon start   # start background daemon"
Write-Host "    ai-guardian tray start     # start system tray"
Write-Host "    ai-guardian --help         # see all commands"
if ($Venv) {
    Write-Host "    & $VenvDir\Scripts\Activate.ps1  # activate venv"
}
Write-Host ""
