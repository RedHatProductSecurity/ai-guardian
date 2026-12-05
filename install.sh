#!/usr/bin/env bash
set -euo pipefail

VERSION=""
PROFILE="@standard"
INSTALL_MODE=""
VENV_DIR="$HOME/.ai-guardian-venv"
IDE=""
INSTALL_TKINTER=false
INSTALL_GOBJECT=false
NO_SETUP=false
BOOTC_RUNTIME=false
SETUP_ARGS=()

usage() {
    cat <<'EOF'
AI Guardian — One-line installer

Usage:
    curl -fsSL https://raw.githubusercontent.com/RedHatProductSecurity/ai-guardian/main/install.sh | bash
    curl -fsSL https://raw.githubusercontent.com/RedHatProductSecurity/ai-guardian/main/install.sh | bash -s -- [OPTIONS]

Install modes (mutually exclusive, default: auto-detect):
    --pip               Force: bare pip install (no isolation)
    --venv              Force: python -m venv + pip install
    --uv                Force: uv tool install (isolated, binary in PATH)

    Auto-detect (no flag) tries the best available method:
      1. uv installed  → uv tool install
      2. uv missing    → python -m venv + pip install
      3. venv fails    → bare pip install

Options:
    --ide NAME          Setup hooks for a specific IDE; when omitted, detect
                        installed IDEs and set up their hooks automatically
                        Choices: claude, cursor, copilot, grok, codex, windsurf,
                                 gemini, qwen, antigravity, cline, zoocode, kiro, aiderdesk,
                                  openclaw, opencode, kilo, pi, omp, augment, crush, junie, goose, chatgpt
    --no-setup          Install only, don't auto-detect or update IDE hooks
    --profile PROFILE   Security profile: @minimal, @standard (default), @strict
    --version VERSION   Install a specific version or a local .whl file
    --tkinter           Install tkinter for native popup dialogs (recommended)
                         Without it, NiceGUI browser form or headless fallback
                         is used
    --gobject           Install python3-gobject for system tray on Linux (optional)
                        Without it, tray features are unavailable on Linux
    -h, --help          Show this help message

    Any additional flags are passed through to 'ai-guardian setup'.
    Run 'ai-guardian setup --help' for the full list (e.g. --no-mcp,
    --install-scanner, --force, --rules, --dry-run, --permissive).

Examples:
    # Default: auto-detect best install method
    curl -fsSL .../install.sh | bash

    # Force uv tool install with Claude hooks
    curl -fsSL .../install.sh | bash -s -- --uv --ide claude --profile @strict

    # Force venv install
    curl -fsSL .../install.sh | bash -s -- --venv

    # Force bare pip install
    curl -fsSL .../install.sh | bash -s -- --pip

    # Install only, don't update existing IDE hooks
    curl -fsSL .../install.sh | bash -s -- --uv --no-setup

    # Install a specific version
    curl -fsSL .../install.sh | bash -s -- --version 1.9.0

    # Install from a local wheel file
    bash install.sh --version ./dist/ai_guardian-1.10.0-py3-none-any.whl

    # Skip MCP server and install scanner only
    curl -fsSL .../install.sh | bash -s -- --ide claude --no-mcp --install-scanner
EOF
}

log() { printf '\033[1;34m==>\033[0m %s\n' "$1"; }
ok()  { printf '\033[1;32m  ✓\033[0m %s\n' "$1"; }
err() { printf '\033[1;31mError:\033[0m %s\n' "$1" >&2; }

has_uv() { command -v uv >/dev/null 2>&1; }

# A deployed bootc system uses an ostree deployment for its image-owned
# runtime.  Runtime package-manager changes would either fail on a read-only
# root or be lost on the next deployment, so keep them out of this installer.
is_bootc_runtime() {
    [ "$(uname -s)" = "Linux" ] || return 1
    [ -e /run/ostree-booted ] || [ -e /run/bootc ]
}

detect_installed_agents() {
    local agents=()

    # Detect the IDE's configuration directory, not an ai-guardian hook marker.
    # A fresh IDE installation has no ai-guardian entry yet, which is exactly
    # the case this installer must configure.
    local claude_dir="${CLAUDE_CONFIG_DIR:-$HOME/.claude}"
    [ -d "$claude_dir" ] && agents+=("claude")

    if [ -n "${CURSOR_CONFIG_DIR:-}" ]; then
        [ -d "$CURSOR_CONFIG_DIR" ] && agents+=("cursor")
    elif [ -d "$HOME/.cursor" ]; then
        agents+=("cursor")
    fi

    if [ -n "${COPILOT_HOME:-}" ]; then
        [ -d "$COPILOT_HOME" ] && agents+=("copilot")
    elif [ -d "$HOME/.github/hooks" ]; then
        agents+=("copilot")
    fi

    local grok_dir="${GROK_HOME:-$HOME/.grok}"
    if [ -d "$grok_dir" ] || command -v grok >/dev/null 2>&1; then
        agents+=("grok")
    fi

    local goose_config="$HOME/.config/goose/config.yaml"
    case "${XDG_CONFIG_HOME:-}" in
        /*) goose_config="$XDG_CONFIG_HOME/goose/config.yaml" ;;
    esac
    if [ "$(uname -s)" = "Darwin" ]; then
        goose_config="$HOME/Library/Application Support/Block/goose/config.yaml"
    fi
    case "${GOOSE_PATH_ROOT:-}" in
        /*) goose_config="$GOOSE_PATH_ROOT/config/config.yaml" ;;
    esac
    if [ -f "$goose_config" ] || command -v goose >/dev/null 2>&1; then
        agents+=("goose")
    fi

    local codex_dir="${CODEX_HOME:-$HOME/.codex}"
    [ -d "$codex_dir" ] && agents+=("codex")
    [ -d "$HOME/.codeium/windsurf" ] && agents+=("windsurf")
    if [ -n "${GEMINI_CLI_HOME:-}" ]; then
        [ -d "$GEMINI_CLI_HOME" ] && agents+=("gemini")
    elif [ -d "$HOME/.gemini" ]; then
        agents+=("gemini")
    fi
    local qwen_dir="${QWEN_HOME:-$HOME/.qwen}"
    if [ -f "$qwen_dir/settings.json" ] || command -v qwen >/dev/null 2>&1; then
        agents+=("qwen")
    fi
    if [ -f "$HOME/.gemini/config/hooks.json" ] || command -v agy >/dev/null 2>&1; then
        agents+=("antigravity")
    fi
    [ -d "$HOME/.augment" ] && agents+=("augment")

    # Project-local integrations are detected from their marker directory or
    # file. Cline and ZooCode share the .clinerules hook layout; select Cline
    # for automatic setup and leave an explicit --ide zoocode path available
    # when the project is known to use ZooCode.
    if [ -d ".clinerules" ]; then
        agents+=("cline")
    elif [ -n "${CLINE_DATA_DIR:-}" ] || [ -n "${CLINE_STORAGE_DIR:-}" ]; then
        local cline_home="${CLINE_DATA_DIR:-${CLINE_STORAGE_DIR}}"
        [ -d "$cline_home" ] && agents+=("cline")
    fi
    if [ -d ".kiro" ]; then
        agents+=("kiro")
    elif [ -n "${KIRO_HOME:-}" ]; then
        [ -d "$KIRO_HOME" ] && agents+=("kiro")
    fi
    if [ -d ".junie" ]; then
        agents+=("junie")
    elif [ -n "${JUNIE_HOME:-}" ]; then
        [ -d "$JUNIE_HOME" ] && agents+=("junie")
    fi
    if [ -f ".crush.json" ]; then
        agents+=("crush")
    elif [ -n "${CRUSH_GLOBAL_CONFIG:-}" ]; then
        [ -f "$CRUSH_GLOBAL_CONFIG" ] && agents+=("crush")
    fi

    # Plugin/extension agents are detected from their parent configuration
    # directory so the installer can create the integration on first setup.
    if [ -n "${OPENCODE_CONFIG:-}" ]; then
        local opencode_config_dir
        opencode_config_dir="$(dirname "$OPENCODE_CONFIG")"
        [ -d "$opencode_config_dir" ] && agents+=("opencode")
    else
        local opencode_dir="${OPENCODE_CONFIG_DIR:-$HOME/.config/opencode}"
        [ -d "$opencode_dir" ] && agents+=("opencode")
    fi

    # Kilo 7.8.x supports both `kilo` and `kilocode` commands. Config and
    # plugin roots are Kilo-specific and must not inherit OpenCode settings.
    local kilo_dir="${KILO_CONFIG_DIR:-${XDG_CONFIG_HOME:-$HOME/.config}/kilo}"
    local explicit_kilo_dir=""
    if [ -n "${KILO_CONFIG:-}" ]; then
        explicit_kilo_dir="$(dirname "$KILO_CONFIG")"
    fi
    if [ -d "$kilo_dir" ] \
        || { [ -n "$explicit_kilo_dir" ] && [ -d "$explicit_kilo_dir" ]; } \
        || command -v kilo >/dev/null 2>&1 || command -v kilocode >/dev/null 2>&1; then
        agents+=("kilo")
    fi

    if [ -n "${AIDER_DESK_DIR:-}" ] || [ -n "${AIDER_DESK_HOME_DIR:-}" ]; then
        local aiderdesk_dir="${AIDER_DESK_DIR:-${AIDER_DESK_HOME_DIR}}"
        [ -d "$aiderdesk_dir" ] && agents+=("aiderdesk")
    elif [ -d "$HOME/.aider-desk/extensions" ]; then
        agents+=("aiderdesk")
    fi

    if [ -n "${OPENCLAW_CONFIG_PATH:-}" ]; then
        local openclaw_config_dir
        openclaw_config_dir="$(dirname "$OPENCLAW_CONFIG_PATH")"
        [ -d "$openclaw_config_dir" ] && agents+=("openclaw")
    elif [ -n "${OPENCLAW_STATE_DIR:-}" ]; then
        [ -d "$OPENCLAW_STATE_DIR" ] && agents+=("openclaw")
    elif [ -n "${OPENCLAW_HOME:-}" ]; then
        [ -d "$OPENCLAW_HOME" ] && agents+=("openclaw")
    elif [ -d "$HOME/.openclaw/plugins" ]; then
        agents+=("openclaw")
    fi

    local pi_agent_dir="${PI_CODING_AGENT_DIR:-$HOME/.pi/agent}"
    if [ -d "$pi_agent_dir" ] || command -v pi >/dev/null 2>&1; then
        agents+=("pi")
    fi

    echo "${agents[@]}"
}

# --- Parse arguments ---

while [ $# -gt 0 ]; do
    case "$1" in
        --pip)     [ -z "$INSTALL_MODE" ] || { err "--pip, --venv, and --uv are mutually exclusive"; exit 1; }; INSTALL_MODE=pip; shift ;;
        --venv)    [ -z "$INSTALL_MODE" ] || { err "--pip, --venv, and --uv are mutually exclusive"; exit 1; }; INSTALL_MODE=venv; shift ;;
        --uv)      [ -z "$INSTALL_MODE" ] || { err "--pip, --venv, and --uv are mutually exclusive"; exit 1; }; INSTALL_MODE=uv; shift ;;
        --ide)     [ $# -ge 2 ] || { echo "Error: --ide requires a value" >&2; exit 1; }; IDE="$2"; shift 2 ;;
        --profile) [ $# -ge 2 ] || { echo "Error: --profile requires a value" >&2; exit 1; }; PROFILE="$2"; shift 2 ;;
        --version) [ $# -ge 2 ] || { echo "Error: --version requires a value" >&2; exit 1; }; VERSION="$2"; shift 2 ;;
        --no-setup) NO_SETUP=true; shift ;;
        --tkinter) INSTALL_TKINTER=true; shift ;;
        --gobject) INSTALL_GOBJECT=true; shift ;;
        -h|--help) usage; exit 0 ;;
        *)         SETUP_ARGS+=("$1"); shift ;;
    esac
done

# --- Auto-detect install mode ---

if [ -z "$INSTALL_MODE" ]; then
    if has_uv; then
        INSTALL_MODE=uv
        log "Auto-detected: uv available, using uv tool install"
    else
        INSTALL_MODE=venv
        log "Auto-detected: uv not found, using venv + pip"
    fi
fi

if is_bootc_runtime; then
    BOOTC_RUNTIME=true
    log "Detected deployed bootc/ostree image runtime"
    echo "  Runtime OS packages will not be installed."
    echo "  Provide required OS dependencies in the image or deployment."
fi

# --- Step 1: Find Python 3.10+ ---

find_python() {
    local py
    for py in python3 python; do
        if command -v "$py" >/dev/null 2>&1; then
            if "$py" -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" 2>/dev/null; then
                echo "$py"
                return
            fi
        fi
    done
    return 1
}

log "Checking Python version..."
PYTHON=$(find_python) || {
    err "Python 3.10+ is required but not found."
    echo "  Install Python from https://www.python.org/downloads/"
    exit 1
}
PY_VERSION=$("$PYTHON" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}')")
ok "Python $PY_VERSION ($PYTHON)"

# --- Step 2: Build package spec ---

PKG="ai-guardian"
if [ -n "$VERSION" ]; then
    case "$VERSION" in
        *.whl)
            if [ ! -f "$VERSION" ]; then
                err "Wheel file not found: $VERSION"
                exit 1
            fi
            PKG="$VERSION"
            ;;
        *)
            PKG="ai-guardian==$VERSION"
            ;;
    esac
fi

# --- Step 2b: Detect running daemon/tray (for restart after upgrade) ---

DAEMON_WAS_RUNNING=false
TRAY_WAS_RUNNING=false
STATE_DIR="${AI_GUARDIAN_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/ai-guardian}"

DAEMON_PID_FILE="$STATE_DIR/daemon.pid"
if [ -f "$DAEMON_PID_FILE" ]; then
    DAEMON_PID=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['pid'])" "$DAEMON_PID_FILE" 2>/dev/null)
    if [ -n "$DAEMON_PID" ] && kill -0 "$DAEMON_PID" 2>/dev/null; then
        DAEMON_WAS_RUNNING=true
    fi
fi

TRAY_LOCK="$STATE_DIR/tray.lock"
if [ -f "$TRAY_LOCK" ]; then
    TRAY_PID=$(cat "$TRAY_LOCK" 2>/dev/null)
    if [ -n "$TRAY_PID" ] && kill -0 "$TRAY_PID" 2>/dev/null; then
        TRAY_WAS_RUNNING=true
    fi
fi

# --- Step 2c: Install Linux system headers for PyGObject (if needed) ---

if [ "$(uname -s)" = "Linux" ]; then
    # Skip on headless — tray (and PyGObject) only needed with a display
    HEADERS_HAS_DISPLAY=false
    [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] && HEADERS_HAS_DISPLAY=true

    if [ "$BOOTC_RUNTIME" = true ]; then
        echo "  Skipping GObject headers — provide them in the bootc image or deployment"
    elif [ "$HEADERS_HAS_DISPLAY" = false ]; then
        echo "  Skipping GObject headers — no display detected (headless environment)"
    elif [ "$INSTALL_MODE" = "uv" ]; then
        echo "  Skipping GObject build headers — uv uses system gi via symlink (no compilation)"
    else
        NEED_GI_HEADERS=false
        "$PYTHON" -c "import gi" 2>/dev/null || NEED_GI_HEADERS=true

        if [ "$NEED_GI_HEADERS" = true ]; then
            log "Installing GObject Introspection headers (required for tray on Linux)..."
            if command -v dnf >/dev/null 2>&1; then
                sudo dnf install -y gobject-introspection-devel cairo-gobject-devel pkg-config python3-devel gcc 2>/dev/null && \
                    ok "GObject headers installed via dnf" || \
                    echo "  Warning: could not install GObject headers — tray may not work"
            elif command -v apt-get >/dev/null 2>&1; then
                sudo apt-get install -y libgirepository1.0-dev gcc libcairo2-dev pkg-config python3-dev gir1.2-ayatanaappindicator3-0.1 2>/dev/null && \
                    ok "GObject headers installed via apt" || \
                    echo "  Warning: could not install GObject headers — tray may not work"
            elif command -v zypper >/dev/null 2>&1; then
                sudo zypper install -y gobject-introspection-devel cairo-devel pkg-config python3-devel gcc 2>/dev/null && \
                    ok "GObject headers installed via zypper" || \
                    echo "  Warning: could not install GObject headers — tray may not work"
            elif command -v pacman >/dev/null 2>&1; then
                sudo pacman -S --noconfirm gobject-introspection cairo pkgconf python gcc 2>/dev/null && \
                    ok "GObject headers installed via pacman" || \
                    echo "  Warning: could not install GObject headers — tray may not work"
            else
                echo "  Warning: could not detect package manager for GObject headers."
                echo "  Install manually:"
                echo "    Fedora/RHEL:     sudo dnf install gobject-introspection-devel cairo-gobject-devel pkg-config python3-devel gcc"
                echo "    Debian/Ubuntu:   sudo apt install libgirepository1.0-dev gcc libcairo2-dev pkg-config python3-dev"
                echo "    openSUSE:        sudo zypper install gobject-introspection-devel cairo-devel pkg-config python3-devel gcc"
                echo "    Arch:            sudo pacman -S gobject-introspection cairo pkgconf python gcc"
            fi
        else
            ok "GObject Introspection already available"
        fi
    fi
fi

# --- Step 3: Install ai-guardian ---

INSTALL_DESC=""

case "$INSTALL_MODE" in
    uv)
        if ! has_uv; then
            err "uv is required but not installed."
            echo "  Install uv: https://docs.astral.sh/uv/getting-started/installation/"
            exit 1
        fi
        log "Installing ai-guardian via uv tool install..."
        uv tool install --force "$PKG"
        INSTALL_DESC="uv tool install"
        ;;
    venv)
        log "Creating virtual environment at $VENV_DIR..."
        if has_uv; then
            uv venv "$VENV_DIR" --python "$PYTHON" --quiet
        else
            "$PYTHON" -m venv "$VENV_DIR"
        fi
        # shellcheck disable=SC1091
        . "$VENV_DIR/bin/activate"
        PYTHON="$VENV_DIR/bin/python"
        ok "Virtual environment activated"

        log "Installing ai-guardian..."
        if has_uv; then
            uv pip install --python "$PYTHON" --quiet "$PKG"
        else
            "$PYTHON" -m pip install --quiet "$PKG"
        fi
        INSTALL_DESC="pip (venv at $VENV_DIR)"
        ;;
    pip)
        log "Installing ai-guardian via pip..."
        "$PYTHON" -m pip install --quiet "$PKG"
        INSTALL_DESC="pip (system)"
        ;;
esac

# Resolve the ai-guardian command for post-install steps
if [ "$INSTALL_MODE" = "uv" ]; then
    AG_CMD="ai-guardian"
    if ! command -v ai-guardian >/dev/null 2>&1; then
        AG_CMD="$HOME/.local/bin/ai-guardian"
    fi
    AG_VERSION=$("$AG_CMD" --version 2>&1 | awk 'NR == 1 {print $NF}')
else
    AG_CMD="$PYTHON -m ai_guardian"
    AG_VERSION=$($AG_CMD --version 2>&1 | awk 'NR == 1 {print $NF}')
fi
ok "ai-guardian $AG_VERSION installed ($INSTALL_DESC)"

# --- Step 3a: Make GObject Introspection available for Linux tray ---

if [ "$(uname -s)" = "Linux" ]; then
    # Skip on headless systems — tray needs a display
    LINUX_HAS_DISPLAY=false
    [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] && LINUX_HAS_DISPLAY=true

    if [ "$LINUX_HAS_DISPLAY" = false ]; then
        echo "  Skipping GObject setup — no display detected (headless environment)"
    elif [ "$INSTALL_MODE" = "uv" ]; then
        # uv tool creates an isolated env that can't see system gi.
        # Symlink system gi into uv's site-packages (no compilation needed).
        # Guard the optional probe: set -e must not abort before the warning
        # below when the selected system Python cannot import gi.
        if ! GI_PATH=$("$PYTHON" -c "import gi; print(gi.__path__[0])" 2>/dev/null); then
            GI_PATH=""
        fi
        if [ -n "$GI_PATH" ]; then
            UV_TOOL_DIR="$HOME/.local/share/uv/tools/ai-guardian"
            UV_SITE=$(find "$UV_TOOL_DIR" -path "*/site-packages" -type d 2>/dev/null | head -1)
            if [ -n "$UV_SITE" ] && [ ! -e "$UV_SITE/gi" ]; then
                GI_PARENT=$(dirname "$GI_PATH")
                ln -sf "$GI_PATH" "$UV_SITE/gi"
                # Also link the _gi C extension and package metadata
                for pattern in "_gi*.so" "_gi*.cpython*.so" "PyGObject*.egg-info" "pygobject*.dist-info"; do
                    for f in "$GI_PARENT"/$pattern; do
                        [ -e "$f" ] && ln -sf "$f" "$UV_SITE/"
                    done
                done
                ok "System gi symlinked into uv environment"
            elif [ -e "$UV_SITE/gi" ]; then
                ok "gi already available in uv environment"
            else
                echo "  Warning: could not find uv tool site-packages — tray may not work"
            fi
        else
            echo "  Warning: system gi (python3-gobject) not found"
            if [ "$BOOTC_RUNTIME" = true ]; then
                echo "  Provide python3-gobject in the bootc image or deployment"
            else
                echo "  Install it:  sudo dnf install python3-gobject  (or: sudo apt install python3-gi)"
            fi
        fi
    else
        # venv/pip: install PyGObject into the environment
        GI_INSTALLED=false
        if "$PYTHON" -c "import gi" 2>/dev/null; then
            GI_INSTALLED=true
        elif has_uv; then
            uv pip install --python "$PYTHON" --quiet PyGObject 2>/dev/null && GI_INSTALLED=true
        fi
        if [ "$GI_INSTALLED" = false ]; then
            "$PYTHON" -m pip install --quiet PyGObject 2>/dev/null && GI_INSTALLED=true
        fi
        if [ "$GI_INSTALLED" = true ]; then
            ok "GObject Introspection available (tray will use AppIndicator backend)"
        elif [ "$BOOTC_RUNTIME" = true ]; then
            echo "  PyGObject system dependencies must be provided in the bootc image or deployment"
        else
            echo "  Warning: PyGObject install failed — tray may not work on Linux"
            echo "  System headers may be needed:"
            echo "    Fedora/RHEL:   sudo dnf install gobject-introspection-devel cairo-gobject-devel pkg-config python3-devel gcc"
            echo "    Debian/Ubuntu: sudo apt install libgirepository1.0-dev gcc libcairo2-dev pkg-config python3-dev"
        fi
    fi
fi

# --- Step 3b: Restart daemon/tray if they were running before upgrade ---

RESTARTED=""
if [ "$DAEMON_WAS_RUNNING" = true ]; then
    log "Restarting daemon (was running before upgrade)..."
    $AG_CMD daemon stop 2>/dev/null || true
    $AG_CMD daemon start --background 2>/dev/null && {
        ok "Daemon restarted"
        RESTARTED="${RESTARTED:+$RESTARTED, }daemon"
    } || echo "  Warning: daemon restart failed — start manually with: ai-guardian daemon start"
fi

if [ "$TRAY_WAS_RUNNING" = true ]; then
    log "Restarting tray (was running before upgrade)..."
    $AG_CMD tray stop 2>/dev/null || true
    $AG_CMD tray start --background 2>/dev/null && {
        ok "Tray restarted"
        RESTARTED="${RESTARTED:+$RESTARTED, }tray"
    } || echo "  Warning: tray restart failed — start manually with: ai-guardian tray start"
fi

# Auto-start daemon and tray on fresh install (if not already running)
if [ "$DAEMON_WAS_RUNNING" = false ]; then
    $AG_CMD daemon start --background 2>/dev/null && ok "Daemon started" || true
fi
if [ "$TRAY_WAS_RUNNING" = false ]; then
    # Skip tray on headless Linux (no display)
    START_TRAY=true
    if [ "$(uname -s)" = "Linux" ]; then
        [ -z "${DISPLAY:-}" ] && [ -z "${WAYLAND_DISPLAY:-}" ] && START_TRAY=false
    fi
    if [ "$START_TRAY" = true ]; then
        $AG_CMD tray start --background 2>/dev/null && ok "Tray started" || true
    fi
fi

# --- Step 3c: Install tkinter (optional) ---

if [ "$INSTALL_TKINTER" = true ]; then
    # Skip on headless systems — tkinter needs a display
    HAS_DISPLAY=false
    case "$(uname -s)" in
        Darwin) HAS_DISPLAY=true ;;  # macOS always has a display
        Linux)  [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] && HAS_DISPLAY=true ;;
        *)      HAS_DISPLAY=true ;;  # Windows always has a display
    esac

    if [ "$HAS_DISPLAY" = false ]; then
        echo "  Skipping tkinter — no display detected (headless environment)"
        echo "  Tray plugin forms will use NiceGUI browser form or headless fallback"
    elif "$PYTHON" -c "import tkinter" 2>/dev/null; then
        ok "tkinter already available"
    elif [ "$BOOTC_RUNTIME" = true ] && [ "$(uname -s)" = "Linux" ]; then
        echo "  Skipping tkinter package installation — provide Tcl/Tk in the bootc image or deployment"
        echo "  Continuing with NiceGUI browser form or headless fallback"
    else
        case "$(uname -s)" in
            Darwin)
                if command -v brew >/dev/null 2>&1; then
                    brew install tcl-tk 2>/dev/null || true
                    ok "tcl-tk installed via Homebrew (rebuild Python with pyenv to activate)"
                else
                    echo "  tkinter requires Tcl/Tk. Install options:"
                    echo "    - Use system Python (/usr/bin/python3) which includes tkinter"
                    echo "    - Install Homebrew (https://brew.sh) then: brew install tcl-tk"
                    echo "    - Download Tcl/Tk from https://www.tcl.tk/software/tcltk/"
                    echo "  Continuing without tkinter (NiceGUI browser or headless fallback)"
                fi
                ;;
            Linux)
                if command -v dnf >/dev/null 2>&1; then
                    PY_MINOR=$("$PYTHON" -c "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}')")
                    sudo dnf install -y "python${PY_MINOR}-tkinter" 2>/dev/null && ok "tkinter installed via dnf" || {
                        sudo dnf install -y python3-tkinter 2>/dev/null && ok "tkinter installed via dnf" || \
                            echo "  Could not install tkinter via dnf. Continuing with NiceGUI fallback."
                    }
                elif command -v apt-get >/dev/null 2>&1; then
                    sudo apt-get install -y python3-tk 2>/dev/null && ok "tkinter installed via apt" || \
                        echo "  Could not install tkinter via apt. Continuing with NiceGUI fallback."
                elif command -v apk >/dev/null 2>&1; then
                    sudo apk add py3-tkinter 2>/dev/null && ok "tkinter installed via apk" || \
                        echo "  Could not install tkinter via apk. Continuing with NiceGUI fallback."
                else
                    echo "  Could not detect package manager. Install tkinter manually:"
                    echo "    RHEL/Fedora: dnf install python3-tkinter"
                    echo "    Debian/Ubuntu: apt install python3-tk"
                    echo "    Alpine: apk add py3-tkinter"
                    echo "  Continuing without tkinter (NiceGUI browser or headless fallback)"
                fi
                ;;
            *)
                echo "  tkinter should be included with your Python installation."
                echo "  If not, reinstall Python from https://www.python.org/downloads/"
                echo "  Continuing without tkinter (NiceGUI browser or headless fallback)"
                ;;
        esac
    fi
fi

# --- Step 3d: Install python3-gobject (optional, Linux only) ---

if [ "$INSTALL_GOBJECT" = true ]; then
    if [ "$(uname -s)" != "Linux" ]; then
        echo "  Skipping --gobject — only needed on Linux"
    else
        LINUX_HAS_DISPLAY_GI=false
        [ -n "${DISPLAY:-}" ] || [ -n "${WAYLAND_DISPLAY:-}" ] && LINUX_HAS_DISPLAY_GI=true

        if [ "$LINUX_HAS_DISPLAY_GI" = false ]; then
            echo "  Skipping python3-gobject — no display detected (headless environment)"
        elif "$PYTHON" -c "import gi" 2>/dev/null; then
            ok "python3-gobject already available"
        elif [ "$BOOTC_RUNTIME" = true ]; then
            echo "  Skipping python3-gobject package installation — provide it in the bootc image or deployment"
        else
            if command -v dnf >/dev/null 2>&1; then
                sudo dnf install -y python3-gobject 2>/dev/null && ok "python3-gobject installed via dnf" || \
                    echo "  Could not install python3-gobject via dnf. Install manually: sudo dnf install python3-gobject"
            elif command -v apt-get >/dev/null 2>&1; then
                sudo apt-get install -y python3-gi 2>/dev/null && ok "python3-gi installed via apt" || \
                    echo "  Could not install python3-gi via apt. Install manually: sudo apt install python3-gi"
            elif command -v zypper >/dev/null 2>&1; then
                sudo zypper install -y python3-gobject 2>/dev/null && ok "python3-gobject installed via zypper" || \
                    echo "  Could not install python3-gobject via zypper. Install manually: sudo zypper install python3-gobject"
            elif command -v pacman >/dev/null 2>&1; then
                sudo pacman -S --noconfirm python-gobject 2>/dev/null && ok "python-gobject installed via pacman" || \
                    echo "  Could not install python-gobject via pacman. Install manually: sudo pacman -S python-gobject"
            else
                echo "  Could not detect package manager. Install python3-gobject manually:"
                echo "    Fedora/RHEL: sudo dnf install python3-gobject"
                echo "    Debian/Ubuntu: sudo apt install python3-gi"
                echo "    openSUSE: sudo zypper install python3-gobject"
                echo "    Arch: sudo pacman -S python-gobject"
            fi
        fi
    fi
fi

# --- Step 3e: Auto-detect installed IDEs and update/install their hooks ---

if [ -z "$IDE" ] && [ "$NO_SETUP" = false ]; then
    DETECTED=$(detect_installed_agents)
    if [ -n "$DETECTED" ]; then
        log "Detected installed IDEs, setting up hooks..."
        UPDATED=()
        for agent in $DETECTED; do
            if $AG_CMD setup --ide "$agent" --install-scanner --force --yes \
                "${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"}" >/dev/null 2>&1; then
                UPDATED+=("$agent")
            fi
        done
        if [ ${#UPDATED[@]} -gt 0 ]; then
            ok "Updated hooks for: ${UPDATED[*]}"
        fi
    else
        echo ""
        echo "  No supported IDE installations detected. Run setup explicitly:"
        echo "    ai-guardian setup --ide claude"
    echo "    ai-guardian setup --ide opencode"
    echo "    ai-guardian setup --ide pi"
        echo "    ai-guardian setup --ide cursor"
        echo ""
    fi
fi

# --- Step 4: Create config ---

log "Creating configuration (profile: $PROFILE)..."
$AG_CMD setup --create-config --profile "$PROFILE" --yes 2>&1 | tail -1
CONFIG_PATH="$HOME/.config/ai-guardian/ai-guardian.json"
ok "Config at $CONFIG_PATH"

# --- Step 5: Setup IDE hooks (only when --ide is provided) ---

if [ -n "$IDE" ]; then
    log "Setting up hooks for $IDE..."
    SETUP_OUTPUT=$($AG_CMD setup --ide "$IDE" --install-scanner --force --yes \
        "${SETUP_ARGS[@]+"${SETUP_ARGS[@]}"}" 2>&1) || true
    echo "$SETUP_OUTPUT" | grep -v "^$" | tail -3
    if echo "$SETUP_OUTPUT" | grep -q "already configured"; then
        ok "Hooks already configured for $IDE"
    else
        ok "Hooks installed for $IDE"
    fi
fi

# --- Step 6: Verify installation ---

log "Verifying installation..."
$AG_CMD doctor 2>&1 | tail -5 || true

# --- Step 7: Summary ---

echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "  AI Guardian $AG_VERSION installed successfully"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo "  Version:  $AG_VERSION"
echo "  Install:  $INSTALL_DESC"
echo "  Config:   $CONFIG_PATH"
echo "  Profile:  $PROFILE"
if [ "$INSTALL_MODE" = "venv" ]; then
    echo "  Venv:     $VENV_DIR"
fi
if [ -n "$IDE" ]; then
    echo "  IDE:      $IDE"
elif [ -n "${UPDATED+x}" ] && [ ${#UPDATED[@]} -gt 0 ]; then
    echo "  Updated:  ${UPDATED[*]}"
fi
if "$PYTHON" -c "import tkinter" 2>/dev/null; then
    echo "  Popups:   tkinter (native dialogs)"
    if [ "$INSTALL_MODE" = "uv" ]; then
        echo "            Note: uv's python-build-standalone may have incomplete Tcl/Tk."
        echo "            If native popups fail, NiceGUI browser fallback activates automatically."
    fi
elif "$PYTHON" -c "import nicegui" 2>/dev/null; then
    echo "  Popups:   NiceGUI (browser-based form)"
else
    echo "  Popups:   NiceGUI dependency unavailable (installation incomplete)"
fi
if [ -n "$RESTARTED" ]; then
    echo "  Restarted: $RESTARTED"
fi

if [ "$(uname -s)" = "Linux" ] && [ "${HEADERS_HAS_DISPLAY:-}" != false ]; then
    GI_AVAILABLE=false
    if [ "$INSTALL_MODE" = "uv" ]; then
        UV_TOOL_DIR="$HOME/.local/share/uv/tools/ai-guardian"
        UV_SITE=$(find "$UV_TOOL_DIR" -path "*/site-packages" -type d 2>/dev/null | head -1)
        [ -n "$UV_SITE" ] && [ -e "$UV_SITE/gi" ] && GI_AVAILABLE=true
    else
        "$PYTHON" -c "import gi" 2>/dev/null && GI_AVAILABLE=true
    fi

    if [ "$GI_AVAILABLE" = false ]; then
        echo ""
        printf '  \033[1;33m⚠️  Optional: System tray requires python3-gobject (not installed)\033[0m\n'
        if [ "$BOOTC_RUNTIME" = true ]; then
            echo "      Provide python3-gobject in the bootc image or deployment"
        elif command -v dnf >/dev/null 2>&1; then
            echo "      Install it:  sudo dnf install python3-gobject"
        elif command -v apt-get >/dev/null 2>&1; then
            echo "      Install it:  sudo apt install python3-gi"
        elif command -v zypper >/dev/null 2>&1; then
            echo "      Install it:  sudo zypper install python3-gobject"
        elif command -v pacman >/dev/null 2>&1; then
            echo "      Install it:  sudo pacman -S python-gobject"
        else
            echo "      Install python3-gobject using your package manager"
        fi
        echo "      Then start:  ai-guardian tray start"
        echo "      The tray is optional — ai-guardian works without it."
    fi
fi
echo ""
echo "  Popup override env vars:"
echo "    AI_GUARDIAN_NO_TKINTER=1   skip tkinter, use NiceGUI"
echo ""
echo "  Next steps:"
if [ -z "$IDE" ] && { [ -z "${UPDATED+x}" ] || [ ${#UPDATED[@]} -eq 0 ]; }; then
    echo "    ai-guardian setup --ide <NAME>  # setup hooks for your IDE"
fi
echo "    ai-guardian doctor              # verify setup"
echo "    ai-guardian --help              # see all commands"
DAEMON_NOW_RUNNING=false
TRAY_NOW_RUNNING=false
if [ -f "$DAEMON_PID_FILE" ]; then
    NOW_PID=$(python3 -c "import json,sys; print(json.load(open(sys.argv[1]))['pid'])" "$DAEMON_PID_FILE" 2>/dev/null)
    [ -n "$NOW_PID" ] && kill -0 "$NOW_PID" 2>/dev/null && DAEMON_NOW_RUNNING=true
fi
if [ -f "$TRAY_LOCK" ]; then
    NOW_PID=$(cat "$TRAY_LOCK" 2>/dev/null)
    [ -n "$NOW_PID" ] && kill -0 "$NOW_PID" 2>/dev/null && TRAY_NOW_RUNNING=true
fi
if [ "$DAEMON_NOW_RUNNING" = true ] || [ "$TRAY_NOW_RUNNING" = true ]; then
    echo ""
    echo "  Running:"
    [ "$DAEMON_NOW_RUNNING" = true ] && echo "    ● daemon"
    [ "$TRAY_NOW_RUNNING" = true ] && echo "    ● tray"
fi
if [ "$DAEMON_NOW_RUNNING" = false ] || [ "$TRAY_NOW_RUNNING" = false ]; then
    echo ""
    echo "  Optional (auto-starts on first prompt):"
    [ "$DAEMON_NOW_RUNNING" = false ] && echo "    ai-guardian daemon start        # start background daemon now"
    [ "$TRAY_NOW_RUNNING" = false ] && echo "    ai-guardian tray start          # start system tray now"
fi
if [ "$INSTALL_MODE" = "venv" ]; then
    echo "    source $VENV_DIR/bin/activate  # activate venv"
fi
echo ""
