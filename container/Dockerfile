# syntax=docker/dockerfile:1
# ai-guardian container image
#
# Multi-stage UBI-based container with ai-guardian and all headless-capable IDEs.
# Stage 1 (builder): installs all tools and dependencies
# Stage 2 (runtime): minimal image with only runtime artifacts
#
# Pull:
#   podman pull quay.io/redhatproductsecurity/ai-guardian:latest
#   podman pull quay.io/redhatproductsecurity/ai-guardian:dev
#
# Build locally:
#   Podman: podman build -t ai-guardian container/
#   Docker:  docker build -t ai-guardian container/
#   Podman: podman build --build-arg AI_GUARDIAN_VERSION=1.24.0 -t ai-guardian container/
#   Docker:  docker build --build-arg AI_GUARDIAN_VERSION=1.24.0 -t ai-guardian container/
#   Include GitGuardian: podman build --build-arg INCLUDE_GITGUARDIAN=true -t ai-guardian container/
#
# Run:
#   Podman: podman run -it -p 63152 ai-guardian
#   Docker:  docker run -it -p 63152 ai-guardian
#
#   With IDE:
#   Podman: podman run -it -p 63152 -e AI_GUARDIAN_IDE=opencode ai-guardian
#   Docker:  docker run -it -p 63152 -e AI_GUARDIAN_IDE=opencode ai-guardian
#
#   Find mapped port:
#   Podman: podman port <container-name>
#   Docker:  docker port <container-name>
#
# Using run.sh (handles both engines):
#   ./container/run.sh                         # uses podman by default
#   CONTAINER_ENGINE=docker ./container/run.sh # use docker instead
#
# Local wheel:
#   WHEEL_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ai-guardian-wheel.XXXXXX")"
#   uv build --wheel --out-dir "$WHEEL_DIR"
#   WHEEL_PATH="$(printf '%s\n' "$WHEEL_DIR"/ai_guardian-*.whl | head -n 1)"
#   WHEEL_NAME="$(basename "$WHEEL_PATH")"
#   cp "$WHEEL_PATH" "container/vendor/$WHEEL_NAME"
#   podman build --build-arg AI_GUARDIAN_VERSION="$WHEEL_NAME" -t ai-guardian container/

# ============================================================
# Stage 1: builder — install everything, discard build tools
# ============================================================
FROM registry.access.redhat.com/ubi10/ubi-minimal:latest AS builder

ARG AI_GUARDIAN_VERSION=1.24.0
ARG UV_VERSION=0.11.16
ARG OPENCODE_VERSION=1.19.0
ARG PI_VERSION=0.99.0
ARG GROK_VERSION=1.0.63
ARG QWEN_VERSION=0.29.4
ARG OPENCLAW_VERSION=2026.6.1
ARG GH_VERSION=2.74.1
ARG GLAB_VERSION=1.91.0
ARG INCLUDE_GITGUARDIAN=false

# Copy wheel files if present (Dockerfile included to guarantee COPY succeeds
# even when no .whl files exist in the build context)
COPY Dockerfile vendor/ai_guardian-*.whl /tmp/

# Build-time system packages
RUN microdnf install -y --nodocs \
        git curl bash tar gzip xz findutils sed \
        ca-certificates python3 python3-pip nodejs \
    && microdnf clean all

# uv — Python package manager
RUN curl -LsSf --retry 5 --retry-all-errors --retry-delay 2 \
    "https://astral.sh/uv/${UV_VERSION}/install.sh" \
    | env INSTALLER_NO_MODIFY_PATH=1 UV_INSTALL_DIR=/usr/local/bin sh \
    && uv --version

# ai-guardian — from wheel if provided, otherwise PyPI
RUN echo "Installing ai-guardian: ${AI_GUARDIAN_VERSION}" \
    && case "${AI_GUARDIAN_VERSION}" in \
        *.whl) UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
               uv tool install "/tmp/${AI_GUARDIAN_VERSION}" \
               --with rapidocr==3.10.0 ;; \
        *)     UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
               uv tool install "ai-guardian==${AI_GUARDIAN_VERSION}" \
               --with rapidocr==3.10.0 ;; \
    esac \
    && chmod -R a+rX /opt/uv-tools \
    && rm -f /tmp/ai_guardian-*.whl /tmp/Dockerfile \
    && ln -sf /usr/local/bin/ai-guardian /usr/bin/ai-guardian \
    && (ai-guardian --version || echo "ai-guardian installed (version check skipped under emulation)")

# Replace opencv-python with headless variant (no X11/GUI deps needed).
# Order matters: uninstall first so cv2/ is removed, then headless recreates it.
RUN uv pip uninstall --python /opt/uv-tools/ai-guardian/bin/python3 opencv-python \
    && uv pip install --python /opt/uv-tools/ai-guardian/bin/python3 opencv-python-headless

# Local secret scanners. Versions come from the scanner pins bundled with AI Guardian.
# GitGuardian is an opt-in cloud scanner; its CLI and bundled runtime are included
# only when INCLUDE_GITGUARDIAN=true is passed at build time.
# The optional BuildKit secret authenticates GitHub API requests without
# persisting the token in an image layer. Local builds remain unauthenticated.
RUN --mount=type=secret,id=github_token,required=false \
    if [ -f /run/secrets/github_token ]; then \
        export GITHUB_TOKEN="$(cat /run/secrets/github_token)"; \
    fi; \
    ai-guardian scanner install gitleaks --use-pinned \
    && test -x /usr/local/bin/gitleaks \
    && ai-guardian scanner install betterleaks --use-pinned \
    && test -x /usr/local/bin/betterleaks \
    && ai-guardian scanner install leaktk --use-pinned \
    && test -x /usr/local/bin/leaktk \
    && ai-guardian scanner install secretlint --use-pinned \
    && test -x /usr/local/bin/secretlint \
    && mkdir -p /usr/local/bin/.ai-guardian \
    && touch /usr/local/bin/.ai-guardian/.keep \
    && if [ "${INCLUDE_GITGUARDIAN}" = "true" ]; then \
        ai-guardian scanner install gitguardian --use-pinned \
        && test -x /usr/local/bin/ggshield; \
    else \
        echo "GitGuardian omitted (set INCLUDE_GITGUARDIAN=true to include the cloud-scanner CLI)"; \
    fi

# detect-secrets is a Python package. Install its pinned version into a separate
# uv tool environment so it remains available in the runtime image without pip.
RUN DETECT_SECRETS_VERSION=$(/opt/uv-tools/ai-guardian/bin/python -c \
        "from ai_guardian.scanners.installer import ScannerInstaller; print(ScannerInstaller().get_pinned_version('detect-secrets'))") \
    && test -n "$DETECT_SECRETS_VERSION" \
    && test "$DETECT_SECRETS_VERSION" != unknown \
    && UV_TOOL_DIR=/opt/uv-tools UV_TOOL_BIN_DIR=/usr/local/bin \
        uv tool install --python /opt/uv-tools/ai-guardian/bin/python \
            "detect-secrets==${DETECT_SECRETS_VERSION}" \
    && test -x /usr/local/bin/detect-secrets

# Node.js CLIs (installed to /opt/npm for predictable COPY paths)
# Qwen Code is Apache-2.0; 0.29.4 source: b3a9f5dd83bc543abeb10c5343a2d123655130ae.
RUN npm install -g --prefix /opt/npm \
        @google/gemini-cli @openai/codex "@xai-official/grok@${GROK_VERSION}" "openclaw@${OPENCLAW_VERSION}" \
        "@qwen-code/qwen-code@${QWEN_VERSION}" \
        "@earendil-works/pi-coding-agent@${PI_VERSION}" 2>/dev/null \
    && test -x /opt/npm/bin/qwen \
    && QWEN_INSTALLED_VERSION="$(PATH="/opt/npm/bin:$PATH" qwen --version)" \
    && test "$QWEN_INSTALLED_VERSION" = "${QWEN_VERSION}" \
    && (PATH="/opt/npm/bin:$PATH" gemini --version 2>/dev/null || echo "Gemini CLI installed") \
    && (PATH="/opt/npm/bin:$PATH" codex --version 2>/dev/null || echo "Codex CLI installed") \
    && (PATH="/opt/npm/bin:$PATH" grok --version 2>/dev/null || echo "Grok Build CLI installed") \
    && (PATH="/opt/npm/bin:$PATH" openclaw --version 2>/dev/null || echo "OpenClaw installed") \
    && (PATH="/opt/npm/bin:$PATH" pi --version 2>/dev/null || echo "Pi ${PI_VERSION} installed")

# OpenCode V1 publishes Linux archives; V2 publishes platform packages on npm.
# Keep both generations at the same runtime path for the support image and smoke
# runner, while pinning the selected distribution to OPENCODE_VERSION.
RUN mkdir -p /opt/opencode/.opencode/bin \
    && case "${OPENCODE_VERSION%%.*}" in \
        1) \
            case "$(uname -m)" in \
                x86_64) OPENCODE_ARCH=x64 ;; \
                aarch64|arm64) OPENCODE_ARCH=arm64 ;; \
                *) echo "Unsupported OpenCode architecture: $(uname -m)" >&2; exit 1 ;; \
            esac \
            && if [ "$OPENCODE_ARCH" = "x64" ] \
                && ! grep -qwi avx2 /proc/cpuinfo 2>/dev/null; then \
                OPENCODE_ARCH=x64-baseline; \
            fi \
            && OPENCODE_ARCHIVE="/tmp/opencode-linux-${OPENCODE_ARCH}.tar.gz" \
            && curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 \
                -o "$OPENCODE_ARCHIVE" \
                "https://github.com/anomalyco/opencode/releases/download/v${OPENCODE_VERSION}/opencode-linux-${OPENCODE_ARCH}.tar.gz" \
            && tar -xzf "$OPENCODE_ARCHIVE" -C /opt/opencode/.opencode/bin \
            && rm "$OPENCODE_ARCHIVE" ;; \
        2) \
            npm install -g --prefix /opt/npm "@opencode/cli@${OPENCODE_VERSION}" \
            && install -m 0755 \
                /opt/npm/lib/node_modules/@opencode/cli/bin/opencode.exe \
                /opt/opencode/.opencode/bin/opencode ;; \
        *) echo "Unsupported OpenCode generation: ${OPENCODE_VERSION}" >&2; exit 1 ;; \
    esac \
    && test -x /opt/opencode/.opencode/bin/opencode \
    && (/opt/opencode/.opencode/bin/opencode --version 2>/dev/null \
        || echo "OpenCode ${OPENCODE_VERSION} installed")

# Forge CLIs — gh and glab (static Go binaries)
RUN ARCH=$(uname -m | sed 's/aarch64/arm64/;s/x86_64/amd64/') \
    \
    # glab CLI
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 \
        -o /tmp/glab.tar.gz \
        "https://gitlab.com/gitlab-org/cli/-/releases/v${GLAB_VERSION}/downloads/glab_${GLAB_VERSION}_linux_${ARCH}.tar.gz" \
    && tar -xzf /tmp/glab.tar.gz -C /usr/local bin/glab \
    && rm /tmp/glab.tar.gz \
    \
    # gh CLI (with checksum verification)
    && TARBALL="gh_${GH_VERSION}_linux_${ARCH}.tar.gz" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 \
        -o "/tmp/${TARBALL}" \
        "https://github.com/cli/cli/releases/download/v${GH_VERSION}/${TARBALL}" \
    && curl -fsSL --retry 5 --retry-all-errors --retry-delay 2 \
        -o /tmp/gh_checksums.txt \
        "https://github.com/cli/cli/releases/download/v${GH_VERSION}/gh_${GH_VERSION}_checksums.txt" \
    && cd /tmp && grep -F " ${TARBALL}" gh_checksums.txt | sha256sum -c - \
    && tar -xzf "/tmp/${TARBALL}" -C /usr/local/bin --strip-components=2 \
        "gh_${GH_VERSION}_linux_${ARCH}/bin/gh" \
    && rm "/tmp/${TARBALL}" /tmp/gh_checksums.txt \
    \
    && (gh --version 2>/dev/null || echo "gh CLI installed") \
    && (glab --version 2>/dev/null || echo "glab CLI installed")


# ============================================================
# Stage 2: runtime — minimal image with only what's needed
# ============================================================
FROM registry.access.redhat.com/ubi10/ubi-minimal:latest

ARG AI_GUARDIAN_REST_PORT=63152
ARG QWEN_VERSION=0.29.4

# Minimal runtime packages (no python3-pip, no uv, no X11 libs, no build tools)
RUN microdnf install -y --nodocs \
        shadow-utils git jq curl bash tar gzip findutils sed \
        ca-certificates hostname procps-ng \
        python3 nodejs \
    && microdnf clean all

# ai-guardian tool venv + trampoline binary
COPY --from=builder /opt/uv-tools /opt/uv-tools
COPY --from=builder /usr/local/bin/ai-guardian /usr/local/bin/
RUN ln -sf /usr/local/bin/ai-guardian /usr/bin/ai-guardian \
    && (ai-guardian --version || echo "ai-guardian installed (version check skipped under emulation)")

# Local secret scanner launchers and detect-secrets.
COPY --from=builder /usr/local/bin/gitleaks /usr/local/bin/
COPY --from=builder /usr/local/bin/betterleaks /usr/local/bin/
COPY --from=builder /usr/local/bin/leaktk /usr/local/bin/
COPY --from=builder /usr/local/bin/secretlint /usr/local/bin/
COPY --from=builder /usr/local/bin/.ai-guardian /usr/local/bin/.ai-guardian
COPY --from=builder /usr/local/bin/detect-secrets /usr/local/bin/
RUN if [ -d /usr/local/bin/.ai-guardian/gitguardian ]; then \
        bundle_binary="$(find /usr/local/bin/.ai-guardian/gitguardian -type f -name ggshield -print -quit)"; \
        test -n "$bundle_binary"; \
        printf '#!/bin/sh\nexec "%s" "$@"\n' "$bundle_binary" > /usr/local/bin/ggshield; \
        chmod 755 /usr/local/bin/ggshield; \
        ggshield --version; \
    else \
        echo "GitGuardian CLI not included in this image"; \
    fi

# Forge CLIs (static Go binaries)
COPY --from=builder /usr/local/bin/gh /usr/local/bin/
COPY --from=builder /usr/local/bin/glab /usr/local/bin/
RUN ln -sf /usr/local/bin/gh /usr/bin/gh

# Node.js CLIs — copy modules and create bin symlinks from package.json
COPY --from=builder /opt/npm/lib/node_modules /opt/npm/lib/node_modules
RUN node -e " \
    var fs=require('fs'),p=require('path'); \
    ['/opt/npm/lib/node_modules/@google/gemini-cli', \
     '/opt/npm/lib/node_modules/@openai/codex', \
     '/opt/npm/lib/node_modules/@qwen-code/qwen-code', \
      '/opt/npm/lib/node_modules/@xai-official/grok', \
     '/opt/npm/lib/node_modules/openclaw', \
     '/opt/npm/lib/node_modules/@earendil-works/pi-coding-agent'].forEach(function(d){ \
        try{ \
            var pkg=JSON.parse(fs.readFileSync(d+'/package.json')); \
            var b=pkg.bin||{}; \
            if(typeof b==='string'){var o={};o[pkg.name.split('/').pop()]=b;b=o;} \
            Object.keys(b).forEach(function(n){ \
                var t=p.resolve(d,b[n]); \
                try{fs.unlinkSync('/usr/local/bin/'+n);}catch(e){} \
                fs.symlinkSync(t,'/usr/local/bin/'+n); \
                try{fs.chmodSync(t,493);}catch(e){} \
            }); \
        }catch(e){} \
    });" \
    && test -x /usr/local/bin/qwen \
    && QWEN_INSTALLED_VERSION="$(qwen --version)" \
    && test "$QWEN_INSTALLED_VERSION" = "${QWEN_VERSION}" \
    && (gemini --version 2>/dev/null || echo "Gemini CLI available") \
    && (codex --version 2>/dev/null || echo "Codex CLI available") \
    && (grok --version 2>/dev/null || echo "Grok Build CLI available") \
    && (openclaw --version 2>/dev/null || echo "OpenClaw available") \
    && (pi --version 2>/dev/null || echo "Pi CLI available")

# Sandbox user
RUN groupadd -g 1000 sandbox \
    && useradd -m -u 1000 -g sandbox -d /sandbox sandbox \
    && ln -s /sandbox /home/sandbox \
    && rm -f /sandbox/.bash_profile \
    && echo 'export PATH="$HOME/.local/bin:$PATH"' > /sandbox/.bashrc \
    && chown sandbox:sandbox /sandbox/.bashrc \
    && echo 'printf "ai-guardian support container (built on '"$(date)"')\n\n"' \
        > /etc/profile.d/support_banner.sh

# Claude Code is proprietary (All Rights Reserved) — installed at runtime
# with user ToS consent via entrypoint.sh, not at build time.

# OpenCode binary
COPY --from=builder --chown=sandbox:sandbox /opt/opencode/.opencode /sandbox/.opencode

# Kiro CLI is AWS proprietary — installed at runtime with user ToS
# consent via entrypoint.sh, not at build time.

# Prepare config directories
RUN mkdir -p /sandbox/.claude /sandbox/.config /sandbox/.gemini /sandbox/.codex /sandbox/.grok /sandbox/.qwen \
        /sandbox/.kiro /sandbox/.openclaw /sandbox/.pi/agent \
        /sandbox/.config/ai-guardian/profiles \
    && chown -R sandbox:sandbox /sandbox/.claude /sandbox/.config \
        /sandbox/.gemini /sandbox/.codex /sandbox/.grok /sandbox/.qwen /sandbox/.kiro /sandbox/.openclaw \
        /sandbox/.pi

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENV AI_GUARDIAN_REST_PORT=${AI_GUARDIAN_REST_PORT}
LABEL ai-guardian.daemon=true
LABEL ai-guardian.support-image=true

EXPOSE ${AI_GUARDIAN_REST_PORT}

WORKDIR /sandbox
USER sandbox
ENV HOME=/sandbox
ENV PATH="/sandbox/.local/bin:/sandbox/.opencode/bin:${PATH}"
ENV PI_CODING_AGENT_DIR=/sandbox/.pi/agent
ENV QWEN_HOME=/sandbox/.qwen

ENTRYPOINT ["entrypoint.sh"]
CMD ["bash", "-l"]
