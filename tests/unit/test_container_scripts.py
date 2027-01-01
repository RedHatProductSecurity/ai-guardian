"""Tests for the support-image launchers and entrypoint contract."""

import base64
import json
import os
import re
import stat
import subprocess
import sys
import sys
import time
from pathlib import Path

import pytest
import yaml

from ai_guardian.ide_registry import (
    SUPPORTED_CLI_IDE_TYPES,
    SUPPORTED_CONTAINER_CLI_IDE_TYPES,
    SUPPORTED_IDE_TYPES,
    SUPPORTED_OPENSHELL_CLI_IDE_TYPES,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
# Keep launcher coverage aligned with qualified image/runtime support.
CONTAINER_EXCLUDED_IDE_TYPES = frozenset(
    {"chatgpt", "goose", "kilo"}
)  # ChatGPT is MCP-only; Goose is not shipped; Kilo runtime qualification is pending.
CONTAINER_SUPPORTED_IDE_TYPES = tuple(
    ide_type
    for ide_type in SUPPORTED_IDE_TYPES
    if ide_type not in CONTAINER_EXCLUDED_IDE_TYPES
)
CONTAINER_SUPPORTED_CLI_IDE_TYPES = tuple(
    ide_type
    for ide_type in SUPPORTED_CLI_IDE_TYPES
    if ide_type not in CONTAINER_EXCLUDED_IDE_TYPES
)
RUN_SCRIPT = REPO_ROOT / "container" / "run.sh"
ENTRYPOINT_SCRIPT = REPO_ROOT / "container" / "entrypoint.sh"
DOCKERFILE = REPO_ROOT / "container" / "Dockerfile"
OPENSHELL_DOCKERFILE = REPO_ROOT / "container" / "Dockerfile.openshell"
CLI_VERSION_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "cli-version-health.yml"
BUILD_CONTAINER_WORKFLOW = REPO_ROOT / ".github" / "workflows" / "build-container.yml"
RELEASE_READINESS_WORKFLOW = (
    REPO_ROOT / ".github" / "workflows" / "release-readiness.yml"
)
TROUBLESHOOTING_DOC = REPO_ROOT / "docs" / "TROUBLESHOOTING.md"
POLICY_COMPOSER = REPO_ROOT / "container" / "compose_openshell_policy.py"
POLICY_BASE = REPO_ROOT / "container" / "policies" / "base.yaml"
AGENT_POLICY_DIR = REPO_ROOT / "container" / "policies" / "agents"
GITHUB_POLICY = REPO_ROOT / "container" / "openshell-github-readonly-policy.yaml"
GITHUB_READWRITE_POLICY = (
    REPO_ROOT / "container" / "openshell-github-readwrite-policy.yaml"
)


def _latest_stable_release_version() -> str:
    """Return the first stable release listed in the changelog."""
    changelog = (REPO_ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
    match = re.search(
        r"^## \[(?P<version>\d+\.\d+\.\d+)\]",
        changelog,
        flags=re.MULTILINE,
    )
    assert match, "CHANGELOG.md must list a stable release"
    return match.group("version")


def _executable_script(path: Path, body: str) -> Path:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)
    return path


def _launcher_env(tmp_path: Path, executable: Path, capture: Path) -> dict:
    """Return a clean environment for a launcher argument-capture test."""
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path / "home"),
        "CONTAINER_ENGINE": str(executable),
        "OPENSHELL_CLI": str(executable),
        "CAPTURE": str(capture),
    }
    for name in (
        "AI_GUARDIAN_AGENT",
        "AI_GUARDIAN_IDE",
        "AI_GUARDIAN_CONFIG_DIR",
        "AI_GUARDIAN_HOME",
        "AI_GUARDIAN_SETUP_SCOPE",
        "AI_GUARDIAN_PROFILE",
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED",
        "AI_GUARDIAN_HOST_CONFIG_PATH",
        "AI_GUARDIAN_RESTORE_CONFIG",
        "AI_GUARDIAN_OPEN_SHELL_STAGING",
        "AI_GUARDIAN_CONFIG_SOURCE",
        "AI_GUARDIAN_CONFIG_READ_ONLY",
        "ANTHROPIC_API_KEY",
        "ANTHROPIC_VERTEX_PROJECT_ID",
        "VERTEX_AI_PROJECT_ID",
        "VERTEX_AI_REGION",
        "CLOUD_ML_REGION",
        "AI_GUARDIAN_OPEN_SHELL_MODEL",
        "GOOGLE_APPLICATION_CREDENTIALS",
        "GOOGLE_VERTEX_AI_TOKEN",
        "VERTEX_AI_TOKEN",
        "GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
        "VERTEX_AI_SERVICE_ACCOUNT_TOKEN",
        "CODEX_HOME",
        "CODEX_AUTH_ACCESS_TOKEN",
        "CODEX_AUTH_REFRESH_TOKEN",
        "CODEX_AUTH_ACCOUNT_ID",
        "CODEX_AUTH_ID_TOKEN",
        "AI_GUARDIAN_CODEX_NETWORK_ACCESS",
        "AI_GUARDIAN_CODEX_SANDBOX_MODE",
        "AI_GUARDIAN_IMAGE",
        "AI_GUARDIAN_OPEN_SHELL_IMAGE",
        "OPENAI_API_KEY",
        "PI_CODING_AGENT_DIR",
    ):
        env.pop(name, None)
    return env


def _capture_script(path: Path) -> Path:
    return _executable_script(
        path,
        '#!/usr/bin/env bash\nprintf \'%s\\n\' "$@" > "$CAPTURE"\n',
    )


def _captured_args(capture: Path) -> list[str]:
    return capture.read_text(encoding="utf-8").splitlines()


def _env_values(args: list[str], flag: str) -> list[str]:
    return [args[index + 1] for index, value in enumerate(args[:-1]) if value == flag]


def _volume_values(args: list[str]) -> list[str]:
    return _env_values(args, "-v")


def _openshell_env_values(args: list[str]) -> list[str]:
    return _env_values(args, "--env")


def test_container_images_match_project_rapidocr_pin():
    project = (REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"rapidocr==3.10.1"' in project

    for dockerfile in (DOCKERFILE, OPENSHELL_DOCKERFILE):
        contents = dockerfile.read_text(encoding="utf-8")
        assert "rapidocr==3.10.1" in contents
        assert "rapidocr==3.10.0" not in contents
        assert "rapidocr==3.9.2" not in contents


def test_normal_image_precreates_writable_client_config_parents():
    dockerfile = DOCKERFILE.read_text(encoding="utf-8")
    normalized = re.sub(r"\\\s*\n\s*", " ", dockerfile)
    chown_clause = normalized.split("chown -R sandbox:sandbox", 1)[1].split("\n", 1)[0]

    assert "/sandbox/.config/ai-guardian/profiles" in dockerfile
    assert "chown -R sandbox:sandbox /sandbox/.claude /sandbox/.config" in normalized
    assert "/sandbox/.grok" in chown_clause
    assert "/sandbox/.qwen" in chown_clause


def test_qwen_is_pinned_and_executable_only_in_the_normal_image():
    normal = DOCKERFILE.read_text(encoding="utf-8")
    openshell = OPENSHELL_DOCKERFILE.read_text(encoding="utf-8")

    assert normal.count("ARG QWEN_VERSION=0.29.4") == 2
    assert '"@qwen-code/qwen-code@${QWEN_VERSION}"' in normal
    assert "b3a9f5dd83bc543abeb10c5343a2d123655130ae" in normal
    assert "Qwen Code is Apache-2.0" in normal
    assert "'/opt/npm/lib/node_modules/@qwen-code/qwen-code'" in normal
    assert "test -x /opt/npm/bin/qwen" in normal
    assert "test -x /usr/local/bin/qwen" in normal
    assert 'QWEN_INSTALLED_VERSION="$(qwen --version)"' in normal
    assert normal.count('test "$QWEN_INSTALLED_VERSION" = "${QWEN_VERSION}"') == 2
    assert "ENV QWEN_HOME=/sandbox/.qwen" in normal
    assert "qwen" in SUPPORTED_CONTAINER_CLI_IDE_TYPES
    assert "qwen" not in SUPPORTED_OPENSHELL_CLI_IDE_TYPES
    assert "qwen" not in openshell.lower()


def test_docs_requirements_pin_mkdocstrings_compatible_pymdown_extensions():
    requirements = (REPO_ROOT / "docs" / "requirements.txt").read_text(encoding="utf-8")
    assert "mkdocstrings[python]==1.0.6" in requirements
    assert "pymdown-extensions==11.0.1" in requirements


@pytest.mark.skipif(
    os.name == "nt", reason="The container launchers are POSIX shell scripts"
)
class TestContainerLaunchers:
    """Verify launcher defaults, isolation, and argument forwarding."""

    def test_shell_scripts_are_valid_and_executable(self):
        for script in (RUN_SCRIPT, ENTRYPOINT_SCRIPT):
            result = subprocess.run(
                ["bash", "-n", str(script)], capture_output=True, text=True
            )
            assert result.returncode == 0, result.stderr
            assert os.access(script, os.X_OK), f"{script} must be executable"

    @pytest.mark.parametrize(
        ("version", "exit_code", "allowed"),
        [("0.29.4", "0", True), ("0.29.5", "0", False), ("0.29.4", "1", False)],
    )
    def test_qwen_image_version_gate_requires_success_and_exact_pin(
        self, tmp_path, version, exit_code, allowed
    ):
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")
        version_check = re.search(
            r'QWEN_INSTALLED_VERSION="\$\(qwen --version\)" \\\n'
            r'\s*&& test "\$QWEN_INSTALLED_VERSION" = "\$\{QWEN_VERSION\}"',
            dockerfile,
        )
        assert version_check
        _executable_script(
            tmp_path / "qwen",
            '#!/usr/bin/env bash\nprintf "%s\\n" "$MOCK_VERSION"\nexit "$MOCK_STATUS"\n',
        )
        result = subprocess.run(
            ["bash", "-c", version_check.group(0)],
            env={
                "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
                "QWEN_VERSION": "0.29.4",
                "MOCK_VERSION": version,
                "MOCK_STATUS": exit_code,
            },
            capture_output=True,
            text=True,
        )
        assert (result.returncode == 0) is allowed

    @pytest.mark.parametrize("engine_name", ["docker", "podman"])
    def test_qwen_launcher_forwards_openai_by_name_and_isolates_home(
        self, tmp_path, engine_name
    ):
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / engine_name)
        env = _launcher_env(tmp_path, engine, capture)
        env.update(
            QWEN_HOME=str(tmp_path / "host-private-qwen"),
            OPENAI_API_KEY="synthetic-qwen-credential",
            OPENAI_BASE_URL="http://mock-provider.invalid/v1",
            OPENAI_MODEL="synthetic-qwen-model",
            OPENAI_WIRE_API="responses",
        )
        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "qwen", "--profile", "@strict"],
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        args = _captured_args(capture)
        values = _env_values(args, "-e")
        assert args[-1] == "qwen"
        assert "AI_GUARDIAN_AGENT=qwen" in values
        assert "AI_GUARDIAN_PROFILE=@strict" in values
        assert "QWEN_HOME=/sandbox/.qwen" in values
        for name in (
            "OPENAI_API_KEY",
            "OPENAI_BASE_URL",
            "OPENAI_MODEL",
            "OPENAI_WIRE_API",
        ):
            assert name in values
            assert env[name] not in args
        assert not _volume_values(args)
        assert env["QWEN_HOME"] not in "\n".join(args)
        assert env["OPENAI_API_KEY"] not in result.stdout + result.stderr
        assert "Auth:     OpenAI-compatible API key" in result.stdout

    def test_help_advertises_qwen_in_normal_launcher(self):
        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--help"], capture_output=True, text=True
        )
        assert result.returncode == 0
        assert "qwen" in result.stdout.split("Supported agents:", 1)[1].split()

    def test_normal_image_keeps_normal_runtime_layout(self):
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")

        assert "COPY --from=builder /opt/uv-tools /opt/uv-tools" in dockerfile
        assert (
            "COPY --from=builder /opt/npm/lib/node_modules "
            "/opt/npm/lib/node_modules" in dockerfile
        )
        assert 'CMD ["bash", "-l"]' in dockerfile
        assert "COPY --from=builder /opt/uv-tools /usr/lib/uv-tools" not in dockerfile

    def test_normal_image_includes_the_pinned_pi_cli(self):
        normal_image = DOCKERFILE.read_text(encoding="utf-8")

        assert "ARG PI_VERSION=0.99.0" in normal_image
        assert '"@earendil-works/pi-coding-agent@${PI_VERSION}"' in normal_image
        assert "/opt/npm/lib/node_modules/@earendil-works/pi-coding-agent" in (
            normal_image
        )

    def test_normal_image_pins_openclaw_to_the_node22_compatible_release(self):
        """Avoid an upstream latest release silently requiring a newer Node runtime."""
        normal_image = DOCKERFILE.read_text(encoding="utf-8")
        assert "ARG OPENCLAW_VERSION=2026.6.1" in normal_image
        assert '"openclaw@${OPENCLAW_VERSION}"' in normal_image

    def test_container_defaults_match_latest_stable_ai_guardian_release(self):
        expected_version = _latest_stable_release_version()

        for dockerfile_path in (DOCKERFILE, OPENSHELL_DOCKERFILE):
            dockerfile = dockerfile_path.read_text(encoding="utf-8")
            match = re.search(
                r"^ARG AI_GUARDIAN_VERSION=(?P<version>[^\s#]+)$",
                dockerfile,
                flags=re.MULTILINE,
            )
            assert match, f"{dockerfile_path} must define AI_GUARDIAN_VERSION"
            assert match.group("version") == expected_version

        container_readme = (REPO_ROOT / "container" / "README.md").read_text(
            encoding="utf-8"
        )
        assert f"| `AI_GUARDIAN_VERSION` | `{expected_version}` |" in container_readme

    def test_container_build_requires_the_same_run_wheel(self):
        workflow = BUILD_CONTAINER_WORKFLOW.read_text(encoding="utf-8")
        resolve_section = workflow.split(
            "# --- Resolve wheel filename for AI_GUARDIAN_VERSION build-arg ---", 1
        )[1].split("# --- Multi-arch build setup ---", 1)[0]

        assert "shopt -s nullglob" in resolve_section
        assert "wheels=(container/vendor/ai_guardian-*.whl)" in resolve_section
        assert "Expected exactly one AI Guardian wheel" in resolve_section
        assert 'WHL="${wheels[0]##*/}"' in resolve_section
        assert 'echo "version=${WHL}"' in resolve_section
        assert "steps.params.outputs.image_tag" not in resolve_section

    def test_container_build_checks_release_references_before_building(self):
        workflow = BUILD_CONTAINER_WORKFLOW.read_text(encoding="utf-8")

        assert "scripts/sync_release_versions.py --repo . --check" in workflow

    def test_release_readiness_smoke_tests_both_support_images(self):
        workflow = RELEASE_READINESS_WORKFLOW.read_text(encoding="utf-8")
        dockerfile = OPENSHELL_DOCKERFILE.read_text(encoding="utf-8")

        assert "openshell-image-validation:" in workflow
        preparation = (
            REPO_ROOT / ".github/actions/prepare-cli-smoke/action.yml"
        ).read_text(encoding="utf-8")
        assert "Build normal support image" in preparation
        assert "docker build" in preparation
        assert "./.github/actions/prepare-cli-smoke" in workflow
        assert "Build OpenShell support image" in workflow
        assert "ai-guardian-readiness" in workflow
        assert "ai-guardian-openshell-readiness" in workflow
        assert "Verify OpenShell image Codex and OpenCode CLI setup" in workflow
        openshell_check = workflow.split(
            "Verify OpenShell image Codex and OpenCode CLI setup", 1
        )[1].split("Verify OpenShell compatibility metadata", 1)[0]
        assert "--entrypoint claude" not in openshell_check
        assert "--entrypoint codex" in openshell_check
        assert "--entrypoint opencode" in openshell_check

        base_image = re.search(r"^ARG BASE_IMAGE=(\S+)$", dockerfile, re.MULTILINE)
        assert base_image
        assert f'"{base_image.group(1)}"' in workflow

    def test_openshell_image_uses_pinned_ubuntu_base_layout(self):
        dockerfile = OPENSHELL_DOCKERFILE.read_text(encoding="utf-8")

        assert "ARG BASE_IMAGE=nvcr.io/nvidia/base/ubuntu@sha256:" in dockerfile
        assert "sandboxes/base:latest" not in dockerfile
        assert "FROM ${BASE_IMAGE}" in dockerfile
        assert "FROM ${BASE_IMAGE}\n\nARG BASE_IMAGE\n" in dockerfile
        assert "uv pip install --python /sandbox/.venv/bin/python" in dockerfile
        assert "ARG CLAUDE_VERSION" not in dockerfile
        assert "ARG CODEX_VERSION=0.160.0" in dockerfile
        assert "ARG OPENCODE_VERSION=1.19.0" in dockerfile
        assert "ARG PI_VERSION" not in dockerfile
        assert "ARG COPILOT_VERSION" not in dockerfile
        assert "npm install --global --prefix /usr" in dockerfile
        assert '"@openai/codex@${CODEX_VERSION}"' in dockerfile
        assert '"@earendil-works/pi-coding-agent@${PI_VERSION}"' not in dockerfile
        assert "apt-get install --no-install-recommends --yes" in dockerfile
        assert "fd-find git gh iproute2" in dockerfile
        assert "ln -sf /usr/bin/fdfind /usr/local/bin/fd" in dockerfile
        assert "https://claude.ai/install.sh" not in dockerfile
        assert '"@github/copilot@${COPILOT_VERSION}"' not in dockerfile
        assert "copilot --version" not in dockerfile

    def test_openshell_apt_retries_are_bounded_and_fail_closed(self):
        dockerfile = OPENSHELL_DOCKERFILE.read_text(encoding="utf-8")
        apt_layer = next(
            instruction
            for instruction in dockerfile.split("\n\n")
            if "RUN apt-get update" in instruction
        ).replace("\\\n", " ")
        update, install, *_ = apt_layer.split("&&")

        for command in (update, install):
            assert "-o Acquire::Retries=5" in command
            assert "-o Acquire::http::Timeout=30" in command
            assert "-o Acquire::https::Timeout=30" in command
        assert "--error-on=any" in update
        assert "apt-get install --no-install-recommends --yes" in install
        assert "||" not in apt_layer
        assert "--fix-missing" not in apt_layer
        assert "rm -rf /var/lib/apt/lists/*" in apt_layer

    def test_openshell_image_preserves_base_user_groups(self):
        dockerfile = OPENSHELL_DOCKERFILE.read_text(encoding="utf-8")

        assert "groupadd --gid 1001 sandbox" in dockerfile
        assert "useradd --uid 1001 --gid sandbox" in dockerfile
        assert "USER sandbox" in dockerfile
        assert "USER ubuntu" not in dockerfile
        assert "USER 1000:1000" not in dockerfile
        assert "/usr/sbin:/usr/bin:/sbin:/bin" in dockerfile
        assert "ai-guardian.openshell-base=true" in dockerfile
        assert "ai-guardian.compatibility-report-schema=2" in dockerfile
        assert 'ai-guardian.version="${AI_GUARDIAN_VERSION}"' in dockerfile
        assert 'ai-guardian.openshell.base-image="${BASE_IMAGE}"' in dockerfile
        assert 'ai-guardian.openshell.codex-version="${CODEX_VERSION}"' in dockerfile
        assert (
            'ai-guardian.openshell.opencode-version="${OPENCODE_VERSION}"' in dockerfile
        )

    def test_normal_image_pins_and_checks_grok_build(self):
        dockerfile = DOCKERFILE.read_text(encoding="utf-8")

        assert "ARG OPENCODE_VERSION=1.19.0" in dockerfile
        assert "ARG GROK_VERSION=1.0.63" in dockerfile
        assert '"@xai-official/grok@${GROK_VERSION}"' in dockerfile
        assert "grok --version" in dockerfile
        assert "XAI_API_KEY" in RUN_SCRIPT.read_text(encoding="utf-8")

    def test_openshell_runtime_cli_allowlist_matches_the_supported_clients(self):
        dockerfile = OPENSHELL_DOCKERFILE.read_text(encoding="utf-8")
        entrypoint = ENTRYPOINT_SCRIPT.read_text(encoding="utf-8")

        assert "AI_GUARDIAN_RUNTIME=openshell" in dockerfile
        assert '"${AI_GUARDIAN_RUNTIME:-container}" = "openshell"' in entrypoint
        openshell_runtime = entrypoint.split(
            '"${AI_GUARDIAN_RUNTIME:-container}" = "openshell"', 1
        )[1].split("fi", 1)[0]
        assert "SUPPORTED_AGENT_IDES=(" in openshell_runtime
        assert "CLI_AGENT_IDES=(codex claude opencode)" in openshell_runtime
        assert "    claude" in openshell_runtime
        assert "    opencode" in openshell_runtime
        assert "qwen" not in openshell_runtime

    def test_fedora_openshell_selinux_guidance_preserves_host_hardening(self):
        troubleshooting = TROUBLESHOOTING_DOC.read_text(encoding="utf-8")

        assert "### SELinux denies `nnp_transition` or `nosuid_transition`" in (
            troubleshooting
        )
        assert "NoNewPrivileges=yes" in troubleshooting
        assert "ProtectSystem=strict" in troubleshooting
        assert "ps -Z -C openshell-gateway" in troubleshooting
        assert "container_runtime_nnp_domtrans" in troubleshooting
        assert "sudo dnf upgrade container-selinux" in troubleshooting
        assert "systemctl --user restart openshell-gateway" in troubleshooting
        assert "Do not disable SELinux enforcement" in troubleshooting
        assert "generated `audit2allow` module" in troubleshooting
        assert "setenforce 0" not in troubleshooting

    def test_images_preinstall_local_scanners_and_gate_gitguardian_opt_in(self):
        for dockerfile_path in (DOCKERFILE, OPENSHELL_DOCKERFILE):
            dockerfile = dockerfile_path.read_text(encoding="utf-8")

            for scanner in (
                "gitleaks",
                "betterleaks",
                "leaktk",
                "secretlint",
            ):
                assert (
                    f"ai-guardian scanner install {scanner} --use-pinned" in dockerfile
                )

            assert "test -x /usr/local/bin/secretlint" in dockerfile
            assert "ARG INCLUDE_GITGUARDIAN=false" in dockerfile
            assert 'if [ "${INCLUDE_GITGUARDIAN}" = "true" ]' in dockerfile
            assert "ai-guardian scanner install gitguardian --use-pinned" in dockerfile
            assert "test -x /usr/local/bin/ggshield" in dockerfile

            assert "get_pinned_version('detect-secrets')" in dockerfile
            assert "uv tool install --python" in dockerfile
            assert '"detect-secrets==${DETECT_SECRETS_VERSION}"' in dockerfile
            assert "test -x /usr/local/bin/detect-secrets" in dockerfile or (
                "test -x /sandbox/.local/bin/detect-secrets" in dockerfile
            )
            assert "ai-guardian scanner install trufflehog" not in dockerfile

        normal_image = DOCKERFILE.read_text(encoding="utf-8")
        assert "COPY --from=builder /usr/local/bin/ggshield" not in normal_image
        assert "GitGuardian CLI not included in this image" in normal_image
        assert "COPY --from=builder /usr/local/bin/leaktk /usr/local/bin/" in (
            normal_image
        )

        container_readme = (REPO_ROOT / "container" / "README.md").read_text(
            encoding="utf-8"
        )
        assert container_readme.count("--build-arg INCLUDE_GITGUARDIAN=true") >= 2
        assert "10,000 scan" in container_readme
        assert "rolling 30-day" in container_readme
        assert "COPY --from=builder /usr/local/bin/secretlint /usr/local/bin/" in (
            normal_image
        )
        assert 'printf \'#!/bin/sh\\nexec "%s" "$@"\\n\'' in normal_image
        assert (
            "COPY --from=builder /usr/local/bin/.ai-guardian "
            "/usr/local/bin/.ai-guardian" in normal_image
        )
        assert "ggshield --version" in normal_image
        assert (
            "COPY --from=builder /usr/local/bin/detect-secrets /usr/local/bin/"
            in normal_image
        )

    def test_container_downloads_retry_transient_release_asset_failures(self):
        for dockerfile_path in (DOCKERFILE, OPENSHELL_DOCKERFILE):
            dockerfile = dockerfile_path.read_text(encoding="utf-8")
            assert "--retry 5 --retry-all-errors --retry-delay 2" in dockerfile
            assert "--retry 3" not in dockerfile

        normal_image = DOCKERFILE.read_text(encoding="utf-8")
        assert "glab_${GLAB_VERSION}_linux_${ARCH}.tar.gz" in normal_image
        assert normal_image.count("--retry-all-errors") >= 5

    def test_openshell_cli_health_workflow_is_scheduled_and_quay_only(self):
        workflow = CLI_VERSION_WORKFLOW.read_text(encoding="utf-8")

        assert "cron: '0 9 1,15 * *'" in workflow
        assert "codex_version:" in workflow
        assert "scripts/check_cli_versions.py" in workflow
        assert "Smoke-test Codex candidate without credentials" in workflow
        assert "actions/setup-node@v7" in workflow
        assert "codex exec --help" in workflow
        assert "OAuth credentials are intentionally not stored" in workflow
        assert "Fail manual candidate smoke when it does not pass" in workflow
        assert "openshell-cli-version-update" in workflow
        assert "issues: write" in workflow
        assert "quay.io/redhatproductsecurity/ai-guardian" not in workflow
        assert "quay.io/itdove" not in workflow

    def test_container_build_publishes_openshell_to_dedicated_primary_registry(self):
        workflow = BUILD_CONTAINER_WORKFLOW.read_text(encoding="utf-8")
        params_section = workflow.split("      - name: Determine build parameters", 1)[
            1
        ].split("      - name: Checkout code", 1)[0]
        openshell_section = workflow.split("# --- OpenShell sandbox image ---", 1)[1]

        assert 'echo "openshell_tag=latest"' in params_section
        assert "file: container/Dockerfile.openshell" in openshell_section
        assert (
            "tags: quay.io/redhatproductsecurity/ai-guardian-openshell:${{ steps.params.outputs.openshell_tag }}"
            in openshell_section
        )
        assert (
            "tags: quay.io/redhatproductsecurity/ai-guardian:${{ steps.params.outputs.openshell_tag }}"
            not in openshell_section
        )
        assert "quay.io/itdove" not in workflow

    def test_container_build_uses_separate_openshell_registry_credentials(self):
        workflow = BUILD_CONTAINER_WORKFLOW.read_text(encoding="utf-8")
        normal_login = workflow.split(
            "# --- Skip rebuild if commit-tagged image already exists ---", 1
        )[0]
        openshell_section = workflow.split("# --- OpenShell sandbox image ---", 1)[1]
        openshell_login = openshell_section.split(
            "- name: Build and push OpenShell sandbox image", 1
        )[0]

        assert "username: ${{ vars.QUAY_RPS_USERNAME }}" in normal_login
        assert "password: ${{ secrets.QUAY_RPS_PASSWORD }}" in normal_login
        assert "- name: Log in to quay.io for OpenShell" in openshell_login
        assert "username: ${{ vars.QUAY_RPS_OPENSHELL_USERNAME }}" in openshell_login
        assert "password: ${{ secrets.QUAY_RPS_OPENSHELL_PASSWORD }}" in openshell_login
        assert "# Required GitHub Actions variables (usernames):" in workflow
        assert "# Required GitHub Actions secrets (passwords):" in workflow
        assert "legacy-mirror:" not in workflow
        assert "Export image tag" not in workflow
        assert "steps.export" not in workflow
        assert "quay.io/itdove" not in workflow
        assert "QUAY_USERNAME" not in workflow
        assert "QUAY_PASSWORD" not in workflow

    def test_container_build_publishes_openshell_for_supported_trigger_paths(self):
        workflow = BUILD_CONTAINER_WORKFLOW.read_text(encoding="utf-8")
        params_section = workflow.split("      - name: Determine build parameters", 1)[
            1
        ].split("      - name: Checkout code", 1)[0]

        assert "  workflow_run:" in workflow
        assert '    workflows: ["Build Wheel"]' in workflow
        assert "    types: [completed]" in workflow
        assert "  push:" in workflow
        assert "    tags: ['v*']" in workflow
        assert "  workflow_dispatch:" in workflow
        assert '        description: "Image tag override (default: latest)"' in workflow
        assert (
            "tags: quay.io/redhatproductsecurity/ai-guardian:${{ steps.params.outputs.image_tag }}"
            in workflow
        )
        assert (
            "tags: quay.io/redhatproductsecurity/ai-guardian:${{ github.sha }}"
            in workflow
        )
        assert 'echo "image_tag=latest"' in params_section
        assert 'echo "image_tag=${TAG}"' in params_section
        assert 'echo "image_tag=${TAG:-latest}"' in params_section
        assert 'echo "openshell_tag=latest"' in params_section
        assert 'echo "openshell_tag=${TAG}"' in params_section
        assert 'echo "openshell_tag=${TAG#openshell-}"' in params_section

    def test_default_agent_uses_file_only_host_config_mount(self, tmp_path):
        home = tmp_path / "home"
        config_path = home / ".config" / "ai-guardian" / "ai-guardian.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env["HOME"] = str(home)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        args = _captured_args(capture)
        values = _env_values(args, "-e")
        volumes = _volume_values(args)
        assert "AI_GUARDIAN_AGENT=codex" in values
        assert "AI_GUARDIAN_IDE=codex" in values
        assert "AI_GUARDIAN_SETUP_SCOPE=selected" in values
        assert "AI_GUARDIAN_HOST_CONFIG_MOUNTED=true" in values
        assert any(
            value == f"{config_path}:/sandbox/.config/ai-guardian.host.json:ro,z"
            for value in volumes
        )
        assert args[-2:] == [
            "quay.io/redhatproductsecurity/ai-guardian:latest",
            "codex",
        ]

    def test_podman_launcher_keeps_host_user_namespace_for_private_config(
        self, tmp_path
    ):
        home = tmp_path / "home"
        config_path = home / ".config" / "ai-guardian" / "ai-guardian.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "podman")
        env = _launcher_env(tmp_path, engine, capture)
        env["HOME"] = str(home)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        assert "--userns=keep-id" in _captured_args(capture)

    def test_vertex_auth_takes_precedence_over_inherited_anthropic_key(self, tmp_path):
        home = tmp_path / "home"
        adc_path = home / ".config" / "gcloud" / "application_default_credentials.json"
        adc_path.parent.mkdir(parents=True)
        adc_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env.update(
            {
                "HOME": str(home),
                "ANTHROPIC_API_KEY": "inherited-placeholder",
                "ANTHROPIC_VERTEX_PROJECT_ID": "test-project",
                "CLOUD_ML_REGION": "global",
            }
        )

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "claude"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        args = _captured_args(capture)
        values = _env_values(args, "-e")
        assert "CLAUDE_CODE_USE_VERTEX=1" in values
        assert "ANTHROPIC_VERTEX_PROJECT_ID=test-project" in values
        assert "CLOUD_ML_REGION=global" in values
        assert "ANTHROPIC_API_KEY=inherited-placeholder" not in values
        assert any(
            value
            == f"{adc_path}:/sandbox/.config/gcloud/application_default_credentials.json:ro"
            for value in _volume_values(args)
        )
        assert "Auth:     Vertex AI" in result.stdout

    def test_profile_suppresses_host_config_and_mounts_custom_profile_read_only(
        self, tmp_path
    ):
        home = tmp_path / "home"
        config_dir = home / ".config" / "ai-guardian"
        profile_path = config_dir / "profiles" / "team.json"
        profile_path.parent.mkdir(parents=True)
        (config_dir / "ai-guardian.json").write_text("{}\n", encoding="utf-8")
        profile_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env["HOME"] = str(home)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "opencode", "--profile", "team"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        args = _captured_args(capture)
        values = _env_values(args, "-e")
        volumes = _volume_values(args)
        assert "AI_GUARDIAN_AGENT=opencode" in values
        assert "AI_GUARDIAN_HOST_CONFIG_MOUNTED=true" not in values
        assert "AI_GUARDIAN_HOST_CONFIG_MOUNTED=false" in values
        assert (
            "AI_GUARDIAN_PROFILE=/sandbox/.config/ai-guardian/profiles/team.json"
            in values
        )
        assert not any(value.endswith("/ai-guardian.json:ro,z") for value in volumes)
        assert any(value.endswith("/profiles/team.json:ro,z") for value in volumes)
        assert args[-2:] == [
            "quay.io/redhatproductsecurity/ai-guardian:latest",
            "opencode",
        ]

    def test_ai_guardian_home_selects_host_config_directory(self, tmp_path):
        home = tmp_path / "home"
        configured_dir = tmp_path / "guardian-home"
        config_path = configured_dir / "ai-guardian.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env["HOME"] = str(home)
        env["AI_GUARDIAN_HOME"] = str(configured_dir)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "gemini"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        assert any(
            value == f"{config_path}:/sandbox/.config/ai-guardian.host.json:ro,z"
            for value in _volume_values(_captured_args(capture))
        )

    def test_config_dir_option_takes_precedence_over_ai_guardian_home(self, tmp_path):
        configured_dir = tmp_path / "env-config"
        option_dir = tmp_path / "option-config"
        env_config_path = configured_dir / "ai-guardian.json"
        option_config_path = option_dir / "ai-guardian.json"
        configured_dir.mkdir(parents=True)
        option_dir.mkdir(parents=True)
        env_config_path.write_text("{}\n", encoding="utf-8")
        option_config_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env["AI_GUARDIAN_HOME"] = str(configured_dir)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--config-dir", str(option_dir)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        volumes = _volume_values(_captured_args(capture))
        assert any(
            value == f"{option_config_path}:/sandbox/.config/ai-guardian.host.json:ro,z"
            for value in volumes
        )
        assert not any(str(env_config_path) in value for value in volumes)

    def test_agent_home_is_used_when_home_is_not_exported(self, tmp_path):
        inferred_home = tmp_path / "user"
        config_path = inferred_home / ".config" / "ai-guardian" / "ai-guardian.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env.pop("HOME")
        env["CODEX_HOME"] = str(inferred_home / ".codex")

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "codex"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        assert any(
            value == f"{config_path}:/sandbox/.config/ai-guardian.host.json:ro,z"
            for value in _volume_values(_captured_args(capture))
        )

    def test_xdg_config_home_selects_host_config_directory(self, tmp_path):
        home = tmp_path / "home"
        xdg_config_home = tmp_path / "xdg"
        config_path = xdg_config_home / "ai-guardian" / "ai-guardian.json"
        config_path.parent.mkdir(parents=True)
        config_path.write_text("{}\n", encoding="utf-8")
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        env["HOME"] = str(home)
        env["XDG_CONFIG_HOME"] = str(xdg_config_home)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "codex"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        assert any(
            value == f"{config_path}:/sandbox/.config/ai-guardian.host.json:ro,z"
            for value in _volume_values(_captured_args(capture))
        )

    def test_github_policy_allows_read_only_api_and_git_operations(self):
        policy = yaml.safe_load(GITHUB_POLICY.read_text(encoding="utf-8"))

        assert policy["version"] == 1
        assert policy["filesystem_policy"]["include_workdir"] is True
        assert policy["filesystem_policy"]["read_write"] == [
            "/sandbox",
            "/tmp",
            "/dev/null",
        ]

        api_endpoint = policy["network_policies"]["github_api_readonly"]["endpoints"][0]
        assert api_endpoint["host"] == "api.github.com"
        assert api_endpoint["access"] == "read-only"
        assert "tls" not in api_endpoint

        git_endpoint = policy["network_policies"]["github_git_readonly"]["endpoints"][0]
        assert "tls" not in git_endpoint
        rules = [rule["allow"] for rule in git_endpoint["rules"]]
        assert {rule["method"] for rule in rules} == {"GET", "POST"}
        assert "/**/info/refs*" in [rule["path"] for rule in rules]
        assert "/**/git-upload-pack" in [rule["path"] for rule in rules]
        assert not any("git-receive-pack" in rule["path"] for rule in rules)

        assert set(policy["network_policies"]) == {
            "github_api_readonly",
            "github_git_readonly",
        }

    def test_shared_policy_baseline_does_not_grant_network_access(self):
        policy = yaml.safe_load(POLICY_BASE.read_text(encoding="utf-8"))

        assert "network_policies" not in policy

    def test_github_readwrite_policy_allows_api_and_git_writes(self):
        policy = yaml.safe_load(GITHUB_READWRITE_POLICY.read_text(encoding="utf-8"))

        api_endpoint = policy["network_policies"]["github_api"]["endpoints"][0]
        assert api_endpoint["host"] == "api.github.com"
        assert api_endpoint["access"] == "read-write"
        assert "tls" not in api_endpoint

        git_endpoint = policy["network_policies"]["github_git"]["endpoints"][0]
        assert "tls" not in git_endpoint
        rules = [rule["allow"] for rule in git_endpoint["rules"]]
        assert {rule["method"] for rule in rules} == {"GET", "POST"}
        assert "/**/git-upload-pack" in [rule["path"] for rule in rules]
        assert "/**/git-receive-pack" in [rule["path"] for rule in rules]

        assert policy["filesystem_policy"]["read_write"] == [
            "/sandbox",
            "/tmp",
            "/dev/null",
        ]

    def test_agent_policy_fragments_are_scoped_to_one_selected_agent(self):
        expected_network_policies = {
            "claude": {"claude_code", "claude_install"},
            "codex": {"codex_openai"},
            "copilot": {"github_copilot"},
            "gemini": {"gemini_api"},
            "kiro": set(),
            "openclaw": set(),
            "pi": {"anthropic", "openai"},
            "crush": {"deepinfra", "nvidia"},
        }

        for agent, expected in expected_network_policies.items():
            fragment = yaml.safe_load(
                (AGENT_POLICY_DIR / f"{agent}.yaml").read_text(encoding="utf-8")
            )
            assert set(fragment.get("network_policies", {})) == expected

        claude_policy = yaml.safe_load(
            (AGENT_POLICY_DIR / "claude.yaml").read_text(encoding="utf-8")
        )
        claude_endpoints = {
            endpoint["host"]: endpoint
            for policy in claude_policy["network_policies"].values()
            for endpoint in policy.get("endpoints", [])
        }
        assert claude_endpoints["platform.claude.com"]["access"] == "read-write"
        assert claude_endpoints["claude.com"]["access"] == "read-only"
        claude_code_binaries = {
            binary["path"]
            for binary in claude_policy["network_policies"]["claude_code"]["binaries"]
        }
        assert "/sandbox/.local/share/claude/versions/**" in claude_code_binaries
        claude_install = claude_policy["network_policies"]["claude_install"]
        assert any(
            endpoint["host"] == "downloads.claude.ai"
            and endpoint["access"] == "read-only"
            for endpoint in claude_install["endpoints"]
        )
        claude_install_binaries = {
            binary["path"] for binary in claude_install["binaries"]
        }
        assert "/sandbox/.claude/downloads/claude-*" in claude_install_binaries

    def test_node_based_agent_policies_allow_the_community_base_node_binary(self):
        for agent in (
            "claude",
            "codex",
            "copilot",
            "gemini",
            "pi",
            "crush",
        ):
            fragment = yaml.safe_load(
                (AGENT_POLICY_DIR / f"{agent}.yaml").read_text(encoding="utf-8")
            )
            binaries = [
                binary["path"]
                for policy in fragment.get("network_policies", {}).values()
                for binary in policy.get("binaries", [])
            ]
            assert "/usr/bin/node" in binaries

    def test_policy_composer_merges_only_the_selected_agent_fragment(self, tmp_path):
        output = tmp_path / "composed.yaml"
        result = subprocess.run(
            [
                sys.executable,
                str(POLICY_COMPOSER),
                "--output",
                str(output),
                str(POLICY_BASE),
                str(GITHUB_READWRITE_POLICY),
                str(AGENT_POLICY_DIR / "claude.yaml"),
            ],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        policy = yaml.safe_load(output.read_text(encoding="utf-8"))
        assert set(policy["network_policies"]) == {
            "github_api",
            "github_git",
            "claude_code",
            "claude_install",
        }
        assert "codex_openai" not in policy["network_policies"]

    def test_launcher_rejects_unknown_agent(self, tmp_path):
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", "not-an-agent"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 2
        assert "unsupported agent" in result.stderr
        assert not capture.exists()

    def test_launcher_rejects_missing_custom_profile_file(self, tmp_path):
        capture = tmp_path / "run.args"
        engine = _capture_script(tmp_path / "fake-engine")
        env = _launcher_env(tmp_path, engine, capture)
        missing_profile = tmp_path / "missing-profile.json"

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--profile", str(missing_profile)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 2
        assert "custom profile file not found" in result.stderr
        assert not capture.exists()

    @pytest.mark.parametrize("agent", [*CONTAINER_SUPPORTED_IDE_TYPES, "dummy-agent"])
    def test_launcher_accepts_every_supported_agent(self, tmp_path, agent):
        capture = tmp_path / f"{agent}.args"
        engine = _capture_script(tmp_path / f"engine-{agent}")
        env = _launcher_env(tmp_path, engine, capture)

        result = subprocess.run(
            ["bash", str(RUN_SCRIPT), "--agent", agent, "--", "/usr/bin/true"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )

        assert result.returncode == 0, result.stderr
        assert f"AI_GUARDIAN_AGENT={agent}" in _env_values(
            _captured_args(capture), "-e"
        )


@pytest.fixture
def qwen_entrypoint_env(tmp_path):
    """Isolate setup and execution from real CLIs, homes, daemons and credentials."""
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_LOG"
if [[ "${1:-}" = "setup" && "${2:-}" = "--help" ]]; then
    printf 'usage: ai-guardian setup --ide {%s}\n' "${FAKE_CHOICES:-codex,qwen}"
    exit 0
fi
if [[ "${1:-}" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    _executable_script(
        tmp_path / "qwen",
        """#!/usr/bin/env bash
printf '%s\n' "$@" > "$CAPTURE"
printf '%s\n' "$QWEN_HOME" "${OPENAI_API_KEY:+key-present}" > "$QWEN_STATE"
""",
    )
    return {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "QWEN_HOME": str(tmp_path / "qwen-home"),
        "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "guardian"),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "FAKE_LOG": str(tmp_path / "setup.log"),
        "CAPTURE": str(tmp_path / "qwen.args"),
        "QWEN_STATE": str(tmp_path / "qwen.state"),
    }


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
@pytest.mark.parametrize("scope", ["selected", "cli", "all"])
def test_qwen_entrypoint_infers_cli_and_preserves_settings(qwen_entrypoint_env, scope):
    env = qwen_entrypoint_env
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings_path.parent.mkdir()
    original = {
        "hooks": {"PreToolUse": [{"hooks": [{"command": "owned-hook"}]}]},
        "mcpServers": {"ai-guardian": {"command": "owned-mcp"}},
        "security": {"auth": {"other": "kept"}},
        "modelProviders": {"openai": [{"id": "other-model"}]},
    }
    settings_path.write_text(json.dumps(original), encoding="utf-8")
    env.update(
        OPENAI_API_KEY="synthetic-qwen-credential",
        OPENAI_BASE_URL="http://mock-provider.invalid/v1",
        OPENAI_MODEL="synthetic-qwen-model",
        AI_GUARDIAN_SETUP_SCOPE=scope,
        AI_GUARDIAN_PROFILE="@strict",
    )
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen", "--version"],
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert _captured_args(Path(env["CAPTURE"])) == ["--version"]
    assert Path(env["QWEN_STATE"]).read_text(encoding="utf-8").splitlines() == [
        env["QWEN_HOME"],
        "key-present",
    ]
    assert "Auth:         OpenAI-compatible API key" in result.stdout
    calls = Path(env["FAKE_LOG"]).read_text(encoding="utf-8")
    assert "setup --ide qwen --create-config --profile @strict --force --yes" in calls
    assert "daemon start --background" in calls
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    assert settings["hooks"] == original["hooks"]
    assert settings["mcpServers"] == original["mcpServers"]
    assert settings["security"]["auth"] == {"other": "kept", "selectedType": "openai"}
    assert settings["model"] == {
        "name": env["OPENAI_MODEL"],
        "baseUrl": env["OPENAI_BASE_URL"],
    }
    assert settings["modelProviders"]["openai"] == [
        {"id": "other-model"},
        {
            "id": env["OPENAI_MODEL"],
            "envKey": "OPENAI_API_KEY",
            "baseUrl": env["OPENAI_BASE_URL"],
        },
    ]
    if os.name != "nt":
        assert stat.S_IMODE(settings_path.stat().st_mode) == 0o600
    assert env["OPENAI_API_KEY"] not in settings_path.read_text(encoding="utf-8")
    assert env["OPENAI_API_KEY"] not in result.stdout + result.stderr + calls


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
def test_qwen_entrypoint_persists_responses_wire_api(qwen_entrypoint_env):
    env = qwen_entrypoint_env
    env.update(
        OPENAI_API_KEY="synthetic-qwen-credential",
        OPENAI_BASE_URL="http://mock-responses.invalid/v1",
        OPENAI_MODEL="synthetic-qwen-model",
        OPENAI_WIRE_API="responses",
        AI_GUARDIAN_PROFILE="@strict",
    )
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen", "--version"],
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    assert settings["security"]["auth"]["selectedType"] == "openai-responses"
    provider = settings["modelProviders"]["openai"][0]
    assert provider["wireApi"] == "responses"
    assert provider["baseUrl"] == env["OPENAI_BASE_URL"]
    assert provider["envKey"] == "OPENAI_API_KEY"


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
def test_qwen_entrypoint_duplicate_models_match_by_base_url(qwen_entrypoint_env):
    env = qwen_entrypoint_env
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings_path.parent.mkdir()
    original = {
        "modelProviders": {
            "openai": [
                {"id": "shared-model", "baseUrl": "http://stale.invalid/v1"},
                {"id": "shared-model", "baseUrl": "http://intended.invalid/v1"},
            ]
        }
    }
    settings_path.write_text(json.dumps(original), encoding="utf-8")
    env.update(
        OPENAI_API_KEY="synthetic-qwen-credential",
        OPENAI_BASE_URL="http://intended.invalid/v1",
        OPENAI_MODEL="shared-model",
        AI_GUARDIAN_PROFILE="@strict",
    )
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen", "--version"],
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    providers = settings["modelProviders"]["openai"]
    assert len(providers) == 2
    target = next(p for p in providers if p.get("baseUrl") == env["OPENAI_BASE_URL"])
    assert target["id"] == "shared-model"
    assert target["envKey"] == "OPENAI_API_KEY"
    assert target["baseUrl"] == env["OPENAI_BASE_URL"]
    assert providers[0]["baseUrl"] == "http://stale.invalid/v1"


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
@pytest.mark.parametrize("runtime", ["container", "openshell"])
def test_qwen_entrypoint_rejects_unavailable_runtime_or_old_package(
    qwen_entrypoint_env, runtime
):
    env = qwen_entrypoint_env
    env.update(AI_GUARDIAN_AGENT="qwen", AI_GUARDIAN_RUNTIME=runtime)
    if runtime == "container":
        env["FAKE_CHOICES"] = "codex"
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 1
    if runtime == "container":
        assert "installed ai-guardian does not support agent 'qwen'" in result.stdout
    else:
        assert "unsupported IDE 'qwen'" in result.stdout
    assert not Path(env["CAPTURE"]).exists()
    assert not Path(env["AI_GUARDIAN_CONFIG_DIR"]).exists()


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
@pytest.mark.parametrize("settings_text", [None, "{invalid", '{"security":[]}'])
def test_qwen_entrypoint_handles_missing_or_invalid_provider_settings(
    qwen_entrypoint_env, settings_text
):
    env = qwen_entrypoint_env
    env.update(AI_GUARDIAN_AGENT="qwen", OPENAI_API_KEY="synthetic-qwen-credential")
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    if settings_text is not None:
        settings_path.parent.mkdir()
        settings_path.write_text(settings_text, encoding="utf-8")
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
        env=env,
        capture_output=True,
        text=True,
    )
    if settings_text is None:
        assert result.returncode == 0, result.stderr
        assert json.loads(settings_path.read_text(encoding="utf-8")) == {
            "security": {"auth": {"selectedType": "openai"}}
        }
    else:
        assert result.returncode == 1
        assert "Unable to configure Qwen OpenAI-compatible settings" in result.stderr
        assert settings_path.read_text(encoding="utf-8") == settings_text
        assert not Path(env["CAPTURE"]).exists()
    assert env["OPENAI_API_KEY"] not in result.stdout + result.stderr


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
def test_qwen_entrypoint_without_api_key_leaves_interactive_auth_alone(
    qwen_entrypoint_env,
):
    env = qwen_entrypoint_env
    env.pop("QWEN_HOME")
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert Path(env["CAPTURE"]).exists()
    assert Path(env["QWEN_STATE"]).read_text(encoding="utf-8").splitlines()[0] == str(
        Path(env["HOME"]) / ".qwen"
    )
    assert not (Path(env["HOME"]) / ".qwen" / "settings.json").exists()


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
def test_qwen_provider_merge_is_idempotent_and_preserves_model_metadata(
    qwen_entrypoint_env,
):
    env = qwen_entrypoint_env
    env.update(OPENAI_API_KEY="synthetic-credential", OPENAI_MODEL="mock-model")
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings_path.parent.mkdir()
    settings_path.write_text(
        json.dumps(
            {
                "disableAllHooks": True,
                "modelProviders": {
                    "openai": [{"id": "mock-model", "capabilities": {"vision": False}}]
                },
            }
        ),
        encoding="utf-8",
    )
    for _ in range(2):
        result = subprocess.run(
            ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    assert settings["disableAllHooks"] is True
    assert settings["modelProviders"]["openai"] == [
        {
            "id": "mock-model",
            "capabilities": {"vision": False},
            "envKey": "OPENAI_API_KEY",
        }
    ]


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
@pytest.mark.parametrize("target_exists", [False, True])
@pytest.mark.parametrize("explicit_model", [False, True])
@pytest.mark.parametrize("wire_api", [None, "chat-completions", "responses"])
def test_qwen_explicit_endpoint_binds_duplicate_model_selection_and_wire(
    qwen_entrypoint_env, target_exists, explicit_model, wire_api
):
    """Pinned Qwen selects the provider by model.name plus model.baseUrl."""
    env = qwen_entrypoint_env
    env.update(
        OPENAI_API_KEY="synthetic-route-credential",
        OPENAI_BASE_URL="https://intended.invalid/v1",
    )
    if explicit_model:
        env["OPENAI_MODEL"] = "shared"
    if wire_api:
        env["OPENAI_WIRE_API"] = wire_api
    unrelated = [
        {"id": "shared", "baseUrl": "https://first.invalid/v1", "name": "First"},
        {"id": "shared", "baseUrl": "https://stale.invalid/v1", "name": "Stale"},
    ]
    original = {
        "security": {"auth": {"selectedType": "openai", "other": "kept"}},
        "model": {"name": "shared", "baseUrl": "https://stale.invalid/v1"},
        "providerProtocol": {"openai": "openai"},
        "modelProviders": {"openai": list(unrelated)},
    }
    target = {
        "id": "shared",
        "baseUrl": env["OPENAI_BASE_URL"],
        "envKey": "OPENAI_API_KEY",
    }
    if target_exists:
        target.update(wireApi="responses", generationConfig={"maxRetries": 2})
        original["modelProviders"]["openai"].append(dict(target))
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings_path.parent.mkdir()
    settings_path.write_text(json.dumps(original), encoding="utf-8")

    for _ in range(2):
        result = subprocess.run(
            ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, result.stderr
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    assert settings["model"] == {"name": "shared", "baseUrl": env["OPENAI_BASE_URL"]}
    if wire_api:
        target["wireApi"] = wire_api
    assert settings["modelProviders"]["openai"] == unrelated + [target]
    selected = next(
        provider
        for provider in settings["modelProviders"]["openai"]
        if provider["id"] == settings["model"]["name"]
        and provider["baseUrl"] == settings["model"]["baseUrl"]
    )
    expected_wire = wire_api or ("responses" if target_exists else "chat-completions")
    assert selected.get("wireApi", "chat-completions") == expected_wire
    assert settings["security"]["auth"] == {
        "other": "kept",
        "selectedType": (
            "openai-responses" if expected_wire == "responses" else "openai"
        ),
    }
    assert settings["providerProtocol"] == original["providerProtocol"]
    assert env["OPENAI_API_KEY"] not in (
        settings_path.read_text(encoding="utf-8")
        + result.stdout
        + result.stderr
        + Path(env["FAKE_LOG"]).read_text(encoding="utf-8")
    )


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
@pytest.mark.parametrize("explicit_model", [False, True])
def test_qwen_no_endpoint_or_wire_override_preserves_effective_selection(
    qwen_entrypoint_env, explicit_model
):
    env = qwen_entrypoint_env
    env["OPENAI_API_KEY"] = "synthetic-route-credential"
    if explicit_model:
        env["OPENAI_MODEL"] = "shared"
    original = {
        "security": {"auth": {"selectedType": "openai-responses"}},
        "model": {"name": "shared", "baseUrl": "https://selected.invalid/v1"},
        "modelProviders": {
            "openai": [
                {"id": "shared", "baseUrl": "https://first.invalid/v1"},
                {
                    "id": "shared",
                    "baseUrl": "https://selected.invalid/v1",
                    "wireApi": "responses",
                    "generationConfig": {"maxRetries": 2},
                },
            ]
        },
    }
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings_path.parent.mkdir()
    settings_path.write_text(json.dumps(original), encoding="utf-8")
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    if explicit_model:
        original["modelProviders"]["openai"][1]["envKey"] = "OPENAI_API_KEY"
    assert json.loads(settings_path.read_text(encoding="utf-8")) == original


@pytest.fixture
def isolated_tls_entrypoint(tmp_path):
    """Model the image's fixed uv-tool path using the installed test environment."""
    source = ENTRYPOINT_SCRIPT.read_text(encoding="utf-8")
    interpreter = "/opt/uv-tools/ai-guardian/bin/python"
    assert source.count(interpreter) == 1
    script = tmp_path / "tls-entrypoint.sh"
    script.write_text(source.replace(interpreter, sys.executable), encoding="utf-8")
    return script


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
def test_invalid_managed_tls_stops_before_daemon_start(
    qwen_entrypoint_env, tmp_path, isolated_tls_entrypoint
):
    env = qwen_entrypoint_env
    env["AI_GUARDIAN_CONTAINER_TLS_DIR"] = str(tmp_path / "missing-identity")
    python = tmp_path / "python3"
    python.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    python.chmod(0o755)
    result = subprocess.run(
        ["bash", str(isolated_tls_entrypoint), "qwen"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert (
        "Unable to initialize the sandbox-specific TLS identity; daemon was not started."
        in result.stderr
    )
    assert "daemon start" not in Path(env["FAKE_LOG"]).read_text(encoding="utf-8")
    assert "Traceback" not in result.stderr


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
def test_managed_tls_uses_package_interpreter_when_system_python_cannot_import_it(
    qwen_entrypoint_env, tmp_path, isolated_tls_entrypoint
):
    from ai_guardian.daemon.container_tls import prepare_container_tls

    env = qwen_entrypoint_env
    bundle = prepare_container_tls()
    env["AI_GUARDIAN_CONTAINER_TLS_DIR"] = str(bundle / "server")
    config = Path(env["AI_GUARDIAN_CONFIG_DIR"]) / "ai-guardian.json"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        json.dumps({"secret_scanning": {"enabled": True}}), encoding="utf-8"
    )
    config.chmod(0o600)
    python = tmp_path / "python3"
    python.write_text(
        f"#!{sys.executable}\n"
        "import sys\n"
        "source = sys.stdin.read()\n"
        "if 'from ai_guardian.daemon.container_tls import' in source:\n"
        "    raise SystemExit(99)\n"
        "sys.argv.pop(0)\n"
        "exec(compile(source, '<container-system-python>', 'exec'))\n",
        encoding="utf-8",
    )
    python.chmod(0o755)
    result = subprocess.run(
        ["bash", str(isolated_tls_entrypoint), "qwen", "--version"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    settings = json.loads(config.read_text(encoding="utf-8"))
    assert settings["secret_scanning"] == {"enabled": True}
    assert settings["daemon"]["rest_tls"]["enabled"] is True
    assert "daemon start --background" in Path(env["FAKE_LOG"]).read_text(
        encoding="utf-8"
    )
    assert "Unable to initialize" not in result.stderr


@pytest.mark.skipif(os.name == "nt", reason="The entrypoint is POSIX-only")
@pytest.mark.parametrize("target_base_url", [None, "https://next.invalid/v1"])
def test_qwen_model_switch_pairs_base_url_or_tombstone(
    qwen_entrypoint_env, target_base_url
):
    """Switching to a new model clears baseUrl unless explicitly provided."""
    env = qwen_entrypoint_env
    env.update(OPENAI_API_KEY="synthetic-route-credential", OPENAI_MODEL="next")
    provider = {"id": "next", "envKey": "OPENAI_API_KEY"}
    if target_base_url:
        provider["baseUrl"] = target_base_url
    settings_path = Path(env["QWEN_HOME"]) / "settings.json"
    settings_path.parent.mkdir()
    settings_path.write_text(
        json.dumps(
            {
                "model": {"name": "old", "baseUrl": "https://stale.invalid/v1"},
                "modelProviders": {"openai": [provider]},
            }
        ),
        encoding="utf-8",
    )
    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "qwen"],
        env=env,
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    settings = json.loads(settings_path.read_text(encoding="utf-8"))
    # When switching models without explicit baseUrl, baseUrl is cleared
    expected_base_url = target_base_url if target_base_url else ""
    assert settings["model"] == {"name": "next", "baseUrl": expected_base_url}
    # The matched provider (by id) is updated with envKey; baseUrl preserved if present
    expected_provider = {"id": "next", "envKey": "OPENAI_API_KEY"}
    if target_base_url:
        expected_provider["baseUrl"] = target_base_url
    assert settings["modelProviders"]["openai"] == [expected_provider]


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_configures_all_external_integrations(tmp_path):
    """The selected agent and every supported external integration are setup."""
    log_path = tmp_path / "ai-guardian.log"
    fake_ai_guardian = _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_LOG"
if [[ "${1:-}" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
if [[ "${1:-}" = "--version" ]]; then
    printf 'ai-guardian test\n'
fi
""",
    )
    config_dir = tmp_path / "config"
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "FAKE_LOG": str(log_path),
        "AI_GUARDIAN_SETUP_SCOPE": "all",
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    setup_calls = log_path.read_text(encoding="utf-8").splitlines()
    configured_agents = {
        line.split("--ide ", 1)[1].split()[0]
        for line in setup_calls
        if line.startswith("setup ") and "--ide " in line
    }
    assert configured_agents == set(CONTAINER_SUPPORTED_IDE_TYPES)
    assert "Setup:        all supported agents" in result.stdout

    log_path.unlink()
    env["AI_GUARDIAN_SETUP_SCOPE"] = "cli"
    cli_result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert cli_result.returncode == 0, cli_result.stderr
    cli_setup_calls = log_path.read_text(encoding="utf-8").splitlines()
    cli_agents = {
        line.split("--ide ", 1)[1].split()[0]
        for line in cli_setup_calls
        if line.startswith("setup ") and "--ide " in line
    }
    assert cli_agents == set(CONTAINER_SUPPORTED_CLI_IDE_TYPES)
    assert "Setup:        supported CLI agents" in cli_result.stdout

    log_path.unlink()
    env["AI_GUARDIAN_SETUP_SCOPE"] = "selected"
    selected_result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert selected_result.returncode == 0, selected_result.stderr
    selected_setup_calls = log_path.read_text(encoding="utf-8").splitlines()
    selected_agents = {
        line.split("--ide ", 1)[1].split()[0]
        for line in selected_setup_calls
        if line.startswith("setup ") and "--ide " in line
    }
    assert selected_agents == {"codex"}
    assert "Setup:        selected agent" in selected_result.stdout


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_reports_provider_auth_without_retired_inference_route(tmp_path):
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_RUNTIME": "openshell",
        "AI_GUARDIAN_AGENT": "claude",
        "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "config"),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
        "AI_GUARDIAN_OPEN_SHELL_INFERENCE": "true",
        "ANTHROPIC_API_KEY": "unused",
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "Auth:         Anthropic API key" in result.stdout
    assert "Auth:         OpenShell inference route" not in result.stdout


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_does_not_add_bare_to_automated_openshell_claude_print(tmp_path):
    args_path = tmp_path / "claude.args"
    base_url_path = tmp_path / "claude.base-url"
    api_key_path = tmp_path / "claude.api-key"
    _executable_script(
        tmp_path / "claude",
        """#!/usr/bin/env bash
printf '%s\n' "$@" > "$CLAUDE_ARGS"
printf '%s\n' "${ANTHROPIC_BASE_URL:-missing}" > "$CLAUDE_BASE_URL"
printf '%s\n' "${ANTHROPIC_API_KEY:-missing}" > "$CLAUDE_API_KEY"
""",
    )
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && "$2" = "--help" ]]; then
    printf 'usage: ai-guardian setup --ide {claude}\n'
    exit 0
fi
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_RUNTIME": "openshell",
        "AI_GUARDIAN_AGENT": "claude",
        "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "config"),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
        "AI_GUARDIAN_OPEN_SHELL_INFERENCE": "true",
        "CLAUDE_ARGS": str(args_path),
        "CLAUDE_BASE_URL": str(base_url_path),
        "CLAUDE_API_KEY": str(api_key_path),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "claude", "--print", "hello"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert args_path.read_text(encoding="utf-8").splitlines() == [
        "--print",
        "hello",
    ]
    assert base_url_path.read_text(encoding="utf-8").strip() == "missing"
    assert api_key_path.read_text(encoding="utf-8").strip() == "missing"


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_does_not_wrap_plain_claude_in_openshell_interactive_shell(
    tmp_path,
):
    args_path = tmp_path / "claude.args"
    base_url_path = tmp_path / "claude.base-url"
    api_key_path = tmp_path / "claude.api-key"
    _executable_script(
        tmp_path / "claude",
        """#!/usr/bin/env bash
printf '%s\n' "$@" > "$CLAUDE_ARGS"
printf '%s\n' "${ANTHROPIC_BASE_URL:-missing}" > "$CLAUDE_BASE_URL"
printf '%s\n' "${ANTHROPIC_API_KEY:-missing}" > "$CLAUDE_API_KEY"
""",
    )
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && "$2" = "--help" ]]; then
    printf 'usage: ai-guardian setup --ide {claude}\n'
    exit 0
fi
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "claude",
        "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "config"),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
        "AI_GUARDIAN_OPEN_SHELL_INFERENCE": "true",
        "CLAUDE_ARGS": str(args_path),
        "CLAUDE_BASE_URL": str(base_url_path),
        "CLAUDE_API_KEY": str(api_key_path),
    }

    result = subprocess.run(
        [
            "bash",
            str(ENTRYPOINT_SCRIPT),
            "/bin/bash",
            "-lc",
            "claude hello",
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert args_path.read_text(encoding="utf-8").splitlines() == ["hello"]
    assert base_url_path.read_text(encoding="utf-8").strip() == "missing"
    assert api_key_path.read_text(encoding="utf-8").strip() == "missing"
    assert not (Path(env["HOME"]) / ".bashrc").exists()
    assert not (Path(env["HOME"]) / ".bash_profile").exists()


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_sets_opencode_inference_environment_without_wrapping_command(
    tmp_path,
):
    args_path = tmp_path / "opencode.args"
    base_url_path = tmp_path / "opencode.base-url"
    api_key_path = tmp_path / "opencode.api-key"
    _executable_script(
        tmp_path / "opencode",
        """#!/usr/bin/env bash
printf '%s\n' "$@" > "$OPENCODE_ARGS"
printf '%s\n' "${ANTHROPIC_BASE_URL:-missing}" > "$OPENCODE_BASE_URL"
printf '%s\n' "${ANTHROPIC_API_KEY:-missing}" > "$OPENCODE_API_KEY"
""",
    )
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && "$2" = "--help" ]]; then
    printf 'usage: ai-guardian setup --ide {opencode}\n'
    exit 0
fi
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_RUNTIME": "openshell",
        "AI_GUARDIAN_AGENT": "opencode",
        "AI_GUARDIAN_CONFIG_DIR": str(tmp_path / "config"),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
        "AI_GUARDIAN_OPEN_SHELL_INFERENCE": "true",
        "OPENCODE_ARGS": str(args_path),
        "OPENCODE_BASE_URL": str(base_url_path),
        "OPENCODE_API_KEY": str(api_key_path),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "opencode", "hello"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert args_path.read_text(encoding="utf-8").splitlines() == ["hello"]
    assert base_url_path.read_text(encoding="utf-8").strip() == "missing"
    assert api_key_path.read_text(encoding="utf-8").strip() == "missing"


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_skips_integrations_missing_from_released_package(tmp_path):
    log_path = tmp_path / "ai-guardian.log"
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >> "$FAKE_LOG"
if [[ "$1" = "setup" && "$2" = "--help" ]]; then
    printf 'usage: ai-guardian setup [--ide {codex}]\n'
    exit 0
fi
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
if [[ "$1" = "--version" ]]; then
    printf 'ai-guardian 1.17.1\n'
fi
""",
    )
    config_dir = tmp_path / "config"
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "cli",
        "FAKE_LOG": str(log_path),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    setup_calls = log_path.read_text(encoding="utf-8").splitlines()
    assert setup_calls.count("setup --ide codex --create-config --force --yes") == 1
    assert "Skipping: claude (not supported by installed ai-guardian)" in result.stdout
    assert "Skipping: crush (not supported by installed ai-guardian)" in result.stdout


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_bootstraps_codex_oauth_placeholders(tmp_path):
    codex_home = tmp_path / "codex-home"
    config_dir = tmp_path / "config"
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
if [ "$1" = "--version" ]; then
    printf 'ai-guardian test\n'
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "cli",
        "AI_GUARDIAN_OPEN_SHELL_PROVIDER": "true",
        "CODEX_HOME": str(codex_home),
        "CODEX_AUTH_ACCESS_TOKEN": ("openshell:resolve:env:CODEX_AUTH_ACCESS_TOKEN"),
        "CODEX_AUTH_REFRESH_TOKEN": ("openshell:resolve:env:CODEX_AUTH_REFRESH_TOKEN"),
        "CODEX_AUTH_ACCOUNT_ID": "openshell:resolve:env:CODEX_AUTH_ACCOUNT_ID",
        "CODEX_AUTH_ID_TOKEN": "openshell:resolve:env:CODEX_AUTH_ID_TOKEN",
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    auth_path = codex_home / "auth.json"
    auth = json.loads(auth_path.read_text(encoding="utf-8"))
    assert auth["OPENAI_API_KEY"] is None
    assert auth["auth_mode"] == "chatgpt"
    assert auth["tokens"]["access_token"] == env["CODEX_AUTH_ACCESS_TOKEN"]
    assert auth["tokens"]["refresh_token"] == env["CODEX_AUTH_REFRESH_TOKEN"]
    assert auth["tokens"]["account_id"] == env["CODEX_AUTH_ACCOUNT_ID"]
    assert auth["tokens"]["id_token"].count(".") == 2
    assert all(auth["tokens"]["id_token"].split("."))
    assert auth["tokens"]["id_token"] != env["CODEX_AUTH_ID_TOKEN"]
    id_token_payload = json.loads(
        base64.urlsafe_b64decode(
            auth["tokens"]["id_token"].split(".")[1] + "=="
        ).decode("utf-8")
    )
    assert id_token_payload["email"] == "openshell@localhost"
    assert "https://api.openai.com/auth" not in id_token_payload
    assert auth["last_refresh"].endswith("Z")
    assert stat.S_IMODE(auth_path.stat().st_mode) == stat.S_IRUSR | stat.S_IWUSR


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_bootstraps_codex_api_key_placeholder(tmp_path):
    codex_home = tmp_path / "codex-home"
    config_dir = tmp_path / "config"
    captured_input = tmp_path / "codex-login-input"
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
if [ "$1" = "--version" ]; then
    printf 'ai-guardian test\n'
fi
""",
    )
    _executable_script(
        tmp_path / "codex",
        """#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = "login" ] && [ "$2" = "--with-api-key" ]; then
    cat > "$CODEX_LOGIN_INPUT"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "cli",
        "AI_GUARDIAN_OPEN_SHELL_PROVIDER": "true",
        "CODEX_HOME": str(codex_home),
        "OPENAI_API_KEY": "openshell:resolve:env:OPENAI_API_KEY",
        "CODEX_LOGIN_INPUT": str(captured_input),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert captured_input.read_text(encoding="utf-8") == (
        "openshell:resolve:env:OPENAI_API_KEY\n"
    )
    assert "Configured Codex API-key authentication" in result.stdout


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_configures_codex_workspace_network_access(tmp_path):
    codex_home = tmp_path / "codex-home"
    config_dir = tmp_path / "config"
    codex_home.mkdir()
    (codex_home / "config.toml").write_text(
        'model = "gpt-test"\n\n'
        "[sandbox_workspace_write]\n"
        "network_access = false\n"
        "\n"
        "[profiles.default]\n"
        'approval_policy = "never"\n',
        encoding="utf-8",
    )
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
if [[ "$1" = "--version" ]]; then
    printf 'ai-guardian test\n'
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
        "AI_GUARDIAN_CODEX_NETWORK_ACCESS": "true",
        "CODEX_HOME": str(codex_home),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    config = (codex_home / "config.toml").read_text(encoding="utf-8")
    assert 'model = "gpt-test"' in config
    assert "[sandbox_workspace_write]" in config
    assert "network_access = true" in config
    assert "network_access = false" not in config
    assert '[profiles.default]\napproval_policy = "never"' in config


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_creates_codex_workspace_network_config_when_missing(tmp_path):
    codex_home = tmp_path / "codex-home"
    config_dir = tmp_path / "config"
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_CODEX_NETWORK_ACCESS": "true",
        "CODEX_HOME": str(codex_home),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert (codex_home / "config.toml").read_text(encoding="utf-8") == (
        "[sandbox_workspace_write]\nnetwork_access = true\n"
    )


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_configures_codex_outer_sandbox_mode(tmp_path):
    codex_home = tmp_path / "codex-home"
    config_dir = tmp_path / "config"
    codex_home.mkdir()
    (codex_home / "config.toml").write_text(
        'model = "gpt-test"\n'
        'sandbox_mode = "workspace-write"\n\n'
        "[mcp_servers.ai_guardian]\n"
        'command = "ai-guardian"\n',
        encoding="utf-8",
    )
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
if [[ "$1" = "--version" ]]; then
    printf 'ai-guardian test\n'
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_CODEX_SANDBOX_MODE": "danger-full-access",
        "CODEX_HOME": str(codex_home),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    config = (codex_home / "config.toml").read_text(encoding="utf-8")
    assert 'sandbox_mode = "danger-full-access"' in config
    assert 'sandbox_mode = "workspace-write"' not in config
    assert "[mcp_servers.ai_guardian]" in config
    assert "network_access" not in config


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_inserts_codex_outer_sandbox_mode_before_tables(tmp_path):
    codex_home = tmp_path / "codex-home"
    config_dir = tmp_path / "config"
    codex_home.mkdir()
    (codex_home / "config.toml").write_text(
        'model = "gpt-test"\n\n[ mcp_servers.ai_guardian ]\n',
        encoding="utf-8",
    )
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
        "AI_GUARDIAN_CODEX_SANDBOX_MODE": "danger-full-access",
        "CODEX_HOME": str(codex_home),
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    config_lines = (codex_home / "config.toml").read_text(encoding="utf-8").splitlines()
    mode_index = config_lines.index('sandbox_mode = "danger-full-access"')
    table_index = config_lines.index("[ mcp_servers.ai_guardian ]")
    assert mode_index < table_index


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_reuses_agent_already_available_on_path(tmp_path):
    config_dir = tmp_path / "config"
    _executable_script(tmp_path / "claude", "#!/usr/bin/env bash\nexit 0\n")
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "$1" = "setup" && " $* " = *" --create-config "* ]]; then
    mkdir -p "$AI_GUARDIAN_CONFIG_DIR"
    printf '{}\n' > "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"
fi
""",
    )
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "claude",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "false",
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "requires accepting its Terms of Service" not in result.stdout


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_waits_for_staged_host_config(tmp_path):
    fake_ai_guardian = _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [ "$1" = "--version" ]; then
    echo "ai-guardian test"
fi
""",
    )
    config_dir = tmp_path / "config"
    host_config_path = config_dir / "ai-guardian.host.json"
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "true",
        "AI_GUARDIAN_HOST_CONFIG_PATH": str(host_config_path),
        "AI_GUARDIAN_OPEN_SHELL_STAGING": "true",
        "AI_GUARDIAN_SETUP_SCOPE": "cli",
    }

    process = subprocess.Popen(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    time.sleep(0.25)
    host_config_path.parent.mkdir(parents=True)
    host_config_path.write_text("{}\n", encoding="utf-8")
    stdout, stderr = process.communicate(timeout=10)

    assert process.returncode == 0, stderr
    assert "Waiting for OpenShell to upload host ai-guardian config" in stdout
    assert "Using host ai-guardian config snapshot" in stdout


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_prefers_existing_sandbox_local_config(tmp_path):
    fake_ai_guardian = _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" = "--version" ]]; then
    echo "ai-guardian test"
fi
""",
    )
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    local_config = config_dir / "ai-guardian.json"
    local_config.write_text('{"source": "sandbox-local"}\n', encoding="utf-8")
    host_config = tmp_path / "host-ai-guardian.json"
    host_config.write_text('{"source": "host"}\n', encoding="utf-8")
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "true",
        "AI_GUARDIAN_HOST_CONFIG_PATH": str(host_config),
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
    }

    result = subprocess.run(
        [
            "bash",
            str(ENTRYPOINT_SCRIPT),
            "bash",
            "-c",
            "printf '%s|%s|' \"$AI_GUARDIAN_CONFIG_SOURCE\" "
            '"$AI_GUARDIAN_CONFIG_READ_ONLY"; cat "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"',
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "Using sandbox-local ai-guardian config" in result.stdout
    assert 'sandbox-local|false|{"source": "sandbox-local"}' in result.stdout
    assert local_config.read_text(encoding="utf-8") == '{"source": "sandbox-local"}\n'
    assert json.loads(
        (config_dir / ".ai-guardian-config-metadata.json").read_text(encoding="utf-8")
    ) == {"source": "sandbox-local", "read_only": False}


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_uses_host_config_as_writable_snapshot(tmp_path):
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" = "--version" ]]; then
    echo "ai-guardian test"
fi
""",
    )
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    host_config = tmp_path / "host-ai-guardian.json"
    host_config.write_text('{"source": "host"}\n', encoding="utf-8")
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "true",
        "AI_GUARDIAN_HOST_CONFIG_PATH": str(host_config),
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
    }

    result = subprocess.run(
        [
            "bash",
            str(ENTRYPOINT_SCRIPT),
            "bash",
            "-c",
            "printf '%s|%s|' \"$AI_GUARDIAN_CONFIG_SOURCE\" "
            '"$AI_GUARDIAN_CONFIG_READ_ONLY"; '
            "printf '{\"changed\": true}\\n' > "
            '"$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"; '
            'cat "$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"',
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "Using host ai-guardian config snapshot" in result.stdout
    assert 'host|false|{"changed": true}' in result.stdout
    assert host_config.read_text(encoding="utf-8") == '{"source": "host"}\n'
    assert json.loads(
        (config_dir / ".ai-guardian-config-metadata.json").read_text(encoding="utf-8")
    ) == {"source": "host", "read_only": False}


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_restores_snapshot_over_existing_sandbox_config(tmp_path):
    _executable_script(
        tmp_path / "ai-guardian",
        """#!/usr/bin/env bash
set -euo pipefail
if [[ "${1:-}" = "--version" ]]; then
    echo "ai-guardian test"
fi
""",
    )
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    local_config = config_dir / "ai-guardian.json"
    local_config.write_text('{"source": "image"}\n', encoding="utf-8")
    snapshot_path = tmp_path / "snapshot.json"
    snapshot_path.write_text('{"source": "snapshot"}\n', encoding="utf-8")
    env = {
        "PATH": f"{tmp_path}:{os.environ.get('PATH', '/usr/bin:/bin')}",
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "true",
        "AI_GUARDIAN_HOST_CONFIG_PATH": str(snapshot_path),
        "AI_GUARDIAN_RESTORE_CONFIG": "true",
        "AI_GUARDIAN_SETUP_SCOPE": "selected",
    }

    result = subprocess.run(
        [
            "bash",
            str(ENTRYPOINT_SCRIPT),
            "bash",
            "-c",
            "printf '%s|%s|' \"$AI_GUARDIAN_CONFIG_SOURCE\" "
            '"$AI_GUARDIAN_CONFIG_READ_ONLY"; cat '
            '"$AI_GUARDIAN_CONFIG_DIR/ai-guardian.json"',
        ],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0, result.stderr
    assert "Restoring ai-guardian config snapshot" in result.stdout
    assert 'snapshot|false|{"source": "snapshot"}' in result.stdout
    assert json.loads(local_config.read_text(encoding="utf-8")) == {
        "source": "snapshot"
    }
    assert json.loads(
        (config_dir / ".ai-guardian-config-metadata.json").read_text(encoding="utf-8")
    ) == {"source": "snapshot", "read_only": False}


@pytest.mark.skipif(
    os.name == "nt", reason="The container entrypoint is a POSIX shell script"
)
def test_entrypoint_rejects_conflicting_profile_and_host_config(tmp_path):
    config_dir = tmp_path / "config"
    config_dir.mkdir()
    (config_dir / "ai-guardian.json").write_text("{}\n", encoding="utf-8")
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp_path / "home"),
        "AI_GUARDIAN_AGENT": "codex",
        "AI_GUARDIAN_CONFIG_DIR": str(config_dir),
        "AI_GUARDIAN_PROFILE": "@strict",
        "AI_GUARDIAN_HOST_CONFIG_MOUNTED": "true",
    }

    result = subprocess.run(
        ["bash", str(ENTRYPOINT_SCRIPT), "/usr/bin/true"],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 1
    assert "mutually exclusive" in result.stderr + result.stdout
