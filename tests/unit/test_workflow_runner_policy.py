"""Contract tests for the Ubuntu runner migration policy."""

import hashlib
import json
import os
import shutil
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKFLOW_DIR = REPO_ROOT / ".github" / "workflows"

MIGRATED_WORKFLOWS = (
    "build-container.yml",
    "build-wheel.yml",
    "cli-version-health.yml",
    "container-build-validation.yml",
    "integration-tests.yml",
    "lint.yml",
    "parser-compat.yml",
    "pattern-research-reminder.yml",
    "publish.yml",
    "release-readiness.yml",
    "scenario-tests.yml",
    "smoke-tests.yml",
    "tag-monitor.yml",
    "test.yml",
)


def test_linux_workflows_use_the_ubuntu_26_runner():
    """All repository Linux workflow jobs use the Ubuntu 26.04 image."""
    for workflow_name in MIGRATED_WORKFLOWS:
        workflow = (WORKFLOW_DIR / workflow_name).read_text(encoding="utf-8")
        assert "ubuntu-latest" not in workflow, workflow_name
        assert "ubuntu-24.04" not in workflow, workflow_name
        assert "ubuntu-26.04" in workflow, workflow_name


def test_scheduled_issue_jobs_use_least_privilege_permissions():
    """Maintenance jobs can check out code and update issues, nothing more."""
    expected = {
        "integration-tests.yml": "version-health-check",
        "parser-compat.yml": "format-version-check",
        "pattern-research-reminder.yml": "create-reminder",
    }

    for workflow_name, job_name in expected.items():
        workflow = yaml.safe_load(
            (WORKFLOW_DIR / workflow_name).read_text(encoding="utf-8")
        )
        assert workflow["permissions"] == {"contents": "read"}
        assert workflow["jobs"][job_name]["permissions"] == {
            "contents": "read",
            "issues": "write",
        }


def test_test_workflow_keeps_coverage_on_the_pinned_linux_matrix():
    """Coverage uploads must follow the pinned matrix label."""
    workflow = (WORKFLOW_DIR / "test.yml").read_text(encoding="utf-8")

    assert "os: [ubuntu-26.04]" in workflow
    assert "matrix.os == 'ubuntu-26.04'" in workflow
    assert "matrix.os == 'ubuntu-latest'" not in workflow
    assert "pytest tests/ -v" in workflow


def test_test_matrix_installs_declared_development_dependencies():
    """Build-backend tests need dev dependencies outside isolated build environments."""
    workflow = yaml.safe_load((WORKFLOW_DIR / "test.yml").read_text(encoding="utf-8"))
    steps = workflow["jobs"]["test"]["steps"]
    install = next(
        step["run"]
        for step in steps
        if step.get("name") == "Install dependencies and scanners"
    )
    commands = [shlex.split(line) for line in install.splitlines()]
    assert any(
        "pip" in command and "install" in command and ".[dev]" in command
        for command in commands
    ), "The shared Linux/Windows test job must install the project's dev extra"


def test_supported_python_matrix_starts_at_310():
    """CI matrices cover the supported floor without claiming Python 3.9."""
    for workflow_name in ("test.yml", "release-readiness.yml"):
        workflow = (WORKFLOW_DIR / workflow_name).read_text(encoding="utf-8")
        matrix_line = next(
            line
            for line in workflow.splitlines()
            if "python-version:" in line and "[" in line
        )
        assert "3.9" not in matrix_line, workflow_name
        for version in ("3.10", "3.11", "3.12", "3.13", "3.14"):
            assert version in workflow, (workflow_name, version)


def test_smoke_install_lifecycle_uses_the_checked_out_wheel():
    """The installer smoke test must validate this checkout, not stale PyPI metadata."""
    workflow = (WORKFLOW_DIR / "smoke-tests.yml").read_text(encoding="utf-8")
    lifecycle = workflow.split("  install-uninstall:", 1)[1]

    assert "python -m build --wheel --outdir" in lifecycle
    assert '--version "$RUNNER_TEMP"/ai-guardian-dist/*.whl' in lifecycle


def test_container_build_validation_covers_release_risks():
    """The release gate covers scanners, smoke, and multi-architecture builds."""
    workflow = (WORKFLOW_DIR / "container-build-validation.yml").read_text(
        encoding="utf-8"
    )

    assert "runs-on: ubuntu-26.04" in workflow
    assert "ubuntu-24.04" not in workflow
    assert "ai-guardian scanner install gitleaks --use-pinned" in workflow
    assert "ai-guardian scanner install betterleaks --use-pinned" in workflow
    assert "ai-guardian scanner install leaktk --use-pinned" in workflow
    assert "ai-guardian doctor --smoke-test" in workflow
    assert "run-scenarios.sh" in workflow
    assert "docker/setup-qemu-action@v4" in workflow
    assert "docker/setup-buildx-action@v4" in workflow
    assert "--platform linux/amd64,linux/arm64" in workflow


def test_container_build_validation_keeps_multi_arch_builds_release_only():
    """PR validation stays fast while release readiness opts into the image gate."""
    workflow = (WORKFLOW_DIR / "container-build-validation.yml").read_text(
        encoding="utf-8"
    )
    release_readiness = (WORKFLOW_DIR / "release-readiness.yml").read_text(
        encoding="utf-8"
    )

    assert "full_validation:" in workflow
    assert "default: false" in workflow
    assert workflow.count("if: ${{ inputs.full_validation }}") == 6
    assert "full_validation: true" in release_readiness


def test_release_readiness_calls_container_build_validation_gate():
    """Release readiness must include the container validation gate explicitly."""
    workflow = (WORKFLOW_DIR / "release-readiness.yml").read_text(encoding="utf-8")

    assert "container-build-validation:" in workflow
    assert "uses: ./.github/workflows/container-build-validation.yml" in workflow


def test_release_readiness_validates_publication_provenance_dependencies():
    """Readiness must exercise the dependencies required by release publication."""
    workflow = yaml.safe_load(
        (WORKFLOW_DIR / "release-readiness.yml").read_text(encoding="utf-8")
    )
    job = workflow["jobs"]["release-publication-tooling"]
    steps = job["steps"]
    install = next(
        step
        for step in steps
        if step.get("name") == "Install release tooling dependencies"
    )
    validate = next(
        step
        for step in steps
        if step.get("name") == "Validate publication provenance tooling"
    )
    assert install["run"] == "python -m pip install --quiet ."
    assert "import requests" in validate["run"]
    assert "scripts/release_bifrost.py --help" in validate["run"]


def test_publish_workflow_builds_validated_openshell_release_targets():
    """Production releases must attach every supported Rust target asset."""
    workflow_path = WORKFLOW_DIR / "publish.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    build_job = workflow["jobs"]["build_openshell_middleware"]
    targets = {
        entry["target"]: entry["runner"]
        for entry in build_job["strategy"]["matrix"]["include"]
    }

    assert targets == {
        "x86_64-unknown-linux-gnu": "ubuntu-26.04",
        "aarch64-unknown-linux-gnu": "ubuntu-26.04",
        "x86_64-apple-darwin": "macos-latest",
        "aarch64-apple-darwin": "macos-latest",
    }
    assert build_job["uses"] == "./.github/workflows/openshell-build.yml"
    builder = yaml.safe_load((WORKFLOW_DIR / "openshell-build.yml").read_text())
    build_steps = "\n".join(
        step.get("run", "") for step in builder["jobs"]["build"]["steps"]
    )
    assert "cargo build --locked --release --target" in build_steps
    assert "cargo test --locked" in build_steps
    assert "check_openshell_compatibility.py" in build_steps
    assert "sync_rust_middleware_version.py" in build_steps

    publish_job = workflow["jobs"]["publish"]
    assert set(publish_job["needs"]) == {
        "build_python",
        "build_openshell_middleware",
        "qualify_litellm",
    }
    assert "needs.qualify_litellm.result == 'success'" in publish_job["if"]
    publish_text = workflow_path.read_text(encoding="utf-8")
    assert "actions/upload-artifact@v7" in json.dumps(builder)
    assert "actions/download-artifact@v8" in publish_text
    assert "sha256sum *.tar.gz *.whl > checksums.txt" in publish_text
    assert "dist/*.tar.gz" in publish_text
    publish_steps = workflow["jobs"]["publish"]["steps"]
    install_index = next(
        index
        for index, step in enumerate(publish_steps)
        if step.get("name") == "Install release tooling dependencies"
    )
    provenance_index = next(
        index
        for index, step in enumerate(publish_steps)
        if step.get("name") == "Record package and OpenShell source provenance"
    )
    assert install_index < provenance_index


def test_openshell_middleware_release_docs_match_publish_targets():
    """Operator docs must describe the same targets as the release workflow."""
    docs = (REPO_ROOT / "docs" / "OPENSHELL_MIDDLEWARE.md").read_text(encoding="utf-8")
    middleware_readme = (
        REPO_ROOT / "rust" / "openshell-middleware" / "README.md"
    ).read_text(encoding="utf-8")

    for target in (
        "x86_64-unknown-linux-gnu",
        "aarch64-unknown-linux-gnu",
        "x86_64-apple-darwin",
        "aarch64-apple-darwin",
    ):
        assert target in docs
        assert target in middleware_readme
    assert "checksums.txt" in docs
    assert "Cargo package version" in middleware_readme


def test_publish_keeps_middleware_archives_out_of_pypi_packages():
    """Both registries receive only Python distributions, not Rust archives."""
    workflow = yaml.safe_load(
        (WORKFLOW_DIR / "publish.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["publish"]["steps"]
    download = next(
        step
        for step in steps
        if step.get("name") == "Download OpenShell middleware release assets"
    )
    publish = next(
        step
        for step in steps
        if step.get("uses", "").startswith("pypa/gh-action-pypi-publish@")
    )
    package_dir = publish["with"].get("packages-dir", "dist/").rstrip("/")
    asset_dir = download["with"]["path"].rstrip("/")

    assert package_dir == "dist"
    assert asset_dir != package_dir
    assert not asset_dir.startswith(f"{package_dir}/")
    assert download["with"]["merge-multiple"] is True

    checksums = next(step for step in steps if step.get("name") == "Generate checksums")
    assert f"cp dist/*.tar.gz dist/*.whl {asset_dir}/" in checksums["run"]
    assert f"cd {asset_dir}" in checksums["run"]
    release = next(
        step for step in steps if step.get("name") == "Create GitHub Release"
    )
    assert "publish-package" in release["run"]
    assert f"--directory {asset_dir}" in release["run"]
    assert '--tag "$GITHUB_REF_NAME" --source-sha "$GITHUB_SHA"' in release["run"]
    assert release["env"]["GH_TOKEN"] == "${{ github.token }}"
    builder = yaml.safe_load(
        (WORKFLOW_DIR / "python-distributions-build.yml").read_text()
    )
    steps = builder["jobs"]["build"]["steps"]
    restore = next(step for step in steps if step.get("id") == "restore-distributions")
    saved = next(
        step
        for step in steps
        if step.get("name")
        == "Preserve original release distributions for failed-job retries"
    )
    assert restore["env"]["ARTIFACT_NAME"] == saved["with"]["name"]
    download = next(step for step in steps if "gh run download" in step.get("run", ""))
    assert "gh run download" not in restore["run"]
    assert "--dir dist" in download["run"]
    assert saved["with"]["path"].splitlines() == ["dist/*.whl", "dist/*.tar.gz"]
    build = next(
        step for step in steps if step.get("name") == "Build distribution packages"
    )
    assert build["if"] == "steps.restore-distributions.outputs.restored != 'true'"
    assert steps.index(build) < steps.index(download)


@pytest.mark.skipif(
    sys.platform == "win32", reason="Release checksums use a POSIX shell"
)
def test_release_checksum_script_preserves_all_assets_and_python_only_dist(tmp_path):
    """Execute the real staging script with isolated synthetic release artifacts."""
    workflow = yaml.safe_load(
        (WORKFLOW_DIR / "publish.yml").read_text(encoding="utf-8")
    )
    steps = workflow["jobs"]["publish"]["steps"]
    dist = tmp_path / "dist"
    assets = tmp_path / "release-assets"
    dist.mkdir()
    assets.mkdir()
    packages = {"ai_guardian-1.20.0.tar.gz", "ai_guardian-1.20.0-py3-none-any.whl"}
    middleware = {
        f"ai-guardian-openshell-middleware-1.20.0-{target}.tar.gz"
        for target in (
            "x86_64-unknown-linux-gnu",
            "aarch64-unknown-linux-gnu",
            "x86_64-apple-darwin",
            "aarch64-apple-darwin",
        )
    }
    for names, directory in ((packages, dist), (middleware, assets)):
        for name in names:
            (directory / name).write_bytes(name.encode("utf-8"))
    script = next(
        step["run"] for step in steps if step.get("name") == "Generate checksums"
    )
    completed = subprocess.run(
        ["bash", "-e", "-c", script],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert {path.name for path in dist.iterdir()} == packages
    checksums = {
        name: digest
        for digest, name in (
            line.split() for line in (assets / "checksums.txt").read_text().splitlines()
        )
    }
    assert set(checksums) == packages | middleware
    for name, digest in checksums.items():
        assert hashlib.sha256((assets / name).read_bytes()).hexdigest() == digest


@pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("sha256sum") is None,
    reason="Linux release checksum commands require POSIX sha256sum",
)
def test_plugin_checksum_verifies_sibling_release_downloads(tmp_path):
    workflow = yaml.safe_load((WORKFLOW_DIR / "bifrost-build.yml").read_text())
    checksum = next(
        step
        for step in workflow["jobs"]["build"]["steps"]
        if step.get("name") == "Write plugin checksum"
    )
    assert checksum["working-directory"] == "${{ env.MODULE_DIR }}/dist"
    filename = "ai-guardian-bifrost-range-2.6.0-2.6.0-r172617bb045c6f43d697843c115e64f0155ed143-go1.27.4-linux-amd64.so"
    (tmp_path / filename).write_bytes(b"synthetic plugin asset")
    script = checksum["run"].replace("${{ matrix.artifact }}", filename)
    created = subprocess.run(
        ["bash", "-e", "-c", script], cwd=tmp_path, capture_output=True, text=True
    )
    assert created.returncode == 0, created.stderr
    assert (tmp_path / f"{filename}.sha256").read_text().split()[1] == filename
    verified = subprocess.run(
        ["sha256sum", "-c", f"{filename}.sha256"],
        cwd=tmp_path,
        capture_output=True,
        text=True,
    )
    assert verified.returncode == 0, verified.stderr


def test_plugin_workspace_resolves_both_zero_modules_from_the_same_pinned_source(
    tmp_path,
):
    workflow = yaml.safe_load((WORKFLOW_DIR / "bifrost-build.yml").read_text())
    builder = next(
        step
        for step in workflow["jobs"]["build"]["steps"]
        if step.get("name") == "Create shared Bifrost workspace"
    )
    for module in ("core", "framework"):
        directory = tmp_path / ".bifrost-test-range-amd64" / module
        directory.mkdir(parents=True)
        (directory / "go.mod").write_text(
            f"module github.com/maximhq/bifrost/{module}\n"
        )
    plugin = tmp_path / "go/bifrost-middleware"
    plugin.mkdir(parents=True)
    program = builder["run"].split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    env = os.environ | {
        "GITHUB_WORKSPACE": str(tmp_path),
        "RUNNER_TEMP": str(tmp_path),
        "MODULE_DIR": "go/bifrost-middleware",
        "GO_VERSION": "1.27.4",
        "RANGE_ID": "test-range",
        "BIFROST_BUILD_VERSION": "2.6.0",
        "BIFROST_BUILD_REVISION": "d" * 40,
        "COMPATIBILITY_RANGE": ">=2.6.0,<=2.9.0",
        "ARTIFACT": "synthetic.so",
        "BIFROST_DIR": ".bifrost-test-range-amd64",
        "GOARCH": "amd64",
    }
    result = subprocess.run(
        [sys.executable, "-c", program], env=env, capture_output=True, text=True
    )
    assert result.returncode == 0, result.stderr
    workspace = (tmp_path / "bifrost-ai-guardian-test-range-amd64.work").read_text()
    for module in ("core", "framework"):
        assert (
            f"replace github.com/maximhq/bifrost/{module} v0.0.0-00010101000000-000000000000 => "
            f"{tmp_path / '.bifrost-test-range-amd64' / module}"
        ) in workspace
    assert str(plugin) in workspace


def test_bifrost_release_dispatch_is_correlated_and_serialized():
    """Only an explicitly correlated tag dispatch may reach publication."""
    workflow = yaml.safe_load((WORKFLOW_DIR / "bifrost-middleware.yml").read_text())
    triggers = workflow.get("on", workflow.get(True))
    assert {"pull_request", "push", "workflow_dispatch"} == set(triggers)
    assert triggers["workflow_dispatch"]["inputs"] == {
        "source_sha": {
            "description": "Exact source commit for a release attempt",
            "required": False,
            "default": "",
            "type": "string",
        },
        "release_attempt_id": {
            "description": "Release attempt identifier (empty for validation only)",
            "required": False,
            "default": "",
            "type": "string",
        },
    }
    assert workflow["run-name"] == (
        "Bifrost Middleware [${{ inputs.release_attempt_id || 'validation' }}]"
    )
    assert workflow["concurrency"] == {
        "group": "${{ github.workflow }}-${{ github.ref }}",
        "cancel-in-progress": False,
    }
    assert workflow["permissions"] == {"contents": "read", "actions": "read"}
    assert workflow["env"]["SOURCE_SHA"] == "${{ inputs.source_sha }}"
    assert workflow["env"]["RELEASE_ATTEMPT_ID"] == "${{ inputs.release_attempt_id }}"
    assert workflow["env"]["RELEASE_TAG"] == "${{ github.ref_name }}"
    for job in workflow["jobs"].values():
        if "uses" in job:
            assert job["uses"] == "./.github/workflows/bifrost-build.yml"
            assert job["with"]["source_ref"] == "${{ inputs.source_sha || github.sha }}"
            continue
        assert (
            job["steps"][0]["with"]["ref"] == "${{ inputs.source_sha || github.sha }}"
        )
        for step in job["steps"]:
            assert "${{ inputs." not in step.get("run", "")


def test_bifrost_build_job_cache_paths_use_job_env_safe_contexts():
    """Reusable workflow job env cannot resolve the runner context."""
    workflow = yaml.safe_load((WORKFLOW_DIR / "bifrost-build.yml").read_text())
    env = workflow["jobs"]["build"]["env"]

    assert env["GOMODCACHE"].startswith("/tmp/bifrost-gomod-")
    assert env["GOCACHE"].startswith("/tmp/bifrost-gocache-")
    assert "runner." not in json.dumps(env)


def test_bifrost_release_validates_source_before_building_and_publishing():
    workflow = yaml.safe_load((WORKFLOW_DIR / "bifrost-middleware.yml").read_text())
    jobs = workflow["jobs"]
    validation = next(
        step
        for step in jobs["metadata"]["steps"]
        if step.get("name") == "Validate release source"
    )
    assert validation["if"] == "${{ inputs.release_attempt_id != '' }}"
    assert validation["run"].splitlines() == [
        'test "$GITHUB_EVENT_NAME" = workflow_dispatch',
        'python3 scripts/release_bifrost.py validate-source --tag "$RELEASE_TAG" '
        '--source-sha "$SOURCE_SHA" --attempt-id "$RELEASE_ATTEMPT_ID"',
    ]
    assert jobs["build"]["needs"] == "metadata"
    release = jobs["release"]
    assert set(release["needs"]) == {"metadata", "build"}
    assert release["if"] == (
        "${{ github.event_name == 'workflow_dispatch' && "
        "inputs.release_attempt_id != '' && startsWith(github.ref, 'refs/tags/v') }}"
    )
    assert release["permissions"] == {"contents": "write"}
    assert release["env"]["GH_TOKEN"] == "${{ github.token }}"
    steps = release["steps"]
    assert steps[1]["uses"].startswith("actions/download-artifact@")
    assert steps[1]["with"]["path"] == "release-assets"
    assert steps[1]["with"]["merge-multiple"] is True
    assert steps[2]["run"] == (
        'python3 scripts/release_bifrost.py publish --tag "$RELEASE_TAG" '
        '--source-sha "$SOURCE_SHA" --attempt-id "$RELEASE_ATTEMPT_ID" '
        "--directory release-assets"
    )
    assert len(steps) == 3
    release_text = json.dumps(release)
    assert "checksums.txt" not in release_text
    assert "softprops" not in release_text


@pytest.mark.parametrize(
    ("field", "value"),
    [
        (None, None),
        (("variants", 0, "bifrost", "version"), "0.0.0"),
        (("variants", 0, "bifrost", "revision"), "0" * 40),
        (("variants", 0, "compatibility_range"), "invalid"),
        (("variants", 0, "tested_hosts", 0, "revision"), "0" * 40),
        (("variants", 0, "toolchain", "go"), "0.0.0"),
        (("variants", 0, "platforms", 0, "artifact"), "wrong.so"),
        (("variants", 0, "platforms", 0, "os"), "windows"),
        (("variants", 0, "platforms", 0, "libc"), "musl"),
        (("variants", 0, "platforms", 0, "architecture"), "ppc64le"),
        (("variants",), []),
    ],
)
def test_bifrost_metadata_drives_only_the_qualified_native_matrix(
    tmp_path, field, value
):
    """Run the real metadata gate, rejecting drift before producing build inputs."""
    workflow = yaml.safe_load((WORKFLOW_DIR / "bifrost-build.yml").read_text())
    metadata_job = workflow["jobs"]["metadata"]
    assert metadata_job["outputs"]["matrix"] == (
        "${{ steps.compatibility.outputs.matrix }}"
    )
    assert workflow["jobs"]["build"]["strategy"]["matrix"] == (
        "${{ fromJSON(needs.metadata.outputs.matrix) }}"
    )
    step = next(
        step for step in metadata_job["steps"] if step.get("id") == "compatibility"
    )
    program = step["run"].split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    metadata = json.loads(
        (REPO_ROOT / "go/bifrost-middleware/compatibility.json").read_text()
    )
    if field:
        target = metadata
        for key in field[:-1]:
            target = target[key]
        target[field[-1]] = value
    module_dir = tmp_path / "go/bifrost-middleware"
    module_dir.mkdir(parents=True)
    (module_dir / "compatibility.json").write_text(json.dumps(metadata))
    helper_dir = tmp_path / "src/ai_guardian"
    helper_dir.mkdir(parents=True)
    shutil.copy2(
        REPO_ROOT / "src/ai_guardian/bifrost_compatibility.py",
        helper_dir / "bifrost_compatibility.py",
    )
    (helper_dir / "__init__.py").write_text("")
    output = tmp_path / "output"
    result = subprocess.run(
        [sys.executable, "-c", program],
        cwd=module_dir,
        env=os.environ
        | workflow["env"]
        | {"GITHUB_OUTPUT": str(output), "GITHUB_WORKSPACE": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=10,
    )
    if field:
        assert result.returncode != 0
        assert not output.exists()
        return
    assert result.returncode == 0, result.stderr
    matrix = json.loads(output.read_text().removeprefix("matrix="))["include"]
    variant = metadata["variants"][0]
    expected = []
    for platform in variant["platforms"]:
        expected.append(
            {
                "range_id": variant["id"],
                "bifrost_build_version": variant["bifrost"]["version"],
                "bifrost_build_revision": variant["bifrost"]["revision"],
                "compatibility_range": variant["compatibility_range"],
                "tested_hosts": variant["tested_hosts"],
                "go_version": variant["toolchain"]["go"],
                "goarch": platform["architecture"],
                "artifact": platform["artifact"],
                "runner": (
                    "ubuntu-24.04"
                    if platform["architecture"] == "amd64"
                    else "ubuntu-24.04-arm"
                ),
                "goamd64": "v1" if platform["architecture"] == "amd64" else "",
                "goarm64": "" if platform["architecture"] == "amd64" else "v8.0",
            }
        )
    assert matrix == expected


def test_bifrost_runtime_matrix_expands_each_tested_host(tmp_path):
    workflow = yaml.safe_load(
        (WORKFLOW_DIR / "bifrost-runtime-contract.yml").read_text()
    )
    step = next(
        step
        for step in workflow["jobs"]["metadata"]["steps"]
        if step.get("id") == "compatibility"
    )
    program = step["run"].split("python - <<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    metadata = json.loads(
        (REPO_ROOT / "go/bifrost-middleware/compatibility.json").read_text()
    )
    module_dir = tmp_path / "go/bifrost-middleware"
    module_dir.mkdir(parents=True)
    (module_dir / "compatibility.json").write_text(json.dumps(metadata))
    helper_dir = tmp_path / "src/ai_guardian"
    helper_dir.mkdir(parents=True)
    shutil.copy2(
        REPO_ROOT / "src/ai_guardian/bifrost_compatibility.py",
        helper_dir / "bifrost_compatibility.py",
    )
    (helper_dir / "__init__.py").write_text("")
    output = tmp_path / "output"
    result = subprocess.run(
        [sys.executable, "-c", program],
        cwd=module_dir,
        env=os.environ
        | {"GITHUB_OUTPUT": str(output), "GITHUB_WORKSPACE": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr
    matrix = json.loads(output.read_text().removeprefix("matrix="))["include"]
    assert len(matrix) == 1
    assert {item["host_version"] for item in matrix} == {"2.6.0"}
    assert {item["range_id"] for item in matrix} == {"bifrost-2.6.0"}
    assert {item["bifrost_build_version"] for item in matrix} == {"2.6.0"}


def test_bifrost_runtime_checks_abi_before_dynamic_plugin_load():
    workflow = yaml.safe_load(
        (WORKFLOW_DIR / "bifrost-runtime-contract.yml").read_text()
    )
    run = next(
        step["run"]
        for step in workflow["jobs"]["runtime-contract"]["steps"]
        if step.get("name") == "Run contract tests in pinned runtime image"
    )

    assert "bash /workspace/scripts/verify_bifrost_plugin_abi.sh" in run
    assert run.index(
        "bash /workspace/scripts/verify_bifrost_plugin_abi.sh"
    ) < run.index('"$loader_dir/plugin-loader"')
