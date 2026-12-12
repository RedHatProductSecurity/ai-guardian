"""Tests for the pre-load Bifrost plugin ABI guard."""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/verify_bifrost_plugin_abi.sh"
BUILD_REVISION = "a" * 40
HOST_REVISION = "b" * 40

pytestmark = pytest.mark.skipif(
    sys.platform == "win32",
    reason="Bifrost ABI guard is a POSIX shell qualification helper",
)


def _run_guard(
    tmp_path: Path,
    *,
    host_graph: str,
    build_graph: str = "github.com/mark3labs/mcp-go\tv1.5.0\t",
    actual_go: str = "1.27.4",
):
    build_dir = tmp_path / "build"
    host_dir = tmp_path / "host"
    bin_dir = tmp_path / "bin"
    build_dir.mkdir()
    host_dir.mkdir()
    bin_dir.mkdir()
    fake_go = bin_dir / "go"
    fake_go.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = version ]; then\n'
        f"  printf 'go version go{actual_go} linux/amd64\\n'\n"
        "  exit 0\n"
        "fi\n"
        'if [ "$1" = list ]; then\n'
        '  case "$PWD" in\n'
        '    */build) graph="$BUILD_GRAPH"; legacy="$BUILD_GRAPH_LEGACY" ;;\n'
        '    */host) graph="$HOST_GRAPH"; legacy="$HOST_GRAPH_LEGACY" ;;\n'
        "  esac\n"
        '  case "$5" in\n'
        "    *printf*) printf '%s\\n' \"$graph\" ;;\n"
        "    *) printf '%s\\n' \"$legacy\" ;;\n"
        "  esac\n"
        "  exit 0\n"
        "fi\n"
        "exit 1\n",
        encoding="utf-8",
    )
    fake_go.chmod(0o755)
    environment = os.environ | {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "BUILD_WORKSPACE": str(tmp_path / "build.work"),
        "HOST_WORKSPACE": str(tmp_path / "host.work"),
        "BUILD_CWD": str(build_dir),
        "HOST_CWD": str(host_dir),
        "RANGE_ID": "test-range",
        "BUILD_VERSION": "2.6.0",
        "BUILD_REVISION": BUILD_REVISION,
        "HOST_VERSION": "2.7.0",
        "HOST_REVISION": HOST_REVISION,
        "BUILD_GO_VERSION": "1.27.4",
        "HOST_GO_VERSION": "1.27.4",
        "BUILD_GRAPH": build_graph,
        "HOST_GRAPH": host_graph,
        "BUILD_GRAPH_LEGACY": build_graph.replace("\t", r"\t"),
        "HOST_GRAPH_LEGACY": host_graph.replace("\t", r"\t"),
    }
    return subprocess.run(
        ["bash", str(SCRIPT)],
        env=environment,
        capture_output=True,
        text=True,
        check=False,
    )


def test_matching_toolchain_and_dependency_graph_pass(tmp_path):
    result = _run_guard(
        tmp_path,
        host_graph="github.com/mark3labs/mcp-go\tv1.5.0\t",
    )

    assert result.returncode == 0, result.stderr
    assert "Bifrost ABI preflight passed" in result.stdout


def test_synthetic_workspace_modules_are_filtered(tmp_path):
    result = _run_guard(
        tmp_path,
        build_graph=(
            "github.com/mark3labs/mcp-go\tv1.5.0\t\n"
            "github.com/RedHatProductSecurity/ai-guardian/go/bifrost-middleware\t\t"
        ),
        host_graph=(
            "github.com/mark3labs/mcp-go\tv1.5.0\t\n" "bifrost-plugin-loader\t\t"
        ),
    )

    assert result.returncode == 0, result.stderr
    assert "Bifrost ABI preflight passed" in result.stdout


def test_middleware_filter_uses_portable_awk_string_literal():
    script = SCRIPT.read_text(encoding="utf-8")

    assert (
        '$1 != "github.com/RedHatProductSecurity/ai-guardian/go/bifrost-middleware"'
        in script
    )
    assert (
        '$1 != "github.com\\/RedHatProductSecurity\\/ai-guardian\\/go\\/bifrost-middleware"'
        not in script
    )


def test_dependency_graph_drift_fails_before_plugin_load(tmp_path):
    result = _run_guard(
        tmp_path,
        host_graph="github.com/mark3labs/mcp-go\tv1.6.0\t",
    )

    assert result.returncode != 0
    assert "range=test-range" in result.stderr
    assert "build=2.6.0@" in result.stderr
    assert "host=2.7.0@" in result.stderr
    assert "dependency graph drift" in result.stderr
    assert "mcp-go" in result.stderr


def test_toolchain_drift_fails_without_echoing_environment_values(tmp_path):
    result = _run_guard(tmp_path, host_graph="", actual_go="1.27.3")

    assert result.returncode != 0
    assert "toolchain drift" in result.stderr
    assert "BUILD_WORKSPACE" not in result.stderr
    assert "HOST_WORKSPACE" not in result.stderr
