#!/usr/bin/env python3
"""Installed-wheel LiteLLM CI qualification with payload-free result artifacts."""

from __future__ import annotations

import argparse
import hashlib
import importlib.metadata
import importlib.resources
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
import zipfile
from email.parser import BytesParser
from pathlib import Path
from typing import Any

PIN = "1.116.0"
SUPPORTED_PINS = ("1.112.2", "1.113.0", "1.116.0")
OPTIONAL_EXTRA_PINS = {"litellm": PIN}
TESTS = (
    "tests/unit/test_middleware_contract.py",
    "tests/unit/test_middleware_client.py",
    "tests/unit/test_middleware_envelopes.py",
    "tests/unit/test_middleware_stream.py",
    "tests/unit/test_litellm_packaging.py",
    "tests/unit/test_litellm_guardrail.py",
    "tests/unit/test_litellm_compatibility_probe.py",
    "tests/ux/test_litellm_contract.py",
)
PROBE_CASES = frozenset(
    {
        "default_on_eligibility_ignores_caller_selection",
        "trusted_hook_modes_are_honored",
        "denial_is_terminal",
        "response_denial_is_terminal",
        "retry_denial_is_terminal",
        "ordinary_retry_and_fallback_are_gated",
        "unavailability_is_not_content_rejection",
        "complete_stream_is_gated_before_delivery",
        "sdk_opt_in_gates_request_and_response",
        "native_atext_completion_router_cases",
        "native_aembedding_router_cases",
        "native_aresponses_router_cases",
        "native_anthropic_messages_router_cases",
        "native_acompletion_stream_gate",
        "native_atext_completion_stream_gate",
        "live_network_attempts_absent",
    }
)


def require(condition: object, code: str) -> None:
    if not condition:
        raise ValueError(code)


def source_sha(value: str) -> str:
    require(re.fullmatch(r"[0-9a-f]{40}", value), "invalid_source_sha")
    return value


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_json(path: Path, value: object) -> None:
    path.write_text(
        json.dumps(value, sort_keys=True, indent=2) + "\n", encoding="utf-8"
    )


def inspect_wheel(
    directory: Path,
    sha: str,
    *,
    require_source: bool = True,
    runtime_version: str = PIN,
) -> dict[str, Any]:
    """Bind the wheel to embedded source identity or checked-build provenance."""
    source_sha(sha)
    require(runtime_version in SUPPORTED_PINS, "unsupported_runtime")
    wheels = list(directory.glob("*.whl"))
    require(len(wheels) == 1, "expected_one_wheel")
    wheel = wheels[0]
    require(
        not wheel.is_symlink()
        and re.fullmatch(r"ai_guardian-[A-Za-z0-9_.+!-]+\.whl", wheel.name),
        "invalid_wheel_name",
    )
    wheel_hash = digest(wheel)
    with zipfile.ZipFile(wheel) as archive:
        names = archive.namelist()
        metadata_names = [
            name for name in names if name.endswith(".dist-info/METADATA")
        ]
        require(len(metadata_names) == 1, "invalid_wheel_metadata")
        metadata = BytesParser().parsebytes(archive.read(metadata_names[0]))
        require(metadata["Name"] == "ai-guardian", "wrong_distribution")
        require(
            re.fullmatch(r"[0-9][A-Za-z0-9.!+_-]{0,127}", metadata["Version"] or ""),
            "invalid_package_version",
        )
        require(
            "litellm" in metadata.get_all("Provides-Extra", []),
            "missing_extra",
        )
        requirements = metadata.get_all("Requires-Dist", [])
        for extra, version in OPTIONAL_EXTRA_PINS.items():
            require(
                any(
                    re.fullmatch(
                        rf"litellm\s*==\s*{re.escape(version)}\s*;\s*extra\s*==\s*['\"]{re.escape(extra)}['\"]",
                        value,
                    )
                    for value in requirements
                ),
                "wrong_extra_pin",
            )
        compatibility = json.loads(
            archive.read("ai_guardian/middleware/litellm/compatibility.json")
        )
        require(isinstance(compatibility, dict), "invalid_compatibility")
        require(compatibility.get("runtime_version") == PIN, "wrong_qualified_runtime")
        require(
            compatibility.get("supported_runtime_versions") == list(SUPPORTED_PINS),
            "wrong_supported_runtimes",
        )
        require(
            compatibility.get("optional_extra") == "litellm", "wrong_optional_extra"
        )
        require(
            compatibility.get("optional_extras") == {"litellm": PIN},
            "wrong_optional_extras",
        )
        require("ai_guardian/middleware/contract.json" in names, "missing_contract")
        identity = (
            metadata_names[0].rsplit("/", 1)[0] + "/extra_metadata/build-info.json"
        )
        require(identity in names, "missing_build_identity")
        build = json.loads(archive.read(identity))
        require(isinstance(build, dict), "invalid_build_identity")
        require(build.get("version") == metadata["Version"], "wrong_build_version")
        embedded_source = bool(build.get("source_commit"))
        if embedded_source:
            # Wheel About metadata deliberately uses a 12-character display SHA.
            # The workflow and CI provenance retain the full immutable identity.
            require(build["source_commit"] in (sha, sha[:12]), "wrong_build_source")
        if build.get("wheel_filename"):
            require(build["wheel_filename"] == wheel.name, "wrong_build_filename")
    manifest_path = directory / "provenance.json"
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        require(isinstance(manifest, dict), "invalid_manifest")
        require(manifest.get("source_sha") == sha, "wrong_manifest_source")
        require(manifest.get("wheel") == wheel.name, "wrong_manifest_wheel")
        require(manifest.get("wheel_sha256") == wheel_hash, "wrong_manifest_hash")
        require(
            manifest.get("package_version") == metadata["Version"],
            "wrong_manifest_version",
        )
    checksum = directory / "SHA256SUMS"
    if checksum.exists():
        require(
            checksum.read_text(encoding="utf-8") == f"{wheel_hash}  {wheel.name}\n",
            "wrong_checksum",
        )
    verified = embedded_source or manifest_path.exists()
    require(not require_source or verified, "missing_build_source")
    return {
        "source_sha": sha,
        "wheel": wheel.name,
        "wheel_sha256": wheel_hash,
        "package_version": metadata["Version"],
        "qualified_runtime": runtime_version,
        "build_identity_verified": verified,
    }


def validate_probe(value: object, runtime_version: str = PIN) -> dict[str, bool]:
    require(isinstance(value, dict), "invalid_probe")
    assert isinstance(value, dict)
    require(value.get("litellm_version") == runtime_version, "wrong_probe_runtime")
    require(PROBE_CASES.issubset(value), "incomplete_probe")
    require(
        all(
            result is True for key, result in value.items() if key != "litellm_version"
        ),
        "failed_probe_case",
    )
    # Only fixed case identifiers enter public artifacts, never arbitrary probe text.
    return {case: True for case in sorted(PROBE_CASES)}


def test_counts(path: Path) -> dict[str, int]:
    root = ET.parse(path).getroot()
    cases = list(root.iter("testcase"))
    result = {
        "total": len(cases),
        "failed": sum(case.find("failure") is not None for case in cases),
        "errors": sum(case.find("error") is not None for case in cases),
        "skipped": sum(case.find("skipped") is not None for case in cases),
    }
    require(bool(cases), "missing_test_cases")
    require(
        not any(result[key] for key in ("failed", "errors", "skipped")),
        "tests_not_passed",
    )
    return result


def installed_identity(
    selection: dict[str, Any], root: Path, runtime_version: str = PIN
) -> None:
    import ai_guardian

    distribution = importlib.metadata.distribution("ai-guardian")
    require(
        distribution.version == selection["package_version"], "wrong_installed_version"
    )
    require(
        importlib.metadata.version("litellm") == runtime_version,
        "wrong_installed_runtime",
    )
    module = Path(str(ai_guardian.__file__)).resolve()
    require(not module.is_relative_to(root), "source_tree_import")
    require(
        module
        == Path(str(distribution.locate_file("ai_guardian/__init__.py"))).resolve(),
        "wrong_installed_location",
    )
    direct = json.loads(distribution.read_text("direct_url.json") or "{}")
    require(not direct.get("dir_info", {}).get("editable"), "editable_install")
    archive = direct.get("archive_info", {})
    actual = archive.get("hashes", {}).get("sha256")
    require(actual == selection["wheel_sha256"], "wrong_installed_wheel_hash")
    compatibility = json.loads(
        importlib.resources.files("ai_guardian.middleware.litellm")
        .joinpath("compatibility.json")
        .read_text(encoding="utf-8")
    )
    require(
        compatibility["runtime_version"] == PIN
        and runtime_version in compatibility["supported_runtime_versions"],
        "wrong_installed_qualification",
    )


def qualify(
    root: Path,
    directory: Path,
    sha: str,
    output: Path,
    installed: bool,
    runtime_version: str = PIN,
) -> int:
    summary: dict[str, Any] = {
        "schema_version": 1,
        "source_sha": source_sha(sha),
        "wheel_sha256": None,
        "qualified_runtime": runtime_version,
        "python": platform.python_version(),
        "runtime": "linux" if sys.platform == "linux" else "unsupported",
        "status": "failed",
        "tests": {"status": "not_run"},
        "probe": {"status": "not_run", "cases": {}},
    }
    try:
        selection = inspect_wheel(directory, sha, runtime_version=runtime_version)
        summary.update(selection)
        require(installed, "installation_incomplete")
        installed_identity(selection, root, runtime_version)
        require(sys.platform == "linux", "unsupported_platform")
        with tempfile.TemporaryDirectory(prefix="litellm-runtime-") as temporary:
            cwd = Path(temporary)
            env = {
                key: value
                for key, value in os.environ.items()
                if key not in {"PYTHONPATH", "PYTEST_ADDOPTS", "PYTEST_PLUGINS"}
            }
            env.update(
                LITELLM_LOCAL_MODEL_COST_MAP="True",
                AI_GUARDIAN_CONFIG_DIR=str(cwd / "config"),
                AI_GUARDIAN_STATE_DIR=str(cwd / "state"),
                AI_GUARDIAN_PREFERRED_UI="headless",
            )
            junit = cwd / "tests.xml"
            tests = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    "-m",
                    "pytest",
                    "--import-mode=importlib",
                    "-o",
                    "pythonpath=",
                    "-o",
                    "addopts=",
                    f"--junitxml={junit}",
                    *(str(root / name) for name in TESTS),
                ],
                cwd=cwd,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=False,
                timeout=900,
            )
            summary["tests"] = {"status": "failed", "exit_code": tests.returncode}
            if tests.returncode == 0:
                summary["tests"].update(test_counts(junit), status="passed")
            probe = subprocess.run(
                [
                    sys.executable,
                    "-I",
                    str(root / "scripts/litellm_compatibility_probe.py"),
                ],
                cwd=cwd,
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                check=False,
                timeout=180,
            )
            summary["probe"] = {
                "status": "failed",
                "exit_code": probe.returncode,
                "cases": {},
            }
            require(probe.returncode == 0, "probe_failed")
            probe_result = json.loads(probe.stdout)
            if isinstance(probe_result, dict):
                summary["probe"]["cases"] = {
                    case: probe_result.get(case) is True for case in sorted(PROBE_CASES)
                }
            summary["probe"].update(
                cases=validate_probe(probe_result, runtime_version), status="passed"
            )
            require(summary["tests"]["status"] == "passed", "tests_failed")
        summary["status"] = "passed"
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        ImportError,
        ET.ParseError,
        zipfile.BadZipFile,
        importlib.metadata.PackageNotFoundError,
        subprocess.TimeoutExpired,
    ):
        # Exception messages and subprocess output may contain payloads or local paths.
        summary["failure"] = "qualification_incomplete"
    finally:
        write_json(output, summary)
    return 0 if summary["status"] == "passed" else 1


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("manifest", "select", "qualify", "pin"))
    parser.add_argument("--source-sha")
    parser.add_argument("--directory", type=Path)
    parser.add_argument(
        "--root", type=Path, default=Path(__file__).resolve().parents[1]
    )
    parser.add_argument("--output", type=Path)
    parser.add_argument("--installed", choices=("true", "false"), default="false")
    parser.add_argument("--runtime-version", choices=SUPPORTED_PINS, default=PIN)
    args = parser.parse_args()
    if args.command == "pin":
        print(PIN)
        return 0
    if args.source_sha is None or args.directory is None:
        parser.error("--source-sha and --directory are required for this command")
    source_sha_value = args.source_sha
    directory = args.directory
    if args.command == "qualify":
        require(args.output is not None, "missing_summary_path")
        return qualify(
            args.root.resolve(),
            directory,
            source_sha_value,
            args.output,
            args.installed == "true",
            args.runtime_version,
        )
    if args.command == "manifest":
        source_sha(source_sha_value)
        root = args.root.resolve()
        require((root / ".git").exists(), "invalid_build_root")
        git = subprocess.run(
            ["git", "rev-parse", "--verify", "HEAD"],
            cwd=root,
            env={
                key: value
                for key, value in os.environ.items()
                if key
                not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"}
            },
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
            timeout=10,
        )
        require(
            git.returncode == 0 and git.stdout.strip() == source_sha_value,
            "wrong_checkout_source",
        )
        selection = inspect_wheel(directory, source_sha_value, require_source=False)
        selection.update(
            run_id=os.environ["GITHUB_RUN_ID"],
            run_attempt=os.environ["GITHUB_RUN_ATTEMPT"],
            build_identity_verified=True,
        )
        write_json(directory / "provenance.json", selection)
        (directory / "SHA256SUMS").write_text(
            f"{selection['wheel_sha256']}  {selection['wheel']}\n", encoding="utf-8"
        )
    else:
        selection = inspect_wheel(directory, source_sha_value)
        if args.output:
            write_json(args.output, selection)
    if "GITHUB_OUTPUT" in os.environ:
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(
                f"wheel_path={(directory / selection['wheel']).resolve()}",
                file=output,
            )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
