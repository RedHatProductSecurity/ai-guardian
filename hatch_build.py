"""Freeze development provenance in distributions, never in the source tree."""

import json
import logging
import os
import re
import runpy
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

logger = logging.getLogger(__name__)
SNAPSHOT_FILENAME = "ai-guardian-build-info.json"
_SOURCE_ENV = {
    "source_owner": "AI_GUARDIAN_BUILD_OWNER",
    "source_branch": "AI_GUARDIAN_BUILD_BRANCH",
    "source_commit": "AI_GUARDIAN_BUILD_COMMIT",
}


def _git(root: Path, *args: str) -> str:
    """Read local Git metadata only, with bounded waits and no raw diagnostics."""
    env = {
        key: value
        for key, value in os.environ.items()
        if key not in {"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"}
    }
    try:
        result = subprocess.run(
            ["git", *args],
            cwd=root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
            timeout=2,
        )
        return result.stdout.strip() if result.returncode == 0 else ""
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.debug("Build source metadata unavailable (%s)", type(exc).__name__)
        return ""


def _source_owner(remote: str) -> str:
    """Extract a hosted repository owner, never a local path or credentials."""
    try:
        if "://" in remote:
            parsed = urlsplit(remote)
            if (
                parsed.scheme not in {"http", "https", "ssh", "git"}
                or not parsed.hostname
            ):
                return ""
            path = parsed.path.lstrip("/")
        else:
            match = re.fullmatch(r"(?:[^/@:\s]+@)?[^/:\s]+:([^:\s]+)", remote)
            if not match or match[1].startswith("/"):
                return ""
            path = match[1]
        parts = path.rstrip("/").split("/")
        return parts[0] if len(parts) == 2 and all(parts) else ""
    except ValueError:
        return ""


def _collect_source_info(root: Path) -> dict:
    # A source archive may be unpacked inside an unrelated checkout. Never let
    # Git walk upward and attribute the enclosing repository to this package.
    if (root / ".git").exists():
        info = {
            "source_owner": _source_owner(
                _git(root, "config", "--get", "remote.origin.url")
            ),
            "source_branch": _git(root, "symbolic-ref", "--quiet", "--short", "HEAD"),
            "source_commit": _git(root, "rev-parse", "--verify", "HEAD"),
        }
    else:
        try:
            saved = json.loads((root / SNAPSHOT_FILENAME).read_text(encoding="utf-8"))
            info = saved if isinstance(saved, dict) else {}
        except FileNotFoundError:
            info = {}
        except (OSError, ValueError) as exc:
            logger.debug("Archived build metadata unavailable (%s)", type(exc).__name__)
            info = {}
    for key, variable in _SOURCE_ENV.items():
        if variable in os.environ:
            info[key] = os.environ[variable]
    # Wheel identity belongs to this build, never to an earlier source archive.
    return {key: info[key] for key in _SOURCE_ENV if key in info}


class CustomBuildHook(BuildHookInterface):
    def initialize(self, version, build_data):
        root = Path(self.root)
        # Shared helpers are stdlib-only. Importing the package here would run
        # application startup and require runtime dependencies in isolated builds.
        helpers = runpy.run_path(str(root / "src/ai_guardian/build_info.py"))
        package_version = self.metadata.core.version
        info = {"version": package_version}
        if helpers["is_development_version"](package_version):
            info.update(helpers["sanitize_build_info"](_collect_source_info(root)))
            if self.target_name == "wheel" and version == "standard":
                builder = self.build_config.builder
                tag = build_data.get("tag") or (
                    builder.get_best_matching_tag()
                    if build_data.get("infer_tag")
                    else builder.get_default_tag()
                )
                build_data["tag"] = tag
                info["wheel_filename"] = f"{builder.artifact_project_id}-{tag}.whl"

        self._metadata_directory = TemporaryDirectory(prefix="ai-guardian-build-")
        path = Path(self._metadata_directory.name) / "build-info.json"
        path.write_text(json.dumps(info, sort_keys=True) + "\n", encoding="utf-8")
        if self.target_name == "sdist":
            build_data["force_include"][str(path)] = SNAPSHOT_FILENAME
        elif self.target_name == "wheel":
            build_data["extra_metadata"][str(path)] = "build-info.json"

    def finalize(self, version, build_data, artifact_path):
        self._metadata_directory.cleanup()
