"""Exercise the real Hatch hook with tiny, dependency-free distributions."""

import base64
import csv
import hashlib
import io
import json
import runpy
import shutil
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from unittest.mock import Mock

import pytest
from hatchling.builders.sdist import SdistBuilder
from hatchling.builders.wheel import WheelBuilder

ROOT = Path(__file__).resolve().parents[2]
HOOK = runpy.run_path(str(ROOT / "hatch_build.py"))
SOURCE = {
    "source_owner": "example-org",
    "source_branch": "feature/build-info",
    "source_commit": "0123456789ab",
}


@pytest.fixture
def project(tmp_path, monkeypatch):
    root = tmp_path / "project"
    package = root / "src/ai_guardian"
    package.mkdir(parents=True)
    shutil.copy2(ROOT / "hatch_build.py", root)
    shutil.copy2(ROOT / "src/ai_guardian/build_info.py", package)
    (package / "__init__.py").write_text(
        '__version__ = "1.24.0-dev"\n', encoding="utf-8"
    )
    (root / "pyproject.toml").write_text(
        '[build-system]\nrequires = ["hatchling"]\nbuild-backend = "hatchling.build"\n'
        '[project]\nname = "ai-guardian"\nversion = "1.24.0-dev"\nrequires-python = ">=3.10"\n'
        '[tool.hatch.build.targets.wheel]\npackages = ["src/ai_guardian"]\n'
        '[tool.hatch.build.hooks.custom]\npath = "hatch_build.py"\n',
        encoding="utf-8",
    )
    for field, variable in HOOK["_SOURCE_ENV"].items():
        monkeypatch.setenv(variable, SOURCE[field])
    return root


def build_wheel(root, directory, *, version="standard"):
    path = next(
        WheelBuilder(str(root)).build(directory=str(directory), versions=[version])
    )
    with zipfile.ZipFile(path) as wheel:
        name = next(
            name
            for name in wheel.namelist()
            if name.endswith("/extra_metadata/build-info.json")
        )
        raw = wheel.read(name)
        info = json.loads(raw)
        record = next(
            name for name in wheel.namelist() if name.endswith(".dist-info/RECORD")
        )
        rows = {
            row[0]: row[1:]
            for row in csv.reader(io.StringIO(wheel.read(record).decode()))
        }
        digest = (
            base64.urlsafe_b64encode(hashlib.sha256(raw).digest()).rstrip(b"=").decode()
        )
        assert rows[name] == [f"sha256={digest}", str(len(raw))]
    return Path(path), info


def test_wheel_records_exact_filename_and_reproducible_metadata(project, tmp_path):
    path, info = build_wheel(project, tmp_path / "first")
    assert info == {"version": "1.24.0-dev", **SOURCE, "wheel_filename": path.name}
    second, repeated = build_wheel(project, tmp_path / "second")
    assert repeated == info
    assert path.read_bytes() == second.read_bytes()
    assert not (project / HOOK["SNAPSHOT_FILENAME"]).exists()
    assert not (project / "src/ai_guardian/_build_info.json").exists()


def test_wheel_runtime_reads_its_own_installed_metadata_without_git(project, tmp_path):
    path, info = build_wheel(project, tmp_path / "dist")
    site = tmp_path / "site-packages"
    with zipfile.ZipFile(path) as wheel:
        for name in wheel.namelist():
            if name in {
                "ai_guardian/__init__.py",
                "ai_guardian/build_info.py",
            } or name.endswith(
                (".dist-info/METADATA", ".dist-info/extra_metadata/build-info.json")
            ):
                target = site / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(wheel.read(name))
    script = """
import json, subprocess, sys
sys.path.insert(0, sys.argv[1])
def no_git(*args, **kwargs):
    raise AssertionError("Git must not run at runtime")
subprocess.run = no_git
from ai_guardian import __version__
from ai_guardian.build_info import get_build_info
print(json.dumps(get_build_info(__version__)))
"""
    result = subprocess.run(
        [sys.executable, "-I", "-c", script, str(site)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=True,
    )
    assert json.loads(result.stdout) == {
        key: value for key, value in info.items() if key != "version"
    }


def test_editable_records_source_but_not_a_wheel_filename(project, tmp_path):
    # Explicit editable directories do not need Hatch's optional editables
    # helper. Both editable modes use the same build hook and metadata writer.
    with (project / "pyproject.toml").open("a", encoding="utf-8") as config:
        config.write('[tool.hatch.build]\ndev-mode-dirs = ["src"]\n')
    _path, info = build_wheel(project, tmp_path / "editable", version="editable")
    assert info == {"version": "1.24.0-dev", **SOURCE}


def test_source_archive_preserves_source_without_git_at_rebuild(
    project, tmp_path, monkeypatch
):
    path = next(SdistBuilder(str(project)).build(directory=str(tmp_path / "sdist")))
    unpacked = tmp_path / "unpacked"
    unpacked.mkdir()
    with tarfile.open(path) as archive:
        # Only copy the known fixture files, never extract arbitrary archive paths.
        for relative in (
            "pyproject.toml",
            "hatch_build.py",
            "src/ai_guardian/__init__.py",
            "src/ai_guardian/build_info.py",
            HOOK["SNAPSHOT_FILENAME"],
        ):
            member = next(
                member
                for member in archive.getmembers()
                if member.name.endswith("/" + relative)
            )
            target = unpacked / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(archive.extractfile(member).read())
    saved = json.loads((unpacked / HOOK["SNAPSHOT_FILENAME"]).read_text())
    assert saved == {"version": "1.24.0-dev", **SOURCE}
    for variable in HOOK["_SOURCE_ENV"].values():
        monkeypatch.delenv(variable)
    git = Mock(
        side_effect=AssertionError(
            "An archive must not query an enclosing Git checkout"
        )
    )
    monkeypatch.setattr(subprocess, "run", git)
    wheel, rebuilt = build_wheel(unpacked, tmp_path / "rebuilt")
    assert rebuilt == {**saved, "wheel_filename": wheel.name}
    git.assert_not_called()


@pytest.mark.parametrize("version", ["1.24.0", "1.24.0rc1", "1.24.0+dev"])
def test_release_build_drops_stale_archive_and_environment_metadata(
    project, tmp_path, version
):
    config = project / "pyproject.toml"
    config.write_text(
        config.read_text().replace('version = "1.24.0-dev"', f'version = "{version}"')
    )
    (project / HOOK["SNAPSHOT_FILENAME"]).write_text(
        json.dumps({"version": "1.23.0-dev", **SOURCE})
    )
    _path, info = build_wheel(project, tmp_path / "release")
    assert info == {"version": version}


def test_archive_without_metadata_omits_source_and_still_builds(
    project, tmp_path, monkeypatch
):
    for variable in HOOK["_SOURCE_ENV"].values():
        monkeypatch.delenv(variable)
    path, info = build_wheel(project, tmp_path / "no-source")
    assert info == {"version": "1.24.0-dev", "wheel_filename": path.name}


def test_build_sanitizes_metadata_before_embedding(project, tmp_path, monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_BUILD_OWNER", "/private/build/owner")
    monkeypatch.setenv("AI_GUARDIAN_BUILD_BRANCH", "feature\nextra-line")
    monkeypatch.setenv("AI_GUARDIAN_BUILD_COMMIT", "not-a-commit")
    path, info = build_wheel(project, tmp_path / "invalid-source")
    assert info == {"version": "1.24.0-dev", "wheel_filename": path.name}


@pytest.mark.parametrize("worktree", [False, True])
def test_capture_git_uses_build_root_and_no_network(tmp_path, monkeypatch, worktree):
    root = tmp_path / "checkout"
    root.mkdir()
    if worktree:
        (root / ".git").write_text("gitdir: synthetic-worktree\n")
    else:
        (root / ".git").mkdir()
    for variable in HOOK["_SOURCE_ENV"].values():
        monkeypatch.delenv(variable, raising=False)
    values = {
        (
            "config",
            "--get",
            "remote.origin.url",
        ): "git@example.com:example-org/ai-guardian.git",
        ("symbolic-ref", "--quiet", "--short", "HEAD"): SOURCE["source_branch"],
        ("rev-parse", "--verify", "HEAD"): SOURCE["source_commit"],
    }
    run = Mock(
        side_effect=lambda command, **kwargs: subprocess.CompletedProcess(
            command, 0, values[tuple(command[1:])] + "\n"
        )
    )
    monkeypatch.setattr(subprocess, "run", run)
    assert HOOK["_collect_source_info"](root) == SOURCE
    assert run.call_count == 3
    for call in run.call_args_list:
        assert call.kwargs["cwd"] == root
        assert call.kwargs["timeout"] == 2
        assert call.kwargs["stderr"] == subprocess.DEVNULL


@pytest.mark.parametrize(
    "error", [FileNotFoundError(), subprocess.TimeoutExpired("git", 2)]
)
def test_unavailable_git_is_optional(tmp_path, monkeypatch, error):
    monkeypatch.setattr(subprocess, "run", Mock(side_effect=error))
    assert HOOK["_git"](tmp_path, "rev-parse", "HEAD") == ""


@pytest.mark.parametrize(
    ("remote", "owner"),
    [
        ("https://example.com/example-org/ai-guardian.git", "example-org"),
        (
            "https://build-user:example-only@example.com/example-org/ai-guardian.git",
            "example-org",
        ),
        ("ssh://git@example.com/example-org/ai-guardian.git", "example-org"),
        ("git@example.com:example-org/ai-guardian.git", "example-org"),
        ("/private/build/ai-guardian", ""),
        ("file:///private/build/ai-guardian", ""),
        ("../example-org/ai-guardian", ""),
        ("C:\\build\\ai-guardian", ""),
        ("", ""),
    ],
)
def test_remote_owner_never_contains_local_paths_or_credentials(remote, owner):
    assert HOOK["_source_owner"](remote) == owner
