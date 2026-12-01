"""Development provenance is optional, sanitized, and never inferred at runtime."""

import argparse
import json
import sys
from importlib import metadata
from pathlib import Path
from unittest.mock import Mock

import pytest

from ai_guardian import build_info, cli

DEV_VERSION = "1.24.0-dev"
WHEEL = "ai_guardian-1.24.0.dev0+nightly.0123456789ab-py3-none-any.whl"
SOURCE = {
    "source_owner": "example-org",
    "source_branch": "feature/build-info",
    "source_commit": "0123456789ab",
}


@pytest.fixture
def installed_build(monkeypatch):
    record = {"version": DEV_VERSION, **SOURCE, "wheel_filename": WHEEL}
    distribution = Mock()
    distribution.version = DEV_VERSION
    distribution.locate_file.return_value = Path(build_info.__file__)
    distribution.read_text.side_effect = lambda name: (
        json.dumps(record) if name == build_info.BUILD_INFO_PATH else None
    )
    monkeypatch.setattr(
        build_info.metadata, "distribution", Mock(return_value=distribution)
    )
    return record, distribution


@pytest.mark.parametrize(
    "version",
    [
        "1.24.0-dev",
        "1.24.0.dev0",
        "1.24.0.dev23",
        "1.24.0.dev0+pr2916",
        "1.24.0rc1.dev2",
    ],
)
def test_development_versions(version):
    assert build_info.is_development_version(version)


@pytest.mark.parametrize(
    "version",
    ["1.24.0", "1.24.0+dev", "1.24.0rc1", "1.24.0b1", "unknown", "not-dev", "", None],
)
def test_non_development_versions(version):
    assert not build_info.is_development_version(version)


def test_installed_metadata_does_not_depend_on_cwd_git_or_environment(
    monkeypatch, tmp_path, installed_build
):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("AI_GUARDIAN_BUILD_BRANCH", "unrelated-runtime-branch")
    git = Mock(side_effect=AssertionError("Git must not run at runtime"))
    monkeypatch.setattr("subprocess.run", git)
    assert build_info.get_build_info(DEV_VERSION) == {**SOURCE, "wheel_filename": WHEEL}
    git.assert_not_called()


def test_non_wheel_install_has_no_invented_filename(installed_build):
    record, _distribution = installed_build
    del record["wheel_filename"]
    assert build_info.get_build_info(DEV_VERSION) == SOURCE


def test_missing_package_metadata_is_optional(monkeypatch):
    monkeypatch.setattr(
        build_info.metadata,
        "distribution",
        Mock(side_effect=metadata.PackageNotFoundError),
    )
    assert build_info.get_build_info(DEV_VERSION) == {}


@pytest.mark.parametrize(
    "raw", [None, "", "{", "[]", "null", '{"version": "1.23.0-dev"}']
)
def test_missing_invalid_and_stale_metadata_are_optional(installed_build, raw):
    _record, distribution = installed_build
    distribution.read_text.side_effect = None
    distribution.read_text.return_value = raw
    assert build_info.get_build_info(DEV_VERSION) == {}


def test_release_does_not_even_load_development_metadata(installed_build):
    assert build_info.get_build_info("1.24.0") == {}
    build_info.metadata.distribution.assert_not_called()


def test_development_source_cannot_use_a_release_installations_record(installed_build):
    record, distribution = installed_build
    record["version"] = distribution.version = "1.24.0"
    assert build_info.get_build_info(DEV_VERSION) == {}


def test_editable_metadata_must_belong_to_this_checkout(installed_build, tmp_path):
    record, distribution = installed_build
    distribution.locate_file.return_value = tmp_path / "different-installation.py"
    direct = {
        "url": Path(build_info.__file__).resolve().parents[2].as_uri(),
        "dir_info": {"editable": True},
    }
    distribution.read_text.side_effect = lambda name: json.dumps(
        record if name == build_info.BUILD_INFO_PATH else direct
    )
    assert build_info.get_build_info(DEV_VERSION) == {**SOURCE, "wheel_filename": WHEEL}
    direct["url"] = tmp_path.as_uri()
    assert build_info.get_build_info(DEV_VERSION) == {}


@pytest.mark.parametrize(
    "direct",
    [
        [],
        {},
        {"dir_info": {"editable": False}},
        {"dir_info": {"editable": True}},
        {"dir_info": {"editable": True}, "url": "https://example.com/project"},
        {"dir_info": {"editable": True}, "url": "file://example.com/project"},
    ],
)
def test_unrelated_or_incomplete_installation_metadata_is_not_attributed(
    installed_build, tmp_path, direct
):
    record, distribution = installed_build
    distribution.locate_file.return_value = tmp_path / "different-installation.py"
    distribution.read_text.side_effect = lambda name: json.dumps(
        record if name == build_info.BUILD_INFO_PATH else direct
    )
    assert build_info.get_build_info(DEV_VERSION) == {}


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("source_owner", "/private/build/example-org"),
        ("source_owner", "https://example.com/example-org"),
        ("source_owner", "owner\nextra-line"),
        ("source_branch", "/private/build/feature"),
        ("source_branch", "C:\\build\\feature"),
        ("source_branch", "feature/../other"),
        ("source_branch", "feature//other"),
        ("source_branch", "feature/\x1b[31m"),
        ("source_branch", "x" * 256),
        ("source_commit", "not-a-commit"),
        ("wheel_filename", "/private/build/" + WHEEL),
        ("wheel_filename", "C:\\build\\" + WHEEL),
        ("wheel_filename", "https://example.com/" + WHEEL),
        ("wheel_filename", "not-a-wheel.tar.gz"),
        ("wheel_filename", None),
    ],
)
def test_invalid_identifiers_are_omitted_not_echoed(field, value):
    assert build_info.sanitize_build_info({field: value}) == {}


def test_full_commit_is_shortened_and_unknown_fields_are_discarded():
    assert build_info.sanitize_build_info(
        {"source_commit": "ABCDEF012345" + "a" * 28, "build_path": "/private/build"}
    ) == {"source_commit": "abcdef012345"}


def test_tray_menu_label_does_not_gain_long_build_details(monkeypatch):
    from ai_guardian.tray.menu import about_label

    monkeypatch.setattr("ai_guardian.__version__", DEV_VERSION)
    assert about_label() == f"About — v{DEV_VERSION}"


def test_version_action_does_not_add_fields_to_other_commands(monkeypatch):
    class Parsed(Exception):
        pass

    original = argparse.ArgumentParser.parse_args

    def parse_args(parser, *args, **kwargs):
        namespace = original(parser, *args, **kwargs)
        assert "version" not in vars(namespace)
        raise Parsed

    monkeypatch.setattr(sys, "argv", ["ai-guardian", "--ide", "claude"])
    monkeypatch.setattr(argparse.ArgumentParser, "parse_args", parse_args)
    with pytest.raises(Parsed):
        cli.main()


@pytest.mark.parametrize("flag", ["--version", "-v"])
@pytest.mark.parametrize("version", [DEV_VERSION, "1.24.0", "1.24.0rc1"])
@pytest.mark.parametrize("has_metadata", [False, True])
def test_cli_preserves_first_line_and_only_adds_development_details(
    monkeypatch, capsys, flag, version, has_metadata
):
    monkeypatch.setattr(cli, "__version__", version)
    monkeypatch.setattr(sys, "argv", ["ai-guardian", flag])
    info = {**SOURCE, "wheel_filename": WHEEL} if has_metadata else {}
    monkeypatch.setattr(build_info, "get_build_info", lambda _version: info)
    with pytest.raises(SystemExit) as exit_info:
        cli.main()
    assert exit_info.value.code == 0
    captured = capsys.readouterr()
    expected = [f"ai-guardian {version}"]
    if version == DEV_VERSION and has_metadata:
        expected += [
            "Source owner: example-org",
            "Source branch: feature/build-info",
            "Source commit: 0123456789ab",
            f"Wheel: {WHEEL}",
        ]
    assert captured.out.splitlines() == expected
    assert captured.err == ""
