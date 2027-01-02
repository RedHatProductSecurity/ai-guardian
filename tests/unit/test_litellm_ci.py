"""Credential-free tests of installed-wheel CI evidence and safe failures."""

import importlib.util
import json
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[2]
SPEC = importlib.util.spec_from_file_location(
    "litellm_ci", ROOT / "scripts/litellm_ci.py"
)
assert SPEC and SPEC.loader
ci = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ci)
SHA = "a" * 40
WHEEL = "ai_guardian-1.0.0-py3-none-any.whl"


def test_pin_command_reports_the_maintained_runtime_pin():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts/litellm_ci.py"), "pin"],
        check=False,
        capture_output=True,
        text=True,
    )

    assert result.returncode == 0
    assert result.stdout.strip() == ci.PIN


@pytest.fixture
def wheel(tmp_path):
    def create(*, metadata=None, compatibility=None, identity=..., contract=True):
        if identity is ...:
            identity = {"version": "1.0.0", "source_commit": SHA}
        with zipfile.ZipFile(tmp_path / WHEEL, "w") as archive:
            archive.writestr(
                "ai_guardian-1.0.0.dist-info/METADATA",
                metadata
                or "Name: ai-guardian\nVersion: 1.0.0\n"
                "Provides-Extra: litellm\n"
                f'Requires-Dist: litellm=={ci.PIN}; extra == "litellm"\n',
            )
            archive.writestr(
                "ai_guardian/middleware/litellm/compatibility.json",
                json.dumps(
                    compatibility
                    or {
                        "runtime_version": ci.PIN,
                        "supported_runtime_versions": list(ci.SUPPORTED_PINS),
                        "optional_extra": "litellm",
                        "optional_extras": dict(ci.OPTIONAL_EXTRA_PINS),
                    }
                ),
            )
            if contract:
                archive.writestr("ai_guardian/middleware/contract.json", "{}")
            if identity is not None:
                archive.writestr(
                    "ai_guardian-1.0.0.dist-info/extra_metadata/build-info.json",
                    json.dumps(identity),
                )
        return tmp_path

    return create


@pytest.mark.parametrize(
    "value", ["main", "v1.0.0", "a" * 39, "A" * 40, "a" * 40 + "\n", "$(id)"]
)
def test_source_requires_exact_lowercase_full_sha(value):
    with pytest.raises(ValueError, match="^invalid_source_sha$"):
        ci.source_sha(value)


def test_stable_release_artifact_requires_validated_source_sidecar(wheel):
    directory = wheel(identity={"version": "1.0.0"})
    (directory / "ai_guardian-1.0.0.tar.gz").write_bytes(b"original sdist")
    manifest = ci.inspect_wheel(directory, SHA, require_source=False)
    assert manifest["build_identity_verified"] is False
    ci.write_json(directory / "provenance.json", manifest)
    result = ci.inspect_wheel(directory, SHA)
    assert result["wheel_sha256"] == ci.digest(directory / WHEEL)
    assert result["source_sha"] == SHA
    assert result["build_identity_verified"] is True


@pytest.mark.parametrize(
    "identity,code",
    [
        (None, "missing_build_identity"),
        ({"version": "1.0.0"}, "missing_build_source"),
        ({"version": "1.0.0", "source_commit": ""}, "missing_build_source"),
        ({"source_commit": SHA}, "wrong_build_version"),
    ],
)
def test_missing_build_snapshot_or_source_cannot_attest_input_sha(
    wheel, identity, code
):
    with pytest.raises(ValueError, match=f"^{code}$"):
        ci.inspect_wheel(wheel(identity=identity), SHA)


def test_manifest_does_not_replace_required_wheel_version_snapshot(wheel):
    directory = wheel()
    manifest = ci.inspect_wheel(directory, SHA)
    wheel(identity=None)
    manifest["wheel_sha256"] = ci.digest(directory / WHEEL)
    ci.write_json(directory / "provenance.json", manifest)
    with pytest.raises(ValueError, match="^missing_build_identity$"):
        ci.inspect_wheel(directory, SHA)


@pytest.mark.parametrize("commit", [SHA, SHA[:12]])
def test_build_metadata_accepts_the_actual_full_or_display_source_identity(
    wheel, commit
):
    directory = wheel(identity={"version": "1.0.0", "source_commit": commit})
    result = ci.inspect_wheel(directory, SHA)
    assert result["source_sha"] == SHA
    assert result["build_identity_verified"] is True


@pytest.mark.parametrize("commit", [SHA[:7], SHA[:11], SHA[:13], "b" * 12])
def test_build_metadata_does_not_accept_arbitrary_source_prefixes(wheel, commit):
    directory = wheel(identity={"version": "1.0.0", "source_commit": commit})
    with pytest.raises(ValueError, match="^wrong_build_source$"):
        ci.inspect_wheel(directory, SHA)


@pytest.mark.parametrize(
    "options,code",
    [
        ({"metadata": "Name: other\nVersion: 1.0\n"}, "wrong_distribution"),
        ({"metadata": "Name: ai-guardian\nVersion: 1.0\n"}, "missing_extra"),
        (
            {
                "metadata": "Name: ai-guardian\nVersion: 1.0\n"
                "Provides-Extra: litellm\n"
                f'Requires-Dist: litellm>={ci.PIN}; extra == "litellm"\n'
            },
            "wrong_extra_pin",
        ),
        ({"compatibility": {"runtime_version": "1.0"}}, "wrong_qualified_runtime"),
        (
            {
                "compatibility": {
                    "runtime_version": ci.PIN,
                    "supported_runtime_versions": list(ci.SUPPORTED_PINS),
                    "optional_extras": {},
                }
            },
            "wrong_optional_extra",
        ),
        ({"contract": False}, "missing_contract"),
        (
            {"metadata": "Name: ai-guardian\nVersion: raw sensitive text\n"},
            "invalid_package_version",
        ),
        ({"identity": {"version": "2.0"}}, "wrong_build_version"),
        (
            {"identity": {"version": "1.0.0", "source_commit": "b" * 40}},
            "wrong_build_source",
        ),
        (
            {"identity": {"version": "1.0.0", "wheel_filename": "other.whl"}},
            "wrong_build_filename",
        ),
    ],
)
def test_wheel_metadata_and_available_build_identity_are_required(wheel, options, code):
    with pytest.raises(ValueError, match=f"^{code}$"):
        ci.inspect_wheel(wheel(**options), SHA)


def test_rejects_missing_duplicate_and_invalid_wheels(wheel, tmp_path):
    with pytest.raises(ValueError, match="^expected_one_wheel$"):
        ci.inspect_wheel(tmp_path, SHA)
    wheel()
    (tmp_path / "another.whl").write_bytes(b"invalid")
    with pytest.raises(ValueError, match="^expected_one_wheel$"):
        ci.inspect_wheel(tmp_path, SHA)
    (tmp_path / "another.whl").unlink()
    (tmp_path / WHEEL).write_bytes(b"not a zip")
    with pytest.raises(zipfile.BadZipFile):
        ci.inspect_wheel(tmp_path, SHA)


@pytest.mark.parametrize(
    "change,code",
    [
        ({"source_sha": "b" * 40}, "wrong_manifest_source"),
        ({"wheel": "other.whl"}, "wrong_manifest_wheel"),
        ({"wheel_sha256": "b" * 64}, "wrong_manifest_hash"),
        ({"package_version": "2.0"}, "wrong_manifest_version"),
    ],
)
def test_manifest_mismatches_fail_closed(wheel, change, code):
    directory = wheel()
    manifest = ci.inspect_wheel(directory, SHA)
    manifest.update(change)
    ci.write_json(directory / "provenance.json", manifest)
    with pytest.raises(ValueError, match=f"^{code}$"):
        ci.inspect_wheel(directory, SHA)


def test_invalid_manifest_and_checksum_fail_closed(wheel):
    directory = wheel()
    ci.write_json(directory / "provenance.json", [])
    with pytest.raises(ValueError, match="^invalid_manifest$"):
        ci.inspect_wheel(directory, SHA)
    (directory / "provenance.json").unlink()
    (directory / "SHA256SUMS").write_text("wrong\n")
    with pytest.raises(ValueError, match="^wrong_checksum$"):
        ci.inspect_wheel(directory, SHA)


def test_manifest_command_emits_safe_identity_and_exact_checksum(wheel, monkeypatch):
    directory = wheel(identity={"version": "1.0.0"})
    output = directory / "github-output"
    monkeypatch.setenv("GITHUB_OUTPUT", str(output))
    monkeypatch.setenv("GITHUB_RUN_ID", "123")
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    def git(command, **kwargs):
        assert command == ["git", "rev-parse", "--verify", "HEAD"]
        assert kwargs["cwd"] == ROOT
        assert kwargs["timeout"] == 10
        assert kwargs["stdout"] == subprocess.PIPE
        assert kwargs["stderr"] == subprocess.DEVNULL
        assert not kwargs.get("shell")
        return SimpleNamespace(returncode=0, stdout=SHA + "\n")

    monkeypatch.setattr(ci.subprocess, "run", git)
    monkeypatch.setattr(
        sys,
        "argv",
        ["litellm_ci", "manifest", "--source-sha", SHA, "--directory", str(directory)],
    )
    assert ci.main() == 0
    result = ci.inspect_wheel(directory, SHA)
    assert result["build_identity_verified"] is True
    manifest = json.loads((directory / "provenance.json").read_text())
    assert (manifest["run_id"], manifest["run_attempt"]) == ("123", "2")
    assert manifest["package_version"] == "1.0.0"
    assert manifest["build_identity_verified"] is True
    assert output.read_text() == f"wheel_path={directory / WHEEL}\n"


@pytest.mark.parametrize("returncode,head", [(0, "b" * 40), (1, SHA)])
def test_manifest_builder_wrong_git_head_cannot_emit(
    wheel, monkeypatch, returncode, head
):
    directory = wheel(identity={"version": "1.0.0"})
    monkeypatch.setattr(
        ci.subprocess,
        "run",
        lambda *_args, **_kwargs: SimpleNamespace(returncode=returncode, stdout=head),
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "litellm_ci",
            "manifest",
            "--source-sha",
            SHA,
            "--directory",
            str(directory),
            "--root",
            str(ROOT),
        ],
    )
    with pytest.raises(ValueError, match="^wrong_checkout_source$"):
        ci.main()
    assert not (directory / "provenance.json").exists()
    assert not (directory / "SHA256SUMS").exists()


def test_manifest_builder_rejects_non_checkout_root(wheel, monkeypatch):
    directory = wheel(identity={"version": "1.0.0"})
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "litellm_ci",
            "manifest",
            "--source-sha",
            SHA,
            "--directory",
            str(directory),
            "--root",
            str(directory),
        ],
    )
    with pytest.raises(ValueError, match="^invalid_build_root$"):
        ci.main()
    assert not (directory / "provenance.json").exists()


def probe_result():
    return {"litellm_version": ci.PIN, **dict.fromkeys(ci.PROBE_CASES, True)}


@pytest.mark.parametrize(
    "mutation,code",
    [
        (lambda result: result.pop("denial_is_terminal"), "incomplete_probe"),
        (lambda result: result.update(denial_is_terminal=False), "failed_probe_case"),
        (lambda result: result.update(denial_is_terminal=1), "failed_probe_case"),
        (lambda result: result.update(litellm_version="other"), "wrong_probe_runtime"),
        (
            lambda result: result.update(unknown_payload="raw-sensitive-text"),
            "failed_probe_case",
        ),
    ],
)
def test_missing_failed_or_non_boolean_native_cases_cannot_pass(mutation, code):
    result = probe_result()
    mutation(result)
    with pytest.raises(ValueError, match=f"^{code}$"):
        ci.validate_probe(result)


def test_probe_reports_only_known_case_identifiers():
    result = probe_result()
    result["unreviewed_payload_string"] = True
    assert ci.validate_probe(result) == dict.fromkeys(ci.PROBE_CASES, True)


@pytest.mark.parametrize(
    "change,code",
    [
        ({"version": "2.0"}, "wrong_installed_version"),
        ({"runtime": "2.0"}, "wrong_installed_runtime"),
        ({"source": True}, "source_tree_import"),
        ({"mismatched_location": True}, "wrong_installed_location"),
        ({"editable": True}, "editable_install"),
        ({"hash": "b" * 64}, "wrong_installed_wheel_hash"),
        ({"qualified": "2.0"}, "wrong_installed_qualification"),
        ({}, None),
    ],
)
def test_installed_identity_matches_exact_noneditable_wheel(
    tmp_path, monkeypatch, change, code
):
    import ai_guardian

    options = {
        "version": "1.0.0",
        "runtime": ci.PIN,
        "source": False,
        "mismatched_location": False,
        "editable": False,
        "hash": "a" * 64,
        "qualified": ci.PIN,
        **change,
    }
    module = (ROOT if options["source"] else tmp_path) / "ai_guardian/__init__.py"
    monkeypatch.setattr(ai_guardian, "__file__", str(module))
    distribution = SimpleNamespace(
        version=options["version"],
        locate_file=lambda _: (
            module.with_name("different.py")
            if options["mismatched_location"]
            else module
        ),
        read_text=lambda _: json.dumps(
            {
                "dir_info": {"editable": options["editable"]},
                "archive_info": {"hashes": {"sha256": options["hash"]}},
            }
        ),
    )
    monkeypatch.setattr(ci.importlib.metadata, "distribution", lambda _: distribution)
    monkeypatch.setattr(ci.importlib.metadata, "version", lambda _: options["runtime"])
    resource = tmp_path / "resources"
    resource.mkdir()
    (resource / "compatibility.json").write_text(
        json.dumps(
            {
                "runtime_version": options["qualified"],
                "supported_runtime_versions": list(ci.SUPPORTED_PINS),
            }
        )
    )
    monkeypatch.setattr(ci.importlib.resources, "files", lambda _: resource)
    selection = {"package_version": "1.0.0", "wheel_sha256": "a" * 64}
    if code:
        with pytest.raises(ValueError, match=f"^{code}$"):
            ci.installed_identity(selection, ROOT)
    else:
        ci.installed_identity(selection, ROOT)


@pytest.mark.parametrize(
    "xml,code",
    [
        ("<testsuites/>", "missing_test_cases"),
        ("<testsuite><testcase><skipped/></testcase></testsuite>", "tests_not_passed"),
        (
            "<testsuite><testcase><failure>raw</failure></testcase></testsuite>",
            "tests_not_passed",
        ),
        (
            "<testsuite><testcase><error>raw</error></testcase></testsuite>",
            "tests_not_passed",
        ),
    ],
)
def test_incomplete_or_failing_test_reports_are_not_green(tmp_path, xml, code):
    path = tmp_path / "report.xml"
    path.write_text(xml)
    with pytest.raises(ValueError, match=f"^{code}$"):
        ci.test_counts(path)


@pytest.mark.parametrize(
    "tests_exit,probe_exit,probe_data,expected",
    [
        (0, 0, "valid", 0),
        (1, 0, "valid", 1),
        (0, 1, "raw-sensitive-text", 1),
        (0, 0, "{}", 1),
        (0, 0, "not json raw-sensitive-text", 1),
    ],
)
def test_qualification_is_isolated_sanitized_and_requires_both_layers(
    wheel, monkeypatch, tests_exit, probe_exit, probe_data, expected
):
    directory = wheel()
    monkeypatch.setattr(ci, "installed_identity", lambda *_: None)
    monkeypatch.setattr(ci.sys, "platform", "linux")
    monkeypatch.setenv("PYTHONPATH", str(ROOT / "src"))
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        assert not kwargs["cwd"].is_relative_to(ROOT)
        assert "PYTHONPATH" not in kwargs["env"]
        assert command[1] == "-I"
        assert kwargs["stderr"] == subprocess.DEVNULL
        if "pytest" in command:
            assert "--import-mode=importlib" in command
            assert "pythonpath=" in command
            assert all(str(ROOT / name) in command for name in ci.TESTS)
            junit = next(
                arg.split("=", 1)[1] for arg in command if arg.startswith("--junitxml=")
            )
            Path(junit).write_text("<testsuite><testcase/></testsuite>")
            return SimpleNamespace(returncode=tests_exit)
        assert command[-1] == str(ROOT / "scripts/litellm_compatibility_probe.py")
        value = json.dumps(probe_result()) if probe_data == "valid" else probe_data
        return SimpleNamespace(returncode=probe_exit, stdout=value)

    monkeypatch.setattr(ci.subprocess, "run", run)
    output = directory / "summary.json"
    assert ci.qualify(ROOT, directory, SHA, output, True) == expected
    summary = json.loads(output.read_text())
    assert summary["source_sha"] == SHA
    assert summary["wheel_sha256"] == ci.digest(directory / WHEEL)
    assert summary["status"] == ("passed" if expected == 0 else "failed")
    assert len(calls) == 2
    assert "raw-sensitive-text" not in output.read_text()


@pytest.mark.parametrize("installed", [False, True])
def test_install_failure_or_missing_probe_always_writes_failed_summary(
    wheel, monkeypatch, installed
):
    directory = wheel()
    monkeypatch.setattr(ci, "installed_identity", lambda *_: None)
    monkeypatch.setattr(
        ci.subprocess,
        "run",
        lambda *_args, **_kwargs: (_ for _ in ()).throw(
            FileNotFoundError("raw-sensitive-text")
        ),
    )
    output = directory / "summary.json"
    assert ci.qualify(ROOT, directory, SHA, output, installed) == 1
    assert json.loads(output.read_text())["status"] == "failed"
    assert "raw-sensitive-text" not in output.read_text()


def test_invalid_manifest_still_writes_failure_summary(wheel):
    directory = wheel()
    (directory / "provenance.json").write_text("raw-sensitive-text")
    output = directory / "summary.json"
    assert ci.qualify(ROOT, directory, SHA, output, False) == 1
    assert json.loads(output.read_text())["wheel_sha256"] is None
    assert "raw-sensitive-text" not in output.read_text()
