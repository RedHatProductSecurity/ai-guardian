"""Isolated exact-tag Bifrost publication and recovery contracts for #2936."""

import hashlib
import importlib.util
import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from ai_guardian.bifrost_compatibility import artifact_bindings

TAG = "v1.24.0"
SHA = "a" * 40
ATTEMPT = "c" * 32
REPOSITORY = "RedHatProductSecurity/ai-guardian"
PACKAGES = {
    "ai_guardian-1.24.0-py3-none-any.whl": b"synthetic wheel",
    "ai_guardian-1.24.0.tar.gz": b"synthetic source archive",
    "ai-guardian-openshell-middleware-1.24.0-x86_64-unknown-linux-gnu.tar.gz": b"amd64 openshell",
    "ai-guardian-openshell-middleware-1.24.0-aarch64-unknown-linux-gnu.tar.gz": b"arm64 openshell",
}
METADATA = {
    "plugin": "ai-guardian-bifrost",
    "schema_version": 3,
    "source_repository": "maximhq/bifrost",
    "variants": [
        {
            "id": "test-range",
            "compatibility_range": ">=2.6.0,<=2.9.0",
            "bifrost": {
                "version": "2.6.0",
                "revision": "d" * 40,
                "hook_contract": "PreLLMHook/PostLLMHook/PreMCPHook/PostMCPHook/HTTPTransportStreamChunkHook",
                "build_mode": "dynamic-plugin",
            },
            "toolchain": {"go": "1.27.4"},
            "tested_hosts": [
                {"version": version, "revision": revision, "go": "1.27.4"}
                for version, revision in (
                    ("2.6.0", "d" * 40),
                    ("2.7.0", "e" * 40),
                    ("2.8.0", "f" * 40),
                    ("2.9.0", "1" * 40),
                )
            ],
            "platforms": [
                {
                    "os": "linux",
                    "architecture": arch,
                    "libc": "glibc",
                    "artifact": f"ai-guardian-bifrost-range-2.6.0-2.9.0-r{'d' * 40}-go1.27.4-linux-{arch}.so",
                }
                for arch in ("amd64", "arm64")
            ],
            "unsupported": [],
            "runtime_requirements": ["test requirement"],
        }
    ],
}
PLUGINS = {
    platform["artifact"]
    for variant in METADATA["variants"]
    for platform in variant["platforms"]
}
ASSET_METADATA = artifact_bindings(METADATA)


def manifest(payloads):
    """Independent checksum oracle, including deterministic filename ordering."""
    return "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(payloads.items())
    ).encode()


def run_record(workflow, run_id, **changes):
    record = {
        "id": run_id,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "success",
        "path": f".github/workflows/{workflow}",
        "head_sha": SHA,
        "head_branch": TAG,
        "repository": {"full_name": REPOSITORY},
        "event": "push" if workflow == "publish.yml" else "workflow_dispatch",
        "display_title": f"Bifrost Middleware [{ATTEMPT}]",
    }
    record.update(changes)
    return record


def provenance(payloads, run_id, **extra):
    return {
        "repository": REPOSITORY,
        "tag": TAG,
        "source_sha": SHA,
        "run_id": str(run_id),
        "run_attempt": "1",
        "artifacts": {
            name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()
        },
        **extra,
    }


@pytest.fixture
def helper(monkeypatch):
    # Do not import `scripts` or install a generic module name in sys.modules:
    # other script tests may stub that namespace during collection.
    path = Path(__file__).resolve().parents[2] / "scripts/release_bifrost.py"
    spec = importlib.util.spec_from_file_location("_release_bifrost_test_subject", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    def forbidden(*args, **kwargs):
        pytest.fail(f"Unexpected external operation: {args!r} {kwargs!r}")

    monkeypatch.setattr(module, "command", forbidden)
    monkeypatch.setattr(module, "api", forbidden)
    return module


@pytest.fixture
def source_env(monkeypatch):
    for key, value in {
        "GITHUB_REF": f"refs/tags/{TAG}",
        "GITHUB_SHA": SHA,
        "GITHUB_EVENT_NAME": "workflow_dispatch",
        "GITHUB_REPOSITORY": REPOSITORY,
        "GITHUB_RUN_ID": "22",
        "GITHUB_RUN_ATTEMPT": "1",
    }.items():
        monkeypatch.setenv(key, value)


@pytest.fixture
def release(helper, monkeypatch, tmp_path, source_env):
    plugins = {name: f"synthetic plugin {name}".encode() for name in PLUGINS}
    bifrost = dict(plugins)
    bifrost.update(
        {f"{name}.sha256": manifest({name: data}) for name, data in plugins.items()}
    )
    payloads = dict(PACKAGES)
    payloads.update(bifrost)
    records = {
        "package-provenance.json": provenance(PACKAGES, 11),
        "bifrost-provenance.json": provenance(
            bifrost,
            22,
            attempt_id=ATTEMPT,
            compatibility=METADATA,
            asset_metadata=ASSET_METADATA,
        ),
    }
    payloads.update(
        {
            name: (json.dumps(record, indent=2) + "\n").encode()
            for name, record in records.items()
        }
    )
    payloads["checksums.txt"] = manifest(PACKAGES)
    ids = {name: index for index, name in enumerate(payloads, 1)}
    runs = {11: run_record("publish.yml", 11), 22: run_record(helper.WORKFLOW, 22)}
    uploads = []
    calls = []
    state = SimpleNamespace(
        payloads=payloads,
        records=records,
        runs=runs,
        uploads=uploads,
        calls=calls,
        bifrost=bifrost,
        directory=tmp_path / "build",
        release={"id": 7, "tag_name": TAG, "draft": False, "prerelease": False},
        asset_changes={},
        asset_ids=ids,
        next_asset_id=len(ids) + 1,
    )
    state.directory.mkdir()
    for name, data in bifrost.items():
        (state.directory / name).write_bytes(data)

    def assets():
        for name in payloads:
            if name not in ids:
                ids[name] = state.next_asset_id
                state.next_asset_id += 1
        return [
            {
                "id": ids[name],
                "name": name,
                "state": "uploaded",
                "size": len(data),
                "digest": f"sha256:{hashlib.sha256(data).hexdigest()}",
                **state.asset_changes.get(name, {}),
            }
            for name, data in payloads.items()
        ]

    def api(path, *, raw=False, missing_ok=False):
        calls.append((path, raw))
        if path == f"git/ref/tags/{TAG}":
            return {"object": {"type": "commit", "sha": SHA}}
        if path == f"releases/tags/{TAG}":
            return state.release
        if path == f"releases/{state.release['id']}/assets?per_page=100&page=1":
            return assets()
        if path.startswith("releases/assets/"):
            assert raw is True
            asset_id = int(path.rsplit("/", 1)[1])
            return payloads[
                next(name for name, value in ids.items() if value == asset_id)
            ]
        if path.startswith("actions/runs/"):
            parts = path.split("/")
            assert parts[3:] in ([], ["attempts", "1"])
            return runs[int(parts[2])]
        pytest.fail(f"Unexpected API: {path}")

    def command(*args):
        calls.append(args)
        if args == ("git", "rev-parse", "HEAD"):
            return SHA.encode()
        if args == ("git", "show", f"{SHA}:go/bifrost-middleware/compatibility.json"):
            return json.dumps(METADATA).encode()
        if args == ("git", "show", f"{SHA}:.github/workflows/publish.yml"):
            return b"  - target: x86_64-unknown-linux-gnu\n  - target: aarch64-unknown-linux-gnu\n"
        if args[:4] == ("gh", "release", "upload", TAG):
            path = Path(args[4])
            assert args[5:7] == ("--repo", REPOSITORY)
            assert (
                path.name
                in {
                    "checksums.txt",
                    f"checksums-{TAG}.txt",
                    "bifrost-provenance.json",
                    "package-provenance.json",
                }
                or "--clobber" not in args
            )
            if path.name in payloads:
                assert "--clobber" in args
                # gh removes the original before attempting the replacement.
                del payloads[path.name]
                del ids[path.name]
            uploads.append((path.name, path.read_bytes(), args))
            payloads[path.name] = path.read_bytes()
            return b""
        pytest.fail(f"Unexpected command: {args}")

    def refresh(name):
        payloads[name] = json.dumps(records[name]).encode()

    state.refresh = refresh
    state.api = api
    state.command = command
    monkeypatch.setattr(helper, "api", api)
    monkeypatch.setattr(helper, "command", command)
    return state


@pytest.fixture
def package_build(helper, release, monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_RUN_ID", "11")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    directory = tmp_path / "package-build"
    directory.mkdir()
    for name, payload in PACKAGES.items():
        (directory / name).write_bytes(payload)
    (directory / "checksums.txt").write_bytes(manifest(PACKAGES))
    helper.write_provenance(directory, TAG, SHA)
    state = SimpleNamespace(directory=directory, creates=[])

    def command(*args):
        if args[:3] == ("gh", "release", "create"):
            state.creates.append(args)
            assert release.release is None
            assert args[3] == TAG
            assert args[args.index("--target") + 1] == SHA
            assert "--verify-tag" in args
            release.release = {
                "id": 7,
                "tag_name": TAG,
                "draft": False,
                "prerelease": False,
            }
            return b""
        return release.command(*args)

    monkeypatch.setattr(helper, "command", command)
    return state


def test_publish_package_creates_release_only_when_absent(
    helper, release, package_build
):
    release.release = None
    release.payloads.clear()
    release.asset_ids.clear()
    helper.publish_package(package_build.directory, TAG, SHA)
    assert len(package_build.creates) == 1
    assert set(release.payloads) == set(PACKAGES) | {
        "checksums.txt",
        "package-provenance.json",
    }
    assert json.loads(release.payloads["package-provenance.json"]) == provenance(
        PACKAGES, 11
    )
    assert not any("--clobber" in args for _, _, args in release.uploads)
    before = dict(release.payloads)
    helper.publish_package(package_build.directory, TAG, SHA)
    assert len(package_build.creates) == 1
    assert release.payloads == before
    assert len(release.uploads) == len(before)


def test_publish_package_existing_success_is_immutable(
    helper, release, package_build, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    before = dict(release.payloads)
    helper.publish_package(package_build.directory, TAG, SHA)
    assert package_build.creates == []
    assert release.uploads == []
    assert release.payloads == before
    assert ("actions/runs/11/attempts/1", False) in release.calls


@pytest.fixture
def promoted_release(helper, release, package_build, monkeypatch, tmp_path):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "release-promotion.json").write_text('{"release_id":77}')
    version = "1.24.0.dev0+nightly.aaaaaaaaaaaa"
    original = {
        name.replace("1.24.0", version): b"nightly " + data
        for name, data in PACKAGES.items()
    }
    for target in ("x86_64-apple-darwin", "aarch64-apple-darwin"):
        original[f"ai-guardian-openshell-middleware-{version}-{target}.tar.gz"] = (
            b"nightly darwin archive"
        )
    for name in PLUGINS:
        qualified = name.removesuffix(".so") + f"-{version}.so"
        original[qualified] = b"nightly plugin " + qualified.encode()
        original[f"{qualified}.sha256"] = manifest({qualified: original[qualified]})
    for kind in ("package", "bifrost"):
        original[f"{kind}-provenance-{version}.json"] = (
            b"original nightly build provenance"
        )
    original["checksums.txt"] = manifest(original)
    original["rc-provenance.json"] = b"original candidate provenance"
    release.payloads.clear()
    release.payloads.update(original)
    state = SimpleNamespace(original=original, calls=[], error=None)
    command = helper.command

    def promote_command(*args):
        if args == ("git", "show", f"{SHA}:release-promotion.json"):
            return json.dumps(
                {
                    "release_id": 7,
                    "artifacts": {
                        name: hashlib.sha256(data).hexdigest()
                        for name, data in original.items()
                    },
                }
            ).encode()
        if args[0] == "python3" and Path(args[1]).name == "release_candidate.py":
            state.calls.append(args)
            if state.error:
                raise ValueError(state.error)
            if any(
                release.payloads.get(name) != data for name, data in original.items()
            ):
                raise ValueError("Original candidate asset changed")
            return b"Verified promotion"
        return command(*args)

    monkeypatch.setattr(helper, "command", promote_command)
    return state


def test_promoted_candidate_publication_reuses_release_and_preserves_rc_assets(
    helper, release, package_build, promoted_release, monkeypatch
):
    helper.publish_package(package_build.directory, TAG, SHA)
    assert (
        release.payloads["checksums.txt"] == promoted_release.original["checksums.txt"]
    )
    assert f"checksums-{TAG}.txt" not in release.payloads
    monkeypatch.setenv("GITHUB_RUN_ID", "22")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "workflow_dispatch")
    helper.publish(release.directory, TAG, SHA, ATTEMPT)
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert len(promoted_release.calls) == 2
    assert all(
        call[2:] == ("promote", "--tag", TAG, "--source-sha", SHA)
        for call in promoted_release.calls
    )
    assert package_build.creates == []
    assert all(
        release.payloads[name] == data
        for name, data in promoted_release.original.items()
    )
    assert release.payloads[f"checksums-{TAG}.txt"] == manifest(
        {
            name: data
            for name, data in release.payloads.items()
            if name != f"checksums-{TAG}.txt"
        }
    )
    assert not any("--clobber" in args for _, _, args in release.uploads)
    before = dict(release.payloads)
    uploads = list(release.uploads)
    monkeypatch.setenv("GITHUB_RUN_ID", "11")
    monkeypatch.setenv("GITHUB_EVENT_NAME", "push")
    helper.publish_package(package_build.directory, TAG, SHA)
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.payloads == before
    assert release.uploads == uploads


@pytest.mark.parametrize("stage", ["package", "finalize"])
def test_promoted_publication_rechecks_original_assets_before_upload(
    helper, release, package_build, promoted_release, stage
):
    release.payloads["checksums.txt"] = b"changed original manifest"
    with pytest.raises(ValueError, match="Original candidate asset changed"):
        if stage == "package":
            helper.publish_package(package_build.directory, TAG, SHA)
        else:
            helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize("foreign", [b"foreign stable manifest", manifest(PACKAGES)])
def test_promoted_finalize_rejects_foreign_stable_manifest(
    helper, release, package_build, promoted_release, foreign
):
    helper.publish_package(package_build.directory, TAG, SHA)
    release.payloads.update(release.bifrost)
    release.payloads["bifrost-provenance.json"] = json.dumps(
        release.records["bifrost-provenance.json"]
    ).encode()
    release.payloads[f"checksums-{TAG}.txt"] = foreign
    release.uploads.clear()
    with pytest.raises(ValueError, match="checksum manifest"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []
    assert (
        release.payloads["checksums.txt"] == promoted_release.original["checksums.txt"]
    )


def test_promoted_finalize_recovers_failed_manifest_creation_without_clobber(
    helper, release, package_build, promoted_release, monkeypatch
):
    helper.publish_package(package_build.directory, TAG, SHA)
    release.payloads.update(release.bifrost)
    release.payloads["bifrost-provenance.json"] = json.dumps(
        release.records["bifrost-provenance.json"]
    ).encode()
    command = helper.command
    before = dict(release.payloads)

    def failed_upload(*args):
        if args[:3] == ("gh", "release", "upload"):
            assert Path(args[4]).name == f"checksums-{TAG}.txt"
            assert "--clobber" not in args
            raise RuntimeError("synthetic stable manifest upload failure")
        return command(*args)

    monkeypatch.setattr(helper, "command", failed_upload)
    with pytest.raises(RuntimeError, match="stable manifest upload failure"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.payloads == before
    monkeypatch.setattr(helper, "command", command)
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.payloads[f"checksums-{TAG}.txt"] == manifest(before)
    assert all(release.payloads[name] == data for name, data in before.items())
    assert not any("--clobber" in args for _, _, args in release.uploads)


@pytest.mark.parametrize("name", ["foreign-plugin.so", "foreign-provenance.json"])
def test_promoted_finalize_rejects_unrecorded_assets(
    helper, release, package_build, promoted_release, name
):
    helper.publish_package(package_build.directory, TAG, SHA)
    release.payloads.update(release.bifrost)
    release.payloads["bifrost-provenance.json"] = json.dumps(
        release.records["bifrost-provenance.json"]
    ).encode()
    release.payloads[name] = b"unrecorded foreign asset"
    # A working-tree edit must not expand the committed promotion inventory.
    Path("release-promotion.json").write_text(
        json.dumps({"artifacts": {name: "0" * 64}})
    )
    release.uploads.clear()
    with pytest.raises(ValueError, match="Unexpected release assets"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []
    assert f"checksums-{TAG}.txt" not in release.payloads


@pytest.mark.parametrize("change", ["release_id", "original_asset"])
def test_promoted_finalize_rejects_changes_after_promotion_gate(
    helper, release, package_build, promoted_release, monkeypatch, change
):
    helper.publish_package(package_build.directory, TAG, SHA)
    release.payloads.update(release.bifrost)
    release.payloads["bifrost-provenance.json"] = json.dumps(
        release.records["bifrost-provenance.json"]
    ).encode()
    verify = helper.verify_promotion

    def changed_after_gate(tag, sha):
        record = verify(tag, sha)
        if change == "original_asset":
            release.payloads["checksums.txt"] = b"changed after the gate"
        else:
            record["release_id"] += 1
        return record

    monkeypatch.setattr(helper, "verify_promotion", changed_after_gate)
    release.uploads.clear()
    with pytest.raises(ValueError, match="changed during finalization"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


def test_promoted_candidate_never_falls_back_to_replacement_creation(
    helper, release, package_build, monkeypatch, tmp_path
):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "release-promotion.json").write_text('{"release_id":77}')
    release.release = None
    command = helper.command

    def promote_command(*args):
        if args == ("git", "show", f"{SHA}:release-promotion.json"):
            return b'{"release_id":77,"artifacts":{}}'
        if args[0] == "python3" and Path(args[1]).name == "release_candidate.py":
            return b"synthetic interrupted promotion"
        return command(*args)

    monkeypatch.setattr(helper, "command", promote_command)
    with pytest.raises(ValueError, match="refusing replacement creation"):
        helper.publish_package(package_build.directory, TAG, SHA)
    assert package_build.creates == []


def test_package_retry_preserves_verified_combined_manifest(
    helper, release, package_build, monkeypatch
):
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    before = dict(release.payloads)
    release.uploads.clear()
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")

    helper.publish_package(package_build.directory, TAG, SHA)

    assert package_build.creates == []
    assert release.uploads == []
    assert release.payloads == before
    assert release.payloads["checksums.txt"] == manifest(
        {name: data for name, data in before.items() if name != "checksums.txt"}
    )


def test_package_retry_rejects_foreign_combined_manifest(
    helper, release, package_build
):
    release.payloads["checksums.txt"] = b"unverified foreign manifest\n"

    with pytest.raises(ValueError, match="checksum manifest is not verified"):
        helper.publish_package(package_build.directory, TAG, SHA)

    assert release.uploads == []
    assert package_build.creates == []


def test_publish_package_failed_attempt_repairs_only_provenance(
    helper, release, package_build, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    release.runs[11]["conclusion"] = "failure"
    before = dict(release.payloads)
    helper.publish_package(package_build.directory, TAG, SHA)
    assert package_build.creates == []
    assert [name for name, _, _ in release.uploads] == ["package-provenance.json"]
    assert "--clobber" in release.uploads[0][2]
    assert json.loads(release.payloads["package-provenance.json"]) == {
        **provenance(PACKAGES, 11),
        "run_attempt": "2",
    }
    assert all(
        release.payloads[name] == payload
        for name, payload in before.items()
        if name != "package-provenance.json"
    )


def test_publish_package_partial_upload_retry_adds_only_missing_bytes(
    helper, release, package_build, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    release.runs[11]["conclusion"] = "failure"
    missing = sorted(PACKAGES)[0]
    del release.payloads[missing]
    helper.publish_package(package_build.directory, TAG, SHA)
    assert {name for name, _, _ in release.uploads} == {
        missing,
        "package-provenance.json",
    }
    assert release.payloads[missing] == PACKAGES[missing]
    assert package_build.creates == []


@pytest.mark.parametrize(
    "problem", ["missing", "extra", "checksum", "remote-binary", "rebuilt-binary"]
)
def test_publish_package_rejects_invalid_or_changed_assets(
    helper, release, package_build, problem
):
    name = sorted(PACKAGES)[0]
    if problem == "missing":
        (package_build.directory / name).unlink()
    elif problem == "extra":
        (package_build.directory / "foreign.txt").write_bytes(b"foreign")
    elif problem == "checksum":
        (package_build.directory / "checksums.txt").write_bytes(b"wrong checksum")
    elif problem == "remote-binary":
        release.payloads[name] = b"foreign remote package"
    else:
        (package_build.directory / name).write_bytes(b"nonreproducible rebuilt package")
        replacement = {**PACKAGES, name: b"nonreproducible rebuilt package"}
        (package_build.directory / "checksums.txt").write_bytes(manifest(replacement))
    with pytest.raises(ValueError):
        helper.publish_package(package_build.directory, TAG, SHA)
    assert release.uploads == []
    assert package_build.creates == []


def test_publish_package_failure_preserves_create_only_retry(
    helper, release, package_build, monkeypatch
):
    missing = sorted(PACKAGES)[0]
    del release.payloads[missing]

    def command(*args):
        if args[:3] == ("gh", "release", "upload"):
            raise RuntimeError("synthetic package upload failure")
        return release.command(*args)

    monkeypatch.setattr(helper, "command", command)
    with pytest.raises(RuntimeError, match="package upload failure"):
        helper.publish_package(package_build.directory, TAG, SHA)
    assert package_build.creates == []
    assert missing not in release.payloads
    monkeypatch.setattr(helper, "command", release.command)
    helper.publish_package(package_build.directory, TAG, SHA)
    assert release.payloads[missing] == PACKAGES[missing]
    assert [name for name, _, _ in release.uploads] == [missing]


@pytest.mark.parametrize(
    "tag", ["main", "release-1.24", "v1.24.0-rc1", "1.24.0", "v1.24.0/other"]
)
def test_target_requires_exact_stable_tag(helper, tag):
    with pytest.raises(ValueError, match="stable release tag"):
        helper.validate_target(tag, SHA)


@pytest.mark.parametrize("sha", [SHA[:12], "a" * 39, "A" * 40, "z" * 40])
def test_target_requires_full_source_sha(helper, sha):
    with pytest.raises(ValueError, match="commit SHA"):
        helper.validate_target(TAG, sha)


@pytest.mark.parametrize(
    "key,value",
    [
        ("GITHUB_REF", "refs/heads/main"),
        ("GITHUB_SHA", "b" * 40),
        ("GITHUB_EVENT_NAME", "push"),
    ],
)
def test_dispatch_source_must_match_tag_sha_and_event(
    helper, source_env, monkeypatch, key, value
):
    monkeypatch.setattr(helper, "command", lambda *args: SHA.encode())
    monkeypatch.setenv(key, value)
    with pytest.raises(ValueError, match="source do not match"):
        helper.validate_source(TAG, SHA, ATTEMPT)


def test_dispatch_source_checks_checkout_and_attempt(helper, source_env, monkeypatch):
    monkeypatch.setattr(helper, "command", lambda *args: SHA.encode())
    helper.validate_source(TAG, SHA, ATTEMPT)
    with pytest.raises(ValueError, match="attempt ID"):
        helper.validate_source(TAG, SHA, "invalid")
    monkeypatch.setattr(helper, "command", lambda *args: b"b" * 40)
    with pytest.raises(ValueError, match="source do not match"):
        helper.validate_source(TAG, SHA, ATTEMPT)


def test_annotated_tag_is_peeled_and_rejects_wrong_commit(helper, monkeypatch):
    responses = {
        f"git/ref/tags/{TAG}": {"object": {"type": "tag", "sha": "d" * 40}},
        f"git/tags/{'d' * 40}": {"object": {"type": "commit", "sha": SHA}},
    }
    monkeypatch.setattr(helper, "api", lambda path: responses[path])
    helper.resolve_tag(TAG, SHA)
    responses[f"git/tags/{'d' * 40}"]["object"]["sha"] = "b" * 40
    with pytest.raises(ValueError, match="selected source SHA"):
        helper.resolve_tag(TAG, SHA)


def test_tag_peeling_is_bounded(helper, monkeypatch):
    calls = []

    def api(path):
        calls.append(path)
        return {"object": {"type": "tag", "sha": "d" * 40}}

    monkeypatch.setattr(helper, "api", api)
    with pytest.raises(ValueError):
        helper.resolve_tag(TAG, SHA)
    assert len(calls) <= 11


def test_publish_uploads_exact_build_inventory_and_provenance(helper, release):
    for name in list(release.payloads):
        if name in release.bifrost or name == "bifrost-provenance.json":
            del release.payloads[name]
    helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert {name for name, _, _ in release.uploads} == set(release.bifrost) | {
        "bifrost-provenance.json"
    }
    for name, data in release.bifrost.items():
        assert release.payloads[name] == data
    record = json.loads(release.payloads["bifrost-provenance.json"])
    assert record == release.records["bifrost-provenance.json"]
    assert not any("--clobber" in args for _, _, args in release.uploads)
    assert release.payloads["checksums.txt"] == manifest(PACKAGES)


@pytest.mark.parametrize("problem", ["missing", "extra", "checksum", "empty"])
def test_publish_rejects_bad_build_before_upload(helper, release, problem):
    name = sorted(PLUGINS)[0]
    if problem == "missing":
        (release.directory / name).unlink()
    elif problem == "extra":
        (release.directory / "unrelated.so").write_bytes(b"extra")
    elif problem == "checksum":
        (release.directory / f"{name}.sha256").write_bytes(b"wrong checksum")
    else:
        (release.directory / name).write_bytes(b"")
    with pytest.raises(ValueError):
        helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.uploads == []


def test_publish_never_clobbers_different_existing_binary(helper, release):
    release.payloads[sorted(PLUGINS)[-1]] = b"foreign plugin"
    with pytest.raises(ValueError, match="must not be replaced"):
        helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.uploads == []


def test_publish_upload_failure_is_not_reported_as_success(
    helper, release, monkeypatch
):
    for name in release.bifrost:
        del release.payloads[name]

    def command(*args):
        if args[:3] == ("gh", "release", "upload"):
            raise RuntimeError("synthetic upload failure")
        return release.command(*args)

    monkeypatch.setattr(helper, "command", command)
    with pytest.raises(RuntimeError, match="upload failure"):
        helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.payloads["checksums.txt"] == manifest(PACKAGES)


def test_finalize_writes_complete_sorted_manifest_and_reuses_it(helper, release):
    expected = manifest(
        {
            name: data
            for name, data in release.payloads.items()
            if name != "checksums.txt"
        }
    )
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.payloads["checksums.txt"] == expected
    assert [name for name, _, _ in release.uploads] == ["checksums.txt"]
    assert "--clobber" in release.uploads[0][2]
    assert b"  checksums.txt\n" not in expected
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert len(release.uploads) == 1


@pytest.mark.parametrize("name", ["foreign-plugin.so", "rc-provenance.json"])
def test_finalize_rejects_unexpected_assets_before_upload(helper, release, name):
    release.payloads[name] = b"foreign asset"
    before = dict(release.payloads)
    with pytest.raises(ValueError, match="Unexpected release assets"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []
    assert release.payloads == before


@pytest.mark.parametrize(
    "name",
    sorted(PACKAGES)
    + sorted(PLUGINS)
    + [f"{name}.sha256" for name in sorted(PLUGINS)]
    + ["package-provenance.json", "bifrost-provenance.json"],
)
def test_finalize_missing_required_asset_fails_closed(helper, release, name):
    del release.payloads[name]
    with pytest.raises(ValueError):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize(
    "field,value", [("size", 1), ("digest", "sha256:" + "0" * 64), ("state", "new")]
)
def test_finalize_rejects_bad_asset_metadata(helper, release, field, value):
    release.asset_changes[sorted(PLUGINS)[0]] = {field: value}
    with pytest.raises(ValueError):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize("name", [sorted(PLUGINS)[0], sorted(PACKAGES)[0]])
def test_finalize_rejects_corruption_even_with_matching_github_digest(
    helper, release, name
):
    release.payloads[name] = b"corrupt but transport digest is valid"
    with pytest.raises(ValueError, match="hashes or inventory"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize("name", ["package-provenance.json", "bifrost-provenance.json"])
@pytest.mark.parametrize(
    "field,value",
    [
        ("tag", "v1.23.0"),
        ("source_sha", "b" * 40),
        ("repository", "other/repo"),
        ("artifacts", {}),
        ("run_id", "0"),
        ("run_attempt", "invalid"),
    ],
)
def test_finalize_rejects_wrong_provenance(helper, release, name, field, value):
    release.records[name][field] = value
    release.refresh(name)
    with pytest.raises(ValueError):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize("name", ["package-provenance.json", "bifrost-provenance.json"])
def test_finalize_rejects_malformed_provenance(helper, release, name):
    release.payloads[name] = b"not json"
    with pytest.raises(ValueError):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize("run_id", [11, 22])
@pytest.mark.parametrize(
    "field,value",
    [
        ("head_sha", "b" * 40),
        ("head_branch", "main"),
        ("path", ".github/workflows/other.yml"),
        ("repository", {"full_name": "other/repo"}),
        ("status", "in_progress"),
        ("conclusion", "failure"),
        ("run_attempt", 2),
    ],
)
def test_finalize_requires_exact_successful_run_attempt(
    helper, release, run_id, field, value
):
    release.runs[run_id][field] = value
    with pytest.raises(ValueError):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


@pytest.mark.parametrize(
    "field,value",
    [
        ("attempt_id", "e" * 32),
        ("compatibility", {}),
        ("asset_metadata", {}),
    ],
)
def test_finalize_requires_correlated_bifrost_metadata(helper, release, field, value):
    release.records["bifrost-provenance.json"][field] = value
    release.refresh("bifrost-provenance.json")
    with pytest.raises(ValueError, match="correlation or compatibility"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


def test_finalize_refuses_foreign_checksum_manifest(helper, release):
    release.payloads["checksums.txt"] = b"foreign or partial manifest\n"
    with pytest.raises(ValueError, match="checksum manifest"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


def test_finalize_independently_verifies_plugin_checksum_sidecar(helper, release):
    name = f"{sorted(PLUGINS)[0]}.sha256"
    release.payloads[name] = b"wrong but attested checksum sidecar\n"
    release.records["bifrost-provenance.json"]["artifacts"][name] = hashlib.sha256(
        release.payloads[name]
    ).hexdigest()
    release.refresh("bifrost-provenance.json")
    with pytest.raises(ValueError, match="Bifrost checksum mismatch"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.uploads == []


def test_finalize_rechecks_assets_after_manifest_upload(helper, release, monkeypatch):
    def command(*args):
        result = release.command(*args)
        if args[:3] == ("gh", "release", "upload"):
            release.payloads[sorted(PLUGINS)[0]] = b"concurrently replaced plugin"
        return result

    monkeypatch.setattr(helper, "command", command)
    with pytest.raises(ValueError, match="Final release asset changed"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)


@pytest.fixture
def orchestration(helper, release, tmp_path, monkeypatch):
    state_path = tmp_path / "state.json"
    state = SimpleNamespace(
        path=state_path,
        package_runs=[release.runs[11]],
        bifrost_runs=[release.runs[22]],
        dispatches=[],
        finalized=[],
        now=0,
        sleeps=[],
        dispatch_error=None,
        finalize=helper.finalize,
    )

    def sleep(seconds):
        state.sleeps.append(seconds)
        state.now += seconds

    def api(path, *, raw=False):
        if path.startswith("actions/workflows/publish.yml/runs?"):
            assert f"branch={TAG}" in path and f"head_sha={SHA}" in path
            return {"workflow_runs": state.package_runs}
        return release.api(path, raw=raw)

    def command(*args):
        if args[:3] == ("gh", "workflow", "run"):
            state.dispatches.append(args)
            saved = json.loads(state_path.read_text())
            assert saved["dispatch_started"] is True
            if state.dispatch_error:
                raise state.dispatch_error
            return b""
        if args[:4] == ("gh", "api", "--paginate", "--slurp"):
            assert f"branch={TAG}" in args[-1] and f"head_sha={SHA}" in args[-1]
            return json.dumps([{"workflow_runs": state.bifrost_runs}]).encode()
        return release.command(*args)

    monkeypatch.setattr(helper, "api", api)
    monkeypatch.setattr(helper, "command", command)
    monkeypatch.setattr(
        helper, "time", SimpleNamespace(monotonic=lambda: state.now, sleep=sleep)
    )
    monkeypatch.setattr(helper.uuid, "uuid4", lambda: SimpleNamespace(hex=ATTEMPT))

    def finalize(*args):
        state.finalized.append(args)

    monkeypatch.setattr(helper, "finalize", finalize)
    return state


def test_orchestrate_dispatches_exact_tag_sha_and_reuses_success(
    helper, orchestration, release
):
    # Newer unrelated runs must never win over the exact tag/event/attempt.
    orchestration.package_runs.insert(
        0, run_record("publish.yml", 99, head_branch="main")
    )
    orchestration.bifrost_runs.insert(
        0, run_record(helper.WORKFLOW, 98, display_title="Bifrost Middleware [other]")
    )
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    (dispatch,) = orchestration.dispatches
    assert dispatch == (
        "gh",
        "workflow",
        "run",
        helper.WORKFLOW,
        "--repo",
        REPOSITORY,
        "--ref",
        TAG,
        "-f",
        f"source_sha={SHA}",
        "-f",
        f"release_attempt_id={ATTEMPT}",
    )
    assert orchestration.finalized == [(TAG, SHA, 22, ATTEMPT)]
    saved = json.loads(orchestration.path.read_text())
    assert saved["package_run_id"] == 11
    assert saved["run_id"] == 22 and saved["verified"] is True
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert len(orchestration.dispatches) == 1
    assert len(orchestration.finalized) == 2  # Reverify, do not trust cached success.


@pytest.mark.parametrize(
    "workflow,run_id", [("publish.yml", 11), ("bifrost-middleware.yml", 22)]
)
@pytest.mark.parametrize("conclusion", ["failure", "cancelled", "timed_out"])
def test_failed_build_or_upload_run_preserves_recovery_state(
    helper, orchestration, release, workflow, run_id, conclusion
):
    release.runs[run_id]["conclusion"] = conclusion
    with pytest.raises(ValueError, match=conclusion):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert orchestration.finalized == []
    saved = json.loads(orchestration.path.read_text())
    assert not saved.get("verified")
    assert len(orchestration.dispatches) == (0 if workflow == "publish.yml" else 1)


@pytest.mark.parametrize(
    "stage", ["package-discovery", "package-wait", "dispatch-discovery", "bifrost-wait"]
)
def test_orchestration_timeout_is_bounded_and_never_finalizes(
    helper, orchestration, release, stage
):
    if stage == "package-discovery":
        orchestration.package_runs = []
    elif stage == "package-wait":
        release.runs[11]["status"] = "in_progress"
    elif stage == "dispatch-discovery":
        orchestration.bifrost_runs = []
    else:
        release.runs[22]["status"] = "in_progress"
    with pytest.raises(TimeoutError):
        helper.orchestrate(TAG, SHA, orchestration.path, 20)
    assert orchestration.now == 20
    assert len(orchestration.sleeps) == 2
    assert orchestration.finalized == []
    assert not json.loads(orchestration.path.read_text()).get("verified")


def test_lost_dispatch_response_is_recovered_without_redispatch(helper, orchestration):
    orchestration.dispatch_error = RuntimeError("dispatch response lost")
    with pytest.raises(RuntimeError, match="response lost"):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    saved = json.loads(orchestration.path.read_text())
    assert saved["dispatch_started"] is True and "run_id" not in saved
    orchestration.dispatch_error = None
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert len(orchestration.dispatches) == 1
    assert orchestration.finalized == [(TAG, SHA, 22, ATTEMPT)]


def test_unresolved_dispatch_retry_never_blindly_redispatches(helper, orchestration):
    orchestration.bifrost_runs = []
    for _ in range(2):
        with pytest.raises(TimeoutError, match="dispatch"):
            helper.orchestrate(TAG, SHA, orchestration.path, 20)
    assert len(orchestration.dispatches) == 1
    assert json.loads(orchestration.path.read_text())["dispatch_started"] is True


@pytest.mark.parametrize("stage", ["package", "bifrost"])
def test_ambiguous_matching_runs_are_rejected(helper, orchestration, release, stage):
    if stage == "package":
        orchestration.package_runs.append(run_record("publish.yml", 33))
    else:
        orchestration.bifrost_runs.append(run_record(helper.WORKFLOW, 33))
    with pytest.raises(ValueError, match="Ambiguous"):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert orchestration.finalized == []


@pytest.mark.parametrize(
    "field,value",
    [("tag", "v1.23.0"), ("source_sha", "b" * 40), ("attempt_id", "invalid")],
)
def test_saved_state_for_other_source_cannot_dispatch(
    helper, orchestration, field, value
):
    state = {
        "tag": TAG,
        "source_sha": SHA,
        "attempt_id": ATTEMPT,
        "dispatch_started": False,
    }
    state[field] = value
    orchestration.path.write_text(json.dumps(state))
    before = orchestration.path.read_bytes()
    with pytest.raises(ValueError, match="Saved Bifrost release attempt"):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert orchestration.dispatches == []
    assert orchestration.path.read_bytes() == before


def test_asset_verification_failure_reuses_successful_run_on_retry(
    helper, orchestration, monkeypatch
):
    def fail(*args):
        raise ValueError("synthetic missing asset")

    monkeypatch.setattr(helper, "finalize", fail)
    with pytest.raises(ValueError, match="missing asset"):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert json.loads(orchestration.path.read_text())["run_id"] == 22
    monkeypatch.setattr(
        helper, "finalize", lambda *args: orchestration.finalized.append(args)
    )
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert len(orchestration.dispatches) == 1
    assert orchestration.finalized == [(TAG, SHA, 22, ATTEMPT)]


def test_dry_run_never_authorizes_or_dispatches(helper, capsys):
    assert helper.main(["release", "--tag", TAG, "--source-sha", SHA]) == 0
    assert "dry-run" in capsys.readouterr().out


def test_publish_same_attempt_reuses_identical_assets(helper, release):
    before = dict(release.payloads)
    helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.uploads == []
    assert release.payloads == before


def test_publish_rerun_preserves_successful_original_attempt(
    helper, release, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    before = dict(release.payloads)
    helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.uploads == []
    assert release.payloads == before
    assert ("actions/runs/22/attempts/1", False) in release.calls


def test_publish_failed_attempt_rerun_replaces_only_provenance(
    helper, release, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    release.runs[22]["conclusion"] = "failure"
    before = dict(release.payloads)
    helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert [name for name, _, _ in release.uploads] == ["bifrost-provenance.json"]
    assert "--clobber" in release.uploads[0][2]
    record = json.loads(release.payloads["bifrost-provenance.json"])
    assert record == {**release.records["bifrost-provenance.json"], "run_attempt": "2"}
    assert all(
        data == release.payloads[name]
        for name, data in before.items()
        if name != "bifrost-provenance.json"
    )


def test_publish_failed_attempt_never_replaces_changed_binary(
    helper, release, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    release.runs[22]["conclusion"] = "failure"
    release.payloads[sorted(PLUGINS)[0]] = b"foreign binary"
    with pytest.raises(ValueError, match="must not be replaced"):
        helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.uploads == []


def test_publish_unfinished_prior_attempt_cannot_be_overwritten(
    helper, release, monkeypatch
):
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "2")
    release.runs[22]["status"] = "in_progress"
    with pytest.raises(ValueError, match="not terminal"):
        helper.publish(release.directory, TAG, SHA, ATTEMPT)
    assert release.uploads == []


def test_finalize_manifest_upload_failure_propagates(helper, release, monkeypatch):
    def command(*args):
        if args[:3] == ("gh", "release", "upload"):
            assert "--clobber" in args
            del release.payloads["checksums.txt"]
            del release.asset_ids["checksums.txt"]
            raise RuntimeError("synthetic checksum upload failure")
        return release.command(*args)

    monkeypatch.setattr(helper, "command", command)
    with pytest.raises(RuntimeError, match="checksum upload failure"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert "checksums.txt" not in release.payloads


@pytest.fixture
def interrupted_manifest(helper, release, monkeypatch):
    state = SimpleNamespace(fail_once=True, uploads=[])

    def command(*args):
        if args[:3] == ("gh", "release", "upload"):
            assert Path(args[4]).name == "checksums.txt"
            # Successful source/run provenance must be checked before every try.
            assert ("actions/runs/11/attempts/1", False) in release.calls
            assert ("actions/runs/22/attempts/1", False) in release.calls
            state.uploads.append(args)
            if state.fail_once:
                assert "--clobber" in args
                del release.payloads["checksums.txt"]
                del release.asset_ids["checksums.txt"]
                state.fail_once = False
                raise RuntimeError("synthetic delete-then-upload failure")
        return release.command(*args)

    monkeypatch.setattr(helper, "command", command)
    with pytest.raises(RuntimeError, match="delete-then-upload failure"):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert "checksums.txt" not in release.payloads
    assert release.uploads == []
    return state


def test_finalize_recovers_deleted_manifest_from_reverified_publication(
    helper, release, interrupted_manifest
):
    expected = manifest(release.payloads)
    before = dict(release.payloads)
    before_ids = dict(release.asset_ids)
    release.calls.clear()
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.payloads["checksums.txt"] == expected
    assert [name for name, _, _ in release.uploads] == ["checksums.txt"]
    assert "--clobber" not in release.uploads[0][2]
    assert all(release.payloads[name] == data for name, data in before.items())
    assert all(
        release.asset_ids[name] == asset_id for name, asset_id in before_ids.items()
    )


@pytest.mark.parametrize(
    "change",
    [
        "missing-plugin",
        "missing-package",
        "corrupt-plugin",
        "corrupt-package",
        "bifrost-source",
        "package-source",
        "bifrost-run",
        "package-run",
        "sidecar",
    ],
)
def test_finalize_recovery_refuses_unverifiable_publication(
    helper, release, interrupted_manifest, change
):
    name = sorted(PLUGINS)[0]
    if change == "missing-plugin":
        del release.payloads[name]
    elif change == "missing-package":
        del release.payloads[sorted(PACKAGES)[0]]
    elif change == "corrupt-plugin":
        release.payloads[name] = b"unattested changed plugin"
    elif change == "corrupt-package":
        release.payloads[sorted(PACKAGES)[0]] = b"unattested changed package"
    elif change.endswith("-source"):
        provenance_name = (
            "bifrost-provenance.json"
            if change == "bifrost-source"
            else "package-provenance.json"
        )
        release.records[provenance_name]["source_sha"] = "b" * 40
        release.refresh(provenance_name)
    elif change.endswith("-run"):
        release.runs[22 if change == "bifrost-run" else 11]["conclusion"] = "failure"
    else:
        sidecar = f"{name}.sha256"
        release.payloads[sidecar] = b"wrong but attested checksum sidecar\n"
        release.records["bifrost-provenance.json"]["artifacts"][sidecar] = (
            hashlib.sha256(release.payloads[sidecar]).hexdigest()
        )
        release.refresh("bifrost-provenance.json")
    with pytest.raises(ValueError):
        helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert "checksums.txt" not in release.payloads
    assert release.uploads == []
    assert len(interrupted_manifest.uploads) == 1


def test_finalize_missing_manifest_is_reconstructed_create_only(helper, release):
    del release.payloads["checksums.txt"]
    expected = manifest(release.payloads)
    helper.finalize(TAG, SHA, 22, ATTEMPT)
    assert release.payloads["checksums.txt"] == expected
    assert [name for name, _, _ in release.uploads] == ["checksums.txt"]
    assert "--clobber" not in release.uploads[0][2]


@pytest.mark.parametrize("stage", ["package", "bifrost"])
def test_late_duplicate_run_is_rejected_even_after_saved_success(
    helper, orchestration, stage
):
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    if stage == "package":
        orchestration.package_runs.append(run_record("publish.yml", 33))
    else:
        orchestration.bifrost_runs.append(run_record(helper.WORKFLOW, 33))
    with pytest.raises(ValueError, match="Ambiguous"):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert len(orchestration.dispatches) == 1
    assert len(orchestration.finalized) == 1


@pytest.mark.parametrize("stage", ["package", "bifrost"])
def test_changed_correlated_run_cannot_replace_saved_run(helper, orchestration, stage):
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    if stage == "package":
        orchestration.package_runs = [run_record("publish.yml", 33)]
    else:
        orchestration.bifrost_runs = [run_record(helper.WORKFLOW, 33)]
    with pytest.raises(ValueError, match="run ID disagrees"):
        helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert len(orchestration.dispatches) == 1
    assert len(orchestration.finalized) == 1


@pytest.mark.parametrize("run_id", [11, 22])
def test_wait_run_rejects_returned_identity_mismatch(helper, release, run_id):
    release.runs[run_id]["id"] = 99
    workflow = "publish.yml" if run_id == 11 else helper.WORKFLOW
    with pytest.raises(ValueError, match="unexpected run ID"):
        helper.wait_run(run_id, workflow, TAG, SHA, float("inf"))


@pytest.mark.parametrize(
    "field,value",
    [
        ("head_sha", "b" * 40),
        ("head_branch", "main"),
        ("event", "push"),
        ("display_title", "Bifrost Middleware [other]"),
    ],
)
def test_discovery_rejects_noncorrelated_dispatch(helper, orchestration, field, value):
    orchestration.bifrost_runs = [run_record(helper.WORKFLOW, 33, **{field: value})]
    with pytest.raises(TimeoutError, match="dispatch"):
        helper.orchestrate(TAG, SHA, orchestration.path, 20)
    assert orchestration.finalized == []
    assert "run_id" not in json.loads(orchestration.path.read_text())


def test_orchestration_finalizes_real_in_memory_inventory(
    helper, orchestration, release, monkeypatch
):
    monkeypatch.setattr(helper, "finalize", orchestration.finalize)
    helper.orchestrate(TAG, SHA, orchestration.path, 60)
    assert json.loads(orchestration.path.read_text())["verified"] is True
    assert release.payloads["checksums.txt"] == manifest(
        {
            name: data
            for name, data in release.payloads.items()
            if name != "checksums.txt"
        }
    )
    assert len(orchestration.dispatches) == 1


def test_command_runner_has_bounded_subprocess_timeout(helper, monkeypatch):
    # Reload the runner, since the fixture intentionally disarms all external IO.
    spec = importlib.util.spec_from_file_location(
        "_release_bifrost_runner_subject", helper.__file__
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    calls = []

    def run(args, **kwargs):
        calls.append((args, kwargs))
        return subprocess.CompletedProcess(args, 1, stdout=b"", stderr=b"upload failed")

    monkeypatch.setattr(module.subprocess, "run", run)
    with pytest.raises(RuntimeError, match="Command failed"):
        module.command("gh", "release", "upload", TAG)
    assert calls[0][1]["timeout"] == 120
    assert calls[0][1]["capture_output"] is True
