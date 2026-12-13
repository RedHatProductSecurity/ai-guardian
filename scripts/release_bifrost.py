#!/usr/bin/env python3
"""Publish and verify Bifrost assets without replaying package publication."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import uuid
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from ai_guardian.bifrost_compatibility import artifact_bindings, validate_compatibility

REPOSITORY = "RedHatProductSecurity/ai-guardian"
WORKFLOW = "bifrost-middleware.yml"


class GitHubNotFound(RuntimeError):
    """An explicit GitHub API 404, not an authentication or transport failure."""


def command(*args: str) -> bytes:
    result = subprocess.run(args, capture_output=True, check=False, timeout=120)
    if result.returncode:
        if args[:2] == ("gh", "api") and b"(HTTP 404)" in result.stderr:
            raise GitHubNotFound("GitHub API resource not found")
        raise RuntimeError(f"Command failed: {' '.join(args[:3])}")
    return result.stdout


def api(path: str, *, raw: bool = False, missing_ok: bool = False) -> Any:
    args = ["gh", "api", f"repos/{REPOSITORY}/{path}"]
    if raw:
        args += ["--header", "Accept: application/octet-stream"]
    try:
        payload = command(*args)
    except GitHubNotFound:
        if missing_ok:
            return None
        raise
    return payload if raw else json.loads(payload)


def validate_target(tag: str, sha: str) -> None:
    if not re.fullmatch(r"v\d+\.\d+\.\d+", tag):
        raise ValueError("An exact stable release tag is required")
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise ValueError("A full release source commit SHA is required")


def validate_source(tag: str, sha: str, attempt_id: str) -> None:
    validate_target(tag, sha)
    if not re.fullmatch(r"[0-9a-f]{32}", attempt_id):
        raise ValueError("Invalid release attempt ID")
    if (
        os.environ.get("GITHUB_REF") != f"refs/tags/{tag}"
        or os.environ.get("GITHUB_SHA") != sha
        or os.environ.get("GITHUB_EVENT_NAME") != "workflow_dispatch"
        or command("git", "rev-parse", "HEAD").decode().strip() != sha
    ):
        raise ValueError("Dispatched release tag and checked-out source do not match")


def resolve_tag(tag: str, sha: str) -> None:
    target = api(f"git/ref/tags/{tag}")["object"]
    for _ in range(10):
        if target.get("type") == "commit":
            break
        if target.get("type") != "tag":
            raise ValueError("Release tag cannot be resolved")
        target = api(f"git/tags/{target['sha']}")["object"]
    if target.get("type") != "commit" or target.get("sha") != sha:
        raise ValueError("Remote release tag does not match the selected source SHA")


def compatibility(sha: str) -> dict:
    metadata = json.loads(
        command("git", "show", f"{sha}:go/bifrost-middleware/compatibility.json")
    )
    return validate_compatibility(metadata)


def plugin_names(metadata: dict) -> set[str]:
    metadata = validate_compatibility(metadata)
    names = {
        platform["artifact"]
        for variant in metadata["variants"]
        for platform in variant["platforms"]
    }
    return names


def release_assets(tag: str, sha: str) -> tuple[dict, dict]:
    resolve_tag(tag, sha)
    release = api(f"releases/tags/{tag}")
    if (
        release.get("tag_name") != tag
        or release.get("draft") is not False
        or release.get("prerelease") is not False
    ):
        raise ValueError("The intended existing stable GitHub release is required")
    assets = []
    for page in range(1, 101):
        batch = api(f"releases/{release['id']}/assets?per_page=100&page={page}")
        assets.extend(batch)
        if len(batch) < 100:
            break
    else:
        raise ValueError("Release asset pagination exceeded its bound")
    by_name = {item["name"]: item for item in assets}
    if len(by_name) != len(assets) or any(
        name != Path(name).name
        or not re.fullmatch(r"[\w.+-]+", name)
        or item.get("state") != "uploaded"
        for name, item in by_name.items()
    ):
        raise ValueError("Release assets have duplicate, unsafe, or incomplete entries")
    return release, by_name


def download(asset: dict) -> bytes:
    payload = api(f"releases/assets/{asset['id']}", raw=True)
    digest = hashlib.sha256(payload).hexdigest()
    if not payload or len(payload) != asset.get("size"):
        raise ValueError("Release asset size mismatch")
    if asset.get("digest") and asset["digest"] != f"sha256:{digest}":
        raise ValueError("Release asset GitHub digest mismatch")
    return payload


def checksums(payloads: dict[str, bytes]) -> bytes:
    return "".join(
        f"{hashlib.sha256(payload).hexdigest()}  {name}\n"
        for name, payload in sorted(payloads.items())
    ).encode()


def verify_run(run: dict, workflow: str, tag: str, sha: str) -> None:
    if (
        run.get("path", "").split("@", 1)[0] != f".github/workflows/{workflow}"
        or run.get("head_sha") != sha
        or run.get("head_branch") != tag
        or run.get("repository", {}).get("full_name") != REPOSITORY
        or run.get("event")
        != ("push" if workflow == "publish.yml" else "workflow_dispatch")
    ):
        raise ValueError(f"Workflow {workflow} source/ref provenance mismatch")


def wait_run(run_id: int, workflow: str, tag: str, sha: str, deadline: float) -> dict:
    while time.monotonic() < deadline:
        run = api(f"actions/runs/{run_id}")
        verify_run(run, workflow, tag, sha)
        if str(run.get("id")) != str(run_id):
            raise ValueError(f"{workflow} returned an unexpected run ID")
        if run.get("status") == "completed":
            if run.get("conclusion") != "success":
                raise ValueError(
                    f"{workflow} run {run_id} ended with {run.get('conclusion')}; "
                    f"inspect https://github.com/{REPOSITORY}/actions/runs/{run_id} "
                    "and rerun only its failed jobs, then retry this helper"
                )
            return run
        time.sleep(10)
    raise TimeoutError(f"Timed out waiting for {workflow} run {run_id}")


def verify_provenance(
    record: dict, workflow: str, tag: str, sha: str, payloads: dict[str, bytes]
) -> dict:
    if any(
        record.get(key) != value
        for key, value in {
            "repository": REPOSITORY,
            "tag": tag,
            "source_sha": sha,
        }.items()
    ):
        raise ValueError(f"{workflow} artifact source pairing mismatch")
    if record.get("artifacts") != {
        name: hashlib.sha256(payload).hexdigest() for name, payload in payloads.items()
    }:
        raise ValueError(f"{workflow} artifact hashes or inventory mismatch")
    run_id = str(record.get("run_id", ""))
    attempt = str(record.get("run_attempt", ""))
    if not re.fullmatch(r"[1-9]\d*", run_id) or not re.fullmatch(r"[1-9]\d*", attempt):
        raise ValueError("Invalid publication run provenance")
    if record.get("recovery") is True:
        original = api(f"actions/runs/{run_id}/attempts/{attempt}")
        verify_run(original, workflow, tag, sha)
        if original.get("status") != "completed" or original.get("conclusion") not in {
            "failure",
            "cancelled",
            "timed_out",
        }:
            raise ValueError("Recovery provenance must identify a failed publication run")
        return original
    run = api(f"actions/runs/{run_id}/attempts/{attempt}")
    verify_run(run, workflow, tag, sha)
    if (
        str(run.get("id")) != run_id
        or str(run.get("run_attempt")) != attempt
        or run.get("status") != "completed"
        or run.get("conclusion") != "success"
    ):
        raise ValueError(f"{workflow} recorded run attempt is not successful")
    return run


def write_provenance(directory: Path, tag: str, sha: str) -> dict:
    """Record package/OpenShell build bytes before the single release creator uploads."""
    validate_target(tag, sha)
    artifacts = {
        item.name: hashlib.sha256(item.read_bytes()).hexdigest()
        for item in directory.iterdir()
        if item.is_file()
        and item.name not in {"checksums.txt", "package-provenance.json"}
    }
    record: dict[str, Any] = {
        "repository": REPOSITORY,
        "tag": tag,
        "source_sha": sha,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "artifacts": artifacts,
    }
    (directory / "package-provenance.json").write_text(
        json.dumps(record, indent=2) + "\n"
    )
    return record


def publish(directory: Path, tag: str, sha: str, attempt_id: str) -> None:
    validate_source(tag, sha, attempt_id)
    if os.environ.get("GITHUB_REPOSITORY") != REPOSITORY:
        raise ValueError("Publication is restricted to the release repository")
    metadata = compatibility(sha)
    names = plugin_names(metadata)
    bindings = artifact_bindings(metadata)
    expected = set(bindings)
    if {item.name for item in directory.iterdir()} != expected:
        raise ValueError("Incomplete or unexpected Bifrost build outputs")
    payloads = {name: (directory / name).read_bytes() for name in expected}
    for name in names:
        if not payloads[name] or payloads[f"{name}.sha256"] != checksums(
            {name: payloads[name]}
        ):
            raise ValueError("Bifrost build output checksum mismatch")
    record: dict[str, Any] = {
        "repository": REPOSITORY,
        "tag": tag,
        "source_sha": sha,
        "attempt_id": attempt_id,
        "run_id": os.environ["GITHUB_RUN_ID"],
        "run_attempt": os.environ["GITHUB_RUN_ATTEMPT"],
        "compatibility": metadata,
        "asset_metadata": bindings,
        "artifacts": {
            name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()
        },
    }
    upload_assets(
        directory, tag, sha, payloads, record, "bifrost-provenance.json", WORKFLOW
    )


def upload_assets(
    directory: Path,
    tag: str,
    sha: str,
    payloads: dict[str, bytes],
    record: dict,
    provenance_name: str,
    workflow: str,
) -> None:
    """Upload missing bytes; only a failed attempt's attestation may be repaired."""
    payloads[provenance_name] = (
        json.dumps(record, indent=2, sort_keys=True) + "\n"
    ).encode()
    _, assets = release_assets(tag, sha)
    replace_provenance = False
    if provenance_name in assets:
        previous_bytes = download(assets[provenance_name])
        previous = json.loads(previous_bytes)
        if previous == record:
            payloads[provenance_name] = previous_bytes
        else:
            old_attempt = str(previous.get("run_attempt", ""))
            if (
                not re.fullmatch(r"[1-9]\d*", old_attempt)
                or int(old_attempt) >= int(record["run_attempt"])
                or {
                    key: value
                    for key, value in previous.items()
                    if key != "run_attempt"
                }
                != {key: value for key, value in record.items() if key != "run_attempt"}
            ):
                raise ValueError(
                    f"Existing verified asset must not be replaced: {provenance_name}"
                )
            old_run = api(f"actions/runs/{record['run_id']}/attempts/{old_attempt}")
            verify_run(old_run, workflow, tag, sha)
            if (
                str(old_run.get("id")) != record["run_id"]
                or str(old_run.get("run_attempt")) != old_attempt
                or old_run.get("status") != "completed"
                or old_run.get("conclusion")
                not in {
                    "success",
                    "failure",
                    "cancelled",
                    "timed_out",
                    "action_required",
                    "startup_failure",
                    "stale",
                }
            ):
                raise ValueError("Prior publication attempt is not terminal")
            if old_run.get("conclusion") == "success":
                payloads[provenance_name] = previous_bytes
            else:
                # A failed attempt's attestation is not verified. A failed-job
                # rerun may attest the same immutable build bytes, never new ones.
                replace_provenance = True
    # Validate every existing byte before uploading anything. Never clobber binaries.
    for name, payload in payloads.items():
        if (
            name in assets
            and not (name == provenance_name and replace_provenance)
            and download(assets[name]) != payload
        ):
            raise ValueError(f"Existing verified asset must not be replaced: {name}")
    for name, payload in payloads.items():
        if name not in assets or (name == provenance_name and replace_provenance):
            path = directory / name
            if name == provenance_name:
                path.write_bytes(payload)
            flags = (
                ["--clobber"] if replace_provenance and name == provenance_name else []
            )
            command(
                "gh", "release", "upload", tag, str(path), "--repo", REPOSITORY, *flags
            )


def package_names(tag: str, sha: str, assets: dict) -> set[str]:
    version = tag[1:]
    workflow = command("git", "show", f"{sha}:.github/workflows/publish.yml").decode()
    targets = re.findall(r"^\s+- target: ([\w-]+)\s*$", workflow, re.MULTILINE)
    wheels = {
        name
        for name in assets
        if re.fullmatch(rf"ai_guardian-{re.escape(version)}-[\w.-]+\.whl", name)
    }
    if not targets or len(wheels) != 1:
        raise ValueError("Incomplete package wheel or maintained OpenShell matrix")
    return (
        wheels
        | {f"ai_guardian-{version}.tar.gz"}
        | {
            f"ai-guardian-openshell-middleware-{version}-{target}.tar.gz"
            for target in targets
        }
    )


def verify_promotion(tag: str, sha: str) -> dict | None:
    """Reverify the recorded release ID and immutable RC bytes on every retry."""
    if not Path("release-promotion.json").exists():
        return None
    command(
        "python3",
        str(Path(__file__).with_name("release_candidate.py")),
        "promote",
        "--tag",
        tag,
        "--source-sha",
        sha,
    )
    # Read the same immutable source record checked by the promotion gate, not
    # an uncommitted working-tree copy that could expand the allowed inventory.
    return json.loads(command("git", "show", f"{sha}:release-promotion.json"))


def publish_package(directory: Path, tag: str, sha: str) -> None:
    validate_target(tag, sha)
    if (
        os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
        or os.environ.get("GITHUB_REF") != f"refs/tags/{tag}"
        or os.environ.get("GITHUB_SHA") != sha
        or os.environ.get("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}
        or command("git", "rev-parse", "HEAD").decode().strip() != sha
    ):
        raise ValueError("Package publication source/ref mismatch")
    files = {
        item.name: item.read_bytes() for item in directory.iterdir() if item.is_file()
    }
    names = package_names(tag, sha, files)
    if set(files) != names | {"checksums.txt", "package-provenance.json"}:
        raise ValueError("Package/OpenShell publication inventory mismatch")
    payloads = {name: files[name] for name in names}
    record = write_provenance(directory, tag, sha)
    if record["artifacts"] != {
        name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()
    }:
        raise ValueError("Package/OpenShell provenance inventory mismatch")
    if sorted(files["checksums.txt"].splitlines()) != sorted(
        checksums(payloads).splitlines()
    ):
        raise ValueError("Package/OpenShell checksum mismatch")
    resolve_tag(tag, sha)
    promotion = verify_promotion(tag, sha) is not None
    # The original candidate manifest is immutable. Finalization creates a
    # separate stable manifest after both stable builders have published.
    if not promotion:
        payloads["checksums.txt"] = files["checksums.txt"]
    existing = api(f"releases/tags/{tag}", missing_ok=True)
    if existing is None:
        if promotion:
            raise ValueError(
                "Promoted release is missing; refusing replacement creation"
            )
        command(
            "gh",
            "release",
            "create",
            tag,
            "--repo",
            REPOSITORY,
            "--verify-tag",
            "--target",
            sha,
            "--title",
            tag,
            "--notes-file",
            str(directory.parent / "release-notes.md"),
        )
    else:
        _, assets = release_assets(tag, sha)
        if not promotion and "checksums.txt" in assets:
            current = download(assets["checksums.txt"])
            if current != payloads["checksums.txt"]:
                # Package publication initializes the manifest only. Preserve a
                # completed combined manifest rather than truncating its coverage.
                inventory = {
                    name: download(asset)
                    for name, asset in assets.items()
                    if name != "checksums.txt"
                }
                if sorted(current.splitlines()) != sorted(
                    checksums(inventory).splitlines()
                ):
                    raise ValueError(
                        "Existing release checksum manifest is not verified"
                    )
                payloads["checksums.txt"] = current
    upload_assets(
        directory, tag, sha, payloads, record, "package-provenance.json", "publish.yml"
    )


def recover_published_release(
    tag: str, sha: str, directory: Path, publish_run_id: int, bifrost_run_id: int
) -> None:
    """Finalize a package already uploaded by a failed immutable publish run."""
    validate_target(tag, sha)
    release, assets = release_assets(tag, sha)
    if release.get("draft") is not False:
        raise ValueError("GitHub Release must be published before recovery")
    publish_run = api(f"actions/runs/{publish_run_id}/attempts/1")
    verify_run(publish_run, "publish.yml", tag, sha)
    if publish_run.get("status") != "completed" or publish_run.get("conclusion") not in {
        "failure",
        "cancelled",
        "timed_out",
    }:
        raise ValueError("The supplied publish run is not a failed terminal run")
    bifrost_run = api(f"actions/runs/{bifrost_run_id}/attempts/1")
    verify_run(bifrost_run, WORKFLOW, tag, sha)
    if bifrost_run.get("status") != "completed" or bifrost_run.get("conclusion") != "success":
        raise ValueError("The supplied Bifrost run is not successful")
    packages = package_names(tag, sha, assets)
    if not packages <= assets.keys():
        raise ValueError("Release is missing published package assets")
    record = {
        "repository": REPOSITORY,
        "tag": tag,
        "source_sha": sha,
        "run_id": str(publish_run_id),
        "run_attempt": "1",
        "recovery": True,
        "recovery_run_id": str(bifrost_run_id),
        "artifacts": {
            name: hashlib.sha256(download(assets[name])).hexdigest() for name in packages
        },
    }
    path = directory / "package-provenance.json"
    path.write_text(json.dumps(record, indent=2) + "\n")
    command("gh", "release", "upload", tag, str(path), "--repo", REPOSITORY, "--clobber")
    finalize(tag, sha, bifrost_run_id, record["recovery_run_id"])


def finalize(tag: str, sha: str, run_id: int, attempt_id: str) -> None:
    promotion_record = verify_promotion(tag, sha)
    promotion = promotion_record is not None
    manifest_name = f"checksums-{tag}.txt" if promotion else "checksums.txt"
    release, assets = release_assets(tag, sha)
    if (
        promotion_record is not None
        and release.get("id") != promotion_record["release_id"]
    ):
        raise ValueError("Promoted release ID changed during finalization")
    metadata = compatibility(sha)
    plugins = plugin_names(metadata)
    bindings = artifact_bindings(metadata)
    bifrost = plugins | {f"{name}.sha256" for name in plugins}
    packages = package_names(tag, sha, assets)
    required = (
        packages | bifrost | {"package-provenance.json", "bifrost-provenance.json"}
    )
    if promotion_record is not None:
        required |= set(promotion_record["artifacts"])
    if not required <= assets.keys():
        raise ValueError(
            f"Release assets missing: {', '.join(sorted(required - assets.keys()))}"
        )
    unexpected = assets.keys() - (required | {manifest_name})
    if unexpected:
        raise ValueError(f"Unexpected release assets: {', '.join(sorted(unexpected))}")
    payloads = {name: download(asset) for name, asset in assets.items()}
    if promotion_record is not None and any(
        hashlib.sha256(payloads[name]).hexdigest() != digest
        for name, digest in promotion_record["artifacts"].items()
    ):
        raise ValueError("Original candidate assets changed during finalization")
    verify_provenance(
        json.loads(payloads["package-provenance.json"]),
        "publish.yml",
        tag,
        sha,
        {name: payloads[name] for name in packages},
    )
    record = json.loads(payloads["bifrost-provenance.json"])
    run = verify_provenance(
        record, WORKFLOW, tag, sha, {name: payloads[name] for name in bifrost}
    )
    if (
        int(run["id"]) != run_id
        or record.get("attempt_id") != attempt_id
        or record.get("compatibility") != metadata
        or record.get("asset_metadata") != bindings
        or run.get("event") != "workflow_dispatch"
        or run.get("display_title") != f"Bifrost Middleware [{attempt_id}]"
    ):
        raise ValueError("Bifrost run correlation or compatibility provenance mismatch")
    for name in plugins:
        if payloads[f"{name}.sha256"] != checksums({name: payloads[name]}):
            raise ValueError(f"Bifrost checksum mismatch: {name}")
    previous = payloads.pop(manifest_name, None)
    manifest = checksums(payloads)
    # Only a normal release's package-only manifest may be expanded. Promotions
    # create a separate final manifest and never replace any existing inventory.
    initial = checksums({name: payloads[name] for name in packages})
    if previous != manifest:
        if previous is not None and (
            promotion or sorted(previous.splitlines()) != sorted(initial.splitlines())
        ):
            raise ValueError(
                "Existing checksum manifest is neither package-only nor verified final inventory"
            )
        with tempfile.TemporaryDirectory(prefix="ai-guardian-release-") as temporary:
            path = Path(temporary) / manifest_name
            path.write_bytes(manifest)
            command(
                "gh",
                "release",
                "upload",
                tag,
                str(path),
                "--repo",
                REPOSITORY,
                *(["--clobber"] if previous is not None else []),
            )
    final_release, final_assets = release_assets(tag, sha)
    if (
        final_release.get("id") != release.get("id")
        or set(final_assets) != set(assets) | {manifest_name}
        or download(final_assets[manifest_name]) != manifest
    ):
        raise ValueError(
            "Final release inventory/checksum manifest changed during verification"
        )
    for name, payload in payloads.items():
        if download(final_assets[name]) != payload:
            raise ValueError(f"Final release asset changed: {name}")


def authorize(version: str, confirmation: str) -> None:
    if confirmation != version:
        raise ValueError("--confirm-version must match the exact release version")
    identity = json.loads(command("gh", "api", "--hostname", "github.com", "user"))
    origin = (
        command("git", "remote", "get-url", "origin")
        .decode()
        .strip()
        .removesuffix(".git")
    )
    if identity.get("login") != "itdove" or origin not in {
        f"https://github.com/{REPOSITORY}",
        f"git@github.com:{REPOSITORY}",
        f"ssh://git@github.com/{REPOSITORY}",
    }:
        raise ValueError("Release authorization denied")


def save_state(path: Path, state: dict) -> None:
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(state, indent=2) + "\n")
    temporary.replace(path)


def orchestrate(tag: str, sha: str, state_path: Path, timeout: int) -> None:
    validate_target(tag, sha)
    deadline = time.monotonic() + timeout
    resolve_tag(tag, sha)
    state: dict[str, Any] = (
        json.loads(state_path.read_text())
        if state_path.exists()
        else {
            "tag": tag,
            "source_sha": sha,
            "attempt_id": uuid.uuid4().hex,
            "dispatch_started": False,
        }
    )
    if (
        state.get("tag") != tag
        or state.get("source_sha") != sha
        or not re.fullmatch(r"[0-9a-f]{32}", state.get("attempt_id", ""))
    ):
        raise ValueError("Saved Bifrost release attempt does not match this source/tag")
    save_state(state_path, state)
    # The sole package publisher creates the release first; require the exact
    # tag-push run rather than watching the most recent workflow invocation.
    while time.monotonic() < deadline:
        runs = api(
            f"actions/workflows/publish.yml/runs?event=push&branch={tag}&head_sha={sha}&per_page=100"
        )["workflow_runs"]
        candidates = [
            run
            for run in runs
            if run.get("head_sha") == sha
            and run.get("head_branch") == tag
            and run.get("event") == "push"
        ]
        if len(candidates) > 1:
            raise ValueError("Ambiguous package publication runs for release tag")
        if candidates:
            if (
                state.get("package_run_id")
                and state["package_run_id"] != candidates[0]["id"]
            ):
                raise ValueError(
                    "Saved package run ID disagrees with exact-tag publication run"
                )
            state["package_run_id"] = candidates[0]["id"]
            save_state(state_path, state)
            break
        time.sleep(10)
    else:
        raise TimeoutError("Timed out finding publish.yml for the exact release tag")
    wait_run(state["package_run_id"], "publish.yml", tag, sha, deadline)
    release_assets(tag, sha)
    if not state.get("dispatch_started"):
        state["dispatch_started"] = True
        save_state(state_path, state)
        # Persist uncertainty before dispatch: a lost response must never cause
        # another workflow dispatch during recovery.
        command(
            "gh",
            "workflow",
            "run",
            WORKFLOW,
            "--repo",
            REPOSITORY,
            "--ref",
            tag,
            "-f",
            f"source_sha={sha}",
            "-f",
            f"release_attempt_id={state['attempt_id']}",
        )
    while time.monotonic() < deadline:
        pages = json.loads(
            command(
                "gh",
                "api",
                "--paginate",
                "--slurp",
                f"repos/{REPOSITORY}/actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&branch={tag}&head_sha={sha}&per_page=100",
            )
        )
        candidates = [
            run
            for page in pages
            for run in page["workflow_runs"]
            if run.get("display_title") == f"Bifrost Middleware [{state['attempt_id']}]"
            and run.get("head_sha") == sha
            and run.get("head_branch") == tag
            and run.get("event") == "workflow_dispatch"
        ]
        if len(candidates) > 1:
            raise ValueError("Ambiguous correlated Bifrost workflow runs")
        if candidates:
            if state.get("run_id") and state["run_id"] != candidates[0]["id"]:
                raise ValueError(
                    "Saved Bifrost run ID disagrees with correlated workflow run"
                )
            state["run_id"] = candidates[0]["id"]
            save_state(state_path, state)
            break
        time.sleep(10)
    else:
        raise TimeoutError(
            "Bifrost dispatch was not resolved; preserve saved state and do not redispatch blindly"
        )
    run_id = state["run_id"]
    print(
        f"Bifrost workflow: https://github.com/{REPOSITORY}/actions/runs/{run_id}",
        flush=True,
    )
    run = wait_run(run_id, WORKFLOW, tag, sha, deadline)
    if (
        run.get("event") != "workflow_dispatch"
        or run.get("display_title") != f"Bifrost Middleware [{state['attempt_id']}]"
    ):
        raise ValueError("Saved Bifrost run does not match this release attempt")
    finalize(tag, sha, run_id, state["attempt_id"])
    state["verified"] = True
    save_state(state_path, state)
    print(
        f"Verified {tag}: Bifrost plugins, package/OpenShell assets, provenance, and complete release checksum manifest"
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "command",
        choices=(
            "release",
            "recover-published-release",
            "validate-source",
            "publish",
            "package-provenance",
            "publish-package",
        ),
    )
    parser.add_argument("--tag", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--attempt-id", default="")
    parser.add_argument("--directory", type=Path, default=Path("release-assets"))
    parser.add_argument("--state-file", type=Path)
    parser.add_argument("--timeout", type=int, default=7200)
    parser.add_argument("--execute", action="store_true")
    parser.add_argument("--confirm-version", default="")
    parser.add_argument("--publish-run-id", type=int)
    parser.add_argument("--bifrost-run-id", type=int)
    args = parser.parse_args(argv)
    try:
        validate_target(args.tag, args.source_sha)
        if args.command == "validate-source":
            validate_source(args.tag, args.source_sha, args.attempt_id)
        elif args.command == "publish":
            publish(args.directory, args.tag, args.source_sha, args.attempt_id)
        elif args.command == "package-provenance":
            write_provenance(args.directory, args.tag, args.source_sha)
        elif args.command == "publish-package":
            publish_package(args.directory, args.tag, args.source_sha)
        elif args.command == "recover-published-release":
            if not args.publish_run_id or not args.bifrost_run_id:
                raise ValueError("Recovery requires --publish-run-id and --bifrost-run-id")
            recover_published_release(
                args.tag,
                args.source_sha,
                args.directory,
                args.publish_run_id,
                args.bifrost_run_id,
            )
        elif not args.execute:
            print(
                f"[dry-run] Dispatch {WORKFLOW} --ref {args.tag} with exact release SHA; correlate and await its run; verify existing release assets and finalize the complete release checksum manifest (no publication dispatched)"
            )
        else:
            authorize(args.tag[1:], args.confirm_version)
            if args.timeout <= 0:
                raise ValueError("Timeout must be positive")
            state_path = args.state_file or Path(
                command(
                    "git",
                    "rev-parse",
                    "--git-path",
                    f"ai-guardian-bifrost-{args.tag}.json",
                )
                .decode()
                .strip()
            )
            # release.sh is POSIX-only. An advisory file lock also serializes
            # targeted recovery without leaving a stale lock after interruption.
            import fcntl  # pylint: disable=import-outside-toplevel

            with state_path.with_suffix(".lock").open("w") as lock:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                orchestrate(args.tag, args.source_sha, state_path, args.timeout)
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as error:
        print(f"Release incomplete ({WORKFLOW}): {error}")
        if args.command == "release":
            print(
                f"Retry only: python3 scripts/release_bifrost.py release --tag {args.tag} --source-sha {args.source_sha} --execute --confirm-version {args.tag[1:]}"
                + (f" --state-file {args.state_file}" if args.state_file else "")
            )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
