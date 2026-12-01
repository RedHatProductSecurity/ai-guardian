#!/usr/bin/env python3
"""Select a verified nightly RC and promote its existing release in place."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

nightly_rc = (
    importlib.import_module(".nightly_rc", __package__)
    if __package__
    else importlib.import_module("nightly_rc")
)
rust_version = (
    importlib.import_module(".sync_rust_middleware_version", __package__)
    if __package__
    else importlib.import_module("sync_rust_middleware_version")
)

REPOSITORY = "RedHatProductSecurity/ai-guardian"
RECORD = "release-promotion.json"
SHA = r"[0-9a-f]{40}"
VERSION = r"\d+\.\d+\.\d+"
RC = re.compile(
    rf"rc-({VERSION}(?:-dev|\.dev\d+)?)-nightly-([0-9a-f]{{12}})-(\d{{4}}-\d{{2}}-\d{{2}})"
)
METADATA = {
    "pyproject.toml",
    "src/ai_guardian/__init__.py",
    "rust/openshell-middleware/Cargo.toml",
    "rust/openshell-middleware/Cargo.lock",
    "CHANGELOG.md",
    "README.md",
    "container/Dockerfile",
    "container/Dockerfile.openshell",
    "container/README.md",
    "docs/notebooklm-export.md",
    RECORD,
}


def command(*args: str) -> bytes:
    result = subprocess.run(args, capture_output=True, check=False, timeout=120)
    if result.returncode:
        raise RuntimeError(f"Command failed: {' '.join(args[:3])}")
    return result.stdout


def api(
    path: str, *, raw: bool = False, missing_ok: bool = False, patch: dict | None = None
) -> Any:
    args = ["gh", "api", f"repos/{REPOSITORY}/{path}"]
    if raw:
        args += ["--header", "Accept: application/octet-stream"]
    if patch is not None:
        args += ["--method", "PATCH", "--input", "-"]
    result = subprocess.run(
        args,
        input=None if patch is None else json.dumps(patch).encode(),
        capture_output=True,
        check=False,
        timeout=120,
    )
    if result.returncode:
        if missing_ok and b"(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError("GitHub candidate API failed; refusing publication")
    return result.stdout if raw else json.loads(result.stdout)


def resolve_tag(tag: str, sha: str) -> None:
    target = api(f"git/ref/tags/{tag}")["object"]
    for _ in range(10):
        if target.get("type") == "commit":
            break
        if target.get("type") != "tag" or not re.fullmatch(
            SHA, str(target.get("sha", ""))
        ):
            raise ValueError("Release tag cannot be resolved")
        target = api(f"git/tags/{target['sha']}")["object"]
    if target.get("type") != "commit" or target.get("sha") != sha:
        raise ValueError("Remote tag does not match the full selected source SHA")


def assets(release_id: int) -> dict:
    entries = []
    for page in range(1, 101):
        batch = api(f"releases/{release_id}/assets?per_page=100&page={page}")
        if not isinstance(batch, list):
            raise ValueError("Invalid release asset response")
        entries.extend(batch)
        if len(batch) < 100:
            break
    else:
        raise ValueError("Release asset pagination exceeded its bound")
    found = {}
    for item in entries:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("name"), str)
            or not re.fullmatch(r"[\w.+-]+", item["name"])
            or item["name"] in found
            or type(item.get("id")) is not int
            or item["id"] <= 0
            or type(item.get("size")) is not int
            or item["size"] <= 0
            or item.get("state") != "uploaded"
        ):
            raise ValueError("Duplicate, invalid, or incomplete release assets")
        found[item["name"]] = item
    return found


def download(asset: dict) -> bytes:
    payload = api(f"releases/assets/{asset['id']}", raw=True)
    digest = hashlib.sha256(payload).hexdigest()
    if len(payload) != asset["size"] or (
        asset.get("digest") and asset["digest"] != f"sha256:{digest}"
    ):
        raise ValueError("Original candidate asset size or digest changed")
    return payload


def validate_record(record: Any) -> dict:
    if not isinstance(record, dict) or set(record) != {
        "rc_tag",
        "source_sha",
        "release_id",
        "version",
        "provenance",
        "artifacts",
    }:
        raise ValueError("Invalid promotion record fields")
    if (
        type(record["release_id"]) is not int
        or record["release_id"] <= 0
        or not isinstance(record["version"], str)
        or not re.fullmatch(VERSION, record["version"])
        or not isinstance(record["source_sha"], str)
        or not re.fullmatch(SHA, record["source_sha"])
        or not isinstance(record["rc_tag"], str)
        or not isinstance(record["provenance"], dict)
        or not isinstance(record["artifacts"], dict)
    ):
        raise ValueError("Invalid promotion record types or identity")
    match = RC.fullmatch(record["rc_tag"])
    if not match:
        raise ValueError("Expected a named dated nightly candidate")
    base, _, build_date = match.groups()
    if (
        nightly_rc.candidate_tag(base, record["source_sha"], build_date)
        != record["rc_tag"]
        or re.sub(r"(?:-dev|\.dev\d+)$", "", base) != record["version"]
    ):
        raise ValueError("Candidate version or short SHA does not match")
    hashes = record["artifacts"]
    wheels = [
        name
        for name in hashes
        if isinstance(name, str) and re.fullmatch(r"ai_guardian-[-\w.+]+\.whl", name)
    ]
    if (
        len(wheels) != 1
        or set(hashes) != {wheels[0], "rc-provenance.json"}
        or any(
            not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{64}", value)
            for value in hashes.values()
        )
    ):
        raise ValueError("Invalid original asset hash inventory")
    return record


def verify_original(record: dict, release: dict, found: dict, stable: bool) -> None:
    """Apply nightly_rc's immutable-candidate contract, also after retagging."""
    validate_record(record)
    if (
        type(release.get("id")) is not int
        or release["id"] != record["release_id"]
        or release.get("draft") is not False
        or release.get("prerelease") is not (not stable)
        or release.get("tag_name")
        != (f"v{record['version']}" if stable else record["rc_tag"])
    ):
        raise ValueError("Recorded release ID or candidate/stable identity changed")
    expected = record["artifacts"]
    if not set(expected).issubset(found) or (
        not stable and set(found) != set(expected)
    ):
        raise ValueError("Original candidate assets are missing or unexpected")
    payloads = {name: download(found[name]) for name in expected}
    if {
        name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()
    } != expected:
        raise ValueError("Original candidate asset hashes changed")
    provenance = json.loads(payloads["rc-provenance.json"])
    if not isinstance(provenance, dict) or provenance != record["provenance"]:
        raise ValueError("Original provenance changed")
    match = RC.fullmatch(record["rc_tag"])
    assert match is not None
    base, _, build_date = match.groups()
    identity = {
        "repository": REPOSITORY,
        "version": base,
        "rc_tag": record["rc_tag"],
        "source_sha": record["source_sha"],
        "build_date": build_date,
        "artifacts": {
            name: digest
            for name, digest in expected.items()
            if name != "rc-provenance.json"
        },
    }
    if any(provenance.get(key) != value for key, value in identity.items()):
        raise ValueError("Original provenance does not match selected candidate")
    run_id = provenance.get("release_readiness_run_id")
    attempt = provenance.get("release_readiness_run_attempt")
    if (
        not isinstance(run_id, str)
        or not re.fullmatch(r"[1-9]\d*", run_id)
        or not isinstance(attempt, str)
        or not re.fullmatch(r"[1-9]\d*", attempt)
        or provenance.get("release_readiness_run_ids") != [run_id]
        or provenance.get("release_readiness_url")
        != f"https://github.com/{REPOSITORY}/actions/runs/{run_id}"
    ):
        raise ValueError("Candidate readiness provenance is incomplete")
    run = api(f"actions/runs/{run_id}/attempts/{attempt}")
    if (
        run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or str(run.get("id")) != run_id
        or str(run.get("run_attempt")) != attempt
        or run.get("path", "").split("@", 1)[0]
        != ".github/workflows/nightly-release-candidate.yml"
        or run.get("repository", {}).get("full_name") != REPOSITORY
    ):
        raise ValueError("Candidate readiness run attempt is not a verified success")
    resolve_tag(record["rc_tag"], record["source_sha"])


def inspect(rc: str, version: str) -> dict:
    if not isinstance(rc, str) or not RC.fullmatch(rc):
        raise ValueError("Expected a named dated nightly candidate")
    if not isinstance(version, str) or not re.fullmatch(VERSION, version):
        raise ValueError("An exact stable version is required")
    match = RC.fullmatch(rc)
    assert match is not None
    base, short, build_date = match.groups()
    nightly_rc.candidate_tag(base, short + "0" * 28, build_date)
    if re.sub(r"(?:-dev|\.dev\d+)$", "", base) != version:
        raise ValueError("Candidate base version does not match stable target")
    # Only an explicit 404 proves absence; authentication/transport failures stop selection.
    stable_ref = api(f"git/ref/tags/v{version}", missing_ok=True)
    stable_release = api(f"releases/tags/v{version}", missing_ok=True)
    if stable_ref is not None or stable_release is not None:
        raise ValueError("Stable tag or release already exists")
    release = api(f"releases/tags/{rc}")
    if not isinstance(release, dict) or type(release.get("id")) is not int:
        raise ValueError("Invalid candidate release")
    found = assets(release["id"])
    if "rc-provenance.json" not in found:
        raise ValueError("Missing original candidate provenance")
    provenance = json.loads(download(found["rc-provenance.json"]))
    if not isinstance(provenance, dict):
        raise ValueError("Invalid original candidate provenance")
    record = {
        "rc_tag": rc,
        "source_sha": provenance.get("source_sha"),
        "release_id": release["id"],
        "version": version,
        "provenance": provenance,
        "artifacts": {
            name: hashlib.sha256(download(item)).hexdigest()
            for name, item in found.items()
        },
    }
    verify_original(record, release, found, False)
    return record


def _file(sha: str, path: str) -> str:
    return command("git", "show", f"{sha}:{path}").decode("utf-8")


def _version_span(text: str, pattern: str) -> tuple[int, int, str]:
    match = re.search(pattern, text, re.MULTILINE)
    if match is None:
        raise ValueError("Missing release package version")
    return match.start(1), match.end(1), match.group(1)


def validate_source(record: dict, sha: str) -> str:
    """Require exactly one metadata-only commit and read only committed evidence."""
    validate_record(record)
    if (
        not re.fullmatch(SHA, sha)
        or command("git", "rev-parse", "HEAD").decode().strip() != sha
    ):
        raise ValueError("Checked-out HEAD must match stable source SHA")
    parents = command("git", "rev-list", "--parents", "-n", "1", sha).decode().split()
    original = record["source_sha"]
    if parents != [sha, original]:
        raise ValueError("Stable release must be exactly one metadata commit after RC")
    committed = command("git", "show", f"{sha}:{RECORD}")
    if Path(RECORD).read_bytes() != committed or json.loads(committed) != record:
        raise ValueError("Promotion record must match committed root record bytes")
    changes = (
        command("git", "diff", "--name-status", "--no-renames", original, sha)
        .decode()
        .splitlines()
    )
    for change in changes:
        status, path = change.split("\t")
        if path not in METADATA or status != ("A" if path == RECORD else "M"):
            raise ValueError("Stable commit contains non-metadata changes")
        mode = command("git", "ls-tree", sha, "--", path).decode().split()[0]
        if mode != "100644":
            raise ValueError("Release metadata must be ordinary non-executable files")
    version = record["version"]
    base = record["provenance"]["version"]
    for path, span in (
        (
            "pyproject.toml",
            lambda text: _version_span(
                text, r'^\[project\]\s*\n(?:(?!^\[)[\s\S])*?^version\s*=\s*"([^"]+)"'
            ),
        ),
        (
            "src/ai_guardian/__init__.py",
            lambda text: _version_span(text, r'^__version__\s*=\s*"([^"]+)"'),
        ),
        ("rust/openshell-middleware/Cargo.toml", rust_version._package_version_span),
        ("rust/openshell-middleware/Cargo.lock", rust_version._lock_version_span),
    ):
        before, after = _file(original, path), _file(sha, path)
        start, end, old = span(before)
        _, _, new = span(after)
        if (
            old != base
            or new != version
            or after != before[:start] + version + before[end:]
        ):
            raise ValueError(
                f"Non-version metadata change or inconsistent version in {path}"
            )
    for path in ("container/Dockerfile", "container/Dockerfile.openshell"):
        if any(line.endswith("\t" + path) for line in changes):
            before, after = _file(original, path), _file(sha, path)
            if (
                re.sub(rf"(AI_GUARDIAN_VERSION=){VERSION}", rf"\g<1>{version}", before)
                != after
            ):
                raise ValueError("Non-version Dockerfile change in stable commit")
    changelog = _file(sha, "CHANGELOG.md")
    section = re.search(
        rf"^## \[{re.escape(version)}\][^\n]*\n(.*?)(?=^## \[|\Z)",
        changelog,
        re.MULTILINE | re.DOTALL,
    )
    if section is None or not section.group(1).strip():
        raise ValueError("Stable changelog section is missing or empty")
    return section.group(0).strip()


def authorize(tag: str, sha: str) -> None:
    if os.environ.get("GITHUB_ACTIONS") == "true":
        if (
            os.environ.get("GITHUB_REPOSITORY") != REPOSITORY
            or os.environ.get("GITHUB_REF") != f"refs/tags/{tag}"
            or os.environ.get("GITHUB_SHA") != sha
            or os.environ.get("GITHUB_ACTOR") != "itdove"
            or os.environ.get("GITHUB_EVENT_NAME") not in {"push", "workflow_dispatch"}
        ):
            raise ValueError("Unauthorized candidate promotion workflow context")
    else:
        user = json.loads(command("gh", "api", "user"))
        origin = command("git", "remote", "get-url", "origin").decode().strip()
        if user.get("login") != "itdove" or origin not in {
            f"https://github.com/{REPOSITORY}",
            f"https://github.com/{REPOSITORY}.git",
            f"git@github.com:{REPOSITORY}.git",
            f"ssh://git@github.com/{REPOSITORY}.git",
        }:
            raise ValueError(
                "Promotion requires itdove and the authorized repository origin"
            )


def validate_prepared(tag: str, sha: str) -> dict:
    """Recheck a committed preparation before any release branch/tag publication."""
    if not re.fullmatch(rf"v{VERSION}", tag) or not re.fullmatch(SHA, sha):
        raise ValueError("An exact stable tag and full source SHA are required")
    record = validate_record(json.loads(command("git", "show", f"HEAD:{RECORD}")))
    if tag != f"v{record['version']}":
        raise ValueError("Stable tag does not match promotion record")
    validate_source(record, sha)
    if inspect(record["rc_tag"], record["version"]) != record:
        raise ValueError(
            "Prepared promotion record no longer matches original candidate"
        )
    return record


def promote(tag: str, sha: str) -> dict:
    if not re.fullmatch(rf"v{VERSION}", tag) or not re.fullmatch(SHA, sha):
        raise ValueError("An exact stable tag and full source SHA are required")
    authorize(tag, sha)
    record = validate_record(json.loads(command("git", "show", f"HEAD:{RECORD}")))
    if tag != f"v{record['version']}":
        raise ValueError("Stable tag does not match promotion record")
    changelog = validate_source(record, sha)
    resolve_tag(tag, sha)
    release = api(f"releases/{record['release_id']}")
    if not isinstance(release, dict):
        raise ValueError("Recorded release is unavailable")
    stable = release.get("tag_name") == tag
    conflict = api(f"releases/tags/{tag}", missing_ok=True)
    if conflict is not None and (
        not isinstance(conflict, dict)
        or type(conflict.get("id")) is not int
        or conflict["id"] != record["release_id"]
        or not stable
    ):
        raise ValueError("Stable release conflicts with recorded candidate ID")
    verify_original(record, release, assets(record["release_id"]), stable)
    if stable:
        if conflict is None or release.get("target_commitish") != sha:
            raise ValueError("Promoted release no longer matches stable source")
        return release
    evidence = "\n".join(
        f"- `{name}`: `{digest}`"
        for name, digest in sorted(record["artifacts"].items())
    )
    body = (
        f"Promoted from `{record['rc_tag']}` at original RC SHA `{record['source_sha']}`.\n\n"
        f"Verified readiness: {record['provenance']['release_readiness_url']} "
        f"(attempt {record['provenance']['release_readiness_run_attempt']}).\n\n"
        f"Original immutable assets (SHA-256):\n{evidence}\n\n{changelog}\n"
    )
    try:
        api(
            f"releases/{record['release_id']}",
            patch={
                "tag_name": tag,
                "name": tag,
                "prerelease": False,
                "target_commitish": sha,
                "body": body,
            },
        )
    except (RuntimeError, OSError, ValueError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(
            f"Promotion PATCH outcome is uncertain for release ID {record['release_id']}; "
            f"retry only: python scripts/release_candidate.py promote --tag {tag} --source-sha {sha}. "
            "The retry verifies that same release ID and original assets; do not create a release."
        ) from error
    # A successful HTTP response alone is not evidence that the intended mutation stuck.
    updated = api(f"releases/{record['release_id']}")
    resolve_tag(tag, sha)
    verify_original(record, updated, assets(record["release_id"]), True)
    if updated.get("target_commitish") != sha:
        raise ValueError("Promoted release no longer matches stable source")
    return updated


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("inspect", "record"):
        child = sub.add_parser(name)
        child.add_argument("--rc", required=True)
        child.add_argument("--version", required=True)
        if name == "record":
            child.add_argument("--output", type=Path, required=True)
    for name in ("promote", "validate"):
        child = sub.add_parser(name)
        child.add_argument("--tag", required=True)
        child.add_argument("--source-sha", required=True)
    args = parser.parse_args(argv)
    if args.command == "promote":
        result = promote(args.tag, args.source_sha)
    elif args.command == "validate":
        result = validate_prepared(args.tag, args.source_sha)
    else:
        result = inspect(args.rc, args.version)
        if args.command == "record":
            args.output.write_text(
                json.dumps(result, indent=2) + "\n", encoding="utf-8"
            )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
