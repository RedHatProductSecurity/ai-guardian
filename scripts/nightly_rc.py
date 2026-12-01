#!/usr/bin/env python3
"""Verify an existing nightly candidate before reusing its immutable assets."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from datetime import date
from pathlib import Path
from typing import Any


def candidate_tag(version: str, source_sha: str, build_date: str) -> str:
    if not re.fullmatch(r"[0-9a-f]{40}", source_sha):
        raise ValueError("A full source commit SHA is required")
    if not re.fullmatch(r"\d+\.\d+\.\d+(?:-dev|\.dev\d+)?", version):
        raise ValueError("Invalid candidate base version")
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", build_date):
        raise ValueError("Build date must be a valid YYYY-MM-DD UTC date")
    try:
        date.fromisoformat(build_date)
    except ValueError as error:
        raise ValueError("Build date must be a valid YYYY-MM-DD UTC date") from error
    return f"rc-{version}-nightly-{source_sha[:12]}-{build_date}"


def _api(path: str, *, missing_ok: bool = False, raw: bool = False) -> Any:
    command = ["gh", "api", path]
    if raw:
        command.extend(["--header", "Accept: application/octet-stream"])
    result = subprocess.run(command, capture_output=True, check=False, timeout=60)
    if result.returncode:
        if missing_ok and b"(HTTP 404)" in result.stderr:
            return None
        raise RuntimeError("GitHub candidate verification failed; refusing publication")
    return result.stdout if raw else json.loads(result.stdout)


def verify_existing_candidate(
    repository: str, version: str, source_sha: str, build_date: str
) -> bool:
    """Return false only for a wholly absent candidate; never repair partial releases."""
    tag = candidate_tag(version, source_sha, build_date)
    root = f"repos/{repository}"
    release = _api(f"{root}/releases/tags/{tag}", missing_ok=True)
    reference = _api(f"{root}/git/ref/tags/{tag}", missing_ok=True)
    if release is None and reference is None:
        return False
    if not isinstance(release, dict) or not isinstance(reference, dict):
        raise ValueError("Candidate has a tag or release without its counterpart")
    target = reference.get("object", {})
    for _ in range(10):
        if target.get("type") == "commit":
            break
        if target.get("type") != "tag" or not re.fullmatch(
            r"[0-9a-f]{40}", str(target.get("sha", ""))
        ):
            raise ValueError("Candidate tag cannot be resolved to a commit")
        target = _api(f"{root}/git/tags/{target['sha']}").get("object", {})
    if target.get("type") != "commit" or target.get("sha") != source_sha:
        raise ValueError("Candidate tag does not match the full selected source SHA")
    if (
        release.get("tag_name") != tag
        or release.get("draft") is not False
        or release.get("prerelease") is not True
    ):
        raise ValueError(
            "Candidate is not a published prerelease with the expected tag"
        )
    assets = release.get("assets", [])
    by_name = {asset["name"]: asset for asset in assets}
    wheels = [
        name for name in by_name if re.fullmatch(r"ai_guardian-[-\w.+]+\.whl", name)
    ]
    if (
        len(wheels) != 1
        or len(assets) != 2
        or set(by_name) != {wheels[0], "rc-provenance.json"}
        or any(asset.get("state") != "uploaded" for asset in assets)
    ):
        raise ValueError("Candidate assets are incomplete or unexpected")

    def download(name: str) -> bytes:
        asset = by_name[name]
        payload = _api(f"{root}/releases/assets/{asset['id']}", raw=True)
        if not payload or len(payload) != asset.get("size"):
            raise ValueError("Candidate asset size could not be verified")
        return payload

    provenance = json.loads(download("rc-provenance.json"))
    expected = {
        "repository": repository,
        "version": version,
        "rc_tag": tag,
        "source_sha": source_sha,
        "build_date": build_date,
    }
    if any(provenance.get(key) != value for key, value in expected.items()):
        raise ValueError("Candidate provenance does not match the selected source")
    run_id = str(provenance.get("release_readiness_run_id", ""))
    attempt = str(provenance.get("release_readiness_run_attempt", ""))
    if (
        not re.fullmatch(r"[1-9]\d*", run_id)
        or not re.fullmatch(r"[1-9]\d*", attempt)
        or provenance.get("release_readiness_run_ids") != [run_id]
        or provenance.get("release_readiness_url")
        != f"https://github.com/{repository}/actions/runs/{run_id}"
    ):
        raise ValueError("Candidate readiness provenance is incomplete")
    run = _api(f"{root}/actions/runs/{run_id}/attempts/{attempt}")
    if (
        run.get("status") != "completed"
        or run.get("conclusion") != "success"
        or str(run.get("id")) != run_id
        or str(run.get("run_attempt")) != attempt
        or run.get("path", "").split("@", 1)[0]
        != ".github/workflows/nightly-release-candidate.yml"
        or run.get("repository", {}).get("full_name") != repository
    ):
        raise ValueError("Candidate readiness run attempt is not a verified success")
    wheel = wheels[0]
    digest = provenance.get("artifacts", {}).get(wheel, "")
    if (
        set(provenance.get("artifacts", {})) != {wheel}
        or not re.fullmatch(r"[0-9a-f]{64}", digest)
        or hashlib.sha256(download(wheel)).hexdigest() != digest
    ):
        raise ValueError("Candidate wheel does not match its recorded SHA-256")
    return True


def write_provenance(
    directory: Path,
    repository: str,
    version: str,
    source_sha: str,
    run_id: str,
    attempt: str,
    build_date: str,
) -> None:
    wheels = list(directory.glob("*.whl"))
    if len(wheels) != 1:
        raise ValueError("Expected exactly one candidate wheel")
    record = {
        "source_sha": source_sha,
        "release_readiness_run_id": run_id,
        "release_readiness_run_ids": [run_id],
        "release_readiness_run_attempt": attempt,
        "release_readiness_url": f"https://github.com/{repository}/actions/runs/{run_id}",
        "repository": repository,
        "rc_tag": candidate_tag(version, source_sha, build_date),
        "build_date": build_date,
        "version": version,
        "artifacts": {
            wheels[0].name: hashlib.sha256(wheels[0].read_bytes()).hexdigest()
        },
    }
    (directory / "rc-provenance.json").write_text(
        json.dumps(record, indent=2) + "\n", encoding="utf-8"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("check", "provenance"))
    parser.add_argument("--base-version", required=True)
    parser.add_argument("--source-sha", required=True)
    parser.add_argument("--build-date", required=True)
    args = parser.parse_args(argv)
    repository = os.environ["GITHUB_REPOSITORY"]
    tag = candidate_tag(args.base_version, args.source_sha, args.build_date)
    if args.command == "check":
        reuse = verify_existing_candidate(
            repository, args.base_version, args.source_sha, args.build_date
        )
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            output.write(
                f"base_version={args.base_version}\nrc_tag={tag}\nreuse={str(reuse).lower()}\n"
            )
        print(
            "Verified existing RC; preserving its assets"
            if reuse
            else "New RC identity"
        )
    else:
        write_provenance(
            Path("dist"),
            repository,
            args.base_version,
            args.source_sha,
            os.environ["GITHUB_RUN_ID"],
            os.environ["GITHUB_RUN_ATTEMPT"],
            args.build_date,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
