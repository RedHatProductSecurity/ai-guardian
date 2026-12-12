#!/usr/bin/env python3
"""Verify an existing nightly candidate before reusing its immutable assets."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile
from datetime import date
from email.parser import BytesParser
from pathlib import Path
from typing import Any

ROOT = Path(
    os.environ.get(
        "AI_GUARDIAN_NIGHTLY_RC_ROOT", str(Path(__file__).resolve().parents[1])
    )
).resolve()
sys.path.insert(0, str(ROOT / "src"))

from ai_guardian.bifrost_compatibility import validate_compatibility

OPENSHELL_TARGETS = {
    "x86_64-unknown-linux-gnu": ("linux", "amd64"),
    "aarch64-unknown-linux-gnu": ("linux", "arm64"),
    "x86_64-apple-darwin": ("darwin", "amd64"),
    "aarch64-apple-darwin": ("darwin", "arm64"),
}


def _bifrost_variants() -> tuple[dict[str, Any], ...]:
    metadata = json.loads(
        (ROOT / "go/bifrost-middleware/compatibility.json").read_text(encoding="utf-8")
    )
    validate_compatibility(metadata)
    return tuple(metadata["variants"])


BIFROST_VARIANTS = _bifrost_variants()


def artifact_version(version: str, source_sha: str) -> str:
    candidate_tag(version, source_sha, "2000-01-01")
    return re.sub(r"-dev$", ".dev0", version) + f"+nightly.{source_sha[:12]}"


def expected_artifacts(version: str, source_sha: str) -> dict[str, dict[str, Any]]:
    """Explicit release contract, also used by selection and build parity tests."""
    version = artifact_version(version, source_sha)
    inventory = {
        f"ai_guardian-{version}-py3-none-any.whl": {
            "kind": "wheel",
            "platform": "any",
            "architecture": "any",
        },
        f"ai_guardian-{version}.tar.gz": {
            "kind": "sdist",
            "platform": "any",
            "architecture": "source",
        },
        "checksums.txt": {
            "kind": "checksums",
            "platform": "any",
            "architecture": "any",
        },
        f"package-provenance-{version}.json": {
            "kind": "package-provenance",
            "platform": "any",
            "architecture": "any",
        },
        f"bifrost-provenance-{version}.json": {
            "kind": "bifrost-provenance",
            "platform": "linux",
            "architecture": "any",
        },
    }
    for target, (platform, architecture) in OPENSHELL_TARGETS.items():
        inventory[f"ai-guardian-openshell-middleware-{version}-{target}.tar.gz"] = {
            "kind": "openshell",
            "platform": platform,
            "architecture": architecture,
            "target": target,
        }
    for variant in BIFROST_VARIANTS:
        bifrost = variant["bifrost"]
        go_version = variant["toolchain"]["go"]
        for platform in variant["platforms"]:
            canonical = platform["artifact"]
            name = canonical.removesuffix(".so") + f"-{version}.so"
            metadata = {
                "kind": "bifrost",
                "platform": platform["os"],
                "architecture": platform["architecture"],
                "libc": platform["libc"],
                "go": go_version,
                "range_id": variant["id"],
                "compatibility_range": variant["compatibility_range"],
                "bifrost_build_version": bifrost["version"],
                "bifrost_build_revision": bifrost["revision"],
                "tested_hosts": [dict(host) for host in variant["tested_hosts"]],
            }
            inventory[name] = metadata
            inventory[name + ".sha256"] = metadata | {"kind": "bifrost-checksum"}
    return inventory


def checksums(payloads: dict[str, bytes]) -> bytes:
    return "".join(
        f"{hashlib.sha256(data).hexdigest()}  {name}\n"
        for name, data in sorted(payloads.items())
    ).encode()


def _validate_binary(data: bytes, metadata: dict[str, str]) -> None:
    architecture = metadata["architecture"]
    if metadata["platform"] == "linux":
        machine = 62 if architecture == "amd64" else 183
        valid = (
            len(data) >= 20
            and data[:6] == b"\x7fELF\x02\x01"
            and int.from_bytes(data[18:20], "little") == machine
        )
    else:
        machine = 0x01000007 if architecture == "amd64" else 0x0100000C
        valid = (
            len(data) >= 8
            and data[:4] == b"\xcf\xfa\xed\xfe"
            and int.from_bytes(data[4:8], "little") == machine
        )
    if not valid:
        raise ValueError(
            "Candidate binary does not match its declared platform/architecture"
        )


def _validate_package_metadata(data: bytes, version: str) -> None:
    metadata = BytesParser().parsebytes(data)
    if metadata.get_all("Name") != ["ai-guardian"] or metadata.get_all("Version") != [
        version
    ]:
        raise ValueError("Candidate package metadata version/name mismatch")


def validate_artifacts(
    payloads: dict[str, bytes], provenance: dict, version: str, source_sha: str
) -> None:
    inventory = expected_artifacts(version, source_sha)
    if set(payloads) != set(inventory) or any(not data for data in payloads.values()):
        raise ValueError("Candidate assets are incomplete or unexpected")
    hashes = {name: hashlib.sha256(data).hexdigest() for name, data in payloads.items()}
    if provenance.get("artifacts") != hashes:
        raise ValueError("Candidate artifacts do not match their recorded SHA-256")
    if provenance.get("asset_metadata") != inventory or provenance.get(
        "artifact_version"
    ) != artifact_version(version, source_sha):
        raise ValueError("Candidate artifact target/version metadata mismatch")
    if payloads["checksums.txt"] != checksums(
        {name: data for name, data in payloads.items() if name != "checksums.txt"}
    ):
        raise ValueError("Candidate checksum manifest is incomplete or incorrect")
    normalized = artifact_version(version, source_sha)
    for name, metadata in inventory.items():
        data = payloads[name]
        kind = metadata["kind"]
        if kind == "wheel":
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                expected = f"ai_guardian-{normalized}.dist-info/METADATA"
                if [
                    n for n in archive.namelist() if n.endswith(".dist-info/METADATA")
                ] != [expected] or archive.testzip() is not None:
                    raise ValueError("Candidate wheel metadata inventory mismatch")
                _validate_package_metadata(archive.read(expected), normalized)
        elif kind in {"sdist", "openshell"}:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
                root = name.removesuffix(".tar.gz")
                required = (
                    [f"{root}/PKG-INFO"]
                    if kind == "sdist"
                    else [
                        f"{root}/{part}"
                        for part in (
                            "ai-guardian-openshell-middleware",
                            "README.md",
                            "LICENSE",
                        )
                    ]
                )
                for member_name in required:
                    matches = [m for m in archive.getmembers() if m.name == member_name]
                    if len(matches) != 1 or not matches[0].isfile():
                        raise ValueError(
                            "Candidate archive required content missing or duplicated"
                        )
                    stream = archive.extractfile(matches[0])
                    assert stream is not None
                    content = stream.read()
                    if not content:
                        raise ValueError(
                            "Candidate archive contains empty required content"
                        )
                    if kind == "sdist":
                        _validate_package_metadata(content, normalized)
                    elif member_name.endswith("/ai-guardian-openshell-middleware"):
                        if not matches[0].mode & 0o111:
                            raise ValueError("Candidate middleware is not executable")
                        _validate_binary(content, metadata)
        elif kind == "bifrost":
            _validate_binary(data, metadata)
            if payloads[name + ".sha256"] != checksums({name: data}):
                raise ValueError("Candidate plugin checksum mismatch")
        elif kind in {"package-provenance", "bifrost-provenance"}:
            record = json.loads(data)
            kinds = (
                {"wheel", "sdist", "openshell"}
                if kind == "package-provenance"
                else {"bifrost", "bifrost-checksum"}
            )
            expected_build = {
                "repository": provenance.get("repository"),
                "source_sha": source_sha,
                "version": normalized,
                "run_id": provenance.get("release_readiness_run_id"),
                "run_attempt": provenance.get("release_readiness_run_attempt"),
                "artifacts": {
                    n: hashes[n] for n, m in inventory.items() if m["kind"] in kinds
                },
                "asset_metadata": {
                    n: m for n, m in inventory.items() if m["kind"] in kinds
                },
            }
            if record != expected_build:
                raise ValueError(
                    "Candidate build provenance source/target/hash mismatch"
                )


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
    if not isinstance(assets, list) or any(
        not isinstance(asset, dict) or not isinstance(asset.get("name"), str)
        for asset in assets
    ):
        raise ValueError("Candidate assets are incomplete or unexpected")
    by_name = {asset["name"]: asset for asset in assets}
    if (
        len(assets) != len(by_name)
        or set(by_name)
        != set(expected_artifacts(version, source_sha)) | {"rc-provenance.json"}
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
    if not isinstance(provenance, dict):
        raise ValueError("Candidate provenance does not match the selected source")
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
    validate_artifacts(
        {name: download(name) for name in by_name if name != "rc-provenance.json"},
        provenance,
        version,
        source_sha,
    )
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
    inventory = expected_artifacts(version, source_sha)
    normalized = artifact_version(version, source_sha)
    generated = {
        name
        for name, metadata in inventory.items()
        if metadata["kind"] in {"checksums", "package-provenance", "bifrost-provenance"}
    }
    files = {
        item.name: item.read_bytes() for item in directory.iterdir() if item.is_file()
    }
    # Shared builders emit canonical plugin names; preserve those binaries under
    # candidate-qualified names so stable promotion never needs to replace them.
    renames = {
        name.replace(f"-{normalized}.so", ".so"): name
        for name, metadata in inventory.items()
        if metadata["kind"] == "bifrost"
    }
    consumed = set()
    for original, qualified in renames.items():
        if original in files:
            if qualified in files or files.get(original + ".sha256") != checksums(
                {original: files[original]}
            ):
                raise ValueError("Candidate builder plugin inventory/checksum mismatch")
            files[qualified] = files.pop(original)
            files.pop(original + ".sha256")
            files[qualified + ".sha256"] = checksums({qualified: files[qualified]})
            consumed.update({original, original + ".sha256"})
    if set(files) != set(inventory) - generated:
        raise ValueError("Expected exactly one complete candidate artifact inventory")
    for filename, kinds in (
        (f"package-provenance-{normalized}.json", {"wheel", "sdist", "openshell"}),
        (f"bifrost-provenance-{normalized}.json", {"bifrost", "bifrost-checksum"}),
    ):
        build_record = {
            "repository": repository,
            "source_sha": source_sha,
            "version": artifact_version(version, source_sha),
            "run_id": run_id,
            "run_attempt": attempt,
            "artifacts": {
                n: hashlib.sha256(files[n]).hexdigest()
                for n, m in inventory.items()
                if m["kind"] in kinds
            },
            "asset_metadata": {
                n: m for n, m in inventory.items() if m["kind"] in kinds
            },
        }
        files[filename] = (json.dumps(build_record, indent=2) + "\n").encode()
    files["checksums.txt"] = checksums(files)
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
        "artifact_version": artifact_version(version, source_sha),
        "asset_metadata": inventory,
        "artifacts": {
            name: hashlib.sha256(data).hexdigest() for name, data in files.items()
        },
    }
    validate_artifacts(files, record, version, source_sha)
    for name, payload in files.items():
        (directory / name).write_bytes(payload)
    for name in consumed:
        (directory / name).unlink()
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
