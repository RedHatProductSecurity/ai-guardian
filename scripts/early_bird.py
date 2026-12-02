#!/usr/bin/env python3
"""Helpers for the opt-in, public PyPI Early Bird channel."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import tarfile
import urllib.request
import zipfile
from datetime import date
from email.parser import BytesParser
from pathlib import Path

from packaging.version import InvalidVersion, Version

DEV_VERSION = re.compile(r"^(?P<base>\d+\.\d+\.\d+)\.dev(?P<number>\d+)$")
SOURCE_SHA = re.compile(r"^[0-9a-f]{40}$")
PYPI_URL = "https://pypi.org/pypi/ai-guardian/json"
PROVENANCE_PATH = "ai_guardian/EARLY_BIRD_PROVENANCE"


def _write_outputs(values: dict[str, str]) -> None:
    output = os.environ.get("GITHUB_OUTPUT")
    if not output:
        return
    with open(output, "a", encoding="utf-8") as stream:
        for key, value in values.items():
            stream.write(f"{key}={value}\n")


def _pypi_payload() -> dict:
    with urllib.request.urlopen(PYPI_URL, timeout=30) as response:
        payload = json.load(response)
    releases = payload.get("releases") if isinstance(payload, dict) else None
    if not isinstance(releases, dict):
        raise ValueError("PyPI returned an invalid release index")
    return payload


def _download_verified(file: dict) -> bytes:
    digest = file.get("digests", {}).get("sha256")
    url = file.get("url")
    if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise ValueError("PyPI file is missing a valid SHA-256 digest")
    if not isinstance(url, str) or not url.startswith(
        ("https://files.pythonhosted.org/", "https://pypi.org/")
    ):
        raise ValueError("PyPI file has an unexpected download URL")
    with urllib.request.urlopen(url, timeout=30) as response:
        data = response.read()
    if hashlib.sha256(data).hexdigest() != digest:
        raise ValueError("PyPI file failed SHA-256 verification")
    return data


def _parse_provenance(data: bytes) -> dict[str, str] | None:
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    values: dict[str, str] = {}
    for line in text.splitlines():
        key, separator, value = line.partition("=")
        if not separator or not key or key in values:
            return None
        values[key] = value
    return values


def _wheel_provenance(data: bytes) -> dict[str, str] | None:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            return _parse_provenance(archive.read(PROVENANCE_PATH))
    except (zipfile.BadZipFile, KeyError):
        return None


def _sdist_provenance(data: bytes) -> dict[str, str] | None:
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = [
                member
                for member in archive.getmembers()
                if member.name.rsplit("/", 1)[-1] == "EARLY_BIRD_PROVENANCE"
            ]
            if len(members) != 1 or not members[0].isfile():
                return None
            stream = archive.extractfile(members[0])
            return _parse_provenance(stream.read()) if stream else None
    except (tarfile.ReadError, OSError):
        return None


def _verify_wheel(data: bytes, version: str, source_sha: str) -> None:
    expected = {"version": version, "source_sha": source_sha}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            record = _parse_provenance(archive.read(PROVENANCE_PATH))
            metadata_names = [
                name
                for name in archive.namelist()
                if name.endswith(".dist-info/METADATA")
            ]
            if record != expected or len(metadata_names) != 1:
                raise ValueError(
                    "Early Bird wheel provenance is incomplete or mismatched"
                )
            metadata = BytesParser().parsebytes(archive.read(metadata_names[0]))
            if (
                metadata.get("Name") != "ai-guardian"
                or metadata.get("Version") != version
            ):
                raise ValueError(
                    "Early Bird wheel metadata does not match its provenance"
                )
    except zipfile.BadZipFile as error:
        raise ValueError("Early Bird wheel is not a valid ZIP archive") from error
    except KeyError as error:
        raise ValueError("Early Bird wheel is missing required provenance") from error


def _verify_sdist(data: bytes, version: str, source_sha: str) -> None:
    expected = {"version": version, "source_sha": source_sha}
    try:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            members = [
                member
                for member in archive.getmembers()
                if member.name.rsplit("/", 1)[-1] == "EARLY_BIRD_PROVENANCE"
            ]
            if len(members) != 1 or not members[0].isfile():
                raise ValueError("Early Bird sdist is missing required provenance")
            stream = archive.extractfile(members[0])
            if stream is None or _parse_provenance(stream.read()) != expected:
                raise ValueError(
                    "Early Bird sdist provenance is incomplete or mismatched"
                )
    except tarfile.ReadError as error:
        raise ValueError("Early Bird sdist is not a valid gzip archive") from error


def find_verified_publication(
    base: str, source_sha: str, payload: dict | None = None
) -> str | None:
    """Return the verified PyPI version for a source SHA, or ``None`` if absent."""
    if not re.fullmatch(r"\d+\.\d+\.\d+", base):
        raise ValueError("The planned Early Bird base must be a public X.Y.Z release")
    if not SOURCE_SHA.fullmatch(source_sha):
        raise ValueError("A full lowercase source commit SHA is required")
    payload = _pypi_payload() if payload is None else payload
    releases = payload.get("releases")
    if not isinstance(releases, dict):
        raise ValueError("PyPI returned an invalid release index")

    for version, files in releases.items():
        match = DEV_VERSION.fullmatch(version)
        if not match or match.group("base") != base or not isinstance(files, list):
            continue
        wheels = [
            file
            for file in files
            if isinstance(file, dict) and str(file.get("filename", "")).endswith(".whl")
        ]
        sdists = [
            file
            for file in files
            if isinstance(file, dict)
            and str(file.get("filename", "")).endswith(".tar.gz")
        ]
        for wheel in wheels:
            wheel_data = _download_verified(wheel)
            record = _wheel_provenance(wheel_data)
            if not record or record.get("source_sha") != source_sha:
                continue
            if record.get("version") != version:
                raise ValueError("Early Bird provenance version does not match PyPI")
            if not sdists or not wheels:
                raise ValueError("Early Bird publication is partial; refusing to skip")
            for candidate in wheels:
                data = (
                    wheel_data if candidate is wheel else _download_verified(candidate)
                )
                _verify_wheel(data, version, source_sha)
            for sdist in sdists:
                _verify_sdist(_download_verified(sdist), version, source_sha)
            for file in files:
                if file not in wheels and file not in sdists:
                    _download_verified(file)
            return version
    return None


def resolve_version(base: str, source_sha: str, today: str | None = None) -> str:
    """Resolve a safe new Early Bird version after checking PyPI provenance."""
    payload = _pypi_payload()
    versions = list(payload["releases"])
    published = find_verified_publication(base, source_sha, payload)
    if published:
        raise ValueError("This main SHA was already published to Early Bird")
    candidate = next_dev_version(base, versions)
    if candidate in versions:
        raise ValueError(f"Refusing already-published version {candidate}")
    current_day = today or date.today().isoformat()
    dates = [
        file.get("upload_time_iso_8601", "")
        for version in versions
        for file in payload["releases"].get(version, [])
        if version.startswith(base + ".dev")
        and file.get("upload_time_iso_8601", "").startswith(current_day)
    ]
    if dates:
        raise ValueError("An Early Bird build was already published today")
    return candidate


def development_base(version: str) -> str:
    """Return the planned stable base from an ``X.Y.Z-dev`` project version."""
    match = re.fullmatch(r"(\d+\.\d+\.\d+)(?:-dev|\.dev\d+)", version)
    if not match:
        raise ValueError(f"Early Bird requires an X.Y.Z-dev project version: {version}")
    return match.group(1)


def next_dev_version(
    base: str, published_versions: list[str], last_build: int = 0
) -> str:
    """Choose a never-reused ``base.devN`` version."""
    try:
        base_version = Version(base)
    except InvalidVersion as error:
        raise ValueError(f"Invalid planned release version: {base}") from error
    if base_version.local or base_version.pre or base_version.post:
        raise ValueError("The planned Early Bird base must be a public X.Y.Z release")
    numbers = [last_build]
    for value in published_versions:
        match = DEV_VERSION.fullmatch(value)
        if match and match.group("base") == base:
            numbers.append(int(match.group("number")))
    return f"{base}.dev{max(numbers) + 1}"


def validate_ordering(base: str) -> None:
    """Assert the resolver ordering policy used in the documentation."""
    stable = Version(base)
    rc = Version(f"{base}rc1")
    dev = Version(f"{base}.dev1")
    if not dev < rc < stable:
        raise ValueError("PEP 440 ordering does not match Early Bird policy")


def prepare_tree(
    source: Path, destination: Path, version: str, source_sha: str
) -> None:
    """Copy source to a build tree and add version/provenance without mutating git."""
    import shutil

    destination.mkdir(parents=True, exist_ok=False)
    shutil.copytree(source, destination, dirs_exist_ok=True)
    project = destination / "pyproject.toml"
    text = project.read_text(encoding="utf-8")
    text = re.sub(r'(?m)^(version\s*=\s*)"[^"]+"$', rf'\g<1>"{version}"', text, count=1)
    if text == project.read_text(encoding="utf-8"):
        raise ValueError("pyproject.toml version was not replaced")
    text = text.replace(
        '"Source Code" = "https://github.com/RedHatProductSecurity/ai-guardian"',
        '"Source Code" = "https://github.com/RedHatProductSecurity/ai-guardian"\n'
        f'"Early Bird Source Commit" = "https://github.com/RedHatProductSecurity/ai-guardian/commit/{source_sha}"',
    )
    text = text.replace(
        '"src/ai_guardian/middleware/openshell/compatibility.json" = '
        '"ai_guardian/middleware/openshell/compatibility.json"',
        '"src/ai_guardian/middleware/openshell/compatibility.json" = '
        '"ai_guardian/middleware/openshell/compatibility.json"\n'
        '"EARLY_BIRD_PROVENANCE" = "ai_guardian/EARLY_BIRD_PROVENANCE"',
    )
    project.write_text(text, encoding="utf-8")
    init = destination / "src" / "ai_guardian" / "__init__.py"
    init_text = init.read_text(encoding="utf-8")
    init_text = re.sub(
        r'(?m)^(__version__\s*=\s*)"[^"]+"$', rf'\g<1>"{version}"', init_text, count=1
    )
    init.write_text(init_text, encoding="utf-8")
    metadata = destination / "EARLY_BIRD_PROVENANCE"
    metadata.write_text(
        f"version={version}\nsource_sha={source_sha}\n", encoding="utf-8"
    )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)
    version_parser = subparsers.add_parser("version")
    version_parser.add_argument("--base", required=True)
    version_parser.add_argument("--published", nargs="*", default=[])
    version_parser.add_argument("--last-build", type=int, default=0)
    subparsers.add_parser("validate-ordering").add_argument("--base", required=True)
    check_parser = subparsers.add_parser("check")
    check_parser.add_argument("--base", required=True)
    check_parser.add_argument("--source-sha", required=True)
    resolve_parser = subparsers.add_parser("resolve")
    resolve_parser.add_argument("--base", required=True)
    resolve_parser.add_argument("--source-sha", required=True)
    args = parser.parse_args(argv)
    if args.command == "version":
        print(next_dev_version(args.base, args.published, args.last_build))
    elif args.command == "check":
        version = find_verified_publication(args.base, args.source_sha)
        values = {"published": str(version is not None).lower()}
        if version:
            values["published_version"] = version
            print(f"Verified Early Bird publication: {version}")
        else:
            print("No verified Early Bird publication for the selected source SHA")
        _write_outputs(values)
    elif args.command == "resolve":
        version = resolve_version(args.base, args.source_sha)
        _write_outputs({"base": args.base, "version": version})
        print(f"Resolved Early Bird version: {version}")
    else:
        validate_ordering(args.base)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
