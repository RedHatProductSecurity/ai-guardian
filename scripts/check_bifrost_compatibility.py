#!/usr/bin/env python3
"""Read-only Bifrost and Go compatibility discovery with one review issue."""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

REPOSITORY = "RedHatProductSecurity/ai-guardian"
BIFROST_REPOSITORY = "maximhq/bifrost"
GO_RELEASES_ENDPOINT = "https://go.dev/dl/?mode=json"
ROOT = Path(__file__).resolve().parents[1]
COMPATIBILITY_PATH = ROOT / "go/bifrost-middleware/compatibility.json"
sys.path.insert(0, str(ROOT / "src"))

from ai_guardian.bifrost_compatibility import validate_compatibility

ISSUE_TITLE = "Bifrost compatibility review"
ISSUE_LABEL = "bifrost-compatibility"
ISSUE_LABEL_COLOR = "1d76db"
MAX_RESPONSE_BYTES = 16 * 1024 * 1024

SEMVER = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII)
GO_VERSION = re.compile(
    r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?", re.ASCII
)
BIFROST_TAG = re.compile(
    r"transports/v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)",
    re.ASCII,
)
SHA = re.compile(r"[0-9a-f]{40}", re.ASCII)


@dataclass(frozen=True)
class Compatibility:
    metadata: dict[str, Any]
    variants: tuple[dict[str, Any], ...]

    @property
    def bifrost_version(self) -> str:
        return max(
            (
                host["version"]
                for variant in self.variants
                for host in variant["tested_hosts"]
            ),
            key=semver,
        )

    @property
    def bifrost_revision(self) -> str:
        for variant in self.variants:
            for host in variant["tested_hosts"]:
                if host["version"] == self.bifrost_version:
                    return host["revision"]
        raise ValueError("invalid_metadata")

    @property
    def go_version(self) -> str:
        return max(
            (
                host["go"]
                for variant in self.variants
                for host in variant["tested_hosts"]
            ),
            key=go_version,
        )

    @property
    def versions(self) -> tuple[str, ...]:
        return tuple(
            host["version"]
            for variant in self.variants
            for host in variant["tested_hosts"]
        )

    @property
    def revisions(self) -> tuple[str, ...]:
        return tuple(
            host["revision"]
            for variant in self.variants
            for host in variant["tested_hosts"]
        )

    @property
    def go_versions(self) -> tuple[str, ...]:
        return tuple(
            host["go"] for variant in self.variants for host in variant["tested_hosts"]
        )


@dataclass(frozen=True)
class BifrostRelease:
    version: str
    tag: str
    url: str


@dataclass(frozen=True)
class GoRelease:
    version: str
    parsed: tuple[int, int, int]


def semver(value: Any) -> tuple[int, int, int]:
    """Parse one canonical three-component stable version."""
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid_version")
    match = SEMVER.fullmatch(value)
    if match is None:
        raise ValueError("invalid_version")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def go_version(value: Any, *, prefixed: bool = False) -> tuple[int, int, int]:
    """Parse a Go version, accepting the two-component form used by go.mod."""
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid_go_version")
    candidate = value[2:] if prefixed and value.startswith("go") else value
    if prefixed and not value.startswith("go"):
        raise ValueError("invalid_go_version")
    match = GO_VERSION.fullmatch(candidate)
    if match is None:
        raise ValueError("invalid_go_version")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch or 0)


def read_contract(root: Path = ROOT) -> Compatibility:
    """Read and validate the versioned source of truth for supported tuples."""
    path = root / COMPATIBILITY_PATH.relative_to(ROOT)
    try:
        metadata = validate_compatibility(json.loads(path.read_text(encoding="utf-8")))
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        raise ValueError("invalid_metadata") from exc
    return Compatibility(metadata, tuple(metadata["variants"]))


def _single_reference(
    root: Path,
    relative: str,
    pattern: str,
    expected: str,
    mismatches: list[str],
) -> None:
    path = root / relative
    if not path.is_file():
        mismatches.append(f"{relative}: file is missing")
        return
    matches = re.findall(pattern, path.read_text(encoding="utf-8"), re.MULTILINE)
    if len(matches) != 1:
        mismatches.append(
            f"{relative}: expected one pinned value, found {len(matches)}"
        )
    elif matches[0] != expected:
        mismatches.append(f"{relative}: found `{matches[0]}`, expected `{expected}`")


def validate_references(root: Path, compatibility: Compatibility) -> list[str]:
    """Report stale single-version references without changing production pins."""
    mismatches: list[str] = []
    for relative in (
        ".github/workflows/bifrost-build.yml",
        ".github/workflows/bifrost-runtime-contract.yml",
    ):
        path = root / relative
        if not path.is_file():
            mismatches.append(f"{relative}: file is missing")
            continue
        text = path.read_text(encoding="utf-8")
        if re.search(
            r"^\s*(?:GO_VERSION|BIFROST_VERSION|BIFROST_REVISION):(?!\s*\$\{\{)",
            text,
            re.MULTILINE,
        ):
            mismatches.append(f"{relative}: contains a single-version pin")
        if "variants" not in text or "validate_compatibility" not in text:
            mismatches.append(f"{relative}: does not consume the versioned matrix")

    nightly = root / "scripts/nightly_rc.py"
    if not nightly.is_file():
        mismatches.append(
            "scripts/nightly_rc.py: does not consume the versioned matrix"
        )
    else:
        nightly_text = nightly.read_text(encoding="utf-8")
        if "BIFROST_VARIANTS" not in nightly_text:
            mismatches.append(
                "scripts/nightly_rc.py: does not consume the versioned matrix"
            )
        if re.search(
            r"^\s*(?:GO_VERSION|BIFROST_VERSION|BIFROST_REVISION)\s*=",
            nightly_text,
            re.MULTILINE,
        ):
            mismatches.append("scripts/nightly_rc.py: contains a single-version pin")
    module = root / "go/bifrost-middleware/go.mod"
    if not module.is_file():
        mismatches.append("go/bifrost-middleware/go.mod: file is missing")
    else:
        matches = re.findall(
            r"^go\s+([0-9]+(?:\.[0-9]+){1,2})\s*$",
            module.read_text(encoding="utf-8"),
            re.MULTILINE,
        )
        if len(matches) != 1 or matches[0] not in compatibility.go_versions:
            mismatches.append(
                "go/bifrost-middleware/go.mod: Go version is not qualified"
            )
    return mismatches


def _flatten_pages(payload: Any) -> list[dict[str, Any]]:
    if isinstance(payload, list) and all(isinstance(item, dict) for item in payload):
        return payload
    if (
        isinstance(payload, list)
        and payload
        and all(isinstance(page, list) for page in payload)
    ):
        flattened = [item for page in payload for item in page]
        if all(isinstance(item, dict) for item in flattened):
            return flattened
    raise ValueError("invalid_release_pages")


def latest_bifrost_release(payload: Any) -> BifrostRelease:
    return max(
        stable_bifrost_releases(payload).values(),
        key=lambda item: semver(item.version),
    )


def stable_bifrost_releases(payload: Any) -> dict[str, BifrostRelease]:
    """Return every stable transport release, rejecting duplicate versions."""
    candidates: list[tuple[tuple[int, int, int], BifrostRelease]] = []
    for item in _flatten_pages(payload):
        tag = item.get("tag_name")
        if not isinstance(tag, str):
            raise ValueError("invalid_release")
        match = BIFROST_TAG.fullmatch(tag)
        if match is None:
            continue
        if (
            type(item.get("draft")) is not bool
            or type(item.get("prerelease")) is not bool
        ):
            raise ValueError("invalid_release")
        if item["draft"] or item["prerelease"]:
            continue
        url = item.get("html_url")
        if not isinstance(url, str) or not url.startswith(
            f"https://github.com/{BIFROST_REPOSITORY}/releases/"
        ):
            raise ValueError("invalid_release")
        version = ".".join(match.groups())
        candidates.append((semver(version), BifrostRelease(version, tag, url)))
    if not candidates:
        raise ValueError("no_stable_bifrost_release")
    releases: dict[str, BifrostRelease] = {}
    for _parsed, release in candidates:
        if release.version in releases:
            raise ValueError("duplicate_stable_bifrost_release")
        releases[release.version] = release
    return releases


def stable_go_releases(payload: Any) -> list[GoRelease]:
    if not isinstance(payload, list):
        raise ValueError("invalid_go_releases")
    releases: list[GoRelease] = []
    for item in payload:
        if not isinstance(item, dict) or type(item.get("stable")) is not bool:
            raise ValueError("invalid_go_release")
        value = item.get("version")
        if not isinstance(value, str):
            raise ValueError("invalid_go_release")
        if not item["stable"]:
            continue
        parsed = go_version(value, prefixed=True)
        releases.append(GoRelease(value.removeprefix("go"), parsed))
    if not releases:
        raise ValueError("no_stable_go_release")
    return releases


def latest_go_release(
    payload: Any, series: tuple[int, int] | None = None
) -> GoRelease | None:
    releases = stable_go_releases(payload)
    if series is not None:
        releases = [item for item in releases if item.parsed[:2] == series]
        if not releases:
            return None
    return max(releases, key=lambda item: item.parsed)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def fetch_go_releases() -> Any:
    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(GO_RELEASES_ENDPOINT, timeout=30) as response:
        data = response.read(MAX_RESPONSE_BYTES + 1)
    if len(data) > MAX_RESPONSE_BYTES:
        raise ValueError("go_release_response_too_large")
    return json.loads(data)


def github(arguments: list[str]) -> str:
    result = subprocess.run(
        ["gh", *arguments],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stdout


def github_json(arguments: list[str]) -> Any:
    return json.loads(github(arguments))


def fetch_bifrost_releases() -> Any:
    return github_json(
        [
            "api",
            "--hostname",
            "github.com",
            "--paginate",
            "--slurp",
            f"repos/{BIFROST_REPOSITORY}/releases?per_page=100",
        ]
    )


def resolve_bifrost_revision(tag: str) -> str:
    reference = github_json(
        [
            "api",
            f"repos/{BIFROST_REPOSITORY}/git/ref/tags/{quote(tag, safe='')}",
        ]
    )
    if not isinstance(reference, dict) or not isinstance(reference.get("object"), dict):
        raise ValueError("invalid_bifrost_tag")
    target = reference["object"]
    for _ in range(10):
        target_type = target.get("type")
        target_sha = target.get("sha")
        if not isinstance(target_sha, str) or SHA.fullmatch(target_sha) is None:
            raise ValueError("invalid_bifrost_tag")
        if target_type == "commit":
            return target_sha
        if target_type != "tag":
            raise ValueError("invalid_bifrost_tag")
        tag_record = github_json(
            ["api", f"repos/{BIFROST_REPOSITORY}/git/tags/{target_sha}"]
        )
        if not isinstance(tag_record, dict) or not isinstance(
            tag_record.get("object"), dict
        ):
            raise ValueError("invalid_bifrost_tag")
        target = tag_record["object"]
    raise ValueError("bifrost_tag_chain_too_deep")


def fetch_bifrost_go_requirement(revision: str) -> str:
    payload = github_json(
        [
            "api",
            f"repos/{BIFROST_REPOSITORY}/contents/core/go.mod?ref={revision}",
        ]
    )
    if not isinstance(payload, dict) or payload.get("encoding") != "base64":
        raise ValueError("invalid_bifrost_go_module")
    content = payload.get("content")
    if not isinstance(content, str):
        raise ValueError("invalid_bifrost_go_module")
    raw = base64.b64decode("".join(content.split()), validate=True).decode("utf-8")
    matches = re.findall(r"^go\s+([0-9]+(?:\.[0-9]+){1,2})\s*$", raw, re.MULTILINE)
    if len(matches) != 1:
        raise ValueError("invalid_bifrost_go_module")
    go_version(matches[0])
    return matches[0]


def validated_repo(value: str | None) -> str:
    if value != REPOSITORY:
        raise ValueError("invalid_repository")
    return REPOSITORY


def issue_pages(repo: str) -> Any:
    return github_json(
        [
            "api",
            "--hostname",
            "github.com",
            "--paginate",
            "--slurp",
            f"repos/{repo}/issues?state=open&per_page=100",
        ]
    )


def open_review_issue(pages: Any) -> int | None:
    pages = pages if isinstance(pages, list) else None
    if not pages:
        raise ValueError("invalid_issue_pages")
    found: list[int] = []
    for page in pages:
        if not isinstance(page, list):
            raise ValueError("invalid_issue_page")
        for item in page:
            if not isinstance(item, dict) or not isinstance(item.get("title"), str):
                raise ValueError("invalid_issue")
            if item.get("pull_request") or item["title"] != ISSUE_TITLE:
                continue
            number = item.get("number")
            if type(number) is not int or number <= 0:
                raise ValueError("invalid_issue")
            found.append(number)
    if len(found) > 1:
        raise ValueError("ambiguous_open_review_issues")
    return found[0] if found else None


def commit_url(revision: str) -> str:
    return f"https://github.com/{BIFROST_REPOSITORY}/commit/{revision}"


def go_url(version: str) -> str:
    return f"https://go.dev/dl/#go{version}"


def go_mod_url(revision: str) -> str:
    return f"https://github.com/{BIFROST_REPOSITORY}/blob/{revision}/core/go.mod"


def review_body(
    compatibility: Compatibility,
    latest_bifrost: BifrostRelease,
    latest_go: GoRelease,
    current_series_go: GoRelease | None,
    candidate: dict[str, str] | None,
    reasons: list[str],
    mismatches: list[str],
    variant_results: list[dict[str, Any]] | None = None,
) -> str:
    variant_results = variant_results or []
    candidate_lines = [
        f"- Latest stable transport: [{latest_bifrost.tag}]({latest_bifrost.url})",
    ]
    if candidate is not None:
        candidate_lines.extend(
            [
                f"- Candidate revision: [{candidate['revision'][:12]}]({candidate['revision_url']})",
                f"- Candidate `core/go.mod`: [{candidate['go_requirement']}]({candidate['go_mod_url']})",
            ]
        )
    else:
        candidate_lines.append("- Candidate revision: not required for this check")

    mismatch_section = (
        "\n".join(f"- {item}" for item in mismatches)
        if mismatches
        else "- All monitored repository references match the compatibility contract."
    )
    current_series = (
        f"[{current_series_go.version}]({go_url(current_series_go.version)})"
        if current_series_go is not None
        else "not reported by the Go download API"
    )
    candidate_go = (
        f"[{candidate['go_requirement']}]({go_mod_url(candidate['revision'])})"
        if candidate is not None
        else "not fetched"
    )
    return f"""## Review required

The monthly monitor found a Bifrost compatibility change or an inconsistent
repository reference. This issue is intentionally reused for the outstanding
qualification decision.

### Current qualified matrix

{chr(10).join(
    f"- Range `{variant['id']}` ({variant['compatibility_range']}) built from "
    f"Bifrost `{variant['bifrost']['version']}` at "
    f"[{variant['bifrost']['revision'][:12]}]({commit_url(variant['bifrost']['revision'])}), "
    f"Go [{variant['toolchain']['go']}]({go_url(variant['toolchain']['go'])}); "
    f"tested hosts: {', '.join(host['version'] for host in variant['tested_hosts'])}"
    for variant in compatibility.variants
)}

### Upstream candidates

{chr(10).join(candidate_lines)}
- Latest stable Go release: [{latest_go.version}]({go_url(latest_go.version)})
- Latest stable Go release in the current `{compatibility.go_version.rsplit('.', 1)[0]}` line: {current_series}
- Candidate Bifrost Go requirement: {candidate_go}

### Per-version checks

{chr(10).join(
    f"- Range `{item['range_id']}` host Bifrost `{item['version']}`: "
    f"tag `{item.get('tag', 'missing')}`, "
    f"revision `{item.get('observed_revision', 'not resolved')}`, "
    f"Go `{item.get('observed_go', 'not resolved')}`"
    for item in variant_results
 ) or "- No per-version checks were returned."}

### Detection reasons

{chr(10).join(f"- {reason}" for reason in reasons)}

### Repository reference validation

{mismatch_section}

### Manual qualification checklist

- [ ] Select and update a Bifrost revision and exact Go toolchain in each compatibility variant.
- [ ] Rebuild Linux amd64 and arm64 plugins from the selected Bifrost source and Go toolchain.
- [ ] Regenerate artifact names, SHA-256 sidecars, release provenance, and nightly metadata.
- [ ] Run Go unit tests and dynamic host/plugin loading on both architectures.
- [ ] Run the Bifrost runtime contract and verify the selected host/plugin tuple.
- [ ] Update compatibility documentation and advertised support only after qualification passes.

This monitor is review-only. It never changes production pins, rebuilds plugins,
publishes artifacts, or advertises compatibility. Do not use live credentials or
live providers for qualification.
"""


def ensure_label(repo: str) -> None:
    github(
        [
            "label",
            "create",
            ISSUE_LABEL,
            "--repo",
            f"https://github.com/{repo}",
            "--color",
            ISSUE_LABEL_COLOR,
            "--description",
            "Tracks the outstanding Bifrost compatibility qualification review",
            "--force",
        ]
    )


def update_issue(repo: str, number: int, body: str) -> None:
    github(
        [
            "issue",
            "edit",
            str(number),
            "--repo",
            f"https://github.com/{repo}",
            "--title",
            ISSUE_TITLE,
            "--body",
            body,
            "--add-label",
            ISSUE_LABEL,
        ]
    )


def create_issue(repo: str, body: str) -> None:
    github(
        [
            "issue",
            "create",
            "--repo",
            f"https://github.com/{repo}",
            "--title",
            ISSUE_TITLE,
            "--body",
            body,
            "--label",
            ISSUE_LABEL,
        ]
    )


def monitor(
    repo: str,
    create_review_issue: bool = False,
    root: Path = ROOT,
) -> dict[str, Any]:
    repo = validated_repo(repo)
    compatibility = read_contract(root)
    mismatches = validate_references(root, compatibility)
    stable_releases = stable_bifrost_releases(fetch_bifrost_releases())
    latest_bifrost = max(
        stable_releases.values(), key=lambda item: semver(item.version)
    )
    go_payload = fetch_go_releases()
    latest_go = latest_go_release(go_payload)
    if latest_go is None:
        raise ValueError("no_latest_go_release")
    current_series_releases = {
        qualified: latest_go_release(go_payload, go_version(qualified)[:2])
        for qualified in sorted(set(compatibility.go_versions), key=go_version)
    }
    series_candidates = [
        release for release in current_series_releases.values() if release is not None
    ]
    current_series_go = max(
        series_candidates, key=lambda item: item.parsed, default=None
    )

    current_bifrost = max(map(semver, compatibility.versions))
    latest_bifrost_parsed = semver(latest_bifrost.version)
    current_go = max(map(go_version, compatibility.go_versions))
    resolved_revisions: dict[str, str] = {}
    resolved_go: dict[str, str] = {}

    def resolve_release(release: BifrostRelease) -> tuple[str, str]:
        revision = resolved_revisions.get(release.tag)
        if revision is None:
            revision = resolve_bifrost_revision(release.tag)
            resolved_revisions[release.tag] = revision
        requirement = resolved_go.get(revision)
        if requirement is None:
            requirement = fetch_bifrost_go_requirement(revision)
            resolved_go[revision] = requirement
        return revision, requirement

    reasons: list[str] = []
    variant_results: list[dict[str, Any]] = []
    for variant in compatibility.variants:
        for host in variant["tested_hosts"]:
            version = host["version"]
            qualified_revision = host["revision"]
            qualified_go = host["go"]
            release = stable_releases.get(version)
            result = {
                "range_id": variant["id"],
                "compatibility_range": variant["compatibility_range"],
                "version": version,
                "qualified_revision": qualified_revision,
                "qualified_go": qualified_go,
                "tag": release.tag if release is not None else None,
                "observed_revision": None,
                "observed_go": None,
                "status": "missing" if release is None else "checked",
            }
            if release is None:
                reasons.append(
                    f"tested Bifrost {version} for range {variant['id']} "
                    "has no stable upstream transport tag"
                )
                variant_results.append(result)
                continue
            observed_revision, observed_go = resolve_release(release)
            result["observed_revision"] = observed_revision
            result["observed_go"] = observed_go
            if observed_revision != qualified_revision:
                reasons.append(
                    f"Bifrost {version} tag resolves to revision {observed_revision[:12]}, "
                    f"not the qualified {qualified_revision[:12]}"
                )
            if observed_go != qualified_go:
                reasons.append(
                    f"Bifrost {version} declares Go {observed_go}, "
                    f"not the qualified {qualified_go}"
                )
            series_release = latest_go_release(go_payload, go_version(qualified_go)[:2])
            if series_release is not None and series_release.parsed > go_version(
                qualified_go
            ):
                reasons.append(
                    f"a newer Go patch release is available for Bifrost {version} "
                    f"({series_release.version})"
                )
            variant_results.append(result)

    candidate: dict[str, str] | None = None
    if latest_bifrost_parsed > current_bifrost:
        candidate_revision, candidate_go_requirement = resolve_release(latest_bifrost)
        candidate = {
            "version": latest_bifrost.version,
            "tag": latest_bifrost.tag,
            "release_url": latest_bifrost.url,
            "revision": candidate_revision,
            "revision_url": commit_url(candidate_revision),
            "go_requirement": candidate_go_requirement,
            "go_mod_url": go_mod_url(candidate_revision),
        }
    if latest_bifrost_parsed > current_bifrost:
        reasons.append(
            f"newer Bifrost transport release is available ({latest_bifrost.version})"
        )
    if latest_go.parsed > current_go:
        reasons.append(f"newer stable Go release is available ({latest_go.version})")
    if mismatches:
        reasons.append("repository references contain stale single-version assumptions")

    result: dict[str, Any] = {
        "current": {
            "ranges": [
                {
                    "id": variant["id"],
                    "compatibility_range": variant["compatibility_range"],
                    "build_version": variant["bifrost"]["version"],
                    "build_revision": variant["bifrost"]["revision"],
                    "go": variant["toolchain"]["go"],
                    "tested_hosts": variant["tested_hosts"],
                }
                for variant in compatibility.variants
            ],
        },
        "latest_bifrost": latest_bifrost.version,
        "latest_go": latest_go.version,
        "current_series_go": current_series_go.version if current_series_go else None,
        "variants": variant_results,
        "candidate": candidate,
        "mismatches": mismatches,
        "reasons": reasons,
        "issue": "not_needed",
    }
    if not reasons:
        return result

    body = review_body(
        compatibility,
        latest_bifrost,
        latest_go,
        current_series_go,
        candidate,
        reasons,
        mismatches,
        variant_results,
    )
    existing = open_review_issue(issue_pages(repo))
    if existing is not None:
        result["issue"] = "exists"
        if create_review_issue:
            ensure_label(repo)
            update_issue(repo, existing, body)
            result["issue"] = "updated"
        return result
    if create_review_issue:
        ensure_label(repo)
        create_issue(repo, body)
        result["issue"] = "created"
    else:
        result["issue"] = "review_required"
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY"))
    parser.add_argument("--create-issue", action="store_true")
    args = parser.parse_args(argv)
    try:
        result = monitor(args.repo, args.create_issue)
    except Exception:  # CLI boundary: never echo remote errors, URLs or credentials.
        print(json.dumps({"status": "error", "error": "bifrost_monitor_failed"}))
        return 1
    print(json.dumps({"status": "ok", **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
