#!/usr/bin/env python3
"""Read-only LiteLLM release discovery with serialized, deduplicated review issues."""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from pathlib import Path
from typing import Any

REPOSITORY = "RedHatProductSecurity/ai-guardian"
PYPI_ENDPOINT = "https://pypi.org/pypi/litellm/json"
RELEASE_URL = "https://pypi.org/project/litellm/{version}/"
COMPATIBILITY_PATH = (
    Path(__file__).resolve().parents[1]
    / "src/ai_guardian/middleware/litellm/compatibility.json"
)
STABLE = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", re.ASCII)
# Known non-stable PEP 440 forms are ignored, not mistaken for stable releases.
NON_STABLE = re.compile(
    r"[0-9]+(?:\.[0-9]+)*(?:(?:a|b|rc|\.dev|\.post)[0-9]+)"
    r"(?:\.dev[0-9]+)?(?:\+[a-zA-Z0-9.]+)?",
    re.ASCII,
)


def stable_version(value: Any) -> tuple[int, int, int]:
    """Accept only canonical three-component stable semantic versions."""
    if not isinstance(value, str) or len(value) > 64:
        raise ValueError("invalid_version")
    match = STABLE.fullmatch(value)
    if match is None:
        raise ValueError("invalid_version")
    major, minor, patch = match.groups()
    return int(major), int(minor), int(patch)


def read_pin(path: Path = COMPATIBILITY_PATH) -> str:
    metadata = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(metadata, dict) or metadata.get("runtime") != "litellm":
        raise ValueError("invalid_metadata")
    pin = metadata.get("runtime_version")
    if not isinstance(pin, str):
        raise ValueError("invalid_metadata")
    stable_version(pin)
    return pin


def latest_stable(payload: Any) -> str:
    """Select the highest exact stable release with at least one non-yanked file."""
    if not isinstance(payload, dict) or not isinstance(payload.get("releases"), dict):
        raise ValueError("invalid_releases")
    candidates = []
    for version, files in payload["releases"].items():
        if not isinstance(version, str) or len(version) > 64:
            raise ValueError("invalid_version")
        if NON_STABLE.fullmatch(version):
            continue
        parsed = stable_version(version)
        if not isinstance(files, list):
            raise ValueError("invalid_release_files")
        for item in files:
            if not isinstance(item, dict) or type(item.get("yanked")) is not bool:
                raise ValueError("invalid_release_files")
        if any(not item["yanked"] for item in files):
            candidates.append((parsed, version))
    if not candidates:
        raise ValueError("no_stable_release")
    return max(candidates)[1]


def issue_title(version: str) -> str:
    stable_version(version)
    return f"LiteLLM compatibility review: {version}"


def issue_exists(pages: Any, title: str) -> bool:
    """Validate all pages before deciding; malformed API data must never mean absent."""
    if not isinstance(pages, list) or not pages:
        raise ValueError("invalid_issue_pages")
    found = False
    for page in pages:
        if not isinstance(page, list):
            raise ValueError("invalid_issue_page")
        for issue in page:
            if not isinstance(issue, dict) or not isinstance(issue.get("title"), str):
                raise ValueError("invalid_issue")
            if "pull_request" not in issue and issue["title"] == title:
                found = True
    return found


def review_body(current: str, latest: str) -> str:
    stable_version(current)
    stable_version(latest)
    return f"""## Review required

Upstream published [LiteLLM {latest}]({RELEASE_URL.format(version=latest)}), newer than the qualified exact pin {current}.

- [ ] Review the exact version pin and compatibility metadata together.
- [ ] Verify the upstream license, including separately licensed enterprise code.
- [ ] Test native default-on hooks, denial terminality, retries and fallbacks.
- [ ] Test bounded streams, withheld replay, malformed responses and daemon failures.
- [ ] Qualify the installed wheel and deployed proxy/container using synthetic local providers.
- [ ] Verify package/container provenance and exact-version qualification evidence.
- [ ] Update compatibility documentation and advertised scope only after qualification passes.

This monitor does not update pins, publish artifacts, or establish compatibility.
Do not use live credentials or live providers for review tests.
"""


def validated_repo(value: str | None) -> str:
    if value != REPOSITORY:
        raise ValueError("invalid_repository")
    return REPOSITORY


def github(arguments: list[str]) -> str:
    result = subprocess.run(
        ["gh", *arguments],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return result.stdout


def fetch_releases() -> Any:
    # Never follow a remote redirect to a different, unreviewed endpoint.
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(NoRedirect())
    with opener.open(PYPI_ENDPOINT, timeout=30) as response:
        data = response.read(16 * 1024 * 1024 + 1)
    if len(data) > 16 * 1024 * 1024:
        raise ValueError("release_response_too_large")
    return json.loads(data)


def monitor(repo: str, create_issue: bool = False) -> dict[str, Any]:
    repo = validated_repo(repo)
    current = read_pin()
    latest = latest_stable(fetch_releases())
    newer = stable_version(latest) > stable_version(current)
    result = {
        "current": current,
        "latest": latest,
        "newer": newer,
        "issue": "not_needed",
    }
    if not newer:
        return result
    title = issue_title(latest)
    pages = json.loads(
        github(
            [
                "api",
                "--hostname",
                "github.com",
                "--paginate",
                "--slurp",
                f"repos/{repo}/issues?state=all&per_page=100",
            ]
        )
    )
    if issue_exists(pages, title):
        result["issue"] = "exists"
    elif create_issue:
        # No retries: a failed/uncertain creation may already have published an issue.
        github(
            [
                "issue",
                "create",
                "--repo",
                f"https://github.com/{repo}",
                "--title",
                title,
                "--body",
                review_body(current, latest),
            ]
        )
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
        print(json.dumps({"status": "error", "error": "litellm_monitor_failed"}))
        return 1
    print(json.dumps({"status": "ok", **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
