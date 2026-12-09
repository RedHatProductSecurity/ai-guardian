"""Synthetic Bifrost/Go release and issue contracts; never use live credentials."""

from __future__ import annotations

import base64
import importlib.util
import json
import subprocess
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts/check_bifrost_compatibility.py"
SPEC = importlib.util.spec_from_file_location("bifrost_monitor", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
monitor = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = monitor
SPEC.loader.exec_module(monitor)


def _write_contract(
    root: Path,
    *,
    version: str = "2.6.0",
    revision: str = "a" * 40,
    go: str = "1.27.4",
    mismatch: bool = False,
) -> None:
    module = root / "go/bifrost-middleware"
    module.mkdir(parents=True)
    hosts = [
        (version, revision),
        ("2.7.0", "b" * 40),
        ("2.8.0", "c" * 40),
        ("2.9.0", "d" * 40),
    ]
    build_revision = revision
    variants = [
        {
            "id": "test-range",
            "compatibility_range": ">=2.6.0,<=2.9.0",
            "bifrost": {
                "version": "2.6.0",
                "revision": build_revision,
                "hook_contract": "PreLLMHook/PostLLMHook/PreMCPHook/PostMCPHook/HTTPTransportStreamChunkHook",
                "build_mode": "dynamic-plugin",
            },
            "toolchain": {"go": go},
            "tested_hosts": [
                {"version": host_version, "revision": host_revision, "go": go}
                for host_version, host_revision in hosts
            ],
            "platforms": [
                {
                    "os": "linux",
                    "architecture": architecture,
                    "libc": "glibc",
                    "artifact": f"ai-guardian-bifrost-range-2.6.0-2.9.0-r{build_revision}-go{go}-linux-{architecture}.so",
                }
                for architecture in ("amd64", "arm64")
            ],
            "unsupported": [],
            "runtime_requirements": ["test requirement"],
        }
    ]
    (module / "compatibility.json").write_text(
        json.dumps(
            {
                "plugin": "ai-guardian-bifrost",
                "schema_version": 3,
                "source_repository": "maximhq/bifrost",
                "variants": variants,
            }
        )
    )
    (module / "go.mod").write_text(f"module example\n\ngo {go}\n")
    workflows = root / ".github/workflows"
    workflows.mkdir(parents=True)
    for name in ("bifrost-build.yml", "bifrost-runtime-contract.yml"):
        (workflows / name).write_text(
            "variants: matrix\n" "validate_compatibility: true\n"
        )
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    nightly = "BIFROST_VARIANTS = ()\n"
    if mismatch:
        nightly += 'GO_VERSION = "1.27.3"\n'
    (scripts / "nightly_rc.py").write_text(nightly)


def _bifrost_payload(*versions: str):
    return [
        {
            "tag_name": f"transports/v{version}",
            "html_url": f"https://github.com/maximhq/bifrost/releases/tag/transports/v{version}",
            "draft": False,
            "prerelease": False,
        }
        for version in versions
    ]


def _go_payload(*versions: str):
    return [{"version": f"go{version}", "stable": True} for version in versions]


def test_latest_bifrost_release_ignores_other_components_and_prereleases():
    payload = _bifrost_payload("2.5.0", "2.8.0")
    payload.extend(
        [
            {
                "tag_name": "transports/v9.0.0-rc1",
                "html_url": "https://github.com/maximhq/bifrost/releases/tag/rc",
                "draft": False,
                "prerelease": True,
            },
            {"tag_name": "core/v9.0.0", "html_url": "https://example.invalid"},
        ]
    )
    latest = monitor.latest_bifrost_release(payload)
    assert latest.version == "2.8.0"
    assert latest.tag == "transports/v2.8.0"


def test_latest_go_release_includes_patch_updates_and_ignores_unstable():
    payload = _go_payload("1.27.4", "1.27.5", "1.28.0")
    payload.append({"version": "go1.29rc1", "stable": False})
    assert monitor.latest_go_release(payload).version == "1.28.0"
    assert monitor.latest_go_release(payload, (1, 27)).version == "1.27.5"


@pytest.mark.parametrize(
    "payload",
    [[], {}, [{"version": "go1.27.4"}], [{"version": "go1.27rc1", "stable": True}]],
)
def test_malformed_or_empty_go_release_data_fails_closed(payload):
    with pytest.raises(ValueError):
        monitor.latest_go_release(payload)


def test_read_contract_and_reference_validation(tmp_path):
    _write_contract(tmp_path)
    compatibility = monitor.read_contract(tmp_path)
    assert compatibility.versions == ("2.6.0", "2.7.0", "2.8.0", "2.9.0")
    assert compatibility.revisions == ("a" * 40, "b" * 40, "c" * 40, "d" * 40)
    assert monitor.validate_references(tmp_path, compatibility) == []


def test_reference_validation_reports_drift(tmp_path):
    _write_contract(tmp_path, mismatch=True)
    compatibility = monitor.read_contract(tmp_path)
    mismatches = monitor.validate_references(tmp_path, compatibility)
    assert mismatches == ["scripts/nightly_rc.py: contains a single-version pin"]


def test_resolve_annotated_tag_and_read_candidate_go_requirement(monkeypatch):
    revision = "b" * 40
    tag_sha = "c" * 40
    go_mod = "module github.com/maximhq/bifrost/core\n\ngo 1.28.0\n"

    def github(arguments):
        endpoint = arguments[-1]
        if "/git/ref/tags/" in endpoint:
            return json.dumps({"object": {"type": "tag", "sha": tag_sha}})
        if endpoint.endswith(f"/git/tags/{tag_sha}"):
            return json.dumps({"object": {"type": "commit", "sha": revision}})
        if "/contents/core/go.mod?ref=" in endpoint:
            return json.dumps(
                {
                    "encoding": "base64",
                    "content": base64.b64encode(go_mod.encode()).decode(),
                }
            )
        raise AssertionError(arguments)

    monkeypatch.setattr(monitor, "github", github)
    assert monitor.resolve_bifrost_revision("transports/v2.8.0") == revision
    assert monitor.fetch_bifrost_go_requirement(revision) == "1.28.0"


def _monitor_fixture(monkeypatch, *, latest_bifrost="2.5.0", latest_go="1.27.4"):
    versions = ["2.6.0", "2.7.0", "2.8.0", "2.9.0"]
    if latest_bifrost not in versions:
        versions.append(latest_bifrost)
    monkeypatch.setattr(
        monitor,
        "fetch_bifrost_releases",
        Mock(return_value=_bifrost_payload(*versions)),
    )
    monkeypatch.setattr(
        monitor, "fetch_go_releases", Mock(return_value=_go_payload(latest_go))
    )
    revisions = {
        "2.6.0": "172617bb045c6f43d697843c115e64f0155ed143",
        "2.7.0": "d979e72f205e5ae445002af5cd60d37ee09d22da",
        "2.8.0": "310ffd6e4a27231083399c5f206b5ef8265f95e4",
        "2.9.0": "0b3f2a6bef7a6fe52f31fd7a7bde524d96a9492e",
    }
    monkeypatch.setattr(
        monitor,
        "resolve_bifrost_revision",
        Mock(side_effect=lambda tag: revisions[tag.rsplit("/v", 1)[-1]]),
    )
    monkeypatch.setattr(
        monitor, "fetch_bifrost_go_requirement", Mock(return_value="1.27.4")
    )


def test_monitor_no_update_does_not_query_or_create_issue(monkeypatch):
    _monitor_fixture(monkeypatch)
    github = Mock(return_value="[[]]")
    monkeypatch.setattr(monitor, "github", github)
    result = monitor.monitor(monitor.REPOSITORY)
    assert result["issue"] == "not_needed"
    assert result["reasons"] == []
    github.assert_not_called()


def test_monitor_reports_bifrost_and_go_candidates_without_mutation(monkeypatch):
    _monitor_fixture(monkeypatch, latest_bifrost="3.0.0", latest_go="1.28.0")
    revision = "d" * 40
    monkeypatch.setattr(
        monitor, "resolve_bifrost_revision", Mock(return_value=revision)
    )
    monkeypatch.setattr(
        monitor, "fetch_bifrost_go_requirement", Mock(return_value="1.28.0")
    )
    github = Mock(return_value="[[]]")
    monkeypatch.setattr(monitor, "github", github)
    result = monitor.monitor(monitor.REPOSITORY)
    assert result["issue"] == "review_required"
    assert result["candidate"]["revision"] == revision
    assert any("Bifrost" in reason for reason in result["reasons"])
    assert any("Go" in reason for reason in result["reasons"])
    assert github.call_count == 1


def test_monitor_checks_each_supported_bifrost_tag_independently(monkeypatch):
    _monitor_fixture(monkeypatch, latest_bifrost="2.9.0")
    current_29 = "0b3f2a6bef7a6fe52f31fd7a7bde524d96a9492e"
    monkeypatch.setattr(
        monitor,
        "resolve_bifrost_revision",
        Mock(
            side_effect=lambda tag: ("d" * 40 if tag.endswith("v2.6.0") else current_29)
        ),
    )
    monkeypatch.setattr(
        monitor, "fetch_bifrost_go_requirement", Mock(return_value="1.27.4")
    )
    monkeypatch.setattr(monitor, "github", Mock(return_value="[[]]"))

    result = monitor.monitor(monitor.REPOSITORY)

    assert any("Bifrost 2.6.0 tag resolves" in reason for reason in result["reasons"])
    lower = next(item for item in result["variants"] if item["version"] == "2.6.0")
    assert lower["observed_revision"] == "d" * 40
    assert lower["qualified_revision"] != lower["observed_revision"]


def test_monitor_creates_one_stable_review_issue(monkeypatch):
    _monitor_fixture(monkeypatch, latest_bifrost="3.0.0")
    revision = "d" * 40
    monkeypatch.setattr(
        monitor, "resolve_bifrost_revision", Mock(return_value=revision)
    )
    monkeypatch.setattr(
        monitor, "fetch_bifrost_go_requirement", Mock(return_value="1.27.4")
    )
    github = Mock(side_effect=["[[]]", "", ""])
    monkeypatch.setattr(monitor, "github", github)
    result = monitor.monitor(monitor.REPOSITORY, True)
    assert result["issue"] == "created"
    assert github.call_args_list[1].args[0][:3] == [
        "label",
        "create",
        monitor.ISSUE_LABEL,
    ]
    create = github.call_args_list[2].args[0]
    assert create[:5] == [
        "issue",
        "create",
        "--repo",
        f"https://github.com/{monitor.REPOSITORY}",
        "--title",
    ]
    assert create[5] == monitor.ISSUE_TITLE
    assert monitor.ISSUE_LABEL in create


def test_monitor_updates_existing_review_issue_without_creating_another(monkeypatch):
    _monitor_fixture(monkeypatch, latest_bifrost="3.0.0")
    revision = "d" * 40
    monkeypatch.setattr(
        monitor, "resolve_bifrost_revision", Mock(return_value=revision)
    )
    monkeypatch.setattr(
        monitor, "fetch_bifrost_go_requirement", Mock(return_value="1.27.4")
    )
    github = Mock(
        side_effect=[
            json.dumps([[{"number": 42, "title": monitor.ISSUE_TITLE}]]),
            "",
            "",
        ]
    )
    monkeypatch.setattr(monitor, "github", github)
    result = monitor.monitor(monitor.REPOSITORY, True)
    assert result["issue"] == "updated"
    edit = github.call_args_list[2].args[0]
    assert edit[:5] == [
        "issue",
        "edit",
        "42",
        "--repo",
        f"https://github.com/{monitor.REPOSITORY}",
    ]
    assert "--add-label" in edit


def test_monitor_does_not_retry_uncertain_issue_creation(monkeypatch):
    _monitor_fixture(monkeypatch, latest_bifrost="3.0.0")
    revision = "d" * 40
    monkeypatch.setattr(
        monitor, "resolve_bifrost_revision", Mock(return_value=revision)
    )
    monkeypatch.setattr(
        monitor, "fetch_bifrost_go_requirement", Mock(return_value="1.27.4")
    )
    github = Mock(side_effect=["[[]]", subprocess.TimeoutExpired("gh", 120)])
    monkeypatch.setattr(monitor, "github", github)
    with pytest.raises(subprocess.TimeoutExpired):
        monitor.monitor(monitor.REPOSITORY, True)
    assert github.call_count == 2


def test_cli_distinguishes_api_failure_from_no_update(monkeypatch, capsys):
    monkeypatch.setattr(
        monitor, "read_contract", Mock(side_effect=RuntimeError("secret"))
    )
    assert monitor.main(["--repo", monitor.REPOSITORY]) == 1
    assert json.loads(capsys.readouterr().out) == {
        "status": "error",
        "error": "bifrost_monitor_failed",
    }


def test_workflow_keeps_monthly_manual_review_only_contract():
    workflow = (
        ROOT / ".github/workflows/bifrost-compatibility-monitor.yml"
    ).read_text()
    assert 'cron: "0 9 1 * *"' in workflow
    assert "workflow_dispatch:" in workflow
    assert "contents: read\n  issues: write" in workflow
    assert (
        "group: bifrost-compatibility-monitor\n  cancel-in-progress: false" in workflow
    )
    assert (
        "python scripts/check_bifrost_compatibility.py "
        "--repo RedHatProductSecurity/ai-guardian --create-issue"
    ) in workflow
    assert "gh issue create" not in workflow
    assert "steps." not in workflow
