"""Synthetic release and GitHub contracts; never access providers or create issues."""

from __future__ import annotations

import importlib.util
import json
import subprocess
from pathlib import Path
from unittest.mock import Mock

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts/check_litellm_compatibility.py"
SPEC = importlib.util.spec_from_file_location("litellm_monitor", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
monitor = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(monitor)


def releases(*versions):
    return {"releases": {version: [{"yanked": False}] for version in versions}}


@pytest.mark.parametrize(
    "value",
    [
        None,
        True,
        123,
        "1.2",
        "v1.2.3",
        "01.2.3",
        "1.2.3\n",
        "1.2.3;sh",
        "1.2.3+local",
        "1.2.3rc1",
        "1.2.3.dev1",
        "1.2.3.post1",
        "1." + "9" * 65 + ".0",
    ],
)
def test_reject_noncanonical_stable_versions(value):
    with pytest.raises(ValueError):
        monitor.stable_version(value)


def test_stable_numeric_order_and_nonstable_yanked_empty_exclusion():
    payload = releases(
        "1.9.0",
        "1.112.2",
        "1.113.0rc1",
        "9.0.0.dev1",
        "8.0.0a1",
        "7.0.0b2",
        "6.0.0.post1",
    )
    payload["releases"]["5.0.0"] = [{"yanked": True}]
    payload["releases"]["4.0.0"] = []
    payload["releases"]["1.112.3"] = [{"yanked": True}, {"yanked": False}]
    assert monitor.latest_stable(payload) == "1.112.3"


@pytest.mark.parametrize(
    "payload",
    [
        {},
        [],
        {"releases": []},
        releases("bad-version"),
        releases("01.2.3"),
        releases("1.2.3\n"),
        releases("9.0.0.dev1"),
        {"releases": {"1.2.3": []}},
        {"releases": {"1.2.3": [{"yanked": True}]}},
        {"releases": {"1.2.3": [{"yanked": "false"}]}},
        {"releases": {"1.2.3": [{}]}},
        {"releases": {"1.2.3": None}},
        {"releases": {"1.2.3": [None]}},
    ],
)
def test_bad_or_no_stable_release_fails(payload):
    with pytest.raises(ValueError):
        monitor.latest_stable(payload)


def test_pin_read_exact_metadata(tmp_path):
    path = tmp_path / "compatibility.json"
    path.write_text(json.dumps({"runtime": "litellm", "runtime_version": "1.112.2"}))
    assert monitor.read_pin(path) == "1.112.2"


@pytest.mark.parametrize(
    "data",
    [
        "bad json",
        "[]",
        "{}",
        '{"runtime":"other","runtime_version":"1.112.2"}',
        '{"runtime":"litellm","runtime_version":"1.112.2rc1"}',
        '{"runtime":"litellm","runtime_version":null}',
    ],
)
def test_pin_failure(tmp_path, data):
    path = tmp_path / "compatibility.json"
    path.write_text(data)
    with pytest.raises(ValueError):
        monitor.read_pin(path)


def test_missing_pin_fails(tmp_path):
    with pytest.raises(OSError):
        monitor.read_pin(tmp_path / "missing")


def test_issue_exact_title_all_pages_closed_and_pr_exclusion():
    title = monitor.issue_title("1.113.0")
    first = [{"title": "unrelated"}] * 100
    assert monitor.issue_exists([first, [{"title": title, "state": "closed"}]], title)
    assert not monitor.issue_exists(
        [[{"title": title + "rc1"}, {"title": title, "pull_request": {}}], []], title
    )


@pytest.mark.parametrize(
    "pages",
    [
        [],
        {},
        [None],
        [[{}]],
        [[{"title": None}]],
        [[{"title": "match"}], {"message": "API error"}],
    ],
)
def test_malformed_issue_data_never_means_absent(pages):
    with pytest.raises(ValueError):
        monitor.issue_exists(pages, "match")


@pytest.fixture
def setup_monitor(monkeypatch):
    monkeypatch.setattr(monitor, "read_pin", Mock(return_value="1.112.2"))
    monkeypatch.setattr(
        monitor, "fetch_releases", Mock(return_value=releases("1.113.0"))
    )
    github = Mock(return_value="[[]]")
    monkeypatch.setattr(monitor, "github", github)
    return github


@pytest.mark.parametrize("latest", ["1.112.2", "1.111.9"])
def test_no_update_never_calls_github(setup_monitor, latest):
    monitor.fetch_releases.return_value = releases(latest)
    assert monitor.monitor(monitor.REPOSITORY, True)["issue"] == "not_needed"
    setup_monitor.assert_not_called()


def test_readonly_default_and_fixed_github_pagination(setup_monitor):
    assert monitor.monitor(monitor.REPOSITORY)["issue"] == "review_required"
    setup_monitor.assert_called_once_with(
        [
            "api",
            "--hostname",
            "github.com",
            "--paginate",
            "--slurp",
            f"repos/{monitor.REPOSITORY}/issues?state=all&per_page=100",
        ]
    )


def test_duplicate_on_later_page_never_creates(setup_monitor):
    setup_monitor.return_value = json.dumps(
        [
            [{"title": "other"}] * 100,
            [{"title": monitor.issue_title("1.113.0"), "state": "closed"}],
        ]
    )
    assert monitor.monitor(monitor.REPOSITORY, True)["issue"] == "exists"
    assert setup_monitor.call_count == 1


def test_creates_one_exact_review_issue_with_safe_vector(setup_monitor):
    assert monitor.monitor(monitor.REPOSITORY, True)["issue"] == "created"
    assert setup_monitor.call_count == 2
    args = setup_monitor.call_args.args[0]
    assert args[:5] == [
        "issue",
        "create",
        "--repo",
        f"https://github.com/{monitor.REPOSITORY}",
        "--title",
    ]
    assert args[5] == "LiteLLM compatibility review: 1.113.0"
    assert args[6] == "--body"
    body = args[7]
    for required in (
        "https://pypi.org/project/litellm/1.113.0/",
        "1.112.2",
        "license",
        "native",
        "retries",
        "streams",
        "installed wheel",
        "provenance",
        "documentation",
        "live credentials",
    ):
        assert required in body


@pytest.mark.parametrize(
    "failure",
    [
        subprocess.CalledProcessError(1, "gh"),
        subprocess.TimeoutExpired("gh", 120),
        ValueError("invalid json"),
    ],
)
def test_lookup_failure_never_creates(setup_monitor, failure):
    setup_monitor.side_effect = failure
    with pytest.raises(type(failure)):
        monitor.monitor(monitor.REPOSITORY, True)
    assert setup_monitor.call_count == 1


def test_malformed_api_error_never_creates(setup_monitor):
    setup_monitor.return_value = '{"message":"error"}'
    with pytest.raises(ValueError):
        monitor.monitor(monitor.REPOSITORY, True)
    assert setup_monitor.call_count == 1


def test_uncertain_creation_is_not_retried(setup_monitor):
    setup_monitor.side_effect = ["[[]]", subprocess.TimeoutExpired("gh", 120)]
    with pytest.raises(subprocess.TimeoutExpired):
        monitor.monitor(monitor.REPOSITORY, True)
    assert setup_monitor.call_count == 2


@pytest.mark.parametrize(
    "repo",
    [
        None,
        "",
        "other/project",
        "--help",
        "RedHatProductSecurity/ai-guardian;sh",
        "https://github.com/RedHatProductSecurity/ai-guardian",
    ],
)
def test_reject_unapproved_repositories_before_network(setup_monitor, repo):
    with pytest.raises(ValueError):
        monitor.monitor(repo, True)
    monitor.fetch_releases.assert_not_called()
    setup_monitor.assert_not_called()


def test_github_subprocess_has_no_shell_and_captures_output(monkeypatch):
    run = Mock(return_value=Mock(stdout="[[]]"))
    monkeypatch.setattr(monitor.subprocess, "run", run)
    assert monitor.github(["api", "endpoint"]) == "[[]]"
    run.assert_called_once_with(
        ["gh", "api", "endpoint"],
        check=True,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_fetch_uses_fixed_endpoint(monkeypatch):
    response = Mock()
    response.read.return_value = b'{"releases":{}}'
    context = Mock()
    context.__enter__ = Mock(return_value=response)
    context.__exit__ = Mock(return_value=False)
    opener = Mock()
    opener.open.return_value = context
    monkeypatch.setattr(
        monitor.urllib.request, "build_opener", Mock(return_value=opener)
    )
    assert monitor.fetch_releases() == {"releases": {}}
    opener.open.assert_called_once_with(
        "https://pypi.org/pypi/litellm/json", timeout=30
    )


def test_fetch_rejects_redirects_and_oversized_responses(monkeypatch):
    response = Mock()
    response.read.return_value = b"x" * (16 * 1024 * 1024 + 1)
    context = Mock()
    context.__enter__ = Mock(return_value=response)
    context.__exit__ = Mock(return_value=False)
    opener = Mock()
    opener.open.return_value = context
    build = Mock(return_value=opener)
    monkeypatch.setattr(monitor.urllib.request, "build_opener", build)
    with pytest.raises(ValueError, match="release_response_too_large"):
        monitor.fetch_releases()
    handler = build.call_args.args[0]
    assert (
        handler.redirect_request(None, None, 302, "Found", {}, "https://example.com")
        is None
    )


def test_pin_read_failure_stops_before_network(setup_monitor, capsys):
    monitor.read_pin.side_effect = OSError("private path")
    assert monitor.main(["--repo", monitor.REPOSITORY, "--create-issue"]) == 1
    monitor.fetch_releases.assert_not_called()
    setup_monitor.assert_not_called()
    assert "private" not in capsys.readouterr().out


def test_cli_requires_explicit_or_valid_environment_repo(
    setup_monitor, monkeypatch, capsys
):
    monkeypatch.setenv("GITHUB_REPOSITORY", "attacker/project")
    assert monitor.main([]) == 1
    setup_monitor.assert_not_called()
    monkeypatch.setenv("GITHUB_REPOSITORY", monitor.REPOSITORY)
    assert monitor.main([]) == 0
    assert len(capsys.readouterr().out.splitlines()) == 2


def test_cli_safe_json_success(setup_monitor, capsys):
    assert monitor.main(["--repo", monitor.REPOSITORY]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output == {
        "status": "ok",
        "current": "1.112.2",
        "latest": "1.113.0",
        "newer": True,
        "issue": "review_required",
    }


def test_cli_sanitizes_arbitrary_errors(setup_monitor, capsys):
    setup_monitor.side_effect = RuntimeError(
        "private-token https://untrusted.example/private"
    )
    assert monitor.main(["--repo", monitor.REPOSITORY, "--create-issue"]) == 1
    captured = capsys.readouterr()
    assert json.loads(captured.out) == {
        "status": "error",
        "error": "litellm_monitor_failed",
    }
    assert not captured.err
    assert "private" not in captured.out


def test_workflow_schedule_permissions_concurrency_and_no_remote_shell():
    path = SCRIPT.parents[1] / ".github/workflows/litellm-compatibility-monitor.yml"
    workflow = path.read_text()
    assert 'cron: "15 9 1 * *"' in workflow
    assert "workflow_dispatch:" in workflow
    assert "contents: read\n  issues: write" in workflow
    assert (
        "group: litellm-compatibility-monitor\n  cancel-in-progress: false" in workflow
    )
    assert "--repo RedHatProductSecurity/ai-guardian --create-issue" in workflow
    assert "steps." not in workflow
    assert "upload-artifact" not in workflow
