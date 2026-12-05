"""Local image discovery uses container-engine JSON, never image inspection."""

import json
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_guardian.tray import sandbox_dialog


@pytest.fixture(autouse=True)
def isolated_engine(monkeypatch):
    monkeypatch.setenv("CONTAINER_ENGINE", "podman")


@pytest.mark.parametrize(
    "records",
    [
        [
            {
                "Id": "synthetic-image-id",
                "RepoTags": None,
                "Names": ["localhost/ai-guardian:dev", "localhost/ai-guardian:latest"],
                "Created": 1795500923,
                "CreatedAt": "2026-11-24T06:15:23Z",
                "Labels": {"ai-guardian.support-image": "true"},
            }
        ],
        [
            {
                "Repository": "localhost/ai-guardian",
                "Tag": tag,
                "CreatedAt": "2026-11-24T06:15:23Z",
            }
            for tag in ("dev", "latest")
        ],
    ],
    ids=["podman-image-list-array", "docker-image-list-json-lines"],
)
def test_local_image_choices_parse_real_engine_shapes(monkeypatch, records):
    output = (
        json.dumps(records)
        if "Names" in records[0]
        else "\n".join(json.dumps(record) for record in records)
    )
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=output))
    monkeypatch.setattr(sandbox_dialog.subprocess, "run", run)

    assert sandbox_dialog._local_image_choices() == [
        ("localhost/ai-guardian:dev", "2026-11-24T06:15:23Z"),
        ("localhost/ai-guardian:latest", "2026-11-24T06:15:23Z"),
    ]
    assert run.call_args.args[0] == [
        "podman",
        "image",
        "ls",
        "--filter",
        "label=ai-guardian.support-image=true",
        "--format",
        "json",
    ]


def test_local_image_choices_skip_dangling_and_deduplicate(monkeypatch):
    output = [
        {"Names": ["<none>:<none>", "localhost/ai-guardian:dev"], "CreatedAt": ""},
        {"Repository": "localhost/ai-guardian", "Tag": "dev"},
        {"Repository": "localhost/ai-guardian", "Tag": "<none>"},
        {"Names": None, "RepoTags": None, "Id": "dangling"},
    ]
    monkeypatch.setattr(
        sandbox_dialog.subprocess,
        "run",
        Mock(return_value=SimpleNamespace(returncode=0, stdout=json.dumps(output))),
    )
    assert sandbox_dialog._local_image_choices() == [("localhost/ai-guardian:dev", "")]


@pytest.mark.parametrize("output", ["[]", "", "null"])
def test_successfully_empty_image_store(monkeypatch, output):
    monkeypatch.setattr(
        sandbox_dialog.subprocess,
        "run",
        Mock(return_value=SimpleNamespace(returncode=0, stdout=output)),
    )
    assert sandbox_dialog._local_image_choices() == []


@pytest.mark.parametrize(
    "output", ["not JSON", "{}", "[null]", '[{"Names":"invalid"}]']
)
def test_invalid_image_list_is_not_reported_as_empty(monkeypatch, output):
    monkeypatch.setattr(
        sandbox_dialog.subprocess,
        "run",
        Mock(return_value=SimpleNamespace(returncode=0, stdout=output)),
    )
    with pytest.raises(RuntimeError, match="invalid image-list JSON"):
        sandbox_dialog._local_image_choices()


@pytest.mark.parametrize(
    "failure, expected",
    [
        (FileNotFoundError("private-path"), "not available"),
        (OSError("private-detail"), "could not be started"),
        (subprocess.TimeoutExpired("private-command", 10), "timed out"),
        (
            SimpleNamespace(
                returncode=125, stdout="private-output", stderr="private-detail"
            ),
            "exit 125",
        ),
    ],
)
def test_engine_failures_are_safe_and_do_not_query_another_engine(
    monkeypatch, failure, expected
):
    run = Mock()
    if isinstance(failure, Exception):
        run.side_effect = failure
    else:
        run.return_value = failure
    monkeypatch.setattr(sandbox_dialog.subprocess, "run", run)
    with pytest.raises(RuntimeError, match=expected) as error:
        sandbox_dialog._local_image_choices()
    assert "private" not in str(error.value)
    assert run.call_count == 1


def test_explicit_engine_and_creation_default_are_preserved(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="[]"))
    monkeypatch.setattr(sandbox_dialog.subprocess, "run", run)
    sandbox_dialog._local_image_choices(container_engine="docker")
    assert run.call_args.args[0][0] == "docker"
    monkeypatch.delenv("CONTAINER_ENGINE")
    sandbox_dialog._local_image_choices()
    assert run.call_args.args[0][0] == "podman"
