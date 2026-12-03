"""Credential-free contracts for optional release documentation replacement.

All CLI, Git and publication I/O is mocked. Never contact a Google notebook.
"""

import json
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

SCRIPT_DIR = Path(__file__).resolve().parents[2] / "scripts"
sys.path.insert(0, str(SCRIPT_DIR))
import notebooklm_release as refresh_module
import release_helper

OLD_ID = "11111111-1111-4111-8111-111111111111"
NEW_ID = "22222222-2222-4222-8222-222222222222"
OTHER_ID = "33333333-3333-4333-8333-333333333333"
GENERATED_TEXT_ID = "44444444-4444-4444-8444-444444444444"
LICENSE_ID = "55555555-5555-4555-8555-555555555555"
NOTICE_ID = "66666666-6666-4666-8666-666666666666"
EXPORT = (
    b"# AI Guardian v1.2.3 - NotebookLM Release Source Set\n"
    b"Covered release: AI Guardian v1.2.3 (tag v1.2.3)\n"
    b"\nNotebookLM answers are AI-generated and may be inaccurate.\n"
    b"# Finalized release documentation\nVersion 1.2.3\n"
)
LICENSE = b"Apache License\n"
NOTICE = b"AI Guardian notice\n"


def source(source_id, title="notebooklm-export.md", status=2, **fields):
    return {
        "id": source_id,
        "title": title,
        "type": "uploaded_file",
        "url": None,
        "status": status,
        **fields,
    }


@pytest.fixture
def notebook_io(tmp_path, monkeypatch):
    """Model the audited nlm JSON interface, including mutations with lost replies."""
    repo = tmp_path / "checkout"
    repo.mkdir()
    common = repo / ".git"
    common.mkdir()
    io = SimpleNamespace(
        repo=repo,
        common=common,
        delete_id=OLD_ID,
        calls=[],
        sources=[source(OLD_ID), source(OTHER_ID, "unrelated-export.md")],
        version="nlm version 0.16.2\nYou are on the latest version.\n",
        help="NotebookLM Tools - Unified CLI for Google NotebookLM",
        auth="Authentication valid!\n  Profile: default\n  Account: private@example.invalid\n",
        export=EXPORT,
        license=LICENSE,
        notice=NOTICE,
        upload_ids={
            "notebooklm-export.md": NEW_ID,
            "LICENSE": LICENSE_ID,
            "NOTICE": NOTICE_ID,
        },
        uploaded_titles=[],
        failures={},
        outputs={},
        uploaded=False,
        deleted=False,
        status=2,
        title="AI Guardian",
        apply_rename=True,
        verify=Mock(),
    )

    def run(command, **kwargs):
        command = [str(item) for item in command]
        io.calls.append(command)
        assert kwargs.get("timeout", 0) > 0
        assert kwargs.get("cwd") == str(repo) or kwargs.get("cwd") == repo
        assert kwargs.get("stdin") == subprocess.DEVNULL
        if command[0] == "git":
            if "ls-tree" in command:
                path = command[-1]
                content = {
                    "docs/notebooklm-export.md": io.export,
                    "LICENSE": io.license,
                    "NOTICE": io.notice,
                }.get(path)
                if content is None:
                    return subprocess.CompletedProcess(command, 0, "", "")
                return subprocess.CompletedProcess(command, 0, f"{path}\n", "")
            if "show" in command:
                path = command[-1].split(":", 1)[1]
                if path == "docs/notebooklm-export.md":
                    content = io.export
                elif path == "LICENSE":
                    content = io.license
                elif path == "NOTICE":
                    content = io.notice
                else:
                    content = b""
                if path == "docs/notebooklm-export.md" and "export" in io.failures:
                    return subprocess.CompletedProcess(
                        command, 1, b"", b"private error"
                    )
                return subprocess.CompletedProcess(command, 0, content, b"")
            assert command[-1] == "--git-common-dir"
            return subprocess.CompletedProcess(command, 0, str(common) + "\n", "")

        assert command[0] == "/mock/bin/nlm"
        assert kwargs["capture_output"] is True
        assert kwargs["env"]["NOTEBOOKLM_DISABLE_HEADLESS_REFRESH"] == "1"
        assert kwargs["env"]["NLM_NO_COLOR"] == "1"
        args = command[1:]
        stage = args[0] if args[0].startswith("--") else " ".join(args[:2])
        if stage == "source add":
            io.uploaded = True
            uploaded_file = Path(args[args.index("--file") + 1])
            title = args[args.index("--title") + 1]
            assert title in io.upload_ids
            if title in {"LICENSE", "NOTICE"}:
                assert uploaded_file.suffix == ".txt"
            expected_content = {
                "notebooklm-export.md": io.export,
                "LICENSE": io.license,
                "NOTICE": io.notice,
            }[title]
            assert uploaded_file.read_bytes() == expected_content
            assert "--wait" in args and "--wait-timeout" in args and "--json" in args
            io.uploaded_titles.append(title)
            io.sources.append(
                source(
                    io.upload_ids[title],
                    title,
                    status=io.status,
                    type="generated_text",
                )
            )
        elif stage == "source delete":
            io.deleted = True
            assert args[2] in {
                io.delete_id,
                LICENSE_ID,
                NOTICE_ID,
            }
            assert "--confirm" in args and "--json" in args
            io.sources = [entry for entry in io.sources if entry["id"] != args[2]]
        elif stage == "notebook rename":
            assert args[2:4] == [refresh_module.NOTEBOOK_ID, "AI Guardian v1.2.3"]
            assert args[-2:] == ["--profile", "default"]
            assert (
                "--json" not in args
            ), "The audited notebook rename has no --json option"
            assert OLD_ID not in [entry["id"] for entry in io.sources]
            assert any(
                entry["id"] in {NEW_ID, LICENSE_ID, NOTICE_ID} and entry["status"] == 2
                for entry in io.sources
            )
            if io.apply_rename:
                io.title = args[3]
        elif stage == "notebook get":
            assert args[2:] == [
                refresh_module.NOTEBOOK_ID,
                "--json",
                "--profile",
                "default",
            ]
        if stage.startswith("source "):
            assert args[-2:] == ["--profile", "default"]
            if stage != "source delete":
                assert args[2] == refresh_module.NOTEBOOK_ID
        failure = io.failures.get(stage)
        if callable(failure):
            failure = failure()
        if isinstance(failure, BaseException):
            raise failure
        if failure:
            return subprocess.CompletedProcess(command, 1, failure, "private stderr")
        output = io.outputs.get(stage)
        if output is None:
            output = {
                "--version": io.version,
                "--help": io.help,
                "login --check": io.auth,
                "source list": json.dumps(io.sources),
                "source add": json.dumps(
                    {
                        "source_type": "file",
                        "source_id": (
                            io.upload_ids[io.uploaded_titles[-1]]
                            if io.uploaded_titles
                            else NEW_ID
                        ),
                        "title": (
                            io.uploaded_titles[-1]
                            if io.uploaded_titles
                            else "notebooklm-export.md"
                        ),
                    }
                ),
                "source delete": json.dumps(
                    {
                        "status": "success",
                        "deleted_source_ids": (
                            [args[2]] if len(args) > 2 else [io.delete_id]
                        ),
                        "deleted_count": 1,
                    }
                ),
                "notebook get": json.dumps(
                    {"notebook_id": refresh_module.NOTEBOOK_ID, "title": io.title}
                ),
                "notebook rename": "Renamed notebook (private output)",
            }[stage]
        return subprocess.CompletedProcess(command, 0, output, "")

    monkeypatch.setattr(refresh_module.subprocess, "run", run)
    monkeypatch.setattr(refresh_module.shutil, "which", lambda name: "/mock/bin/nlm")
    io.refresher = refresh_module.NotebookLMRefresher("1.2.3", str(repo), io.verify)
    original_inventory = refresh_module.NotebookLMRefresher._inventory

    def legacy_inventory(refresher):
        inventory = original_inventory(refresher)
        inventory["files"] = inventory["files"][:1]
        inventory["source_digests"] = {
            inventory["files"][0]["path"]: inventory["files"][0]["content"]
            and refresh_module.hashlib.sha256(
                inventory["files"][0]["content"]
            ).hexdigest()
        }
        inventory["inventory_digest"] = inventory["source_digests"][
            refresh_module.EXPORT_PATH
        ]
        return inventory

    io.actual_inventory = original_inventory.__get__(
        io.refresher, refresh_module.NotebookLMRefresher
    )
    monkeypatch.setattr(
        refresh_module.NotebookLMRefresher, "_inventory", legacy_inventory
    )
    return io


def mutations(io):
    return [
        call
        for call in io.calls
        if call[1:3] in (["source", "add"], ["source", "delete"])
    ]


def enable_multisource_inventory(io):
    io.refresher._inventory = io.actual_inventory


def test_multisource_refresh_uploads_tagged_export_license_and_notice(notebook_io):
    io = notebook_io
    enable_multisource_inventory(io)

    result = io.refresher.refresh()

    assert result.startswith("updated")
    assert io.uploaded_titles == ["notebooklm-export.md", "LICENSE", "NOTICE"]
    assert [entry["id"] for entry in io.sources] == [
        OTHER_ID,
        NEW_ID,
        LICENSE_ID,
        NOTICE_ID,
    ]
    add_indexes = [
        index for index, call in enumerate(io.calls) if call[1:3] == ["source", "add"]
    ]
    delete_indexes = [
        index
        for index, call in enumerate(io.calls)
        if call[1:3] == ["source", "delete"]
    ]
    assert len(add_indexes) == 3
    assert len(delete_indexes) == 1
    assert max(add_indexes) < delete_indexes[0]

    state = json.loads(
        (io.common / refresh_module.STATE_NAME).read_text(encoding="utf-8")
    )
    assert state["schema"] == 2
    assert [entry["title"] for entry in state["managed_sources"]] == [
        "notebooklm-export.md",
        "LICENSE",
        "NOTICE",
    ]
    assert "Apache License" not in json.dumps(state)
    assert io.refresher.refresh().startswith("updated")
    assert io.uploaded_titles == ["notebooklm-export.md", "LICENSE", "NOTICE"]
    assert sum(call[1:3] == ["source", "add"] for call in io.calls) == 3


def test_missing_tagged_notice_is_skipped_without_placeholder(notebook_io):
    io = notebook_io
    enable_multisource_inventory(io)
    io.notice = None

    assert io.refresher.refresh().startswith("updated")
    assert io.uploaded_titles == ["notebooklm-export.md", "LICENSE"]
    assert NOTICE_ID not in [entry["id"] for entry in io.sources]
    assert not any(
        call[1:3] == ["source", "add"]
        and call[call.index("--file") + 1].endswith("/NOTICE")
        for call in io.calls
    )


def test_development_snapshot_content_is_rejected_before_upload(notebook_io):
    io = notebook_io
    enable_multisource_inventory(io)
    io.export += b"\nAI Guardian v1.2.3-dev\n"

    with pytest.raises(refresh_module.RefreshError, match="development snapshot"):
        io.refresher.refresh()

    assert not mutations(io)


def test_unbound_legal_source_title_stops_without_upload(notebook_io):
    io = notebook_io
    enable_multisource_inventory(io)
    io.sources.append(source(GENERATED_TEXT_ID, "LICENSE", type="generated_text"))
    before = list(io.sources)

    with pytest.raises(refresh_module.RefreshError, match="not receipt-bound"):
        io.refresher.refresh()

    assert io.sources == before
    assert not mutations(io)


def test_partial_multisource_upload_persists_bound_progress_and_blocks_retry(
    notebook_io,
):
    io = notebook_io
    enable_multisource_inventory(io)

    def fail_license():
        return "license upload failed" if "LICENSE" in io.uploaded_titles else None

    io.failures["source add"] = fail_license
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()

    state = json.loads(
        (io.common / refresh_module.STATE_NAME).read_text(encoding="utf-8")
    )
    assert state["phase"] == "upload_intent"
    assert state["uploading_path"] == "LICENSE"
    assert state["managed_sources"][0]["new_id"] == NEW_ID
    assert state["managed_sources"][1]["new_id"] is None
    add_count = sum(call[1:3] == ["source", "add"] for call in io.calls)

    io.failures.clear()
    with pytest.raises(refresh_module.RefreshError, match="unconfirmed"):
        io.refresher.refresh()
    assert sum(call[1:3] == ["source", "add"] for call in io.calls) == add_count
    assert OLD_ID in [entry["id"] for entry in io.sources]


def test_legacy_complete_journal_adds_legal_sources_without_duplicate_export(
    notebook_io,
):
    io = notebook_io
    enable_multisource_inventory(io)
    io.sources = [source(OTHER_ID, "unrelated-export.md"), source(NEW_ID)]
    state = {
        "schema": 1,
        "notebook": refresh_module.NOTEBOOK_ID,
        "version": "1.2.3",
        "digest": refresh_module.hashlib.sha256(EXPORT).hexdigest(),
        "profile": "default",
        "baseline": [OLD_ID, OTHER_ID],
        "old_id": OLD_ID,
        "new_id": NEW_ID,
        "phase": "complete",
    }
    (io.common / refresh_module.STATE_NAME).write_text(json.dumps(state))

    assert io.refresher.refresh().startswith("updated")
    assert io.uploaded_titles == ["LICENSE", "NOTICE"]
    assert [entry["id"] for entry in io.sources] == [
        OTHER_ID,
        NEW_ID,
        LICENSE_ID,
        NOTICE_ID,
    ]


def test_legacy_migration_does_not_duplicate_unbound_legal_source(notebook_io):
    io = notebook_io
    enable_multisource_inventory(io)
    io.sources = [
        source(OTHER_ID, "unrelated-export.md"),
        source(NEW_ID),
        source(GENERATED_TEXT_ID, "LICENSE"),
    ]
    state = {
        "schema": 1,
        "notebook": refresh_module.NOTEBOOK_ID,
        "version": "1.2.3",
        "digest": refresh_module.hashlib.sha256(EXPORT).hexdigest(),
        "profile": "default",
        "baseline": [OLD_ID, OTHER_ID],
        "old_id": OLD_ID,
        "new_id": NEW_ID,
        "phase": "complete",
    }
    (io.common / refresh_module.STATE_NAME).write_text(json.dumps(state))
    before = list(io.sources)

    with pytest.raises(refresh_module.RefreshError, match="not receipt-bound"):
        io.refresher.refresh()

    assert io.sources == before
    assert not mutations(io)


def test_newer_notebook_title_prevents_downgrade_without_journal(notebook_io):
    io = notebook_io
    io.title = "AI Guardian v1.2.4"

    with pytest.raises(refresh_module.RefreshError, match="newer release"):
        io.refresher.refresh()

    assert not mutations(io)


def test_upload_wait_verify_then_delete_only_exact_old_source(notebook_io):
    io = notebook_io
    result = io.refresher.refresh()

    assert result.startswith("updated")
    assert [entry["id"] for entry in io.sources] == [OTHER_ID, NEW_ID]
    assert [call[1:3] for call in mutations(io)] == [
        ["source", "add"],
        ["source", "delete"],
    ]
    upload, delete = map(io.calls.index, mutations(io))
    assert any(
        call[1:3] == ["source", "list"] for call in io.calls[upload + 1 : delete]
    )
    assert io.calls[-1][1:3] == ["notebook", "get"]
    io.verify.assert_called_once_with()
    assert not (
        io.repo / "docs"
    ).exists(), "Read the tag; never regenerate the working export"


def test_compatible_patch_release_refreshes_with_nlm_0166(notebook_io):
    io = notebook_io
    io.version = "nlm version 0.16.6\nYou are on the latest version.\n"

    result = io.refresher.refresh()

    assert result.startswith("updated")
    assert [entry["id"] for entry in io.sources] == [OTHER_ID, NEW_ID]
    assert [call[1:3] for call in mutations(io)] == [
        ["source", "add"],
        ["source", "delete"],
    ]
    io.verify.assert_called_once_with()


def test_absent_export_created_once_and_retry_reuses_verified_source(notebook_io):
    io = notebook_io
    io.sources = [source(OTHER_ID, "notebooklm-export.md.bak")]
    assert io.refresher.refresh().startswith("updated")
    assert io.refresher.refresh().startswith("updated")
    assert len(mutations(io)) == 1
    assert [entry["id"] for entry in io.sources] == [OTHER_ID, NEW_ID]


def test_successful_replacement_retry_does_not_upload_again(notebook_io):
    io = notebook_io
    io.refresher.refresh()
    io.refresher.refresh()
    assert len(mutations(io)) == 2


def test_preview_checks_only_local_cli_and_does_not_write_state(notebook_io):
    io = notebook_io
    before = sorted(io.common.iterdir())
    result = io.refresher.refresh(dry_run=True)
    assert "dry-run" in result and "would refresh" in result
    assert "nlm CLI check passed" in result
    assert "authentication and notebook access not checked" in result
    assert refresh_module.NOTEBOOK_ID in result
    assert [call[1:] for call in io.calls] == [["--version"], ["--help"]]
    io.verify.assert_not_called()
    assert sorted(io.common.iterdir()) == before


def test_preview_reports_local_nlm_failure_without_auth_or_state_changes(notebook_io):
    io = notebook_io
    io.failures["--version"] = "network connection failed"
    before = sorted(io.common.iterdir())

    result = io.refresher.refresh(dry_run=True)

    assert "dry-run" in result
    assert "nlm CLI check failed" in result
    assert "network request failed" in result
    assert [call[1:] for call in io.calls] == [["--version"]]
    assert not any(call[1:3] == ["login", "--check"] for call in io.calls)
    io.verify.assert_not_called()
    assert sorted(io.common.iterdir()) == before


def test_release_reports_local_nlm_failure_without_auth_or_mutation(notebook_io):
    io = notebook_io
    io.failures["--version"] = "network connection failed"

    result = io.refresher.refresh()

    assert "skipped" in result
    assert "nlm unavailable/incompatible" in result
    assert "network request failed" in result
    assert not any(call[1:3] == ["login", "--check"] for call in io.calls)
    assert not mutations(io)
    io.verify.assert_not_called()


@pytest.mark.parametrize("version", ["0.16.6", "0.17.0", "1.0.0", "1.99.999"])
def test_supported_cli_version_range(version):
    output = f"nlm version {version}\nYou are on the latest version.\n"
    assert refresh_module._is_supported_cli_version(output)


@pytest.mark.parametrize(
    "version", ["1.2.3-dev", "v1.2.3", "1.2.3-test1", "1.2.3rc1", "01.2.3"]
)
def test_rejects_nonproduction_versions_before_io(version, notebook_io):
    with pytest.raises(ValueError, match="stable release"):
        refresh_module.NotebookLMRefresher(
            version, str(notebook_io.repo), notebook_io.verify
        )
    assert not notebook_io.calls


def test_generated_text_override_requires_full_source_uuid(notebook_io):
    with pytest.raises(ValueError, match="full source UUID"):
        refresh_module.NotebookLMRefresher(
            "1.2.3",
            str(notebook_io.repo),
            notebook_io.verify,
            generated_text_source_id="generated-source",
        )
    assert not notebook_io.calls


def test_missing_cli_skips_without_authentication_or_publication(
    monkeypatch, notebook_io
):
    io = notebook_io
    monkeypatch.setattr(refresh_module.shutil, "which", lambda name: None)
    assert "skipped (nlm not installed" in io.refresher.refresh()
    assert not io.calls
    io.verify.assert_not_called()


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("version", "nlm version 0.16.1"),
        ("version", "nlm version 0.16.0"),
        ("version", "nlm version 2.0.0"),
        ("version", "other program 0.16.2"),
        ("version", "nlm version 1.2.3rc1"),
        ("help", "Unrelated executable named nlm"),
    ],
)
def test_incompatible_cli_skips_before_authentication(field, value, notebook_io):
    io = notebook_io
    setattr(io, field, value)
    assert "skipped" in io.refresher.refresh()
    assert not any(call[1:3] == ["login", "--check"] for call in io.calls)
    assert not mutations(io)


@pytest.mark.parametrize(
    "failure",
    [
        "No saved credentials found",
        "Credentials have expired",
        "network connection failed",
        subprocess.TimeoutExpired("nlm", 60),
    ],
)
def test_authentication_failure_is_nonfatal_and_never_starts_login(
    failure, notebook_io
):
    io = notebook_io
    io.failures["login --check"] = failure
    result = io.refresher.refresh()
    assert result.startswith("skipped")
    assert "no login attempted" in result
    assert not mutations(io)
    assert all(
        call[1:3] == ["login", "--check"] for call in io.calls if call[1:2] == ["login"]
    )


@pytest.mark.parametrize(
    "auth",
    [
        "",
        "Authentication valid!",
        "Profile: default",
        "Authentication valid!\nProfile: -unsafe",
    ],
)
def test_malformed_authentication_output_never_authorizes_mutation(auth, notebook_io):
    io = notebook_io
    io.auth = auth
    assert io.refresher.refresh().startswith("skipped")
    assert not mutations(io)


def test_testpypi_or_unpublished_release_never_mutates_notebook(notebook_io):
    io = notebook_io
    io.verify.side_effect = release_helper.AnnouncementError(
        "Production publication is unavailable"
    )
    with pytest.raises(release_helper.AnnouncementError):
        io.refresher.refresh()
    assert not mutations(io)


@pytest.mark.parametrize("missing", [True, False], ids=["missing", "empty"])
def test_missing_or_empty_tagged_export_preserves_existing_source(missing, notebook_io):
    io = notebook_io
    if missing:
        io.failures["export"] = "missing"
    else:
        io.export = b""
    with pytest.raises(refresh_module.RefreshError, match="export"):
        io.refresher.refresh()
    assert not mutations(io)


@pytest.mark.parametrize(
    "output",
    [
        "not JSON",
        "{}",
        "null",
        '{"error":"inaccessible notebook"}',
        '[{"id":"-alias","title":"notebooklm-export.md"}]',
        json.dumps([source(OLD_ID), source(OLD_ID)]),
    ],
)
def test_invalid_source_discovery_is_not_treated_as_an_empty_notebook(
    output, notebook_io
):
    io = notebook_io
    io.outputs["source list"] = output
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not mutations(io)


@pytest.mark.parametrize(
    "failure", ["notebook not found", "Permission denied", "network connection failed"]
)
def test_inaccessible_notebook_does_not_upload_or_delete(failure, notebook_io):
    io = notebook_io
    io.failures["source list"] = failure
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not mutations(io)


def test_ambiguous_exact_title_leaves_every_source_untouched(notebook_io):
    io = notebook_io
    io.sources.append(source(NEW_ID))
    with pytest.raises(refresh_module.RefreshError, match="ambiguous"):
        io.refresher.refresh()
    assert not mutations(io)


def test_web_source_with_matching_title_is_not_an_uploaded_export(notebook_io):
    io = notebook_io
    io.sources[0].update(type="web_page", url="https://example.invalid/docs")
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not mutations(io)


def test_generated_text_source_requires_explicit_id_and_preserves_all_sources(
    notebook_io,
):
    io = notebook_io
    io.sources[0].update(id=GENERATED_TEXT_ID, type="generated_text")
    with pytest.raises(refresh_module.RefreshError, match="explicit source ID"):
        io.refresher.refresh()
    assert not mutations(io)
    assert [entry["id"] for entry in io.sources] == [GENERATED_TEXT_ID, OTHER_ID]


def test_explicit_generated_text_replacement_retry_reuses_completed_journal(
    notebook_io,
):
    io = notebook_io
    io.sources[0].update(id=GENERATED_TEXT_ID, type="generated_text")
    io.delete_id = GENERATED_TEXT_ID
    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )

    result = io.refresher.refresh()
    assert result.startswith("updated")
    assert [entry["id"] for entry in io.sources] == [OTHER_ID, NEW_ID]
    mutations_seen = mutations(io)
    assert [call[1:3] for call in mutations_seen] == [
        ["source", "add"],
        ["source", "delete"],
    ]
    upload, delete = map(io.calls.index, mutations_seen)
    assert any(
        call[1:3] == ["source", "list"] for call in io.calls[upload + 1 : delete]
    )
    assert io.calls[delete][3] == GENERATED_TEXT_ID
    assert io.refresher.refresh() == result
    assert len(mutations(io)) == 2
    state = json.loads(
        (io.common / refresh_module.STATE_NAME).read_text(encoding="utf-8")
    )
    assert state["generated_text_source_id"] == GENERATED_TEXT_ID


def test_generated_text_override_must_match_source_title_before_upload(notebook_io):
    io = notebook_io
    io.sources[0].update(id=GENERATED_TEXT_ID, type="generated_text")
    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3", str(io.repo), io.verify, generated_text_source_id=OTHER_ID
    )
    with pytest.raises(refresh_module.RefreshError, match="explicit source ID"):
        io.refresher.refresh()
    assert not mutations(io)


def test_explicit_generated_text_source_must_exist_before_upload(notebook_io):
    io = notebook_io
    io.sources = [source(OTHER_ID, "unrelated-export.md")]
    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )
    with pytest.raises(refresh_module.RefreshError, match="does not match"):
        io.refresher.refresh()
    assert not mutations(io)


def test_unapproved_generated_text_match_after_upload_is_never_deleted(notebook_io):
    io = notebook_io
    unexpected_id = "55555555-5555-4555-8555-555555555555"

    def inject_unapproved_match():
        if io.uploaded and unexpected_id not in [entry["id"] for entry in io.sources]:
            io.sources.append(source(unexpected_id, type="generated_text"))
        return None

    io.failures["source list"] = inject_unapproved_match
    with pytest.raises(refresh_module.RefreshError, match="not bound"):
        io.refresher.refresh()
    assert io.uploaded
    assert not io.deleted
    assert OLD_ID in [entry["id"] for entry in io.sources]


def test_pending_generated_text_replacement_requires_same_explicit_id(notebook_io):
    io = notebook_io
    io.sources[0].update(id=GENERATED_TEXT_ID, type="generated_text")
    io.delete_id = GENERATED_TEXT_ID
    io.status = 1
    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not io.deleted
    prior_mutations = len(mutations(io))

    io.refresher = refresh_module.NotebookLMRefresher("1.2.3", str(io.repo), io.verify)
    with pytest.raises(refresh_module.RefreshError, match="pending"):
        io.refresher.refresh()
    assert len(mutations(io)) == prior_mutations

    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )
    io.sources[-1]["status"] = 2
    assert io.refresher.refresh().startswith("updated")
    assert io.deleted
    assert len(mutations(io)) == 2


def test_legacy_pending_generated_text_journal_resumes_receipt_without_reupload(
    notebook_io,
):
    io = notebook_io
    io.sources = [
        source(GENERATED_TEXT_ID, type="generated_text"),
        source(OTHER_ID, "unrelated-export.md"),
        source(NEW_ID, status=2, type="generated_text"),
    ]
    io.delete_id = GENERATED_TEXT_ID
    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )
    state = {
        "schema": 1,
        "notebook": refresh_module.NOTEBOOK_ID,
        "version": "1.2.3",
        "digest": refresh_module.hashlib.sha256(EXPORT).hexdigest(),
        "profile": "default",
        "generated_text_source_id": GENERATED_TEXT_ID,
        "baseline": [GENERATED_TEXT_ID, OTHER_ID],
        "old_id": GENERATED_TEXT_ID,
        "new_id": NEW_ID,
        "phase": "uploaded",
    }
    (io.common / refresh_module.STATE_NAME).write_text(json.dumps(state))

    assert io.refresher.refresh().startswith("updated")
    assert [entry["id"] for entry in io.sources] == [OTHER_ID, NEW_ID]
    assert [call[1:3] for call in mutations(io)] == [["source", "delete"]]


@pytest.mark.parametrize(
    "failure",
    [
        "Source limit reached",
        "quota exceeded",
        "processing failed",
        "network request failed",
        subprocess.TimeoutExpired("nlm", 720),
        OSError("private credential-like error"),
    ],
)
def test_failed_or_uncertain_upload_never_deletes_or_blindly_reuploads(
    failure, notebook_io
):
    io = notebook_io
    io.failures["source add"] = failure
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not io.deleted
    assert OLD_ID in [entry["id"] for entry in io.sources]
    io.failures.clear()
    with pytest.raises(refresh_module.RefreshError, match="unconfirmed"):
        io.refresher.refresh()
    assert len(mutations(io)) == 1


@pytest.mark.parametrize(
    "receipt",
    [
        "{}",
        "not JSON",
        '{"source_type":"file","source_id":"-bad"}',
        json.dumps(
            {
                "source_type": "file",
                "source_id": OLD_ID,
                "title": "notebooklm-export.md",
            }
        ),
    ],
)
def test_invalid_upload_receipt_never_removes_old_source(receipt, notebook_io):
    io = notebook_io
    io.outputs["source add"] = receipt
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not io.deleted


@pytest.mark.parametrize("status", [None, 1, 3, 5, True, "ready"])
def test_processing_must_be_confirmed_before_old_source_is_deleted(status, notebook_io):
    io = notebook_io
    io.status = status
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not io.deleted


def test_processing_retry_reuses_uploaded_id_not_another_upload(notebook_io):
    io = notebook_io
    io.status = 1
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    io.sources[-1]["status"] = 2
    assert io.refresher.refresh().startswith("updated")
    assert len(mutations(io)) == 2


@pytest.mark.parametrize(
    "failure", ["network request failed", subprocess.TimeoutExpired("nlm", 60)]
)
def test_lost_delete_reply_is_reconciled_on_retry_without_upload(failure, notebook_io):
    io = notebook_io
    io.failures["source delete"] = failure
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    io.failures.clear()
    assert io.refresher.refresh().startswith("updated")
    assert len(mutations(io)) == 2
    assert [entry["id"] for entry in io.sources] == [OTHER_ID, NEW_ID]


def test_delete_retry_targets_only_the_still_present_old_id(notebook_io):
    io = notebook_io
    io.outputs["source delete"] = "not JSON"
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    io.sources.insert(
        0, source(OLD_ID)
    )  # Simulate deletion not actually being committed.
    io.outputs.clear()
    assert io.refresher.refresh().startswith("updated")
    assert sum(call[1:3] == ["source", "add"] for call in io.calls) == 1
    assert all(
        call[3] == OLD_ID for call in io.calls if call[1:3] == ["source", "delete"]
    )


def test_journal_has_only_identity_metadata_not_document_or_account_contents(
    notebook_io,
):
    io = notebook_io
    io.refresher.refresh()
    journal = (io.common / refresh_module.STATE_NAME).read_text(encoding="utf-8")
    assert "Finalized release documentation" not in journal
    assert "private@example.invalid" not in journal
    assert "cookies" not in journal
    assert OLD_ID in journal and NEW_ID in journal


def test_corrupt_state_fails_without_remote_mutation(notebook_io):
    io = notebook_io
    (io.common / refresh_module.STATE_NAME).write_text("not JSON")
    with pytest.raises(refresh_module.RefreshError, match="state"):
        io.refresher.refresh()
    assert not mutations(io)


def test_pending_different_release_cannot_be_overwritten(notebook_io):
    io = notebook_io
    io.status = 1
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    io.export = EXPORT + b"changed"
    with pytest.raises(refresh_module.RefreshError, match="pending"):
        io.refresher.refresh()
    assert len(mutations(io)) == 1


@pytest.mark.parametrize("dry_run", [False, True])
def test_refresh_cli_bypasses_version_management_and_prints_safe_status(
    dry_run, notebook_io, monkeypatch, capsys
):
    io = notebook_io
    monkeypatch.setattr(
        release_helper,
        "ReleaseHelper",
        Mock(side_effect=AssertionError("must not initialize")),
    )
    monkeypatch.setattr(
        release_helper.ReleaseAnnouncer, "_verify_publication", io.verify
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "helper",
            "--repo",
            str(io.repo),
            "refresh-notebooklm",
            "1.2.3",
            *(["--dry-run"] if dry_run else []),
        ],
    )
    with pytest.raises(SystemExit) as exit_info:
        release_helper.main()
    assert exit_info.value.code == 0
    output = capsys.readouterr()
    assert "updated" in output.out or "dry-run" in output.out
    assert "private@example.invalid" not in output.out + output.err
    assert "Finalized release documentation" not in output.out + output.err


def test_refresh_cli_forwards_explicit_generated_text_source_id(
    notebook_io, monkeypatch, capsys
):
    io = notebook_io
    refresher = Mock()
    refresher.refresh.return_value = "updated"
    constructor = Mock(return_value=refresher)
    monkeypatch.setattr(release_helper, "NotebookLMRefresher", constructor)
    monkeypatch.setattr(
        release_helper.ReleaseAnnouncer, "_verify_publication", io.verify
    )
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "helper",
            "--repo",
            str(io.repo),
            "refresh-notebooklm",
            "1.2.3",
            "--replace-generated-text-source-id",
            GENERATED_TEXT_ID,
        ],
    )

    with pytest.raises(SystemExit) as exit_info:
        release_helper.main()

    assert exit_info.value.code == 0
    constructor.assert_called_once_with(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )
    refresher.refresh.assert_called_once_with(dry_run=False)
    assert capsys.readouterr().out.strip() == "updated"


def test_cli_failure_hides_raw_provider_errors_and_never_claims_success(
    notebook_io, monkeypatch, capsys
):
    io = notebook_io
    monkeypatch.setattr(
        release_helper.ReleaseAnnouncer, "_verify_publication", io.verify
    )
    io.failures["source add"] = "quota exceeded: private credential-like error"
    monkeypatch.setattr(
        sys, "argv", ["helper", "--repo", str(io.repo), "refresh-notebooklm", "1.2.3"]
    )
    with pytest.raises(SystemExit) as exit_info:
        release_helper.main()
    assert exit_info.value.code == 1
    output = capsys.readouterr()
    assert "failed/unconfirmed" in output.err
    assert "quota" in output.err
    assert "private credential-like" not in output.out + output.err
    assert "updated" not in output.out


def notebook_renames(io):
    return [call for call in io.calls if call[1:3] == ["notebook", "rename"]]


def test_notebook_title_contains_exact_release_version_after_verified_replacement(
    notebook_io,
):
    io = notebook_io
    assert io.refresher.refresh().startswith("updated")
    assert io.title == "AI Guardian v1.2.3"
    rename = notebook_renames(io)[0]
    delete = next(call for call in io.calls if call[1:3] == ["source", "delete"])
    between = io.calls[io.calls.index(delete) + 1 : io.calls.index(rename)]
    assert any(call[1:3] == ["source", "list"] for call in between)
    assert io.calls[-1][1:3] == ["notebook", "get"]
    assert (io.common / refresh_module.STATE_NAME).is_file()


def test_already_versioned_notebook_is_not_renamed_again(notebook_io):
    io = notebook_io
    io.title = "AI Guardian v1.2.3"
    io.refresher.refresh()
    io.refresher.refresh()
    assert not notebook_renames(io)
    assert len(mutations(io)) == 2


def test_preview_describes_notebook_rename_without_contacting_service(notebook_io):
    io = notebook_io
    assert "AI Guardian v1.2.3" in io.refresher.refresh(dry_run=True)
    assert io.title == "AI Guardian"
    assert [call[1:] for call in io.calls] == [["--version"], ["--help"]]


def test_preview_identifies_explicit_generated_text_source_without_io(notebook_io):
    io = notebook_io
    io.refresher = refresh_module.NotebookLMRefresher(
        "1.2.3",
        str(io.repo),
        io.verify,
        generated_text_source_id=GENERATED_TEXT_ID,
    )
    result = io.refresher.refresh(dry_run=True)
    assert GENERATED_TEXT_ID in result
    assert "explicitly replace generated-text source" in result
    assert [call[1:] for call in io.calls] == [["--version"], ["--help"]]
    io.verify.assert_not_called()


def test_failed_upload_does_not_rename_notebook(notebook_io):
    io = notebook_io
    io.failures["source add"] = "quota exceeded"
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not notebook_renames(io)
    assert io.title == "AI Guardian"


@pytest.mark.parametrize("applied", [True, False], ids=["lost-reply", "not-committed"])
def test_notebook_rename_failure_is_recoverable_without_reupload(applied, notebook_io):
    io = notebook_io
    io.apply_rename = applied
    io.failures["notebook rename"] = subprocess.TimeoutExpired("nlm", 60)
    with pytest.raises(refresh_module.RefreshError, match="rename"):
        io.refresher.refresh()
    io.apply_rename = True
    io.failures.clear()
    assert io.refresher.refresh().startswith("updated")
    assert io.title == "AI Guardian v1.2.3"
    assert len(mutations(io)) == 2
    assert len(notebook_renames(io)) == (1 if applied else 2)


@pytest.mark.parametrize(
    "output",
    ["not JSON", "{}", json.dumps({"notebook_id": OTHER_ID, "title": "AI Guardian"})],
)
def test_invalid_notebook_identity_prevents_rename_and_remains_recoverable(
    output, notebook_io
):
    io = notebook_io
    io.outputs["notebook get"] = output
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    assert not notebook_renames(io)
    io.outputs.clear()
    assert io.refresher.refresh().startswith("updated")
    assert len(mutations(io)) == 2


def test_successful_rename_receipt_is_not_sufficient_without_readback(notebook_io):
    io = notebook_io
    io.apply_rename = False
    with pytest.raises(refresh_module.RefreshError, match="title"):
        io.refresher.refresh()
    assert (
        json.loads((io.common / refresh_module.STATE_NAME).read_text())["phase"]
        == "rename_pending"
    )
    assert len(mutations(io)) == 2


@pytest.mark.parametrize("after_delete", [False, True])
def test_discovery_failure_after_upload_or_delete_retries_without_upload(
    after_delete, notebook_io
):
    io = notebook_io
    io.failures["source list"] = lambda: (
        "network failed" if (io.deleted if after_delete else io.uploaded) else None
    )
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    if not after_delete:
        assert not io.deleted
    io.failures.clear()
    assert io.refresher.refresh().startswith("updated")
    assert len(mutations(io)) == 2


def test_concurrent_refresh_does_not_upload(notebook_io):
    io = notebook_io
    with refresh_module._locked(io.common / refresh_module.STATE_NAME):
        with pytest.raises(refresh_module.RefreshError, match="lock"):
            io.refresher.refresh()
    assert not mutations(io)


def test_windows_lock_uses_one_byte_nonblocking_region(notebook_io, monkeypatch):
    """Exercise the Windows boundary with a mock CRT, not Bash or a Windows shell."""
    locking = Mock()
    monkeypatch.setitem(
        sys.modules, "msvcrt", SimpleNamespace(locking=locking, LK_NBLCK=2)
    )
    monkeypatch.setattr(refresh_module, "sys", SimpleNamespace(platform="win32"))
    with refresh_module._locked(notebook_io.common / refresh_module.STATE_NAME):
        pass
    assert locking.call_count == 1
    assert locking.call_args.args[1:] == (2, 1)


def test_state_write_failure_prevents_upload(notebook_io, monkeypatch):
    io = notebook_io
    monkeypatch.setattr(
        io.refresher,
        "_save",
        Mock(side_effect=refresh_module.RefreshError("state write failed")),
    )
    with pytest.raises(refresh_module.RefreshError, match="state"):
        io.refresher.refresh()
    assert not mutations(io)


def test_receipt_persistence_failure_keeps_old_source_and_blocks_blind_retry(
    notebook_io, monkeypatch
):
    io = notebook_io
    original_save = io.refresher._save
    writes = 0

    def save(state_file, state):
        nonlocal writes
        writes += 1
        if writes == 3:
            raise refresh_module.RefreshError("state write failed")
        original_save(state_file, state)

    monkeypatch.setattr(io.refresher, "_save", save)
    with pytest.raises(refresh_module.RefreshError, match="state"):
        io.refresher.refresh()
    assert not io.deleted
    monkeypatch.setattr(io.refresher, "_save", original_save)
    with pytest.raises(refresh_module.RefreshError, match="unconfirmed"):
        io.refresher.refresh()
    assert len(mutations(io)) == 1


@pytest.mark.parametrize(
    "field", ["old_id", "new_id", "baseline", "notebook", "digest", "phase"]
)
def test_incomplete_saved_state_never_authorizes_mutations(field, notebook_io):
    io = notebook_io
    io.refresher.refresh()
    state_file = io.common / refresh_module.STATE_NAME
    state = json.loads(state_file.read_text())
    del state[field]
    state_file.write_text(json.dumps(state))
    before = len(mutations(io))
    with pytest.raises(refresh_module.RefreshError, match="state"):
        io.refresher.refresh()
    assert len(mutations(io)) == before


def test_older_version_retry_does_not_downgrade_notebook(notebook_io):
    io = notebook_io
    io.refresher.refresh()
    state_file = io.common / refresh_module.STATE_NAME
    state = json.loads(state_file.read_text())
    state["version"] = "1.2.4"
    state_file.write_text(json.dumps(state))
    with pytest.raises(refresh_module.RefreshError, match="newer release"):
        io.refresher.refresh()
    assert len(mutations(io)) == 2
    assert len(notebook_renames(io)) == 1


def test_completed_release_export_cannot_silently_change_under_same_tag(notebook_io):
    io = notebook_io
    io.refresher.refresh()
    io.export += b"changed after release"
    with pytest.raises(refresh_module.RefreshError, match="changed"):
        io.refresher.refresh()
    assert len(mutations(io)) == 2


def test_pending_refresh_does_not_switch_to_a_different_profile(notebook_io):
    io = notebook_io
    io.status = 1
    with pytest.raises(refresh_module.RefreshError):
        io.refresher.refresh()
    io.auth = "Authentication valid!\n  Profile: another\n"
    with pytest.raises(refresh_module.RefreshError, match="pending"):
        io.refresher.refresh()
    assert len(mutations(io)) == 1


def test_uncaught_cli_error_is_reported_without_raw_diagnostics(
    notebook_io, monkeypatch, capsys
):
    io = notebook_io
    monkeypatch.setattr(
        refresh_module.NotebookLMRefresher,
        "refresh",
        Mock(side_effect=RuntimeError("private contents")),
    )
    monkeypatch.setattr(sys, "argv", ["helper", "refresh-notebooklm", "1.2.3"])
    with pytest.raises(SystemExit) as exit_info:
        release_helper.main()
    assert exit_info.value.code == 1
    output = capsys.readouterr()
    assert "failed/unconfirmed" in output.err
    assert "private contents" not in output.out + output.err
