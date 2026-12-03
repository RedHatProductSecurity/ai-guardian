"""Best-effort replacement of the public notebook's finalized release export.

Uses only the optional, audited external CLI; never imports its auth libraries.
Pending intent/receipts live in Git metadata, not in release configuration.
"""

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator

logger = logging.getLogger(__name__)

NOTEBOOK_ID = "9b78ebca-d327-4df7-8f2e-64e518f2ddcb"
EXPORT_PATH = "docs/notebooklm-export.md"
EXPORT_NAME = "notebooklm-export.md"
LICENSE_PATH = "LICENSE"
NOTICE_PATH = "NOTICE"
STATE_NAME = "ai-guardian-notebooklm-refresh.json"
STATE_SCHEMA = 2
SOURCE_PATHS = (EXPORT_PATH, LICENSE_PATH, NOTICE_PATH)
MINIMUM_SUPPORTED_VERSION = (0, 16, 2)
MAXIMUM_SUPPORTED_VERSION = (2, 0, 0)
STABLE_VERSION = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
PROFILE_NAME = r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,127}"


def _is_supported_cli_version(output: str) -> bool:
    """Accept stable CLI versions from the minimum baseline through major 1."""
    versions = re.findall(r"^nlm version ([^\r\n]+)$", output, re.MULTILINE)
    if len(versions) != 1:
        return False
    match = re.fullmatch(
        r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", versions[0]
    )
    if match is None:
        return False
    parts = match.groups()
    version = (int(parts[0]), int(parts[1]), int(parts[2]))
    return MINIMUM_SUPPORTED_VERSION <= version < MAXIMUM_SUPPORTED_VERSION


class RefreshError(RuntimeError):
    """Refresh is failed/unconfirmed; do not replay publication or an upload."""


def _source_id(value: Any) -> bool:
    """Require full UUIDs, never CLI aliases, prefixes, or option-like IDs."""
    return isinstance(value, str) and bool(
        re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", value)
    )


def _failure_reason(output: str) -> str:
    """Classify diagnostics without returning provider text, accounts, or content."""
    text = output.lower()
    for fragments, reason in (
        (
            ("source limit", "too many sources", "maximum number of sources"),
            "source limit reached",
        ),
        (("quota", "rate limit", "resource_exhausted"), "quota or rate limit reached"),
        (
            ("expired", "credentials", "authentication", "unauthenticated"),
            "authentication missing or expired",
        ),
        (
            ("permission", "forbidden", "not found", "inaccessible"),
            "notebook or source access unavailable",
        ),
        (("processing", "indexing"), "source processing failed"),
        (("network", "connection", "dns"), "network request failed"),
    ):
        if any(fragment in text for fragment in fragments):
            return reason
    return "CLI command failed"


@contextmanager
def _locked(state_file: Path) -> Iterator[None]:
    """Serialize worktrees with an OS lock that is released even after a crash."""
    with state_file.with_suffix(".lock").open("a+b") as lock:
        try:
            if sys.platform == "win32":
                import msvcrt

                lock.seek(0)
                if not lock.read(1):
                    lock.write(b"\0")
                    lock.flush()
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl

                fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            raise RefreshError(
                "Another NotebookLM refresh holds the state lock; retry serially."
            ) from error
        # Closing the handle releases the lock on both platforms.
        yield


class NotebookLMRefresher:
    """Replace one exact-title source, retaining the old one until verification."""

    def __init__(
        self,
        version: str,
        repo_path: str,
        verify_publication: Callable[[], None],
        generated_text_source_id: str | None = None,
    ):
        if not re.fullmatch(STABLE_VERSION, version):
            raise ValueError(
                "Specify a stable release version X.Y.Z (no v prefix or suffix)"
            )
        if generated_text_source_id is not None and not _source_id(
            generated_text_source_id
        ):
            raise ValueError(
                "Generated-text source override must be a full source UUID"
            )
        self.version = version
        self.title = f"AI Guardian v{version}"
        self.repo_path = repo_path
        self.verify_publication = verify_publication
        self.generated_text_source_id = generated_text_source_id
        self.nlm = ""
        self.profile = ""

    def _command(self, args: list[str], operation: str, timeout: int = 60) -> str:
        try:
            result = subprocess.run(
                [self.nlm, *args],
                cwd=self.repo_path,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=timeout,
                check=False,
                env={
                    **os.environ,
                    "NLM_NO_COLOR": "1",
                    "NO_COLOR": "1",
                    "COLUMNS": "160",
                    # Source commands may otherwise attempt browser-based auth
                    # recovery after a previously valid session expires.
                    "NOTEBOOKLM_DISABLE_HEADLESS_REFRESH": "1",
                },
            )
        except subprocess.TimeoutExpired as error:
            raise RefreshError(f"{operation} timed out") from error
        except (OSError, UnicodeError) as error:
            raise RefreshError(
                f"{operation} unavailable or returned invalid output"
            ) from error
        if result.returncode:
            reason = _failure_reason(result.stdout + "\n" + result.stderr)
            raise RefreshError(f"{operation}: {reason} (exit {result.returncode})")
        return result.stdout

    def _json(self, args: list[str], operation: str, timeout: int = 60) -> Any:
        output = self._command(args, operation, timeout)
        try:
            return json.loads(output)
        except ValueError as error:
            raise RefreshError(f"{operation} returned malformed JSON") from error

    def _git(self, args: list[str], *, binary: bool = False) -> Any:
        try:
            result = subprocess.run(
                ["git", *args],
                cwd=self.repo_path,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=not binary,
                timeout=30,
                check=False,
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired) as error:
            raise RefreshError(
                "Release export or Git metadata could not be read"
            ) from error
        if result.returncode:
            raise RefreshError(
                "Tagged release export or Git metadata is missing/unavailable"
            )
        return result.stdout

    def _tagged_file(self, path: str, *, optional: bool = False) -> bytes | None:
        """Read one exact file from the immutable release tag.

        ``git ls-tree`` distinguishes an absent optional notice from an
        unavailable tag, so a missing NOTICE never causes a placeholder upload
        while a repository/read failure remains blocking.
        """
        tag = f"v{self.version}"
        listing = self._git(["ls-tree", "--name-only", tag, "--", path])
        entries = [line for line in listing.splitlines() if line]
        if path not in entries:
            if optional:
                return None
            raise RefreshError(f"Tagged release file {path} is missing")
        content = self._git(["show", f"{tag}:{path}"], binary=True)
        if not isinstance(content, bytes) or not content.strip():
            raise RefreshError(f"Tagged release file {path} is empty")
        return content

    def _inventory(self) -> dict[str, Any]:
        """Read and validate the complete source set from the release tag."""
        export = self._tagged_file(EXPORT_PATH)
        if export is None:
            raise RefreshError("Tagged release export is missing")
        try:
            export_text = export.decode("utf-8")
        except UnicodeDecodeError as error:
            raise RefreshError("Tagged release export is not valid UTF-8") from error

        release_marker = (
            f"# AI Guardian v{self.version} - NotebookLM Release Source Set"
        )
        release_identity = (
            f"Covered release: AI Guardian v{self.version} (tag v{self.version})"
        )
        if release_marker not in export_text or release_identity not in export_text:
            raise RefreshError(
                "Tagged release export lacks the exact versioned source-set preamble"
            )
        if re.search(r"AI Guardian v\d+\.\d+\.\d+-dev\b", export_text):
            raise RefreshError(
                "Tagged release export identifies a development snapshot"
            )

        files: list[dict[str, Any]] = [
            {
                "path": EXPORT_PATH,
                "title": EXPORT_NAME,
                "content": export,
            },
        ]
        license_content = self._tagged_file(LICENSE_PATH)
        if license_content is None:
            raise RefreshError("Tagged release file LICENSE is missing")
        files.append(
            {
                "path": LICENSE_PATH,
                "title": LICENSE_PATH,
                "content": license_content,
            }
        )
        notice_content = self._tagged_file(NOTICE_PATH, optional=True)
        if notice_content is not None:
            files.append(
                {
                    "path": NOTICE_PATH,
                    "title": NOTICE_PATH,
                    "content": notice_content,
                }
            )

        source_digests = {
            entry["path"]: hashlib.sha256(entry["content"]).hexdigest()
            for entry in files
        }
        inventory_bytes = json.dumps(
            [
                {
                    "path": entry["path"],
                    "title": entry["title"],
                    "digest": source_digests[entry["path"]],
                }
                for entry in files
            ],
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        return {
            "files": files,
            "source_digests": source_digests,
            "inventory_digest": hashlib.sha256(inventory_bytes).hexdigest(),
        }

    def _cli_problem(self) -> str | None:
        self.nlm = shutil.which("nlm") or ""
        if not self.nlm:
            return "nlm not installed"
        try:
            version = self._command(["--version"], "CLI version check")
            help_text = self._command(["--help"], "CLI identity check")
        except RefreshError as error:
            return f"nlm unavailable/incompatible ({error})"
        if (
            not _is_supported_cli_version(version)
            or "NotebookLM Tools - Unified CLI for Google NotebookLM" not in help_text
        ):
            return "incompatible nlm; requires notebooklm-mcp-cli >=0.16.2,<2.0.0"
        return None

    def _prerequisites(self) -> str | None:
        cli_problem = self._cli_problem()
        if cli_problem:
            return f"skipped ({cli_problem})"
        try:
            authentication = self._command(["login", "--check"], "authentication check")
        except RefreshError as error:
            return f"skipped ({error}; no login attempted)"
        profiles = re.findall(r"^\s*Profile: ([^\r\n]+)$", authentication, re.MULTILINE)
        if (
            "Authentication valid!" not in authentication
            or len(profiles) != 1
            or not re.fullmatch(PROFILE_NAME, profiles[0])
        ):
            return "skipped (authentication could not be verified; no login attempted)"
        # Pin the current checked profile for this invocation without switching
        # defaults. Explicit selection also prevents environment-cookie override.
        self.profile = profiles[0]
        return None

    def _sources(self) -> list[dict[str, Any]]:
        sources = self._json(
            ["source", "list", NOTEBOOK_ID, "--json", "--profile", self.profile],
            "source discovery",
        )
        if not isinstance(sources, list):
            raise RefreshError(
                "Source discovery returned an incomplete list; not treated as absence"
            )
        seen = set()
        for entry in sources:
            if (
                not isinstance(entry, dict)
                or not _source_id(entry.get("id"))
                or entry["id"] in seen
                or not isinstance(entry.get("title"), str)
                or not isinstance(entry.get("type"), str)
                or (
                    entry.get("status") is not None and type(entry["status"]) is not int
                )
            ):
                raise RefreshError(
                    "Source discovery returned malformed/duplicate source metadata"
                )
            seen.add(entry["id"])
        return sources

    @staticmethod
    def _exports(
        sources: list[dict[str, Any]],
        approved_generated_text_ids: set[str] | None = None,
    ) -> dict[str, dict[str, Any]]:
        approved_generated_text_ids = approved_generated_text_ids or set()
        matches = {
            entry["id"]: entry for entry in sources if entry["title"] == EXPORT_NAME
        }
        for source_id, entry in matches.items():
            if entry["type"] == "generated_text":
                if source_id not in approved_generated_text_ids:
                    raise RefreshError(
                        "Export identity is ambiguous: generated-text source is not bound to an explicit source ID or upload receipt"
                    )
            elif entry["type"] not in ("uploaded_file", "pasted_text"):
                raise RefreshError(
                    "Export identity is ambiguous: matching title is not a local-file/text export"
                )
            if entry.get("url") not in (None, ""):
                raise RefreshError(
                    "Export identity is ambiguous: matching source has a URL"
                )
        return matches

    @staticmethod
    def _load(state_file: Path) -> dict[str, Any] | None:
        try:
            data = json.loads(state_file.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, ValueError) as error:
            raise RefreshError(
                "Refresh state is unreadable or malformed; preserve it for review"
            ) from error
        if not isinstance(data, dict):
            raise RefreshError(
                "Refresh state has invalid identity metadata; preserve it for review"
            )

        legacy_fields = {
            "schema",
            "notebook",
            "version",
            "digest",
            "profile",
            "baseline",
            "old_id",
            "new_id",
            "phase",
        }
        if data.get("schema") == 1:
            if (
                not legacy_fields.issubset(data)
                or data.get("notebook") != NOTEBOOK_ID
                or not isinstance(data.get("version"), str)
                or not re.fullmatch(STABLE_VERSION, data["version"])
                or not isinstance(data.get("digest"), str)
                or not re.fullmatch(r"[0-9a-f]{64}", data["digest"])
                or not isinstance(data.get("profile"), str)
                or not re.fullmatch(PROFILE_NAME, data["profile"])
                or not isinstance(data.get("baseline"), list)
                or not all(_source_id(value) for value in data["baseline"])
                or len(set(data["baseline"])) != len(data["baseline"])
                or (
                    data.get("old_id") is not None
                    and data["old_id"] not in data["baseline"]
                )
                or (data.get("new_id") is not None and not _source_id(data["new_id"]))
                or (
                    data.get("generated_text_source_id") is not None
                    and (
                        not _source_id(data["generated_text_source_id"])
                        or data.get("old_id") != data["generated_text_source_id"]
                    )
                )
                or (
                    data.get("approved_generated_text_source_id") is not None
                    and (
                        not _source_id(data["approved_generated_text_source_id"])
                        or data.get("old_id")
                        != data["approved_generated_text_source_id"]
                    )
                )
                or data.get("phase")
                not in (
                    "upload_intent",
                    "uploaded",
                    "delete_intent",
                    "rename_pending",
                    "complete",
                )
                or (data["phase"] != "upload_intent" and data.get("new_id") is None)
                or (data["phase"] == "upload_intent" and data.get("new_id") is not None)
                or data.get("new_id") in data["baseline"]
            ):
                raise RefreshError(
                    "Refresh state has invalid identity metadata; preserve it for review"
                )
            return data

        if data.get("schema") != STATE_SCHEMA:
            raise RefreshError(
                "Refresh state has invalid identity metadata; preserve it for review"
            )

        required = {
            "schema",
            "notebook",
            "version",
            "digest",
            "source_digests",
            "inventory_digest",
            "profile",
            "baseline",
            "managed_sources",
            "retired_sources",
            "uploading_path",
            "old_id",
            "new_id",
            "approved_generated_text_source_id",
            "phase",
        }
        if (
            not required.issubset(data)
            or data.get("notebook") != NOTEBOOK_ID
            or not isinstance(data.get("version"), str)
            or not re.fullmatch(STABLE_VERSION, data["version"])
            or not isinstance(data.get("digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["digest"])
            or not isinstance(data.get("source_digests"), dict)
            or not data["source_digests"]
            or set(data["source_digests"]) - set(SOURCE_PATHS)
            or data["source_digests"].get(EXPORT_PATH) != data["digest"]
            or any(
                not isinstance(path, str)
                or not isinstance(digest, str)
                or not re.fullmatch(r"[0-9a-f]{64}", digest)
                for path, digest in data["source_digests"].items()
            )
            or not isinstance(data.get("inventory_digest"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["inventory_digest"])
            or not isinstance(data.get("profile"), str)
            or not re.fullmatch(PROFILE_NAME, data["profile"])
            or not isinstance(data.get("baseline"), list)
            or not all(_source_id(value) for value in data["baseline"])
            or len(set(data["baseline"])) != len(data["baseline"])
            or not isinstance(data.get("managed_sources"), list)
            or not isinstance(data.get("retired_sources"), list)
            or data.get("old_id")
            != next(
                (
                    entry.get("old_id")
                    for entry in data.get("managed_sources", [])
                    if isinstance(entry, dict) and entry.get("path") == EXPORT_PATH
                ),
                None,
            )
            or data.get("new_id")
            != next(
                (
                    entry.get("new_id")
                    for entry in data.get("managed_sources", [])
                    if isinstance(entry, dict) and entry.get("path") == EXPORT_PATH
                ),
                None,
            )
            or data.get("approved_generated_text_source_id")
            != next(
                (
                    entry.get("approved_generated_text_source_id")
                    for entry in data.get("managed_sources", [])
                    if isinstance(entry, dict) and entry.get("path") == EXPORT_PATH
                ),
                None,
            )
            or data.get("phase")
            not in (
                "upload_intent",
                "uploaded",
                "delete_intent",
                "rename_pending",
                "complete",
            )
            or data.get("uploading_path") is not None
            and data["uploading_path"] not in data["source_digests"]
        ):
            raise RefreshError(
                "Refresh state has invalid identity metadata; preserve it for review"
            )

        entries = data["managed_sources"] + data["retired_sources"]
        ids: set[str] = set()
        old_ids: set[str] = set()
        managed_paths: set[str] = set()
        retired_paths: set[str] = set()
        for entry in entries:
            if (
                not isinstance(entry, dict)
                or not {
                    "path",
                    "title",
                    "old_id",
                    "new_id",
                    "approved_generated_text_source_id",
                    "deleted",
                }.issubset(entry)
                or entry.get("path") not in SOURCE_PATHS
                or entry.get("title") != Path(entry["path"]).name
                or entry.get("old_id") is not None
                and not _source_id(entry["old_id"])
                or entry.get("new_id") is not None
                and not _source_id(entry["new_id"])
                or (
                    entry.get("old_id") is not None
                    and entry.get("old_id") == entry.get("new_id")
                )
                or entry.get("approved_generated_text_source_id") is not None
                and (
                    not _source_id(entry["approved_generated_text_source_id"])
                    or entry["approved_generated_text_source_id"] != entry.get("old_id")
                )
                or type(entry.get("deleted")) is not bool
            ):
                raise RefreshError(
                    "Refresh state has invalid source identity; preserve it for review"
                )
            path = entry["path"]
            is_retired = any(
                entry is candidate for candidate in data["retired_sources"]
            )
            paths = retired_paths if is_retired else managed_paths
            if is_retired and (
                entry.get("old_id") is None or entry.get("new_id") is not None
            ):
                raise RefreshError(
                    "Refresh state has invalid retired source identity; preserve it for review"
                )
            if path in paths:
                raise RefreshError(
                    "Refresh state has duplicate source paths; preserve it for review"
                )
            paths.add(path)
            if entry.get("old_id") is not None:
                if (
                    entry["old_id"] in old_ids
                    or entry["old_id"] not in data["baseline"]
                ):
                    raise RefreshError(
                        "Refresh state has invalid superseded source identity; preserve it for review"
                    )
                old_ids.add(entry["old_id"])
            if entry.get("new_id") is not None:
                if entry["new_id"] in ids or entry["new_id"] in data["baseline"]:
                    raise RefreshError(
                        "Refresh state has duplicate uploaded source identity; preserve it for review"
                    )
                ids.add(entry["new_id"])

        if (
            managed_paths != set(data["source_digests"])
            or managed_paths & retired_paths
        ):
            raise RefreshError(
                "Refresh state source inventory is incomplete; preserve it for review"
            )
        if data["phase"] != "upload_intent" and any(
            entry.get("new_id") is None for entry in data["managed_sources"]
        ):
            raise RefreshError(
                "Refresh state has incomplete upload receipts; preserve it for review"
            )
        if data["phase"] == "complete" and any(
            not entry["deleted"] for entry in entries
        ):
            raise RefreshError(
                "Refresh state has incomplete deletion receipts; preserve it for review"
            )
        if data.get("generated_text_source_id") is not None and not _source_id(
            data["generated_text_source_id"]
        ):
            raise RefreshError(
                "Refresh state has invalid generated-text source identity; preserve it for review"
            )
        return data

    @staticmethod
    def _save(state_file: Path, state: dict[str, Any]) -> None:
        if state.get("schema") == STATE_SCHEMA and state.get("managed_sources"):
            export_entry = next(
                (
                    entry
                    for entry in state["managed_sources"]
                    if entry.get("path") == EXPORT_PATH
                ),
                None,
            )
            if export_entry is not None:
                # Keep read-only aliases for operators upgrading from the
                # single-export journal; the inventory remains authoritative.
                state["old_id"] = export_entry.get("old_id")
                state["new_id"] = export_entry.get("new_id")
                state["approved_generated_text_source_id"] = export_entry.get(
                    "approved_generated_text_source_id"
                )
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=state_file.parent, delete=False
            ) as output:
                temporary = Path(output.name)
                json.dump(state, output)
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, state_file)
        except OSError as error:
            raise RefreshError(
                "Refresh state could not be saved; no further mutations attempted"
            ) from error
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    @staticmethod
    def _matching_sources(
        sources: list[dict[str, Any]], title: str
    ) -> list[dict[str, Any]]:
        return [entry for entry in sources if entry.get("title") == title]

    @staticmethod
    def _validate_bound_source(
        entry: dict[str, Any] | None,
        source_id: str,
        title: str,
        approved_generated_text_ids: set[str],
    ) -> None:
        if (
            not isinstance(entry, dict)
            or entry.get("id") != source_id
            or entry.get("title") != title
            or entry.get("url") not in (None, "")
            or entry.get("type")
            not in ("uploaded_file", "pasted_text", "generated_text")
            or (
                entry.get("type") == "generated_text"
                and source_id not in approved_generated_text_ids
            )
        ):
            raise RefreshError(
                "Managed source identity is not bound to a verified receipt; no deletion attempted"
            )

    def _legacy_to_v2(
        self,
        state: dict[str, Any],
        inventory: dict[str, Any],
        sources: list[dict[str, Any]],
    ) -> dict[str, Any]:
        """Migrate a single-export journal without authorizing new deletion."""
        if state["new_id"] is None:
            raise RefreshError(
                "Previous upload outcome is unconfirmed; inspect the notebook and saved state. "
                "No automatic re-upload or deletion; do not rerun publication."
            )

        is_complete = state["phase"] == "complete"
        same_release = state["version"] == self.version
        if is_complete and same_release:
            export_old_id = state["old_id"]
            export_new_id = state["new_id"]
            export_deleted = True
        else:
            export_old_id = state["new_id"] if is_complete else state["old_id"]
            export_new_id = None if is_complete else state["new_id"]
            export_deleted = False if export_old_id is not None else True
        if not is_complete and state["phase"] in ("rename_pending",):
            export_deleted = True

        baseline = list(state["baseline"])
        if export_new_id is not None and export_new_id not in baseline:
            baseline.append(export_new_id)
        if is_complete and not same_release:
            baseline = [entry["id"] for entry in sources]
            if export_old_id is not None and export_old_id not in baseline:
                baseline.append(export_old_id)

        for spec in inventory["files"]:
            if spec["path"] != EXPORT_PATH and self._matching_sources(
                sources, spec["title"]
            ):
                raise RefreshError(
                    f"Existing {spec['title']} source is not receipt-bound; no changes"
                )

        managed_sources = [
            {
                "path": entry["path"],
                "title": entry["title"],
                "old_id": (export_old_id if entry["path"] == EXPORT_PATH else None),
                "new_id": (export_new_id if entry["path"] == EXPORT_PATH else None),
                "approved_generated_text_source_id": (
                    state.get("approved_generated_text_source_id")
                    or state.get("generated_text_source_id")
                    if entry["path"] == EXPORT_PATH
                    else None
                ),
                "deleted": (export_deleted if entry["path"] == EXPORT_PATH else True),
            }
            for entry in inventory["files"]
        ]
        if is_complete and not same_release and export_old_id is not None:
            managed_sources[0]["deleted"] = False
            managed_sources[0]["approved_generated_text_source_id"] = export_old_id

        return {
            "schema": STATE_SCHEMA,
            "notebook": NOTEBOOK_ID,
            "version": self.version,
            "digest": inventory["source_digests"][EXPORT_PATH],
            "source_digests": inventory["source_digests"],
            "inventory_digest": inventory["inventory_digest"],
            "profile": self.profile,
            "generated_text_source_id": self.generated_text_source_id,
            "baseline": list(dict.fromkeys(baseline)),
            "managed_sources": managed_sources,
            "retired_sources": [],
            "uploading_path": None,
            "phase": "upload_intent",
        }

    def _new_state(
        self,
        inventory: dict[str, Any],
        sources: list[dict[str, Any]],
        previous: dict[str, Any] | None,
    ) -> dict[str, Any]:
        """Create an inventory journal using only receipt-bound prior IDs."""
        previous_by_path = {
            entry["path"]: entry
            for entry in (previous or {}).get("managed_sources", [])
        }
        current_paths = {entry["path"] for entry in inventory["files"]}
        managed_sources = []
        baseline = [entry["id"] for entry in sources]
        approved_generated_text_ids: set[str] = set()

        for spec in inventory["files"]:
            prior = previous_by_path.get(spec["path"])
            if prior is not None:
                old_id = prior.get("new_id")
                approved_id = old_id
                if old_id is not None:
                    approved_generated_text_ids.add(old_id)
                    if old_id not in baseline:
                        baseline.append(old_id)
                managed_sources.append(
                    {
                        "path": spec["path"],
                        "title": spec["title"],
                        "old_id": old_id,
                        "new_id": None,
                        "approved_generated_text_source_id": approved_id,
                        "deleted": old_id is None,
                    }
                )
                continue

            matches = self._matching_sources(sources, spec["title"])
            old_id = None
            approved_id = None
            if spec["path"] == EXPORT_PATH:
                export_matches = self._exports(
                    sources,
                    (
                        {self.generated_text_source_id}
                        if self.generated_text_source_id
                        else set()
                    ),
                )
                if len(export_matches) > 1:
                    raise RefreshError(
                        "Export identity is ambiguous: multiple exact-title sources; no changes"
                    )
                if export_matches:
                    old_id = next(iter(export_matches))
                    sources_by_id = {entry["id"]: entry for entry in sources}
                    old_entry = sources_by_id[old_id]
                    if old_entry["type"] == "generated_text":
                        approved_id = old_id
                if (
                    self.generated_text_source_id is not None
                    and old_id != self.generated_text_source_id
                ):
                    raise RefreshError(
                        "Explicit generated-text source ID does not match the exact export title; no changes"
                    )
            elif matches:
                raise RefreshError(
                    f"Existing {spec['title']} source is not receipt-bound; no changes"
                )

            if old_id is not None and old_id not in baseline:
                baseline.append(old_id)
            managed_sources.append(
                {
                    "path": spec["path"],
                    "title": spec["title"],
                    "old_id": old_id,
                    "new_id": None,
                    "approved_generated_text_source_id": approved_id,
                    "deleted": old_id is None,
                }
            )

        retired_sources = []
        for path, prior in previous_by_path.items():
            if path in current_paths or prior.get("new_id") is None:
                continue
            old_id = prior["new_id"]
            approved_generated_text_ids.add(old_id)
            if old_id not in baseline:
                baseline.append(old_id)
            retired_sources.append(
                {
                    "path": path,
                    "title": prior["title"],
                    "old_id": old_id,
                    "new_id": None,
                    "approved_generated_text_source_id": old_id,
                    "deleted": False,
                }
            )

        return {
            "schema": STATE_SCHEMA,
            "notebook": NOTEBOOK_ID,
            "version": self.version,
            "digest": inventory["source_digests"][EXPORT_PATH],
            "source_digests": inventory["source_digests"],
            "inventory_digest": inventory["inventory_digest"],
            "profile": self.profile,
            "generated_text_source_id": self.generated_text_source_id,
            "baseline": list(dict.fromkeys(baseline)),
            "managed_sources": managed_sources,
            "retired_sources": retired_sources,
            "uploading_path": None,
            "phase": "upload_intent",
        }

    def _upload_file(
        self, spec: dict[str, Any], baseline: list[str], known_new_ids: set[str]
    ) -> str:
        try:
            with tempfile.TemporaryDirectory(
                prefix="ai-guardian-notebooklm-"
            ) as temporary:
                # NotebookLM infers the upload type from the filename suffix;
                # preserve extensionless source titles while staging them as
                # plain text files.
                filename = spec["title"]
                if not Path(filename).suffix:
                    filename += ".txt"
                upload = Path(temporary) / filename
                upload.write_bytes(spec["content"])
                receipt = self._json(
                    [
                        "source",
                        "add",
                        NOTEBOOK_ID,
                        "--file",
                        str(upload),
                        "--title",
                        spec["title"],
                        "--wait",
                        "--wait-timeout",
                        "600",
                        "--json",
                        "--profile",
                        self.profile,
                    ],
                    f"{spec['title']} upload/processing",
                    timeout=720,
                )
        except OSError as error:
            raise RefreshError(
                f"{spec['title']} could not be staged; existing sources preserved"
            ) from error
        if (
            not isinstance(receipt, dict)
            or receipt.get("source_type") != "file"
            or receipt.get("title") != spec["title"]
            or not _source_id(receipt.get("source_id"))
            or receipt["source_id"] in baseline
            or receipt["source_id"] in known_new_ids
        ):
            raise RefreshError(
                f"{spec['title']} upload receipt is unconfirmed; existing sources preserved; "
                "no automatic re-upload"
            )
        return receipt["source_id"]

    def _finish(self, state_file: Path, state: dict[str, Any]) -> str:
        """Verify every receipt, then delete only receipt-bound old sources."""
        entries = state["managed_sources"] + state["retired_sources"]
        current_sources = self._sources()
        by_id = {entry["id"]: entry for entry in current_sources}
        approved_generated_text_ids = {
            entry["new_id"]
            for entry in state["managed_sources"]
            if entry.get("new_id") is not None
        }
        approved_generated_text_ids.update(
            entry["approved_generated_text_source_id"]
            for entry in entries
            if entry.get("approved_generated_text_source_id") is not None
        )

        # This pass is deliberately completed before any deletion mutation.
        for entry in state["managed_sources"]:
            new_id = entry.get("new_id")
            new = by_id.get(new_id) if new_id is not None else None
            if new is None or new.get("status") != 2:
                raise RefreshError(
                    f"{entry['title']} processing is not confirmed ready; existing sources preserved"
                )
            if not isinstance(new_id, str):
                raise RefreshError(
                    f"{entry['title']} has no verified upload receipt; existing sources preserved"
                )
            self._validate_bound_source(
                new, new_id, entry["title"], approved_generated_text_ids
            )
            for candidate in self._matching_sources(current_sources, entry["title"]):
                if candidate["id"] in {
                    new_id,
                    entry.get("old_id"),
                }:
                    continue
                if candidate.get("type") == "generated_text":
                    self._validate_bound_source(
                        candidate,
                        candidate["id"],
                        entry["title"],
                        approved_generated_text_ids,
                    )
                raise RefreshError(
                    "Managed source identity is ambiguous; no deletion attempted"
                )

        # Reconcile and persist each old-source deletion independently. A lost
        # reply can therefore be retried by checking the bound UUID, never by
        # uploading the source set again or guessing from a title.
        for entry in entries:
            old_id = entry.get("old_id")
            if old_id is None or entry["deleted"]:
                continue
            current_sources = self._sources()
            by_id = {item["id"]: item for item in current_sources}
            old = by_id.get(old_id)
            if old is None:
                entry["deleted"] = True
                self._save(state_file, state)
                continue
            self._validate_bound_source(
                old,
                old_id,
                entry["title"],
                approved_generated_text_ids,
            )
            state["phase"] = "delete_intent"
            self._save(state_file, state)
            receipt = self._json(
                [
                    "source",
                    "delete",
                    old_id,
                    "--confirm",
                    "--json",
                    "--profile",
                    self.profile,
                ],
                "superseded-source deletion",
            )
            if (
                not isinstance(receipt, dict)
                or receipt.get("status") != "success"
                or receipt.get("deleted_source_ids") != [old_id]
                or receipt.get("deleted_count") != 1
            ):
                raise RefreshError(
                    "Deletion receipt is unconfirmed; retry refresh only to reconcile the saved IDs"
                )
            entry["deleted"] = True
            self._save(state_file, state)

        current_sources = self._sources()
        by_id = {entry["id"]: entry for entry in current_sources}
        for entry in state["managed_sources"]:
            new_id = entry["new_id"]
            new = by_id.get(new_id)
            if new is None or new.get("status") != 2:
                raise RefreshError(
                    "Replacement could not be verified; retry refresh only, not publication"
                )
            if not isinstance(new_id, str):
                raise RefreshError(
                    "Replacement has no verified upload receipt; retry refresh only"
                )
            self._validate_bound_source(
                new, new_id, entry["title"], approved_generated_text_ids
            )
        if any(
            entry.get("old_id") in by_id
            for entry in entries
            if entry.get("old_id") is not None
        ):
            raise RefreshError(
                "Superseded source deletion is incomplete; retry refresh only"
            )

        state["phase"] = "rename_pending"
        state["uploading_path"] = None
        self._save(state_file, state)
        self._rename_notebook()
        state["phase"] = "complete"
        self._save(state_file, state)
        return (
            f"updated ({self.title}; {len(state['managed_sources'])} processed sources "
            "and notebook title verified; unrelated sources untouched)"
        )

    def _notebook_title(self) -> str:
        details = self._json(
            ["notebook", "get", NOTEBOOK_ID, "--json", "--profile", self.profile],
            "notebook title verification",
        )
        if (
            not isinstance(details, dict)
            or details.get("notebook_id") != NOTEBOOK_ID
            or not isinstance(details.get("title"), str)
            or not details["title"]
        ):
            raise RefreshError(
                "Notebook title lookup returned incomplete or mismatched notebook identity"
            )
        return details["title"]

    def _rename_notebook(self) -> None:
        # Read before retrying an uncertain rename. Setting a title is idempotent,
        # but a lost reply may already have applied the exact requested value.
        if self._notebook_title() == self.title:
            return
        # This audited subcommand has no --json; discard its human-readable
        # output and independently verify the same notebook's JSON metadata.
        self._command(
            ["notebook", "rename", NOTEBOOK_ID, self.title, "--profile", self.profile],
            "notebook rename",
        )
        if self._notebook_title() != self.title:
            raise RefreshError(
                "Notebook title change is unconfirmed; retry refresh only, without re-uploading"
            )

    def _reject_title_downgrade(self) -> None:
        """Protect against a lost journal leaving a newer title in place."""
        current_title = self._notebook_title()
        match = re.fullmatch(rf"AI Guardian v({STABLE_VERSION})", current_title)
        if match and tuple(map(int, match.group(1).split("."))) > tuple(
            map(int, self.version.split("."))
        ):
            raise RefreshError(
                "A newer release is already reflected in the notebook title; notebook will not be downgraded"
            )

    def refresh(self, dry_run: bool = False) -> str:
        if dry_run:
            cli_problem = self._cli_problem()
            cli_status = (
                f"nlm CLI check failed: {cli_problem}"
                if cli_problem
                else "nlm CLI check passed; authentication and notebook access not checked"
            )
            source_inventory = "notebooklm-export.md, LICENSE, and optional NOTICE"
            source_override = (
                f"; explicitly replace generated-text source {self.generated_text_source_id}"
                if self.generated_text_source_id
                else ""
            )
            return (
                f"skipped (dry-run; would refresh {source_inventory} from v{self.version} "
                f"in notebook {NOTEBOOK_ID}; upload and verify every source, delete only "
                f"receipt-bound superseded sources, then rename to {self.title}; "
                f"{cli_status}{source_override})"
            )
        skipped = self._prerequisites()
        if skipped:
            return skipped
        self.verify_publication()
        inventory = self._inventory()
        digest = inventory["source_digests"][EXPORT_PATH]
        common = Path(self._git(["rev-parse", "--git-common-dir"]).strip())
        if not common.is_absolute():
            common = Path(self.repo_path) / common
        state_file = common / STATE_NAME
        with _locked(state_file):
            state = self._load(state_file)
            if state is None:
                self._reject_title_downgrade()
            if state:
                if tuple(map(int, self.version.split("."))) < tuple(
                    map(int, state["version"].split("."))
                ):
                    raise RefreshError(
                        "A newer release was already refreshed; notebook will not be downgraded"
                    )
                if state["schema"] == 1 and state["version"] == self.version:
                    if (
                        state["profile"] != self.profile
                        or state.get("generated_text_source_id")
                        != self.generated_text_source_id
                    ):
                        raise RefreshError(
                            "Refresh is bound to a different profile or explicit source ID"
                        )
                elif state["schema"] == STATE_SCHEMA and state["phase"] != "complete":
                    if (
                        state["version"] != self.version
                        or state["source_digests"] != inventory["source_digests"]
                        or state["inventory_digest"] != inventory["inventory_digest"]
                        or state["profile"] != self.profile
                        or state.get("generated_text_source_id")
                        != self.generated_text_source_id
                    ):
                        raise RefreshError(
                            "A different pending refresh must be reconciled first; no new upload"
                        )
            sources = self._sources()

            if state:
                if tuple(map(int, self.version.split("."))) < tuple(
                    map(int, state["version"].split("."))
                ):
                    raise RefreshError(
                        "A newer release was already refreshed; notebook will not be downgraded"
                    )

                if state["schema"] == 1:
                    if state["version"] == self.version and state["digest"] != digest:
                        raise RefreshError(
                            "Tagged release export changed since the saved refresh; preserve state for review"
                        )
                    if state["version"] == self.version and (
                        state["profile"] != self.profile
                        or state.get("generated_text_source_id")
                        != self.generated_text_source_id
                    ):
                        raise RefreshError(
                            "Refresh is bound to a different profile or explicit source ID"
                        )
                    if (
                        state["phase"] != "complete"
                        and state["version"] != self.version
                    ):
                        raise RefreshError(
                            "A different pending refresh must be reconciled first; no new upload"
                        )
                    state = self._legacy_to_v2(state, inventory, sources)
                    if (
                        state["version"] == self.version
                        and state["managed_sources"][0]["new_id"]
                    ):
                        current = {entry["id"]: entry for entry in sources}.get(
                            state["managed_sources"][0]["new_id"]
                        )
                        if current is None:
                            raise RefreshError(
                                "Existing export source is missing; existing sources preserved"
                            )
                        self._validate_bound_source(
                            current,
                            state["managed_sources"][0]["new_id"],
                            EXPORT_NAME,
                            {
                                state["managed_sources"][0]["new_id"],
                                state["managed_sources"][0].get(
                                    "approved_generated_text_source_id"
                                ),
                            }
                            - {None},
                        )
                        if current.get("status") != 2:
                            raise RefreshError(
                                "Existing export processing is not confirmed ready; existing sources preserved"
                            )
                    self._save(state_file, state)
                elif state["phase"] != "complete":
                    identity_matches = (
                        state["version"] == self.version
                        and state["source_digests"] == inventory["source_digests"]
                        and state["inventory_digest"] == inventory["inventory_digest"]
                        and state["profile"] == self.profile
                        and state.get("generated_text_source_id")
                        == self.generated_text_source_id
                    )
                    if not identity_matches:
                        raise RefreshError(
                            "A different pending refresh must be reconciled first; no new upload"
                        )
                    if state.get("uploading_path") is not None:
                        raise RefreshError(
                            "Previous upload outcome is unconfirmed; inspect the notebook and saved state. "
                            "No automatic re-upload or deletion; do not rerun publication."
                        )
                elif state["version"] == self.version:
                    if (
                        state["source_digests"] != inventory["source_digests"]
                        or state["inventory_digest"] != inventory["inventory_digest"]
                    ):
                        raise RefreshError(
                            "Tagged release source set changed since the saved refresh; preserve state for review"
                        )
                    if (
                        state["profile"] != self.profile
                        or state.get("generated_text_source_id")
                        != self.generated_text_source_id
                    ):
                        raise RefreshError(
                            "Completed refresh is bound to a different profile or explicit source ID"
                        )
                    return self._finish(state_file, state)

            if not state or state["phase"] == "complete":
                previous = state if state and state["phase"] == "complete" else None
                state = self._new_state(inventory, sources, previous)
                self._save(state_file, state)

            specs_by_path = {entry["path"]: entry for entry in inventory["files"]}
            managed_by_path = {
                entry["path"]: entry for entry in state["managed_sources"]
            }
            known_new_ids = {
                entry["new_id"]
                for entry in state["managed_sources"]
                if entry.get("new_id") is not None
            }
            for path, spec in specs_by_path.items():
                entry = managed_by_path[path]
                if entry.get("new_id") is not None:
                    continue
                state["uploading_path"] = path
                self._save(state_file, state)
                new_id = self._upload_file(spec, state["baseline"], known_new_ids)
                entry["new_id"] = new_id
                known_new_ids.add(new_id)
                state["uploading_path"] = None
                self._save(state_file, state)

            state["phase"] = "uploaded"
            self._save(state_file, state)
            return self._finish(state_file, state)
