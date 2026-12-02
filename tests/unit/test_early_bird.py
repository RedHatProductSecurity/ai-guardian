import hashlib
import io
import tarfile
import zipfile
from pathlib import Path

import pytest

from scripts import early_bird
from scripts.early_bird import (
    development_base,
    find_verified_publication,
    next_dev_version,
    prepare_tree,
    validate_ordering,
)


def test_next_dev_version_is_monotonic_and_does_not_reuse_numbers():
    assert (
        next_dev_version("1.24.0", ["1.24.0.dev1", "1.24.0.dev7"], 3) == "1.24.0.dev8"
    )


def test_next_dev_version_uses_planned_base_not_incremented_release():
    assert next_dev_version("2.0.0", ["1.99.0.dev99"]) == "2.0.0.dev1"


def test_development_base_rejects_stable_versions():
    with pytest.raises(ValueError):
        development_base("1.24.0")


def test_pep440_ordering_is_documented_policy():
    validate_ordering("1.24.0")


def test_prepare_tree_writes_version_and_full_sha_without_touching_source(
    tmp_path: Path,
):
    source = tmp_path / "source"
    (source / "src" / "ai_guardian").mkdir(parents=True)
    (source / "pyproject.toml").write_text('version = "1.24.0-dev"\n', encoding="utf-8")
    (source / "src" / "ai_guardian" / "__init__.py").write_text(
        '__version__ = "1.24.0-dev"\n', encoding="utf-8"
    )
    destination = tmp_path / "build"
    prepare_tree(source, destination, "1.24.0.dev1", "a" * 40)
    assert 'version = "1.24.0.dev1"' in (destination / "pyproject.toml").read_text()
    assert (
        '"1.24.0.dev1"'
        in (destination / "src" / "ai_guardian" / "__init__.py").read_text()
    )
    assert (
        "source_sha=" + "a" * 40 in (destination / "EARLY_BIRD_PROVENANCE").read_text()
    )
    assert 'version = "1.24.0-dev"' in (source / "pyproject.toml").read_text()


class _Response:
    def __init__(self, payload):
        self.payload = payload

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self):
        return self.payload


def _publication_payload(source_sha="a" * 40, include_sdist=True):
    version = "1.24.0.dev1"
    wheel_buffer = io.BytesIO()
    with zipfile.ZipFile(wheel_buffer, "w") as archive:
        archive.writestr(
            f"ai_guardian-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: ai-guardian\nVersion: {version}\n",
        )
        archive.writestr(
            "ai_guardian/EARLY_BIRD_PROVENANCE",
            f"version={version}\nsource_sha={source_sha}\n",
        )
    files = [
        (
            f"ai_guardian-{version}-py3-none-any.whl",
            wheel_buffer.getvalue(),
        )
    ]
    if include_sdist:
        sdist_buffer = io.BytesIO()
        with tarfile.open(fileobj=sdist_buffer, mode="w:gz") as archive:
            content = f"version={version}\nsource_sha={source_sha}\n".encode()
            entry = tarfile.TarInfo(f"ai-guardian-{version}/EARLY_BIRD_PROVENANCE")
            entry.size = len(content)
            archive.addfile(entry, io.BytesIO(content))
        files.append((f"ai-guardian-{version}.tar.gz", sdist_buffer.getvalue()))
    response_files = []
    downloads = {}
    for filename, data in files:
        url = f"https://pypi.org/packages/{filename}"
        downloads[url] = data
        response_files.append(
            {
                "filename": filename,
                "url": url,
                "digests": {"sha256": hashlib.sha256(data).hexdigest()},
            }
        )
    return {"releases": {version: response_files}}, downloads


def test_find_verified_publication_requires_complete_matching_distributions(
    monkeypatch,
):
    payload, downloads = _publication_payload()
    monkeypatch.setattr(
        early_bird.urllib.request,
        "urlopen",
        lambda url, timeout: _Response(downloads[url]),
    )

    assert find_verified_publication("1.24.0", "a" * 40, payload) == "1.24.0.dev1"


def test_find_verified_publication_does_not_match_another_source(monkeypatch):
    payload, downloads = _publication_payload("b" * 40)
    monkeypatch.setattr(
        early_bird.urllib.request,
        "urlopen",
        lambda url, timeout: _Response(downloads[url]),
    )

    assert find_verified_publication("1.24.0", "a" * 40, payload) is None


def test_find_verified_publication_rejects_partial_matching_publication(monkeypatch):
    payload, downloads = _publication_payload(include_sdist=False)
    monkeypatch.setattr(
        early_bird.urllib.request,
        "urlopen",
        lambda url, timeout: _Response(downloads[url]),
    )

    with pytest.raises(ValueError, match="partial"):
        find_verified_publication("1.24.0", "a" * 40, payload)


def test_pypi_lookup_errors_are_not_treated_as_an_absent_publication(monkeypatch):
    def unavailable(*_args, **_kwargs):
        raise OSError("registry unavailable")

    monkeypatch.setattr(early_bird.urllib.request, "urlopen", unavailable)

    with pytest.raises(OSError, match="registry unavailable"):
        find_verified_publication("1.24.0", "a" * 40)
