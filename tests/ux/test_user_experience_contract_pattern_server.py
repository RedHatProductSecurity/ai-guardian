"""UX security contracts for remote pattern-server trust decisions."""

import hashlib
import json
import logging
from unittest.mock import MagicMock, patch
from urllib.parse import urlparse

import pytest
import requests


def test_unpinned_remote_patterns_remain_inactive(tmp_path, monkeypatch):
    """
    USER EXPERIENCE: unpinned remote patterns are not silently trusted.

    The configured server may be reachable, but the scanner continues using
    its bundled baseline rather than activating unverifiable remote content.
    """
    from ai_guardian.patterns.server import PatternServerClient

    monkeypatch.setenv("AI_GUARDIAN_PATTERN_TOKEN", "synthetic-token")
    client = PatternServerClient(
        {
            "url": "https://patterns.example.com",
            "allow_untrusted_host": True,
            "cache": {"path": str(tmp_path / "patterns.toml")},
        }
    )
    with patch("ai_guardian.patterns.server.requests.get") as request:
        assert client._fetch_patterns() is False
        request.assert_not_called()


def test_fresh_cache_with_invalid_pin_reports_integrity_failure(tmp_path, caplog):
    """A fresh cache with an invalid pin must not be reported as expired."""
    from ai_guardian.patterns.server import PatternServerClient

    cache_path = tmp_path / "patterns.toml"
    cache_path.write_bytes(b'[metadata]\nversion = "1.0.0"\n')
    client = PatternServerClient(
        {
            "url": "https://raw.githubusercontent.com",
            "patterns_endpoint": "/leaktk/patterns/main/bundle",
            "sha256": "not-a-sha256-pin",
            "cache": {"path": str(cache_path)},
        }
    )
    cache_time = cache_path.stat().st_mtime
    with (
        patch("ai_guardian.patterns.server.requests.get") as request,
        patch("ai_guardian.patterns.server.time.time", return_value=cache_time + 1),
        caplog.at_level(logging.ERROR, logger="ai_guardian.patterns.server"),
    ):
        assert client.get_patterns_path() is None

    request.assert_not_called()
    assert "Cached patterns unusable" in caplog.text
    assert "configured SHA-256 pin is missing or invalid" in caplog.text
    assert "Cached patterns expired" not in caplog.text


def test_expired_cache_keeps_expired_diagnosis_when_refresh_fails(tmp_path, caplog):
    """An expired verified cache must retain the expired-cache diagnosis."""
    from ai_guardian.patterns.server import PatternServerClient

    content = b'[metadata]\nversion = "1.0.0"\n'
    cache_path = tmp_path / "patterns.toml"
    cache_path.write_bytes(content)
    digest = hashlib.sha256(content).hexdigest()
    metadata_path = cache_path.with_suffix(cache_path.suffix + ".meta.json")
    metadata_path.write_text(
        json.dumps({"sha256": digest, "verified": True}), encoding="utf-8"
    )
    client = PatternServerClient(
        {
            "url": "https://raw.githubusercontent.com",
            "patterns_endpoint": "/leaktk/patterns/main/bundle",
            "sha256": digest,
            "cache": {"path": str(cache_path)},
        }
    )
    cache_time = cache_path.stat().st_mtime
    with (
        patch(
            "ai_guardian.patterns.server.requests.get",
            side_effect=requests.exceptions.ConnectionError("offline"),
        ),
        patch(
            "ai_guardian.patterns.server.time.time",
            return_value=cache_time + 169 * 3600,
        ),
        caplog.at_level(logging.ERROR, logger="ai_guardian.patterns.server"),
    ):
        assert client.get_patterns_path() is None

    assert "Cached patterns expired and refresh failed" in caplog.text


def test_verified_pattern_diagnostics_are_value_safe(tmp_path):
    """Operator diagnostics expose provenance without authentication material."""
    from ai_guardian.patterns.server import PatternServerClient

    content = b'[metadata]\nversion = "1.0.0"\n'
    client = PatternServerClient(
        {
            "url": "https://raw.githubusercontent.com",
            "patterns_endpoint": "/leaktk/patterns/main/bundle",
            "sha256": hashlib.sha256(content).hexdigest(),
            "cache": {"path": str(tmp_path / "patterns.toml")},
        }
    )
    with patch("ai_guardian.patterns.server.requests.get") as request:
        response = request.return_value
        response.status_code = 200
        response.content = content
        response.text = content.decode()
        assert client._fetch_patterns() is True

    info = client.verification_info()
    assert info["verification_state"] == "verified"
    assert urlparse(info["source"]).hostname == "raw.githubusercontent.com"
    assert "token" not in str(info).lower()


@pytest.mark.parametrize(
    "cache_state", ["verified", "tampered", "unverified", "expired"]
)
def test_offline_pattern_cache_requires_verified_unexpired_bytes(tmp_path, cache_state):
    """
    USER EXPERIENCE: verified remote patterns remain active during a server outage.

    After a successful pinned fetch, a failed refresh reuses the verified bundle
    until expiration. Altered, unverified, or expired caches remain inactive.
    """
    from ai_guardian.patterns.server import PatternServerClient

    content = b'[metadata]\nname = "caf\xc3\xa9"\n'
    config = {
        "url": "https://raw.githubusercontent.com",
        "patterns_endpoint": "/leaktk/patterns/main/bundle",
        "sha256": hashlib.sha256(content).hexdigest(),
        "cache": {"path": str(tmp_path / "patterns.toml")},
    }
    response = MagicMock(status_code=200, content=content, text=content.decode("utf-8"))
    with (
        patch(
            "ai_guardian.patterns.server.requests.get", return_value=response
        ) as request,
        patch.object(PatternServerClient, "_get_auth_token", return_value=None),
    ):
        client = PatternServerClient(config)
        assert client.get_patterns_path() == client.cache_path
        assert client.cache_path.read_bytes() == content
        cached_at = client.cache_path.stat().st_mtime
        if cache_state == "tampered":
            client.cache_path.write_bytes(content + b"# altered\n")
        elif cache_state == "unverified":
            client.metadata_path.unlink()

        request.side_effect = requests.exceptions.ConnectionError(
            "Synthetic offline server"
        )
        age_hours = 169 if cache_state == "expired" else 13
        with patch(
            "ai_guardian.patterns.server.time.time",
            return_value=cached_at + age_hours * 3600,
        ):
            patterns = PatternServerClient(config).get_patterns()

        if cache_state == "verified":
            assert patterns == {"metadata": {"name": "caf\u00e9"}}
            assert client.cache_path.read_bytes() == content
            assert client._cache_is_usable()
        else:
            assert patterns is None
        assert request.call_count == 2
