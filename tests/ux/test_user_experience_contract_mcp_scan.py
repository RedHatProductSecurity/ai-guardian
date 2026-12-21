"""UX contract for aggregate-only MCP directory scan responses."""

import json
from types import SimpleNamespace
from unittest.mock import patch

import pytest

pytest.importorskip("mcp", reason="MCP SDK requires Python >= 3.10")

from ai_guardian.mcp.server import create_server


def test_mcp_scan_summary_withholds_finding_metadata(tmp_path):
    """
    USER EXPERIENCE: MCP scan summary -> counts without finding metadata.

    Scenario:
    1. The user asks an MCP client to scan a project.
    2. The scanner finds a sensitive result with a path, coordinates, URL, and snippet.
    3. The client receives the summary tool response.

    Expected User Experience:
    - The response contains scanned-file and violation counts plus rule-type counts.
    - The response does not expose finding paths, coordinates, URLs, snippets, or matches.
    - The user can request a protected detailed report separately for human review.
    """
    findings = [
        {
            "rule_id": "SECRET-001",
            "file_path": "private/config.py",
            "line_number": 7,
            "source_url": "https://internal.example/secret",
            "snippet": "token = 'sensitive'",
            "matched_text": "sensitive",
        }
    ]
    with patch(
        "ai_guardian.scanners.file_scanner.run_directory_scan",
        return_value=SimpleNamespace(findings=findings, scanned_files=1),
    ):
        server = create_server()
        tool = server._tool_manager._tools["scan_directory"]
        result = tool.fn(path=str(tmp_path))

    result_text = json.dumps(result)
    assert result["scanned_files"] == 1
    assert result["violations"] == 1
    assert result["by_type"] == {"SECRET-001": 1}
    assert "private/config.py" not in result_text
    assert "https://internal.example/secret" not in result_text
    assert "sensitive" not in result_text
    assert "file_path" not in result
    assert "line_number" not in result
    assert "source_url" not in result
    assert "snippet" not in result
    assert "matched_text" not in result
