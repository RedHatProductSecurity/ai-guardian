"""Pinned Qwen command-hook wire, failure, and E2E-fixture contracts."""

import builtins
import json
import subprocess
from io import StringIO
from pathlib import Path
from runpy import run_path
from unittest.mock import patch

import pytest

from ai_guardian.constants import HookEvent, QWEN_MANAGED_HOOK_EVENTS
from ai_guardian.hook_adapters import detect_adapter, get_adapter_by_ide_type
from ai_guardian.hook_adapters.qwen import QwenCodeAdapter
from ai_guardian.hook_processing import extract_tool_result, process_hook_data
from ai_guardian.response_format import IDEType
from ai_guardian_hook_runtime import build_failure_response, ensure_hook_response, main


def hook(event="PreToolUse", **fields):
    return {
        "_ide_type": "qwen",
        "hook_event_name": event,
        "session_id": "qwen-unit",
        "tool_use_id": "qwen-call",
        "tool_name": "run_shell_command",
        "tool_input": {"command": "pwd"},
        "prompt": "Describe this project.",
        "tool_response": {
            "llmContent": "clean output",
            "returnDisplay": "clean output",
        },
        **fields,
    }


@pytest.fixture(autouse=True)
def isolate_identity(monkeypatch):
    monkeypatch.delenv("AI_GUARDIAN_IDE_TYPE", raising=False)
    monkeypatch.delenv("AI_GUARDIAN_HOOK_EVENT", raising=False)


@pytest.mark.parametrize("event", QWEN_MANAGED_HOOK_EVENTS)
def test_qwen_explicit_identity_and_native_event_mapping(event, monkeypatch):
    data = hook(event)
    adapter = detect_adapter(data)
    assert isinstance(adapter, QwenCodeAdapter)
    assert adapter.agent_type == "qwen"
    assert adapter.normalize_input(data).event == adapter.EVENTS[event]
    assert isinstance(get_adapter_by_ide_type(IDEType.QWEN), QwenCodeAdapter)
    unmarked = {k: v for k, v in data.items() if k != "_ide_type"}
    assert not QwenCodeAdapter.can_handle(unmarked)
    assert not isinstance(detect_adapter(unmarked), QwenCodeAdapter)
    monkeypatch.setenv("AI_GUARDIAN_IDE_TYPE", "qwen")
    assert isinstance(detect_adapter(unmarked), QwenCodeAdapter)


@pytest.mark.parametrize("native,canonical", list(QwenCodeAdapter.TOOL_MAP.items()))
def test_qwen_native_tool_mapping_preserves_raw_payload(tmp_path, native, canonical):
    data = hook(
        cwd=str(tmp_path),
        tool_name=native,
        tool_input={
            "file_path": "actual.txt",
            "path": "different.txt",
            "command": "pwd",
        },
    )
    normalized = QwenCodeAdapter().normalize_input(data)
    assert normalized.tool_name == canonical
    assert normalized.file_path == str(tmp_path / "actual.txt")
    assert normalized.raw_data is data
    assert data["tool_input"]["file_path"] == "actual.txt"
    assert normalized.tool_use_id == "qwen-call"


@pytest.mark.parametrize(
    "fields",
    [
        {"hook_event_name": None},
        {"hook_event_name": []},
        {"hook_event_name": "Unknown"},
        {"tool_name": 7},
        {"tool_name": ""},
        {"tool_input": []},
        {"tool_input": "{}"},
        {"cwd": 7},
        {"cwd": "relative"},
        {"tool_name": "read_file", "tool_input": {"file_path": []}},
        {"tool_name": "write_file", "tool_input": {}},
        {"tool_input": {"command": ["pwd"]}},
        {"hook_event_name": "PostToolUse", "tool_response": {"output": "not-native"}},
        {"hook_event_name": "PostToolUse", "tool_response": {"llmContent": 12}},
        {"hook_event_name": "UserPromptSubmit", "prompt": None},
    ],
)
def test_qwen_malformed_input_is_process_failure_not_empty_scan(fields):
    data = hook(**fields)
    with pytest.raises(ValueError):
        QwenCodeAdapter().normalize_input(data)
    result = process_hook_data(data)
    if result["exit_code"] == 0:
        output = json.loads(result["output"])
        assert output["decision"] == "block"
        assert output["continue"] is False
    else:
        assert result["output"] is None


def test_prompt_provenance_is_scanned_without_claiming_replacement():
    data = hook("UserPromptSubmit", submitted_prompt="original", prompt="expanded")
    normalized = QwenCodeAdapter().normalize_input(data)
    assert normalized.prompt_text == "original\nexpanded"
    assert normalized.transcript_path is None
    assert QwenCodeAdapter().get_default_transcript_paths() == []


@pytest.mark.parametrize("event", list(QwenCodeAdapter.EVENTS.values()))
def test_clean_and_warning_contract_has_no_permission_override_or_raw_details(event):
    adapter = QwenCodeAdapter()
    assert json.loads(adapter.format_response(False, hook_event=event)["output"]) == {}
    result = adapter.format_response(
        False,
        hook_event=event,
        warning_message="private scanner payload",
        violation_type="secret_detected",
    )
    output = json.loads(result["output"])
    assert "private" not in result["output"]
    assert "execution allowed" in output["systemMessage"]
    assert output["hookSpecificOutput"]["additionalContext"] == output["systemMessage"]
    assert "permissionDecision" not in output["hookSpecificOutput"]
    assert "decision" not in output
    assert "continue" not in output
    assert result.get("_blocked") is not True


@pytest.mark.parametrize(
    "event", [HookEvent.PROMPT, HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE]
)
def test_denial_is_sanitized_and_has_native_event_specific_fields(event):
    result = QwenCodeAdapter().format_response(
        True,
        hook_event=event,
        error_message="private scanner payload",
        warning_message="private warning",
        redacted_output="private best-effort replacement",
        violation_type="secret_detected",
    )
    output = json.loads(result["output"])
    assert "private" not in result["output"]
    assert result["_blocked"] is True
    if event == HookEvent.PRE_TOOL_USE:
        assert output["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert (
            output["hookSpecificOutput"]["permissionDecisionReason"]
            == output["systemMessage"]
        )
    else:
        assert output["decision"] == "block"
        assert output["continue"] is False
        assert output["stopReason"] == output["reason"]
    assert ensure_hook_response(hook(event.display_name), result) == result


def test_post_replacement_request_is_refused_not_returned_as_an_ignored_field():
    result = QwenCodeAdapter().format_response(
        False, hook_event=HookEvent.POST_TOOL_USE, modified_output="best-effort-result"
    )
    output = json.loads(result["output"])
    assert output["continue"] is False
    assert "best-effort-result" not in result["output"]
    assert "updatedToolOutput" not in result["output"]
    assert "updatedInput" not in result["output"]


@pytest.mark.parametrize("action", ["allow", "block"])
@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
def test_process_failure_defers_to_installed_native_failure_policy(action, event):
    result = build_failure_response(hook(event), action)
    if event == "PostToolUse":
        output = json.loads(result["output"])
        assert result["exit_code"] == 0
        assert output["decision"] == "block"
        assert output["continue"] is False
        assert output["stopReason"]
        assert result["_blocked"] is True
    else:
        assert result["exit_code"] == 1
        assert result["output"] is None
        assert result["_hook_failure"] is True


@pytest.mark.parametrize(
    "response",
    [
        None,
        {},
        [],
        {"output": None, "exit_code": 0},
        {"output": "not-json", "exit_code": 0},
        {"output": "[]", "exit_code": 0},
        {"output": '{"continue":"false"}', "exit_code": 0},
        {"output": '{"decision":[]}', "exit_code": 0},
        {"output": '{"hookSpecificOutput":[]}', "exit_code": 0},
        {"output": '{"hookSpecificOutput":{"permissionDecision":[]}}', "exit_code": 0},
        {"output": "{}", "exit_code": True},
        {"output": "{}", "exit_code": 0, "_blocked": True},
    ],
)
def test_invalid_daemon_response_cannot_become_a_successful_qwen_hook(response):
    result = ensure_hook_response(hook(), response, "allow")
    assert result["exit_code"] == 1
    assert result["output"] is None


@pytest.mark.parametrize("error", [ImportError, SyntaxError, TimeoutError])
def test_startup_failure_has_no_private_diagnostic_or_successful_allow(
    error, monkeypatch, capsys
):
    original_import = builtins.__import__

    def failed_import(name, *args, **kwargs):
        if name == "ai_guardian.cli":
            raise error("private startup payload")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr("sys.argv", ["ai-guardian", "--ide", "qwen"])
    monkeypatch.setattr("sys.stdin", StringIO(json.dumps(hook())))
    with patch("builtins.__import__", side_effect=failed_import):
        assert main() == 1
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "private" not in captured.err


def test_post_scan_uses_actual_llm_content_not_display_or_a_sibling():
    data = hook(
        "PostToolUse",
        tool_response={
            "llmContent": [{"text": "first\nsecond"}, {"text": "third"}],
            "returnDisplay": "display only",
            "output": "wrong sibling",
        },
    )
    text, tool = extract_tool_result(data)
    assert text == "first\nsecond\nthird"
    assert tool == "Bash"


def test_every_qwen_e2e_case_uses_a_valid_native_payload(tmp_path, monkeypatch):
    # Inspect the fixture contract only; CI runs its subprocess/integration matrix.
    monkeypatch.setenv("AI_GUARDIAN_TEST_IDE", "qwen")
    monkeypatch.delenv("AI_GUARDIAN_TEST_OPENCODE_GENERATION", raising=False)
    matrix = run_path(
        str(Path(__file__).parents[1] / "integration/test_ide_hooks_e2e.py")
    )
    environment = {"project": tmp_path, "blocked_file": tmp_path / "denied.txt"}
    for event, cases in matrix["EVENT_CASES"]["qwen"].items():
        for case in cases:
            data = matrix["_payload"]("qwen", case, event, environment)
            normalized = QwenCodeAdapter().normalize_input(data)
            assert normalized.event.display_name == event
            if event in ("PreToolUse", "PostToolUse"):
                assert normalized.tool_name in ("Bash", "Read")
                assert normalized.tool_input
            if event == "PostToolUse":
                assert "llmContent" in normalized.tool_response


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
@pytest.mark.parametrize(
    "failed_process,incomplete", [(True, False), (False, True), (False, False)]
)
def test_e2e_denial_requires_successful_native_decision_not_generic_failure(
    tmp_path, monkeypatch, event, failed_process, incomplete
):
    monkeypatch.setenv("AI_GUARDIAN_TEST_IDE", "qwen")
    monkeypatch.delenv("AI_GUARDIAN_TEST_OPENCODE_GENERATION", raising=False)
    matrix = run_path(
        str(Path(__file__).parents[1] / "integration/test_ide_hooks_e2e.py")
    )
    assertion = matrix["_assert_runtime_case"]
    response: dict = {"decision": "block"}
    if not incomplete:
        if event == "PreToolUse":
            response = {
                "hookSpecificOutput": {
                    "hookEventName": event,
                    "permissionDecision": "deny",
                }
            }
        else:
            response["continue"] = False
    result = subprocess.CompletedProcess(
        [], 1 if failed_process else 0, json.dumps(response), ""
    )
    environment = {"project": tmp_path, "blocked_file": tmp_path / "denied.txt"}
    with patch.dict(assertion.__globals__, {"_run_command": lambda *_: result}):
        if failed_process or incomplete:
            with pytest.raises(AssertionError):
                assertion("qwen", "block", event, "unused", environment)
        else:
            assertion("qwen", "block", event, "unused", environment)
