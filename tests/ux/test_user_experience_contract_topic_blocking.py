"""Opt-in topic policy on real prompt, pre-tool, and post-tool hook paths.

Manual verification with synthetic rules in an isolated project:
1. Configure the topic ``internal`` to match ``TOPIC_FIXTURE`` and opt in.
2. Return that marker from a tool: block must deny the result, warn must display
   an advisory, and log must record the finding without changing the result.
3. Return ordinary content or opt out: no topic warning or denial should appear.
4. With topic warn/log and secret redaction enabled, secret output must still be
   sanitized through the host's existing supported output-replacement contract.
5. Match multiple topics: block takes precedence over ask, warn, and log; ask
   takes precedence over advisories, regardless of topic configuration order.
These tests verify adapter responses, not native host loading or delivery.
"""

import json
from unittest.mock import Mock

import pytest

from ai_guardian.constants import ActionMode, HookEvent, ViolationType
from ai_guardian.hook_processing import process_hook_data
from ai_guardian.scanners.scan_result import ScanResult


@pytest.fixture
def topic_hook(monkeypatch, tmp_path):
    """Use explicit policy, mock unrelated scanners, and isolate all user state."""
    from ai_guardian import hook_processing
    from ai_guardian.hook_events import post_tool_use

    hook_processing._ensure_hook_events_imported()
    monkeypatch.chdir(tmp_path)
    config: dict = {
        name: {"enabled": False}
        for name in (
            "annotations",
            "password_likelihood",
            "pii",
            "prompt_injection",
            "context_poisoning",
            "offensive_language",
            "transcript_scanning",
            "config_scanner",
            "permissions",
            "image_scanning",
            "security_instructions",
            "supply_chain",
            "code_scanning",
            "canary_detection",
            "exfil_detection",
            "secret_redaction",
        )
    }
    config["secret_scanning"] = {"enabled": True}
    config["topic_blocking"] = {
        "enabled": True,
        "action": "block",
        "topics": [{"name": "internal", "patterns": ["TOPIC_FIXTURE"]}],
        "ignore_files": [],
        "ignore_tools": [],
        "allowlist_patterns": [],
    }
    config["on_scan_error"] = "block"
    for name, section in config.items():
        if isinstance(section, dict):
            monkeypatch.setattr(
                "ai_guardian.config.loaders._load_" + name + "_config",
                lambda section=section: (section, None),
            )
    monkeypatch.setattr(
        "ai_guardian.config.loaders._load_config_file", lambda: (config, None)
    )
    monkeypatch.setattr(
        "ai_guardian.config.loaders._load_pattern_server_config", lambda: None
    )
    monkeypatch.setattr(
        "ai_guardian.config.loaders._get_on_scan_error_action", lambda: ActionMode.BLOCK
    )
    monkeypatch.setattr(
        hook_processing, "_handle_bootstrap_scan", Mock(return_value=None)
    )
    monkeypatch.setattr(
        hook_processing, "is_non_blocking_findings_enabled", lambda: False
    )
    history = Mock()
    monkeypatch.setattr(hook_processing, "ViolationLogger", Mock(return_value=history))
    context = Mock()
    context.get_pretool_context.return_value = None
    monkeypatch.setattr(
        "ai_guardian.hook_context.HookContextManager", Mock(return_value=context)
    )
    monkeypatch.setattr(post_tool_use, "_advance_transcript_position", Mock())
    monkeypatch.setattr(
        post_tool_use, "_scan_decoded_post_tool_content", lambda *_a, **_k: []
    )
    for name in (
        "run_secret_scan",
        "run_pii_scan",
        "run_prompt_injection_scan",
        "run_context_poisoning_scan",
        "run_offensive_language_scan",
    ):
        monkeypatch.setattr(post_tool_use, name, Mock(return_value=None))
    return config, history


def _post_hook(content="TOPIC_FIXTURE", host="claude", tool="Bash", file_path=None):
    return {
        "_ide_type": host,
        "hook_event_name": "PostToolUse",
        "session_id": "topic-contract",
        "tool_use_id": "topic-result",
        "tool_name": tool,
        "tool_input": {
            "command": "synthetic-output",
            "file_path": file_path,
            "url": "https://example.test/topic",
        },
        "tool_response": {"output": content},
    }


@pytest.mark.parametrize("host", ["claude", "opencode", "kilo", "pi", "omp"])
@pytest.mark.parametrize("action", ["block", "warn", "log"])
@pytest.mark.parametrize("secrets_enabled", [True, False])
@pytest.mark.parametrize("tool", ["Bash", "WebFetch"])
def test_topic_output_actions_use_production_hook(
    topic_hook, host, action, secrets_enabled, tool
):
    """USER EXPERIENCE: topic policy applies even when secret scanning is off."""
    config, history = topic_hook
    config["topic_blocking"]["action"] = action
    config["secret_scanning"]["enabled"] = secrets_enabled

    result = process_hook_data(_post_hook(host=host, tool=tool))
    payload = json.loads(result["output"] or "{}")

    assert result.get("_hook_failure") is not True
    assert bool(result.get("_blocked")) is (action == "block")
    if action == "block":
        assert payload["decision"] == "block"
        assert payload["systemMessage"] == (
            "Discussion of sensitive topic 'internal' is not allowed"
        )
        assert payload["hookSpecificOutput"]["additionalContext"] == (
            "Operation blocked by ai-guardian: sensitive topic detected"
        )
    elif action == "warn":
        assert "Sensitive topic detected" in payload["systemMessage"]
        assert "execution allowed" in payload["systemMessage"]
    else:
        assert payload == {}
    assert "TOPIC_FIXTURE" not in json.dumps(payload)
    history.log_violation.assert_called_once()
    record = history.log_violation.call_args.kwargs
    assert record["violation_type"] == ViolationType.TOPIC_BLOCKED
    assert record["action_taken"] == action
    assert record["context"]["tool_name"] == tool


@pytest.mark.parametrize(
    "exception",
    ["clean", "disabled", "no_topics", "allowlisted", "ignored_file", "ignored_tool"],
)
def test_topic_output_clean_and_excluded_content_is_silent(topic_hook, exception):
    """USER EXPERIENCE: clean content and explicit exclusions are quietly allowed."""
    config, history = topic_hook
    section = config["topic_blocking"]
    hook = _post_hook(file_path="notes.md")
    if exception == "clean":
        hook["tool_response"]["output"] = "Ordinary software design discussion"
    elif exception == "disabled":
        section["enabled"] = False
    elif exception == "no_topics":
        section["topics"] = []
    elif exception == "allowlisted":
        section["allowlist_patterns"] = ["TOPIC_FIXTURE"]
    elif exception == "ignored_file":
        section["ignore_files"] = ["*.md"]
    else:
        section["ignore_tools"] = ["Bash"]

    result = process_hook_data(hook)

    assert result.get("_hook_failure") is not True
    assert result.get("_blocked") is not True
    assert json.loads(result["output"] or "{}") == {}
    history.log_violation.assert_not_called()


@pytest.mark.parametrize("action", ["warn", "log"])
@pytest.mark.parametrize("host", ["opencode", "kilo", "pi", "omp"])
@pytest.mark.parametrize("redaction_action", ["warn", "log"])
def test_topic_advisory_does_not_bypass_secret_redaction(
    topic_hook, monkeypatch, action, host, redaction_action
):
    """USER EXPERIENCE: nonblocking topics never release unredacted secret output."""
    config, history = topic_hook
    config["topic_blocking"]["action"] = action
    config["secret_redaction"].update(enabled=True, action=redaction_action)
    monkeypatch.setattr(
        "ai_guardian.hook_events.post_tool_use.run_secret_scan",
        Mock(
            return_value=ScanResult(
                detected=True,
                should_block=True,
                violation_type=ViolationType.SECRET_DETECTED,
                error_message="Synthetic secret detected",
                matched_text="SYNTHETIC_PRIVATE_VALUE",
            )
        ),
    )
    redactor = Mock()
    redactor.redact.return_value = {
        "redacted_text": "TOPIC_FIXTURE [REDACTED]",
        "redactions": [
            {"type": "synthetic", "position": 14, "strategy": "full_redact"}
        ],
    }
    monkeypatch.setattr(
        "ai_guardian.scanners.secret_redactor.SecretRedactor",
        Mock(return_value=redactor),
    )

    result = process_hook_data(
        _post_hook("TOPIC_FIXTURE SYNTHETIC_PRIVATE_VALUE", host)
    )
    payload = json.loads(result["output"])

    assert result.get("_blocked") is not True
    assert result.get("_hook_failure") is not True
    assert "SYNTHETIC_PRIVATE_VALUE" not in result["output"]
    replacement = payload["hookSpecificOutput"]["updatedToolOutput"]
    assert replacement == (
        "TOPIC_FIXTURE [REDACTED]"
        if host == "kilo"
        else {"stdout": "TOPIC_FIXTURE [REDACTED]", "stderr": "", "interrupted": False}
    )
    assert ("Sensitive topic detected" in payload.get("systemMessage", "")) is (
        action == "warn"
    )
    assert any(
        call.kwargs["violation_type"] == ViolationType.TOPIC_BLOCKED
        for call in history.log_violation.call_args_list
    )


def test_topic_ask_blocks_headless_output(topic_hook):
    """USER EXPERIENCE: an opted-in ask rule without a display denies the result."""
    config, _history = topic_hook
    config["topic_blocking"]["action"] = "ask"

    result = process_hook_data(_post_hook())

    assert result["_blocked"] is True
    assert result.get("_hook_failure") is not True
    assert "Discussion of sensitive topic 'internal' is not allowed" in result["output"]


@pytest.mark.parametrize("allow", [True, False])
def test_topic_ask_uses_shared_invocation_scoped_decision(
    topic_hook, monkeypatch, allow
):
    """USER EXPERIENCE: explicit Allow Once continues with a notice; denial blocks."""
    from ai_guardian.hook_events import post_tool_use
    from ai_guardian.ui.ask_dialog import AskDecision, AskResult

    config, history = topic_hook
    config["topic_blocking"]["action"] = "ask"
    ask = Mock(
        return_value=AskResult(
            decision=AskDecision.ALLOW_ONCE if allow else AskDecision.BLOCK
        )
    )
    log_ask = Mock()
    monkeypatch.setattr(post_tool_use, "_handle_ask_mode_auto", ask)
    monkeypatch.setattr(post_tool_use, "_log_ask_decision", log_ask)

    result = process_hook_data(_post_hook())
    payload = json.loads(result["output"] or "{}")

    assert bool(result.get("_blocked")) is not allow
    assert result.get("_hook_failure") is not True
    assert "TOPIC_FIXTURE" not in result["output"]
    if allow:
        assert payload["systemMessage"]
        assert "decision" not in payload
    ask.assert_called_once()
    assert ask.call_args.args[1] == ViolationType.TOPIC_BLOCKED
    assert ask.call_args.kwargs["hook_context"]["hook_event"] == HookEvent.POST_TOOL_USE
    log_ask.assert_called_once()
    history.log_violation.assert_called_once()
    assert history.log_violation.call_args.kwargs["action_taken"] == (
        "allow" if allow else "block"
    )


def test_topic_rule_action_overrides_global_action_on_tool_output(topic_hook):
    """USER EXPERIENCE: a blocking topic remains blocking under a global warn default."""
    config, _history = topic_hook
    config["topic_blocking"]["action"] = "warn"
    config["topic_blocking"]["topics"][0]["action"] = "block"

    result = process_hook_data(_post_hook())

    assert result["_blocked"] is True
    assert result.get("_hook_failure") is not True


@pytest.mark.parametrize("pii_action", ["block", "redact", "warn", "log-only"])
def test_topic_warning_preserves_pii_output_policy(topic_hook, monkeypatch, pii_action):
    """USER EXPERIENCE: a topic notice neither bypasses PII policy nor vanishes on allow."""
    config, _history = topic_hook
    config["topic_blocking"]["action"] = "warn"
    config["pii"].update(enabled=True, action=pii_action)
    monkeypatch.setattr(
        "ai_guardian.hook_events.post_tool_use.run_pii_scan",
        Mock(
            return_value=ScanResult.from_pii_scan(
                has_pii=True,
                redacted_text="TOPIC_FIXTURE [PII_REDACTED]",
                redactions=[
                    {
                        "type": "ssn",
                        "line_number": 1,
                        "column": 15,
                        "original_length": len("SYNTHETIC_PII_VALUE"),
                    }
                ],
                warning_message="Synthetic PII detected",
            )
        ),
    )

    result = process_hook_data(
        _post_hook("TOPIC_FIXTURE SYNTHETIC_PII_VALUE", host="opencode")
    )
    payload = json.loads(result["output"] or "{}")

    assert result.get("_hook_failure") is not True
    assert bool(result.get("_blocked")) is (pii_action == "block")
    assert "SYNTHETIC_PII_VALUE" not in result["output"]
    if pii_action != "block":
        assert "Sensitive topic detected" in payload["systemMessage"]
    if pii_action == "redact":
        assert payload["hookSpecificOutput"]["updatedToolOutput"]["stdout"] == (
            "TOPIC_FIXTURE [PII_REDACTED]"
        )
    else:
        assert "updatedToolOutput" not in payload["hookSpecificOutput"]


def _policy_hook(event):
    if event == "PostToolUse":
        return _post_hook()
    hook = {
        "_ide_type": "claude",
        "hook_event_name": event,
        "session_id": "topic-contract",
    }
    if event == "UserPromptSubmit":
        hook["prompt"] = "TOPIC_FIXTURE"
    elif event == "PreToolUse":
        hook["tool_name"] = "Read"
        hook["tool_use_id"] = "topic-read"
        hook["tool_input"] = {"file_path": "draft.txt"}
    return hook


@pytest.fixture
def allow_topic_ask(topic_hook, monkeypatch, tmp_path):
    """Intercept both hook policy paths without opening UI or contacting a daemon."""
    from ai_guardian import hook_processing
    from ai_guardian.hook_events import post_tool_use
    from ai_guardian.ui.ask_dialog import AskDecision, AskResult

    (tmp_path / "draft.txt").write_text("TOPIC_FIXTURE", encoding="utf-8")
    ask = Mock(return_value=AskResult(decision=AskDecision.ALLOW_ONCE))

    def handle_ask(action, *args, **kwargs):
        return ask(action, *args, **kwargs) if action == "ask" else None

    for module in (hook_processing, post_tool_use):
        monkeypatch.setattr(module, "_handle_ask_mode_auto", handle_ask)
        monkeypatch.setattr(module, "_log_ask_decision", Mock())
    return ask


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
@pytest.mark.parametrize("weaker", ["warn", "log", "ask"])
@pytest.mark.parametrize("reverse", [False, True])
@pytest.mark.parametrize("inherited", [False, True])
def test_matching_block_cannot_be_hidden_by_another_topic(
    topic_hook, allow_topic_ask, event, weaker, reverse, inherited
):
    """USER EXPERIENCE: an applicable block cannot become advisory or Allow Once."""
    config, history = topic_hook
    config["secret_scanning"]["enabled"] = False
    config["topic_blocking"]["action"] = "block" if inherited else "warn"
    restricted = {
        "name": "restricted",
        "patterns": ["TOPIC_FIXTURE"],
        "message": "Restricted topic must not be disclosed",
    }
    if not inherited:
        restricted["action"] = "block"
    topics = [
        {
            "name": "weaker",
            "patterns": ["TOPIC_FIXTURE"],
            "action": weaker,
            "message": "Earlier policy is not the controlling restriction",
        },
        restricted,
    ]
    if reverse:
        topics.reverse()
    config["topic_blocking"]["topics"] = topics

    result = process_hook_data(_policy_hook(event))

    assert result.get("_hook_failure") is not True
    assert result["_blocked"] is True
    assert "Restricted topic must not be disclosed" in result["output"]
    assert "Earlier policy is not the controlling restriction" not in result["output"]
    allow_topic_ask.assert_not_called()
    history.log_violation.assert_called_once()
    assert history.log_violation.call_args.kwargs["action_taken"] == "block"


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
@pytest.mark.parametrize("advisory", ["warn", "log"])
@pytest.mark.parametrize("reverse", [False, True])
def test_matching_ask_cannot_be_hidden_by_an_advisory(
    topic_hook, allow_topic_ask, event, advisory, reverse
):
    """USER EXPERIENCE: Ask still requires an explicit decision when advisories match."""
    config, history = topic_hook
    config["secret_scanning"]["enabled"] = False
    config["topic_blocking"]["topics"] = [
        {"name": "advisory", "patterns": ["TOPIC_FIXTURE"], "action": advisory},
        {
            "name": "approval",
            "patterns": ["TOPIC_FIXTURE"],
            "action": "ask",
            "message": "Topic requires explicit approval",
        },
    ]
    if reverse:
        config["topic_blocking"]["topics"].reverse()

    result = process_hook_data(_policy_hook(event))

    assert result.get("_hook_failure") is not True
    assert result.get("_blocked") is not True
    allow_topic_ask.assert_called_once()
    assert allow_topic_ask.call_args.args[:2] == ("ask", ViolationType.TOPIC_BLOCKED)
    assert allow_topic_ask.call_args.kwargs["error_msg"] == (
        "Topic requires explicit approval"
    )
    history.log_violation.assert_called_once()
    assert history.log_violation.call_args.kwargs["action_taken"] == "allow"


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
@pytest.mark.parametrize("reverse", [False, True])
def test_matching_log_cannot_hide_a_warning(
    topic_hook, allow_topic_ask, event, reverse
):
    """USER EXPERIENCE: multiple advisory topics still show the applicable warning."""
    config, history = topic_hook
    config["secret_scanning"]["enabled"] = False
    topics = [
        {"name": action, "patterns": ["TOPIC_FIXTURE"], "action": action}
        for action in ("log", "warn")
    ]
    if reverse:
        topics.reverse()
    config["topic_blocking"]["topics"] = topics

    result = process_hook_data(_policy_hook(event))
    payload = json.loads(result["output"] or "{}")

    assert result.get("_hook_failure") is not True
    assert result.get("_blocked") is not True
    assert "Sensitive topic detected" in payload["systemMessage"]
    allow_topic_ask.assert_not_called()
    history.log_violation.assert_called_once()
    assert history.log_violation.call_args.kwargs["action_taken"] == "warn"
