from ai_guardian.hook_events.scanners import run_topic_blocking_scan
from ai_guardian.scanners.topic_blocking import TopicBlockingScanner


def _config(**overrides):
    config = {
        "enabled": True,
        "action": "block",
        "topics": [
            {
                "name": "internal",
                "patterns": [r"prod\.internal"],
                "message": "Internal infrastructure is restricted",
            }
        ],
        "ignore_files": [],
        "ignore_tools": [],
        "allowlist_patterns": [],
    }
    config.update(overrides)
    return config


def test_disabled_by_default_and_without_topics():
    assert TopicBlockingScanner().scan("prod.internal") is None
    assert TopicBlockingScanner({"enabled": True}).scan("prod.internal") is None


def test_matching_topic_returns_configured_action_and_location():
    finding = TopicBlockingScanner(_config()).scan("ask about prod.internal")
    assert finding["topic"] == "internal"
    assert finding["action"] == "block"
    assert finding["line_number"] == 1


def test_ignores_files_tools_and_allowlisted_content():
    config = _config(
        ignore_files=["*.md"], ignore_tools=["Search"], allowlist_patterns=["approved"]
    )
    scanner = TopicBlockingScanner(config)
    assert scanner.scan("prod.internal", file_path="notes.md") is None
    assert scanner.scan("prod.internal", tool_name="Search") is None
    assert scanner.scan("approved prod.internal") is None


def test_runner_honors_per_topic_action():
    result = run_topic_blocking_scan(
        "prod.internal",
        config=_config(
            topics=[
                {"name": "internal", "patterns": [r"prod\.internal"], "action": "warn"}
            ]
        ),
    )
    assert result is not None
    assert result.violation_type == "topic_blocked"
    assert result.detected is True
    assert result.should_block is False
    assert result.extra["action"] == "warn"
