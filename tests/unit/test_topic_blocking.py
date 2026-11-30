import pytest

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


@pytest.mark.parametrize(
    ("weaker", "stronger"),
    [
        ("warn", "block"),
        ("log", "block"),
        ("ask", "block"),
        ("warn", "ask"),
        ("log", "ask"),
        ("log", "warn"),
    ],
)
@pytest.mark.parametrize("reverse", [False, True])
def test_strongest_matching_action_is_independent_of_topic_order(
    weaker, stronger, reverse
):
    topics = [
        {"name": action, "action": action, "patterns": [r"prod\.internal"]}
        for action in (weaker, stronger)
    ]
    if reverse:
        topics.reverse()

    finding = TopicBlockingScanner(_config(topics=topics)).scan("prod.internal")

    assert finding["action"] == stronger
    assert finding["topic"] == stronger


@pytest.mark.parametrize("action", ["block", "ask", "warn", "log"])
def test_equal_actions_preserve_configured_topic_and_pattern_order(action):
    finding = TopicBlockingScanner(
        _config(
            topics=[
                {
                    "name": "first",
                    "action": action,
                    "patterns": [r"prod\.internal", r"example\.internal"],
                    "message": "First topic's custom message",
                },
                {
                    "name": "second",
                    "action": action,
                    "patterns": [r"example\.internal"],
                    "message": "Second topic's custom message",
                },
            ]
        )
    ).scan("example.internal\nprefix prod.internal")

    assert finding == {
        "topic": "first",
        "pattern": r"prod\.internal",
        "matched_text": "prod.internal",
        "line_number": 2,
        "start_column": 7,
        "end_column": 20,
        "action": action,
        "message": "First topic's custom message",
    }


@pytest.mark.parametrize(
    ("global_action", "inherited_action", "expected"),
    [
        ("block", None, "block"),
        ("ask", None, "ask"),
        ("warn", None, "warn"),
        ("log", None, "log"),
        ("block", "invalid", "block"),
        ("ask", "invalid", "ask"),
        ("warn", "invalid", "warn"),
        ("invalid", None, "block"),
    ],
)
def test_inherited_and_fallback_actions_participate_in_precedence(
    global_action, inherited_action, expected
):
    inherited = {"name": "inherited", "patterns": [r"prod\.internal"]}
    if inherited_action is not None:
        inherited["action"] = inherited_action
    finding = TopicBlockingScanner(
        _config(
            action=global_action,
            topics=[
                {"name": "advisory", "patterns": [r"prod\.internal"], "action": "log"},
                inherited,
            ],
        )
    ).scan("prod.internal")

    assert finding["action"] == expected
    assert finding["topic"] == ("advisory" if expected == "log" else "inherited")


def test_only_matching_topics_participate_in_precedence():
    finding = TopicBlockingScanner(
        _config(
            topics=[
                {"name": "restricted", "patterns": ["UNMATCHED"], "action": "block"},
                {"name": "review", "patterns": [r"prod\.internal"], "action": "warn"},
            ]
        )
    ).scan("prod.internal")

    assert finding["topic"] == "review"
    assert finding["action"] == "warn"


@pytest.mark.parametrize(
    "scan_kwargs", [{"file_path": "notes.md"}, {"tool_name": "Search"}, {}]
)
def test_exclusions_still_apply_to_multiple_matching_topics(scan_kwargs):
    config = _config(
        topics=[
            {"name": action, "patterns": [r"prod\.internal"], "action": action}
            for action in ("log", "warn", "ask", "block")
        ],
        ignore_files=["*.md"],
        ignore_tools=["Search"],
        allowlist_patterns=["approved"],
    )
    content = "prod.internal" if scan_kwargs else "approved prod.internal"

    assert TopicBlockingScanner(config).scan(content, **scan_kwargs) is None


@pytest.mark.parametrize("action", ["block", "ask", "warn", "log"])
def test_runner_preserves_selected_action_message_and_location(action):
    topics = [
        {
            "name": "advisory",
            "patterns": [r"prod\.internal"],
            "action": "log",
            "message": "Advisory custom message",
        },
        {
            "name": "selected",
            "patterns": [r"prod\.internal"],
            "action": action,
            "message": "Selected custom message",
        },
    ]

    result = run_topic_blocking_scan(
        "header\nprefix prod.internal",
        config=_config(topics=topics),
        file_path="draft.txt",
    )

    assert result is not None
    assert result.detected is True
    assert result.should_block is (action in {"block", "ask"})
    assert result.error_message == (
        "" if action == "log" else "Selected custom message"
    )
    assert result.extra == {
        "action": action,
        "topic": "advisory" if action == "log" else "selected",
    }
    assert result.file_path == "draft.txt"
    assert result.line_number == 2
    assert result.start_column == 7
    assert result.end_column == 20
    assert result.matched_text == "prod.internal"
    assert result.matched_pattern == r"prod\.internal"
