"""Tests for the web IDE Sessions filters (#2207)."""

import inspect
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, call, patch

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")


def test_ide_dropdown_is_searchable():
    from ai_guardian.web.pages.ide_sessions import create_ide_sessions_page

    assert '.props("use-input")' in inspect.getsource(create_ide_sessions_page)


def test_ide_options_start_with_all():
    from ai_guardian.web.pages.ide_sessions import _get_ide_options
    from ai_guardian.ide_registry import (
        CONSOLE_CAPABILITY_SESSION_BROWSER,
        get_console_ide_options,
    )

    assert _get_ide_options() == get_console_ide_options(
        CONSOLE_CAPABILITY_SESSION_BROWSER,
        include_all=True,
        include_unavailable=True,
    )
    assert _get_ide_options()["zoocode"] == "ZooCode"
    assert _get_ide_options()["kilo"] == "Kilo Code"
    options = list(_get_ide_options().items())
    assert options[0] == ("", "All")
    labels = [label for _, label in options[1:]]
    assert labels == sorted(labels, key=str.casefold)


@pytest.fixture
def session_page(monkeypatch):
    import nicegui
    from ai_guardian.web.pages import ide_sessions as page

    storage = {}
    app = MagicMock()
    app.storage.user = storage
    monkeypatch.setattr(nicegui, "app", app)
    ui = MagicMock()
    selects = []

    def make_select(**kwargs):
        select = MagicMock()
        select.value = kwargs.get("value")
        select.classes.return_value = select
        select.props.return_value = select
        selects.append(select)
        return select

    ui.select.side_effect = make_select
    ui.number.return_value.classes.return_value.props.return_value.value = 1000
    ui.input.return_value.classes.return_value.value = ""
    monkeypatch.setattr(page, "ui", ui)
    monkeypatch.setattr(page, "create_header", MagicMock())
    monkeypatch.setattr(page, "create_sidebar", MagicMock())
    monkeypatch.setattr(page, "create_sort_toggle", MagicMock())
    monkeypatch.setattr(page, "create_pause_toggle", MagicMock())
    monkeypatch.setattr(page, "is_client_deleted", lambda _: False)
    monkeypatch.setattr(page, "_render_stats", MagicMock())
    monkeypatch.setattr(page, "_render_session_list", MagicMock())
    monkeypatch.setattr(page, "_get_auto_refresh_interval", lambda *_: 5)
    discover = MagicMock(return_value=[])
    monkeypatch.setattr(page, "_discover_sessions", discover)
    io_bound = AsyncMock(side_effect=lambda function, *args: function(*args))
    monkeypatch.setattr(page, "run", SimpleNamespace(io_bound=io_bound))
    default_ide = MagicMock(return_value="cursor")
    monkeypatch.setattr("ai_guardian.sessions.discovery.get_default_ide", default_ide)
    service = MagicMock()
    service.get_daemon_config.return_value = {}

    def build():
        ui.timer.reset_mock()
        page.create_ide_sessions_page(service, "test-daemon")
        return selects[-2], ui.timer.call_args.args[1]

    return SimpleNamespace(
        storage=storage,
        build=build,
        discover=discover,
        default_ide=default_ide,
        io_bound=io_bound,
        service=service,
    )


@pytest.mark.asyncio
@pytest.mark.parametrize("saved", ["kilo", "", "omp"])
async def test_last_ide_is_selected_before_initial_load(session_page, saved):
    session_page.storage["ide_sessions_ide"] = saved
    select, initialize = session_page.build()
    assert select.value == saved
    await initialize()
    assert select.value == saved
    session_page.default_ide.assert_not_called()
    session_page.discover.assert_called_once_with(saved, 1000)


@pytest.mark.asyncio
@pytest.mark.parametrize("saved", [None, "removed-ide", ["invalid-value"]])
async def test_missing_or_invalid_saved_ide_uses_detected_default(session_page, saved):
    session_page.storage["ide_sessions_ide"] = saved
    select, initialize = session_page.build()
    await initialize()
    assert select.value == "cursor"
    session_page.default_ide.assert_called_once_with({})
    session_page.discover.assert_called_once_with("cursor", 1000)


@pytest.mark.asyncio
async def test_changed_ide_is_saved_and_restored_on_next_page(session_page):
    select, _ = session_page.build()
    select.value = "kilo"
    await select.on_value_change.call_args.args[0](SimpleNamespace(value="kilo"))
    assert session_page.storage["ide_sessions_ide"] == "kilo"
    reopened_select, initialize = session_page.build()
    assert reopened_select.value == "kilo"
    await initialize()
    assert reopened_select.value == "kilo"


@pytest.mark.asyncio
async def test_delayed_default_detection_does_not_overwrite_user_selection(
    session_page,
):
    select, initialize = session_page.build()
    on_change = select.on_value_change.call_args.args[0]

    async def io_bound(function, *args):
        if function == session_page.service.get_daemon_config:
            select.value = "kilo"
            await on_change(SimpleNamespace(value="kilo"))
        return function(*args)

    session_page.io_bound.side_effect = io_bound
    await initialize()
    assert select.value == "kilo"
    assert session_page.storage["ide_sessions_ide"] == "kilo"
    assert all(call.args[0] == "kilo" for call in session_page.discover.call_args_list)


def test_discover_sessions_for_selected_ide():
    from ai_guardian.web.pages.ide_sessions import _discover_sessions

    with patch(
        "ai_guardian.sessions.discovery.discover_sessions",
        return_value=[{"session_id": "one", "ide": "cursor"}],
    ) as discover:
        sessions = _discover_sessions("cursor", 25)

    assert sessions == [{"session_id": "one", "ide": "cursor"}]
    discover.assert_called_once_with("cursor", None, 25)


def test_discover_sessions_for_all_ides_combines_and_limits_by_recency():
    from ai_guardian.web.pages.ide_sessions import _discover_sessions

    discovered = {
        "claude": [{"session_id": "old", "ide": "claude", "modified": 1}],
        "cursor": [
            {"session_id": "new", "ide": "cursor", "modified": 3},
            {"session_id": "middle", "ide": "cursor", "modified": 2},
        ],
    }

    with (
        patch(
            "ai_guardian.sessions.discovery.get_supported_ides",
            return_value=["claude", "cursor"],
        ),
        patch(
            "ai_guardian.sessions.discovery.discover_sessions",
            side_effect=lambda ide, _project, _limit: discovered[ide],
        ) as discover,
    ):
        sessions = _discover_sessions("", 2)

    assert [session["session_id"] for session in sessions] == ["new", "middle"]
    assert discover.call_args_list == [
        call("claude", None, 2),
        call("cursor", None, 2),
    ]


def test_discover_sessions_deduplicates_shared_cline_and_zoocode_readers(tmp_path):
    from ai_guardian.web.pages.ide_sessions import _discover_sessions

    shared = {
        "session_id": "same-task",
        "file_path": str(tmp_path / "cline" / "tasks" / "same-task"),
        "modified": 2,
    }

    with (
        patch(
            "ai_guardian.sessions.discovery.get_supported_ides",
            return_value=["cline", "zoocode"],
        ),
        patch(
            "ai_guardian.sessions.discovery.discover_sessions",
            return_value=[shared],
        ) as discover,
    ):
        sessions = _discover_sessions("", 10)

    assert sessions == [shared]
    assert discover.call_count == 2


def test_all_sessions_preserves_distinct_sessions_in_one_database(tmp_path):
    from ai_guardian.web.pages.ide_sessions import _discover_sessions

    sessions = [
        {
            "ide": "kilo",
            "session_id": session_id,
            "file_path": str(tmp_path / "kilo.db"),
            "modified": modified,
        }
        for session_id, modified in (("older", 1), ("newer", 2))
    ]
    with (
        patch(
            "ai_guardian.sessions.discovery.get_supported_ides",
            return_value=["kilo"],
        ),
        patch(
            "ai_guardian.sessions.discovery.discover_sessions",
            return_value=sessions,
        ),
    ):
        assert _discover_sessions("", 10) == list(reversed(sessions))


def test_session_local_day_uses_local_timezone():
    from datetime import datetime

    from ai_guardian.web.pages.ide_sessions import _session_local_day

    timestamp = datetime(2025, 6, 15, 13, 45).timestamp()
    assert _session_local_day(timestamp) == datetime.fromtimestamp(timestamp).date()


def test_session_local_day_handles_missing_or_invalid_timestamps():
    from ai_guardian.web.pages.ide_sessions import _session_local_day

    assert _session_local_day(None) is None
    assert _session_local_day("not-a-timestamp") is None


def test_format_day_label_identifies_today_and_yesterday():
    from datetime import date, timedelta

    from ai_guardian.web.pages.ide_sessions import _format_day_label

    assert _format_day_label(date.today()) == "Today"
    assert _format_day_label(date.today() - timedelta(days=1)) == "Yesterday"
