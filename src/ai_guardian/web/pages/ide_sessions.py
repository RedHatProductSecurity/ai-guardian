"""IDE Sessions page — multi-IDE conversation browser."""

import json
import os
import urllib.parse
from datetime import date, datetime, timedelta

from nicegui import run, ui

from ai_guardian.ide_registry import (
    CONSOLE_CAPABILITY_SESSION_BROWSER,
    get_console_ide_capability_gaps,
    get_console_ide_options,
    get_ide_integration,
)
from ai_guardian.web.client_state import is_client_deleted
from ai_guardian.web.components.header import create_header, create_sidebar
from ai_guardian.web.components.step_render import (
    STEP_ICON_MAP,
    compute_context_tokens,
    create_pause_toggle,
    create_sort_toggle,
    escape_html,
    format_token_count,
    render_content_block,
    render_text_block,
    render_violation_badge,
    render_violation_summary,
)

MAX_SESSION_DISCOVERY = 1000


def _format_session_header(title: str, model: str) -> str:
    """Format a session title without empty model parentheses."""
    display_title = title or "Untitled"
    return f"{display_title} ({model})" if model else display_title


def create_ide_sessions_page(service, daemon_name: str):
    sidebar = create_sidebar(daemon_name, current=f"/{daemon_name}/ide-sessions")
    create_header(daemon_name, drawer=sidebar)

    with ui.column().classes("flex-grow p-6 gap-4"):
        ui.label("IDE Sessions").classes("text-2xl font-bold")
        ui.label("Browse conversations from AI coding assistants.").classes(
            "text-xs text-grey-6"
        )

        saved_ide = None
        try:
            from nicegui import app as _app

            saved_sort = _app.storage.user.get("ide_sessions_sort_newest", True)
            saved_ide = _app.storage.user.get("ide_sessions_ide")
        except Exception:
            saved_sort = True

        PAGE_SIZE = 50
        state = {
            "sessions": [],
            "ide": "",
            "load_fn": None,
            "newest_first": saved_sort,
            "page": 1,
            "day": date.today(),
        }

        auto_timer = {"ref": None, "paused": False}

        with ui.row().classes("items-end gap-4 w-full"):
            ide_options = _get_ide_options()
            if not isinstance(saved_ide, str) or saved_ide not in ide_options:
                saved_ide = None
            ide_select = (
                ui.select(
                    options=ide_options,
                    value=saved_ide if saved_ide is not None else "claude",
                    label="IDE",
                )
                .classes("w-48")
                .props("use-input")
            )

            project_select = ui.select(
                options={"": "All Projects"},
                value="",
                label="Project",
            ).classes("w-64")

            search_input = ui.input(
                label="Search",
                placeholder="Search title, model, session ID...",
            ).classes("flex-grow")

            top_input = (
                ui.number(label="Top", value=1000, min=10, max=1000, step=100)
                .classes("w-24")
                .props("dense")
            )

            async def _on_refresh():
                state["page"] = 1
                fn = state["load_fn"]
                if fn:
                    await fn()

            ui.button("Refresh", icon="refresh", on_click=_on_refresh).props(
                "dense outline"
            )

            async def _reload_sessions():
                state["page"] = 1
                fn = state["load_fn"]
                if fn:
                    await fn()

            create_sort_toggle(state, "ide_sessions_sort_newest", _reload_sessions)
            create_pause_toggle(auto_timer)

        with ui.row().classes("items-center gap-2 w-full"):

            async def _previous_day():
                state["day"] -= timedelta(days=1)
                state["page"] = 1
                fn = state["load_fn"]
                if fn:
                    await fn()

            async def _next_day():
                if state["day"] < date.today():
                    state["day"] += timedelta(days=1)
                    state["page"] = 1
                    fn = state["load_fn"]
                    if fn:
                        await fn()

            async def _today():
                state["day"] = date.today()
                state["page"] = 1
                fn = state["load_fn"]
                if fn:
                    await fn()

            previous_day_btn = ui.button("◀ Day", on_click=_previous_day).props(
                "dense outline"
            )
            day_label = ui.label().classes("text-sm font-bold")
            next_day_btn = ui.button("Day ▶", on_click=_next_day).props("dense outline")
            ui.button("Today", on_click=_today).props("dense flat")

            async def _prev_page():
                if state["page"] > 1:
                    state["page"] -= 1
                    fn = state["load_fn"]
                    if fn:
                        await fn()

            async def _next_page():
                state["page"] += 1
                fn = state["load_fn"]
                if fn:
                    await fn()

            prev_btn = ui.button("◀ Prev", on_click=_prev_page).props("dense outline")
            page_label = ui.label("").classes("text-xs text-grey-5")
            next_btn = ui.button("Next ▶", on_click=_next_page).props("dense outline")

        stats_row = ui.row().classes("w-full gap-4")
        cards_container = ui.column().classes("w-full gap-2")

        async def load_sessions():
            if is_client_deleted(ui.context.client):
                return

            ide = ide_select.value
            state["ide"] = ide

            limit = int(top_input.value or 1000)
            all_sessions = await run.io_bound(_discover_sessions, ide, limit)
            state["sessions"] = all_sessions

            _populate_project_dropdown(all_sessions, project_select)

            sessions = all_sessions
            proj_filter = project_select.value or ""
            if proj_filter:
                sessions = [s for s in sessions if s.get("project_path") == proj_filter]

            selected_day = state["day"]
            sessions = [
                s
                for s in sessions
                if _session_local_day(s.get("modified")) == selected_day
            ]

            search = (search_input.value or "").strip().lower()
            if search:
                sessions = [
                    s
                    for s in sessions
                    if search in (s.get("title", "") or "").lower()
                    or search in (s.get("session_id", "") or "").lower()
                    or search in (s.get("model", "") or "").lower()
                    or search in (s.get("project_path", "") or "").lower()
                ]

            sessions.sort(
                key=lambda s: s.get("modified", 0),
                reverse=state["newest_first"],
            )
            _render_stats(sessions, stats_row, ide)

            day_label.set_text(_format_day_label(selected_day))
            next_day_btn.set_enabled(selected_day < date.today())
            previous_day_btn.set_enabled(True)

            total_matches = len(sessions)
            total_pages = max(1, -(-total_matches // PAGE_SIZE))
            state["page"] = max(1, min(state["page"], total_pages))
            page = state["page"]
            start = (page - 1) * PAGE_SIZE
            page_sessions = sessions[start : start + PAGE_SIZE]

            _render_session_list(page_sessions, cards_container, daemon_name, ide)

            prev_btn.set_enabled(page > 1)
            next_btn.set_enabled(page < total_pages)
            page_label.set_text(
                f"Page {page} of {total_pages} ({total_matches} matches)"
            )

            if auto_timer["ref"] is None and not auto_timer.get("paused"):
                interval = _get_auto_refresh_interval(service, daemon_name)
                auto_timer["ref"] = ui.timer(interval, load_sessions)

        state["load_fn"] = load_sessions

        async def _on_ide_change(e):
            nonlocal saved_ide
            saved_ide = e.value
            try:
                from nicegui import app as _app

                _app.storage.user["ide_sessions_ide"] = e.value
            except Exception:
                pass
            state["page"] = 1
            await load_sessions()

        async def _on_filter_change():
            state["page"] = 1
            await load_sessions()

        ide_select.on_value_change(_on_ide_change)
        project_select.on_value_change(lambda _: _on_filter_change())
        search_input.on_value_change(lambda _: _on_filter_change())
        top_input.on_value_change(lambda _: _on_filter_change())

        async def _detect_and_load():
            if saved_ide is None:
                from ai_guardian.sessions.discovery import get_default_ide

                try:
                    target = service.get_target_by_name(daemon_name)
                    if target:
                        config = await run.io_bound(service.get_daemon_config, target)
                    else:
                        config = {}
                except Exception:
                    config = {}

                ide = await run.io_bound(get_default_ide, config or {})
                if saved_ide is None:
                    ide_select.value = ide
            await load_sessions()

        ui.timer(0.1, _detect_and_load, once=True)


def _get_ide_options():
    options = get_console_ide_options(
        CONSOLE_CAPABILITY_SESSION_BROWSER,
        include_unavailable=True,
    )
    return {
        "": "All",
        **dict(sorted(options.items(), key=lambda item: item[1].casefold())),
    }


def _discover_sessions(ide, limit):
    """Discover sessions for one IDE, or combine sessions from every IDE."""
    from ai_guardian.sessions.discovery import discover_sessions, get_supported_ides

    limit = max(1, min(int(limit), MAX_SESSION_DISCOVERY))
    if ide:
        return discover_sessions(ide, None, limit)

    sessions = []
    seen_sessions = set()
    for supported_ide in get_supported_ides():
        for session in discover_sessions(supported_ide, None, limit):
            identity = (
                session.get("file_path") or session.get("ide"),
                session.get("session_id"),
            )
            if identity in seen_sessions:
                continue
            seen_sessions.add(identity)
            sessions.append(session)
    sessions.sort(key=lambda session: session.get("modified", 0), reverse=True)
    return sessions[:limit]


def _populate_project_dropdown(sessions, project_select):
    """Populate project dropdown from discovered sessions."""
    paths = sorted(
        {s.get("project_path", "") for s in sessions if s.get("project_path")}
    )
    options = {"": "All Projects"}
    for p in paths:
        options[p] = _shorten_path(p)
    current = project_select.value
    project_select.options = options
    if current not in options:
        project_select.value = ""
    project_select.update()


def _shorten_path(path):
    """Shorten a path for dropdown display."""
    parts = path.rstrip("/").split("/")
    if len(parts) <= 3:
        return path
    return f".../{'/'.join(parts[-2:])}"


def _session_local_day(modified):
    """Return the local calendar day for a session timestamp."""
    if not modified:
        return None
    try:
        return datetime.fromtimestamp(float(modified)).date()
    except (TypeError, ValueError, OSError, OverflowError):
        return None


def _format_day_label(selected_day):
    """Format the selected day for the session navigator."""
    today = date.today()
    if selected_day == today:
        return "Today"
    if selected_day == today - timedelta(days=1):
        return "Yesterday"
    return selected_day.strftime("%a, %b %d, %Y").replace(" 0", " ")


def _render_stats(sessions, container, ide):
    container.clear()
    if not sessions:
        return

    total = len(sessions)
    total_tokens = sum(
        s.get("token_usage", {}).get("input_tokens", 0)
        + s.get("token_usage", {}).get("output_tokens", 0)
        for s in sessions
    )
    projects = len(
        {s.get("project_path", "") for s in sessions if s.get("project_path")}
    )
    models = sorted({s.get("model", "") for s in sessions if s.get("model")})

    with container:
        with ui.card().classes("bg-grey-9"):
            with ui.row().classes("gap-6"):
                _stat_chip("Sessions", str(total))
                _stat_chip("Projects", str(projects))
                _stat_chip("Total Tokens", f"{total_tokens:,}")
                _stat_chip("Models", ", ".join(models) if models else "—")


_TOOLTIPS = {
    "Sessions": "Number of conversation sessions found for this IDE",
    "Projects": "Distinct project directories with sessions",
    "Total Tokens": "Sum of input + output tokens across all listed sessions",
    "Models": "LLM models used across all listed sessions",
    "Project:": "Working directory this session was started in",
    "Modified:": "Last time the session file was written to",
    "Messages:": "Total user + assistant messages in the session",
    "Tokens:": "Input + output tokens consumed by the session (sent to and received from the API)",
    "Cache Read:": "Prompt tokens served from cache instead of reprocessed — saves cost but still counted toward context",
    "Cache Create:": "Prompt tokens written into cache for reuse by subsequent turns",
    "Size:": "Session file size on disk",
    "Input:": "Tokens sent to the model (prompt, context, tool results)",
    "Output:": "Tokens generated by the model (responses, tool calls)",
    "Total:": "Input + output tokens combined",
    "Started:": "Timestamp of the first message in the session",
    "Last:": "Timestamp of the most recent message in the session",
    "Context:": "Total tokens sent to the model per API call: input + cache read + cache create",
    "Context %:": "Percentage of the model's context window used by this session",
    "Mode:": "Cursor composer mode (agent, edit, etc.)",
}


def _stat_chip(label, value):
    with ui.column().classes("gap-0"):
        lbl = ui.label(label).classes("text-xs text-grey-6")
        tip = _TOOLTIPS.get(label)
        if tip:
            lbl.tooltip(tip)
        ui.label(value).classes("text-sm font-bold")


def _tlabel(text):
    """Render a grey label with tooltip from _TOOLTIPS dict."""
    lbl = ui.label(text).classes("text-xs text-grey-6")
    tip = _TOOLTIPS.get(text)
    if tip:
        lbl.tooltip(tip)
    return lbl


def _render_session_list(sessions, container, daemon_name, ide):
    container.clear()
    if not sessions:
        with container:
            gap = get_console_ide_capability_gaps(
                CONSOLE_CAPABILITY_SESSION_BROWSER
            ).get(ide)
            integration = get_ide_integration(ide)
            message = (
                f"Session browsing is not available for {integration.display_name}: {gap}"
                if gap and integration
                else "No sessions found."
            )
            ui.label(message).classes("text-grey-6")
        return

    with container:
        for s in sessions:
            _render_session_card(s, daemon_name, s.get("ide", ide))


def _render_session_card(session, daemon_name, ide):
    title = session.get("title", "") or "Untitled"
    model = session.get("model", "") or ""
    session_id = session.get("session_id", "")
    project_path = session.get("project_path", "") or ""
    msg_count = session.get("message_count", 0)
    tokens = session.get("token_usage", {})
    total_input = tokens.get("input_tokens", 0)
    total_output = tokens.get("output_tokens", 0)
    total_tok = total_input + total_output
    cache_read = tokens.get("cache_read_input_tokens", 0)
    context_tok = compute_context_tokens(tokens)
    ctx_pct = session.get("context_usage_percent", 0)
    mode = session.get("mode", "")

    modified = session.get("modified", 0)
    date_str = ""
    if modified:
        try:
            dt = datetime.fromtimestamp(modified)
            date_str = dt.strftime("%Y-%m-%d %H:%M")
        except (OSError, ValueError):
            pass

    size_bytes = session.get("size_bytes", 0)
    size_str = _format_size(size_bytes) if size_bytes else ""

    file_path = session.get("file_path", "")
    summary = {
        key: session[key]
        for key in (
            "title",
            "model",
            "message_count",
            "token_usage",
            "modified",
            "size_bytes",
        )
        if key in session
    }
    detail_params = urllib.parse.urlencode(
        {
            "file": file_path,
            "session": session_id,
            "ide": ide,
            "summary": json.dumps(summary, default=str),
        }
    )
    detail_url = f"/{daemon_name}/ide-session-detail?{detail_params}"

    with ui.card().classes("w-full"):
        with ui.row().classes("items-center gap-2 w-full"):
            ui.icon("terminal").classes("text-blue text-sm")
            ui.link(title, detail_url).classes(
                "font-bold text-sm text-blue-4 hover:text-blue-3"
            ).style("text-decoration: underline dotted; text-underline-offset: 3px")
            if model:
                ui.label(f"({model})").classes("text-xs text-grey-6")
            ide_integration = get_ide_integration(ide)
            ui.label(
                ide_integration.display_name if ide_integration else ide.title()
            ).classes("text-xs").style(
                "background: #37474f; padding: 1px 6px; border-radius: 4px"
            )

        with ui.grid(columns=4).classes("gap-1 mt-1"):
            if project_path:
                _tlabel("Project:")
                ui.label(project_path).classes("text-xs").style(
                    "font-family: monospace; word-break: break-all"
                )
            if date_str:
                _tlabel("Modified:")
                ui.label(date_str).classes("text-xs")
            _tlabel("Messages:")
            ui.label(str(msg_count)).classes("text-xs")
            if context_tok:
                _tlabel("Context:")
                ui.label(format_token_count(context_tok)).classes("text-xs")
            if total_tok:
                _tlabel("Tokens:")
                ui.label(f"{total_tok:,}").classes("text-xs")
            if cache_read:
                _tlabel("Cache Read:")
                ui.label(format_token_count(cache_read)).classes("text-xs")
            if ctx_pct:
                _tlabel("Context %:")
                ui.label(f"{ctx_pct:.1f}%").classes("text-xs")
            if mode:
                _tlabel("Mode:")
                ui.label(mode).classes("text-xs")
            if size_str:
                _tlabel("Size:")
                ui.label(size_str).classes("text-xs")

        with ui.row().classes("items-center gap-1 mt-1"):
            ui.label(session_id).classes("text-xs text-grey-7").style(
                "font-family: monospace"
            )
            ui.button(
                icon="content_copy",
                on_click=lambda sid=session_id: (
                    ui.run_javascript(f"navigator.clipboard.writeText({sid!r})"),
                    ui.notify("Copied", position="bottom", type="positive"),
                ),
            ).props("dense flat size=xs color=grey-7").tooltip("Copy session ID")


def _format_size(size_bytes):
    if size_bytes < 1024:
        return f"{size_bytes} B"
    if size_bytes < 1024 * 1024:
        return f"{size_bytes / 1024:.1f} KB"
    return f"{size_bytes / (1024 * 1024):.1f} MB"


def _get_auto_refresh_interval(service, daemon_name):
    try:
        from ai_guardian.config.loaders import resolve_tracing_config

        target = service.get_target_by_name(daemon_name)
        if not target:
            return 5
        cfg = service.get_daemon_config(target) or {}
        return resolve_tracing_config(cfg)["auto_refresh_interval_seconds"]
    except Exception:
        return 5


def _session_file_signature(file_path):
    """Return a cheap change marker without reading a session file."""
    try:
        stat = os.stat(file_path)
    except OSError:
        return None
    return stat.st_mtime_ns, stat.st_size


def _parse_session_summary(value):
    """Parse summary metadata passed from the session list, if present."""
    if not value:
        return None
    try:
        summary = json.loads(value)
    except (TypeError, ValueError):
        return None
    return summary if isinstance(summary, dict) else None


async def _load_session_violations(service, daemon_name, session_id):
    """Load violations correlated with a session by session_id.

    NOTE: Fetches the 1000 most recent violations and filters client-side.
    Older sessions on high-activity daemons may show fewer violations than
    actually occurred if total violation count exceeds this limit.
    """
    if not session_id:
        return []
    try:
        await run.io_bound(service.refresh_targets)
        target = service.get_target_by_name(daemon_name)
        if not target:
            return []
        result = await run.io_bound(service.get_daemon_violations, target, 1000)
        all_violations = (result or {}).get("violations", [])
        return [
            v
            for v in all_violations
            if v.get("context", {}).get("session_id") == session_id
        ]
    except Exception:
        return []


def create_ide_session_detail_page(service, daemon_name: str):
    """Detail page for a single IDE session — step-by-step conversation view."""
    sidebar = create_sidebar(daemon_name, current=f"/{daemon_name}/ide-sessions")
    create_header(daemon_name, drawer=sidebar)

    params = dict(ui.context.client.request.query_params)
    file_path = params.get("file", "")
    session_id = params.get("session", "")
    ide = params.get("ide", "claude")

    with ui.column().classes("flex-grow p-6 gap-4"):
        with ui.row().classes("items-center gap-2"):
            ui.button(
                icon="arrow_back",
                on_click=lambda: ui.navigate.to(f"/{daemon_name}/ide-sessions"),
            ).props("dense flat")
            header_label = ui.label("Loading...").classes("text-2xl font-bold")

        with ui.row().classes("items-center gap-1"):
            ui.label(session_id).classes("text-xs text-grey-6").style(
                "font-family: monospace; word-break: break-all"
            )
            ui.button(
                icon="content_copy",
                on_click=lambda sid=session_id: (
                    ui.run_javascript(f"navigator.clipboard.writeText({sid!r})"),
                    ui.notify("Copied", position="bottom", type="positive"),
                ),
            ).props("dense flat size=xs color=grey-7").tooltip("Copy session ID")

        try:
            from nicegui import app as _app

            saved_sort = _app.storage.user.get("ide_session_detail_sort_newest", False)
        except Exception:
            saved_sort = False

        detail_state = {
            "newest_first": saved_sort,
            "load_fn": None,
            "page": 1,
            "page_size": 50,
            "total": 0,
            "file_signature": None,
            "summary": _parse_session_summary(params.get("summary")),
            "loading": False,
            "loaded": False,
        }

        summary_container = ui.column().classes("w-full")
        violations_container = ui.column().classes("w-full")

        auto_timer = {"ref": None, "paused": False}

        with ui.row().classes("items-center gap-2 w-full"):
            ui.label("Conversation").classes("text-lg font-bold")

            async def _reload_detail():
                detail_state["page"] = 1
                fn = detail_state["load_fn"]
                if fn:
                    await fn(force=True)

            create_sort_toggle(
                detail_state, "ide_session_detail_sort_newest", _reload_detail
            )
            create_pause_toggle(auto_timer)

            async def _previous_page():
                if detail_state["page"] > 1:
                    detail_state["page"] -= 1
                    await load_detail(force=True)

            async def _next_page():
                total_pages = max(
                    1,
                    -(-detail_state["total"] // detail_state["page_size"]),
                )
                if detail_state["page"] < total_pages:
                    detail_state["page"] += 1
                    await load_detail(force=True)

            previous_page_btn = ui.button("◀ Prev", on_click=_previous_page).props(
                "dense outline"
            )
            page_label = ui.label("").classes("text-xs text-grey-5")
            next_page_btn = ui.button("Next ▶", on_click=_next_page).props(
                "dense outline"
            )

        steps_container = ui.column().classes("w-full gap-1")
        dialog_host = ui.element("div")

        async def load_detail(force=False):
            if is_client_deleted(ui.context.client):
                return

            if not file_path:
                header_label.text = "No session file specified"
                return

            if detail_state["loading"]:
                return

            file_signature = await run.io_bound(_session_file_signature, file_path)
            if (
                not force
                and detail_state["file_signature"] == file_signature
                and detail_state["loaded"]
            ):
                return

            from ai_guardian.sessions.reader import (
                match_violations_to_steps,
                read_session_detail_page,
            )

            session = {
                "ide": ide,
                "file_path": file_path,
                "session_id": session_id,
            }

            detail_state["loading"] = True
            try:
                total_pages = max(
                    1,
                    -(-detail_state["total"] // detail_state["page_size"]),
                )
                if detail_state["total"]:
                    detail_state["page"] = max(
                        1, min(detail_state["page"], total_pages)
                    )

                page = detail_state["page"]
                page_size = detail_state["page_size"]
                if detail_state["newest_first"]:
                    if page == 1:
                        offset = -1
                        limit = page_size
                    else:
                        raw_offset = detail_state["total"] - page * page_size
                        offset = max(0, raw_offset)
                        limit = page_size if raw_offset >= 0 else page_size + raw_offset
                else:
                    offset = (page - 1) * page_size
                    limit = page_size

                page_result = await run.io_bound(
                    read_session_detail_page,
                    session,
                    offset,
                    limit,
                )
                detail_state["total"] = page_result["total"]
                total_pages = max(
                    1,
                    -(-detail_state["total"] // detail_state["page_size"]),
                )
                detail_state["page"] = max(1, min(detail_state["page"], total_pages))
                detail_steps = page_result["steps"]

                summary = dict(page_result.get("summary", session))
                if detail_state["summary"]:
                    for key, value in detail_state["summary"].items():
                        if value not in (None, "", 0, {}):
                            summary[key] = value
                detail_state["summary"] = summary

                header_label.text = _format_session_header(
                    summary.get("title", ""), summary.get("model", "")
                )

                summary_container.clear()
                with summary_container:
                    _render_session_summary(summary)

                violations_container.clear()
                session_violations = await _load_session_violations(
                    service, daemon_name, session_id
                )
                if session_violations:
                    with violations_container:
                        render_violation_summary(session_violations, daemon_name)

                violations_by_step = match_violations_to_steps(
                    detail_steps, session_violations
                )

                if detail_state["newest_first"]:
                    n = len(detail_steps)
                    detail_steps = list(reversed(detail_steps))
                    reversed_map = {}
                    for orig_idx, viols in violations_by_step.items():
                        reversed_map[n - 1 - orig_idx] = viols
                    violations_by_step = reversed_map

                steps_container.clear()
                with steps_container:
                    if not detail_steps:
                        ui.label("No conversation data found.").classes("text-grey-6")
                    else:
                        for i, step in enumerate(detail_steps):
                            _render_step(
                                step,
                                i,
                                violations_by_step.get(i, []),
                                daemon_name,
                                dialog_host=dialog_host,
                            )

                detail_state["file_signature"] = file_signature
                detail_state["loaded"] = True
                page_label.set_text(
                    f"Page {detail_state['page']} of {total_pages} "
                    f"({detail_state['total']} steps)"
                )
                previous_page_btn.set_enabled(detail_state["page"] > 1)
                next_page_btn.set_enabled(detail_state["page"] < total_pages)

                if auto_timer["ref"] is None and not auto_timer.get("paused"):
                    interval = _get_auto_refresh_interval(service, daemon_name)
                    auto_timer["ref"] = ui.timer(interval, load_detail)
            finally:
                detail_state["loading"] = False

        detail_state["load_fn"] = load_detail
        ui.timer(0.1, load_detail, once=True)


def _render_session_summary(summary):
    """Render session metadata summary card."""
    tokens = summary.get("token_usage", {})
    total_in = tokens.get("input_tokens", 0)
    total_out = tokens.get("output_tokens", 0)
    cache_read = tokens.get("cache_read_input_tokens", 0)
    cache_create = tokens.get("cache_creation_input_tokens", 0)
    user_msgs = summary.get("user_messages", 0)
    asst_msgs = summary.get("assistant_messages", 0)
    first_ts = (summary.get("first_timestamp", "") or "")[:19]
    last_ts = (summary.get("last_timestamp", "") or "")[:19]

    context = total_in + cache_read + cache_create

    with ui.card().classes("w-full bg-grey-9"):
        ui.label("Session Summary").classes("text-sm font-bold")
        with ui.grid(columns=6).classes("gap-1"):
            _tlabel("Context:")
            ui.label(format_token_count(context)).classes("text-xs")
            _tlabel("Input:")
            ui.label(format_token_count(total_in)).classes("text-xs")
            _tlabel("Cache Read:")
            ui.label(format_token_count(cache_read)).classes("text-xs")
            _tlabel("Cache Create:")
            ui.label(format_token_count(cache_create)).classes("text-xs")
            _tlabel("Output:")
            ui.label(format_token_count(total_out)).classes("text-xs")
            _tlabel("Messages:")
            ui.label(f"{user_msgs} user / {asst_msgs} assistant").classes("text-xs")
            if first_ts:
                _tlabel("Started:")
                ui.label(first_ts).classes("text-xs")
            if last_ts:
                _tlabel("Last:")
                ui.label(last_ts).classes("text-xs")


def _render_step(step, index, violations=None, daemon_name="", dialog_host=None):
    """Render a single conversation step with optional violation badges."""
    step_type = step.get("type", "")
    icon_name, icon_color = STEP_ICON_MAP.get(step_type, ("help", "text-grey-6"))

    with ui.card().classes("w-full py-1 px-2"):
        with ui.row().classes("items-center gap-2 w-full"):
            ui.icon(icon_name).classes(f"{icon_color} text-sm")

            if step_type == "user":
                ts = (step.get("timestamp", "") or "")[:19]
                ui.label("User").classes("text-xs font-bold text-blue")
                if ts:
                    ui.label(ts).classes("text-xs text-grey-6")

            elif step_type == "assistant":
                model = step.get("model", "")
                usage = step.get("usage", {})
                tok_in = usage.get("input_tokens", 0)
                tok_out = usage.get("output_tokens", 0)
                ctx = compute_context_tokens(usage)
                ui.label("Assistant").classes("text-xs font-bold text-green")
                if model:
                    ui.label(f"({model})").classes("text-xs text-grey-6")
                if ctx:
                    ui.label(
                        f"Context: {format_token_count(ctx)} | "
                        f"Output: {format_token_count(tok_out)}"
                    ).classes("text-xs text-grey-6")
                elif tok_in or tok_out:
                    ui.label(f"{tok_in + tok_out:,} tok").classes("text-xs text-grey-6")

            elif step_type == "tool_use":
                tool_name = step.get("tool_name", "")
                ui.label(f"Tool Call: {tool_name}").classes(
                    "text-xs font-bold text-orange"
                )

            elif step_type == "tool_result":
                tool_name = step.get("tool_name", "")
                label = f"Tool Result: {tool_name}" if tool_name else "Tool Result"
                ui.label(label).classes("text-xs font-bold text-orange")

            elif step_type == "thinking":
                ui.label("Thinking").classes("text-xs font-bold text-purple")

            elif step_type == "system":
                subtype = step.get("content", "")
                ui.label(f"System: {subtype}").classes("text-xs text-grey-6")

            elif step_type == "title":
                ui.label(f"Title: {step.get('content', '')}").classes(
                    "text-xs font-bold"
                )

            if violations:
                vc = len(violations)
                ui.badge(
                    f"{vc} violation{'s' if vc != 1 else ''}",
                    color="red",
                ).classes("text-xs")

        if violations:
            for v in violations:
                render_violation_badge(v, daemon_name)

        step_label = ""
        if step_type == "tool_use":
            step_label = f"Tool Call: {step.get('tool_name', '')}"
        elif step_type == "tool_result":
            step_label = f"Tool Result: {step.get('tool_name', '')}"
        elif step_type == "assistant":
            step_label = f"Assistant ({step.get('model', '')})"
        elif step_type == "user":
            step_label = "User"

        render_content_block(
            step.get("content", ""),
            tool_input=step.get("tool_input"),
            step_type=step_type,
            step_label=step_label,
            dialog_host=dialog_host,
        )
