"""Browser launch failure and concurrent CLI/tray Console ownership regressions."""

from unittest.mock import Mock, patch

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")

from ai_guardian.web import app as console


@pytest.fixture(autouse=True)
def isolated_console(tmp_path, monkeypatch):
    monkeypatch.setattr(
        console, "_get_port_file", lambda: tmp_path / "web-console.port"
    )
    monkeypatch.setattr(
        console, "_get_tray_pid_file", lambda: tmp_path / "web-console.tray.pid"
    )
    monkeypatch.setattr(console, "_published_port", None)
    monkeypatch.setenv("NICEGUI_STORAGE_PATH", str(tmp_path / "nicegui"))


def test_standalone_console_keeps_the_trays_live_port_publication(tmp_path):
    port = tmp_path / "web-console.port"
    port.write_text("43123", encoding="utf-8")
    with patch.object(console.socket, "create_connection"):
        console._write_port(43124)
    console._cleanup_port_file()
    assert port.read_text(encoding="utf-8") == "43123"


def test_stale_marker_is_replaced_and_only_own_publication_is_removed(tmp_path):
    port = tmp_path / "web-console.port"
    port.write_text("43123", encoding="utf-8")
    with patch.object(console.socket, "create_connection", side_effect=OSError):
        console._write_port(43124)
    assert port.read_text(encoding="utf-8") == "43124"
    console._cleanup_port_file()
    assert not port.exists()


def test_exiting_server_does_not_remove_a_newer_console_publication(tmp_path):
    port = tmp_path / "web-console.port"
    console._write_port(43123)
    port.write_text("43124", encoding="utf-8")
    console._cleanup_port_file()
    assert port.read_text(encoding="utf-8") == "43124"


def test_tray_console_records_ownership_pid(monkeypatch, tmp_path):
    monkeypatch.setenv("AI_GUARDIAN_TRAY_CONSOLE", "1")
    console._get_tray_pid_file().write_text("old", encoding="utf-8")
    console._cleanup_port_file()
    console._get_tray_pid_file().write_text("4321", encoding="utf-8")
    console._cleanup_port_file()
    assert not console._get_tray_pid_file().exists()


@pytest.mark.parametrize("show", [True, False])
@pytest.mark.parametrize("opened", [True, False])
@pytest.mark.asyncio
async def test_console_server_starts_even_if_the_browser_cannot_be_opened(show, opened):
    server = console.WebConsole.__new__(console.WebConsole)
    server._service = Mock()
    server._register_pages = Mock()
    with (
        patch.object(console, "app") as app,
        patch.object(console, "ui") as ui,
        patch("nicegui.background_tasks.create") as schedule,
        patch.object(console.atexit, "register"),
        patch("ai_guardian.desktop_utils.open_url", return_value=opened) as launch,
        patch.object(console.logger, "warning") as warning,
    ):
        server.run(port=43123, show=show)
        if show:
            app.on_startup.call_args.args[0]()
            launch.assert_not_called()
            ui.timer.assert_not_called()
            await schedule.call_args.args[0]
            launch.assert_called_once_with("http://127.0.0.1:43123")
            if opened:
                warning.assert_not_called()
            else:
                warning.assert_called_once()
        else:
            app.on_startup.assert_not_called()
            launch.assert_not_called()
        assert ui.run.call_args.kwargs["show"] is False


def test_stopping_a_tray_does_not_delete_an_external_live_consoles_marker(tmp_path):
    from ai_guardian.tray.app import DaemonTray

    port = tmp_path / "web-console.port"
    port.write_text("43123", encoding="utf-8")
    tray = Mock(_web_proc=None)
    tray._is_web_console_alive.return_value = True
    with patch("ai_guardian.config.utils.get_state_dir", return_value=tmp_path):
        DaemonTray._stop_web_console(tray)
    assert port.exists()
