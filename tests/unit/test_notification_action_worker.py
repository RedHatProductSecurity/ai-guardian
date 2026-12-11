"""Detached native actions: only explicit View activation opens details."""

import logging
import subprocess
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from ai_guardian.tray import notification_action_worker as worker

ARGS = [
    "AI Guardian violation: Sensitive finding",
    "Severity: high",
    "remote / one",
    "viol_0123456789abcdef",
]
MACOS_DISCOVERY = worker._macos_provider
LINUX_CAPABILITIES = worker._linux_actions_available


@pytest.fixture(autouse=True)
def desktop(monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", "auto")
    monkeypatch.setattr(worker.platform, "system", lambda: "Linux")
    monkeypatch.setattr(worker, "_linux_actions_available", lambda: True)
    monkeypatch.setattr(
        worker, "_macos_provider", lambda: "/provider/terminal-notifier"
    )


@pytest.mark.parametrize(
    "system,output",
    [
        ("Linux", "view\n"),
        ("Darwin", "View\n"),
    ],
)
def test_explicit_view_opens_matching_detail_once(monkeypatch, system, output):
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=output))
    monkeypatch.setattr(worker.subprocess, "run", run)
    opener = Mock()
    monkeypatch.setattr(worker, "_open_violation_detail", opener)
    assert worker.main(ARGS) == 0
    opener.assert_called_once_with(*ARGS[-2:])
    command = run.call_args.args[0]
    if system == "Linux":
        assert "--action=view=View" in command
        assert "--action=default=View" not in command
        assert "--wait" in command
        assert "--expire-time=300000" in command
    else:
        assert command[command.index("-action") + 1] == "View"
        assert command[command.index("-timeout") + 1] == "300"
        assert "-execute" not in command  # one activation mechanism, no shell callback
    assert "View" in " ".join(command)
    assert "5 minutes" in " ".join(command)
    body = command[command.index("-message") + 1] if system == "Darwin" else command[-1]
    assert body.splitlines()[0].startswith("View:")
    assert run.call_args.kwargs["timeout"] > 300


@pytest.mark.parametrize(
    "system,code,output",
    [
        ("Linux", 0, ""),
        ("Linux", 0, "default"),
        ("Linux", 0, "dismissed"),
        ("Linux", 0, "unrelated"),
        ("Linux", 0, "view\ndefault\n"),
        ("Linux", 1, "view"),
        ("Darwin", 0, "@CLOSED"),
        ("Darwin", 6, "@TIMEOUT"),
        ("Darwin", 0, "unrelated"),
        ("Darwin", 0, "@ACTIONCLICKED"),
        ("Darwin", 4, ""),
        ("Darwin", 5, "View"),
    ],
)
def test_receipt_dismissal_expiration_and_unknown_results_are_inert(
    monkeypatch, system, code, output
):
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        Mock(return_value=SimpleNamespace(returncode=code, stdout=output)),
    )
    opener = Mock()
    monkeypatch.setattr(worker, "_open_violation_detail", opener)
    monkeypatch.setattr(worker, "_show_plain_notification", Mock(return_value=True))
    assert worker.main(ARGS) == 0
    opener.assert_not_called()


@pytest.mark.parametrize("system", ["Darwin", "Linux"])
def test_uncertain_provider_timeout_does_not_duplicate_alert(monkeypatch, system):
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        Mock(side_effect=subprocess.TimeoutExpired("provider", 310)),
    )
    fallback = Mock()
    opener = Mock()
    monkeypatch.setattr(worker, "_show_plain_notification", fallback)
    monkeypatch.setattr(worker, "_open_violation_detail", opener)
    assert worker.main(ARGS) == 0
    fallback.assert_not_called()
    opener.assert_not_called()


@pytest.mark.parametrize(
    "system,helper",
    [("Darwin", "_macos_provider"), ("Linux", "_linux_actions_available")],
)
def test_unavailable_provider_preserves_truthful_plain_alert(
    monkeypatch, system, helper
):
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    monkeypatch.setattr(worker, helper, lambda: None)
    fallback = Mock(return_value=True)
    monkeypatch.setattr(worker, "_show_plain_notification", fallback)
    assert worker.main(ARGS) == 0
    fallback.assert_called_once_with(*ARGS[:2])


@pytest.mark.parametrize("code", [1, 2, 3, 5])
def test_macos_known_rejection_uses_plain_fallback(monkeypatch, code):
    monkeypatch.setattr(worker.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        Mock(return_value=SimpleNamespace(returncode=code, stdout="")),
    )
    fallback = Mock(return_value=True)
    monkeypatch.setattr(worker, "_show_plain_notification", fallback)
    assert worker.main(ARGS) == 0
    fallback.assert_called_once_with(*ARGS[:2])


@pytest.mark.parametrize(
    "target",
    [
        ("daemon", "raw-id"),
        ("bad\nname", "viol_0123456789abcdef"),
        ("", "viol_0123456789abcdef"),
    ],
)
def test_invalid_target_never_calls_provider(monkeypatch, target):
    run = Mock()
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert worker.main([*ARGS[:2], *target]) == 2
    run.assert_not_called()


def test_headless_worker_never_calls_provider(monkeypatch):
    monkeypatch.setenv("AI_GUARDIAN_PREFERRED_UI", "headless")
    run = Mock()
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert worker.main(ARGS) == 1
    run.assert_not_called()


def test_plain_provider_failure_reports_failure(monkeypatch):
    monkeypatch.setattr(worker, "_linux_actions_available", lambda: False)
    monkeypatch.setattr(worker, "_show_plain_notification", lambda *_args: False)
    assert worker.main(ARGS) == 1


@pytest.mark.parametrize(
    "provider_version,supported",
    [
        ("terminal-notifier 3.0.0\n", True),
        ("3.1.2\n", True),
        (
            "terminal-notifier 3.0.0.\n",
            True,
        ),  # Upstream printVersion includes punctuation.
        ("terminal-notifier 2.0.0\n", False),
        ("3.0.0-beta\n", False),
        ("4.0.0\n", False),
        ("garbage", False),
    ],
)
def test_macos_discovery_checks_provider_version_without_delivering(
    monkeypatch, provider_version, supported
):
    monkeypatch.setattr(worker.shutil, "which", lambda _: "/provider/terminal-notifier")
    monkeypatch.setattr(
        worker.os.path, "isfile", lambda p: p == "/provider/terminal-notifier"
    )
    monkeypatch.setattr(worker.os, "access", lambda *_: True)
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout=provider_version))
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert bool(MACOS_DISCOVERY()) is supported
    assert run.call_args.args[0] == ["/provider/terminal-notifier", "-version"]


def test_macos_launchd_path_discovers_homebrew_provider(monkeypatch):
    monkeypatch.setattr(worker.shutil, "which", lambda _: None)
    monkeypatch.setattr(
        worker.os.path, "isfile", lambda p: p == "/opt/homebrew/bin/terminal-notifier"
    )
    monkeypatch.setattr(worker.os, "access", lambda *_: True)
    monkeypatch.setattr(
        worker.subprocess,
        "run",
        Mock(return_value=SimpleNamespace(returncode=0, stdout="3.0.0")),
    )
    assert MACOS_DISCOVERY() == "/opt/homebrew/bin/terminal-notifier"


def test_macos_group_includes_daemon_identity(monkeypatch):
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="@CLOSED"))
    monkeypatch.setattr(worker.subprocess, "run", run)
    worker._show_action_notification("Darwin", ARGS[0], ARGS[1], (ARGS[-2], ARGS[-1]))
    first = run.call_args.args[0][-1]
    worker._show_action_notification(
        "Darwin", ARGS[0], ARGS[1], ("another daemon", ARGS[-1])
    )
    assert first != run.call_args.args[0][-1]


@pytest.mark.parametrize(
    "caps,supported", [("(['body', 'actions'],)", True), ("(['body'],)", False)]
)
def test_linux_requires_server_actions_and_supported_cli(monkeypatch, caps, supported):
    monkeypatch.setenv("DISPLAY", ":synthetic")
    run = Mock(
        side_effect=[
            SimpleNamespace(returncode=0, stdout="--action --wait"),
            SimpleNamespace(returncode=0, stdout=caps),
        ]
    )
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert LINUX_CAPABILITIES() is supported
    assert "org.freedesktop.Notifications.GetCapabilities" in run.call_args.args[0]


def test_linux_old_cli_or_missing_session_never_promises_view(monkeypatch):
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    run = Mock(return_value=SimpleNamespace(returncode=0, stdout="old notify-send"))
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert not LINUX_CAPABILITIES()
    run.assert_not_called()
    monkeypatch.setenv("DISPLAY", ":synthetic")
    assert not LINUX_CAPABILITIES()
    assert run.call_count == 1


def test_preflight_failures_are_safe_and_never_log_provider_output(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger=worker.__name__)
    monkeypatch.setattr(worker.shutil, "which", lambda _: "/provider/terminal-notifier")
    monkeypatch.setattr(
        worker.os.path, "isfile", lambda p: p == "/provider/terminal-notifier"
    )
    monkeypatch.setattr(worker.os, "access", lambda *_: True)
    monkeypatch.setenv("DISPLAY", ":synthetic")
    monkeypatch.setattr(
        worker.subprocess, "run", Mock(side_effect=OSError("private provider output"))
    )
    assert MACOS_DISCOVERY() is None
    assert LINUX_CAPABILITIES() is False
    assert "terminal-notifier 3.x unavailable" in caplog.text
    assert "private provider output" not in caplog.text


@pytest.mark.parametrize("system", ["Darwin", "Linux"])
def test_provider_executable_disappearing_before_launch_is_safe_to_fallback(
    monkeypatch, system
):
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    monkeypatch.setattr(worker.subprocess, "run", Mock(side_effect=FileNotFoundError))
    fallback = Mock(return_value=True)
    monkeypatch.setattr(worker, "_show_plain_notification", fallback)
    assert worker.main(ARGS) == 0
    fallback.assert_called_once_with(*ARGS[:2])


@pytest.mark.parametrize("system", ["Darwin", "Linux", "Windows"])
def test_plain_fallback_has_no_action_cue(monkeypatch, system):
    monkeypatch.setattr(worker.platform, "system", lambda: system)
    run = Mock(return_value=SimpleNamespace(returncode=0))
    monkeypatch.setattr(worker.subprocess, "run", run)
    assert worker._show_plain_notification(*ARGS[:2])
    assert "View" not in repr(run.call_args)


def test_browser_failure_is_not_retried_or_logged_with_payload(monkeypatch, caplog):
    caplog.set_level(logging.WARNING, logger=worker.__name__)
    opener = Mock(side_effect=RuntimeError("private event data"))
    monkeypatch.setattr(
        "ai_guardian.tray.menu.open_violation_detail",
        opener,
    )
    worker._open_violation_detail(*ARGS[-2:])
    opener.assert_called_once_with(*ARGS[-2:])
    assert "Could not open violation Console detail page" in caplog.text
    assert "private event data" not in caplog.text
    assert ARGS[-2] not in caplog.text


@pytest.mark.skipif(
    __import__("sys").platform == "win32",
    reason="POSIX detached-process lifecycle; Windows spawn options tested separately",
)
def test_activation_after_real_producer_exit_uses_current_console_port(tmp_path):
    """Actual process handoff with synthetic provider/browser, not native qualification."""
    import os
    from pathlib import Path
    import sys
    import time

    release = tmp_path / "activate"
    ready = tmp_path / "ready"
    opened = tmp_path / "opened"
    (tmp_path / "web-console.port").write_text("35931")
    stub = tmp_path / "action-python"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import sys, time\nfrom pathlib import Path\n"
        "from types import SimpleNamespace\n"
        "from ai_guardian.tray import notification_action_worker as w, menu\n"
        "from ai_guardian import desktop_utils\n"
        f"root = Path({str(tmp_path)!r})\n"
        "w.platform.system = lambda: 'Linux'\n"
        "w._linux_actions_available = lambda: True\n"
        "def action(*args, **kwargs):\n"
        "    (root / 'ready').touch()\n"
        "    deadline = time.monotonic() + 8\n"
        "    while not (root / 'activate').exists() and time.monotonic() < deadline:\n"
        "        time.sleep(0.01)\n"
        "    return SimpleNamespace(returncode=0, stdout='view' if (root / 'activate').exists() else '')\n"
        "w.subprocess.run = action\n"
        "menu._is_web_console_ready = lambda port: True\n"
        "desktop_utils.open_url = lambda url: (root / 'opened').write_text(url) > 0\n"
        "raise SystemExit(w.main(sys.argv[4:]))\n"
    )
    stub.chmod(0o700)
    producer = (
        "import sys\nfrom ai_guardian.tray.notifications import _spawn_detached_violation_notification as spawn\n"
        f"sys.executable = {str(stub)!r}\n"
        f"assert spawn({ARGS[0]!r}, {ARGS[1]!r}, {tuple(ARGS[-2:])!r})\n"
    )
    env = {
        **os.environ,
        "AI_GUARDIAN_STATE_DIR": str(tmp_path),
        "AI_GUARDIAN_PREFERRED_UI": "auto",
    }
    # -E matches production import isolation. The source directory is trusted.
    result = subprocess.run(
        [sys.executable, "-E", "-c", producer],
        cwd=Path(worker.__file__).resolve().parents[2],
        env=env,
        timeout=10,
        capture_output=True,
    )
    try:
        assert result.returncode == 0
        deadline = time.monotonic() + 7
        while not ready.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert ready.exists()
        assert not opened.exists()  # Receipt and producer exit never activate.
        (tmp_path / "web-console.port").write_text("35932")
        release.touch()
        while not opened.exists() and time.monotonic() < deadline:
            time.sleep(0.01)
        assert (
            opened.read_text()
            == "http://127.0.0.1:35932/remote%20%2F%20one/violation-detail?id=viol_0123456789abcdef"
        )
    finally:
        release.touch()


@pytest.mark.skipif(
    __import__("sys").platform == "win32",
    reason="POSIX detached-process lifecycle; Windows spawn options tested separately",
)
def test_browser_focus_handoff_survives_detached_view_worker_exit(tmp_path):
    """The detached View worker must finish browser activation before exiting."""
    import os
    from pathlib import Path
    import sys

    opened = tmp_path / "opened"
    focused = tmp_path / "focused"
    (tmp_path / "web-console.port").write_text("35931")
    stub = tmp_path / "action-python"
    stub.write_text(
        f"#!{sys.executable}\n"
        "import sys\nfrom pathlib import Path\n"
        "from types import SimpleNamespace\n"
        "from ai_guardian.tray import notification_action_worker as w, menu\n"
        "from ai_guardian import desktop_utils\n"
        f"root = Path({str(tmp_path)!r})\n"
        "w.platform.system = lambda: 'Linux'\n"
        "w._show_action_notification = lambda *_args: True\n"
        "menu._is_web_console_ready = lambda _port: True\n"
        "desktop_utils.platform.system = lambda: 'Linux'\n"
        "def action(command, **_kwargs):\n"
        "    if command[:2] == ['gio', 'open']:\n"
        f"        (root / 'opened').write_text(command[-1])\n"
        "        return SimpleNamespace(returncode=0)\n"
        "    if command and command[0] == 'kdotool':\n"
        "        (root / 'focused').touch()\n"
        "        return SimpleNamespace(returncode=0)\n"
        "    return SimpleNamespace(returncode=1)\n"
        "desktop_utils.subprocess.run = action\n"
        "raise SystemExit(w.main(sys.argv[1:]))\n"
    )
    stub.chmod(0o700)
    env = {
        **os.environ,
        "AI_GUARDIAN_STATE_DIR": str(tmp_path),
        "AI_GUARDIAN_PREFERRED_UI": "auto",
        "DISPLAY": ":synthetic",
    }
    result = subprocess.run(
        [sys.executable, "-E", str(stub), *ARGS],
        cwd=Path(worker.__file__).resolve().parents[2],
        env=env,
        timeout=5,
        capture_output=True,
    )

    assert result.returncode == 0
    assert opened.exists()
    assert focused.exists()
