"""Web About author attribution, without running the server or opening a browser."""

from unittest.mock import MagicMock

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")

from ai_guardian.web.pages import about


def test_about_includes_named_author_profile_and_keeps_the_repository_link(monkeypatch):
    ui = MagicMock()
    monkeypatch.setattr(about, "ui", ui)
    monkeypatch.setattr(about, "create_sidebar", MagicMock())
    monkeypatch.setattr(about, "create_header", MagicMock())
    about.create_about_page(MagicMock(), "local")
    ui.label.assert_any_call("Author:")
    ui.label.assert_any_call("Dominique Vernier")
    ui.link.assert_any_call("(ITDoVe)", "https://github.com/itdove", new_tab=True)
    assert all(
        call.args[0] != "https://github.com/itdove" for call in ui.link.call_args_list
    )
    ui.link.assert_any_call(
        "GitHub Repository",
        "https://github.com/RedHatProductSecurity/ai-guardian",
        new_tab=True,
    )


@pytest.mark.parametrize("has_wheel", [False, True])
def test_development_about_includes_optional_source_and_wrapped_wheel(
    monkeypatch, has_wheel
):
    info = {
        "source_owner": "example-org",
        "source_branch": "feature/build-info",
        "source_commit": "0123456789ab",
    }
    wheel = "ai_guardian-1.24.0.dev0+nightly.0123456789ab-py3-none-any.whl"
    if has_wheel:
        info["wheel_filename"] = wheel
    ui = MagicMock()
    monkeypatch.setattr(about, "ui", ui)
    monkeypatch.setattr(about, "create_sidebar", MagicMock())
    monkeypatch.setattr(about, "create_header", MagicMock())
    monkeypatch.setattr(about, "get_build_info", lambda _version: info)
    about.create_about_page(MagicMock(), "local")
    ui.label.assert_any_call("Source owner:")
    ui.label.assert_any_call("example-org")
    ui.label.assert_any_call("Source branch:")
    ui.label.assert_any_call("feature/build-info")
    if has_wheel:
        ui.label.assert_any_call("Wheel:")
        ui.label.assert_any_call(wheel)
    else:
        assert all(call.args != ("Wheel:",) for call in ui.label.call_args_list)
    assert any(
        "break-all" in call.args[0]
        for call in ui.label.return_value.classes.call_args_list
    )


def test_release_about_omits_source_and_wheel(monkeypatch):
    ui = MagicMock()
    monkeypatch.setattr(about, "ui", ui)
    monkeypatch.setattr(about, "create_sidebar", MagicMock())
    monkeypatch.setattr(about, "create_header", MagicMock())
    monkeypatch.setattr(about, "__version__", "1.24.0")
    about.create_about_page(MagicMock(), "local")
    assert not any(
        call.args[0] in {"Source owner:", "Source branch:", "Source commit:", "Wheel:"}
        for call in ui.label.call_args_list
    )
