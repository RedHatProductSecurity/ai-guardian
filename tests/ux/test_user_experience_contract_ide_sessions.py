"""IDE Sessions keeps every registered agent visible without promising a reader.

Manual verification: open IDE Sessions, search for Kilo Code, then select an
integration without a session reader (for example Qwen Code). Kilo should use
its own local session store; Qwen should explain the missing reader instead of
claiming no conversations exist. Switch back to All to browse available readers.
The list should be alphabetical with All first. Select Kilo, leave the page,
and reopen it: Kilo should be selected immediately. Repeat with All selected.
"""

from unittest.mock import MagicMock, patch

import pytest

pytest.importorskip("nicegui", reason="NiceGUI requires Python >= 3.10")

from ai_guardian.ide_registry import (  # noqa: E402
    CONSOLE_CAPABILITY_SESSION_BROWSER,
    SUPPORTED_IDE_REGISTRY,
    get_console_ide_capability_gaps,
)
from ai_guardian.web.pages.ide_sessions import (  # noqa: E402
    _get_ide_options,
    _render_session_list,
)


def test_every_canonical_agent_is_visible_with_its_public_label():
    """Users can select any supported integration, not only existing readers."""
    assert _get_ide_options() == {
        "": "All",
        **{item.key: item.display_name for item in SUPPORTED_IDE_REGISTRY},
    }
    labels = list(_get_ide_options().values())
    assert labels == ["All", *sorted(labels[1:], key=str.casefold)]


@pytest.mark.parametrize(
    "integration",
    [item for item in SUPPORTED_IDE_REGISTRY if not item.supports_session_browser],
    ids=lambda item: item.key,
)
def test_missing_reader_is_explained_not_reported_as_an_empty_store(integration):
    """Selecting an unavailable reader explains the limitation explicitly."""
    gaps = get_console_ide_capability_gaps(CONSOLE_CAPABILITY_SESSION_BROWSER)
    container = MagicMock()
    with patch("ai_guardian.web.pages.ide_sessions.ui.label") as label:
        _render_session_list([], container, "test-daemon", integration.key)

    container.clear.assert_called_once_with()
    label.assert_called_once_with(
        f"Session browsing is not available for {integration.display_name}: "
        f"{gaps[integration.key]}"
    )


@pytest.mark.parametrize("ide", ["", "claude", "kilo"])
def test_available_reader_with_no_sessions_keeps_existing_empty_state(ide):
    """An empty supported store is distinct from an unavailable reader."""
    with patch("ai_guardian.web.pages.ide_sessions.ui.label") as label:
        _render_session_list([], MagicMock(), "test-daemon", ide)
    label.assert_called_once_with("No sessions found.")
