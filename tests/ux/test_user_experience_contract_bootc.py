"""UX contracts for image-managed and user-managed update flows."""

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from ai_guardian.cli import main
from ai_guardian.tray.health import TrayHealthMonitor
from ai_guardian.update_checker import IMAGE_MANAGED_UPGRADE_MESSAGE, UpgradeResult


def test_cli_image_managed_upgrade_shows_deployment_guidance(capsys):
    """
    USER EXPERIENCE: bootc image installation → no in-place upgrade command.

    The CLI must direct the operator to rebuild and redeploy the image rather
    than offering uv/pip or privilege escalation instructions.
    """
    with (
        patch(
            "sys.argv", ["ai-guardian", "upgrade", "--version", "9.9.9", "--dry-run"]
        ),
        patch(
            "ai_guardian.update_checker.detect_install_method",
            return_value="image-managed",
        ),
    ):
        result = main()

    output = capsys.readouterr().out
    assert result == 1
    assert IMAGE_MANAGED_UPGRADE_MESSAGE in output
    assert "sudo" not in output.lower()
    assert "Would run:" not in output


def test_cli_check_update_image_managed_does_not_offer_in_place_command(capsys):
    """USER EXPERIENCE: update check → deployment guidance replaces the upgrade command."""
    with (
        patch("sys.argv", ["ai-guardian", "check-update"]),
        patch("ai_guardian.update_checker.get_latest_version", return_value="9.9.9"),
        patch(
            "ai_guardian.update_checker.detect_install_method",
            return_value="image-managed",
        ),
        patch("ai_guardian.update_checker.UpdateCheckCache.save"),
    ):
        result = main()

    output = capsys.readouterr().out
    assert result == 0
    assert IMAGE_MANAGED_UPGRADE_MESSAGE in output
    assert "Run: ai-guardian upgrade" not in output


def test_cli_user_managed_dry_run_preserves_upgrade_command(capsys):
    """USER EXPERIENCE: user-managed installation → retain the existing command preview."""
    with (
        patch(
            "sys.argv", ["ai-guardian", "upgrade", "--version", "9.9.9", "--dry-run"]
        ),
        patch("ai_guardian.update_checker.detect_install_method", return_value="uv"),
    ):
        result = main()

    output = capsys.readouterr().out
    assert result == 0
    assert "Would run: uv tool install --force ai-guardian==9.9.9" in output


def test_tray_image_managed_upgrade_notification_guides_deployment():
    """USER EXPERIENCE: tray action → notification explains the image lifecycle."""
    refresh_menu = MagicMock()
    tray = SimpleNamespace(
        _dispatch_to_main=lambda callback: callback(),
        _refresh_menu=refresh_menu,
    )
    monitor = TrayHealthMonitor(tray)
    result = UpgradeResult(output=IMAGE_MANAGED_UPGRADE_MESSAGE, image_managed=True)

    with (
        patch("ai_guardian.update_checker.perform_full_upgrade", return_value=result),
        patch("ai_guardian.tray.plugins.send_notification") as notify,
    ):
        monitor._do_self_upgrade()

    notify.assert_called_once_with(
        "AI Guardian Image Update Required", IMAGE_MANAGED_UPGRADE_MESSAGE
    )
    assert monitor._self_upgrade_in_progress is False
