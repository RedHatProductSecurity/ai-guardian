"""Tests for the credential-free LiteLLM setup generator."""

import json
import sys
from pathlib import Path
from unittest.mock import Mock

import pytest

from ai_guardian import litellm_installer as module


@pytest.fixture(autouse=True)
def isolated_defaults(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "_global_config", lambda: {})
    monkeypatch.setattr(module, "_installed_litellm_version", lambda: None)
    monkeypatch.setattr(module, "get_state_dir", lambda: tmp_path / "state")


def test_install_generates_isolated_config_and_environment(monkeypatch, tmp_path):
    destination = tmp_path / "operator" / "litellm"
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.setattr(module, "_global_config", lambda: {"on_scan_error": "block"})
    monkeypatch.setattr(module, "_installed_litellm_version", lambda: "1.113.0")
    chmod = Mock(wraps=module.os.chmod)
    monkeypatch.setattr(module.os, "chmod", chmod)
    result = module.install_litellm(destination=destination, project_dir=project)

    assert result.written is True
    assert result.package_ready is True
    assert Path(result.config_path).is_file()
    assert Path(result.environment_path).is_file()
    assert "default_on: true" in Path(result.config_path).read_text()
    environment = Path(result.environment_path).read_text()
    assert "AI_GUARDIAN_MIDDLEWARE_PROJECT_DIR=" in environment
    assert "AI_GUARDIAN_LITELLM_FAILURE_MODE=fail_closed" in environment
    assert "TOKEN=" not in environment
    for path in (Path(result.config_path), Path(result.environment_path)):
        chmod.assert_any_call(path, 0o600)
        if sys.platform != "win32":
            # Windows chmod does not implement POSIX owner/group/other bits.
            assert path.stat().st_mode & 0o777 == 0o600


def test_install_reads_existing_global_failure_policy(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "_global_config", lambda: {"on_scan_error": "allow"})
    result = module.install_litellm(
        destination=tmp_path / "operator",
        project_dir=tmp_path / "project",
    )
    assert result.failure_mode == "fail_open"


def test_install_selects_an_older_qualified_runtime(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "_installed_litellm_version", lambda: "1.112.2")
    result = module.install_litellm(
        destination=tmp_path / "operator",
        project_dir=tmp_path / "project",
        litellm_version="1.112.2",
    )
    assert result.selected_litellm_version == "1.112.2"
    assert result.package_ready is True
    assert "litellm[proxy]==1.112.2" in module.format_install_result(result)


def test_install_rejects_unqualified_runtime(tmp_path):
    with pytest.raises(module.LiteLLMInstallError, match="unsupported LiteLLM version"):
        module.install_litellm(
            destination=tmp_path / "operator",
            project_dir=tmp_path / "project",
            litellm_version="1.114.0",
        )


def test_install_remote_transport_writes_paths_not_token(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "_global_config", lambda: {})
    result = module.install_litellm(
        destination=tmp_path / "operator",
        project_dir=tmp_path / "project",
        daemon_url="https://daemon.example.test:63152/api",
        daemon_ca_file=tmp_path / "ca.pem",
        daemon_token_file=tmp_path / "daemon.token",
    )
    environment = Path(result.environment_path).read_text()
    assert "AI_GUARDIAN_DAEMON_URL=https://daemon.example.test:63152/api" in environment
    assert "AI_GUARDIAN_DAEMON_CA_FILE=" in environment
    assert "AI_GUARDIAN_DAEMON_TOKEN_FILE=" in environment
    assert "daemon.token" in environment
    assert "Authorization" not in environment
    assert "AI_GUARDIAN_DAEMON_SOCKET" not in environment


def test_install_dry_run_does_not_write(monkeypatch, tmp_path):
    destination = tmp_path / "operator"
    result = module.install_litellm(
        destination=destination,
        project_dir=tmp_path / "project",
        dry_run=True,
    )
    assert result.written is False
    assert not destination.exists()


def test_default_destination_is_allowed_when_invoked_from_home(monkeypatch, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.chdir(home)
    result = module.install_litellm(project_dir=home / "project", dry_run=True)
    assert result.destination == str((home / ".config/ai-guardian/litellm").resolve())


def test_install_requires_force_for_existing_files(tmp_path):
    destination = tmp_path / "operator"
    destination.mkdir()
    (destination / "litellm-config.yaml").write_text("existing")
    with pytest.raises(module.LiteLLMInstallError, match="already exists"):
        module.install_litellm(
            destination=destination, project_dir=tmp_path / "project"
        )


def test_install_rejects_project_local_destination(monkeypatch, tmp_path):
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    with pytest.raises(module.LiteLLMInstallError, match="outside the current project"):
        module.install_litellm(destination=project / "config")


@pytest.mark.parametrize("use_default", [False, True])
@pytest.mark.parametrize("dry_run", [False, True])
def test_install_rejects_destination_in_selected_project(
    monkeypatch, tmp_path, use_default, dry_run
):
    admin = tmp_path / "admin"
    admin.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    destination = project / "operator-config"
    monkeypatch.chdir(admin)
    monkeypatch.setattr(module, "DEFAULT_DESTINATION", destination)

    with pytest.raises(module.LiteLLMInstallError, match="outside the current project"):
        module.install_litellm(
            project_dir=project,
            destination=None if use_default else destination,
            dry_run=dry_run,
        )

    assert not destination.exists()


def test_install_rejects_destination_equal_to_selected_project(monkeypatch, tmp_path):
    admin = tmp_path / "admin"
    admin.mkdir()
    project = tmp_path / "project"
    monkeypatch.chdir(admin)

    with pytest.raises(module.LiteLLMInstallError, match="outside the current project"):
        module.install_litellm(destination=project, project_dir=project)

    assert not project.exists()


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX directory symlink fixture")
def test_install_resolves_destination_alias_before_project_check(monkeypatch, tmp_path):
    admin = tmp_path / "admin"
    admin.mkdir()
    project = tmp_path / "project"
    project.mkdir()
    alias = admin / "project-link"
    alias.symlink_to(project, target_is_directory=True)
    monkeypatch.chdir(admin)

    with pytest.raises(module.LiteLLMInstallError, match="outside the current project"):
        module.install_litellm(
            destination=alias / "operator-config", project_dir=project
        )

    assert not (project / "operator-config").exists()


@pytest.mark.parametrize(
    "url",
    [
        "http://daemon.example.test",
        "https://user:password@daemon.example.test",
        "https://daemon.example.test?token=secret",
    ],
)
def test_install_rejects_untrusted_remote_url(tmp_path, url):
    with pytest.raises(module.LiteLLMInstallError, match="HTTPS URL"):
        module.install_litellm(
            destination=tmp_path / "operator",
            project_dir=tmp_path / "project",
            daemon_url=url,
        )


def test_json_result_is_safe_and_round_trippable(monkeypatch, tmp_path):
    monkeypatch.setattr(module, "_installed_litellm_version", lambda: None)
    result = module.install_litellm(
        destination=tmp_path / "operator",
        project_dir=tmp_path / "project",
        dry_run=True,
    )
    encoded = json.dumps(result.to_dict())
    assert "provider" not in encoded.lower()
    assert json.loads(encoded)["package_ready"] is False
