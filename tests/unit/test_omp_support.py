"""Focused OMP adapter and generated-hook contracts."""

from pathlib import Path

from ai_guardian.constants import HookEvent
from ai_guardian.hook_adapters import OMPAdapter, detect_adapter
from ai_guardian.setup.hooks import IDESetup, _render_omp_hook_source
from ai_guardian.setup.mcp import get_mcp_config_path


def test_omp_detection_and_event_normalization_are_distinct_from_pi():
    adapter = detect_adapter({"hook_source": "omp", "omp_version": "0.1.0"})
    assert isinstance(adapter, OMPAdapter)
    assert adapter.agent_type == "omp"
    normalized = adapter.normalize_input(
        {
            "hook_source": "omp",
            "hook_event_name": "tool_call",
            "tool_name": "bash",
            "tool_input": {"command": "printf safe"},
        }
    )
    assert normalized.event == HookEvent.PRE_TOOL_USE
    assert normalized.tool_name == "Bash"


def test_omp_setup_uses_omp_paths_and_preserves_pi_identity(monkeypatch, tmp_path):
    setup = IDESetup()
    user_path = setup.get_config_path("omp", scope="user")
    project_path = setup.get_config_path(
        "omp", scope="project", project_dir="/tmp/project"
    )
    assert user_path is not None
    assert Path(user_path).parts[-4:] == (".omp", "agent", "hooks", "pre")
    assert project_path is not None
    assert Path(project_path).parts[-3:] == (".omp", "hooks", "pre")
    source = _render_omp_hook_source("/usr/bin/ai-guardian")
    assert 'AI_GUARDIAN_IDE_TYPE: "omp"' in source
    assert 'hook_source: "omp"' in source
    assert 'AI_GUARDIAN_IDE_TYPE: "pi"' not in source
    project = tmp_path / "project"
    project.mkdir()
    success, _ = setup.setup_ide_hooks("omp", scope="project", project_dir=str(project))
    assert success is True
    hook = project / ".omp" / "hooks" / "pre" / "ai-guardian.ts"
    assert hook.is_file()
    second, message = setup.setup_ide_hooks(
        "omp", scope="project", project_dir=str(project)
    )
    assert second is False
    assert "already configured" in message


def test_omp_generated_hook_has_fail_closed_tool_boundary():
    source = Path("src/ai_guardian/setup/templates/omp-hook.ts").read_text()
    assert 'pi.on("tool_call"' in source
    assert "isGuardianMcpTool(event.toolName)" in source
    assert 'pi.on("tool_result"' in source
    assert 'ctx.ui.notify(message, "error")' in source
    assert 'ctx.ui.notify(result.error, "warning")' in source
    assert "return { handled: true }" in source
    assert "if (!raw.trim()) return { blocked: false };" in source
    assert "return { block: true" in source
    assert "failClosed = false" in source


def test_omp_mcp_uses_documented_user_and_project_files(tmp_path):
    user_path = get_mcp_config_path("omp", scope="user")
    project_path = get_mcp_config_path(
        "omp", scope="project", project_dir=str(tmp_path)
    )
    assert user_path is not None and user_path.as_posix().endswith(
        ".omp/agent/mcp.json"
    )
    assert project_path == tmp_path / ".omp" / "mcp.json"
