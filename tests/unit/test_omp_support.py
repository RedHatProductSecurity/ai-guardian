"""Focused OMP adapter and generated-hook contracts."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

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


@pytest.fixture
def omp_runtime(tmp_path):
    """Execute the generated callbacks with OMP 19.3's pre-dispatch contract."""
    node = shutil.which("node")
    if (
        not node
        or subprocess.run(
            [node, "--experimental-strip-types", "-e", ""],
            capture_output=True,
            timeout=10,
        ).returncode
    ):
        pytest.skip("Node.js with TypeScript type stripping is required")
    (tmp_path / "package.json").write_text('{"type":"module"}', encoding="utf-8")
    (tmp_path / "hook.ts").write_text(
        _render_omp_hook_source("guardian-test"), encoding="utf-8"
    )
    runner = tmp_path / "runner.mjs"
    runner.write_text(
        """import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
const calls = [];
const scenario = process.env.OMP_TEST_SCENARIO;
childProcess.execFileSync = (_binary, _args, options) => {
  calls.push(JSON.parse(options.input));
  const denial = JSON.stringify({ decision: 'block', reason: 'Blocked by ai-guardian' });
  if (scenario === 'deny-exit') throw { stdout: denial, stderr: 'PRIVATE_PROCESS_ERROR' };
  if (scenario === 'unavailable') throw { stdout: '', stderr: 'PRIVATE_PROCESS_ERROR' };
  if (scenario === 'malformed') return 'invalid verdict';
  if (scenario === 'deny') return denial;
  if (scenario === 'warn') return JSON.stringify({ systemMessage: 'Policy warning' });
  if (scenario === 'sanitize') return JSON.stringify({ hookSpecificOutput: {
    updatedToolOutput: 'Sanitized tool output',
  } });
  return '';
};
syncBuiltinESMExports();
const { default: extension } = await import('./hook.ts');
const handlers = new Map();
extension({ on: (name, handler) => {
  if (handlers.has(name)) throw new Error('Duplicate handler');
  handlers.set(name, handler);
} });
const notifications = [];
let generation = 0;
const ctx = {
  cwd: '/workspace', hasUI: process.env.OMP_TEST_UI === 'true',
  ui: { notify: (message, level) => notifications.push({ message, level }) },
  abort: () => {
    generation++;
    return { then: () => { throw new Error('Abort teardown must not be awaited'); } };
  },
};
const eventName = process.env.OMP_TEST_EVENT;
const event = JSON.parse(process.env.OMP_TEST_PAYLOAD);
const result = await handlers.get(eventName)?.(event, ctx);
// OMP cancels prompt setup when abort synchronously changes its generation.
const providerRequests = eventName === 'before_agent_start' && generation === 0 ? 1 : 0;
const effectiveResult = eventName === 'tool_result' ? {
  content: result?.content ?? event.content,
  details: result?.details ?? event.details,
  isError: result?.isError ?? event.isError,
} : result;
console.log(JSON.stringify({ calls, notifications, aborts: generation,
  providerRequests, effectiveResult, handlers: [...handlers.keys()] }));
""",
        encoding="utf-8",
    )

    def invoke(scenario, event="before_agent_start", *, ui=False, payload=None):
        completed = subprocess.run(
            [node, "--experimental-strip-types", str(runner)],
            cwd=tmp_path,
            env={
                **os.environ,
                "OMP_TEST_SCENARIO": scenario,
                "OMP_TEST_EVENT": event,
                "OMP_TEST_UI": str(ui).lower(),
                "OMP_TEST_PAYLOAD": json.dumps(
                    payload or {"prompt": "Synthetic prompt", "reason": "prompt"}
                ),
            },
            text=True,
            capture_output=True,
            timeout=10,
            check=True,
        )
        return json.loads(completed.stdout), completed.stderr

    return invoke


@pytest.mark.parametrize("ui", (False, True))
@pytest.mark.parametrize("scenario", ("deny", "deny-exit", "malformed", "unavailable"))
def test_omp_pre_agent_prompt_denials_cancel_before_provider_dispatch(
    omp_runtime, scenario, ui
):
    result, stderr = omp_runtime(scenario, ui=ui)
    assert result["providerRequests"] == 0
    assert result["aborts"] == 1
    assert [call["hook_event_name"] for call in result["calls"]] == ["UserPromptSubmit"]
    assert result["calls"][0]["prompt"] == "Synthetic prompt"
    assert "PRIVATE_PROCESS_ERROR" not in json.dumps(result["notifications"]) + stderr
    if ui:
        assert [notice["level"] for notice in result["notifications"]] == ["error"]
    else:
        assert "ai-guardian" in stderr


@pytest.mark.parametrize("scenario", ("allow", "warn"))
def test_omp_pre_agent_clean_prompt_scans_once_and_proceeds(omp_runtime, scenario):
    result, _ = omp_runtime(scenario, ui=True)
    assert result["providerRequests"] == 1
    assert result["aborts"] == 0
    assert len(result["calls"]) == 1
    assert "input" in result["handlers"]
    assert result["notifications"] == (
        [{"message": "Policy warning", "level": "warning"}]
        if scenario == "warn"
        else []
    )


def test_omp_interactive_input_still_handles_denials_early(omp_runtime):
    result, stderr = omp_runtime(
        "deny", "input", ui=True, payload={"text": "Synthetic prompt"}
    )
    assert result["effectiveResult"] == {"handled": True}
    assert result["aborts"] == 0
    assert result["notifications"] == [
        {"message": "Blocked by ai-guardian", "level": "error"}
    ]
    assert result["calls"][0]["prompt"] == "Synthetic prompt"
    assert "PRIVATE_PROCESS_ERROR" not in stderr


def test_omp_revive_is_not_a_new_user_prompt(omp_runtime):
    result, _ = omp_runtime("deny", payload={"prompt": "", "reason": "revive"})
    assert result["calls"] == []
    assert result["aborts"] == 0


@pytest.mark.parametrize(
    "scenario", ("allow", "sanitize", "deny", "malformed", "unavailable")
)
def test_omp_tool_result_replacement_clears_native_details(omp_runtime, scenario):
    original = {
        "toolName": "bash",
        "toolCallId": "test-call",
        "input": {"command": "test"},
        "content": [{"type": "text", "text": "PRIVATE_TOOL_OUTPUT"}],
        "details": {"output": "PRIVATE_TOOL_OUTPUT"},
        "isError": False,
    }
    result, _ = omp_runtime(scenario, "tool_result", payload=original)
    effective = result["effectiveResult"]
    assert [call["hook_event_name"] for call in result["calls"]] == ["PostToolUse"]
    if scenario == "allow":
        assert effective == {
            name: original[name] for name in ("content", "details", "isError")
        }
    else:
        assert "PRIVATE_TOOL_OUTPUT" not in json.dumps(effective)
        assert effective["details"] == {}
        assert effective["isError"] == (scenario != "sanitize")
