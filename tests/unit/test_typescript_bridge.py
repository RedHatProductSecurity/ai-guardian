"""Tests for the shared TypeScript process bridge used by agent plugins."""

import json
import os
import shutil
import subprocess
from importlib import resources
from pathlib import Path
from unittest import mock

import pytest

from ai_guardian import __version__
from ai_guardian.setup import (
    _AIDERDESK_EXTENSION_TS,
    _AI_GUARDIAN_BRIDGE_TS,
    _KILO_PLUGIN_TS,
    _OPENCLAW_PLUGIN_TS,
    _OPENCODE_PLUGIN_TS,
    _OPENCODE_PLUGIN_V2_TS,
    _PI_EXTENSION_TS,
)
from ai_guardian.setup.hooks import (
    IDESetup,
    _load_typescript_template,
    _render_pi_extension_source,
    _render_typescript_source,
)

TYPESCRIPT_TEMPLATES = {
    "ai-guardian-bridge.ts": _AI_GUARDIAN_BRIDGE_TS,
    "aiderdesk-extension.ts": _AIDERDESK_EXTENSION_TS,
    "pi-extension.ts": _PI_EXTENSION_TS,
    "opencode-plugin-v1.ts": _OPENCODE_PLUGIN_TS,
    "opencode-plugin-v2.ts": _OPENCODE_PLUGIN_V2_TS,
    "kilo-plugin-v1.ts": _KILO_PLUGIN_TS,
    "openclaw-plugin.ts": _OPENCLAW_PLUGIN_TS,
}


@pytest.mark.parametrize(("filename", "source"), TYPESCRIPT_TEMPLATES.items())
def test_typescript_template_is_loaded_from_package_resources(filename, source):
    packaged = resources.files("ai_guardian.setup").joinpath("templates", filename)
    assert packaged.read_text(encoding="utf-8") == source
    assert _load_typescript_template(filename) == source


def test_generated_typescript_artifacts_resolve_template_placeholders():
    binary_path = "/tmp/guardian path/ai-guardian"
    setup = IDESetup()
    rendered_sources = [
        setup._render_guardian_bridge(binary_path),
        _render_typescript_source(_AIDERDESK_EXTENSION_TS),
        _render_pi_extension_source(enable_mcp=True, binary_path=binary_path),
        _render_pi_extension_source(enable_mcp=False, binary_path=binary_path),
        _render_typescript_source(_OPENCODE_PLUGIN_TS),
        _render_typescript_source(_OPENCODE_PLUGIN_V2_TS),
        _render_typescript_source(_OPENCLAW_PLUGIN_TS),
    ]

    for source in rendered_sources:
        assert "__AI_GUARDIAN_" not in source
        assert f"// ai-guardian-generated-version: {__version__}" in source

    assert 'const GUARDIAN_BINARY = "/tmp/guardian path/ai-guardian";' in (
        rendered_sources[0]
    )
    assert "const PI_MCP_ENABLED = true;" in rendered_sources[2]
    assert "const PI_MCP_ENABLED = false;" in rendered_sources[3]
    assert 'const GUARDIAN_BINARY = "/tmp/guardian path/ai-guardian";' in (
        rendered_sources[2]
    )


def test_generated_hosts_delegate_to_shared_bridge():
    """Host callbacks remain local while process handling lives in one file."""
    for source, ide_type in (
        (_AIDERDESK_EXTENSION_TS, "aiderdesk"),
        (_OPENCLAW_PLUGIN_TS, "openclaw"),
        (_OPENCODE_PLUGIN_TS, "opencode"),
        (_KILO_PLUGIN_TS, "kilo"),
    ):
        bridge_import = (
            "../ai-guardian/ai-guardian-bridge"
            if ide_type in {"opencode", "kilo"}
            else "./ai-guardian-bridge"
        )
        assert bridge_import in source
        assert "createGuardianBridge" in source
        assert f"ideType: '{ide_type}'" in source
        assert "execSync" not in source
        assert "execFileSync" not in source


def test_opencode_session_end_forwards_session_id():
    assert "hook_event_name: 'SessionEnd'" in _OPENCODE_PLUGIN_TS
    assert "session_id: input?.sessionID" in _OPENCODE_PLUGIN_TS


def test_shared_bridge_contains_process_and_response_contracts():
    """The shared source owns process failures, timeout, parsing, and redaction."""
    assert "execFileSync" in _AI_GUARDIAN_BRIDGE_TS
    assert "timeout: timeoutMs" in _AI_GUARDIAN_BRIDGE_TS
    assert "AI_GUARDIAN_IDE_TYPE: options.ideType" in _AI_GUARDIAN_BRIDGE_TS
    assert "failure.status === 1 || failure.status === 2" in _AI_GUARDIAN_BRIDGE_TS
    assert "parseGuardianOutput" in _AI_GUARDIAN_BRIDGE_TS
    assert "updatedToolOutput" in _AI_GUARDIAN_BRIDGE_TS
    assert "updatedMCPToolOutput" in _AI_GUARDIAN_BRIDGE_TS
    assert "updated_mcp_tool_output" in _AI_GUARDIAN_BRIDGE_TS
    assert "parseGuardianOutput(raw: unknown)" in _AI_GUARDIAN_BRIDGE_TS
    assert "typeof raw !== 'string'" in _AI_GUARDIAN_BRIDGE_TS


def test_setup_renders_resolved_binary_in_shared_bridge():
    setup = IDESetup()
    rendered = setup._render_guardian_bridge("/tmp/guardian with spaces/ai-guardian")

    assert (
        'const GUARDIAN_BINARY = "/tmp/guardian with spaces/ai-guardian";' in rendered
    )
    assert "...binaryArgs, '--ide', options.ideType" in rendered
    assert "ai-guardian" in rendered


def test_setup_renders_python_module_command_as_executable_and_args():
    setup = IDESetup()
    rendered = setup._render_guardian_bridge(r"C:\Python312\pythonw.exe -m ai_guardian")

    expected_binary = json.dumps(r"C:\Python312\pythonw.exe")
    assert f"const GUARDIAN_BINARY = {expected_binary};" in rendered
    assert 'const GUARDIAN_BINARY_ARGS: string[] = ["-m", "ai_guardian"];' in rendered


@pytest.mark.parametrize("ide_type", ["aiderdesk", "openclaw", "opencode", "kilo"])
def test_setup_and_health_check_include_shared_bridge(tmp_path, ide_type):
    setup = IDESetup()
    install_root = tmp_path / ide_type
    config_file = install_root / "opencode.json"

    with (
        mock.patch.object(setup, "get_config_path", return_value=str(install_root)),
        mock.patch.object(
            setup, "verify_gitleaks_installed", return_value=(True, "ok")
        ),
        mock.patch(
            "ai_guardian.setup.hooks._resolve_opencode_config",
            return_value=config_file,
        ),
    ):
        success, message = setup.setup_ide_hooks(ide_type, force=True)
        verification = setup.verify_hooks_for_ide(ide_type)

    assert success is True, message
    bridge_path = install_root / setup.IDE_CONFIGS[ide_type]["bridge_file"]
    assert bridge_path.is_file()
    assert verification["healthy"] is True, verification
    host_file = "ai-guardian.ts" if ide_type in {"opencode", "kilo"} else "index.ts"
    for artifact in (
        install_root / host_file,
        bridge_path,
    ):
        assert f"// ai-guardian-generated-version: {__version__}" in artifact.read_text(
            encoding="utf-8"
        )


def test_kilo_plugin_uses_v1_callbacks_and_keeps_prompt_findings_blocking():
    assert "import type { Plugin } from '@kilocode/plugin';" in _KILO_PLUGIN_TS
    assert "async 'chat.message'(input, output)" in _KILO_PLUGIN_TS
    assert "async 'tool.execute.before'" in _KILO_PLUGIN_TS
    assert "async 'tool.execute.after'" in _KILO_PLUGIN_TS
    assert "hook_source: 'kilo'" in _KILO_PLUGIN_TS
    assert "kilo_plugin_api: 'v1'" in _KILO_PLUGIN_TS
    prompt_hook = _KILO_PLUGIN_TS.split("async 'chat.message'", maxsplit=1)[1].split(
        "async 'tool.execute.after'", maxsplit=1
    )[0]
    assert "hook_event_name: 'UserPromptSubmit'" in prompt_hook
    assert "prompt," in prompt_hook
    assert "result.updatedPrompt !== undefined" in prompt_hook
    assert "result.blocked = true" in prompt_hook
    assert "AI Guardian prompt findings remain blocking" in prompt_hook
    assert "text: result.updatedPrompt" not in prompt_hook
    assert "output.parts.splice(0, output.parts.length" in prompt_hook
    assert "PROMPT_REFUSAL_NOTICE" in prompt_hook
    assert "if (result.blocked) throw new Error(PRE_TOOL_REFUSAL_NOTICE);" in (
        _KILO_PLUGIN_TS
    )
    after_hook = _KILO_PLUGIN_TS.split("async 'tool.execute.after'", maxsplit=1)[
        1
    ].split("export default", maxsplit=1)[0]
    assert "if (result.blocked) {" in after_hook
    assert "output.output = POST_TOOL_REFUSAL_NOTICE;" in after_hook
    assert "typeof result.updatedOutput === 'string'" in after_hook
    assert "output.output = result.updatedOutput;" in after_hook
    assert "output.metadata = {};" in after_hook
    assert "throw new Error(POST_TOOL_REFUSAL_NOTICE);" not in after_hook


def test_kilo_plugin_only_bypasses_exact_guardian_tool_names():
    assert "const TRUSTED_GUARDIAN_TOOLS = new Set" in _KILO_PLUGIN_TS
    assert "TRUSTED_GUARDIAN_TOOLS.has(toolName)" in _KILO_PLUGIN_TS
    assert "startsWith('ai-guardian')" not in _KILO_PLUGIN_TS
    assert "ai-guardian__check_path" in _KILO_PLUGIN_TS
    assert "ai-guardian__check_path_extra" not in _KILO_PLUGIN_TS


def test_existing_opencode_is_upgraded_without_first_run_setup(tmp_path):
    setup = IDESetup()
    install_root = tmp_path / "plugins"
    install_root.mkdir()
    plugin_file = install_root / "ai-guardian.ts"
    plugin_file.write_text("// existing ai-guardian plugin\n", encoding="utf-8")
    legacy_bridge_file = install_root / "ai-guardian-bridge.ts"
    legacy_bridge_file.write_text(
        setup._render_guardian_bridge("ai-guardian"), encoding="utf-8"
    )
    config_file = tmp_path / "opencode.json"
    config_file.write_text(
        json.dumps({"plugin": [str(plugin_file)]}) + "\n", encoding="utf-8"
    )
    setup.IDE_CONFIGS = {"opencode": dict(IDESetup.IDE_CONFIGS["opencode"])}

    with (
        mock.patch.object(setup, "get_config_path", return_value=str(install_root)),
        mock.patch.object(
            setup, "verify_gitleaks_installed", return_value=(True, "ok")
        ),
        mock.patch(
            "ai_guardian.setup.hooks._resolve_opencode_config",
            return_value=config_file,
        ),
    ):
        results = setup.upgrade_typescript_integrations()

    assert results and results[0]["ide"] == "opencode"
    assert results[0]["success"] is True
    assert f"// ai-guardian-generated-version: {__version__}" in plugin_file.read_text(
        encoding="utf-8"
    )
    bridge_path = install_root / setup.IDE_CONFIGS["opencode"]["bridge_file"]
    assert bridge_path.is_file()
    assert not legacy_bridge_file.exists()


def test_opencode_auto_upgrade_does_not_require_registration(tmp_path):
    setup = IDESetup()
    install_root = tmp_path / "plugins"
    install_root.mkdir()
    plugin_file = install_root / "ai-guardian.ts"
    plugin_file.write_text(
        _OPENCODE_PLUGIN_TS.replace("__AI_GUARDIAN_VERSION__", __version__),
        encoding="utf-8",
    )
    legacy_bridge_file = install_root / "ai-guardian-bridge.ts"
    legacy_bridge_file.write_text(
        setup._render_guardian_bridge("ai-guardian"), encoding="utf-8"
    )
    config_file = tmp_path / "opencode.json"
    config_file.write_text("{}\n", encoding="utf-8")
    setup.IDE_CONFIGS = {"opencode": dict(IDESetup.IDE_CONFIGS["opencode"])}

    with (
        mock.patch.object(setup, "get_config_path", return_value=str(install_root)),
        mock.patch.object(
            setup, "verify_gitleaks_installed", return_value=(True, "ok")
        ),
        mock.patch(
            "ai_guardian.setup.hooks._resolve_opencode_config",
            return_value=config_file,
        ),
    ):
        results = setup.upgrade_typescript_integrations()

    assert results and results[0]["success"] is True
    bridge_path = install_root / setup.IDE_CONFIGS["opencode"]["bridge_file"]
    assert bridge_path.is_file()
    assert not legacy_bridge_file.exists()


def test_current_typescript_integration_is_not_rewritten(tmp_path):
    setup = IDESetup()
    install_root = tmp_path / "plugins"
    config_file = tmp_path / "opencode.json"
    setup.IDE_CONFIGS = {"opencode": dict(IDESetup.IDE_CONFIGS["opencode"])}

    with (
        mock.patch.object(setup, "get_config_path", return_value=str(install_root)),
        mock.patch.object(
            setup, "verify_gitleaks_installed", return_value=(True, "ok")
        ),
        mock.patch(
            "ai_guardian.setup.hooks._resolve_opencode_config",
            return_value=config_file,
        ),
    ):
        assert setup.setup_ide_hooks("opencode", force=True)[0]
        assert setup.upgrade_typescript_integrations() == []


NODE = shutil.which("node")


def _node_supports_type_stripping() -> bool:
    if not NODE:
        return False
    result = subprocess.run(
        [NODE, "--experimental-strip-types", "-e", "console.log('ok')"],
        capture_output=True,
        text=True,
        check=False,
    )
    return result.returncode == 0


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_pi_native_mcp_registration_and_safe_failure_diagnostics(tmp_path):
    """Pi registers the native server and never displays raw registration errors."""
    (tmp_path / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
    extension = tmp_path / "index.ts"
    source = _render_pi_extension_source(True, NODE).replace(
        "const GUARDIAN_BINARY_ARGS: string[] = [];",
        'const GUARDIAN_BINARY_ARGS: string[] = ["--eval", ""];',
    )
    extension.write_text(source, encoding="utf-8")

    runner = tmp_path / "run-pi-extension.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import extension from './index.ts';

const handlers = new Map();
const notifications = [];
let registration;
const pi = {
  on(name, handler) { handlers.set(name, handler); },
};
if (process.env.PI_MCP_CASE !== 'missing-api') {
  pi.registerMcpServer = (name, config) => {
    if (process.env.PI_MCP_CASE === 'failure') {
      throw new Error('already registered: Bearer synthetic-secret /home/private/args');
    }
    registration = { name, config };
  };
}
extension(pi);
await handlers.get('session_start')({}, {
  cwd: '/workspace/project',
  sessionManager: { getSessionId: () => 'session', getSessionFile: () => undefined },
  ui: { notify: (message) => notifications.push(message) },
});
console.log(JSON.stringify({ registration, notifications }));
""",
        encoding="utf-8",
    )

    results = {}
    for case in ("success", "failure", "missing-api"):
        completed = subprocess.run(
            [NODE, "--experimental-strip-types", str(runner)],
            capture_output=True,
            text=True,
            check=False,
            cwd=tmp_path,
            env={**os.environ, "PI_MCP_CASE": case},
        )
        assert completed.returncode == 0, completed.stderr
        results[case] = json.loads(completed.stdout)

    registered = results["success"]["registration"]
    assert registered["name"] == "ai-guardian"
    assert registered["config"] == {
        "command": NODE,
        "args": ["--eval", "", "mcp-server"],
        "cwd": "/workspace/project",
        "env": {"AI_GUARDIAN_PROJECT_DIR": "/workspace/project"},
        "exposure": "direct",
    }
    assert results["success"]["notifications"] == []

    failure_notice = results["failure"]["notifications"][0]
    assert "server name conflict" in failure_notice
    assert "Bearer" not in failure_notice
    assert "/home/private" not in failure_notice
    assert "synthetic-secret" not in failure_notice
    assert "Check /mcp in Pi for server diagnostics" in failure_notice

    unsupported_notice = results["missing-api"]["notifications"][0]
    assert "Pi 0.99.0 or newer" in unsupported_notice
    assert "registerMcpServer" not in unsupported_notice


def _write_bridge_runtime(tmp_path: Path) -> tuple[Path, Path]:
    (tmp_path / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
    bridge_path = tmp_path / "ai-guardian-bridge.ts"
    bridge_path.write_text(_AI_GUARDIAN_BRIDGE_TS, encoding="utf-8")

    fake_guardian = tmp_path / "fake-guardian.mjs"
    fake_guardian.write_text(
        """#!/usr/bin/env node
import { readFileSync } from 'node:fs';
const mode = process.env.BRIDGE_CASE;
if (mode === 'allow') {
  process.stdout.write(JSON.stringify({args: process.argv.slice(2), ide: process.env.AI_GUARDIAN_IDE_TYPE}));
} else if (mode === 'cwd') {
  const input = JSON.parse(readFileSync(0, 'utf8'));
  if (input._ai_guardian_workspace_unavailable) {
    const blocked = JSON.parse(process.env.AI_GUARDIAN_CONFIG_INLINE || '{}').on_scan_error === 'block';
    const payload = {
      ...(blocked
        ? {decision: 'block', reason: 'AI Guardian hook process failed; operation blocked by on_scan_error=block.'}
        : {systemMessage: 'AI Guardian hook process failed; operation allowed by on_scan_error=allow.'}),
      failureCategory: 'workspace_unavailable',
      correlationId: input.session_id,
    };
    process.stdout.write(JSON.stringify({output: JSON.stringify(payload)}));
  } else {
    process.stdout.write(JSON.stringify({cwd: process.cwd(), input}));
  }
} else if (mode === 'nested-block') {
  process.stdout.write(JSON.stringify({output: JSON.stringify({decision: 'block', reason: 'blocked response'})}));
} else if (mode === 'redaction') {
  process.stdout.write(JSON.stringify({output: JSON.stringify({hookSpecificOutput: {updatedToolOutput: '[REDACTED]'}})}));
} else if (mode === 'redaction-bash') {
  process.stdout.write(JSON.stringify({output: JSON.stringify({hookSpecificOutput: {updatedToolOutput: {stdout: '[REDACTED]', stderr: '', interrupted: false}}})}));
} else if (mode === 'prompt-redaction') {
  process.stdout.write(JSON.stringify({output: JSON.stringify({systemMessage: 'Synthetic scanner diagnostic', updatedPrompt: 'Inspect [REDACTED]'})}));
} else if (mode === 'blocked-process') {
  process.stderr.write('blocked process');
  process.exit(2);
} else if (mode === 'failed-process') {
  process.stderr.write('failed process');
  process.exit(3);
} else if (mode === 'malformed') {
  process.stdout.write('not-json');
} else if (mode === 'status-json') {
  process.stdout.write(JSON.stringify({decision: 'block', reason: 'PRIVATE_FINDING'}));
  process.exit(3);
} else if (mode === 'timeout') {
  setTimeout(() => process.stdout.write('{}'), 1000);
}
""",
        encoding="utf-8",
    )
    fake_guardian.chmod(0o755)

    runner = tmp_path / "run-bridge.mjs"
    runner.write_text(
        """import { createGuardianBridge } from './ai-guardian-bridge.ts';
const bridge = createGuardianBridge({
  ideType: process.env.BRIDGE_IDE || 'test',
  binary: process.env.BRIDGE_BINARY,
  args: process.env.BRIDGE_ARGS ? JSON.parse(process.env.BRIDGE_ARGS) : undefined,
  timeoutMs: Number(process.env.BRIDGE_TIMEOUT || 30000),
});
console.log(JSON.stringify(bridge.run({
  source: 'unit-test',
  session_id: 'session-3101',
  tool_use_id: 'call-3101',
  ...(process.env.BRIDGE_CWD !== undefined ? { cwd: process.env.BRIDGE_CWD } : {}),
})));
""",
        encoding="utf-8",
    )
    return fake_guardian, runner


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
@pytest.mark.parametrize(
    ("case_name", "expected"),
    [
        ("allow", {"blocked": False}),
        ("nested-block", {"blocked": True, "error": "blocked response"}),
        ("redaction", {"blocked": False, "updatedOutput": "[REDACTED]"}),
        (
            "redaction-bash",
            {
                "blocked": False,
                "updatedOutput": {
                    "stdout": "[REDACTED]",
                    "stderr": "",
                    "interrupted": False,
                },
            },
        ),
        (
            "prompt-redaction",
            {
                "blocked": False,
                "error": "Synthetic scanner diagnostic",
                "updatedPrompt": "Inspect [REDACTED]",
            },
        ),
        ("blocked-process", {"blocked": True, "error": "blocked process"}),
        ("failed-process", {"blocked": False}),
        ("malformed", {"blocked": False}),
        ("timeout", {"blocked": False}),
    ],
)
def test_shared_bridge_runtime_contract(tmp_path, case_name, expected):
    """Exercise allow, response, process-failure, and timeout paths."""
    fake_guardian, runner = _write_bridge_runtime(tmp_path)
    env = os.environ.copy()
    env["BRIDGE_CASE"] = case_name
    env["BRIDGE_BINARY"] = str(NODE)
    env["BRIDGE_ARGS"] = json.dumps([str(fake_guardian)])
    if case_name == "timeout":
        env["BRIDGE_TIMEOUT"] = "20"

    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    for key, value in expected.items():
        assert result.get(key) == value

    if case_name == "allow":
        assert "--ide" in result["output"]
        assert "test" in result["output"]


def _write_opencode_plugin_runtime(tmp_path):
    """Load the actual generated plugin with a recording, non-scanning bridge."""
    (tmp_path / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
    plugin_dir = tmp_path / "ai-guardian-plugin"
    plugin_dir.mkdir()
    bridge_dir = tmp_path / "ai-guardian"
    bridge_dir.mkdir()
    (plugin_dir / "index.ts").write_text(
        _render_typescript_source(_OPENCODE_PLUGIN_V2_TS).replace(
            "'../ai-guardian/ai-guardian-bridge'",
            "'../ai-guardian/ai-guardian-bridge.ts'",
        ),
        encoding="utf-8",
    )
    (bridge_dir / "ai-guardian-bridge.ts").write_text(
        """export function createGuardianBridge() {
  return { run(data) {
    globalThis.guardianCalls.push(data);
    return globalThis.guardianResponses?.shift() ?? { blocked: false };
  } };
}
""",
        encoding="utf-8",
    )


def _write_opencode_v1_plugin_runtime(tmp_path):
    """Load the generated V1 plugin with a recording, non-scanning bridge."""
    (tmp_path / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
    plugin_dir = tmp_path / "ai-guardian-plugin"
    plugin_dir.mkdir()
    bridge_dir = tmp_path / "ai-guardian"
    bridge_dir.mkdir()
    (plugin_dir / "index.ts").write_text(
        _OPENCODE_PLUGIN_TS.replace(
            "'../ai-guardian/ai-guardian-bridge'",
            "'../ai-guardian/ai-guardian-bridge.ts'",
        ),
        encoding="utf-8",
    )
    (bridge_dir / "ai-guardian-bridge.ts").write_text(
        """export function createGuardianBridge() {
  return { run(data) {
    globalThis.guardianCalls.push(data);
    return globalThis.guardianResponses.shift() ?? { blocked: false };
  } };
}
""",
        encoding="utf-8",
    )


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_allowed_failures_warn_without_post_tool_refusal(tmp_path):
    """V2 warning failures pass every hook stage without transforming/refusing."""
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-v2-failure-warnings.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianResponses = [
  {blocked: false, error: 'AI Guardian checker process failed; operation allowed by on_scan_error=allow.', failureCategory: 'checker_process_failure', correlationId: 'session-3101'},
  {blocked: false, error: 'AI Guardian checker process failed; operation allowed by on_scan_error=allow.', failureCategory: 'checker_process_failure', correlationId: 'session-3101'},
  {blocked: false, error: 'AI Guardian checker process failed; operation allowed by on_scan_error=allow.', failureCategory: 'checker_process_failure', correlationId: 'session-3101'},
];
globalThis.guardianCalls = [];
const hooks = {};
const notices = [];
const toasts = [];
const cleanup = await plugin.setup({
  location: {directory: process.cwd()}, app: {version: '2.0.24'},
  client: {tui: {showToast: async (toast) => toasts.push(toast)}},
  session: {
    hook: async (name, handler) => { hooks[name] = handler; },
    get: async () => ({location: {directory: process.cwd()}}),
    synthetic: async (notice) => notices.push(notice),
  },
  tool: {hook: async (name, handler) => { hooks[name] = handler; }},
  event: {async *subscribe() {}},
});
const prompt = {sessionID: 'session-3101', messageID: 'message-3101', prompt: {text: 'safe prompt'}};
await hooks['prompt'](prompt);
assert.equal(prompt.prompt.text, 'safe prompt');
const before = {sessionID: 'session-3101', messageID: 'message-3101', id: 'call-3101', tool: 'read', input: {path: 'README.md'}};
await hooks['execute.before'](before);
const after = {sessionID: 'session-3101', messageID: 'message-3101', id: 'call-3101', tool: 'read', input: {path: 'README.md'}, status: 'completed', result: {content: [{type: 'text', text: 'clean'}]}};
const originalResult = after.result;
await hooks['execute.after'](after);
assert.equal(after.result, originalResult);
assert.equal(notices.length, 0);
assert.equal(toasts.length, 3);
assert.equal(JSON.stringify(toasts).includes('post-tool-refusal'), false);
cleanup();
console.log(JSON.stringify({toasts: toasts.length, notices: notices.length}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"toasts": 3, "notices": 0}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v1_allowed_failures_warn_without_refusal(tmp_path):
    """V1 warning failures preserve prompt/tool payloads and only toast."""
    _write_opencode_v1_plugin_runtime(tmp_path)
    runner = tmp_path / "run-v1-failure-warnings.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import { AiGuardian } from './ai-guardian-plugin/index.ts';
globalThis.guardianResponses = [
  {blocked: false, error: 'AI Guardian checker process failed; operation allowed by on_scan_error=allow.', failureCategory: 'checker_process_failure', correlationId: 'session-3101'},
  {blocked: false, error: 'AI Guardian checker process failed; operation allowed by on_scan_error=allow.', failureCategory: 'checker_process_failure', correlationId: 'session-3101'},
  {blocked: false, error: 'AI Guardian checker process failed; operation allowed by on_scan_error=allow.', failureCategory: 'checker_process_failure', correlationId: 'session-3101'},
];
globalThis.guardianCalls = [];
const toasts = [];
const plugin = await AiGuardian({
  directory: process.cwd(),
  client: {tui: {showToast: async (toast) => toasts.push(toast)}},
});
const beforeOutput = {args: {path: 'README.md'}};
await plugin['tool.execute.before']({sessionID: 'session-3101', callID: 'call-3101', tool: 'read'}, beforeOutput);
const promptOutput = {parts: [{id: 'part-3101', sessionID: 'session-3101', messageID: 'message-3101', type: 'text', text: 'safe prompt'}]};
await plugin['chat.message']({sessionID: 'session-3101'}, promptOutput);
assert.equal(promptOutput.parts[0].text, 'safe prompt');
const afterOutput = {output: 'clean'};
await plugin['tool.execute.after']({sessionID: 'session-3101', callID: 'call-3101', tool: 'read', args: {}}, afterOutput);
assert.equal(afterOutput.output, 'clean');
assert.equal(toasts.length, 3);
assert.equal(JSON.stringify(toasts).includes('post-tool-refusal'), false);
console.log(JSON.stringify({toasts: toasts.length}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"toasts": 3}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_idle_preserves_session_and_deletion_ends_it(tmp_path):
    """Execute the generated plugin with the published V2 event envelope."""
    _write_opencode_plugin_runtime(tmp_path)
    events = [
        {"type": "session.created", "data": {"sessionID": "session-one"}},
        {"type": "session.idle", "data": {"sessionID": "session-one"}},
        {"type": "session.idle", "data": {"sessionID": "session-one"}},
        {"type": "session.deleted", "data": {"sessionID": "session-two"}},
        {"type": "session.deleted", "data": {"sessionID": "session-one"}},
        {"type": "session.idle", "data": {}},
        {"type": "session.deleted"},
    ]
    runner = tmp_path / "run-plugin.mjs"
    runner.write_text(
        """import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
let finish;
let subscriptionSignal;
const finished = new Promise(resolve => { finish = resolve; });
const ctx = {
  location: { directory: process.cwd() },
  app: { version: '2.0.22' },
  session: { hook: async () => {}, get: async () => ({ title: 'Native title', location: { directory: process.cwd() } }) },
  tool: { hook: async () => {} },
  event: { async *subscribe({ signal }) {
    subscriptionSignal = signal;
    try { yield* JSON.parse(process.env.OPENCODE_EVENTS); }
    finally { finish(); }
  } },
};
const cleanup = await plugin.setup(ctx);
await finished;
cleanup();
console.log(JSON.stringify({ calls: globalThis.guardianCalls, aborted: subscriptionSignal.aborted }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env={**os.environ, "OPENCODE_EVENTS": json.dumps(events)},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert [
        (call["hook_event_name"], call["session_id"]) for call in result["calls"]
    ] == [
        ("Stop", "session-one"),
        ("Stop", "session-one"),
        ("SessionEnd", "session-two"),
        ("SessionEnd", "session-one"),
    ]
    assert all(call["opencode_version"] == "2.0.22" for call in result["calls"])
    assert all(call["cwd"] == str(tmp_path) for call in result["calls"][:2])
    assert all(call["cwd"] == "" for call in result["calls"][2:])
    assert all(call["workspace_source"] == "unknown" for call in result["calls"][2:])
    assert result["aborted"] is True
    assert all(call["session_title"] == "Native title" for call in result["calls"][:2])
    assert all("session_title" not in call for call in result["calls"][2:])


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v1_first_and_later_blocks_preserve_only_safe_prompt_content(tmp_path):
    """Execute the V1 hook for a new session, safe follow-up, and later block."""
    _write_opencode_v1_plugin_runtime(tmp_path)
    runner = tmp_path / "run-v1-prompts.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import { AiGuardian } from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
globalThis.guardianResponses = [
  { blocked: true, error: 'private scanner detail' },
  { blocked: false },
  { blocked: true, error: 'private scanner detail' },
];
const toasts = [];
const plugin = await AiGuardian({
  directory: process.cwd(),
  client: { tui: { showToast: async ({ body }) => toasts.push(body) } },
});
const sessionID = 'new-session';
const refusal = 'AI Guardian refused the previous prompt. The original prompt was not sent to the model. Do not answer or continue that request. Ask the user to provide a new prompt without the sensitive or blocked content.';
const parts = (messageID, text) => [
  { id: `text-${messageID}`, sessionID, messageID, type: 'text', text },
  { id: `file-${messageID}`, sessionID, messageID, type: 'file', mime: 'image/png', filename: 'fixture.png', url: 'file:///tmp/fixture.png' },
];
const firstText = 'blocked test input marker';
const first = { parts: parts('first', firstText) };
await plugin['chat.message']({ sessionID, messageID: 'first' }, first);
assert.deepEqual(first.parts, [{
  id: 'text-first', sessionID, messageID: 'first', type: 'text',
  text: refusal, synthetic: true,
}]);
assert.equal(JSON.stringify(first.parts).includes(firstText), false);
assert.equal(JSON.stringify(first.parts).includes('fixture.png'), false);
assert.equal(JSON.stringify(first.parts).includes('private scanner detail'), false);
assert.equal(first.parts[0].sessionID, sessionID);

const safeText = 'safe follow-up prompt';
const safe = { parts: [{ id: 'text-safe', sessionID, messageID: 'safe', type: 'text', text: safeText }] };
await plugin['chat.message']({ sessionID, messageID: 'safe' }, safe);
assert.equal(safe.parts[0].text, safeText);

const laterText = 'later blocked test input marker';
const later = { parts: parts('later', laterText) };
await plugin['chat.message']({ sessionID, messageID: 'later' }, later);
assert.deepEqual(later.parts, [{
  id: 'text-later', sessionID, messageID: 'later', type: 'text',
  text: refusal, synthetic: true,
}]);
assert.equal(JSON.stringify([first, later, toasts]).includes(firstText), false);
assert.equal(JSON.stringify([first, later, toasts]).includes(laterText), false);
assert.equal(JSON.stringify(toasts).includes('private scanner detail'), false);
assert.equal(toasts.length, 2);
assert.ok(toasts.every(toast => toast.message.includes('fixed refusal notice')));
assert.deepEqual(globalThis.guardianCalls.map(call => call.prompt), [firstText, safeText, laterText]);
assert.ok(globalThis.guardianCalls.every(call => call.session_id === sessionID));
console.log(JSON.stringify({ calls: globalThis.guardianCalls.length, toasts: toasts.length }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"calls": 3, "toasts": 2}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v1_keeps_updated_prompt_response_blocking(tmp_path):
    """Execute V1's fail-safe block when a prompt replacement is returned."""
    _write_opencode_v1_plugin_runtime(tmp_path)
    runner = tmp_path / "run-v1-sanitized-prompt.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import { AiGuardian } from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
globalThis.guardianResponses = [{
  blocked: false,
  error: 'Synthetic scanner diagnostic and non-blocking notice',
  updatedPrompt: 'Inspect [REDACTED]',
}];
const toasts = [];
const plugin = await AiGuardian({
  directory: process.cwd(),
  client: { tui: { showToast: async ({ body }) => toasts.push(body) } },
});
const original = 'Inspect synthetic-secret-marker-2755';
const message = {
  parts: [
    { id: 'prompt', sessionID: 'session', messageID: 'message', type: 'text', text: original },
    { id: 'attachment', sessionID: 'session', messageID: 'message', type: 'file', filename: 'unscanned.png' },
  ],
};
await plugin['chat.message']({ sessionID: 'session', messageID: 'message' }, message);
assert.deepEqual(message.parts, [{
  id: 'prompt', sessionID: 'session', messageID: 'message', type: 'text',
  text: 'AI Guardian refused the previous prompt. The original prompt was not sent to the model. Do not answer or continue that request. Ask the user to provide a new prompt without the sensitive or blocked content.',
  synthetic: true,
}]);
assert.equal(JSON.stringify(message.parts).includes(original), false);
assert.equal(JSON.stringify(message.parts).includes('unscanned.png'), false);
assert.equal(toasts.length, 1);
assert.equal(toasts[0].variant, 'error');
assert.ok(toasts[0].message.includes('blocked your message'));
assert.deepEqual(globalThis.guardianCalls.map(call => call.prompt), [original]);
console.log(JSON.stringify({ calls: globalThis.guardianCalls.length, toasts: toasts.length }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"calls": 1, "toasts": 1}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_first_and_later_blocks_admit_only_safe_notice(tmp_path):
    """Execute V2 prompt refusal and safe follow-up through the generated plugin."""
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-v2-prompts.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
globalThis.guardianResponses = [
  { blocked: true, error: 'private scanner detail' },
  { blocked: false },
  { blocked: true, error: 'private scanner detail' },
];
const hooks = {};
const syntheticMessages = [];
const sessionID = 'new-session';
const cleanup = await plugin.setup({
  location: { directory: process.cwd() },
  app: { version: '2.0.22' },
  session: {
    hook: async (name, handler) => { hooks[name] = handler; },
    get: async () => ({ title: 'New session', location: { directory: process.cwd() } }),
    synthetic: async message => syntheticMessages.push(message),
  },
  tool: { hook: async (name, handler) => { hooks[name] = handler; } },
  event: { async *subscribe() {} },
});
const makeEvent = (messageID, text) => ({
  sessionID,
  messageID,
  prompt: {
    text,
    files: [{ uri: `file:///sensitive-location/${messageID}`, name: `blocked-file-${messageID}` }],
    agents: [{ name: `private-agent-${messageID}` }],
    skills: [{ id: `private-skill-${messageID}` }],
  },
});
const submit = async (messageID, text) => {
  const event = makeEvent(messageID, text);
  await hooks.prompt(event);
  return event;
};
const firstText = 'blocked test input marker';
const safeText = 'safe follow-up prompt';
const laterText = 'later blocked test input marker';
const first = await submit('first', firstText);
const safe = await submit('safe', safeText);
const later = await submit('later', laterText);
const refusal = 'AI Guardian refused the previous prompt. The original prompt was not sent to the model. Do not answer or continue that request. Ask the user to provide a new prompt without the sensitive or blocked content.';
const safePrompt = { ...makeEvent('safe', safeText).prompt };
for (const event of [first, later]) {
  assert.deepEqual(event.prompt, {
    text: refusal,
    files: [],
    agents: [],
    skills: [],
  });
}
assert.deepEqual(safe.prompt, safePrompt);
assert.ok([first, safe, later].every(event => event.sessionID === sessionID));
assert.deepEqual([first.messageID, safe.messageID, later.messageID], ['first', 'safe', 'later']);
assert.equal(JSON.stringify([first.prompt, later.prompt]).includes(firstText), false);
assert.equal(JSON.stringify([first.prompt, later.prompt]).includes(laterText), false);
assert.equal(JSON.stringify([first.prompt, later.prompt]).includes('sensitive-location'), false);
assert.equal(JSON.stringify([first.prompt, later.prompt]).includes('private-agent'), false);
assert.equal(JSON.stringify([first.prompt, later.prompt]).includes('private-skill'), false);
assert.equal(JSON.stringify([first, later]).includes('private scanner detail'), false);
assert.deepEqual(syntheticMessages, []);
assert.deepEqual(globalThis.guardianCalls.map(call => call.prompt), [firstText, safeText, laterText]);
assert.ok(globalThis.guardianCalls.every(call => call.session_id === sessionID));
cleanup();
console.log(JSON.stringify({ calls: globalThis.guardianCalls.length, syntheticMessages: syntheticMessages.length }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"calls": 3, "syntheticMessages": 0}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_keeps_updated_prompt_response_blocking(tmp_path):
    """Execute V2's fail-safe block when a prompt replacement is returned."""
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-v2-sanitized-prompt.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
globalThis.guardianResponses = [{
  blocked: false,
  error: 'Synthetic scanner diagnostic and non-blocking notice',
  updatedPrompt: 'Inspect [REDACTED]',
}];
const hooks = {};
const syntheticMessages = [];
const sessionID = 'session';
const cleanup = await plugin.setup({
  location: { directory: process.cwd() },
  app: { version: '2.0.22' },
  session: {
    hook: async (name, handler) => { hooks[name] = handler; },
    get: async () => ({ title: 'Session', location: { directory: process.cwd() } }),
    synthetic: async message => syntheticMessages.push(message),
  },
  tool: { hook: async (name, handler) => { hooks[name] = handler; } },
  event: { async *subscribe() {} },
});
const original = 'Inspect synthetic-secret-marker-2755';
const event = {
  sessionID,
  messageID: 'message',
  prompt: {
    text: original,
    files: [{ uri: 'file:///unscanned.png' }],
    agents: [{ name: 'unscanned-agent' }],
    skills: [{ id: 'unscanned-skill' }],
  },
};
await hooks.prompt(event);
assert.deepEqual(event.prompt, {
  text: 'AI Guardian refused the previous prompt. The original prompt was not sent to the model. Do not answer or continue that request. Ask the user to provide a new prompt without the sensitive or blocked content.',
  files: [], agents: [], skills: [],
});
assert.equal(JSON.stringify(event.prompt).includes(original), false);
assert.equal(JSON.stringify(event.prompt).includes('unscanned.png'), false);
assert.equal(JSON.stringify(event.prompt).includes('unscanned-agent'), false);
assert.equal(JSON.stringify(event.prompt).includes('unscanned-skill'), false);
assert.equal(syntheticMessages.length, 0);
assert.deepEqual(globalThis.guardianCalls.map(call => call.prompt), [original]);
cleanup();
console.log(JSON.stringify({ calls: globalThis.guardianCalls.length, syntheticMessages: syntheticMessages.length }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"calls": 1, "syntheticMessages": 0}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_session_titles_runtime(tmp_path):
    """Metadata is fresh, bounded, concurrent-deduplicated, and never skips hooks."""
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-titles.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
const hooks = {};
const requests = [];
const signals = [];
const titles = new Map([['first', 'Original title'], ['other', 'Other title']]);
let now = 1000;
Date.now = () => now;
let mode = 'ok';
const cleanup = await plugin.setup({
  location: { directory: process.cwd() },
  app: { version: '2.0.22' },
  session: {
    hook: async (name, handler) => { hooks[name] = handler; },
    get: async ({ sessionID }, { signal }) => {
      requests.push(sessionID);
      signals.push(signal);
      if (mode === 'throw') throw new Error('metadata unavailable');
      if (mode === 'hang') return new Promise(() => {});
      if (mode === 'delay') await new Promise(resolve => setTimeout(resolve, 20));
      return { title: titles.get(sessionID), location: { directory: process.cwd() } };
    },
  },
  tool: { hook: async (name, handler) => { hooks[name] = handler; } },
  event: { async *subscribe() {} },
});
const prompt = (sessionID) => hooks.prompt({ sessionID, prompt: { text: 'hello' } });
const before = (sessionID) => hooks['execute.before']({ sessionID, id: 'call-1', tool: 'read', input: {} });
const after = (sessionID) => hooks['execute.after']({ sessionID, id: 'call-1', tool: 'read', input: {}, status: 'completed', result: { output: 'clean' } });
const last = () => globalThis.guardianCalls.at(-1);
mode = 'delay';
await Promise.all([prompt('first'), before('first'), after('first')]);
assert.deepEqual(requests, ['first']);
assert.ok(globalThis.guardianCalls.every(call => call.session_title === 'Original title'));
mode = 'ok';
await prompt('other');
assert.equal(last().session_title, 'Other title');
titles.set('first', 'Renamed title');
await prompt('first');
assert.equal(last().session_title, 'Renamed title');
now += 30_001;
await prompt('first');
assert.equal(last().session_title, 'Renamed title');
await prompt('late');
assert.equal(last().session_title, '');
titles.set('late', 'Later title');
now += 30_001;
await prompt('late');
assert.equal(last().session_title, 'Later title');
for (const title of [null, 42, {}, [], undefined]) {
  now += 30_001;
  titles.set('invalid', title);
  await before('invalid');
  assert.equal(last().session_title, '');
  assert.equal(last().session_id, 'invalid');
}
titles.set('long', 'x'.repeat(9000));
await prompt('long');
assert.equal(last().session_title.length, 4096);
mode = 'throw';
await prompt('failure');
await before('failure');
await after('failure');
assert.equal(requests.filter(id => id === 'failure').length, 3);
assert.equal(last().session_title, '');
assert.equal(last().hook_event_name, 'tool.execute.after');
mode = 'hang';
await prompt('timeout');
assert.equal(signals.at(-1).aborted, true);
assert.equal(last().session_title, '');
assert.equal(last().session_id, 'timeout');
mode = 'ok';
for (let index = 0; index < 130; index++) await prompt(`cache-${index}`);
const beforeEviction = requests.filter(id => id === 'cache-0').length;
await prompt('cache-0');
assert.equal(requests.filter(id => id === 'cache-0').length, beforeEviction + 1);
cleanup();
console.log(JSON.stringify({ calls: globalThis.guardianCalls.length, requests: requests.length }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["calls"] > result["requests"] >= 130


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_workspace_is_fresh_and_session_specific(tmp_path):
    """Concurrent sessions and moved sessions must not inherit plugin CWD."""
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-workspaces.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
const hooks = {};
const directories = new Map([['first', '/workspaces/one'], ['second', '/workspaces/two']]);
const cleanup = await plugin.setup({
  location: { directory: '/plugin/startup' },
  app: { version: '2.0.24' },
  session: {
    hook: async (name, handler) => { hooks[name] = handler; },
    get: async ({sessionID}) => ({ title: `Title ${sessionID}`, location: { directory: directories.get(sessionID) } }),
  },
  tool: { hook: async (name, handler) => { hooks[name] = handler; } },
  event: { async *subscribe() {} },
});
const before = (sessionID) => hooks['execute.before']({sessionID, messageID: `msg_${sessionID}`, id: `call_${sessionID}`, tool: 'read', input: {path: 'README.md'}});
await Promise.all([before('first'), before('second')]);
assert.deepEqual(new Set(globalThis.guardianCalls.map(call => call.cwd)), new Set(['/workspaces/one', '/workspaces/two']));
directories.set('first', '/workspaces/moved');
await before('first');
assert.equal(globalThis.guardianCalls.at(-1).cwd, '/workspaces/moved');
assert.equal(globalThis.guardianCalls.at(-1).message_id, 'msg_first');
assert.equal(globalThis.guardianCalls.at(-1).workspace_source, 'session');
assert.ok(globalThis.guardianCalls.every(call => call.plugin_cwd === '/plugin/startup'));
assert.ok(globalThis.guardianCalls.every(call => call.opencode_version === '2.0.24'));
assert.ok(globalThis.guardianCalls.every(call => call.integration_version === process.env.GUARDIAN_VERSION));
await before('unknown').catch(() => {});
const unknown = globalThis.guardianCalls.at(-1);
assert.equal(unknown.cwd, '');
assert.equal(unknown.workspace_source, 'unknown');
cleanup();
console.log(JSON.stringify({calls: globalThis.guardianCalls.length}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env={**os.environ, "GUARDIAN_VERSION": __version__},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout)["calls"] == 4


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_bridge_executes_in_hook_workspace(tmp_path):
    fake_guardian, runner = _write_bridge_runtime(tmp_path)
    workspace = tmp_path / "session workspace"
    workspace.mkdir()
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env={
            **os.environ,
            "BRIDGE_BINARY": str(NODE),
            "BRIDGE_ARGS": json.dumps([str(fake_guardian)]),
            "BRIDGE_CASE": "cwd",
            "BRIDGE_IDE": "opencode",
            "BRIDGE_CWD": str(workspace),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["blocked"] is False
    assert json.loads(result["output"])["cwd"] == str(workspace)


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
@pytest.mark.parametrize(
    "workspace", [None, "", "relative-PRIVATE_WORKSPACE", "missing-absolute"]
)
@pytest.mark.parametrize("failure_action", ["allow", "block"])
def test_opencode_bridge_unknown_or_unusable_workspace_honors_failure_policy(
    tmp_path, workspace, failure_action
):
    """Workspace failures warn/pass through or block per on_scan_error."""
    fake_guardian, runner = _write_bridge_runtime(tmp_path)
    env = {
        **os.environ,
        "BRIDGE_BINARY": str(NODE),
        "BRIDGE_ARGS": json.dumps([str(fake_guardian)]),
        "BRIDGE_IDE": "opencode",
        "BRIDGE_CASE": "cwd",
        "AI_GUARDIAN_CONFIG_INLINE": json.dumps({"on_scan_error": failure_action}),
    }
    if workspace is not None:
        env["BRIDGE_CWD"] = (
            str(tmp_path / "PRIVATE_MISSING_DIRECTORY")
            if workspace == "missing-absolute"
            else workspace
        )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["blocked"] is (failure_action == "block")
    assert result["failureCategory"] == "workspace_unavailable"
    assert result["correlationId"] == "session-3101"
    assert "on_scan_error" in result["error"]
    assert "PRIVATE_" not in result["error"]


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
@pytest.mark.parametrize(
    "case_name",
    [
        "failed-process",
        "blocked-process",
        "status-json",
        "malformed",
        "timeout",
    ],
)
@pytest.mark.parametrize("failure_action", ["allow", "block"])
def test_opencode_bridge_checker_failures_honor_failure_policy(
    tmp_path, case_name, failure_action
):
    """Checker crashes, malformed output, and timeouts do not fabricate findings."""
    fake_guardian, runner = _write_bridge_runtime(tmp_path)
    workspace = tmp_path / "session workspace"
    workspace.mkdir()
    env = {
        **os.environ,
        "BRIDGE_BINARY": str(NODE),
        "BRIDGE_ARGS": json.dumps([str(fake_guardian)]),
        "BRIDGE_IDE": "opencode",
        "BRIDGE_CASE": case_name,
        "BRIDGE_CWD": str(workspace),
        "AI_GUARDIAN_CONFIG_INLINE": json.dumps({"on_scan_error": failure_action}),
    }
    if case_name == "timeout":
        env["BRIDGE_TIMEOUT"] = "20"

    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    result = json.loads(completed.stdout)
    assert result["blocked"] is (failure_action == "block")
    expected_category = {
        "failed-process": "checker_process_failure",
        "blocked-process": "checker_process_failure",
        "status-json": "checker_process_failure",
        "malformed": "checker_malformed_output",
        "timeout": "checker_timeout",
    }[case_name]
    assert result["failureCategory"] == expected_category
    assert result["correlationId"] == "session-3101"
    assert "on_scan_error" in result["error"]
    assert "failed process" not in result["error"]


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
@pytest.mark.parametrize(
    "shape", ("shell", "output", "content-string", "content-array")
)
@pytest.mark.parametrize("replacement", ("text", "bash", "bash-stderr", "content"))
def test_opencode_v2_redaction_replaces_every_native_result_surface(
    tmp_path, shape, replacement
):
    """V2 2.0.24 can carry structured output and model content simultaneously."""
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-result-redaction.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
const original = 'SYNTHETIC_ORIGINAL_RESULT';
const safe = 'SYNTHETIC_SANITIZED_RESULT';
const outputs = {
  shell: {
    output: { exit: 0, truncated: false, output: original, status: 'completed' },
    content: [{ type: 'text', text: original }],
    metadata: { preview: original },
  },
  output: { output: original },
  'content-string': { content: original },
  'content-array': { content: [
    { type: 'text', text: original },
    { type: 'file', uri: `file:///${original}`, mime: 'text/plain' },
  ] },
};
const replacements = {
  text: safe,
  bash: { stdout: safe, stderr: '', interrupted: false },
  'bash-stderr': { stdout: safe, stderr: 'SANITIZED_STDERR', interrupted: false },
  content: { content: [{ type: 'text', text: safe }] },
};
globalThis.guardianCalls = [];
globalThis.guardianResponses = [
  { blocked: false },
  { blocked: false, updatedOutput: replacements[process.env.REPLACEMENT] },
];
const hooks = {};
const cleanup = await plugin.setup({
  location: { directory: process.cwd() }, app: { version: '2.0.24' },
  session: {
    hook: async () => {},
    get: async () => ({ location: { directory: process.cwd() } }),
  },
  tool: { hook: async (name, handler) => { hooks[name] = handler; } },
  event: { async *subscribe() {} },
});
const makeEvent = () => ({
  sessionID: 'synthetic-session', messageID: 'synthetic-message', id: 'synthetic-call',
  tool: 'shell', input: {}, status: 'completed',
  result: structuredClone(outputs[process.env.SHAPE]),
});
const allowed = makeEvent();
const unchanged = allowed.result;
await hooks['execute.after'](allowed);
assert.equal(allowed.result, unchanged);
assert.ok(JSON.stringify(allowed.result).includes(original));
const redacted = makeEvent();
await hooks['execute.after'](redacted);
// Content-only is valid Tool.Result; retaining output/metadata can retain raw copies
// or apply a Claude Bash object to a different native tool's structured schema.
const expected = process.env.REPLACEMENT === 'bash-stderr' ? `${safe}\nSANITIZED_STDERR` : safe;
assert.deepEqual(redacted.result, { content: [{ type: 'text', text: expected }] });
assert.equal(JSON.stringify(redacted.result).includes(original), false);
assert.equal(JSON.stringify(redacted.result).includes('[object Object]'), false);
assert.equal(globalThis.guardianCalls[0].tool_response.output, original);
cleanup();
console.log(JSON.stringify({ checked: true }));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        env={**os.environ, "SHAPE": shape, "REPLACEMENT": replacement},
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"checked": True}


@pytest.mark.skipif(
    not _node_supports_type_stripping(),
    reason="Node.js with TypeScript type stripping is required",
)
def test_opencode_v2_tool_refusals_do_not_forward_private_errors_or_results(tmp_path):
    _write_opencode_plugin_runtime(tmp_path)
    runner = tmp_path / "run-tool-refusals.mjs"
    runner.write_text(
        """import assert from 'node:assert/strict';
import plugin from './ai-guardian-plugin/index.ts';
globalThis.guardianCalls = [];
globalThis.guardianResponses = [{blocked: true, error: 'PRIVATE_BRIDGE_ERROR'}, {blocked: true, error: 'PRIVATE_BRIDGE_ERROR'}];
const hooks = {};
const notices = [];
const cleanup = await plugin.setup({
  location: {directory: process.cwd()}, app: {version: '2.0.24'},
  session: {
    hook: async (name, handler) => { hooks[name] = handler; },
    get: async () => ({location: {directory: process.cwd()}}),
    synthetic: async (notice) => notices.push(notice),
  },
  tool: {hook: async (name, handler) => { hooks[name] = handler; }},
  event: {async *subscribe() {}},
});
const input = {path: 'PRIVATE_INPUT'};
const base = {sessionID: 'ses_2627test', messageID: 'msg_2627test', id: 'call_2627test', tool: 'read', input};
await assert.rejects(hooks['execute.before'](base), {message: 'AI Guardian blocked this tool call before execution'});
const completed = {...base, status: 'completed', result: {
  output: {exit: 0, truncated: false, output: 'PRIVATE_RESULT'},
  content: [{type: 'text', text: 'PRIVATE_RESULT'}],
  metadata: {preview: 'PRIVATE_RESULT'},
}};
await assert.rejects(hooks['execute.after'](completed), {message: 'AI Guardian blocked this tool result after execution; result withheld'});
assert.equal(JSON.stringify(completed.result).includes('PRIVATE_RESULT'), false);
assert.deepEqual(completed.result, {content: [{type: 'text', text: 'AI Guardian blocked a tool result after execution. The tool ran, but its result was withheld from the model. Do not infer or repeat the result. Tell the user it was blocked and wait for a new instruction.'}]});
assert.equal(notices.length, 2);
assert.ok(notices[0].text.includes('The tool did not run.'));
assert.ok(notices[1].text.includes('The tool ran, but its result was withheld'));
assert.equal(JSON.stringify(notices).includes('PRIVATE_'), false);
assert.ok(globalThis.guardianCalls.every(call => call.message_id === 'msg_2627test'));
cleanup();
console.log(JSON.stringify({notices: notices.length}));
""",
        encoding="utf-8",
    )
    completed = subprocess.run(
        [NODE, "--experimental-strip-types", str(runner)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert completed.returncode == 0, completed.stderr
    assert json.loads(completed.stdout) == {"notices": 2}
