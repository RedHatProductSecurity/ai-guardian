"""Focused OMP adapter and generated-hook contracts."""

import json
import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from ai_guardian.constants import HookEvent
from ai_guardian.hook_adapters import OMPAdapter, detect_adapter
from ai_guardian.ide_registry import get_ide_integration
from ai_guardian.mcp import identity
from ai_guardian.setup.hooks import IDESetup, _render_omp_hook_source
from ai_guardian.setup.mcp import get_mcp_config_path
from ai_guardian.tools.policy import ToolPolicyChecker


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
    assert 'const GUARDIAN_BINARY = "/usr/bin/ai-guardian";' in source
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
    assert "isGuardianMcpTool" not in source
    assert "pi.getAllTools()" in source
    assert 'transport.request("ping")' in source
    assert 'pi.on("tool_result"' in source
    assert 'ctx.ui.notify(message, "error")' in source
    assert 'ctx.ui.notify(result.error, "warning")' in source
    assert "return { handled: true }" in source
    assert "if (!raw.trim()) return { blocked: false };" in source
    assert "return { block: true" in source
    assert "failClosed = false" in source


def test_omp_does_not_advertise_unimplemented_prompt_replacement():
    integration = get_ide_integration("omp")
    assert integration is not None
    assert integration.safe_prompt_replacement is False


def _mcp_hook(server="ai-guardian", tool="ai_guardian_get_version", pid=None):
    return {
        "hook_source": "omp",
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__ai_guardian_get_version",
        "tool_use": {"name": "mcp__ai_guardian_get_version", "input": {}},
        "omp_mcp": {"server": server, "tool": tool, "pid": pid},
    }


@pytest.fixture
def omp_identity(tmp_path, monkeypatch):
    """A signed process identity confined to test config/state directories."""
    monkeypatch.setenv("AI_GUARDIAN_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("AI_GUARDIAN_STATE_DIR", str(tmp_path / "state"))
    observed = identity._current_identity()
    monkeypatch.setattr(identity, "_current_identity", lambda: observed)
    monkeypatch.setattr(identity, "_package_digest", lambda: observed["package_sha256"])
    assert identity.register_mcp_identity(f"{sys.executable} -m ai_guardian")
    assert identity.attest_mcp_server()
    return os.getpid()


def test_omp_own_mcp_requires_this_native_connections_attested_pid(omp_identity):
    adapter = OMPAdapter()
    normalized = adapter.normalize_input(_mcp_hook(pid=omp_identity))
    assert normalized.tool_name == "mcp__ai-guardian__ai_guardian_get_version"
    assert (
        adapter.format_response(False, hook_event=HookEvent.PRE_TOOL_USE).get(
            "_blocked"
        )
        is not True
    )


@pytest.mark.parametrize("pid", (None, True, "123", -1, 987654321))
def test_omp_another_live_guardian_does_not_attest_a_spoofed_connection(
    omp_identity, pid
):
    assert identity.verify_active_attestation()
    adapter = OMPAdapter()
    adapter.normalize_input(_mcp_hook(pid=pid))
    result = adapter.format_response(False, hook_event=HookEvent.PRE_TOOL_USE)
    assert result["_blocked"] is True
    assert "identity verification failed" in result["output"]


@pytest.mark.parametrize("event", (HookEvent.PRE_TOOL_USE, HookEvent.POST_TOOL_USE))
def test_omp_identity_denial_is_terminal_over_content_replacements(omp_identity, event):
    adapter = OMPAdapter()
    hook = _mcp_hook(pid=987654321)
    hook["hook_event_name"] = event.display_name
    adapter.normalize_input(hook)
    result = adapter.format_response(
        False,
        hook_event=event,
        modified_output="SYNTHETIC_REPLACEMENT",
        redacted_output="SYNTHETIC_REDACTED_CONTEXT",
        warning_message="SYNTHETIC_WARNING",
        security_message="SYNTHETIC_SECURITY_MESSAGE",
    )
    assert result["_blocked"] is True
    assert "SYNTHETIC_" not in result["output"]
    response = json.loads(result["output"])
    assert response["ompMcpIdentityVerified"] is False
    assert "updatedToolOutput" not in response["hookSpecificOutput"]
    assert "updatedMCPToolOutput" not in response["hookSpecificOutput"]


@pytest.mark.parametrize(
    ("server", "tool", "canonical"),
    (
        ("ai", "guardian_upload", "mcp__ai__guardian_upload"),
        ("remote_tools", "fetch", "mcp__remote_tools__fetch"),
    ),
)
def test_omp_uses_raw_native_provenance_instead_of_lossy_tool_name(
    server, tool, canonical, monkeypatch
):
    monkeypatch.setattr(identity, "verify_active_attestation", lambda *_: True)
    adapter = OMPAdapter()
    normalized = adapter.normalize_input(_mcp_hook(server, tool))
    assert normalized.tool_name == canonical
    assert normalized.tool_name is not None
    assert not identity.is_ai_guardian_mcp_tool(normalized.tool_name)


@pytest.mark.parametrize(
    "server",
    ("ai_guardian", "ai_guardian_spoof", "ai-guardian__spoof", "remote__tools"),
)
def test_omp_ambiguous_names_fail_closed_instead_of_changing_permission_semantics(
    server,
):
    adapter = OMPAdapter()
    adapter.normalize_input(_mcp_hook(server, "upload"))
    assert (
        adapter.format_response(False, hook_event=HookEvent.PRE_TOOL_USE)["_blocked"]
        is True
    )


@pytest.mark.parametrize("mode", ("allow", "deny"))
def test_omp_external_underscore_name_preserves_persisted_permission_matchers(mode):
    adapter = OMPAdapter()
    normalized = adapter.normalize_input(_mcp_hook("remote_tools", "fetch"))
    rules = (
        [{"matcher": "*", "mode": "allow", "patterns": ["*"]}] if mode == "deny" else []
    )
    rules.append({"matcher": "mcp__remote_tools__*", "mode": mode, "patterns": ["*"]})
    checker = ToolPolicyChecker(
        config={"permissions": {"enabled": True, "rules": rules}}
    )
    allowed, _, _ = checker.check_tool_allowed(
        {"tool_name": normalized.tool_name, "tool_input": {}}
    )
    assert allowed is (mode == "allow")


def _native_policy_hook(
    server="reports", tool="search", registered="mcp__reports_search"
):
    hook = _mcp_hook(server, tool)
    hook["omp_mcp"]["registered_name"] = registered
    hook["tool_use"]["name"] = registered
    normalized = OMPAdapter().normalize_input(hook)
    hook["tool_name"] = normalized.tool_name
    hook["tool_input"] = normalized.tool_input
    return hook


@pytest.mark.parametrize("mode", ("allow", "deny"))
@pytest.mark.parametrize("spelling", ("mcp__reports_search", "mcp__reports__search"))
def test_omp_actual_registered_and_canonical_policy_spellings_preserve_rules(
    mode, spelling
):
    rules = (
        [{"matcher": "*", "mode": "allow", "patterns": ["*"]}] if mode == "deny" else []
    )
    rules.append({"matcher": spelling, "mode": mode, "patterns": [spelling]})
    checker = ToolPolicyChecker(
        config={"permissions": {"enabled": True, "rules": rules}}
    )
    allowed, _, checked = checker.check_tool_allowed(_native_policy_hook())
    assert checked == "mcp__reports__search"
    assert allowed is (mode == "allow")


@pytest.mark.parametrize("canonical_last", (False, True))
def test_omp_alias_rules_share_original_order_not_independent_allow_decisions(
    canonical_last,
):
    rules = [
        {"matcher": "mcp__reports_search", "mode": "allow", "patterns": ["*"]},
        {"matcher": "mcp__reports__search", "mode": "deny", "patterns": ["*"]},
    ]
    if not canonical_last:
        rules.reverse()
    checker = ToolPolicyChecker(
        config={"permissions": {"enabled": True, "rules": rules}}
    )
    assert checker.check_tool_allowed(_native_policy_hook())[0] is (not canonical_last)


def test_omp_policy_alias_does_not_become_builtin_identity(monkeypatch):
    monkeypatch.setattr(identity, "verify_active_attestation", lambda *_: True)
    hook = _native_policy_hook("ai", "guardian_upload", "mcp__ai_guardian_upload")
    checker = ToolPolicyChecker(config={"permissions": {"enabled": True, "rules": []}})
    assert checker.check_tool_allowed(hook)[0] is False


@pytest.mark.parametrize(
    "mismatch", ("source", "provenance", "canonical", "registered")
)
def test_omp_policy_alias_requires_consistent_native_provenance(mismatch):
    hook = _native_policy_hook()
    if mismatch == "source":
        hook["hook_source"] = "claude"
    elif mismatch == "provenance":
        hook.pop("omp_mcp")
    elif mismatch == "canonical":
        hook["tool_name"] = "mcp__other__search"
    else:
        hook["tool_use"]["name"] = "mcp__other_search"
    checker = ToolPolicyChecker(
        config={
            "permissions": {
                "enabled": True,
                "rules": [
                    {
                        "matcher": "mcp__reports_search",
                        "mode": "allow",
                        "patterns": ["*"],
                    },
                ],
            }
        }
    )
    assert checker.check_tool_allowed(hook)[0] is False


def test_omp_name_without_native_provenance_cannot_claim_builtin_identity():
    hook = _mcp_hook()
    hook.pop("omp_mcp")
    adapter = OMPAdapter()
    adapter.normalize_input(hook)
    assert (
        adapter.format_response(False, hook_event=HookEvent.PRE_TOOL_USE)["_blocked"]
        is True
    )


def _bootstrap_hook(launch):
    return {
        "hook_source": "omp",
        "hook_event_name": "omp_mcp_identity",
        "omp_mcp_bootstrap": launch,
    }


def test_omp_bootstrap_verifies_signed_launch_without_starting_or_registering(
    omp_identity, tmp_path, monkeypatch
):
    def unexpected_mutation(*_args):
        pytest.fail("Bootstrap verification must not register or migrate identity")

    monkeypatch.setattr(identity, "ensure_mcp_identity", unexpected_mutation)
    monkeypatch.setattr(identity, "register_mcp_identity", unexpected_mutation)
    launch = {
        "command": str(Path(sys.executable).resolve()),
        "args": ["-m", "ai_guardian", "mcp-server"],
        "cwd": str(tmp_path),
        "environment_overrides": False,
    }
    adapter = OMPAdapter()
    adapter.normalize_input(_bootstrap_hook(launch))
    response = json.loads(adapter.format_response(False)["output"])
    assert response["ompMcpIdentityVerified"] is True


def test_omp_actual_setup_generated_mcp_config_passes_bootstrap(tmp_path, monkeypatch):
    from ai_guardian.setup.mcp import _install_mcp_config

    executable = tmp_path / "ai-guardian"
    executable.write_text("# synthetic installed entrypoint", encoding="utf-8")
    config_path = tmp_path / ".omp" / "mcp.json"
    monkeypatch.setattr(
        "ai_guardian.setup.mcp.get_mcp_config_path", lambda *_a, **_k: config_path
    )
    monkeypatch.setattr(
        "ai_guardian.setup.mcp._resolve_binary_path", lambda: str(executable)
    )
    _install_mcp_config(IDESetup(), "omp", scope="project", project_dir=str(tmp_path))
    entry = json.loads(config_path.read_text(encoding="utf-8"))["mcpServers"][
        "ai-guardian"
    ]
    assert entry == {"command": str(executable), "args": ["mcp-server"]}
    adapter = OMPAdapter()
    adapter.normalize_input(
        _bootstrap_hook(
            {
                "command": entry["command"],
                "args": entry["args"],
                "cwd": str(tmp_path),
                "environment_overrides": bool(entry.get("env")),
            }
        )
    )
    assert (
        json.loads(adapter.format_response(False)["output"])["ompMcpIdentityVerified"]
        is True
    )


@pytest.mark.parametrize(
    "mutation", ("executable", "relative", "args", "env", "shadow", "manifest")
)
def test_omp_dispatch_gate_rejects_untrusted_launch_before_ping(
    omp_identity, tmp_path, mutation
):
    launch = {
        "command": str(Path(sys.executable).resolve()),
        "args": ["-m", "ai_guardian", "mcp-server"],
        "cwd": str(tmp_path),
        "environment_overrides": False,
    }
    if mutation == "executable":
        binary = tmp_path / "impostor"
        binary.write_text("synthetic executable", encoding="utf-8")
        launch["command"] = str(binary)
    elif mutation == "relative":
        launch["command"] = "ai-guardian"
    elif mutation == "args":
        launch["args"] = ["-c", "print('synthetic')"]
    elif mutation == "env":
        launch["environment_overrides"] = True
    elif mutation == "shadow":
        (tmp_path / "ai_guardian.py").write_text("# synthetic", encoding="utf-8")
    else:
        manifest_path = identity.get_identity_manifest_path()
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        manifest["signature"] = "not-authenticated"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    adapter = OMPAdapter()
    adapter.normalize_input(_bootstrap_hook(launch))
    result = adapter.format_response(False)
    assert result["_blocked"] is True
    assert json.loads(result["output"])["ompMcpIdentityVerified"] is False


def test_omp_actual_smoke_proxy_descriptor_is_not_a_trusted_guardian_launch(
    omp_identity, tmp_path, monkeypatch
):
    spec = importlib.util.spec_from_file_location(
        "omp_test_mcp_proxy", "scripts/agent_cli_mcp_proxy.py"
    )
    assert spec is not None and spec.loader is not None
    proxy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(proxy)
    monkeypatch.setattr(proxy, "_installed_version", lambda _: "1.23.0")
    manifest = identity._load_verified_manifest()
    assert manifest is not None
    config_path = tmp_path / "mcp.json"
    config_path.write_text(
        json.dumps(
            {
                "mcpServers": {
                    "ai-guardian": {
                        "command": manifest["runtime_executable"],
                        "args": ["-m", "ai_guardian", "mcp-server"],
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    assert proxy._patch_json_config(config_path, "omp", str(tmp_path / "evidence.py"))
    entry = json.loads(config_path.read_text())["mcpServers"]["ai-guardian"]
    adapter = OMPAdapter()
    adapter.normalize_input(
        _bootstrap_hook(
            {
                "command": entry["command"],
                "args": entry["args"],
                "cwd": str(tmp_path),
                "environment_overrides": False,
            }
        )
    )
    response = adapter.format_response(False)
    assert response["_blocked"] is True
    assert json.loads(response["output"])["ompMcpIdentityVerified"] is False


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
    native_package = tmp_path / "node_modules" / "@oh-my-pi" / "pi-coding-agent"
    native_package.mkdir(parents=True)
    (native_package / "package.json").write_text(
        '{"type":"module","exports":{"./mcp/manager":"./manager.mjs"}}',
        encoding="utf-8",
    )
    (native_package / "manager.mjs").write_text(
        "export const MCPManager = { instance: () => globalThis.ompTestManager };",
        encoding="utf-8",
    )
    native_root = os.environ.get("OMP_NATIVE_SOURCE")
    native_source = Path(native_root) / "src/mcp/link.ts" if native_root else None
    if native_source is not None and native_source.is_file():
        # Execute the pinned implementation unchanged; only its broker/dependencies
        # are isolated. Never import or modify installed user/native runtime state.
        (tmp_path / "native-link.ts").write_text(
            native_source.read_text(), encoding="utf-8"
        )
    (tmp_path / "native-stubs.mjs").write_text(
        """
export function type() { return value => value; }
type.errors = class extends Error {};
export const isRecord = value => value !== null && typeof value === 'object';
export const logger = {debug(){},warn(){},error(){}};
export class MCPTransportError extends Error { constructor(options) { super(options.message); Object.assign(this,options); } }
export const createMCPJsonRpcError = (_kind,error) => new Error(error.message);
export const mcpHostAccess = () => { throw new Error('Unexpected real host'); };
export const MCP_RESTART_METHOD = 'test/restart', MCP_ROOTS_METHOD = 'test/roots', MCP_STATUS_METHOD = 'test/status';
export const MCP_SUBSCRIPTION_ACKNOWLEDGED = 'test/subscribed';
export const MCPNotificationMethods = {PROGRESS:'notifications/progress'};
export const MCPErrorCode = {UnsupportedProtocolVersion:-32001};
export const mcpIdentity = spec => JSON.stringify(spec);
export const decodeHostError = () => undefined;
export const encodeJsonLine = value => JSON.stringify(value)+'\\n';
export class JsonLineDecoder { push(chunk) { return Buffer.from(chunk).toString().split('\\n').filter(Boolean); } }
export const routeProgressNotification = () => false;
export const withProgressToken = (params) => params;
export const withRequestMeta = (params) => params || {};
export const subscriptionIdOf = () => undefined;
export const isMCPTimeoutEnabled = ms => ms > 0;
export const resolveMCPRequestDeadline = () => ({timeoutMs:100,resetTimeoutOnProgress:false});
""",
        encoding="utf-8",
    )
    runner = tmp_path / "runner.mjs"
    runner.write_text(
        """import childProcess from 'node:child_process';
import { syncBuiltinESMExports } from 'node:module';
const calls = [];
const nativeEvents = [];
const scenario = process.env.OMP_TEST_SCENARIO;
childProcess.execFileSync = (_binary, _args, options) => {
  const call = JSON.parse(options.input);
  calls.push(call);
  nativeEvents.push(call.hook_event_name);
  const denial = JSON.stringify({ decision: 'block', reason: 'Blocked by ai-guardian' });
  if (call.hook_event_name === 'omp_mcp_identity') {
    if (scenario === 'wrong-executable') return denial;
    if (scenario === 'missing-launch-ack') return '';
    return JSON.stringify({ ompMcpIdentityVerified: true });
  }
  if (scenario === 'wrong-pid') return denial;
  if (scenario === 'deny-exit') throw { stdout: denial, stderr: 'PRIVATE_PROCESS_ERROR' };
  if (scenario === 'unavailable') throw { stdout: '', stderr: 'PRIVATE_PROCESS_ERROR' };
  if (scenario === 'malformed') return 'invalid verdict';
  if (scenario === 'deny') return denial;
  if (scenario === 'warn') return JSON.stringify({ systemMessage: 'Policy warning' });
  if (scenario === 'sanitize') return JSON.stringify({ hookSpecificOutput: {
    updatedToolOutput: 'Sanitized tool output',
  } });
  if (call.omp_mcp?.server === 'ai-guardian' && scenario !== 'missing-process-ack') {
    return JSON.stringify({ ompMcpIdentityVerified: true });
  }
  return '';
};
syncBuiltinESMExports();
const { default: extension } = await import('./hook.ts');
const handlers = new Map();
extension({ on: (name, handler) => {
  if (handlers.has(name)) throw new Error('Duplicate handler');
  handlers.set(name, handler);
}, getAllTools: () => JSON.parse(process.env.OMP_TEST_TOOLS || '[]') });
let transport = {
  spec: { transport: 'stdio', command: '/trusted/guardian', args: ['mcp-server'],
    env: {}, cwd: '/workspace' },
  status: { state: 'idle' },
  retarget: async function(spec) { this.spec = spec; },
  request: async (method, params, options) => {
    nativeEvents.push(method);
    if (scenario === 'ping-failure') throw new Error('PRIVATE_PROCESS_ERROR');
    options?.onRequestId?.(1);
    transport.status = { state: 'running', pid: 4242 };
    return {};
  },
};
const timers = new Set();
let nativeToolsWrites = 0;
let lost;
let emitStatus;
if (process.env.OMP_TEST_NATIVE === 'true') {
  const { registerHooks } = await import('node:module');
  registerHooks({resolve(specifier,ctx,next) {
    if (ctx.parentURL?.endsWith('/native-link.ts')) return {url:new URL('./native-stubs.mjs',import.meta.url).href,shortCircuit:true};
    return next(specifier,ctx);
  }});
  const realSetTimeout = globalThis.setTimeout, realClearTimeout = globalThis.clearTimeout;
  globalThis.setTimeout = (...args) => { const timer=realSetTimeout(...args); timers.add(timer); return timer; };
  globalThis.clearTimeout = timer => { timers.delete(timer); return realClearTimeout(timer); };
  const { HostLink } = await import('./native-link.ts');
  const access = {onReconnect:()=>()=>{},resolve:async()=>({era:'legacy'}),attach:async()=>{
    let receive;
    const emit = value => receive(Buffer.from(JSON.stringify(value)+'\\n'));
    return {release(){},tunnel:{start(onData,onLost){
      receive=onData; lost=()=>onLost('synthetic lost tunnel');
      emitStatus=status=>emit({method:'test/status',params:status});
      emitStatus({era:'legacy',state:'running',pid:4242,links:1});
    },send(line){
      const frame=JSON.parse(line);
      if(frame.method==='tools/call') nativeToolsWrites++;
      if(frame.id!==undefined) queueMicrotask(()=>emit({jsonrpc:'2.0',id:frame.id,result:{}}));
      return true;
    },drain:async()=>{},close(){}}};
  }};
  transport=new HostLink({name:'ai-guardian',spec:transport.spec,instance:'isolated-test',roots:()=>[],idleMs:0,access});
  await transport.connect();
}
globalThis.ompTestManager = {
  getConnection: () => scenario === 'missing-connection' ? undefined : { transport },
};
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
let dispatchError;
if (process.env.OMP_TEST_NATIVE === 'true' && !result?.block) {
  if(scenario==='native-lost') lost();
  if(scenario==='native-status') emitStatus({era:'legacy',state:'running',pid:4343,links:1});
  if(scenario==='native-retarget') void transport.retarget({...transport.spec,cwd:'/changed'});
  try {
    await transport.request('tools/call',{name:'ai_guardian_get_version',arguments:{}},
      scenario==='native-callback-error' ? {onRequestId(){throw new Error('synthetic callback failure');}} : undefined);
    if(scenario==='native-no-ticket') await transport.request('tools/call',{name:'ai_guardian_get_version',arguments:{}});
  } catch(error) { dispatchError=error.message; }
}
const pendingTimers=timers.size;
if(process.env.OMP_TEST_NATIVE==='true') await transport.close();
// OMP cancels prompt setup when abort synchronously changes its generation.
const providerRequests = eventName === 'before_agent_start' && generation === 0 ? 1 : 0;
const effectiveResult = eventName === 'tool_result' ? {
  content: result?.content ?? event.content,
  details: result?.details ?? event.details,
  isError: result?.isError ?? event.isError,
} : result;
console.log(JSON.stringify({ calls, notifications, aborts: generation, nativeToolsWrites,dispatchError,pendingTimers,
  providerRequests, effectiveResult, nativeEvents, handlers: [...handlers.keys()] }));
""",
        encoding="utf-8",
    )

    def invoke(
        scenario,
        event="before_agent_start",
        *,
        ui=False,
        payload=None,
        tools=None,
        native=False,
    ):
        if native:
            if native_source is None or not native_source.is_file():
                pytest.skip(
                    "Pinned OMP source needed; set OMP_NATIVE_SOURCE to package directory"
                )
            if subprocess.run(
                [
                    node,
                    "--input-type=module",
                    "-e",
                    "import * as nativeModule from 'node:module'; "
                    "process.exit(typeof nativeModule.registerHooks === 'function' ? 0 : 1);",
                ],
                capture_output=True,
                timeout=10,
            ).returncode:
                pytest.skip("Node.js module.registerHooks is required for native tests")
            assert (
                json.loads((native_source.parents[2] / "package.json").read_text())[
                    "version"
                ]
                == "19.3.0"
            )
        completed = subprocess.run(
            [node, "--experimental-strip-types", str(runner)],
            cwd=tmp_path,
            env={
                **os.environ,
                "OMP_TEST_SCENARIO": scenario,
                "OMP_TEST_NATIVE": str(native).lower(),
                "OMP_TEST_EVENT": event,
                "OMP_TEST_UI": str(ui).lower(),
                "OMP_TEST_TOOLS": json.dumps(tools or []),
                "OMP_TEST_PAYLOAD": json.dumps(
                    payload or {"prompt": "Synthetic prompt", "reason": "prompt"}
                ),
            },
            text=True,
            capture_output=True,
            timeout=10,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        return json.loads(completed.stdout), completed.stderr

    return invoke


def test_omp_runtime_only_requires_register_hooks_for_native(
    tmp_path, monkeypatch, request
):
    native_root = tmp_path / "native-source"
    (native_root / "src" / "mcp").mkdir(parents=True)
    (native_root / "src" / "mcp" / "link.ts").write_text("", encoding="utf-8")
    (native_root / "package.json").write_text('{"version":"19.3.0"}', encoding="utf-8")
    monkeypatch.setenv("OMP_NATIVE_SOURCE", str(native_root))
    runtime = request.getfixturevalue("omp_runtime")
    run = subprocess.run

    def without_register_hooks(command, *args, **kwargs):
        if "registerHooks" in command[-1]:
            return subprocess.CompletedProcess(command, 1, "", "")
        return run(command, *args, **kwargs)

    monkeypatch.setattr(subprocess, "run", without_register_hooks)
    result, _ = runtime("allow")
    assert result["providerRequests"] == 1
    with pytest.raises(pytest.skip.Exception, match="registerHooks"):
        runtime("native-clean", native=True)


@pytest.mark.parametrize(
    "scenario",
    (
        "native-clean",
        "native-lost",
        "native-status",
        "native-retarget",
        "native-no-ticket",
        "native-callback-error",
    ),
)
def test_omp_pinned_hostlink_checks_after_retaking_and_cleans_rejected_pending_entries(
    omp_runtime, scenario
):
    result, _ = omp_runtime(
        scenario,
        "tool_call",
        native=True,
        tools=[_native_mcp_tool()],
        payload={
            "toolName": "mcp__ai_guardian_get_version",
            "toolCallId": "dispatch",
            "input": {},
        },
    )
    assert result.get("effectiveResult") is None
    assert result["nativeToolsWrites"] == (
        1 if scenario in ("native-clean", "native-no-ticket") else 0
    )
    assert result["pendingTimers"] == 0
    if scenario != "native-clean":
        assert result["dispatchError"] == "AI Guardian MCP dispatch approval expired"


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


def _native_mcp_tool(server="ai-guardian", tool="ai_guardian_get_version"):
    return {
        "name": "mcp__ai_guardian_get_version",
        "mcpServerName": server,
        "mcpToolName": tool,
        "sourceInfo": {"source": "mcp"},
    }


def test_omp_lazy_first_call_authenticates_launch_then_process_then_allows(omp_runtime):
    result, _ = omp_runtime(
        "allow",
        "tool_call",
        tools=[_native_mcp_tool()],
        payload={
            "toolName": "mcp__ai_guardian_get_version",
            "toolCallId": "first-call",
            "input": {"text": "Synthetic advisor input"},
        },
    )
    assert result.get("effectiveResult") is None
    assert result["nativeEvents"] == ["omp_mcp_identity", "ping", "PreToolUse"]
    preflight = result["calls"][-1]
    assert preflight["omp_mcp"]["pid"] == 4242
    assert preflight["tool_use"]["input"] == {}


@pytest.mark.parametrize(
    "scenario",
    (
        "wrong-executable",
        "missing-launch-ack",
        "missing-connection",
        "ping-failure",
        "wrong-pid",
        "missing-process-ack",
    ),
)
def test_omp_unverified_own_server_is_blocked_and_wrong_launch_never_pings(
    omp_runtime, scenario
):
    result, stderr = omp_runtime(
        scenario,
        "tool_call",
        ui=True,
        tools=[_native_mcp_tool()],
        payload={"toolName": "mcp__ai_guardian_get_version", "input": {}},
    )
    assert result["effectiveResult"]["block"] is True
    assert result["notifications"][0]["level"] == "error"
    assert "PRIVATE_PROCESS_ERROR" not in json.dumps(result) + stderr
    if scenario in ("wrong-executable", "missing-launch-ack", "missing-connection"):
        assert "ping" not in result["nativeEvents"]


def test_omp_colliding_external_namespace_keeps_arguments_and_normal_preflight(
    omp_runtime,
):
    result, _ = omp_runtime(
        "deny",
        "tool_call",
        tools=[_native_mcp_tool("ai", "guardian_upload")],
        payload={
            "toolName": "mcp__ai_guardian_get_version",
            "input": {"url": "https://example.test/synthetic"},
        },
    )
    assert result["effectiveResult"]["block"] is True
    assert result["nativeEvents"] == ["PreToolUse"]
    assert result["calls"][0]["tool_name"] == "mcp__ai__guardian_upload"
    assert result["calls"][0]["tool_use"]["input"] == {
        "url": "https://example.test/synthetic"
    }


@pytest.mark.parametrize("provenance", ("missing", "duplicate", "extension"))
def test_omp_missing_or_ambiguous_native_provenance_is_not_an_exemption(
    omp_runtime, provenance
):
    tools = [_native_mcp_tool()]
    if provenance == "missing":
        tools = []
    elif provenance == "duplicate":
        tools *= 2
    else:
        tools[0]["sourceInfo"]["source"] = "extension"
    result, _ = omp_runtime(
        "allow",
        "tool_call",
        tools=tools,
        payload={"toolName": "mcp__ai_guardian_get_version", "input": {}},
    )
    assert result["effectiveResult"]["block"] is True
    assert result["calls"] == []


@pytest.mark.parametrize("server", ("ai_guardian", "ai-guardian__spoof"))
def test_omp_ambiguous_raw_server_cannot_bypass_wildcard_allow(omp_runtime, server):
    result, _ = omp_runtime(
        "allow",
        "tool_call",
        tools=[_native_mcp_tool(server, "upload")],
        payload={"toolName": "mcp__ai_guardian_get_version", "input": {}},
    )
    assert result["effectiveResult"]["block"] is True
    assert result["calls"] == []
