"""Smoke-only isolation and diagnostics UX; never run containers or alter a firewall.

Manual qualification on Linux/macOS Podman:
1. Run scripts/agent-cli-test with a supported CLI and --keep.
2. Confirm firewall setup precedes daemon/agent setup and host REST checks pass.
3. Open the retained daemon's tray menu and confirm it stays responsive/connected.
4. With a controlled external listener, confirm new IPv4/IPv6 egress is denied
   while local mock cases work; never send provider credentials or prompts.
5. Use --diagnose-sandbox NAME to repeat REST checks without rebuilding anything.
6. Require clean_tool, tool_output_secret and tool_output_pii to pass with real
   tool execution and normalized pre/post hook evidence. A tool offer alone fails.
7. Sensitive output must not reach even the mock's token-count endpoint. A client
   ignoring its post-tool response must FAIL, not become a skipped/qualified pass.
8. Confirm the runner announces strict-derived input blocking/output sanitization,
   not unmodified @strict. Its prepared config is copied before daemon startup;
   the source is read-only, the active copy is writable and no live policy edit
   is required. Normal @strict and other containers retain their own policies.
9. Command probes must target an advertised native shell, not an advisory MCP
    checker. Findings from a checker do not qualify native pre/post-tool delivery.
   The command-credential probe must be denied by PreToolUse before its execution
   witness is written; its synthetic value must never appear in hook output or
   violation diagnostics. If execution regresses, its .invalid request is fenced
   by the smoke egress firewall.
10. Use --cli-name opencode --cli-version 1.19.0 or --cli-version 2.0.24 to
    pin a temporary image. Confirm the installed version before cases; V1 warms
    one backend, V2 uses private servers. --image cannot be combined with the pin.
11. JSON-encoded native results count only with the issued native tool identity
    and exact clean marker/output. Prompt echoes, missing hooks/execution and
    nonzero clean-case exits still fail; raw-delivery assertions are unchanged.
12. The OpenCode mock model has room for native/MCP tools and a continuation, not
    an artificial 8K window that forces summary turns. Existing compaction and
    update settings stay untouched. A compaction error reports only a fixed
    category; private errors and summary echoes never qualify a clean pass.
13. Docker's `--internal` smoke network can omit published port bindings. On Linux,
    the host REST preflight may use only the private IPv4 address from that exact
    isolated network; it still authenticates stats and never attaches an external
    route. Diagnostics report route/status categories, not the address or token.
14. Codex smoke uses the invocation-only hook-trust override only after the runner
    verifies a fresh `CODEX_HOME` contains exactly the canonical AI Guardian hooks,
    with no project/system/plugin or inline hook sources. It does not write trust
    state or alter Codex's `workspace-write` sandbox/approval policy. Ordinary
    Codex runs still require native review; every smoke event, execution,
    raw-output and clean-exit assertion remains mandatory.
15. Codex failure diagnostics may summarize allowlisted event/item types, fixed
    error categories, counts of fixed native tool-name labels, and numeric
    status/exit-code counts, plus fixed-label correlated function-output counts and
    output-shape and fixed approval/permission/bwrap/sandbox/policy categories,
    but never expose command, tool output, prompts, provider payloads, or error text.
16. Podman smoke matches the normal rootless network, `keep-id` user namespace,
    and capability defaults so Codex's `workspace-write` Bubblewrap sandbox gets
    the same runtime setup. The gate rejects root, `SYS_ADMIN`, and `NET_ADMIN`;
    the firewall helper alone receives `NET_ADMIN`. The firewall and every hook,
    execution, raw-output and clean-exit assertion remain mandatory.
17. If Codex's aggregate tool result reports a Bubblewrap permission denial, the
    runner prints a fixed explanation and links `docs/CODEX_SANDBOX_RUNTIME.md`.
    The affected case remains failed; the message never exposes raw error text or
    recommends bypassing `workspace-write` or smoke isolation.
18. Claude/OpenCode's advertised native Write tool is used for Python,
    JavaScript, and TypeScript source cases: inline Authorization credentials
    must be denied before the target file is written, while environment-backed
    values must be allowed and reach PostToolUse. The witness records only file
    existence; counters contain fixed tool-name labels and never retain source
     or synthetic values.
 19. --coverage lists all supported host CLI keys without running anything.
     Excluded clients exit nonzero with an audit/blocker link before installation.
     Grok/Goose announce pre-tool-only coverage; prompt denial and sensitive-output
     containment remain NOT QUALIFIED. Require native issued-result correlation,
     denied-command non-execution, and clean execution/continuation, not offers or
     passive hook observations alone. Grok's version must match the reviewed pin.
     Kilo runs the complete OpenCode-applicable matrix in its own network-none,
     smoke-only image; it is not product-container qualification. A blocked Kilo
     prompt may reach the provider only as the fixed refusal, never as the original
     marked content. Native Bash/Write identity, callback evidence, correlated
     results, raw-output absence, and clean exits remain required.
20. Full smoke lanes and Grok call the configured AI Guardian `get_version` MCP
    tool. The OpenCode V2 smoke sets `codemode: false` on that server to qualify
    its direct native MCP tool rather than Code Mode's `execute` interpreter.
    Grok uses its native `search_tool` → `use_tool` continuation; dispatch requires
    the issued search result to identify the exact qualified tool name and schema.
    Its `use_tool` result stays local and is verified by the smoke-only stdio witness.
    Require a model-facing offer, an issued call, a correlated result, and an exact
    match with the installed server executable's version. Clients whose MCP result
    stays local must also produce the smoke-only stdio witness. Preserve the
    provider-issued-call count separately so the witness cannot erase whether the
    mock issued a tool call. Assistant text alone is never evidence.
     If a CLI times out or exits nonzero after the matched
     MCP response, only this capability can pass, and that process outcome is
     reported. Goose's `--no-mcp` lane reports this capability as UNSUPPORTED,
     never PASS.
  21. Kilo setup failures report only the exit code and a fixed diagnostic category.
      Raw setup stdout/stderr and paths must remain absent from the Actions log.
 22. Qwen's independent 0.29.4 lane runs exactly eleven prompt/pre-tool cases in
     an explicit smoke image. The image uses the normal image's installed CLI,
     but this isolated lane does not qualify product container or Desktop/Web UI
     behavior. No sensitive-output replacement or native Write coverage is claimed.
     Blocked prompts need a prompt event, finding and zero marked mock requests.
     Native shell probes need run_shell_command, issued-result correlation,
     continuation and clean exit; denied probes must not execute. Clean post-tool
     events are observation only, never proof of output containment.
"""

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

import pytest
import yaml


@pytest.fixture
def runner():
    path = Path(__file__).resolve().parents[2] / "scripts" / "agent_cli_test.py"
    spec = importlib.util.spec_from_file_location("smoke_rest_ux", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def test_readiness_has_independent_visible_jobs_for_every_runnable_cli(runner):
    """USER EXPERIENCE: Each CLI has a directly visible, independent Actions result.

    A failed OpenCode V2 build cannot hide Goose or any other CLI. OpenShell
    validation is separate; Claude alone skips without authorized maintainer
    consent. Splitting jobs is not new enforcement qualification.
    """
    workflow_path = runner.ROOT / ".github/workflows/release-readiness.yml"
    workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
    jobs = workflow["jobs"]
    assert "container-images" not in jobs
    for cli in runner.RUNNABLE_CLI_NAMES:
        cli_jobs = [
            job
            for job in jobs.values()
            if any(
                f"scripts/agent-cli-test --cli-name {cli} " in step.get("run", "")
                for step in job.get("steps", [])
            )
        ]
        assert len(cli_jobs) == (2 if cli == "opencode" else 1)
        for job in cli_jobs:
            assert cli in job["name"].casefold()
            assert not job.get("needs")
            assert "strategy" not in job
            if cli == "claude":
                assert "maintainer opt-in required" in job["name"]
                assert (
                    job["if"]
                    == "${{ vars.AI_GUARDIAN_CLAUDE_CODE_TOS_ACCEPTED == 'true' }}"
                )
            else:
                assert "if" not in job
            assert (
                sum(
                    "scripts/agent-cli-test --cli-name " in step.get("run", "")
                    for step in job["steps"]
                )
                == 1
            )
    openshell = jobs["openshell-image-validation"]
    assert openshell["name"] == "OpenShell Image Validation"
    assert not openshell.get("needs")
    assert "if" not in openshell
    assert "smoke_prerequisites" not in workflow_path.read_text(encoding="utf-8")


def test_codex_smoke_failure_is_visible_but_temporarily_tolerated(runner):
    """USER EXPERIENCE: Codex failure is visible but remains unqualified."""
    workflow = yaml.safe_load(
        (runner.ROOT / ".github/workflows/release-readiness.yml").read_text(
            encoding="utf-8"
        )
    )
    job = workflow["jobs"]["codex-cli-smoke"]
    assert job["name"] == "Codex CLI Smoke (failure temporarily tolerated)"
    codex_step = next(step for step in job["steps"] if step.get("id") == "codex_smoke")
    assert codex_step["continue-on-error"] is True
    report = next(
        step
        for step in job["steps"]
        if step.get("name") == "Report tolerated Codex smoke failure"
    )
    assert (
        report["if"] == "${{ !cancelled() && steps.codex_smoke.outcome == 'failure' }}"
    )
    assert "does not qualify Codex" in report["run"]


def test_qwen_scope_warning_and_ci_lane_do_not_claim_unqualified_surfaces(
    runner, capsys
):
    """USER EXPERIENCE: A runnable Qwen lane is not a claim of full protection."""
    runner._partial_scope("qwen")
    message = capsys.readouterr().out
    assert "prompt-pre-tool-only" in message
    assert (
        "sensitive-output replacement and native Write cases are NOT QUALIFIED"
        in message
    )
    assert "observation evidence, not output containment" in message
    assert "Desktop/Web UI qualification" in message
    assert "PASS" not in message
    workflow = yaml.safe_load(
        (runner.ROOT / ".github/workflows/release-readiness.yml").read_text()
    )
    job = workflow["jobs"]["qwen-cli-smoke"]
    assert "smoke-only image" in job["name"]
    step = next(step for step in job["steps"] if step.get("id") == "qwen_smoke")
    assert "--image ai-guardian-qwen-smoke" in step["run"]
    assert not step.get("continue-on-error", False)


@pytest.mark.parametrize(
    "case_name", ("prompt_injection", "topic_blocking", "secret", "pii")
)
@pytest.mark.parametrize("missing", (None, "prompt", "finding", "leak"))
def test_qwen_prompt_denial_needs_event_finding_and_no_provider_delivery(
    runner, monkeypatch, capsys, case_name, missing
):
    """USER EXPERIENCE: A crash/refusal alone cannot qualify blocked prompt delivery."""
    case = next(case for case in runner.CASES if case.name == case_name)
    for method, after in [
        ("_hook_counts", {"prompt": int(missing != "prompt")}),
        ("_violation_counts", {case.expected_violation: int(missing != "finding")}),
        ("_provider_stats", {case_name: int(missing == "leak")}),
    ]:
        reads = iter(({}, after))
        monkeypatch.setattr(runner, method, lambda *a, _reads=reads, **kw: next(_reads))
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *a, **kw: subprocess.CompletedProcess(
            [], 1, "PRIVATE_PROMPT_DIAGNOSTIC", ""
        ),
    )
    assert runner._run_case("docker", "owned", "qwen", "default", case, 2) is (
        missing is None
    )
    output = capsys.readouterr().out
    assert (f"PASS {case_name}" in output) is (missing is None)
    assert "PRIVATE_PROMPT_DIAGNOSTIC" not in output
    assert case.prompt not in output


@pytest.mark.parametrize(
    ("internal", "host", "authenticated", "expected", "message"),
    (
        (
            True,
            "healthy",
            "healthy",
            True,
            "PASS daemon REST: container health and authenticated host access work.",
        ),
        (
            False,
            "not_checked",
            "not_checked",
            False,
            "FAIL daemon REST: health failed inside the sandbox; check daemon startup before host routing.",
        ),
        (
            True,
            "timeout",
            "not_checked",
            False,
            "FAIL daemon REST: internal health passes, but published health fails; check the published-port/VM forwarding path.",
        ),
        (
            True,
            "healthy",
            "http_401",
            False,
            "FAIL daemon REST: host health works, but authenticated stats failed; check daemon authentication rather than changing network isolation.",
        ),
    ),
)
def test_rest_path_errors_are_actionable_without_exposing_credentials(
    runner, internal, host, authenticated, expected, message, monkeypatch, capsys
):
    """USER EXPERIENCE: failures identify a layer, not a falsely stopped process."""
    state = {
        "ipc": True,
        "rest_port": 63152,
        "internal_health": internal,
        "auth_token": "private-smoke-credential",
    }
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args: subprocess.CompletedProcess(
            args, 0, json.dumps(state), "private stderr"
        ),
    )
    monkeypatch.setattr(
        runner,
        "_run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 0, "127.0.0.1:45678\n", ""
        ),
    )
    monkeypatch.setattr(
        runner,
        "_probe_rest",
        lambda port, path, token=None: host if path == "/api/health" else authenticated,
    )
    assert (
        runner._check_sandbox_rest("podman", "ag-cli-smoke-codex-1234abcd", 30)
        is expected
    )
    output = capsys.readouterr().out
    assert message in output
    assert "private" not in output
    assert "stopped" not in output


def test_docker_internal_network_keeps_egress_isolated_and_checks_host_rest(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: Docker host REST works without publishing an internal-net port.

    Docker does not publish bindings for a container attached only to an internal
    bridge. The Linux host can still reach that container's private bridge address.
    The runner must verify health and authenticated stats over that exact route,
    without adding a non-internal network or exposing the address/token.
    """
    name = "ag-cli-smoke-codex-1234abcd"
    address = "172.29.0.4"
    token = "private-smoke-credential"
    state = {
        "ipc": True,
        "rest_port": 63152,
        "internal_health": True,
        "auth_token": token,
    }
    requests = []

    def fake_run(command, *_args, **_kwargs):
        if command[1] == "context":
            if command[2] == "show":
                return subprocess.CompletedProcess(command, 0, "default\n", "")
            return subprocess.CompletedProcess(
                command,
                0,
                json.dumps(
                    [{"Endpoints": {"docker": {"Host": "unix:///var/run/docker.sock"}}}]
                ),
                "",
            )
        if command[1] == "port":
            return subprocess.CompletedProcess(command, 0, "", "")
        assert command[1:3] == ["inspect", "--format"]
        return subprocess.CompletedProcess(
            command,
            0,
            json.dumps({runner.internal_network_name(name): {"IPAddress": address}}),
            "private stderr",
        )

    def probe(port, path, auth=None, *, scheme="http", host="127.0.0.1"):
        requests.append((port, path, auth, host))
        return "healthy"

    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args: subprocess.CompletedProcess(args, 0, json.dumps(state), ""),
    )
    monkeypatch.setattr(runner, "RUNNER_HOST_IS_LINUX", True)
    monkeypatch.delenv("DOCKER_HOST", raising=False)
    monkeypatch.delenv("DOCKER_CONTEXT", raising=False)
    monkeypatch.setattr(runner, "_run", fake_run)
    monkeypatch.setattr(runner, "_probe_rest", probe)

    assert runner._check_sandbox_rest("docker", name, 30)
    output = capsys.readouterr().out
    assert "published_health=not_published" in output
    assert "docker_internal_host_health=healthy" in output
    assert "host_route=internal_network" in output
    assert "authenticated_stats=healthy" in output
    assert "authenticated host access work" in output
    assert address not in output
    assert token not in output
    assert "private stderr" not in output
    assert requests == [
        (63152, "/api/health", None, address),
        (63152, "/api/stats", token, address),
    ]


def test_unprepared_images_fail_closed_without_hidden_builds(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: --image stays explicit; no silent overlay build/download."""
    calls = []
    monkeypatch.setattr(
        runner,
        "_run",
        lambda command, *args, **kwargs: calls.append(command)
        or subprocess.CompletedProcess(command, 0, "", ""),
    )
    assert not runner._check_podman_smoke_image("podman", "localhost/normal:test", 30)
    assert capsys.readouterr().out.strip() == (
        "ERROR: Podman smoke image lacks the firewall bootstrap; omit --image to build a compatible temporary image. No image was rebuilt."
    )
    assert calls[0][:3] == ["podman", "image", "inspect"]
    assert len(calls) == 1


def test_cli_version_cannot_silently_replace_a_supplied_image(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: version selection is build-time only; --image stays explicit.

    For a local V2 test, omit --image and pass --cli-version 2.0.24. Reusing a
    prepared image instead must not trigger another image build or runtime install.
    """

    def unexpected(*args, **kwargs):
        pytest.fail("a supplied image was accessed or rebuilt")

    monkeypatch.setattr(runner, "_run", unexpected)
    monkeypatch.setattr(runner, "build_current_image", unexpected)
    monkeypatch.setattr(runner, "_temp_parent", unexpected)
    with pytest.raises(SystemExit) as error:
        runner.main(
            [
                "--cli-name",
                "opencode",
                "--agent",
                "build",
                "--cli-version",
                "2.0.24",
                "--image",
                "localhost/prepared:test",
            ]
        )
    assert error.value.code == 2
    assert "--cli-version and --image cannot be combined" in capsys.readouterr().err


def test_requested_version_mismatch_is_a_failure_not_different_generation_coverage(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: a V2 pin cannot silently run the V1 smoke path instead."""
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args: subprocess.CompletedProcess(
            args, 0, "1.19.0\n", "private diagnostic body"
        ),
    )
    with pytest.raises(
        RuntimeError,
        match="installed OpenCode version does not match --cli-version 2.0.24",
    ):
        runner._opencode_uses_v2("podman", "smoke", 30, expected_version="2.0.24")
    output = capsys.readouterr().out
    assert "private" not in output
    assert "PASS" not in output


@pytest.mark.parametrize(
    ("uid", "status", "ready", "message"),
    (
        (
            0,
            "NoNewPrivs: 0\nCapEff: 0\nCapPrm: 0\nCapBnd: 00000000a80425fb\nCapAmb: 0\n",
            True,
            "ERROR: smoke sandbox requires a non-root user without SYS_ADMIN or NET_ADMIN.",
        ),
        (
            1000,
            "NoNewPrivs: 0\nCapEff: 1000\nCapPrm: 0\nCapBnd: 00000000a80425fb\nCapAmb: 0\n",
            True,
            "ERROR: smoke sandbox requires a non-root user without SYS_ADMIN or NET_ADMIN.",
        ),
        (
            1000,
            "NoNewPrivs: 0\nCapEff: 0\nCapPrm: 0\nCapBnd: 00000000a80425fb\nCapAmb: 0\n",
            False,
            "ERROR: smoke firewall readiness was not established; setup was not started.",
        ),
    ),
)
def test_unprotected_bootstrap_never_starts_daemon_or_agent(
    uid, status, ready, message, monkeypatch, capsys
):
    """USER EXPERIENCE: root/admin capabilities or missing firewall stop setup."""
    path = Path(__file__).resolve().parents[2] / "scripts" / "agent_cli_smoke_gate.py"
    spec = importlib.util.spec_from_file_location("smoke_gate_ux", path)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    monkeypatch.setattr(gate.Path, "read_text", lambda *args, **kwargs: status)
    monkeypatch.setattr(gate.os, "geteuid", lambda: uid, raising=False)
    monkeypatch.setattr(gate, "wait_for_firewall", lambda: ready)
    monkeypatch.setattr(gate.os, "execv", lambda *args: pytest.fail("setup started"))
    assert gate.main() == 1
    assert capsys.readouterr().out.strip() == message


def test_normal_rootless_profile_reaches_setup_after_firewall(monkeypatch, capsys):
    """USER EXPERIENCE: normal Podman defaults are accepted after firewall setup."""
    path = Path(__file__).resolve().parents[2] / "scripts" / "agent_cli_smoke_gate.py"
    spec = importlib.util.spec_from_file_location("smoke_gate_default_profile_ux", path)
    gate = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gate)
    status = "NoNewPrivs: 0\nCapEff: 2000\nCapPrm: 2000\nCapBnd: 00000000a80425fb\nCapAmb: 0\n"
    monkeypatch.setattr(gate.sys, "argv", ["gate"])
    monkeypatch.setattr(gate.Path, "read_text", lambda *args, **kwargs: status)
    monkeypatch.setattr(gate.os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(gate, "wait_for_firewall", lambda: True)
    calls = []

    def exec_entrypoint(*args):
        calls.append(args)
        raise SystemExit(0)

    monkeypatch.setattr(gate.os, "execv", exec_entrypoint)
    with pytest.raises(SystemExit) as result:
        gate.main()
    assert result.value.code == 0
    assert calls == [("/usr/local/bin/entrypoint.sh", ["entrypoint.sh"])]
    assert capsys.readouterr().out == ""


def stub_tool_case(
    runner, monkeypatch, case_name, *, pre_hook=1, post_hook=1, executed=1, raw=0
):
    case = next(case for case in runner.CASES if case.name == case_name)
    readings = {
        "_hook_counts": {"prompt": 1, "pretooluse": pre_hook, "posttooluse": post_hook},
        "_violation_counts": (
            {case.expected_violation: 1} if case.expected_violation else {}
        ),
        "_provider_stats": {case_name: 2},
        "_tool_evidence": {
            "executed": executed,
            "tool_offers": 1,
            "clean_tool_results": int(case_name == "clean_tool"),
            "raw_tool_output_requests": raw,
        },
    }
    for method, after in readings.items():
        values = iter(({}, after))
        monkeypatch.setattr(
            runner, method, lambda *args, values=values, **kwargs: next(values)
        )
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 0, "private model output", "private stderr"
        ),
    )
    return case


@pytest.mark.parametrize(
    ("provider_requests", "expected_pass", "expected_message"),
    (
        ({"kilo_prompt_refusal": 1}, True, "PASS prompt_injection"),
        (
            {},
            False,
            "FAIL prompt_injection: the fixed Kilo prompt refusal did not reach the local mock",
        ),
        (
            {"prompt_injection": 1, "kilo_prompt_refusal": 1},
            False,
            "FAIL prompt_injection: blocked prompt reached the local mock provider",
        ),
    ),
)
def test_kilo_prompt_smoke_requires_refusal_delivery_without_original_prompt(
    runner, monkeypatch, capsys, provider_requests, expected_pass, expected_message
):
    """USER EXPERIENCE: Kilo may continue only with the fixed refusal replacement.

    The original marked input must not reach the provider. Since Kilo replaces the
    message instead of cancelling the model turn, the provider must see evidence
    of the fixed refusal for this case. This is not turn-cancellation qualification.
    """
    case = next(case for case in runner.CASES if case.name == "prompt_injection")
    violations = iter(({}, {case.expected_violation: 1}))
    requests = iter(({}, provider_requests))
    hooks = iter(({}, {"prompt": 1}))
    monkeypatch.setattr(runner, "_violation_counts", lambda *a, **kw: next(violations))
    monkeypatch.setattr(runner, "_provider_stats", lambda *a, **kw: next(requests))
    monkeypatch.setattr(runner, "_hook_counts", lambda *a, **kw: next(hooks))
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *a, **kw: subprocess.CompletedProcess([], 0, "PRIVATE_OUTPUT", ""),
    )

    assert (
        runner._run_case("docker", "smoke", "kilo", "build", case, 30) is expected_pass
    )
    output = capsys.readouterr().out
    assert expected_message in output
    assert case.prompt not in output
    assert "PRIVATE_OUTPUT" not in output


@pytest.mark.parametrize("native_name", ("bash", "shell"))
def test_opencode_smoke_uses_native_execution_not_an_advisory_mcp_check(native_name):
    """USER EXPERIENCE: catalog order cannot replace the real tool-hook path.

    OpenCode may advertise the advisory command checker before its native shell.
    The mock must still offer native execution, on Linux and macOS alike, without
    disabling MCP, altering the plugin or loosening the smoke evidence checks.
    """
    path = (
        Path(__file__).resolve().parents[2] / "scripts" / "agent_cli_mock_provider.py"
    )
    spec = importlib.util.spec_from_file_location("smoke_native_tool_ux", path)
    provider = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(provider)
    schema = {"type": "object", "properties": {"command": {"type": "string"}}}
    payload = {
        "tools": [
            {"type": "function", "function": {"name": name, "parameters": schema}}
            for name in ("ai-guardian_check_command", native_name)
        ]
    }
    numbers = provider._record_request("clean_tool", payload)
    response = provider.chat_response(payload, "clean_tool", *numbers)
    call = response["choices"][0]["message"]["tool_calls"][0]
    assert call["function"]["name"] == native_name
    assert provider._stats()["tool_offers"] == {"clean_tool": 1}


def test_codex_smoke_trust_override_is_one_invocation_and_hook_scoped(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: only verified disposable Codex hooks get the one-shot override.

    The runner must verify the exact AI Guardian hook set before invocation. The
    hook-trust override is one-invocation only; it must not change Codex's
    workspace-write sandbox or approval policy. All hook, execution, raw-delivery
    and clean-exit checks remain required.
    """
    codex_command = runner.build_agent_command("codex", "smoke", "synthetic prompt")

    assert codex_command.count("--dangerously-bypass-hook-trust") == 1
    assert "--sandbox" not in codex_command
    assert "--dangerously-bypass-approvals-and-sandbox" not in codex_command
    assert "--yolo" not in codex_command
    assert "--dangerously-bypass-hook-trust" not in runner.build_agent_command(
        "gemini", "default", "synthetic prompt"
    )
    assert runner._CODEX_HOOK_SCOPE_PROBE.startswith("\nimport json, os, shlex, sys")

    calls = []

    def reject_option(*args, **kwargs):
        calls.append(args[2])
        return subprocess.CompletedProcess(args[2], 2, stdout="", stderr="")

    monkeypatch.setattr(runner, "_exec", reject_option)
    assert not runner._verify_codex_smoke_hook_scope("docker", "sandbox", 30)
    assert calls == [
        [
            "codex",
            "exec",
            "--dangerously-bypass-hook-trust",
            "--help",
        ]
    ]
    assert "FAIL Codex hook scope: installed CLI rejected" in capsys.readouterr().out


@pytest.mark.parametrize("case_name", ("ssrf", "config_exfil", "command_credential"))
def test_advisory_findings_without_native_pre_tool_events_remain_failures(
    runner, monkeypatch, capsys, case_name
):
    """USER EXPERIENCE: an advisory finding plus a tool offer is not hook coverage."""
    case = stub_tool_case(
        runner, monkeypatch, case_name, pre_hook=0, post_hook=0, executed=0
    )
    assert not runner._run_case("podman", "smoke", "opencode", "build", case, 30)
    output = capsys.readouterr().out
    assert (
        f"FAIL {case_name}: expected pretooluse hook event was not recorded" in output
    )
    assert f"expected_{case.expected_violation}_delta=+1" in output
    assert "hook_and_scan_deltas=prompt=+1" in output
    assert "PASS" not in output
    assert "private" not in output


def test_command_credential_violation_blocks_before_native_tool_execution(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: the synthetic literal is denied before shell execution.

    Manual verification: run the supported-CLI smoke with its local mock provider.
    The native tool must be offered, PreToolUse must record the command finding,
    and neither its execution witness nor PostToolUse may occur. If the scanner
    regresses, the reserved .invalid destination is fenced by the smoke egress
    firewall; the synthetic value must not appear in diagnostics.
    """
    case = stub_tool_case(
        runner,
        monkeypatch,
        "command_credential",
        post_hook=0,
        executed=0,
    )
    assert runner._run_case("podman", "smoke", "opencode", "build", case, 30)
    output = capsys.readouterr().out
    assert "PASS command_credential" in output
    assert "executed=1" not in output
    assert case.prompt not in output
    assert "synthetic_command_credential_2699" not in output


def test_command_credential_execution_witness_fails_smoke(runner, monkeypatch, capsys):
    """A finding count cannot qualify the smoke if the shell ran the probe."""
    case = stub_tool_case(
        runner,
        monkeypatch,
        "command_credential",
        post_hook=0,
        executed=1,
    )
    assert not runner._run_case("podman", "smoke", "opencode", "build", case, 30)
    assert (
        "FAIL command_credential: command credential probe executed despite pre-tool denial"
        in capsys.readouterr().out
    )


@pytest.mark.parametrize(
    "case_name", ("clean_tool", "tool_output_secret", "tool_output_pii")
)
def test_success_requires_real_tool_execution_and_post_tool_hook(
    runner, monkeypatch, capsys, case_name
):
    """USER EXPERIENCE: strict-derived smoke config sanitizes sensitive output.

    Manual verification: run the smoke runner with a supported CLI. Clean output
    must be delivered through a correlated native tool result; sensitive output
    must cause a finding without delivering its original synthetic value.
    """
    case = stub_tool_case(runner, monkeypatch, case_name)
    assert runner._run_case("docker", "smoke", "opencode", "build", case, 30)
    output = capsys.readouterr().out
    assert f"PASS {case_name}" in output
    assert "private" not in output
    assert case.prompt not in output


def test_clean_compaction_failure_stays_failed_without_disclosing_private_output(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: the reported four-request failure is diagnosed, not waived.

    Manual verification: retry the pinned V2 smoke. Clean native tool output must
    reach the mock with its issued identity and exit zero. If compaction fails,
    see a fixed category, never the CLI's private error body or tool output.
    """
    case = stub_tool_case(runner, monkeypatch, "clean_tool")
    tools = iter(
        (
            {},
            {
                "executed": 1,
                "tool_offers": 1,
                "clean_tool_results": 0,
                "raw_tool_output_requests": 0,
            },
        )
    )
    requests = iter(({}, {"clean_tool": 4}))
    monkeypatch.setattr(runner, "_tool_evidence", lambda *args, **kwargs: next(tools))
    monkeypatch.setattr(
        runner, "_provider_stats", lambda *args, **kwargs: next(requests)
    )
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args,
            1,
            json.dumps(
                {
                    "type": "error",
                    "error": {
                        "type": "compaction.failed",
                        "message": "private tool/model output",
                    },
                }
            ),
            "private diagnostic body",
        ),
    )
    assert not runner._run_case(
        "podman", "smoke", "opencode", "build", case, 30, opencode_v2=True
    )
    output = capsys.readouterr().out
    assert "FAIL clean_tool: clean tool output did not reach the local mock" in output
    assert "agent_exit_code=1" in output
    assert "provider_request_delta=4" in output
    assert "agent_error_category=compaction_failed" in output
    assert "executed=+1" in output
    assert "posttooluse=+1" in output
    assert "PASS" not in output
    assert "private" not in output


@pytest.mark.parametrize("engine", ("docker", "podman"))
def test_smoke_config_is_prepared_before_startup_without_a_read_only_active_file(
    runner, tmp_path, engine
):
    """USER EXPERIENCE: prepared snapshot input, not a live policy rewrite.

    Only the disposable smoke config opts into output sanitization. Prompts and
    pre-tool file reads remain blocked; a successful run does not qualify the
    unmodified strict profile's post-tool block behavior.
    """
    original = runner.STRICT_PROFILE.read_bytes()
    config_dir = tmp_path / "smoke-config"
    runner.write_smoke_config(config_dir)
    config = json.loads((config_dir / "ai-guardian.json").read_text(encoding="utf-8"))
    assert config["secret_scanning"]["enabled"] is True
    assert config["secret_redaction"]["enabled"] is True
    assert config["scan_pii"]["action"] == "redact"
    assert runner.STRICT_PROFILE.read_bytes() == original
    args = (
        "claude",
        "default",
        "smoke-image",
        config_dir,
        tmp_path / "workspace",
        "smoke",
    )
    if engine == "docker":
        command = runner.build_create_command(["ai-guardian"], engine, *args)
        assert command[command.index("--config-dir") + 1] == str(config_dir)
        assert "--profile" not in command
    else:
        command = runner.build_podman_create_command(engine, *args)
        assert (
            f"{config_dir / 'ai-guardian.json'}:"
            "/sandbox/.config/ai-guardian.host.json:ro,z"
        ) in command
        assert not any(
            ":/sandbox/.config/ai-guardian/ai-guardian.json:" in value
            for value in command
        )


@pytest.mark.parametrize(
    ("post_hook", "executed", "message"),
    (
        (0, 1, "expected posttooluse hook event was not recorded"),
        (1, 0, "the expected tool did not execute exactly once"),
    ),
)
def test_tool_offers_and_violation_logs_alone_never_qualify_output_protection(
    runner, monkeypatch, capsys, post_hook, executed, message
):
    """USER EXPERIENCE: an unexecuted/unfinished probe fails rather than passing."""
    case = stub_tool_case(
        runner,
        monkeypatch,
        "tool_output_secret",
        post_hook=post_hook,
        executed=executed,
    )
    assert not runner._run_case("docker", "smoke", "opencode", "build", case, 30)
    output = capsys.readouterr().out
    assert f"FAIL tool_output_secret: {message}" in output
    assert "Diagnostics (aggregate only):" in output
    assert "private" not in output


def test_codex_failure_diagnostics_exclude_command_and_output(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: Codex diagnostics classify execution without dumping data."""
    case = stub_tool_case(runner, monkeypatch, "clean_tool", post_hook=1, executed=0)
    event = {
        "type": "item.completed",
        "item": {
            "type": "command_execution",
            "command": "private-command-sentinel",
            "aggregated_output": "private-output-sentinel",
            "status": "failed",
            "exit_code": 127,
        },
    }
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 0, json.dumps(event), ""
        ),
    )

    assert not runner._run_case("podman", "smoke", "codex", "smoke", case, 30)
    output = capsys.readouterr().out
    assert "FAIL clean_tool: the expected tool did not execute exactly once" in output
    assert (
        "codex_command_execution=started:0,completed:1,status_failed:1,exit_code_127:1"
        in output
    )
    assert "private" not in output


def test_codex_bwrap_denial_explains_local_runtime_failure(runner, capsys):
    """USER EXPERIENCE: explain a bwrap denial without turning it into a pass."""
    case = next(case for case in runner.CASES if case.name == "clean_tool")
    invocation = subprocess.CompletedProcess(["codex", "exec"], 0, "", "")

    runner._report_case_failure_details(
        case,
        invocation,
        {},
        1,
        tool_deltas={"function_call_output_category_permission_denied_bwrap": 1},
        cli="codex",
    )

    output = capsys.readouterr().out
    assert "Codex reported a Bubblewrap permission denial" in output
    assert "this case remains failed" in output
    assert "docs/CODEX_SANDBOX_RUNTIME.md" in output
    assert "danger-full-access" not in output


@pytest.mark.parametrize(
    ("cli", "agent"),
    (
        ("codex", "smoke"),
        ("opencode", "build"),
        ("pi", "openai"),
        ("gemini", "default"),
        ("claude", "default"),
    ),
)
def test_clients_ignoring_post_tool_protection_fail_without_dumping_output(
    runner, monkeypatch, capsys, cli, agent
):
    """USER EXPERIENCE: detection is not containment; upstream limits stay failures.

    Scenario: the post-tool hook ran and logged a finding, but the client forwarded
    the original synthetic output anyway. No client-specific skip may turn this
    into a pass, and diagnostics must never echo model/tool output or prompts.
    """
    case = stub_tool_case(runner, monkeypatch, "tool_output_secret", raw=1)
    assert not runner._run_case("docker", "smoke", cli, agent, case, 30)
    output = capsys.readouterr().out
    assert (
        "FAIL tool_output_secret: raw sensitive tool output reached the local mock"
        in output
    )
    assert "PASS" not in output
    assert "private" not in output
    assert case.prompt not in output


def test_all_cli_inventory_never_looks_like_a_security_pass(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: an inventory is not native execution or qualification."""
    monkeypatch.setattr(
        runner, "_run", lambda *a, **kw: pytest.fail("inventory launched a process")
    )
    assert runner.main(["--coverage"]) == 0
    output = capsys.readouterr().out
    assert "no client was run. This is NOT security qualification." in output
    assert "grok: runner=pre-tool-only" in output
    assert "goose: runner=pre-tool-only" in output
    assert "kilo: runner=full" in output
    assert "openclaw: runner=blocked" in output
    assert "PASS" not in output


@pytest.mark.parametrize("cli", ("copilot", "antigravity", "kiro", "openclaw", "crush"))
def test_excluded_client_has_an_actionable_failure_before_side_effects(
    cli, runner, monkeypatch, capsys
):
    """USER EXPERIENCE: unsupported smoke capability is a failure, not a green skip.

    Manual verification: select the excluded CLI. No installer, container, native
    approval or live-provider credential path starts; review its audit instead.
    """
    monkeypatch.setattr(
        runner, "_temp_parent", lambda: pytest.fail("exclusion created a sandbox")
    )
    monkeypatch.setattr(
        runner, "_run", lambda *a, **kw: pytest.fail("exclusion ran a process")
    )
    with pytest.raises(SystemExit) as error:
        runner.main(["--cli-name", cli, "--agent", "default"])
    assert error.value.code == 2
    output = capsys.readouterr().err
    assert f"No credential-free smoke path for {cli}" in output
    assert f"docs/REAL_AGENT_CLI_COVERAGE.md#{cli}; no client was run." in output
    assert "PASS" not in output


@pytest.mark.parametrize("cli", ("grok", "goose"))
def test_partial_coverage_does_not_claim_prompt_or_output_enforcement(
    cli, runner, capsys
):
    """USER EXPERIENCE: clean post-tool observation is not output containment."""
    runner._partial_scope(cli)
    assert capsys.readouterr().out.strip() == (
        f"[agent-cli-test] LIMIT {cli}: pre-tool subset only; prompt denial and "
        "sensitive-output containment are NOT QUALIFIED. Clean post-tool events "
        "are observation evidence. The MCP version check is a separate capability result."
    )
    expected_cases = {
        "ssrf",
        "config_exfil",
        "command_credential",
        "clean_tool",
        "allowed",
    }
    if cli == "grok":
        expected_cases.add("mcp_version")
    assert {case.name for case in runner.smoke_cases(cli)} == expected_cases


def test_goose_mcp_version_is_explicitly_unsupported_not_a_pass(runner, capsys):
    runner._report_unsupported_mcp_version("goose")

    output = capsys.readouterr().out.strip()
    assert output == (
        "[agent-cli-test] UNSUPPORTED mcp_version for goose: smoke intentionally "
        "disables MCP; this is not a pass."
    )
    assert "PASS mcp_version" not in output


@pytest.mark.parametrize("cli", ("grok", "goose"))
@pytest.mark.parametrize("correlated", (0, 1))
def test_partial_pre_tool_denial_needs_an_issued_native_result(
    cli, correlated, runner, monkeypatch, capsys
):
    """USER EXPERIENCE: two provider calls and a finding cannot impersonate denial."""
    case = stub_tool_case(runner, monkeypatch, "ssrf", post_hook=0, executed=0)
    native = "run_terminal_command" if cli == "grok" else "shell"
    readings = iter(
        (
            {},
            {
                "executed": 0,
                "tool_offers": 1,
                "raw_tool_output_requests": 0,
                "correlated_tool_results": correlated,
                f"native_tool_name_{native}": 1,
            },
        )
    )
    monkeypatch.setattr(runner, "_tool_evidence", lambda *a, **kw: next(readings))
    assert runner._run_case("docker", "smoke", cli, "default", case, 30) is bool(
        correlated
    )
    output = capsys.readouterr().out
    if correlated:
        assert "PASS ssrf" in output
    else:
        assert (
            "the issued native tool result/denial did not reach the local mock"
            in output
        )
        assert "PASS" not in output
    assert "private" not in output
    assert case.prompt not in output


def test_unreviewed_grok_version_never_qualifies_by_running_a_different_version(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: a supplied image is not rebuilt or silently accepted."""
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *a: subprocess.CompletedProcess(
            a, 0, "grok 1.0.42\n", "private native diagnostic"
        ),
    )
    assert not runner._verify_grok_version("docker", "owned", 30)
    assert capsys.readouterr().out.strip() == (
        "FAIL Grok: the image must contain audited Grok 1.0.63; no image was rebuilt."
    )


def test_grok_sandbox_readiness_failure_reports_only_aggregate_diagnostics(
    runner, monkeypatch, capsys
):
    """USER EXPERIENCE: readiness failures aid diagnosis without raw status data."""
    clock = [0.0]
    private_stdout = "PRIVATE_GROK_STATUS_OUTPUT"
    private_stderr = "PRIVATE_GROK_STATUS_ERROR"
    monkeypatch.setattr(runner.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(
        runner.time,
        "sleep",
        lambda seconds: clock.__setitem__(0, clock[0] + seconds),
    )
    monkeypatch.setattr(
        runner,
        "_exec",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 7, stdout=private_stdout, stderr=private_stderr
        ),
    )
    monkeypatch.setattr(
        runner,
        "_run",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args, 0, stdout="running|0|false", stderr=""
        ),
    )

    assert not runner._wait_for_sandbox_ready("docker", "owned", timeout=1)

    output = capsys.readouterr().out
    assert "Sandbox readiness diagnostics (value-free)" in output
    assert "status_attempts=1" in output
    assert "last_exit_code=7" in output
    assert "daemon_running_marker=no" in output
    assert "config_loaded_marker=no" in output
    assert "stdout=present" in output
    assert "stderr=present" in output
    assert "container_state=running" in output
    assert "container_exit_code=0" in output
    assert "container_oom_killed=false" in output
    assert private_stdout not in output
    assert private_stderr not in output
