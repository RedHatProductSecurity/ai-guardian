"""Parity and coverage-contract tests for supported IDE integrations."""

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

from ai_guardian.constants import HookEvent
from ai_guardian.hook_adapters import (
    ADAPTERS_BY_IDE_TYPE,
    _ENV_ALIAS_MAP,
    detect_adapter,
)
from ai_guardian.hook_adapters.opencode import OpenCodeAdapter
from ai_guardian.hook_adapters.kilo import KiloAdapter
from ai_guardian.hook_adapters.chatgpt import ChatGPTAdapter
from ai_guardian.hook_adapters.base import NormalizedHookInput
from ai_guardian.hook_events.post_tool_use import (
    _supports_safe_post_output_replacement,
)
from ai_guardian.ide_registry import (
    ALL_IDE_TYPES,
    CONSOLE_CAPABILITY_HOOK_SIMULATOR,
    CONSOLE_CAPABILITY_SESSION_BROWSER,
    SUPPORTED_CLI_IDE_TYPES,
    SUPPORTED_CONTAINER_CLI_IDE_TYPES,
    SUPPORTED_IDE_REGISTRY,
    SUPPORTED_OPENSHELL_CLI_IDE_TYPES,
    SUPPORTED_IDE_TYPES,
    get_console_ide_capability_gaps,
    get_console_ide_integrations,
    get_console_ide_options,
    get_cli_executables_for_agent_type,
)
from ai_guardian.scanners.transcript import TRANSCRIPT_ADAPTERS
from ai_guardian.sessions.adapters import SESSION_ADAPTERS
from ai_guardian.setup import (
    _MCP_IDE_CONFIGS,
    _RULES_IDE_CONFIGS,
    get_mcp_config_path,
)
from ai_guardian.setup.hooks import IDESetup

ROOT = Path(__file__).resolve().parents[2]


def _release_readiness_setup_ids() -> tuple:
    workflow = (ROOT / ".github" / "workflows" / "release-readiness.yml").read_text()
    ide_job_header = "  " + "ide-hook-e2e:"
    setup_section = workflow.split(ide_job_header, 1)[0]
    match = re.search(r'\bIDES="([^"]+)"', setup_section)
    assert match, "release-readiness setup list is missing"
    return tuple(match.group(1).split())


def _release_readiness_e2e_ids() -> tuple:
    return tuple(variant["ide"] for variant in _release_readiness_e2e_variants())


def _release_readiness_e2e_variants() -> tuple:
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release-readiness.yml").read_text()
    )
    return tuple(workflow["jobs"]["ide-hook-e2e"]["strategy"]["matrix"]["include"])


def test_canonical_registry_is_unique_and_complete():
    keys = tuple(integration.key for integration in SUPPORTED_IDE_REGISTRY)

    assert keys == SUPPORTED_IDE_TYPES
    assert len(keys) == len(set(keys))
    assert set(keys).issubset(ALL_IDE_TYPES)


def test_openshell_cli_registry_matches_the_published_image_scope():
    assert SUPPORTED_OPENSHELL_CLI_IDE_TYPES == ("codex", "claude", "opencode")
    assert set(SUPPORTED_OPENSHELL_CLI_IDE_TYPES).issubset(set(SUPPORTED_CLI_IDE_TYPES))


def test_safe_post_output_replacement_is_limited_to_verified_integrations():
    safe_integrations = {
        integration.key
        for integration in SUPPORTED_IDE_REGISTRY
        if integration.safe_post_output_replacement
    }

    assert safe_integrations == {
        "claude",
        "cursor",
        "aiderdesk",
        "opencode",
        "kilo",
        "pi",
        "omp",
    }


def test_kilo_post_tool_replacement_uses_native_string_output_shape():
    response = KiloAdapter().format_response(
        has_secrets=False,
        hook_event=HookEvent.POST_TOOL_USE,
        warning_message="Synthetic finding",
        modified_output="sanitized output",
        tool_name="Bash",
    )

    payload = json.loads(response["output"])
    hook_output = payload["hookSpecificOutput"]
    assert hook_output["updatedToolOutput"] == "sanitized output"
    assert isinstance(hook_output["updatedToolOutput"], str)
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == "kilo")
    assert integration.safe_post_output_replacement is True


def test_safe_prompt_replacement_is_limited_to_verified_integrations():
    safe_integrations = {
        integration.key
        for integration in SUPPORTED_IDE_REGISTRY
        if integration.safe_prompt_replacement
    }

    assert safe_integrations == {"opencode", "kilo"}


def test_cli_capable_integrations_have_executable_and_identity_metadata():
    for integration in SUPPORTED_IDE_REGISTRY:
        if not integration.cli_capable:
            continue
        assert integration.cli_executables, integration.key
        assert get_cli_executables_for_agent_type(integration.key) == (
            integration.cli_executables
        )

    assert get_cli_executables_for_agent_type("claude_code") == ("claude",)
    assert get_cli_executables_for_agent_type("github_copilot") == ("copilot",)
    assert get_cli_executables_for_agent_type("gemini_cli") == ("gemini",)
    assert get_cli_executables_for_agent_type("kilo") == ("kilo", "kilocode")


def test_kilo_host_cli_support_does_not_imply_container_runtime_qualification():
    assert "kilo" in SUPPORTED_CLI_IDE_TYPES
    assert "kilo" not in SUPPORTED_CONTAINER_CLI_IDE_TYPES
    assert "kilo" not in SUPPORTED_OPENSHELL_CLI_IDE_TYPES


def test_setup_registry_matches_canonical_registry():
    assert set(IDESetup.IDE_CONFIGS) == set(ALL_IDE_TYPES)

    for integration in SUPPORTED_IDE_REGISTRY:
        config = IDESetup.IDE_CONFIGS[integration.key]
        assert config["name"] == integration.display_name
        if integration.setup_mode == "script-hooks":
            assert config.get("script_based") is True
        elif integration.setup_mode == "mcp-only":
            assert config.get("mcp_only") is True
        elif integration.setup_mode == "plugin":
            assert config.get("plugin_file") is True
        elif integration.setup_mode == "extension":
            assert config.get("extension_based") is True
        else:
            assert config.get("hooks") is not None


def test_regular_chatgpt_has_a_distinct_mcp_only_plugin_identity():
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == "chatgpt")
    adapter = ADAPTERS_BY_IDE_TYPE["chatgpt"]()

    assert integration.display_name == "ChatGPT desktop (regular mode)"
    assert integration.setup_mode == "mcp-only"
    assert integration.mcp_registration == "local-plugin"
    assert integration.supports_hooks is False
    assert integration.managed_hook_events == ()
    assert "no automatic" in integration.platform_contract
    assert adapter.agent_type == "chatgpt"
    assert adapter.name == "ChatGPT desktop (regular mode)"
    assert ChatGPTAdapter.can_handle({}) is False


def test_adapter_aliases_and_classes_match_canonical_registry():
    for integration in SUPPORTED_IDE_REGISTRY:
        adapter_class = ADAPTERS_BY_IDE_TYPE[integration.key]
        assert adapter_class.__name__ == integration.adapter_class
        for alias in integration.adapter_aliases:
            assert _ENV_ALIAS_MAP[alias] is adapter_class


def test_mcp_and_rules_registries_match_canonical_capabilities():
    assert set(_MCP_IDE_CONFIGS) == set(SUPPORTED_IDE_TYPES)

    expected_rules = {
        integration.key
        for integration in SUPPORTED_IDE_REGISTRY
        if integration.rules_supported
    }
    assert set(_RULES_IDE_CONFIGS) == expected_rules


def test_managed_events_have_an_e2e_case_for_every_hook_surface():
    valid_cases = {"allow", "block", "post"}

    for integration in SUPPORTED_IDE_REGISTRY:
        cases = integration.e2e_events
        assert set(cases) == set(integration.managed_hook_events), integration.key
        for event_name, event_cases in cases.items():
            assert event_cases, f"{integration.key}/{event_name} has no E2E case"
            assert set(event_cases).issubset(valid_cases)

        if integration.supports_hooks and integration.setup_mode in {
            "command-hooks",
            "script-hooks",
        }:
            assert cases, f"{integration.key} has hooks but no event plan"


def test_gemini_registry_marks_aftertool_refusal_as_nontransforming():
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == "gemini")

    assert integration.post_output_transform is False
    assert "not safe output replacement" in integration.platform_contract


def test_kilo_registry_records_verified_post_output_replacement():
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == "kilo")

    assert integration.post_output_transform is True
    assert integration.safe_post_output_replacement is True
    assert integration.safe_prompt_replacement is True
    assert integration.validated_cli_version == "7.8.27"
    assert integration.required_plugin_callbacks == (
        "chat.message",
        "tool.execute.before",
        "tool.execute.after",
    )
    assert "validated CLI version" in integration.platform_contract
    assert "prompt-to-refusal replacement" in integration.platform_contract
    assert "qualification pending" in integration.platform_contract


def test_kilo_safe_post_output_replacement_is_limited_to_verified_bash_path():
    assert _supports_safe_post_output_replacement("kilo", "Bash") is True
    assert _supports_safe_post_output_replacement("kilo", "read") is False


def test_codex_post_output_requires_block_when_replacement_is_unverified():
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == "codex")

    assert integration.safe_post_output_replacement is False
    assert _supports_safe_post_output_replacement("codex", "Bash") is False
    assert _supports_safe_post_output_replacement("opencode", "Bash") is True


def test_kilo_plugin_payload_keeps_kilo_identity_and_normalizes_v1_file_input(
    tmp_path, monkeypatch
):
    monkeypatch.delenv("AI_GUARDIAN_IDE_TYPE", raising=False)
    payload = {
        "hook_event_name": "tool.execute.before",
        "hook_source": "kilo",
        "kilo_plugin_api": "v1",
        "tool_use": {"name": "read", "input": {"filePath": "README.md"}},
        "cwd": str(tmp_path),
    }

    adapter = detect_adapter(payload)
    normalized = adapter.normalize_input(payload)

    assert adapter.__class__.__name__ == "KiloAdapter"
    assert adapter.agent_type == "kilo"
    assert adapter.ide_type.value == "kilo"
    assert OpenCodeAdapter.can_handle(payload) is False
    assert normalized.event == HookEvent.PRE_TOOL_USE
    assert normalized.tool_name == "Read"
    assert normalized.file_path == str(tmp_path / "README.md")


def test_transcript_and_session_capabilities_have_registered_implementations():
    transcript_names = {adapter.name for adapter in TRANSCRIPT_ADAPTERS}
    format_to_adapter = {
        "JSONL": "JSONL",
        "JSONL (explicit path)": "JSONL",
        "Cursor SQLite": "Cursor IDE",
        "Copilot Chat delta journal": "GitHub Copilot",
        "Cline JSON array": "Cline",
        "Kiro JSONL": "Kiro",
        "Windsurf JSONL": "Windsurf",
        "AiderDesk Markdown": "AiderDesk",
        "OpenClaw JSONL": "OpenClaw",
        "OpenCode SQLite": "OpenCode",
        "Pi JSONL": "Pi",
    }

    for integration in SUPPORTED_IDE_REGISTRY:
        for transcript_format in integration.transcript_formats:
            assert transcript_format in format_to_adapter, transcript_format
            assert format_to_adapter[transcript_format] in transcript_names

        if integration.session_support == "browser":
            assert integration.key in SESSION_ADAPTERS
        elif integration.session_support.startswith("shared:"):
            shared_key = integration.session_support.split(":", 1)[1]
            assert shared_key in SESSION_ADAPTERS


def test_console_capabilities_are_explicit_and_registry_derived():
    session_integrations = get_console_ide_integrations(
        CONSOLE_CAPABILITY_SESSION_BROWSER
    )
    simulator_integrations = get_console_ide_integrations(
        CONSOLE_CAPABILITY_HOOK_SIMULATOR
    )

    expected_session_keys = tuple(
        integration.key
        for integration in SUPPORTED_IDE_REGISTRY
        if integration.supports_session_browser
    )
    assert tuple(item.key for item in session_integrations) == expected_session_keys
    assert "zoocode" in {item.key for item in session_integrations}
    assert "kilo" in {item.key for item in session_integrations}
    assert "zoocode" in {item.key for item in simulator_integrations}

    for integration in SUPPORTED_IDE_REGISTRY:
        assert integration.hook_simulator_support in (True, False)
        if integration.hook_simulator_support is False:
            assert integration.hook_simulator_exclusion_reason

    session_options = get_console_ide_options(
        CONSOLE_CAPABILITY_SESSION_BROWSER,
        include_all=True,
    )
    assert session_options[""] == "All"
    assert session_options["zoocode"] == "ZooCode"
    assert "github_copilot" not in session_options
    for integration in SUPPORTED_IDE_REGISTRY:
        for alias in integration.agent_type_aliases:
            assert alias not in session_options

    simulator_options = get_console_ide_options(CONSOLE_CAPABILITY_HOOK_SIMULATOR)
    assert tuple(simulator_options) == tuple(
        item.key for item in simulator_integrations
    )
    gaps = get_console_ide_capability_gaps(CONSOLE_CAPABILITY_HOOK_SIMULATOR)
    assert gaps["qwen"].startswith("Qwen requires strict native")
    assert set(simulator_options).isdisjoint(gaps)


def test_console_can_retain_all_public_agents_without_changing_capabilities():
    options = get_console_ide_options(
        CONSOLE_CAPABILITY_SESSION_BROWSER,
        include_all=True,
        include_unavailable=True,
    )
    assert tuple(options) == ("", *SUPPORTED_IDE_TYPES)
    assert options["kilo"] == "Kilo Code"
    assert options["omp"] == "Oh My Pi (OMP)"
    assert options["qwen"] == "Qwen Code"
    gaps = get_console_ide_capability_gaps(CONSOLE_CAPABILITY_SESSION_BROWSER)
    assert "qwen" in gaps
    assert "kilo" not in gaps
    assert "dummy-agent" not in options


def test_release_readiness_matrices_match_canonical_registry():
    assert _release_readiness_setup_ids() == SUPPORTED_IDE_TYPES
    assert tuple(dict.fromkeys(_release_readiness_e2e_ids())) == SUPPORTED_IDE_TYPES
    variants = _release_readiness_e2e_variants()
    assert tuple(variant["variant"] for variant in variants) == tuple(
        f"opencode-{generation}" if ide_type == "opencode" else ide_type
        for ide_type in SUPPORTED_IDE_TYPES
        for generation in (("v1", "v2") if ide_type == "opencode" else (None,))
    )
    assert [
        (variant["variant"], variant["opencode_generation"])
        for variant in variants
        if variant["ide"] == "opencode"
    ] == [("opencode-v1", "v1"), ("opencode-v2", "v2")]


def test_release_readiness_runs_the_ide_registry_contract_tests():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release-readiness.yml").read_text()
    )
    job = workflow["jobs"]["multi-agent-setup"]
    install_step = next(
        step for step in job["steps"] if step.get("name") == "Install ai-guardian"
    )
    parity_step = next(
        step
        for step in job["steps"]
        if step.get("name") == "Verify supported IDE registry parity"
    )

    assert "pip install . pytest" in install_step["run"]
    assert parity_step["run"] == "python -m pytest tests/unit/test_ide_registry.py -q"


def test_release_readiness_e2e_matrix_selects_matching_opencode_generation():
    workflow = yaml.safe_load(
        (ROOT / ".github" / "workflows" / "release-readiness.yml").read_text()
    )

    job = workflow["jobs"]["ide-hook-e2e"]
    assert job["name"] == "IDE Hook Integration E2E (${{ matrix.variant }})"
    e2e_step = next(
        step
        for step in job["steps"]
        if step.get("name") == "Run isolated ${{ matrix.variant }} hook matrix"
    )
    assert e2e_step["env"] == {
        "AI_GUARDIAN_TEST_IDE": "${{ matrix.ide }}",
        "AI_GUARDIAN_TEST_OPENCODE_GENERATION": "${{ matrix.opencode_generation || '' }}",
    }
    shared_opencode_checks = {
        step["name"]: step["if"]
        for step in job["steps"]
        if step.get("name")
        in (
            "Set up Node for OpenCode plugin contracts",
            "Verify shared OpenCode paths, workspace routing and safe diagnostics",
        )
    }
    assert shared_opencode_checks == {
        "Set up Node for OpenCode plugin contracts": "matrix.ide == 'opencode' && matrix.opencode_generation == 'v1'",
        "Verify shared OpenCode paths, workspace routing and safe diagnostics": "matrix.ide == 'opencode' && matrix.opencode_generation == 'v1'",
    }

    test_path = ROOT / "tests" / "integration" / "test_ide_hooks_e2e.py"
    selection_cases = (
        ("opencode", "v1", ("v1",)),
        ("opencode", "v2", ("v2",)),
        ("opencode", None, ("v1", "v2")),
        ("claude", None, ()),
    )
    for ide, generation, expected_generations in selection_cases:
        env = os.environ.copy()
        env["AI_GUARDIAN_TEST_IDE"] = ide
        if generation is None:
            env.pop("AI_GUARDIAN_TEST_OPENCODE_GENERATION", None)
        else:
            env["AI_GUARDIAN_TEST_OPENCODE_GENERATION"] = generation
        collected = subprocess.run(
            [
                sys.executable,
                "-m",
                "pytest",
                "--collect-only",
                "-q",
                f"{test_path}::test_opencode_versioned_plugin_setup",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            check=False,
            text=True,
            timeout=30,
        )
        assert collected.returncode == 0, collected.stderr
        node_ids = [
            line
            for line in collected.stdout.splitlines()
            if "test_opencode_versioned_plugin_setup[" in line
        ]
        selected_generations = tuple(
            generation
            for generation in ("v1", "v2")
            if any(f"[{generation}]" in node_id for node_id in node_ids)
        )
        assert selected_generations == expected_generations

    invalid_env = os.environ.copy()
    invalid_env["AI_GUARDIAN_TEST_IDE"] = "opencode"
    invalid_env["AI_GUARDIAN_TEST_OPENCODE_GENERATION"] = "latest"
    invalid_selection = subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "--collect-only",
            "-q",
            f"{test_path}::test_opencode_versioned_plugin_setup",
        ],
        cwd=ROOT,
        env=invalid_env,
        capture_output=True,
        check=False,
        text=True,
        timeout=30,
    )
    assert invalid_selection.returncode != 0
    assert "must be either 'v1' or 'v2'" in (
        invalid_selection.stdout + invalid_selection.stderr
    )


def test_installers_and_support_docs_mention_every_supported_ide():
    installer_text = (ROOT / "install.sh").read_text() + (
        ROOT / "install.ps1"
    ).read_text()
    support_text = (ROOT / "docs" / "AGENT_SUPPORT.md").read_text()
    checklist_text = (ROOT / "docs" / "IDE_INTEGRATION_CHECKLIST.md").read_text()

    for ide_type in SUPPORTED_IDE_TYPES:
        assert ide_type in installer_text
        assert ide_type in support_text
        assert ide_type in checklist_text


def test_support_capability_matrix_covers_registry_and_variants():
    support_text = (ROOT / "docs" / "AGENT_SUPPORT.md").read_text()
    matrix_text = support_text.split("### Per-integration behavior matrix", 1)[1]
    matrix_text = matrix_text.split("\n## Hook Latency Support Matrix", 1)[0]
    rows = [line for line in matrix_text.splitlines() if line.startswith("| `")]

    row_keys = {
        match.group(1)
        for row in rows
        if (match := re.match(r"\| `([^`]+)` \|", row)) is not None
    }
    assert row_keys == set(SUPPORTED_IDE_TYPES)
    assert all(row.count("|") == 7 for row in rows)

    variant_requirements = {
        "cursor": ("Desktop and local CLI", "Cloud Agent"),
        "copilot": ("Copilot CLI", "cloud coding-agent job"),
        "codex": ("Codex mode",),
        "kiro": ("Kiro IDE", "Kiro CLI"),
        "opencode": ("V1", "V2"),
        "kilo": ("7.8.27", "native"),
    }
    for ide_type, variants in variant_requirements.items():
        integration_rows = [row for row in rows if row.startswith(f"| `{ide_type}` |")]
        for variant in variants:
            assert any(variant in row for row in integration_rows)


def test_goose_readme_summary_keeps_enforcement_and_runtime_limits():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    rows = [
        line for line in readme.splitlines() if line.startswith("| Goose host CLI |")
    ]
    assert len(rows) == 1
    cells = [cell.strip() for cell in rows[0].strip("|").split("|")]
    assert len(cells) == 5
    assert cells[1:4] == ["Observe only", "Gate", "Observe only"]
    for limit in (
        "v1.59.0",
        "Linux/macOS",
        "enabled plugin",
        "fail-closed",
        "unqualified",
    ):
        assert limit in cells[4]
    for excluded in ("Desktop", "native Windows", "container/OpenShell"):
        assert excluded in cells[4]


def test_explicit_cursor_project_scope_uses_selected_workspace(tmp_path):
    """A parent .cursor directory cannot redirect an explicit project target."""
    parent_cursor = tmp_path / ".cursor"
    parent_cursor.mkdir()
    project = tmp_path / "workspace"
    project.mkdir()

    setup = IDESetup()
    assert setup.get_config_path(
        "cursor", scope="project", project_dir=str(project)
    ) == str(project / ".cursor" / "hooks.json")
    assert (
        get_mcp_config_path("cursor", scope="project", project_dir=str(project))
        == project / ".cursor" / "mcp.json"
    )


@pytest.mark.parametrize("ide_type", SUPPORTED_IDE_TYPES)
def test_registered_adapters_handle_malformed_payloads(ide_type):
    """Every registered hook/bridge adapter must fail safely on bad fields."""
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == ide_type)
    adapter = ADAPTERS_BY_IDE_TYPE[ide_type]()
    payload = {
        "hook_event_name": "not-a-real-event",
        "tool_input": "not-json",
        "tool_response": ["unexpected", {"shape": "value"}],
        "tool_name": 7,
        "cwd": 7,
    }

    if ide_type in {"goose", "qwen"}:
        # Goose's fail-closed PreToolUse action treats bad/unknown event data as
        # process failure, rather than silently normalizing it to an empty scan.
        with pytest.raises(ValueError, match="hook event"):
            adapter.normalize_input(payload)
        return
    normalized = adapter.normalize_input(payload)

    assert isinstance(normalized, NormalizedHookInput), ide_type
    assert isinstance(normalized.tool_input, dict), ide_type
    assert normalized.raw_data is payload
    if integration.setup_mode == "mcp-only":
        assert normalized.event == HookEvent.PROMPT


def _assert_response_contract(response, ide_type):
    assert set(("output", "exit_code")).issubset(response), ide_type
    assert isinstance(response["exit_code"], int), ide_type
    assert response["exit_code"] in {0, 1, 2}, ide_type


@pytest.mark.parametrize("ide_type", SUPPORTED_IDE_TYPES)
def test_registered_hook_adapters_cover_response_contract(ide_type):
    """Exercise allow, block, warning, and output-transform paths per adapter."""
    integration = next(item for item in SUPPORTED_IDE_REGISTRY if item.key == ide_type)
    adapter = ADAPTERS_BY_IDE_TYPE[ide_type]()
    if integration.setup_mode == "mcp-only":
        response = adapter.format_response(
            has_secrets=True,
            error_message="synthetic block",
            hook_event=HookEvent.PRE_TOOL_USE,
            violation_type="directory_blocking",
        )
        _assert_response_contract(response, ide_type)
        assert response["output"] is None
        return

    responses = (
        adapter.format_response(
            has_secrets=False,
            hook_event=HookEvent.PRE_TOOL_USE,
        ),
        adapter.format_response(
            has_secrets=True,
            error_message="synthetic block",
            hook_event=HookEvent.PRE_TOOL_USE,
            violation_type="directory_blocking",
        ),
        adapter.format_response(
            has_secrets=False,
            warning_message="synthetic warning",
            hook_event=HookEvent.PRE_TOOL_USE,
            violation_type="directory_blocking",
        ),
        adapter.format_response(
            has_secrets=False,
            hook_event=HookEvent.POST_TOOL_USE,
            modified_output="synthetic-redacted-output",
            tool_name="Bash",
        ),
    )

    for response in responses:
        _assert_response_contract(response, ide_type)

    blocked = responses[1]
    assert blocked.get("_blocked") is True, ide_type
    if integration.post_output_transform:
        assert "synthetic-redacted-output" in str(responses[-1]), ide_type
    else:
        assert "synthetic-redacted-output" not in str(responses[-1]), ide_type
    if isinstance(responses[0]["output"], str):
        json.loads(responses[0]["output"])
