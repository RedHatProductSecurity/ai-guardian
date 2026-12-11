"""Canonical metadata for supported AI coding-agent integrations.

The setup implementation contains the host-specific configuration schema, while
the hook adapter and transcript packages contain their own implementation
registries.  This module owns the cross-cutting support list and the evidence
plan used by tests and documentation.  The executable parity tests make sure
those implementation registries cannot silently drift from this list.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, Optional, Tuple

from ai_guardian.constants import MANAGED_HOOK_EVENTS_BY_IDE


@dataclass(frozen=True)
class IDEIntegration:
    """Support and validation metadata for one integration.

    ``adapter_aliases`` contains every value accepted by the explicit
    ``--ide``/``AI_GUARDIAN_IDE_TYPE`` path for the integration.  Shared
    implementations are represented by multiple entries (for example,
    Cline/ZooCode and Kiro/AiderDesk/OpenClaw) so each public integration key
    still has an auditable row.

    ``event_cases`` is the deterministic isolated-E2E plan.  Every managed
    event must appear exactly once and each value contains one or more of the
    E2E cases: ``allow``, ``block``, or ``post``.

    ``safe_post_output_replacement`` is stricter than the presence of a
    PostToolUse event or response field: it is true only when the host applies
    a sanitized replacement to a verified model-visible result path. The
    post-tool capability check may further restrict supported tools.

    ``safe_prompt_replacement`` is true only when the host lets the integration
    replace the submitted prompt before it reaches the model.
    """

    key: str
    display_name: str
    adapter_class: str
    adapter_aliases: Tuple[str, ...]
    setup_mode: str
    mcp_registration: str
    transcript_formats: Tuple[str, ...]
    session_support: str
    event_cases: Tuple[Tuple[str, Tuple[str, ...]], ...] = ()
    rules_supported: bool = False
    project_scope: bool = False
    post_output_transform: bool = True
    safe_post_output_replacement: bool = False
    safe_prompt_replacement: bool = False
    platform_contract: str = "all supported platforms"
    external: bool = True
    cli_capable: bool = False
    cli_executables: Tuple[str, ...] = ()
    agent_type_aliases: Tuple[str, ...] = ()
    validated_cli_version: Optional[str] = None
    required_plugin_callbacks: Tuple[str, ...] = ()
    runtime_verification_note: Optional[str] = None
    # ``None`` means the integration has not been classified for the generic
    # Web Console Hook Simulator.  Registry parity tests require every public
    # integration to set this explicitly so new entries cannot disappear from
    # the selector without a capability decision.
    hook_simulator_support: Optional[bool] = None
    hook_simulator_exclusion_reason: Optional[str] = None

    @property
    def managed_hook_events(self) -> Tuple[str, ...]:
        """Return the events AI Guardian installs for this integration."""
        return tuple(MANAGED_HOOK_EVENTS_BY_IDE.get(self.key, ()))

    @property
    def supports_hooks(self) -> bool:
        """Whether the integration has an installed hook surface."""
        return self.setup_mode in {
            "command-hooks",
            "script-hooks",
            "extension",
            "plugin",
        }

    @property
    def supports_mcp(self) -> bool:
        """Whether the integration has an MCP advisor registration path."""
        return self.mcp_registration != "none"

    @property
    def e2e_events(self) -> Dict[str, Tuple[str, ...]]:
        """Return the isolated-E2E event plan as a convenient mapping."""
        return dict(self.event_cases)

    @property
    def supports_session_browser(self) -> bool:
        """Whether the Console can browse sessions for this integration."""
        return self.session_support == "browser" or self.session_support.startswith(
            "shared:"
        )


# Keep this tuple ordered in the order presented to users by setup, the
# release-readiness workflow, and the support documentation.  ``dummy-agent``
# is deliberately kept out: it is an internal test harness, not an external
# IDE that users install.
SUPPORTED_IDE_REGISTRY: Tuple[IDEIntegration, ...] = (
    IDEIntegration(
        "claude",
        "Claude Code",
        "BaseAgentAdapter",
        ("claude",),
        "command-hooks",
        "local",
        ("JSONL",),
        "browser",
        (
            ("SessionStart", ("allow",)),
            ("UserPromptSubmit", ("allow",)),
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("post",)),
            ("SessionEnd", ("allow",)),
            ("PostCompact", ("allow",)),
        ),
        cli_capable=True,
        cli_executables=("claude",),
        agent_type_aliases=("claude_code",),
        safe_post_output_replacement=True,
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "cursor",
        "Cursor IDE",
        "CursorAdapter",
        ("cursor",),
        "command-hooks",
        "local",
        ("Cursor SQLite",),
        "browser",
        (
            ("beforeSubmitPrompt", ("allow",)),
            ("beforeReadFile", ("allow", "block")),
            # Cursor's shell hook is a decision point, but directory rules
            # apply to file-reading tools. Tool-policy blocking for this
            # shell event is covered by the adapter/pipeline contract tests;
            # the isolated matrix verifies its host-shaped allow payload.
            ("beforeShellExecution", ("allow",)),
            ("preToolUse", ("allow", "block")),
            ("afterShellExecution", ("post",)),
            ("postToolUse", ("post",)),
        ),
        project_scope=True,
        safe_post_output_replacement=True,
        platform_contract="user and explicit project/cloud setup; runtime E2E on Linux",
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "copilot",
        "GitHub Copilot",
        "CopilotAdapter",
        ("copilot", "github_copilot"),
        "command-hooks",
        "none",
        ("JSONL", "Copilot Chat delta journal"),
        "browser",
        (
            ("userPromptSubmitted", ("allow",)),
            ("preToolUse", ("allow", "block")),
        ),
        cli_capable=True,
        cli_executables=("copilot",),
        agent_type_aliases=("github_copilot",),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "grok",
        "Grok Build",
        "GrokAdapter",
        ("grok",),
        "command-hooks",
        "local",
        (),
        "none",
        (
            ("SessionStart", ("allow",)),
            ("UserPromptSubmit", ("allow",)),
            ("PreToolUse", ("allow", "block")),
            # Grok ignores passive-event stdout, so PostToolUse is observation
            # only and cannot provide AI Guardian's usual output replacement.
            ("PostToolUse", ("allow",)),
            ("SessionEnd", ("allow",)),
            ("PostCompact", ("allow",)),
        ),
        project_scope=True,
        post_output_transform=False,
        platform_contract="Grok Build command hooks; only PreToolUse can block",
        cli_capable=True,
        cli_executables=("grok",),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "codex",
        "OpenAI Codex (CLI + Desktop)",
        "CodexAdapter",
        ("codex",),
        "command-hooks",
        "local",
        ("JSONL",),
        "browser",
        (
            ("UserPromptSubmit", ("allow",)),
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("post",)),
            ("PostCompact", ("allow",)),
            ("SessionEnd", ("allow",)),
        ),
        platform_contract="Codex CLI and desktop Codex mode; not regular ChatGPT mode",
        cli_capable=True,
        cli_executables=("codex",),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "chatgpt",
        "ChatGPT desktop (regular mode)",
        "ChatGPTAdapter",
        ("chatgpt",),
        "mcp-only",
        "local-plugin",
        (),
        "none",
        platform_contract=(
            "ChatGPT desktop regular mode; user-installed desktop-only local "
            "marketplace plugin exposes advisory MCP tools; no automatic "
            "prompt, tool, result, or transcript enforcement"
        ),
        hook_simulator_support=False,
        hook_simulator_exclusion_reason="ChatGPT regular mode is MCP-only and has no hook event protocol.",
    ),
    IDEIntegration(
        "windsurf",
        "Windsurf",
        "WindsurfAdapter",
        ("windsurf",),
        "command-hooks",
        "none",
        ("Windsurf JSONL",),
        "browser",
        (
            ("pre_user_prompt", ("allow",)),
            ("pre_run_command", ("allow", "block")),
            ("post_run_command", ("post",)),
            ("pre_read_code", ("allow", "block")),
            ("post_read_code", ("post",)),
            ("pre_write_code", ("allow", "block")),
            ("post_write_code", ("post",)),
            ("pre_mcp_tool_use", ("allow", "block")),
            ("post_mcp_tool_use", ("post",)),
        ),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "gemini",
        "Google Gemini CLI",
        "GeminiCLIAdapter",
        ("gemini",),
        "command-hooks",
        "none",
        ("JSONL (explicit path)",),
        "browser",
        (
            ("SessionStart", ("allow",)),
            ("BeforeAgent", ("allow",)),
            ("BeforeTool", ("allow", "block")),
            ("AfterTool", ("post",)),
        ),
        post_output_transform=False,
        platform_contract="Gemini AfterTool supports denial, not safe output replacement",
        cli_capable=True,
        cli_executables=("gemini",),
        agent_type_aliases=("gemini_cli",),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "antigravity",
        "Antigravity CLI",
        "AntigravityAdapter",
        ("antigravity", "agy"),
        "command-hooks",
        "local",
        (),
        "none",
        (
            ("PreToolUse", ("allow", "block")),
            # Antigravity's PostToolUse payload has no tool output, so the
            # event is exercised as a clean observation rather than a
            # redaction case.
            ("PostToolUse", ("allow",)),
            ("PreInvocation", ("allow",)),
        ),
        post_output_transform=False,
        platform_contract="Antigravity CLI; PostToolUse has no output transform surface",
        cli_capable=True,
        cli_executables=("agy", "antigravity"),
        hook_simulator_support=False,
        hook_simulator_exclusion_reason="Antigravity uses an eventless protojson payload that the generic simulator cannot construct.",
    ),
    IDEIntegration(
        "qwen",
        "Qwen Code",
        "QwenCodeAdapter",
        ("qwen",),
        "command-hooks",
        "local",
        (),
        "none",
        (
            ("SessionStart", ("allow",)),
            ("UserPromptSubmit", ("allow", "block")),
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("allow", "block")),
            ("SessionEnd", ("allow",)),
        ),
        project_scope=True,
        post_output_transform=False,
        platform_contract=(
            "Qwen Code v0.29.4 native command hooks; prompt/pre-tool gates; "
            "no arbitrary prompt/result replacement; Desktop and Web Shell "
            "backend reuse requires separate UI qualification; built-in SSH "
            "and read-only agent-host modes excluded; normal container supported, "
            "OpenShell unsupported"
        ),
        cli_capable=True,
        cli_executables=("qwen",),
        validated_cli_version="0.29.4",
        runtime_verification_note=(
            "AI Guardian verifies backend settings, not hook activation in an "
            "existing Qwen process. Restart the execution backend after setup "
            "or bundle upgrades; Desktop/Web UI qualification is separate."
        ),
        hook_simulator_support=False,
        hook_simulator_exclusion_reason="Qwen requires strict native tool and post-result payload shapes that the generic simulator does not construct.",
    ),
    IDEIntegration(
        "cline",
        "Cline",
        "ClineAdapter",
        ("cline",),
        "script-hooks",
        "local",
        ("Cline JSON array",),
        "shared:cline",
        (
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("post",)),
            ("UserPromptSubmit", ("allow",)),
        ),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "zoocode",
        "ZooCode",
        "ClineAdapter",
        ("zoocode",),
        "script-hooks",
        "local",
        ("Cline JSON array",),
        "shared:cline",
        (
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("post",)),
            ("UserPromptSubmit", ("allow",)),
        ),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "kiro",
        "Kiro",
        "KiroAdapter",
        ("kiro",),
        "script-hooks",
        "local",
        ("Kiro JSONL",),
        "browser",
        (
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("post",)),
            ("PromptSubmit", ("allow",)),
        ),
        cli_capable=True,
        cli_executables=("kiro-cli", "kiro"),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "aiderdesk",
        "AiderDesk",
        "KiroAdapter",
        ("aiderdesk",),
        "extension",
        "local",
        ("AiderDesk Markdown",),
        "none",
        safe_post_output_replacement=True,
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "openclaw",
        "OpenClaw",
        "KiroAdapter",
        ("openclaw",),
        "extension",
        "local",
        ("OpenClaw JSONL",),
        "none",
        rules_supported=True,
        cli_capable=True,
        cli_executables=("openclaw",),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "opencode",
        "OpenCode",
        "OpenCodeAdapter",
        ("opencode",),
        "plugin",
        "local",
        ("OpenCode SQLite",),
        "browser",
        safe_post_output_replacement=True,
        cli_capable=True,
        cli_executables=("opencode",),
        safe_prompt_replacement=False,
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "kilo",
        "Kilo Code",
        "KiloAdapter",
        ("kilo",),
        "plugin",
        "local",
        (),
        "browser",
        project_scope=True,
        post_output_transform=True,
        # Native Kilo callback validation is version-scoped; keep its baseline
        # alongside the integration metadata so health output can detect drift.
        safe_post_output_replacement=True,
        platform_contract=(
            "Kilo CLI plugin discovery, chat.message, and tool-result "
            "mutation source reviewed; native synthetic prompt-to-refusal "
            "replacement and Bash post-tool redaction confirmed on the validated "
            "CLI version; pre-tool enforcement and broader result-delivery "
            "qualification pending"
        ),
        cli_capable=True,
        cli_executables=("kilo", "kilocode"),
        safe_prompt_replacement=False,
        validated_cli_version="7.8.27",
        required_plugin_callbacks=(
            "chat.message",
            "tool.execute.before",
            "tool.execute.after",
        ),
        runtime_verification_note=(
            "AI Guardian checks Kilo's auto-discovered plugin artifact and declared "
            "callbacks, but cannot observe Kilo loading the plugin. Unverified is "
            "an activation caveat, not a configuration fault."
        ),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "pi",
        "Pi",
        "PiAdapter",
        ("pi",),
        "extension",
        "local-extension",
        ("Pi JSONL",),
        "browser",
        (
            ("input", ("allow", "block")),
            ("tool_call", ("allow", "block")),
            ("tool_result", ("post",)),
            ("user_bash", ("allow", "block")),
            ("session_start", ("allow",)),
            ("session_shutdown", ("allow",)),
        ),
        project_scope=True,
        platform_contract="global and project-local managed Pi extensions register MCP through the native extension API; no separate MCP config file",
        cli_capable=True,
        cli_executables=("pi",),
        safe_post_output_replacement=True,
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "omp",
        "Oh My Pi (OMP)",
        "OMPAdapter",
        ("omp", "oh-my-pi"),
        "script-hooks",
        "local",
        (),
        "local",
        (
            ("input", ("allow", "block")),
            ("tool_call", ("allow", "block")),
            ("tool_result", ("post",)),
            ("user_bash", ("allow", "block")),
            ("session_start", ("allow",)),
            ("session_shutdown", ("allow",)),
        ),
        project_scope=True,
        safe_post_output_replacement=True,
        safe_prompt_replacement=False,
        platform_contract=(
            "OMP trusted TypeScript hooks; tool_call is fail-closed and tool_result "
            "can transform model-visible output. MCP uses .omp/mcp.json or "
            "~/.omp/agent/mcp.json; Docker/OpenShell unsupported"
        ),
        cli_capable=True,
        cli_executables=("omp",),
        required_plugin_callbacks=("input", "tool_call", "tool_result", "user_bash"),
        runtime_verification_note=(
            "AI Guardian verifies the generated hook artifact and executable identity; "
            "OMP loading is confirmed only by the host /extensions view."
        ),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "augment",
        "Augment Code",
        "AugmentAdapter",
        ("augment",),
        "command-hooks",
        "local",
        (),
        "none",
        (
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("post",)),
        ),
        platform_contract="local command hooks; transcript storage is server-side",
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "crush",
        "Crush",
        "CrushAdapter",
        ("crush",),
        "command-hooks",
        "local",
        (),
        "none",
        (("PreToolUse", ("allow", "block")),),
        platform_contract="PreToolUse only; generated project hook is structurally checked on Windows",
        cli_capable=True,
        cli_executables=("crush",),
        hook_simulator_support=True,
    ),
    IDEIntegration(
        "junie",
        "Junie",
        "JunieAdapter",
        ("junie",),
        "mcp-only",
        "local",
        (),
        "none",
        rules_supported=True,
        hook_simulator_support=False,
        hook_simulator_exclusion_reason="Junie is MCP-only and has no hook event protocol.",
    ),
    IDEIntegration(
        "goose",
        "Goose",
        "GooseAdapter",
        ("goose",),
        "command-hooks",
        "local",
        (),
        "none",
        (
            ("SessionStart", ("allow",)),
            ("UserPromptSubmit", ("allow",)),
            ("PreToolUse", ("allow", "block")),
            ("PostToolUse", ("allow",)),
            ("SessionEnd", ("allow",)),
        ),
        rules_supported=True,
        project_scope=True,
        post_output_transform=False,
        platform_contract="Goose v1.59.0 Linux/macOS host CLI; desktop and native Windows unqualified",
        cli_capable=True,
        cli_executables=("goose",),
        hook_simulator_support=False,
        hook_simulator_exclusion_reason="Goose requires a strict native event/tool payload that the generic simulator does not construct.",
    ),
)


INTERNAL_IDE_REGISTRY: Tuple[IDEIntegration, ...] = (
    IDEIntegration(
        "dummy-agent",
        "Dummy Agent",
        "DummyAgentAdapter",
        ("dummy-agent", "dummy_agent"),
        "test-harness",
        "none",
        (),
        "none",
        external=False,
    ),
)

ALL_IDE_REGISTRY: Tuple[IDEIntegration, ...] = (
    *SUPPORTED_IDE_REGISTRY,
    *INTERNAL_IDE_REGISTRY,
)

SUPPORTED_IDE_TYPES: Tuple[str, ...] = tuple(
    integration.key for integration in SUPPORTED_IDE_REGISTRY
)
SUPPORTED_CLI_IDE_TYPES: Tuple[str, ...] = tuple(
    integration.key for integration in SUPPORTED_IDE_REGISTRY if integration.cli_capable
)
# Host CLI support is independent of image/runtime qualification. Goose is not
# distributed in published images, and Kilo's native CLI is not yet qualified
# in the container runtime; neither should leak into sandbox/tray selectors.
SUPPORTED_CONTAINER_CLI_IDE_TYPES: Tuple[str, ...] = tuple(
    key for key in SUPPORTED_CLI_IDE_TYPES if key not in {"goose", "kilo"}
)
# The OpenShell image bundles OpenCode and Codex; Claude Code is installed at
# runtime only after explicit ToS consent. Keep this separate from the broader
# host/container registry so the OpenShell selector reflects its image/runtime.
SUPPORTED_OPENSHELL_CLI_IDE_TYPES: Tuple[str, ...] = ("codex", "claude", "opencode")
# Runtime-specific sandbox selectors. Keep this matrix close to the canonical
# CLI registry so the CLI validator and tray form cannot advertise different
# runtime capabilities.
SANDBOX_CLI_IDE_TYPES_BY_RUNTIME = {
    "container": SUPPORTED_CONTAINER_CLI_IDE_TYPES,
    "openshell": SUPPORTED_OPENSHELL_CLI_IDE_TYPES,
}
SANDBOX_PI_PROVIDER_CHOICES_BY_RUNTIME = {
    "container": ("", "anthropic", "openai", "openai-codex"),
    "openshell": (),
}
ALL_IDE_TYPES: Tuple[str, ...] = tuple(
    integration.key for integration in ALL_IDE_REGISTRY
)
SUPPORTED_IDES = SUPPORTED_IDE_TYPES

_REGISTRY_BY_KEY = {integration.key: integration for integration in ALL_IDE_REGISTRY}


def get_ide_integration(ide_type: str) -> Optional[IDEIntegration]:
    """Return metadata for an IDE key, or ``None`` when unknown."""
    return _REGISTRY_BY_KEY.get(ide_type)


def get_ide_integration_for_agent_type(
    agent_type: str,
) -> Optional[IDEIntegration]:
    """Resolve an adapter identity to its canonical integration metadata."""
    normalized = (agent_type or "").lower()
    for integration in SUPPORTED_IDE_REGISTRY:
        if normalized in {
            integration.key,
            *integration.adapter_aliases,
            *integration.agent_type_aliases,
        }:
            return integration
    return None


def get_cli_executables_for_agent_type(agent_type: str) -> Tuple[str, ...]:
    """Return known host CLI executable names for an adapter identity."""
    integration = get_ide_integration_for_agent_type(agent_type)
    if integration is None or not integration.cli_capable:
        return ()
    return integration.cli_executables


def iter_supported_ide_integrations(
    include_internal: bool = False,
) -> Iterable[IDEIntegration]:
    """Iterate supported integrations in stable presentation order."""
    return ALL_IDE_REGISTRY if include_internal else SUPPORTED_IDE_REGISTRY


CONSOLE_CAPABILITY_SESSION_BROWSER = "session_browser"
CONSOLE_CAPABILITY_HOOK_SIMULATOR = "hook_simulator"


def get_console_ide_integrations(capability: str) -> Tuple[IDEIntegration, ...]:
    """Return canonical integrations applicable to a Console selector.

    The registry remains the only source for public keys, display labels, and
    capability classification.  A selector should use this helper rather than
    maintaining a second IDE inventory.
    """
    if capability == CONSOLE_CAPABILITY_SESSION_BROWSER:
        return tuple(
            integration
            for integration in SUPPORTED_IDE_REGISTRY
            if integration.supports_session_browser
        )
    if capability == CONSOLE_CAPABILITY_HOOK_SIMULATOR:
        return tuple(
            integration
            for integration in SUPPORTED_IDE_REGISTRY
            if integration.hook_simulator_support is True
        )
    raise ValueError(f"Unknown Console IDE capability: {capability}")


def get_console_ide_options(
    capability: str,
    *,
    include_all: bool = False,
    all_label: str = "All",
    include_unavailable: bool = False,
) -> Dict[str, str]:
    """Build canonical options, optionally retaining unavailable integrations.

    Callers retaining unavailable entries must explain capability gaps when
    selected rather than treating them as integrations with no saved sessions.
    """
    integrations = get_console_ide_integrations(capability)
    if include_unavailable:
        integrations = SUPPORTED_IDE_REGISTRY
    options = {
        integration.key: integration.display_name for integration in integrations
    }
    if include_all:
        return {"": all_label, **options}
    return options


def get_console_ide_capability_gaps(capability: str) -> Dict[str, str]:
    """Return explicit reasons public integrations are absent from a selector."""
    if capability == CONSOLE_CAPABILITY_SESSION_BROWSER:
        return {
            integration.key: ("No session reader is registered for this integration.")
            for integration in SUPPORTED_IDE_REGISTRY
            if not integration.supports_session_browser
        }
    if capability == CONSOLE_CAPABILITY_HOOK_SIMULATOR:
        return {
            integration.key: integration.hook_simulator_exclusion_reason
            or "Hook Simulator capability is not classified."
            for integration in SUPPORTED_IDE_REGISTRY
            if integration.hook_simulator_support is not True
        }
    raise ValueError(f"Unknown Console IDE capability: {capability}")


def get_e2e_event_cases(ide_type: str) -> Dict[str, Tuple[str, ...]]:
    """Return the isolated E2E plan for an IDE key."""
    integration = get_ide_integration(ide_type)
    return integration.e2e_events if integration else {}


__all__ = [
    "ALL_IDE_REGISTRY",
    "ALL_IDE_TYPES",
    "IDEIntegration",
    "INTERNAL_IDE_REGISTRY",
    "SUPPORTED_IDES",
    "SUPPORTED_CLI_IDE_TYPES",
    "SUPPORTED_CONTAINER_CLI_IDE_TYPES",
    "SUPPORTED_OPENSHELL_CLI_IDE_TYPES",
    "SUPPORTED_IDE_REGISTRY",
    "SUPPORTED_IDE_TYPES",
    "SANDBOX_CLI_IDE_TYPES_BY_RUNTIME",
    "SANDBOX_PI_PROVIDER_CHOICES_BY_RUNTIME",
    "CONSOLE_CAPABILITY_HOOK_SIMULATOR",
    "CONSOLE_CAPABILITY_SESSION_BROWSER",
    "get_e2e_event_cases",
    "get_console_ide_capability_gaps",
    "get_console_ide_integrations",
    "get_console_ide_options",
    "get_ide_integration",
    "get_ide_integration_for_agent_type",
    "get_cli_executables_for_agent_type",
    "iter_supported_ide_integrations",
]
