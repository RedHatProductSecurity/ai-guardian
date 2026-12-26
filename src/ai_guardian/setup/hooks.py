"""IDE hook setup and pre-commit hook management for ai-guardian."""

import json
import hashlib
import logging
import os
import platform
import shutil
import subprocess
import sys
from copy import deepcopy
from importlib import resources
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ai_guardian.config.utils import get_config, get_config_dir
from ai_guardian.constants import (
    CODEX_COVERAGE_NOTE,
    CODEX_DISPLAY_NAME,
    CRUSH_MANAGED_HOOK_EVENTS,
    HookEvent,
    MANAGED_HOOK_EVENTS_BY_IDE,
    OMP_MANAGED_HOOK_EVENTS,
    QWEN_MANAGED_HOOK_EVENTS,
)
from ai_guardian.cli_runtime import detect_cli_runtime, pre_1_0_cli_advisory
from ai_guardian.ide_registry import get_ide_integration
from ai_guardian.ide_paths import (
    ensure_project_path_no_symlink,
    resolve_ide_config_path,
    write_project_text_no_symlink,
)
from ai_guardian.opencode_support import detect_opencode_runtime
from ai_guardian.setup.utils import (
    _create_config_backup,
    _create_vbs_wrapper,
    _validate_vbs_wrapper_path,
    _is_ai_guardian_command,
    _load_cli_config,
    _resolve_binary_path,
    _resolve_opencode_config,
    _split_resolved_binary,
    _strip_jsonc_comments,
    _substitute_command,
    _upgrade_ide_flag,
)


def _tag_antigravity_events(template_hooks: Dict) -> Dict:
    """Append ``--hook-event <Event>`` to each Antigravity hook command.

    Antigravity does not name the event in the hook payload, and its
    PreToolUse and PostToolUse payloads are near-identical.  Declaring the
    event on the command line makes resolution exact, and — unlike an
    environment variable — it is stamped into the hook data so it survives
    forwarding to the daemon, which runs as a separate long-lived process.
    """
    tagged = deepcopy(template_hooks)
    for hook_spec in tagged.values():
        if not isinstance(hook_spec, dict):
            continue
        for event_name, entries in hook_spec.items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                if not isinstance(entry, dict):
                    continue
                raw_handlers = entry.get("hooks") if "hooks" in entry else [entry]
                handlers = raw_handlers if isinstance(raw_handlers, list) else []
                for handler in handlers:
                    if not isinstance(handler, dict):
                        continue
                    command = handler.get("command", "")
                    if command and "--hook-event" not in command:
                        handler["command"] = f"{command} --hook-event {event_name}"
    return tagged


ANTIGRAVITY_HOOK_NAME = "ai-guardian"
_TYPESCRIPT_VERSION_TOKEN = "__AI_GUARDIAN_VERSION__"
_TYPESCRIPT_VERSION_MARKER = "// ai-guardian-generated-version:"
_TYPESCRIPT_SOURCE_HASH_MARKER = "// ai-guardian-generated-source-hash:"
_OPENCODE_GENERATION_MARKER = "// ai-guardian-opencode-generation:"
_KILO_GENERATION_MARKER = "// ai-guardian-kilo-generation:"
_PI_MCP_ENABLED_TOKEN = "__AI_GUARDIAN_PI_MCP_ENABLED__"
_PI_MCP_MIN_VERSION_TOKEN = "__AI_GUARDIAN_PI_MCP_MIN_VERSION__"

logger = logging.getLogger(__name__)


def _cli_stability_warning(ide_type: str) -> Optional[Dict[str, str]]:
    """Return a best-effort pre-1.0 advisory for a supported CLI integration."""
    integration = get_ide_integration(ide_type)
    if integration is None:
        return None
    try:
        runtime = detect_cli_runtime(integration)
    except Exception:
        logger.debug(
            "Unable to inspect %s CLI version after setup", ide_type, exc_info=True
        )
        return None
    return pre_1_0_cli_advisory(integration, runtime) if runtime else None


def _hook_config_schema_error(
    config: Dict[str, Any], config_path: Path, ide_type: str
) -> Optional[str]:
    """Return a useful diagnostic for an invalid host hook shape."""
    format_name = {
        ".jsonc": "JSONC",
        ".json": "JSON",
        ".yaml": "YAML",
        ".yml": "YAML",
        ".toml": "TOML",
    }.get(config_path.suffix.lower(), "JSON")

    if ide_type == "copilot":
        for event_name in MANAGED_HOOK_EVENTS_BY_IDE.get(ide_type, ()):
            if event_name in config and not isinstance(config[event_name], list):
                return (
                    f"Invalid {format_name} schema in {config_path}: "
                    f"'{event_name}' must be a list"
                )
        return None

    if ide_type == "antigravity":
        owned_hooks = config.get(ANTIGRAVITY_HOOK_NAME)
        if owned_hooks is not None and not isinstance(owned_hooks, dict):
            return (
                f"Invalid {format_name} schema in {config_path}: "
                f"'{ANTIGRAVITY_HOOK_NAME}' must be an object/mapping"
            )
        if isinstance(owned_hooks, dict):
            for event_name in MANAGED_HOOK_EVENTS_BY_IDE.get(ide_type, ()):
                if event_name in owned_hooks and not isinstance(
                    owned_hooks[event_name], list
                ):
                    return (
                        f"Invalid {format_name} schema in {config_path}: "
                        f"'{ANTIGRAVITY_HOOK_NAME}.{event_name}' must be a list"
                    )
        return None

    if "hooks" not in config:
        return None

    hooks = config["hooks"]
    if ide_type == "gemini":
        if isinstance(hooks, list):
            if all(
                isinstance(entry, dict)
                and isinstance(entry.get("event"), str)
                and bool(entry["event"])
                for entry in hooks
            ):
                # The former flat format is accepted here only so explicit
                # setup can migrate it to Gemini's current grouped structure.
                return None
            return (
                f"Invalid {format_name} schema in {config_path}: 'hooks' legacy "
                "entries must be objects with an event"
            )
        expected = "an object/mapping"
        valid = isinstance(hooks, dict)
    else:
        expected = "an object/mapping"
        valid = isinstance(hooks, dict)
    if not valid:
        return (
            f"Invalid {format_name} schema in "
            f"{config_path}: 'hooks' must be {expected}"
        )

    hook_path = "hooks"
    if ide_type in ("windsurf", "augment", "crush") and isinstance(hooks, dict):
        nested_hooks = hooks.get("hooks")
        if nested_hooks is not None and not isinstance(nested_hooks, dict):
            return (
                f"Invalid {format_name} schema in "
                f"{config_path}: 'hooks.hooks' must be an object/mapping"
            )
        if isinstance(nested_hooks, dict):
            hooks = nested_hooks
            hook_path = "hooks.hooks"

    if isinstance(hooks, dict):
        for event_name in MANAGED_HOOK_EVENTS_BY_IDE.get(ide_type, ()):
            if event_name in hooks and not isinstance(hooks[event_name], list):
                return (
                    f"Invalid {format_name} schema in {config_path}: "
                    f"'{hook_path}.{event_name}' must be a list"
                )
        if ide_type in ("gemini", "qwen"):
            for event_name, entries in hooks.items():
                if not isinstance(entries, list):
                    continue
                if any(
                    not isinstance(entry, dict)
                    or not isinstance(entry.get("hooks"), list)
                    for entry in entries
                ):
                    return (
                        f"Invalid {format_name} schema in {config_path}: "
                        f"'hooks.{event_name}' entries must contain a hooks list"
                    )
    return None


def _opencode_config_schema_error(
    config: Dict[str, Any], config_path: Path
) -> Optional[str]:
    """Return a diagnostic for OpenCode's managed configuration fields."""
    format_name = "JSONC" if config_path.suffix.lower() == ".jsonc" else "JSON"
    for key in ("plugin", "plugins"):
        if key in config and not isinstance(config[key], list):
            return (
                f"Invalid {format_name} schema in {config_path}: "
                f"'{key}' must be a list"
            )
    if "mcp" in config and not isinstance(config["mcp"], dict):
        return (
            f"Invalid {format_name} schema in {config_path}: 'mcp' must be an "
            "object/mapping"
        )
    return None


def _opencode_setup_diagnostic(config_path: Path) -> Optional[str]:
    """Return a setup-blocking diagnostic for an existing OpenCode config."""
    config, parse_error = _load_cli_config(config_path)
    if parse_error:
        return (
            f"OpenCode setup stopped: {parse_error}. Fix the file before "
            "installing AI Guardian."
        )
    if config is None:
        return None
    schema_error = _opencode_config_schema_error(config, config_path)
    if schema_error:
        return (
            f"OpenCode setup stopped: {schema_error}. Fix the file before "
            "installing AI Guardian."
        )
    return None


def _render_typescript_source(source: str) -> str:
    """Stamp a generated TypeScript artifact with version and source identity."""
    from ai_guardian import __version__

    source_hash = _typescript_source_fingerprint(source)
    rendered = source.replace(_TYPESCRIPT_VERSION_TOKEN, __version__)
    return f"{_TYPESCRIPT_SOURCE_HASH_MARKER} {source_hash}\n{rendered}"


def _load_typescript_template(filename: str) -> str:
    """Load a TypeScript integration template bundled with the package."""
    template_dir = resources.files("ai_guardian.setup").joinpath("templates")
    return template_dir.joinpath(filename).read_text(encoding="utf-8")


def _split_guardian_command(binary_path: str) -> Tuple[str, List[str]]:
    """Split a serialized shared launcher command for TypeScript ``spawn``."""
    tokens = _split_resolved_binary(binary_path)
    if len(tokens) > 1:
        return tokens[0], tokens[1:]
    return tokens[0] if tokens else binary_path, []


def _render_guardian_command(source: str, binary_path: str) -> str:
    """Render an executable and its optional arguments into a TS artifact."""
    executable, args = _split_guardian_command(binary_path)
    return source.replace(
        'const GUARDIAN_BINARY = "ai-guardian";',
        f"const GUARDIAN_BINARY = {json.dumps(executable)};",
    ).replace(
        "const GUARDIAN_BINARY_ARGS: string[] = [];",
        f"const GUARDIAN_BINARY_ARGS: string[] = {json.dumps(args)};",
    )


def _render_pi_extension_source(enable_mcp: bool, binary_path: str) -> str:
    """Render the managed Pi extension with a pinned local server command."""
    source = _render_typescript_source(_PI_EXTENSION_TS)
    source = source.replace(
        _PI_MCP_ENABLED_TOKEN, "true" if enable_mcp else "false"
    ).replace(_PI_MCP_MIN_VERSION_TOKEN, json.dumps(PI_MCP_MIN_VERSION))
    return _render_guardian_command(source, binary_path)


def _render_omp_hook_source(binary_path: str) -> str:
    """Render the standalone OMP hook with its own host identity."""
    return _render_guardian_command(
        _render_typescript_source(_OMP_HOOK_TS), binary_path
    )


def _typescript_source_version(source: str) -> Optional[str]:
    """Read the generated package version from a TypeScript artifact."""
    for line in source.splitlines()[:5]:
        if line.startswith(_TYPESCRIPT_VERSION_MARKER):
            return line.split(":", 1)[1].strip()
    return None


def _typescript_source_hash(source: str) -> Optional[str]:
    """Read the generated template fingerprint from a TypeScript artifact."""
    for line in source.splitlines()[:8]:
        if line.startswith(_TYPESCRIPT_SOURCE_HASH_MARKER):
            return line.split(":", 1)[1].strip()
    return None


def _typescript_source_fingerprint(source: str) -> str:
    """Return the stable fingerprint used for generated template identity."""
    return hashlib.sha256(source.encode("utf-8")).hexdigest()[:16]


def _opencode_plugin_generation(source: str) -> str:
    """Identify the OpenCode plugin contract used by generated source."""
    for line in source.splitlines()[:8]:
        if line.startswith(_OPENCODE_GENERATION_MARKER):
            return line.split(":", 1)[1].strip()
    if '"@opencode/plugin"' in source or "'@opencode/plugin'" in source:
        return "v2"
    if '"@opencode-ai/plugin"' in source or "'@opencode-ai/plugin'" in source:
        return "v1"
    return "unknown"


def _kilo_plugin_generation(source: str) -> str:
    """Identify the Kilo plugin API used by generated source."""
    for line in source.splitlines()[:8]:
        if line.startswith(_KILO_GENERATION_MARKER):
            return line.split(":", 1)[1].strip()
    return "unknown"


class IDESetup:
    """Handle IDE hook setup and configuration."""

    # IDE configuration paths (base config)
    # Each IDE can specify:
    # - config_path: Default path to config file
    # - config_dir_env_var: Optional environment variable for custom config directory
    # - config_filename: Filename to use with custom config directory
    IDE_CONFIGS: Dict[str, Dict[str, Any]] = {
        "claude": {
            "name": "Claude Code",
            "mcp_client_name": "claude-code",
            "config_path": "~/.claude/settings.json",
            "config_dir_env_var": "CLAUDE_CONFIG_DIR",  # Respects this env var
            "config_filename": "settings.json",
            # CRITICAL: ai-guardian MUST be the FIRST PostToolUse hook.
            # Claude Code only displays the first hook's systemMessage field.
            # Log mode warnings are displayed in PostToolUse - if ai-guardian is not first, warnings are suppressed.
            # See docs/HOOK_ORDERING.md for details.
            "hooks": {
                HookEvent.PROMPT.display_name: [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "statusMessage": "🛡️ Scanning prompt...",
                            }
                        ],
                    }
                ],
                HookEvent.PRE_TOOL_USE.display_name: [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "statusMessage": "🛡️ Checking tool permissions...",
                            }
                        ],
                    }
                ],
                HookEvent.POST_TOOL_USE.display_name: [
                    {
                        "matcher": "*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "statusMessage": "🛡️ Scanning tool output...",
                            }
                        ],
                    }
                ],
                HookEvent.SESSION_START.display_name: [
                    {
                        "matcher": "startup",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "statusMessage": "🛡️ Scanning agent config files...",
                            }
                        ],
                    }
                ],
                HookEvent.SESSION_END.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
                HookEvent.POST_COMPACT.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
            },
        },
        "cursor": {
            "name": "Cursor IDE",
            "mcp_client_name": "cursor",
            "config_path": "~/.cursor/hooks.json",
            "config_dir_env_var": "CURSOR_CONFIG_DIR",
            "config_filename": "hooks.json",
            "hooks": {
                "version": 1,
                # Security decision hooks fail closed on timeout, process
                # failure, or invalid JSON.  Observation/post hooks remain
                # fail open because Cursor provides no decision channel for
                # those events.
                "beforeSubmitPrompt": [{"command": "ai-guardian", "failClosed": True}],
                "beforeReadFile": [{"command": "ai-guardian", "failClosed": True}],
                "beforeShellExecution": [
                    {"command": "ai-guardian", "failClosed": True}
                ],
                "preToolUse": [{"command": "ai-guardian", "failClosed": True}],
                "afterShellExecution": [{"command": "ai-guardian"}],
                "postToolUse": [{"command": "ai-guardian"}],
            },
        },
        "copilot": {
            "name": "GitHub Copilot",
            "mcp_client_name": "github-copilot",
            "config_path": "~/.github/hooks/hooks.json",
            "config_dir_env_var": "COPILOT_HOME",
            "config_filename": "hooks.json",
            "hooks": {
                "userPromptSubmitted": [{"command": "ai-guardian"}],
                "preToolUse": [{"command": "ai-guardian"}],
            },
        },
        "grok": {
            "name": "Grok Build",
            "mcp_client_name": "grok",
            "config_path": "~/.grok/hooks/ai-guardian.json",
            "config_dir_env_var": "GROK_HOME",
            "config_filename": "ai-guardian.json",
            "hooks": {
                HookEvent.SESSION_START.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
                HookEvent.PROMPT.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
                HookEvent.PRE_TOOL_USE.display_name: [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "ai-guardian"}],
                    }
                ],
                HookEvent.POST_TOOL_USE.display_name: [
                    {
                        "matcher": ".*",
                        "hooks": [{"type": "command", "command": "ai-guardian"}],
                    }
                ],
                HookEvent.SESSION_END.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
                HookEvent.POST_COMPACT.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
            },
        },
        "codex": {
            "name": CODEX_DISPLAY_NAME,
            "mcp_client_name": "codex-cli",
            "config_path": "~/.codex/hooks.json",
            "config_dir_env_var": "CODEX_HOME",
            "config_filename": "hooks.json",
            "hooks": {
                HookEvent.PROMPT.display_name: [
                    {
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "timeout": 300,
                                "statusMessage": "🛡️ Scanning prompt...",
                            }
                        ]
                    }
                ],
                HookEvent.PRE_TOOL_USE.display_name: [
                    {
                        "matcher": ".*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "timeout": 300,
                                "statusMessage": "🛡️ Checking tool permissions...",
                            }
                        ],
                    }
                ],
                HookEvent.POST_TOOL_USE.display_name: [
                    {
                        "matcher": ".*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "timeout": 60,
                                "statusMessage": "🛡️ Scanning tool output...",
                            }
                        ],
                    }
                ],
                HookEvent.POST_COMPACT.display_name: [
                    {
                        "matcher": ".*",
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "timeout": 60,
                                "statusMessage": "🛡️ Restoring security context...",
                            }
                        ],
                    }
                ],
                HookEvent.SESSION_END.display_name: [
                    {"hooks": [{"type": "command", "command": "ai-guardian"}]}
                ],
            },
        },
        "chatgpt": {
            "name": "ChatGPT desktop (regular mode)",
            "mcp_client_name": "chatgpt-desktop",
            "config_path": "~/.agents/plugins/ai-guardian-chatgpt",
            "config_dir_env_var": None,
            "config_filename": None,
            "mcp_only": True,
        },
        "windsurf": {
            "name": "Windsurf",
            "mcp_client_name": "windsurf",
            "config_path": "~/.codeium/windsurf/hooks.json",
            "config_dir_env_var": None,
            "config_filename": "hooks.json",
            "hooks": {
                "hooks": {
                    "pre_user_prompt": [{"command": "ai-guardian"}],
                    "pre_run_command": [{"command": "ai-guardian"}],
                    "post_run_command": [{"command": "ai-guardian"}],
                    "pre_read_code": [{"command": "ai-guardian"}],
                    "post_read_code": [{"command": "ai-guardian"}],
                    "pre_write_code": [{"command": "ai-guardian"}],
                    "post_write_code": [{"command": "ai-guardian"}],
                    "pre_mcp_tool_use": [{"command": "ai-guardian"}],
                    "post_mcp_tool_use": [{"command": "ai-guardian"}],
                }
            },
        },
        "gemini": {
            "name": "Google Gemini CLI",
            "mcp_client_name": "gemini-cli",
            "config_path": "~/.gemini/settings.json",
            "config_dir_env_var": "GEMINI_CLI_HOME",
            "config_filename": "settings.json",
            "hooks": {
                "hooks": {
                    HookEvent.SESSION_START.display_name: [
                        {
                            "hooks": [
                                {
                                    "name": "ai-guardian",
                                    "type": "command",
                                    "command": "ai-guardian",
                                }
                            ]
                        }
                    ],
                    "BeforeAgent": [
                        {
                            "hooks": [
                                {
                                    "name": "ai-guardian",
                                    "type": "command",
                                    "command": "ai-guardian",
                                }
                            ]
                        }
                    ],
                    "BeforeTool": [
                        {
                            "matcher": ".*",
                            "hooks": [
                                {
                                    "name": "ai-guardian",
                                    "type": "command",
                                    "command": "ai-guardian",
                                }
                            ],
                        }
                    ],
                    "AfterTool": [
                        {
                            "matcher": ".*",
                            "hooks": [
                                {
                                    "name": "ai-guardian",
                                    "type": "command",
                                    "command": "ai-guardian",
                                }
                            ],
                        }
                    ],
                }
            },
        },
        "qwen": {
            "name": "Qwen Code",
            "mcp_client_name": "qwen",
            "config_path": "~/.qwen/settings.json",
            "config_dir_env_var": "QWEN_HOME",
            "config_filename": "settings.json",
            "hooks": {
                event: [
                    {
                        "hooks": [
                            {
                                "type": "command",
                                "command": "ai-guardian",
                                "timeout": 60,
                                **(
                                    {"onFailure": "block"}
                                    if event
                                    in ("UserPromptSubmit", "PreToolUse", "PostToolUse")
                                    else {}
                                ),
                            }
                        ]
                    }
                ]
                for event in QWEN_MANAGED_HOOK_EVENTS
            },
        },
        "antigravity": {
            "name": "Antigravity CLI",
            "mcp_client_name": "antigravity",
            "config_path": "~/.gemini/config/hooks.json",
            "config_dir_env_var": None,
            "config_filename": "hooks.json",
            # Antigravity hooks.json is keyed by hook NAME, each mapping to its
            # event config. All ai-guardian handlers live under one key, so
            # merging never disturbs other tools' hooks.
            # PostToolUse receives no tool output (only stepIdx/error), so
            # output scanning is limited to what the transcript provides.
            "hooks": {
                "ai-guardian": {
                    "PreToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "ai-guardian",
                                    "timeout": 300,
                                }
                            ],
                        }
                    ],
                    "PostToolUse": [
                        {
                            "matcher": "*",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "ai-guardian",
                                    "timeout": 60,
                                }
                            ],
                        }
                    ],
                    "PreInvocation": [
                        {"type": "command", "command": "ai-guardian", "timeout": 60}
                    ],
                }
            },
        },
        "cline": {
            "name": "Cline",
            "config_path": ".clinerules/hooks",
            "config_dir_env_var": None,
            "config_filename": None,
            "script_based": True,
            "hook_scripts": [
                HookEvent.PRE_TOOL_USE.display_name,
                HookEvent.POST_TOOL_USE.display_name,
                HookEvent.PROMPT.display_name,
            ],
            "script_content": "#!/bin/sh\nai-guardian\n",
        },
        "zoocode": {
            "name": "ZooCode",
            "config_path": ".clinerules/hooks",
            "config_dir_env_var": None,
            "config_filename": None,
            "script_based": True,
            "hook_scripts": [
                HookEvent.PRE_TOOL_USE.display_name,
                HookEvent.POST_TOOL_USE.display_name,
                HookEvent.PROMPT.display_name,
            ],
            "script_content": "#!/bin/sh\nai-guardian\n",
        },
        "kiro": {
            "name": "Kiro",
            "mcp_client_name": "kiro",
            "config_path": ".kiro/hooks",
            "config_dir_env_var": None,
            "config_filename": None,
            "script_based": True,
            "hook_scripts": [
                HookEvent.PRE_TOOL_USE.display_name,
                HookEvent.POST_TOOL_USE.display_name,
                "PromptSubmit",
            ],
            "script_content": "#!/bin/sh\nai-guardian\n",
        },
        "junie": {
            "name": "Junie",
            "config_path": ".junie/guidelines",
            "config_dir_env_var": None,
            "config_filename": None,
            "mcp_only": True,
        },
        "aiderdesk": {
            "name": "AiderDesk",
            "config_path": "~/.aider-desk/extensions/ai-guardian",
            "config_dir_env_var": "AIDER_DESK_DIR",
            "config_filename": None,
            "extension_based": True,
            "bridge_file": "ai-guardian-bridge.ts",
        },
        "openclaw": {
            "name": "OpenClaw",
            "config_path": "~/.openclaw/plugins/ai-guardian",
            "config_dir_env_var": "OPENCLAW_STATE_DIR",
            "config_filename": None,
            "extension_based": True,
            "bridge_file": "ai-guardian-bridge.ts",
        },
        "opencode": {
            "name": "OpenCode",
            "mcp_client_name": "opencode",
            "config_path": "~/.config/opencode/plugins",
            "config_dir_env_var": "OPENCODE_CONFIG_DIR",
            "config_filename": None,
            "plugin_file": True,
            # OpenCode discovers local plugins from this directory. Keep the
            # bridge outside it so OpenCode does not load the helper itself.
            "bridge_file": "../ai-guardian/ai-guardian-bridge.ts",
        },
        "kilo": {
            "name": "Kilo Code",
            "mcp_client_name": "kilo",
            "config_path": "~/.config/kilo/plugin",
            "config_dir_env_var": "KILO_CONFIG_DIR",
            "config_filename": None,
            "plugin_file": True,
            # Kilo auto-discovers plugin/*.ts. Keep the shared helper outside
            # that directory so it is not imported as a second plugin.
            "bridge_file": "../ai-guardian/ai-guardian-bridge.ts",
        },
        "pi": {
            "name": "Pi",
            "mcp_client_name": "pi",
            "config_path": "~/.pi/agent/extensions",
            "config_dir_env_var": "PI_CODING_AGENT_DIR",
            "config_filename": None,
            "extension_based": True,
            "managed_extension": True,
        },
        "omp": {
            "name": "Oh My Pi (OMP)",
            "config_path": "~/.omp/agent/hooks/pre",
            "config_dir_env_var": None,
            "config_filename": None,
            "script_hook": True,
            "script_based": True,
            "plugin_file": True,
            "hook_scripts": list(OMP_MANAGED_HOOK_EVENTS),
        },
        "augment": {
            "name": "Augment Code",
            "mcp_client_name": "augment",
            "config_path": "~/.augment/settings.json",
            "config_dir_env_var": None,
            "config_filename": "settings.json",
            "hooks": {
                "hooks": {
                    HookEvent.PRE_TOOL_USE.display_name: [
                        {
                            "matcher": "launch-process|str-replace-editor|save-file|view|remove-files",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "ai-guardian",
                                    "timeout": 5000,
                                }
                            ],
                            "metadata": {
                                "includeUserContext": False,
                                "includeMCPMetadata": False,
                                "includeConversationData": False,
                            },
                        }
                    ],
                    HookEvent.POST_TOOL_USE.display_name: [
                        {
                            "matcher": "launch-process|str-replace-editor|save-file|view|remove-files",
                            "hooks": [
                                {
                                    "type": "command",
                                    "command": "ai-guardian",
                                    "timeout": 5000,
                                }
                            ],
                            "metadata": {
                                "includeUserContext": False,
                                "includeMCPMetadata": False,
                                "includeConversationData": False,
                            },
                        }
                    ],
                }
            },
        },
        "crush": {
            "name": "Crush",
            "config_path": ".crush.json",
            "config_dir_env_var": None,
            "config_filename": "crush.json",
            "hooks": {
                "hooks": {
                    event: [
                        {
                            "name": "ai-guardian",
                            "command": "ai-guardian",
                            "timeout": 30,
                        }
                    ]
                    for event in CRUSH_MANAGED_HOOK_EVENTS
                }
            },
        },
        "dummy-agent": {
            "name": "Dummy Agent",
            # No external config file — the dummy agent fires hooks internally.
            "config_path": None,
            "config_dir_env_var": None,
            "config_filename": None,
            "hooks": {},
        },
        "goose": {
            "name": "Goose",
            "mcp_client_name": "goose",
            "config_path": "~/.agents/plugins/ai-guardian-goose/hooks/hooks.json",
            "config_dir_env_var": "GOOSE_PATH_ROOT",
            "config_filename": "hooks.json",
            "hooks": {},  # Rendered by setup.goose, not a TypeScript plugin.
        },
    }

    @staticmethod
    def get_claude_config_path() -> str:
        """
        Get Claude Code config path, respecting ``CLAUDE_CONFIG_DIR``.

        Returns:
            str: Path to Claude Code settings.json
        """
        config_path = resolve_ide_config_path(
            "claude",
            "~/.claude/settings.json",
            filename="settings.json",
        )
        return config_path if config_path is not None else "~/.claude/settings.json"

    @staticmethod
    def _cursor_project_root(cwd: Optional[str] = None) -> Path:
        """Resolve the workspace root used by Cursor project config files."""
        current = Path(cwd or os.getcwd()).expanduser().resolve()
        for candidate in (current, *current.parents):
            if (candidate / ".git").exists():
                return candidate
        for candidate in (current, *current.parents):
            if (candidate / ".cursor").is_dir():
                return candidate
        return current

    def get_cursor_config_layers(
        self, cwd: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Return Cursor's user and project hook configuration layers."""
        user_path_value = self.get_config_path("cursor", scope="user")
        if user_path_value is None:
            return []
        user_path = Path(user_path_value).expanduser()
        project_root = self._cursor_project_root(cwd)
        project_path = project_root / ".cursor" / "hooks.json"
        layers: List[Dict[str, Any]] = [{"scope": "user", "path": str(user_path)}]
        if project_path != user_path:
            layers.append({"scope": "project", "path": str(project_path)})
        for layer in layers:
            layer["exists"] = Path(layer["path"]).is_file()
        return layers

    @staticmethod
    def _cursor_layer_has_install_evidence(layer: Dict[str, Any]) -> bool:
        """Return whether a Cursor layer contains recognizable config evidence.

        Project ``.cursor`` directories can contain editor-neutral rules from
        other tools, so the directory alone is not enough to identify Cursor.
        """
        config_path = Path(layer["path"]).expanduser()
        return any(
            (config_path.parent / filename).is_file()
            for filename in ("hooks.json", "mcp.json")
        )

    @staticmethod
    def _mcp_config_exists(ide_type: str) -> bool:
        """Return whether an IDE's native MCP configuration file exists."""
        from ai_guardian.setup.mcp import get_mcp_config_path

        config_path = get_mcp_config_path(ide_type, scope="user")
        return config_path is not None and config_path.is_file()

    def get_config_path(
        self,
        ide_type: str,
        scope: str = "user",
        project_dir: Optional[str] = None,
    ) -> Optional[str]:
        """
        Get IDE config path, respecting IDE-specific environment variables.

        This method checks for IDE-specific environment variables that allow users
        to customize the config directory location (e.g., CLAUDE_CONFIG_DIR).

        Args:
            ide_type: IDE type from ``IDE_CONFIGS``
            scope: Cursor configuration scope ('user' or 'project'). Other
                integrations retain their existing path behavior.
            project_dir: Workspace directory for Cursor project scope.

        Returns:
            str: Path to IDE config file, or None if IDE type unknown. User
                home variables are applied only to user-level integrations;
                project-local integrations keep their repository paths.
        """
        if ide_type not in self.IDE_CONFIGS:
            return None

        if ide_type == "goose":
            from ai_guardian.goose_support import goose_hook_path

            return str(goose_hook_path(scope, project_dir))

        if ide_type == "qwen":
            if scope == "project":
                if not project_dir:
                    raise ValueError(
                        "Qwen Code project setup requires a project directory"
                    )
                return str(
                    Path(project_dir).expanduser().absolute()
                    / ".qwen"
                    / "settings.json"
                )
            if scope not in ("user", "auto"):
                raise ValueError("Qwen Code scope must be 'user', 'project', or 'auto'")

        if ide_type == "cursor" and scope == "project":
            # An explicit project target is already the workspace selected by
            # the caller. Do not walk arbitrary parents looking for a
            # similarly named .cursor directory: a shared parent (for
            # example /tmp in an isolated test) must not redirect writes.
            project_root = (
                Path(project_dir).expanduser().resolve()
                if project_dir
                else self._cursor_project_root()
            )
            return str(project_root / ".cursor" / "hooks.json")
        if ide_type == "grok" and scope == "project":
            project_root = (
                Path(project_dir).expanduser().resolve()
                if project_dir
                else Path.cwd().resolve()
            )
            return str(project_root / ".grok" / "hooks" / "ai-guardian.json")
        if ide_type == "pi" and scope == "project":
            if not project_dir:
                return str(Path(".pi") / "extensions")
            project_root = Path(project_dir).expanduser().resolve()
            return str(project_root / ".pi" / "extensions")
        if ide_type == "omp" and scope == "project":
            if not project_dir:
                return str(Path(".omp") / "hooks" / "pre")
            project_root = Path(project_dir).expanduser().resolve()
            return str(project_root / ".omp" / "hooks" / "pre")
        if ide_type == "cursor" and scope not in ("user", "auto"):
            raise ValueError("Cursor scope must be 'user', 'project', or 'auto'")
        if ide_type == "pi" and scope not in ("user", "auto"):
            raise ValueError("Pi scope must be 'user', 'project', or 'auto'")
        if ide_type == "omp" and scope not in ("user", "auto"):
            raise ValueError("OMP scope must be 'user', 'project', or 'auto'")
        if ide_type == "kilo" and scope == "project":
            from ai_guardian.ide_paths import resolve_kilo_plugin_dir

            return str(
                resolve_kilo_plugin_dir(scope="project", project_dir=project_dir)
            )

        ide_config = self.IDE_CONFIGS[ide_type]
        base_config_path = ide_config["config_path"]

        # Only user-level setup targets use IDE home variables.  Cline,
        # ZooCode, Kiro, Junie, and Crush intentionally retain project-local
        # setup paths even when those products expose a separate global home.
        allow_env = ide_type not in ("cline", "zoocode", "kiro", "junie", "crush")
        config_filename = ide_config.get("config_filename")
        if ide_type == "opencode":
            return resolve_ide_config_path(
                ide_type,
                base_config_path,
                env_subdir=("plugins",),
            )
        if ide_type == "kilo":
            from ai_guardian.ide_paths import resolve_kilo_plugin_dir

            return str(resolve_kilo_plugin_dir(scope=scope, project_dir=project_dir))
        if ide_type == "aiderdesk":
            return resolve_ide_config_path(
                ide_type,
                base_config_path,
                env_subdir=("extensions", "ai-guardian"),
            )
        if ide_type == "openclaw":
            return resolve_ide_config_path(
                ide_type,
                base_config_path,
                env_subdir=("plugins", "ai-guardian"),
            )
        if ide_type == "pi":
            return resolve_ide_config_path(
                ide_type,
                base_config_path,
                env_subdir=("extensions",),
            )
        if ide_type == "omp":
            return str(Path(base_config_path).expanduser())
        if ide_type in ("copilot", "grok"):
            return resolve_ide_config_path(
                ide_type,
                base_config_path,
                filename=config_filename,
                env_subdir=("hooks",),
            )
        return resolve_ide_config_path(
            ide_type,
            base_config_path,
            filename=config_filename,
            allow_env=allow_env,
        )

    def __init__(self):
        """Initialize IDE setup manager."""
        self._last_merged_config: Optional[Dict] = None
        self._last_backup_error: Optional[str] = None
        self._last_cli_stability_warning: Optional[Dict[str, str]] = None

    @staticmethod
    def _codex_project_root(cwd: Optional[str] = None) -> Optional[Path]:
        """Find the repository root whose ``.codex`` layer is active."""
        try:
            current = Path(cwd or os.getcwd()).expanduser().resolve()
        except OSError:
            return None

        for candidate in (current, *current.parents):
            if (candidate / ".git").exists():
                return candidate
        for candidate in (current, *current.parents):
            if (candidate / ".codex").is_dir():
                return candidate
        return None

    @staticmethod
    def _codex_inline_hooks_status(config_path: Path) -> Tuple[bool, Optional[str]]:
        """Return whether a Codex TOML file defines hooks and any parse error."""
        if not config_path.is_file():
            return False, None

        data, config_error = _load_cli_config(config_path, format_name="toml")
        if config_error:
            return False, config_error
        if data is None:
            return False, None

        hooks = data.get("hooks")
        if isinstance(hooks, dict):
            # Codex stores trusted-hook hashes under [hooks.state]. That is
            # bookkeeping for hooks.json, not a second inline hook source.
            # Treat an empty [hooks] table as an explicit inline declaration
            # for backwards-compatible conflict diagnostics, but ignore a
            # table containing only Codex's state metadata.
            return not hooks or any(key != "state" for key in hooks), None
        return "hooks" in data, None

    def get_codex_config_layers(
        self, cwd: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Describe the user and project Codex configuration layers.

        Codex loads hooks from every matching layer. AI Guardian installs its
        managed command hooks in the user layer, while reporting project-local
        layers so verification can explain which other sources are active.
        """
        configured_path = self.get_config_path("codex")
        if not configured_path:
            return []

        user_dir = Path(configured_path).expanduser().parent
        directories = [("user", user_dir)]
        project_root = self._codex_project_root(cwd)
        if project_root:
            project_dir = project_root / ".codex"
            if project_dir != user_dir:
                directories.append(("project", project_dir))

        layers = []
        for scope, directory in directories:
            config_toml = directory / "config.toml"
            inline_hooks, parse_error = self._codex_inline_hooks_status(config_toml)
            hooks_json = directory / "hooks.json"
            _, hooks_parse_error = _load_cli_config(hooks_json)
            layers.append(
                {
                    "scope": scope,
                    "directory": str(directory),
                    "hooks_json": str(hooks_json),
                    "config_toml": str(config_toml),
                    "hooks_json_exists": hooks_json.is_file(),
                    "config_toml_exists": config_toml.is_file(),
                    "inline_hooks": inline_hooks,
                    "parse_error": parse_error,
                    "hooks_parse_error": hooks_parse_error,
                }
            )
        return layers

    def _codex_setup_diagnostic(self) -> Optional[str]:
        """Return a clear diagnostic when the target layer cannot be used."""
        layers = self.get_codex_config_layers()
        config_path = self.get_config_path("codex")
        if config_path is None:
            return f"{CODEX_DISPLAY_NAME} setup stopped: no configuration path"
        target_dir = str(Path(config_path).expanduser().parent)
        for layer in layers:
            parse_error = layer["parse_error"] or layer.get("hooks_parse_error")
            if parse_error:
                return (
                    f"{CODEX_DISPLAY_NAME} setup stopped: the active Codex "
                    "configuration "
                    f"layer at {layer['directory']} cannot be parsed "
                    f"({parse_error}). Fix that file "
                    "before installing AI Guardian hooks."
                )
            if layer["directory"] == target_dir and layer["inline_hooks"]:
                return (
                    f"{CODEX_DISPLAY_NAME} setup stopped: inline hooks are already defined "
                    f"in {layer['config_toml']}. AI Guardian targets "
                    f"{layer['hooks_json']}; choose one hook representation in "
                    "the active user layer and rerun setup to avoid duplicate "
                    "hook loading."
                )
        return None

    def supports_hooks(self, ide_type: str) -> bool:
        """Check if an IDE supports hook installation.

        Returns False for mcp_only IDEs and unknown IDE types.
        """
        ide_config = self.IDE_CONFIGS.get(ide_type)
        if not ide_config:
            return False
        return not ide_config.get("mcp_only", False)

    def check_hooks_for_ide(
        self,
        ide_type: str,
        integrity: bool = False,
        scope: str = "user",
        project_dir: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Check if hooks are configured for a specific IDE.

        Returns (configured: bool, detail: str).
        """
        ide_config = self.IDE_CONFIGS.get(ide_type)
        if not ide_config:
            return False, f"Unknown IDE type: {ide_type}"

        ide_name = ide_config.get("name", ide_type)

        if ide_config.get("mcp_only"):
            if ide_type == "chatgpt":
                verification = self.verify_ide_setup(
                    ide_type, scope=scope, project_dir=project_dir
                )
                mcp_status = str(verification.get("mcp_status", "missing"))
                if verification.get("healthy") is True:
                    return (
                        True,
                        f"{ide_name}: MCP-only; local plugin configuration healthy; "
                        "ChatGPT desktop installation/load is unverified",
                    )
                return (
                    False,
                    f"{ide_name}: needs attention (MCP-only plugin configuration "
                    f"{mcp_status})",
                )
            return True, f"{ide_name}: MCP-only (no hooks needed)"

        if ide_type == "goose" and integrity and scope == "user" and not project_dir:
            scope = "auto"
        if ide_type in ("cursor", "pi", "goose", "qwen"):
            config_path_str = self.get_config_path(
                ide_type, scope=scope, project_dir=project_dir
            )
        else:
            config_path_str = self.get_config_path(ide_type)
        if not config_path_str:
            return False, f"{ide_name}: no config path"

        config_path = Path(config_path_str).expanduser()
        if not integrity:
            if self.check_hooks_configured(config_path, ide_type) and ide_type not in (
                "opencode",
                "goose",
                "qwen",
            ):
                return True, f"{ide_name}: configured"
            verification = self.verify_hooks_for_ide(
                ide_type, scope=scope, project_dir=project_dir
            )
            diagnostics = verification.get("diagnostics", [])
            if diagnostics:
                return False, f"{ide_name}: needs attention ({diagnostics[0]})"
            if (
                ide_type in ("opencode", "goose", "qwen")
                and verification.get("healthy") is True
            ):
                # OpenCode must always be verified instead of using the older
                # marker-only fast path so runtime/plugin generation mismatches
                # are detected. V2 artifact checks cannot confirm that the host
                # loaded the plugin module.
                if verification.get("plugin_runtime_status") == "unverified":
                    return (
                        True,
                        f"{ide_name}: plugin files configured; runtime load not verified",
                    )
                return True, f"{ide_name}: configured"
            if verification["events"] and all(
                status == "missing" for status in verification["events"].values()
            ):
                return False, f"{ide_name}: not configured"
            attention = [
                name
                for name, status in verification["events"].items()
                if status != "healthy"
            ]
            attention.extend(
                f"obsolete:{name}" for name in verification.get("obsolete", [])
            )
            detail = ", ".join(attention) or "configuration unreadable"
            return False, f"{ide_name}: needs attention ({detail})"
        verification = (
            self.verify_ide_setup(ide_type, scope=scope, project_dir=project_dir)
            if integrity
            else self.verify_hooks_for_ide(
                ide_type, scope=scope, project_dir=project_dir
            )
        )
        if verification["healthy"]:
            return True, f"{ide_name}: configured"
        attention = [
            name
            for name, status in verification["events"].items()
            if status != "healthy"
        ]
        attention.extend(f"obsolete:{name}" for name in verification["obsolete"])
        if verification.get("mcp_installed") is False:
            attention.append("MCP server (missing)")
        detail = ", ".join(attention) or "configuration unreadable"
        diagnostics = verification.get("diagnostics", [])
        if diagnostics:
            detail = f"{detail}; {diagnostics[0]}"
            return False, f"{ide_name}: needs attention ({detail})"
        if verification["events"] and all(
            status == "missing" for status in verification["events"].values()
        ):
            return False, f"{ide_name}: not configured"
        return False, f"{ide_name}: needs attention ({detail})"

    def expected_hook_manifest(self, ide_type: str) -> Dict[str, str]:
        """Return the canonical hook events managed by an IDE adapter.

        ``MANAGED_HOOK_EVENTS_BY_IDE`` is the single source of truth for the
        required event list. ``IDE_CONFIGS`` supplies only the host-specific
        command schema and response details. Values identify the ownership
        category and are intentionally stable for diagnostic callers.
        """
        config = self.IDE_CONFIGS.get(ide_type, {})
        if config.get("mcp_only"):
            return {}
        if config.get("plugin_file"):
            return {"plugin": "plugin"}
        if config.get("extension_file"):
            return {"extension": "extension"}
        if config.get("extension_based"):
            return {"extension": "extension"}
        managed_events = MANAGED_HOOK_EVENTS_BY_IDE.get(ide_type)
        if managed_events is not None:
            kind = (
                "script"
                if config.get("script_based")
                or ide_type in ("cline", "zoocode", "kiro")
                else "event"
            )
            return {name: kind for name in managed_events}

        # Preserve a useful fallback for third-party/test configurations that
        # are supplied dynamically rather than registered in the manifest.
        hooks = config.get("hooks", {})
        if ide_type in ("windsurf", "augment", "crush"):
            hooks = hooks.get("hooks", hooks)
        if ide_type == "gemini":
            gemini_hooks = hooks.get("hooks", hooks)
            if isinstance(gemini_hooks, dict):
                return {str(event): "event" for event in gemini_hooks if event}
            return {}
        return {
            str(name): "event"
            for name in hooks
            if isinstance(name, str) and name != "version"
        }

    @staticmethod
    def _contains_owned_command(value: Any) -> bool:
        """Return whether a nested hook value contains an AI Guardian command."""
        if isinstance(value, dict):
            return any(
                IDESetup._contains_owned_command(item) for item in value.values()
            )
        if isinstance(value, list):
            return any(IDESetup._contains_owned_command(item) for item in value)
        return isinstance(value, str) and _is_ai_guardian_command(value)

    @staticmethod
    def _contains_current_command(value: Any, ide_type: str) -> bool:
        """Return whether an owned command targets the current adapter."""
        if isinstance(value, dict):
            return any(
                IDESetup._contains_current_command(item, ide_type)
                for item in value.values()
            )
        if isinstance(value, list):
            return any(
                IDESetup._contains_current_command(item, ide_type) for item in value
            )
        return (
            isinstance(value, str)
            and _is_ai_guardian_command(value)
            and f"--ide {ide_type}" in value
        )

    @staticmethod
    def _installed_hook_map(config: Dict[str, Any], ide_type: str) -> Dict[str, Any]:
        """Normalize an installed config to the manifest's event map.

        The managed event manifest is shared across setup and verification,
        while each host uses a different JSON shape.  Keeping this schema
        normalization here prevents individual adapter branches from growing
        their own, potentially divergent event lists.
        """
        installed_hooks: Any = config.get("hooks", {})
        if ide_type == "copilot":
            installed_hooks = config
        elif ide_type == "gemini":
            installed_hooks = (
                installed_hooks if isinstance(installed_hooks, dict) else {}
            )
        elif ide_type in ("windsurf", "augment", "crush"):
            if isinstance(installed_hooks, dict):
                installed_hooks = installed_hooks.get("hooks", installed_hooks)
        elif ide_type == "antigravity":
            # Antigravity's hooks.json is keyed by hook name at the document
            # root; only AI Guardian's owned block belongs to this manifest.
            owned = config.get(ANTIGRAVITY_HOOK_NAME, {})
            installed_hooks = owned if isinstance(owned, dict) else {}
        return installed_hooks if isinstance(installed_hooks, dict) else {}

    def verify_hooks_for_ide(
        self,
        ide_type: str,
        scope: str = "user",
        project_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Compare an installed adapter configuration with its hook manifest.

        The result is deliberately JSON-serializable for CLI, tray, and REST
        consumers.  ``events`` maps every expected event to ``healthy``,
        ``missing``, or ``changed``; ``obsolete`` contains only events that
        still contain AI Guardian-owned entries.
        """
        if ide_type == "goose":
            from ai_guardian.setup.goose import verify_goose_hooks

            return verify_goose_hooks(scope, project_dir)
        manifest = self.expected_hook_manifest(ide_type)
        config = self.IDE_CONFIGS.get(ide_type, {})
        result: Dict[str, Any] = {
            "ide": ide_type,
            "config_path": self.get_config_path(
                ide_type, scope=scope, project_dir=project_dir
            ),
            "scope": scope,
            "healthy": True,
            "events": {},
            "obsolete": [],
            "diagnostics": [],
            "upgrade_required": False,
        }
        if (
            config.get("plugin_file")
            or config.get("extension_file")
            or config.get("extension_based")
        ):
            try:
                result["upgrade_required"] = self._typescript_integration_needs_upgrade(
                    ide_type
                )
            except Exception:
                result["upgrade_required"] = False
            if result["upgrade_required"]:
                result["healthy"] = False
        if ide_type == "codex":
            result["config_layers"] = self.get_codex_config_layers()
            result["diagnostics"] = [
                parse_error
                for layer in result["config_layers"]
                for parse_error in (
                    layer.get("parse_error"),
                    layer.get("hooks_parse_error"),
                )
                if parse_error
            ]
            config_path_value = self.get_config_path(
                ide_type, scope=scope, project_dir=project_dir
            )
            target_dir = (
                str(Path(config_path_value).expanduser().parent)
                if config_path_value is not None
                else ""
            )
            if any(
                layer["directory"] == target_dir and layer["inline_hooks"]
                for layer in result["config_layers"]
            ):
                result["diagnostics"].append(
                    "inline hooks are active in the target Codex user layer"
                )
            if result["diagnostics"]:
                result["healthy"] = False
        if config.get("mcp_only"):
            return result

        if ide_type == "pi":
            from ai_guardian.setup.mcp import verify_pi_mcp_extension

            mcp = verify_pi_mcp_extension(scope=scope, project_dir=project_dir)
            mcp_status = str(mcp.get("mcp_status", "missing"))
            healthy_hook_statuses = {
                "healthy",
                "identity_missing",
                "identity_invalid",
                "disabled",
            }
            if mcp_status in healthy_hook_statuses:
                event_status = "healthy"
            elif mcp_status in {"missing", "migration_required"}:
                event_status = "missing"
            else:
                event_status = "changed"
            result["events"]["extension"] = event_status
            result["healthy"] = event_status == "healthy"
            result["hooks_healthy"] = result["healthy"]
            result.update(mcp)
            return result

        if ide_type == "omp":
            hook_path = Path(result["config_path"]).expanduser() / "ai-guardian.ts"
            status = "missing"
            if hook_path.is_file():
                try:
                    source = hook_path.read_text(encoding="utf-8")
                except OSError as exc:
                    result["diagnostics"].append(f"Unable to read OMP hook: {exc}")
                    source = ""
                if (
                    _TYPESCRIPT_VERSION_MARKER in source
                    and 'hook_source: "omp"' in source
                ):
                    status = "healthy"
                elif source:
                    status = "changed"
            for event_name in manifest:
                result["events"][event_name] = status
            result["healthy"] = status == "healthy"
            result["hooks_healthy"] = result["healthy"]
            return result

        path_value = self.get_config_path(
            ide_type, scope=scope, project_dir=project_dir
        )
        if path_value is None:
            return result
        path = Path(path_value).expanduser()
        if config.get("plugin_file"):
            runtime = detect_opencode_runtime() if ide_type == "opencode" else {}
            runtime_generation = runtime.get("generation", "unknown")
            if ide_type == "opencode":
                result["opencode_version"] = runtime.get("version")
                result["opencode_generation"] = runtime_generation
                result["opencode_package"] = runtime.get("package")
            if ide_type == "opencode":
                host_config_path = _resolve_opencode_config()
                host_config, host_config_error = _load_cli_config(host_config_path)
                result["host_config_path"] = str(host_config_path)
                if host_config_error:
                    result["diagnostics"].append(host_config_error)
                elif host_config is not None:
                    schema_error = _opencode_config_schema_error(
                        host_config, host_config_path
                    )
                    if schema_error:
                        result["diagnostics"].append(schema_error)
            plugin_file = path / "ai-guardian.ts"
            bridge_file = path / config.get("bridge_file", "ai-guardian-bridge.ts")
            try:
                content = plugin_file.read_text(encoding="utf-8")
            except OSError:
                content = ""
            plugin_generation = (
                _kilo_plugin_generation(content)
                if ide_type == "kilo"
                else _opencode_plugin_generation(content)
            )
            if (
                ide_type == "opencode"
                and runtime_generation in {"v1", "v2"}
                and plugin_generation in {"v1", "v2"}
                and runtime_generation != plugin_generation
            ):
                result["diagnostics"].append(
                    "OpenCode runtime "
                    f"{runtime_generation} does not match installed plugin "
                    f"{plugin_generation}"
                )
            if ide_type == "opencode":
                result["plugin_generation"] = plugin_generation
                if runtime_generation == "v2":
                    result["plugin_runtime_status"] = "unverified"
            elif ide_type == "kilo":
                result["plugin_generation"] = plugin_generation
                result["plugin_runtime_status"] = "unverified"
                integration = get_ide_integration("kilo")
                required_callbacks = (
                    integration.required_plugin_callbacks
                    if integration is not None
                    else ()
                )
                missing_callbacks = [
                    callback
                    for callback in required_callbacks
                    if f"async '{callback}'" not in content
                ]
                if content and missing_callbacks:
                    result["diagnostics"].append(
                        "Kilo plugin callbacks missing: " + ", ".join(missing_callbacks)
                    )
            if not bridge_file.is_file() or not self.check_hooks_configured(
                path, ide_type
            ):
                status = "missing"
            elif result["diagnostics"]:
                status = "changed"
            elif plugin_generation not in (
                {"v1"} if ide_type == "kilo" else {"v1", "v2"}
            ):
                status = "changed"
            elif not (
                f"--ide {ide_type}" in content
                or f'AI_GUARDIAN_IDE_TYPE: "{ide_type}"' in content
                or f"AI_GUARDIAN_IDE_TYPE: '{ide_type}'" in content
                or f"ideType: '{ide_type}'" in content
                or f'ideType: "{ide_type}"' in content
            ):
                status = "changed"
            else:
                status = "healthy"
            result["events"]["plugin"] = status
            result["healthy"] = status == "healthy" and not result["diagnostics"]
            return result
        if config.get("extension_file"):
            extension_file = path / config["extension_file"]
            try:
                content = extension_file.read_text(encoding="utf-8")
            except OSError:
                content = ""
            if not self.check_hooks_configured(path, ide_type):
                status = "missing"
            elif not (
                f"--ide {ide_type}" in content
                or f'AI_GUARDIAN_IDE_TYPE: "{ide_type}"' in content
                or f"AI_GUARDIAN_IDE_TYPE: '{ide_type}'" in content
                or f"ideType: '{ide_type}'" in content
                or f'ideType: "{ide_type}"' in content
            ):
                status = "changed"
            else:
                status = "healthy"
            result["events"]["extension"] = status
            result["healthy"] = status == "healthy"
            return result
        if config.get("extension_based"):
            ext_file = path / "index.ts"
            bridge_file = path / config.get("bridge_file", "ai-guardian-bridge.ts")
            try:
                content = ext_file.read_text(encoding="utf-8")
            except OSError:
                content = ""
            if not bridge_file.is_file() or "ai-guardian" not in content:
                status = "missing"
            elif not (
                f"--ide {ide_type}" in content
                or f'AI_GUARDIAN_IDE_TYPE: "{ide_type}"' in content
                or f"AI_GUARDIAN_IDE_TYPE: '{ide_type}'" in content
                or f"ideType: '{ide_type}'" in content
                or f'ideType: "{ide_type}"' in content
            ):
                status = "changed"
            else:
                status = "healthy"
            result["events"]["extension"] = status
            result["healthy"] = status == "healthy"
            return result
        if config.get("script_based") or ide_type in ("cline", "zoocode", "kiro"):
            hooks_dir = path if path.is_dir() else path.parent
            for script_name in manifest:
                found = False
                current = False
                candidates = [hooks_dir / script_name]
                if platform.system() == "Windows":
                    candidates.extend(
                        [
                            hooks_dir / f"{script_name}.bat",
                            hooks_dir / f"{script_name}.ps1",
                        ]
                    )
                for candidate in candidates:
                    if candidate.exists():
                        try:
                            content = candidate.read_text(encoding="utf-8")
                            found = "ai-guardian" in content
                            current = f"--ide {ide_type}" in content
                        except OSError:
                            found = False
                            current = False
                    if found:
                        break
                result["events"][script_name] = (
                    "healthy" if current else "changed" if found else "missing"
                )
            result["healthy"] = all(
                status == "healthy" for status in result["events"].values()
            )
            return result

        installed, config_error = _load_cli_config(path)
        if config_error:
            result["diagnostics"].append(config_error)
            installed = {}
        elif installed is None:
            installed = {}

        if isinstance(installed, dict):
            schema_error = _hook_config_schema_error(installed, path, ide_type)
            if schema_error:
                result["diagnostics"].append(schema_error)
            elif ide_type == "gemini" and isinstance(installed.get("hooks"), list):
                result["diagnostics"].append(
                    "Gemini hook settings use the legacy flat format; run setup to migrate them"
                )

        installed_hooks = self._installed_hook_map(installed, ide_type)

        expected_qwen = {}
        if ide_type == "qwen":
            result["hook_runtime_status"] = "unverified"
            result["project_hook_approval"] = (
                "unverified" if scope == "project" else "not-required"
            )
            if installed.get("disableAllHooks") is True:
                result["diagnostics"].append(
                    "Qwen Code hooks are disabled by disableAllHooks"
                )
            if scope == "project":
                user_path = Path(
                    self.get_config_path("qwen") or "~/.qwen/settings.json"
                ).expanduser()
                user_config, user_error = _load_cli_config(user_path)
                if user_error:
                    result["diagnostics"].append(user_error)
                elif user_config and user_config.get("disableAllHooks") is True:
                    result["diagnostics"].append(
                        "Qwen Code user settings disable all hooks"
                    )

            expected_qwen = _substitute_command(
                config["hooks"], _resolve_binary_path(), "qwen"
            )

        for event_name in manifest:
            value = (
                installed_hooks.get(event_name)
                if isinstance(installed_hooks, dict)
                else None
            )
            if not self._contains_owned_command(value):
                status = "missing"
            elif self._contains_current_command(value, ide_type):
                status = "healthy"
            else:
                status = "changed"
            if ide_type == "qwen" and status == "healthy":
                owned_entries = []
                for entry in value if isinstance(value, list) else []:
                    if not isinstance(entry, dict) or not isinstance(
                        entry.get("hooks"), list
                    ):
                        continue
                    owned_handlers = [
                        handler
                        for handler in entry["hooks"]
                        if self._contains_owned_command(handler)
                    ]
                    if owned_handlers:
                        owned_entries.append({**entry, "hooks": owned_handlers})
                if owned_entries != expected_qwen[event_name]:
                    status = "changed"
            result["events"][event_name] = status

        if isinstance(installed_hooks, dict):
            result["obsolete"] = [
                name
                for name, value in installed_hooks.items()
                if name not in manifest and self._contains_owned_command(value)
            ]
        result["healthy"] = (
            all(status == "healthy" for status in result["events"].values())
            and not result["obsolete"]
        )
        if result.get("diagnostics"):
            result["healthy"] = False
        return result

    def _verify_cursor_effective_setup(
        self, project_dir: Optional[str] = None
    ) -> Dict[str, Any]:
        """Verify Cursor's layered hook and MCP configuration.

        Cursor loads matching user and project hook files.  A healthy event in
        either layer is therefore effective for the current workspace, while
        the individual layer results remain available for tray diagnostics.
        """
        layers = self.get_cursor_config_layers(project_dir)
        layer_results = [
            self.verify_hooks_for_ide(
                "cursor", scope=layer["scope"], project_dir=project_dir
            )
            for layer in layers
        ]
        manifest = self.expected_hook_manifest("cursor")
        effective_events = {}
        for event_name in manifest:
            statuses = [
                result.get("events", {}).get(event_name) for result in layer_results
            ]
            if "healthy" in statuses:
                effective_events[event_name] = "healthy"
            elif "changed" in statuses:
                effective_events[event_name] = "changed"
            else:
                effective_events[event_name] = "missing"

        configured_scopes = []
        for layer, result in zip(layers, layer_results):
            layer_events = result.get("events", {})
            if any(
                status != "missing" for status in layer_events.values()
            ) or result.get("obsolete"):
                configured_scopes.append(layer["scope"])

        obsolete = sorted(
            {event for result in layer_results for event in result.get("obsolete", [])}
        )
        diagnostics = [
            str(diagnostic)
            for result in layer_results
            for diagnostic in result.get("diagnostics", [])
        ]
        effective_hooks_healthy = (
            all(status == "healthy" for status in effective_events.values())
            and not obsolete
        )
        user_result = next(
            (
                result
                for layer, result in zip(layers, layer_results)
                if layer.get("scope") == "user"
            ),
            {"events": {}, "healthy": False},
        )
        user_events = user_result.get("events", {})
        if not isinstance(user_events, dict):
            user_events = {}
        user_hooks_healthy = user_result.get("healthy") is True

        from ai_guardian.setup.mcp import verify_cursor_mcp_config

        mcp = verify_cursor_mcp_config(scope="auto", project_dir=project_dir)
        mcp_layers = mcp.get("config_scopes", [])
        if not isinstance(mcp_layers, list):
            mcp_layers = []
        user_mcp: Dict[str, Any] = next(
            (
                layer
                for layer in mcp_layers
                if isinstance(layer, dict) and layer.get("scope") == "user"
            ),
            {},
        )
        user_mcp_installed = user_mcp.get("configured") is True
        effective_scope = "+".join(configured_scopes) or "none"
        combined = {
            "ide": "cursor",
            "config_path": self.get_config_path("cursor", scope="user"),
            "scope": "auto",
            "installation_scope": "user",
            "effective_scope": effective_scope,
            "config_scopes": layer_results,
            # The default health target remains the user/desktop layer so a
            # project file cannot silently change local setup status. Callers
            # that explicitly select ``scope="project"`` receive project-only
            # health from ``verify_ide_setup`` below.
            "healthy": user_hooks_healthy and user_mcp_installed,
            "hooks_healthy": user_hooks_healthy,
            "events": user_events,
            "effective_events": effective_events,
            "obsolete": obsolete,
            "diagnostics": diagnostics,
            "effective_hooks_healthy": effective_hooks_healthy,
            "mcp_config_path": user_mcp.get("config_path", mcp.get("mcp_config_path")),
            "mcp_config_scopes": mcp_layers,
            "mcp_installed": user_mcp_installed,
            "mcp_status": "healthy" if user_mcp_installed else "missing",
            "mcp_registration": mcp.get("mcp_registration", "local"),
            "effective_mcp_installed": mcp.get("mcp_installed", False),
            "effective_mcp_status": mcp.get("mcp_status", "missing"),
        }
        return combined

    def verify_ide_setup(
        self,
        ide_type: str,
        scope: str = "auto",
        project_dir: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Verify hooks and any required global MCP registration for an IDE.

        Hook verification remains available separately because several callers
        need to reason about hook files alone. The tray and persisted IDE setup
        state use this combined result so Codex can report healthy hooks with a
        missing user-level MCP registration as incomplete setup.
        """
        if ide_type == "cursor" and scope == "auto":
            return self._verify_cursor_effective_setup(project_dir)

        verification = self.verify_hooks_for_ide(
            ide_type, scope=scope, project_dir=project_dir
        )

        # Pi's managed extension verifier includes the extension and its
        # global identity state.  Do not merge it through the generic MCP
        # config path, which turns an identity-only condition into a false
        # "needs setup" result for an otherwise healthy extension.
        if ide_type == "pi":
            return verification

        if ide_type == "cursor":
            from ai_guardian.setup.mcp import verify_cursor_mcp_config

            mcp = verify_cursor_mcp_config(scope=scope, project_dir=project_dir)
            combined = dict(verification)
            combined["hooks_healthy"] = verification.get("healthy") is True
            combined.update(
                {
                    "mcp_config_path": mcp.get("mcp_config_path"),
                    "mcp_config_scopes": mcp.get("config_scopes", []),
                    "mcp_installed": mcp.get("mcp_installed", False),
                    "mcp_status": mcp.get("mcp_status", "missing"),
                    "mcp_registration": mcp.get("mcp_registration", "local"),
                }
            )
            if mcp.get("mcp_diagnostic"):
                combined.setdefault("diagnostics", []).append(mcp["mcp_diagnostic"])
            if combined["mcp_status"] == "external":
                # Project-scoped Cursor setup protects Cloud Agent hooks. MCP
                # registration is managed outside the local project files and
                # cannot be verified by this process.
                combined["healthy"] = combined["hooks_healthy"]
            else:
                combined["healthy"] = (
                    combined["hooks_healthy"] and combined["mcp_installed"]
                )
            return combined

        if ide_type == "codex":
            from ai_guardian.setup.mcp import (
                get_codex_mcp_config_path,
                verify_mcp_config,
            )

            hooks_healthy = verification.get("healthy") is True
            mcp_config_path = get_codex_mcp_config_path()
            mcp = verify_mcp_config("codex", scope=scope, project_dir=project_dir)
            mcp_installed = mcp.get("mcp_installed") is True
            combined = dict(verification)
            combined["hooks_healthy"] = hooks_healthy
            combined["mcp_config_path"] = str(mcp_config_path)
            combined["mcp_installed"] = mcp_installed
            combined["mcp_status"] = mcp.get(
                "mcp_status", "healthy" if mcp_installed else "missing"
            )
            combined["mcp_registration"] = mcp.get("mcp_registration", "local")
            if mcp.get("mcp_diagnostic"):
                combined.setdefault("diagnostics", []).append(mcp["mcp_diagnostic"])
            combined["healthy"] = hooks_healthy and mcp_installed
            return combined

        from ai_guardian.ide_registry import get_ide_integration

        integration = get_ide_integration(ide_type)
        if integration is None or not integration.supports_mcp:
            return verification

        from ai_guardian.setup.mcp import verify_mcp_config

        mcp = verify_mcp_config(ide_type, scope=scope, project_dir=project_dir)
        combined = dict(verification)
        combined["hooks_healthy"] = verification.get("healthy") is True
        combined.update(
            {
                "mcp_config_path": mcp.get("mcp_config_path"),
                "mcp_installed": mcp.get("mcp_installed", False),
                "mcp_status": mcp.get("mcp_status", "missing"),
                "mcp_registration": mcp.get("mcp_registration", "local"),
            }
        )
        for key in (
            "mcp_config_scope",
            "mcp_config_source",
            "mcp_target_status",
            "mcp_target_registration_layout",
            "mcp_config_scopes",
            "effective_mcp_scope",
            "effective_mcp_source",
            "effective_mcp_config_path",
            "mcp_registration_layout",
            "mcp_plugin_path",
            "mcp_manifest_path",
            "mcp_marketplace_path",
            "mcp_plugin_name",
            "mcp_host_installation_status",
            "mcp_marketplace_entry",
        ):
            if key in mcp:
                combined[key] = mcp[key]
        if mcp.get("mcp_diagnostic"):
            combined.setdefault("diagnostics", []).append(mcp["mcp_diagnostic"])
        mcp_optional = ide_type == "qwen" or (
            ide_type == "pi" and combined.get("mcp_status") == "disabled"
        )
        combined["healthy"] = combined["hooks_healthy"] and (
            mcp_optional or combined["mcp_installed"] is True
        )
        return combined

    def _remove_obsolete_owned_hooks(
        self, config: Dict[str, Any], ide_type: str
    ) -> List[str]:
        """Remove obsolete AI Guardian entries while retaining other hooks."""
        manifest = self.expected_hook_manifest(ide_type)
        if ide_type == "antigravity":
            hooks = config.get(ANTIGRAVITY_HOOK_NAME, {})
        elif ide_type == "copilot":
            hooks = config
        else:
            hooks = config.get("hooks", {})
        if ide_type in ("windsurf", "augment", "crush") and isinstance(hooks, dict):
            hooks = hooks.get("hooks", hooks)
        if not isinstance(hooks, dict):
            return []

        removed: List[str] = []
        for event_name in list(hooks):
            if event_name in manifest:
                continue
            value = hooks[event_name]
            if not self._contains_owned_command(value):
                continue
            cleaned = self._remove_owned_commands(value)
            if cleaned:
                hooks[event_name] = cleaned
            else:
                del hooks[event_name]
            removed.append(event_name)
        return removed

    def reconcile_hooks_for_ide(
        self,
        ide_type: str,
        dry_run: bool = False,
        *,
        scope: str = "user",
        project_dir: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Bring a drifted IDE adapter back to the current manifest.

        Reconciliation is idempotent: healthy adapters are left untouched.
        A forced setup is used only after verification reports drift, and its
        existing backup/merge behavior protects unrelated user hooks.
        """
        target: Dict[str, Any] = (
            {"scope": scope, "project_dir": project_dir}
            if scope != "user" or project_dir
            else {}
        )
        status = self.verify_hooks_for_ide(ide_type, **target)
        if status["healthy"]:
            name = self.IDE_CONFIGS.get(ide_type, {}).get("name", ide_type)
            return True, f"{name}: hooks already current"
        return self.setup_ide_hooks(ide_type, dry_run=dry_run, force=True, **target)

    def _typescript_artifact_paths(
        self, ide_type: str, config_path: Path
    ) -> List[Path]:
        """Return generated TypeScript files owned by an IDE integration."""
        config = self.IDE_CONFIGS.get(ide_type, {})
        if ide_type in ("pi", "omp"):
            if ide_type == "omp":
                return [config_path / "ai-guardian.ts"]
            paths = [config_path / "ai-guardian" / "index.ts"]
        elif config.get("plugin_file"):
            paths = [config_path / "ai-guardian.ts"]
        elif config.get("extension_file"):
            paths = [config_path / config["extension_file"]]
        elif config.get("extension_based"):
            paths = [config_path / "index.ts"]
        else:
            return []

        bridge_file = config.get("bridge_file")
        if bridge_file:
            paths.append(config_path / bridge_file)
        return paths

    def _expected_typescript_source_hashes(
        self, ide_type: str, config_path: Path
    ) -> List[str]:
        """Return fingerprints for the generated artifacts owned by an IDE."""
        binary_path = _resolve_binary_path()
        if ide_type == "opencode":
            generation = self._opencode_generation(config_path / "ai-guardian.ts")
            plugin_template = (
                _OPENCODE_PLUGIN_V2_TS if generation == "v2" else _OPENCODE_PLUGIN_TS
            )
            templates = [
                plugin_template,
                _render_guardian_command(_AI_GUARDIAN_BRIDGE_TS, binary_path),
            ]
        elif ide_type == "kilo":
            templates = [
                _KILO_PLUGIN_TS,
                _render_guardian_command(_AI_GUARDIAN_BRIDGE_TS, binary_path),
            ]
        elif ide_type == "aiderdesk":
            templates = [
                _AIDERDESK_EXTENSION_TS,
                _render_guardian_command(_AI_GUARDIAN_BRIDGE_TS, binary_path),
            ]
        elif ide_type == "openclaw":
            templates = [
                _OPENCLAW_PLUGIN_TS,
                _render_guardian_command(_AI_GUARDIAN_BRIDGE_TS, binary_path),
            ]
        elif ide_type == "pi":
            templates = [_PI_EXTENSION_TS]
        elif ide_type == "omp":
            templates = [_OMP_HOOK_TS]
        else:
            return []
        return [_typescript_source_fingerprint(template) for template in templates]

    def _typescript_integration_needs_upgrade(self, ide_type: str) -> bool:
        """Return whether an existing TypeScript integration needs regeneration."""
        config = self.IDE_CONFIGS.get(ide_type, {})
        if not (
            config.get("plugin_file")
            or config.get("extension_file")
            or config.get("extension_based")
        ):
            return False

        raw_path = self.get_config_path(ide_type)
        if not raw_path:
            return False
        config_path = Path(raw_path).expanduser()

        # Only repair an integration that the user previously installed. OpenCode
        # V1 auto-discovers local plugin files without requiring a JSON entry, so
        # a generated host file is sufficient evidence for that integration.
        if ide_type == "pi":
            current_path = config_path / "ai-guardian" / "index.ts"
            legacy_path = config_path / "ai-guardian.ts"
            if not current_path.is_file():
                return legacy_path.is_file()
            try:
                current_source = current_path.read_text(encoding="utf-8")
            except OSError:
                return True
            from ai_guardian import __version__

            if (
                legacy_path.is_file()
                or _typescript_source_version(current_source) != __version__
                or _typescript_source_hash(current_source)
                != self._expected_typescript_source_hashes(ide_type, config_path)[0]
                or not (config_path / "ai-guardian" / "package.json").is_file()
            ):
                return True
            from ai_guardian.setup.mcp import verify_pi_mcp_extension

            mcp_status = verify_pi_mcp_extension().get("mcp_status")
            return mcp_status in {"invalid", "executable_changed", "identity_invalid"}
        if ide_type == "opencode":
            plugin_path = config_path / "ai-guardian.ts"
            try:
                plugin_source = plugin_path.read_text(encoding="utf-8")
            except OSError:
                return False
            if "ai-guardian" not in plugin_source:
                return False
            runtime_generation = detect_opencode_runtime().get("generation", "unknown")
            plugin_generation = _opencode_plugin_generation(plugin_source)
            if (
                runtime_generation in {"v1", "v2"}
                and plugin_generation in {"v1", "v2"}
                and runtime_generation != plugin_generation
            ):
                return True
            if _typescript_source_version(
                plugin_source
            ) is None and not self.check_hooks_configured(config_path, ide_type):
                return False
        elif not self.check_hooks_configured(config_path, ide_type):
            return False

        from ai_guardian import __version__

        artifact_paths = self._typescript_artifact_paths(ide_type, config_path)
        expected_hashes = self._expected_typescript_source_hashes(ide_type, config_path)
        for index, artifact_path in enumerate(artifact_paths):
            try:
                content = artifact_path.read_text(encoding="utf-8")
            except OSError:
                return True
            if _typescript_source_version(content) != __version__:
                return True
            if (
                index >= len(expected_hashes)
                or _typescript_source_hash(content) != expected_hashes[index]
            ):
                return True
        return False

    def upgrade_typescript_integrations(self) -> List[Dict[str, Any]]:
        """Regenerate installed TypeScript integrations after a package upgrade.

        Only integrations with an existing AI Guardian artifact are considered;
        ordinary IDE installation directories are never populated implicitly.
        """
        results = []
        for ide_type in self.IDE_CONFIGS:
            try:
                if not self._typescript_integration_needs_upgrade(ide_type):
                    continue
                setup_kwargs: Dict[str, Any] = {"force": True}
                if ide_type == "pi":
                    raw_path = self.get_config_path(ide_type)
                    current_path = (
                        Path(raw_path).expanduser() / "ai-guardian" / "index.ts"
                        if raw_path
                        else None
                    )
                    try:
                        current_source = (
                            current_path.read_text(encoding="utf-8")
                            if current_path is not None
                            else ""
                        )
                    except OSError:
                        current_source = ""
                    setup_kwargs["enable_mcp"] = (
                        "const PI_MCP_ENABLED = false;" not in current_source
                    )
                success, message = self.setup_ide_hooks(ide_type, **setup_kwargs)
                result = {
                    "ide": ide_type,
                    "success": bool(success),
                    "message": message,
                }
                results.append(result)
            except Exception as exc:
                results.append(
                    {
                        "ide": ide_type,
                        "success": False,
                        "message": str(exc),
                    }
                )
        return results

    @classmethod
    def _remove_owned_commands(cls, value: Any) -> Any:
        """Remove owned command leaves from a nested hook value."""
        if isinstance(value, list):
            return [
                cleaned
                for item in value
                if (cleaned := cls._remove_owned_commands(item)) is not None
            ]
        if isinstance(value, dict):
            cleaned = {}
            for key, item in value.items():
                if (
                    key == "command"
                    and isinstance(item, str)
                    and _is_ai_guardian_command(item)
                ):
                    continue
                child = cls._remove_owned_commands(item)
                if child is not None:
                    cleaned[key] = child
            return cleaned or None
        return value

    @classmethod
    def get_ide_for_mcp_client(cls, client_name: str) -> Optional[str]:
        """Reverse-lookup IDE type from an MCP client name.

        Returns the IDE key (e.g. 'claude') or None if no match.
        """
        for ide_type, ide_config in cls.IDE_CONFIGS.items():
            if ide_config.get("mcp_client_name") == client_name:
                return ide_type
        return None

    def verify_gitleaks_installed(self) -> Tuple[bool, str]:
        """
        Check if Gitleaks binary is installed and accessible.

        Returns:
            tuple: (success: bool, message: str)
                - success: True if Gitleaks is installed, False otherwise
                - message: Status message with details or installation instructions
        """
        try:
            result = subprocess.run(
                ["gitleaks", "version"], capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                # Extract version from output (first line typically contains version)
                version_line = (
                    result.stdout.strip().split("\n")[0]
                    if result.stdout
                    else "unknown version"
                )
                return True, f"✓ Gitleaks is installed: {version_line}"
            else:
                return False, "❌ Gitleaks command failed - please reinstall"
        except FileNotFoundError:
            return False, (
                "❌ Gitleaks not found\n"
                "   Install from: https://github.com/gitleaks/gitleaks#installing\n"
                "   Or use: brew install gitleaks (macOS)"
            )
        except subprocess.TimeoutExpired:
            return False, "❌ Gitleaks check timed out - installation may be corrupted"
        except Exception as e:
            return False, f"❌ Error checking Gitleaks: {e}"

    def _secret_scanning_setup_notice(
        self, gitleaks_installed: bool
    ) -> Tuple[str, bool]:
        """Describe whether an installed Gitleaks binary is needed for scanning.

        Returns the user-facing notice and whether no configured scanner is
        available. Configured Python scanners are not imported here: setup must
        not execute user-provided scanner code just to render a status message.
        """
        if gitleaks_installed:
            return "", False

        try:
            config = get_config()
        except Exception:
            logger.warning(
                "Unable to load effective secret-scanning configuration during setup",
                exc_info=True,
            )
            return (
                "\n  ⚠️  WARNING: Setup could not verify whether a configured "
                "secret-scanning engine is available. Check the AI Guardian "
                "configuration before relying on secret scanning.\n",
                False,
            )

        secret_config = config.get("secret_scanning", {})
        if secret_config is None:
            secret_config = {}
        if not isinstance(secret_config, dict):
            return (
                "\n  ⚠️  WARNING: Setup could not verify whether a configured "
                "secret-scanning engine is available. Check the AI Guardian "
                "configuration before relying on secret scanning.\n",
                False,
            )

        if secret_config.get("enabled", True) is False:
            return (
                "\n  Secret scanning is disabled in the effective configuration.\n",
                False,
            )

        from ai_guardian.scanners.engine_builder import ENGINE_PRESETS
        from ai_guardian.scanners.secret_scanning import DEFAULT_ENGINES

        engines = secret_config.get("engines", DEFAULT_ENGINES)
        if not isinstance(engines, list):
            return (
                "\n  ⚠️  WARNING: Setup could not verify whether a configured "
                "secret-scanning engine is available. Check "
                "`secret_scanning.engines` in the AI Guardian configuration.\n",
                False,
            )

        available_engines: List[str] = []
        custom_python_engine_configured = False
        for engine_spec in engines:
            engine_type: Any
            if isinstance(engine_spec, str):
                engine_type = engine_spec
                engine_options = {}
            elif isinstance(engine_spec, dict):
                engine_type = engine_spec.get("type")
                engine_options = engine_spec
            else:
                continue

            if not isinstance(engine_type, str):
                continue

            if engine_type == "toml-patterns":
                available_engines.append("toml-patterns (built-in)")
                continue

            if engine_type == "python":
                custom_python_engine_configured = True
                continue

            if engine_type == "custom":
                binary = engine_options.get("binary")
                if isinstance(binary, str) and shutil.which(binary):
                    available_engines.append("custom scanner")
                continue

            engine_preset = ENGINE_PRESETS.get(engine_type)
            if engine_preset is None:
                continue

            requires_consent = engine_options.get(
                "requires_consent", engine_preset.requires_consent
            )
            if (
                requires_consent
                and not (
                    get_config_dir() / "consent" / f"{engine_type}.consent"
                ).is_file()
            ):
                continue

            binary = engine_options.get("binary", engine_preset.binary)
            is_available: bool
            if engine_type == "gitleaks" and binary == "gitleaks":
                is_available = gitleaks_installed
            else:
                is_available = (
                    isinstance(binary, str) and shutil.which(binary) is not None
                )
            if is_available and engine_type not in available_engines:
                available_engines.append(engine_type)

        if "toml-patterns (built-in)" in available_engines:
            return (
                "\n  ℹ️  Secret scanning remains available through the built-in "
                "`toml-patterns` engine; Gitleaks is optional.\n",
                False,
            )

        if available_engines:
            return (
                "\n  ℹ️  Secret scanning remains available through at least one "
                "configured engine; Gitleaks is optional.\n",
                False,
            )

        if custom_python_engine_configured:
            return (
                "\n  ⚠️  WARNING: Setup cannot verify the configured custom Python "
                "scanner without loading its code. Confirm that scanner is "
                "available before relying on secret scanning.\n",
                False,
            )

        return (
            "\n  ⚠️  WARNING: No configured secret-scanning engine is available. "
            "Secret scanning will not run until an engine is installed or "
            "`secret_scanning.engines` is updated to select an available scanner.\n",
            True,
        )

    def detect_ide(self) -> Optional[str]:
        """
        Auto-detect installed IDE using shared local installation evidence.

        Returns:
            str or None: Detected IDE type or None if none or multiple are found
        """
        detected_ides = self.list_detected_ides()

        if not detected_ides:
            return None
        elif len(detected_ides) == 1:
            return detected_ides[0]
        else:
            # Multiple IDEs detected - return None to prompt user
            return None

    def list_detected_ides(self) -> List[str]:
        """
        List all detected IDEs.

        Returns:
            list: List of detected IDE types
        """
        return self.list_installed_ides()

    def _ide_has_install_evidence(self, ide_type: str) -> bool:
        """Return whether an IDE has recognizable local installation evidence."""
        if ide_type == "goose" and platform.system() == "Windows":
            return False

        integration = get_ide_integration(ide_type)
        if (
            integration is not None
            and integration.cli_capable
            and any(
                shutil.which(executable) for executable in integration.cli_executables
            )
        ):
            return True

        raw_path = self.get_config_path(ide_type)
        if not raw_path:
            return False

        config_path = Path(raw_path).expanduser()

        if ide_type == "goose":
            from ai_guardian.goose_support import goose_config_dir, goose_hook_path

            return (
                config_path.is_file()
                or goose_hook_path("project").is_file()
                or (goose_config_dir() / "config.yaml").is_file()
            )

        if ide_type == "cursor":
            return any(
                self._cursor_layer_has_install_evidence(layer)
                for layer in self.get_cursor_config_layers()
            )

        # Crush's project root and empty config directories are not evidence.
        if ide_type == "crush":
            return config_path.is_file()

        if ide_type == "pi":
            agent_dir = config_path.parent
            return (
                any(
                    (agent_dir / filename).is_file()
                    for filename in ("settings.json", "mcp.json")
                )
                or (config_path / "ai-guardian" / "index.ts").is_file()
                or (config_path / "ai-guardian.ts").is_file()
            )

        if ide_type == "omp":
            agent_dir = config_path.parent.parent
            if any(
                (agent_dir / filename).is_file()
                for filename in ("config.yml", "models.yml", "mcp.json")
            ):
                return True

        if ide_type == "chatgpt":
            from ai_guardian.setup.mcp import chatgpt_plugin_has_install_evidence

            return chatgpt_plugin_has_install_evidence()

        ide_config = self.IDE_CONFIGS.get(ide_type, {})
        if ide_config.get("config_filename") or config_path.suffix:
            return config_path.is_file()

        # Kiro's user MCP settings may outlive the application. Unlike its CLI
        # or project hook scripts, those settings alone are not install evidence.
        if ide_type != "kiro" and self._mcp_config_exists(ide_type):
            return True

        if ide_config.get("plugin_file"):
            return (config_path / "ai-guardian.ts").is_file()
        if ide_config.get("extension_file"):
            return (config_path / ide_config["extension_file"]).is_file()
        if ide_config.get("extension_based"):
            return (config_path / "index.ts").is_file()
        if ide_config.get("script_based"):
            manifest = self.expected_hook_manifest(ide_type)
            return any((config_path / name).is_file() for name in manifest)

        return False

    def list_installed_ides(self) -> List[str]:
        """List IDEs with evidence of an actual local installation.

        This companion to :meth:`list_detected_ides` is used by user-facing
        setup notifications and Doctor. It accepts registered CLI executables,
        real configuration files, or IDE-specific installation artifacts instead
        of empty directories. Kiro's user MCP settings alone are not evidence.
        Presence does not imply AI Guardian protection; hook and MCP
        verification checks that separately.
        """
        return [
            ide_type
            for ide_type in self.IDE_CONFIGS
            if self._ide_has_install_evidence(ide_type)
        ]

    def backup_config(self, config_path: Path) -> Optional[Path]:
        """
        Create a byte-for-byte backup of an existing config file.

        Args:
            config_path: Path to config file

        Returns:
            Path or None: Path to backup file, or None when the file is
                missing or the backup could not be created.  Callers that are
                about to replace an existing file must stop when this returns
                None and ``_last_backup_error`` is set.
        """
        self._last_backup_error = None
        backup_path, error = _create_config_backup(config_path)
        self._last_backup_error = error
        if error:
            print(error, file=sys.stderr)
        return backup_path

    def _backup_before_write(
        self, config_path: Path, operation: str = "Setup"
    ) -> Tuple[bool, Optional[Path], Optional[str]]:
        """Back up an existing host config before a setup write."""
        if not config_path.exists():
            return True, None, None

        backup_path = self.backup_config(config_path)
        if backup_path is None:
            error = self._last_backup_error or (
                f"Unable to create backup for existing configuration {config_path}"
            )
            message = f"{operation} stopped before modifying {config_path}: {error}"
            return False, None, message

        print(f"✓ Backup created: {backup_path}", file=sys.stderr)
        return True, backup_path, None

    def merge_hooks(
        self, existing_config: Dict, ai_guardian_hooks: Dict, ide_type: str
    ) -> Tuple[Dict, List[str]]:
        """
        Merge ai-guardian hooks into existing config, ensuring ai-guardian is first.

        CRITICAL: ai-guardian MUST be first in PostToolUse for log mode warning visibility.
        Recommended first in UserPromptSubmit/PreToolUse for consistency.

        Args:
            existing_config: Existing IDE configuration
            ai_guardian_hooks: AI Guardian hooks to add
            ide_type: IDE type ('claude' or 'cursor')

        Returns:
            tuple: (merged_config: dict, warnings: list of str)
                - merged_config: Updated configuration
                - warnings: List of warning messages if multiple hooks detected
        """
        warnings = []

        if ide_type == "claude":
            # Claude Code: merge into hooks section
            if "hooks" not in existing_config:
                existing_config["hooks"] = {}

            for hook_name in self.expected_hook_manifest("claude"):
                if hook_name not in ai_guardian_hooks:
                    continue

                # Get or create the hook type array
                if hook_name not in existing_config["hooks"]:
                    existing_config["hooks"][hook_name] = []

                # Find or create the "*" matcher entry
                hook_list = existing_config["hooks"][hook_name]
                star_matcher = None
                star_matcher_idx = -1

                for idx, entry in enumerate(hook_list):
                    if isinstance(entry, dict) and entry.get("matcher") == "*":
                        star_matcher = entry
                        star_matcher_idx = idx
                        break

                # If no "*" matcher exists, create it from ai_guardian_hooks
                if star_matcher is None:
                    # Use the template from ai_guardian_hooks
                    existing_config["hooks"][hook_name] = ai_guardian_hooks[hook_name]
                    continue

                # Get or create hooks array within the matcher
                if "hooks" not in star_matcher:
                    star_matcher["hooks"] = []

                hooks_array = star_matcher["hooks"]

                # Find other hooks (not ai-guardian)
                ai_guardian_exists = False
                other_hooks = []

                for idx, hook in enumerate(hooks_array):
                    if isinstance(hook, dict) and _is_ai_guardian_command(
                        hook.get("command", "")
                    ):
                        ai_guardian_exists = True
                    else:
                        other_hooks.append(hook)

                # Always use the ai-guardian hook from template for consistency
                template_matcher = ai_guardian_hooks[hook_name][0]
                ai_guardian_hook = template_matcher["hooks"][0]

                # Check if there are other hooks (warn user about ordering)
                if other_hooks:
                    hook_names = []
                    for h in other_hooks:
                        if isinstance(h, dict):
                            cmd = h.get("command", "unknown")
                            hook_names.append(cmd)

                    warnings.append(
                        f"⚠️  {hook_name}: Found other hooks [{', '.join(hook_names)}]. "
                        f"ai-guardian has been placed first to ensure warnings display correctly."
                    )

                # Rebuild hooks array with ai-guardian first
                star_matcher["hooks"] = [ai_guardian_hook] + other_hooks
                existing_config["hooks"][hook_name][star_matcher_idx] = star_matcher

            return existing_config, warnings

        elif ide_type == "cursor":
            # Cursor: merge hooks at top level
            if "hooks" not in existing_config:
                existing_config["hooks"] = {}

            # Ensure version is set
            if "version" not in existing_config:
                existing_config["version"] = 1

            # Merge all Cursor hooks, preserving other extensions' hooks
            for hook_name in self.expected_hook_manifest("cursor"):
                if hook_name not in ai_guardian_hooks:
                    continue
                if hook_name not in existing_config["hooks"]:
                    existing_config["hooks"][hook_name] = []

                hook_list = existing_config["hooks"][hook_name]
                other_hooks = [
                    h
                    for h in hook_list
                    if not (
                        isinstance(h, dict)
                        and _is_ai_guardian_command(h.get("command", ""))
                    )
                ]
                ag_hook = ai_guardian_hooks[hook_name][0]
                if other_hooks:
                    hook_names = [
                        h.get("command", "unknown")
                        for h in other_hooks
                        if isinstance(h, dict)
                    ]
                    warnings.append(
                        f"⚠️  {hook_name}: Found other hooks [{', '.join(hook_names)}]. "
                        f"ai-guardian has been placed first to ensure warnings display correctly."
                    )
                existing_config["hooks"][hook_name] = [ag_hook] + other_hooks

            return existing_config, warnings

        elif ide_type == "grok":
            if not isinstance(existing_config.get("hooks"), dict):
                existing_config["hooks"] = {}

            for hook_name in self.expected_hook_manifest("grok"):
                template_entries = ai_guardian_hooks.get(hook_name, [])
                if not isinstance(template_entries, list):
                    continue
                current_entries = existing_config["hooks"].get(hook_name, [])
                if not isinstance(current_entries, list):
                    current_entries = []
                other_hooks = [
                    entry
                    for entry in current_entries
                    if not self._contains_owned_command(entry)
                ]
                if other_hooks:
                    warnings.append(
                        f"⚠️  {hook_name}: Found other hooks. ai-guardian has been "
                        "placed first."
                    )
                existing_config["hooks"][hook_name] = template_entries + other_hooks

            return existing_config, warnings

        elif ide_type == "codex":
            # Codex: same nested structure as Claude Code (hooks.json). Keep
            # every existing matcher group because Codex loads all matching
            # groups from every active configuration layer.
            if "hooks" not in existing_config:
                existing_config["hooks"] = {}

            if not isinstance(existing_config["hooks"], dict):
                existing_config["hooks"] = {}

            for hook_name in self.expected_hook_manifest("codex"):
                template_entries = ai_guardian_hooks.get(hook_name)
                if not isinstance(template_entries, list) or not template_entries:
                    continue

                template_entry = deepcopy(template_entries[0])
                target_matcher = template_entry.get("matcher")
                hook_list = existing_config["hooks"].get(hook_name, [])
                if not isinstance(hook_list, list):
                    hook_list = []

                other_hook_names = []
                for entry in hook_list:
                    if not isinstance(entry, dict):
                        continue
                    handlers = entry.get("hooks", [])
                    if not isinstance(handlers, list):
                        continue
                    for handler in handlers:
                        if isinstance(handler, dict) and not _is_ai_guardian_command(
                            handler.get("command", "")
                        ):
                            other_hook_names.append(handler.get("command", "unknown"))

                if other_hook_names:
                    warnings.append(
                        f"⚠️  {hook_name}: Found other hooks "
                        f"[{', '.join(other_hook_names)}]. "
                        "ai-guardian has been placed first to ensure warnings "
                        "display correctly."
                    )

                remaining_entries = []
                matched_entry = None
                for entry in hook_list:
                    if (
                        isinstance(entry, dict)
                        and entry.get("matcher") == target_matcher
                        and matched_entry is None
                    ):
                        matched_entry = deepcopy(entry)
                        existing_handlers = matched_entry.get("hooks", [])
                        if not isinstance(existing_handlers, list):
                            existing_handlers = []
                        matched_entry["hooks"] = [
                            handler
                            for handler in existing_handlers
                            if not (
                                isinstance(handler, dict)
                                and _is_ai_guardian_command(handler.get("command", ""))
                            )
                        ]
                        matched_entry["hooks"].insert(
                            0, deepcopy(template_entry["hooks"][0])
                        )
                        remaining_entries.append(matched_entry)
                    else:
                        cleaned = self._remove_owned_commands(entry)
                        if cleaned is not None:
                            remaining_entries.append(cleaned)

                if matched_entry is None:
                    remaining_entries.insert(0, template_entry)

                existing_config["hooks"][hook_name] = remaining_entries

            return existing_config, warnings

        elif ide_type == "windsurf":
            if "hooks" not in existing_config:
                existing_config["hooks"] = {}

            windsurf_events = self.expected_hook_manifest("windsurf")
            template_hooks = ai_guardian_hooks.get("hooks", ai_guardian_hooks)
            for event_name in windsurf_events:
                if event_name in template_hooks:
                    existing_config["hooks"][event_name] = template_hooks[event_name]

            return existing_config, warnings

        elif ide_type in ("gemini", "qwen"):
            current_hooks = existing_config.get("hooks", {})
            if ide_type == "gemini" and isinstance(current_hooks, list):
                # Migrate the former flat event/command entries while keeping
                # unrelated command hooks intact in Gemini's current grouped
                # event format.
                migrated_hooks: Dict[str, List[Dict[str, Any]]] = {}
                for legacy in current_hooks:
                    if not isinstance(legacy, dict) or not isinstance(
                        legacy.get("event"), str
                    ):
                        warnings.append(
                            "⚠️  A legacy Gemini hook entry without an event "
                            "could not be migrated."
                        )
                        continue
                    if _is_ai_guardian_command(legacy.get("command", "")):
                        continue
                    event_name = legacy["event"]
                    hook_definition: Dict[str, Any] = {}
                    for key in ("matcher", "sequential"):
                        if key in legacy:
                            hook_definition[key] = deepcopy(legacy[key])
                    handler = {
                        key: deepcopy(legacy[key])
                        for key in ("type", "command", "name", "timeout", "description")
                        if key in legacy
                    }
                    if isinstance(handler.get("command"), str):
                        handler.setdefault("type", "command")
                    hook_definition["hooks"] = [handler] if handler else []
                    migrated_hooks.setdefault(event_name, []).append(hook_definition)
                current_hooks = migrated_hooks
            elif not isinstance(current_hooks, dict):
                warnings.append(
                    "⚠️  The existing Gemini hooks value was not an object; "
                    "AI Guardian hooks were installed in a new event map."
                )
                current_hooks = {}
            existing_config["hooks"] = current_hooks

            managed_events = self.expected_hook_manifest(ide_type)
            template_hooks = (
                ai_guardian_hooks
                if ide_type == "qwen"
                else ai_guardian_hooks.get("hooks", {})
            )
            if not isinstance(template_hooks, dict):
                template_hooks = {}
            for event_name in managed_events:
                template_entries = template_hooks.get(event_name, [])
                if not isinstance(template_entries, list):
                    continue
                current_entries = existing_config["hooks"].get(event_name, [])
                if not isinstance(current_entries, list):
                    current_entries = []
                other_entries = []
                for entry in current_entries:
                    if isinstance(entry, dict) and isinstance(entry.get("hooks"), list):
                        remaining_handlers = [
                            handler
                            for handler in entry["hooks"]
                            if not self._contains_owned_command(handler)
                        ]
                        if len(remaining_handlers) != len(entry["hooks"]):
                            if not remaining_handlers:
                                continue
                            cleaned_entry = deepcopy(entry)
                            cleaned_entry["hooks"] = remaining_handlers
                            other_entries.append(cleaned_entry)
                            continue
                    cleaned = self._remove_owned_commands(entry)
                    if cleaned is not None:
                        other_entries.append(cleaned)
                if other_entries:
                    warnings.append(
                        f"⚠️  {event_name}: Found other hooks. ai-guardian has been "
                        "placed first to ensure warnings display correctly."
                    )
                existing_config["hooks"][event_name] = (
                    deepcopy(template_entries) + other_entries
                )
            return existing_config, warnings

        elif ide_type == "augment":
            if "hooks" not in existing_config:
                existing_config["hooks"] = {}

            template_hooks = ai_guardian_hooks.get("hooks", ai_guardian_hooks)
            for hook_name in self.expected_hook_manifest("augment"):
                if hook_name not in template_hooks:
                    continue

                if hook_name not in existing_config["hooks"]:
                    existing_config["hooks"][hook_name] = []

                hook_list = existing_config["hooks"][hook_name]
                template_entry = template_hooks[hook_name][0]
                target_matcher = template_entry.get("matcher")

                matched_entry = None
                matched_idx = -1
                for idx, entry in enumerate(hook_list):
                    if (
                        isinstance(entry, dict)
                        and entry.get("matcher") == target_matcher
                    ):
                        matched_entry = entry
                        matched_idx = idx
                        break

                if matched_entry is None:
                    existing_config["hooks"][hook_name] = template_hooks[hook_name]
                    continue

                if "hooks" not in matched_entry:
                    matched_entry["hooks"] = []

                hooks_array = matched_entry["hooks"]
                other_hooks_list = []
                for hook in hooks_array:
                    if isinstance(hook, dict) and _is_ai_guardian_command(
                        hook.get("command", "")
                    ):
                        continue
                    other_hooks_list.append(hook)

                ai_guardian_hook = template_entry["hooks"][0]

                if other_hooks_list:
                    hook_names = [
                        h.get("command", "unknown")
                        for h in other_hooks_list
                        if isinstance(h, dict)
                    ]
                    warnings.append(
                        f"⚠️  {hook_name}: Found other hooks [{', '.join(hook_names)}]. "
                        f"ai-guardian has been placed first to ensure warnings display correctly."
                    )

                matched_entry["hooks"] = [ai_guardian_hook] + other_hooks_list
                existing_config["hooks"][hook_name][matched_idx] = matched_entry

            return existing_config, warnings

        elif ide_type == "antigravity":
            # hooks.json is keyed by hook name; ai-guardian owns its own key,
            # so other tools' hooks are left untouched.
            template_hooks = ai_guardian_hooks.get("hooks", ai_guardian_hooks)
            template_hooks = _tag_antigravity_events(template_hooks)
            for hook_name, hook_spec in template_hooks.items():
                existing_config[hook_name] = hook_spec

            other_names = [
                name
                for name in existing_config
                if name not in template_hooks
                and isinstance(existing_config[name], dict)
            ]
            if other_names:
                warnings.append(
                    f"⚠️  Found other hooks [{', '.join(other_names)}]. "
                    f"Antigravity merges same-event hooks in unspecified order — "
                    f"ai-guardian warnings may not display first."
                )

            return existing_config, warnings

        elif ide_type == "crush":
            if "hooks" not in existing_config:
                existing_config["hooks"] = {}

            template_hooks = ai_guardian_hooks.get("hooks", ai_guardian_hooks)
            for event_name in self.expected_hook_manifest("crush"):
                if event_name not in template_hooks:
                    continue
                if event_name not in existing_config["hooks"]:
                    existing_config["hooks"][event_name] = []

                hook_list = existing_config["hooks"][event_name]
                other_hooks = [
                    h
                    for h in hook_list
                    if not (
                        isinstance(h, dict)
                        and _is_ai_guardian_command(h.get("command", ""))
                    )
                ]
                ag_hook = template_hooks[event_name][0]
                if other_hooks:
                    hook_names = [
                        h.get("command", "unknown")
                        for h in other_hooks
                        if isinstance(h, dict)
                    ]
                    warnings.append(
                        f"⚠️  {event_name}: Found other hooks [{', '.join(hook_names)}]. "
                        f"ai-guardian has been placed first to ensure warnings display correctly."
                    )
                existing_config["hooks"][event_name] = [ag_hook] + other_hooks

            return existing_config, warnings

        return existing_config, warnings

    def check_hooks_configured(self, config_path: Path, ide_type: str) -> bool:
        """
        Check if ai-guardian hooks are already configured.

        Args:
            config_path: Path to IDE config file
            ide_type: IDE type ('claude' or 'cursor')

        Returns:
            bool: True if hooks already configured
        """
        try:
            if not config_path.exists():
                return False

            ide_config = self.IDE_CONFIGS.get(ide_type, {})

            # Pi's managed extension owns a subdirectory under the host
            # discovery path.  Keep legacy flat artifacts recognizable so a
            # normal setup run can migrate them without overwriting them as if
            # they were current.
            if ide_type == "pi":
                extension_dir = config_path / "ai-guardian"
                index_path = extension_dir / "index.ts"
                if not index_path.is_file():
                    return False
                try:
                    content = index_path.read_text(encoding="utf-8")
                except OSError:
                    return False
                return (
                    "ai-guardian" in content
                    and "PI_MCP_ENABLED" in content
                    and (extension_dir / "package.json").is_file()
                )

            # OpenCode V1 uses explicit plugin registration. V2 discovers the
            # generated plugin directly from the local plugins directory.
            if ide_config.get("plugin_file"):
                plugin_file = config_path / "ai-guardian.ts"
                if not plugin_file.exists():
                    return False
                try:
                    content = plugin_file.read_text(encoding="utf-8")
                    if "ai-guardian" not in content:
                        return False
                except Exception:
                    return False
                if ide_type == "kilo":
                    return (
                        _kilo_plugin_generation(content) == "v1"
                        and "ideType: 'kilo'" in content
                        and (config_path / ide_config["bridge_file"]).is_file()
                    )
                plugin_generation = _opencode_plugin_generation(content)
                runtime_generation = detect_opencode_runtime().get(
                    "generation", "unknown"
                )
                if (
                    runtime_generation in {"v1", "v2"}
                    and plugin_generation in {"v1", "v2"}
                    and runtime_generation != plugin_generation
                ):
                    return False
                if ide_type == "kilo":
                    return True
                if plugin_generation == "v2":
                    # OpenCode V2 auto-discovers direct TypeScript files from
                    # this plugins directory. Its configured plugin entries
                    # are package directories, not individual files.
                    return True
                config_file = _resolve_opencode_config()
                if not config_file.exists():
                    return False
                cfg, config_error = _load_cli_config(config_file)
                if config_error or cfg is None:
                    return False
                registration_key = "plugins" if plugin_generation == "v2" else "plugin"
                registered_plugins = cfg.get(registration_key, [])
                if not isinstance(registered_plugins, list):
                    return False
                return str(plugin_file) in registered_plugins

            if ide_config.get("extension_file"):
                extension_file = config_path / ide_config["extension_file"]
                if not extension_file.exists():
                    return False
                try:
                    content = extension_file.read_text(encoding="utf-8")
                    return "ai-guardian" in content
                except OSError:
                    return False

            # Extension-based hooks (AiderDesk, OpenClaw): check directory for index.ts
            if ide_config.get("extension_based"):
                ext_dir = config_path if config_path.is_dir() else config_path.parent
                index_path = ext_dir / "index.ts"
                if index_path.exists():
                    try:
                        content = index_path.read_text(encoding="utf-8")
                        if "ai-guardian" in content:
                            return True
                    except Exception:
                        pass  # intentionally silent — best-effort operation
                return False

            # Script-based hooks (Cline, ZooCode, Kiro): check directory for scripts
            if ide_type in ("cline", "zoocode", "kiro"):
                hooks_dir = config_path if config_path.is_dir() else config_path.parent
                ide_config = self.IDE_CONFIGS.get(ide_type, {})
                configured = set()
                managed_scripts = self.expected_hook_manifest(ide_type)
                for script_name in managed_scripts:
                    candidates = [hooks_dir / script_name]
                    if platform.system() == "Windows":
                        candidates.append(hooks_dir / f"{script_name}.bat")
                        candidates.append(hooks_dir / f"{script_name}.ps1")
                    for script_path in candidates:
                        if script_path.exists():
                            try:
                                content = script_path.read_text(encoding="utf-8")
                                if "ai-guardian" in content:
                                    configured.add(script_name)
                                    break
                            except Exception:
                                pass  # intentionally silent — best-effort operation
                return len(configured) == len(managed_scripts)

            config, config_error = _load_cli_config(config_path)
            if config_error or config is None:
                return False
            if config.get("disableAllHooks") is True:
                return False

            manifest = self.expected_hook_manifest(ide_type)
            if manifest:
                installed_hooks = self._installed_hook_map(config, ide_type)
                return all(
                    self._contains_owned_command(installed_hooks.get(event_name))
                    for event_name in manifest
                )

            return False

        except Exception:
            return False

    def _setup_script_based_hooks(
        self,
        ide_type: str,
        ide_config: Dict,
        hooks_dir: Path,
        dry_run: bool = False,
    ) -> Tuple[bool, str]:
        """
        Setup script-based hooks (Cline, ZooCode).

        Creates executable scripts in the hooks directory instead of merging
        into a JSON config file.

        Args:
            ide_type: IDE type ('cline' or 'zoocode')
            ide_config: IDE configuration from IDE_CONFIGS
            hooks_dir: Path to hooks directory
            dry_run: If True, show what would be changed without applying

        Returns:
            tuple: (success: bool, message: str)
        """
        ide_name = ide_config["name"]
        hook_scripts = tuple(self.expected_hook_manifest(ide_type))
        is_windows = platform.system() == "Windows"

        abs_path = _resolve_binary_path()
        cmd = f"{abs_path} --ide {ide_type}"

        if is_windows:
            script_content = f"@echo off\r\n{cmd}\r\n"
        else:
            script_content = ide_config.get(
                "script_content", "#!/bin/sh\nai-guardian\n"
            )
            script_content = script_content.replace("ai-guardian", cmd, 1)

        if dry_run:
            message = f"[DRY RUN] Would configure {ide_name} hooks at {hooks_dir}:\n"
            for script_name in hook_scripts:
                fname = f"{script_name}.bat" if is_windows else script_name
                message += f"  Create: {hooks_dir / fname}\n"
            message += f"  Script content:\n    {script_content.strip()}\n"
            return True, message

        hooks_dir.mkdir(parents=True, exist_ok=True)

        created = []
        for script_name in hook_scripts:
            fname = f"{script_name}.bat" if is_windows else script_name
            script_path = hooks_dir / fname
            script_path.write_text(script_content, encoding="utf-8")
            if not is_windows:
                script_path.chmod(0o755)
            created.append(fname)

        gitleaks_installed, gitleaks_message = self.verify_gitleaks_installed()
        scanner_notice, no_scanner_available = self._secret_scanning_setup_notice(
            gitleaks_installed
        )

        message = f"✓ Successfully configured {ide_name} hooks at {hooks_dir}\n"
        message += f"  Created scripts: {', '.join(created)}\n"
        message += f"\n  {gitleaks_message}\n"

        message += scanner_notice

        message += "\n  Next steps:\n"
        step = 1
        if no_scanner_available:
            message += (
                f"  {step}. Install a configured scanner or update "
                "`secret_scanning.engines` to select an available scanner\n"
            )
            step += 1
        message += f"  {step}. Restart {ide_name} for changes to take effect\n"

        return True, message

    @staticmethod
    def _strip_jsonc_comments(text: str) -> str:
        """Strip single-line (//) and multi-line (/* */) comments from JSONC.

        Quote-aware: skips // and /* inside JSON string literals.
        Delegates to setup_utils._strip_jsonc_comments.
        """
        return _strip_jsonc_comments(text)

    @staticmethod
    def _opencode_generation(plugin_file: Optional[Path] = None) -> str:
        """Select OpenCode's plugin generation without losing an existing V2 setup."""
        runtime = detect_opencode_runtime()
        generation = runtime.get("generation")
        if generation in {"v1", "v2"}:
            return generation

        if plugin_file is not None and plugin_file.is_file():
            try:
                generation = _opencode_plugin_generation(
                    plugin_file.read_text(encoding="utf-8")
                )
            except OSError:
                generation = "unknown"
            if generation in {"v1", "v2"}:
                return generation

        # V1 is the compatibility fallback when the CLI is not installed or
        # cannot report its version.  Existing V2 artifacts are preserved above.
        return "v1"

    def _register_opencode_plugin(
        self,
        plugin_file: Path,
        plugins_dir: Path,
        dry_run: bool = False,
        generation: Optional[str] = None,
        validate_only: bool = False,
    ) -> Optional[str]:
        """Configure OpenCode plugin discovery and clean up stale entries.

        Returns a status message, or None if registration was skipped. When
        ``validate_only`` is true, validate the host configuration without
        changing it.
        """
        config_file = _resolve_opencode_config()
        plugin_path = str(plugin_file)
        generation = generation or self._opencode_generation(plugin_file)
        config_key = "plugins" if generation == "v2" else "plugin"
        alternate_key = "plugin" if config_key == "plugins" else "plugins"

        if dry_run:
            if generation == "v2":
                return (
                    f"  OpenCode V2 auto-discovers plugin files in: {plugins_dir}\n"
                    "  No file entry is added to opencode.json\n"
                )
            return (
                f"  Register plugin in: {config_file} "
                f"(OpenCode {generation}; {config_key})\n"
            )

        config, config_error = _load_cli_config(config_file)
        if config_error:
            return (
                f"OpenCode plugin registration stopped: {config_error}. "
                "Fix the file before rerunning setup."
            )
        if config is None:
            config = {}
        schema_error = _opencode_config_schema_error(config, config_file)
        if schema_error:
            return (
                f"OpenCode plugin registration stopped: {schema_error}. "
                "Fix the file before rerunning setup."
            )

        original_config = dict(config)
        plugins = []
        for key in (config_key, alternate_key):
            entries = config.get(key, [])
            if isinstance(entries, list):
                for entry in entries:
                    if entry not in plugins:
                        plugins.append(entry)
        if generation == "v2":
            if any(
                isinstance(entry, str)
                and entry != plugin_path
                and Path(entry).suffix.lower() == ".ts"
                for entry in plugins
            ):
                return (
                    "OpenCode V2 setup cannot migrate local TypeScript plugin "
                    "file entries automatically. Migrate them explicitly "
                    "before rerunning setup."
                )
            if validate_only:
                return None
            # V2 discovers ai-guardian.ts from plugins_dir. Remove a stale
            # explicit file entry because configured paths must be packages.
            plugins = [entry for entry in plugins if entry != plugin_path]
        elif plugin_path not in plugins:
            plugins.append(plugin_path)
        if validate_only:
            return None
        config.pop(alternate_key, None)
        if generation == "v2" and not plugins:
            config.pop(config_key, None)
        else:
            config[config_key] = plugins
        if config != original_config:
            config_file.parent.mkdir(parents=True, exist_ok=True)
            backup_ok, _, backup_error = self._backup_before_write(
                config_file, operation="OpenCode plugin registration"
            )
            if not backup_ok:
                return backup_error
            config_file.write_text(
                json.dumps(config, indent=2) + "\n", encoding="utf-8"
            )

        return None

    @staticmethod
    def _render_guardian_bridge(binary_path: str) -> str:
        """Render the shared TypeScript bridge with the resolved executable."""
        return _render_typescript_source(
            _render_guardian_command(_AI_GUARDIAN_BRIDGE_TS, binary_path)
        )

    @staticmethod
    def _remove_legacy_opencode_bridge(plugins_dir: Path) -> bool:
        """Remove the generated bridge from OpenCode's old discovery path."""
        legacy_path = plugins_dir / "ai-guardian-bridge.ts"
        if not legacy_path.is_file():
            return False

        content = legacy_path.read_text(encoding="utf-8")
        if _typescript_source_version(content) is None:
            return False

        legacy_path.unlink()
        return True

    def _setup_plugin_file(
        self,
        ide_type: str,
        ide_config: Dict,
        plugins_dir: Path,
        dry_run: bool = False,
        project_dir: Optional[str] = None,
    ) -> Tuple[bool, str]:
        """Setup plugin-file based hooks (OpenCode).

        Drops the host plugin into the IDE's plugins directory, places the
        shared bridge beside the config directory, and configures V1
        registration where required.
        """
        ide_name = ide_config["name"]
        plugin_file = plugins_dir / "ai-guardian.ts"
        bridge_file = plugins_dir / ide_config.get(
            "bridge_file", "ai-guardian-bridge.ts"
        )
        legacy_bridge_file = plugins_dir / "ai-guardian-bridge.ts"
        runtime = detect_opencode_runtime() if ide_type == "opencode" else {}
        generation = (
            "v1"
            if ide_type == "kilo"
            else (
                runtime.get("generation")
                if runtime.get("generation") in {"v1", "v2"}
                else self._opencode_generation(plugin_file)
            )
        )
        version = runtime.get("version")

        if ide_type == "opencode":
            config_diagnostic = _opencode_setup_diagnostic(_resolve_opencode_config())
            if config_diagnostic:
                return False, config_diagnostic

        if dry_run:
            message = f"[DRY RUN] Would configure {ide_name} plugin:\n"
            if ide_type == "opencode":
                detected = f" {version}" if version else " (CLI version unavailable)"
                message += f"  Use OpenCode {generation}{detected} plugin contract\n"
            elif ide_type == "kilo":
                message += (
                    "  Kilo auto-discovers plugin files; no plugin entry is added to "
                    "its JSON/JSONC config\n"
                    "  Generated source declares `chat.message` for prompt scanning "
                    "and `tool.execute.before`/`tool.execute.after` callbacks\n"
                    "  MCP registration is managed separately under `mcp` in that "
                    "config\n"
                    "  Native plugin activation and enforcement remain unverified\n"
                )
            message += f"  Create: {plugin_file}\n"
            message += f"  Create: {bridge_file}\n"
            if ide_type == "opencode" and legacy_bridge_file.is_file():
                message += f"  Remove stale generated bridge: {legacy_bridge_file}\n"
            reg_msg = (
                self._register_opencode_plugin(
                    plugin_file,
                    plugins_dir,
                    dry_run=True,
                    generation=generation,
                )
                if ide_type == "opencode"
                else None
            )
            if reg_msg:
                message += reg_msg
            return True, message

        if ide_type == "kilo" and project_dir:
            try:
                ensure_project_path_no_symlink(
                    plugins_dir / "ai-guardian.ts", project_dir
                )
                ensure_project_path_no_symlink(
                    plugins_dir
                    / ide_config.get("bridge_file", "ai-guardian-bridge.ts"),
                    project_dir,
                )
            except ValueError as exc:
                return False, f"Refusing unsafe Kilo project path: {exc}"

        registration_error = (
            self._register_opencode_plugin(
                plugin_file,
                plugins_dir,
                generation=generation,
                validate_only=True,
            )
            if ide_type == "opencode"
            else None
        )
        if registration_error:
            return False, registration_error

        abs_path = _resolve_binary_path()
        plugin_source = _render_typescript_source(
            _KILO_PLUGIN_TS
            if ide_type == "kilo"
            else (_OPENCODE_PLUGIN_V2_TS if generation == "v2" else _OPENCODE_PLUGIN_TS)
        )
        bridge_source = self._render_guardian_bridge(abs_path)
        if ide_type == "kilo" and project_dir:
            write_project_text_no_symlink(plugin_file, plugin_source, project_dir)
            write_project_text_no_symlink(bridge_file, bridge_source, project_dir)
        else:
            plugins_dir.mkdir(parents=True, exist_ok=True)
            plugin_file.write_text(plugin_source, encoding="utf-8")
            bridge_file.parent.mkdir(parents=True, exist_ok=True)
            bridge_file.write_text(bridge_source, encoding="utf-8")

        registration_error = (
            self._register_opencode_plugin(
                plugin_file, plugins_dir, generation=generation
            )
            if ide_type == "opencode"
            else None
        )
        if registration_error:
            return False, registration_error

        gitleaks_installed, gitleaks_message = self.verify_gitleaks_installed()
        scanner_notice, no_scanner_available = self._secret_scanning_setup_notice(
            gitleaks_installed
        )

        message = f"✓ Successfully configured {ide_name} plugin at {plugin_file}\n"
        message += f"  Created shared bridge: {bridge_file}\n"
        if ide_type == "opencode":
            detected = f" {version}" if version else " (CLI version unavailable)"
            message += f"  OpenCode {generation}{detected} plugin contract selected\n"
            if generation == "v2":
                message += (
                    "  OpenCode V2 auto-discovers this plugin; setup does not "
                    "verify server activation\n"
                )
            if self._remove_legacy_opencode_bridge(plugins_dir):
                message += f"  Removed stale bridge: {legacy_bridge_file}\n"
            elif legacy_bridge_file.is_file():
                message += (
                    "  ⚠️  WARNING: An existing bridge remains in the OpenCode "
                    f"plugin directory: {legacy_bridge_file}\n"
                )
        elif ide_type == "kilo":
            integration = get_ide_integration("kilo")
            validated_version = (
                integration.validated_cli_version if integration is not None else None
            )
            validation_baseline = (
                f"Kilo {validated_version} native synthetic prompt-to-refusal "
                "replacement and Bash post-tool redaction manually confirmed"
                if validated_version
                else "Native synthetic prompt-to-refusal replacement and Bash "
                "post-tool redaction manually confirmed on a versioned baseline"
            )
            message += (
                "  Managed artifact: one auto-discovered plugin; its generated "
                "source declares `chat.message` for prompt scanning plus "
                "`tool.execute.before` and `tool.execute.after` callbacks\n"
                "  Kilo auto-discovers plugins from this directory; no plugin entry "
                "is written to its JSON/JSONC config. MCP registration is managed "
                "separately under `mcp` in that config\n"
                f"  {validation_baseline}; pre-tool enforcement, "
                "post-tool fixed-refusal delivery and broader results remain "
                "unverified\n"
            )
        message += f"\n  {gitleaks_message}\n"

        message += scanner_notice

        message += "\n  Next steps:\n"
        step = 1
        if no_scanner_available:
            message += (
                f"  {step}. Install a configured scanner or update "
                "`secret_scanning.engines` to select an available scanner\n"
            )
            step += 1
        message += f"  {step}. Restart {ide_name} for the plugin to load\n"

        return True, message

    def _setup_extension_based_hooks(
        self,
        ide_type: str,
        ide_config: Dict,
        ext_dir: Path,
        dry_run: bool = False,
    ) -> Tuple[bool, str]:
        """
        Setup extension-based hooks (AiderDesk, OpenClaw).

        Creates a TypeScript extension/plugin and shared bridge that delegate
        to the ai-guardian CLI.

        Args:
            ide_type: IDE type ('aiderdesk', 'openclaw')
            ide_config: IDE configuration from IDE_CONFIGS
            ext_dir: Path to extension directory
            dry_run: If True, show what would be changed without applying

        Returns:
            tuple: (success: bool, message: str)
        """
        ide_name = ide_config["name"]
        index_path = ext_dir / "index.ts"
        package_path = ext_dir / "package.json"
        bridge_path = ext_dir / ide_config.get("bridge_file", "ai-guardian-bridge.ts")

        if dry_run:
            message = f"[DRY RUN] Would configure {ide_name} extension at {ext_dir}:\n"
            message += f"  Create: {index_path}\n"
            message += f"  Create: {package_path}\n"
            message += f"  Create: {bridge_path}\n"
            return True, message

        ext_dir.mkdir(parents=True, exist_ok=True)

        abs_path = _resolve_binary_path()
        if ide_type == "openclaw":
            package_path.write_text(_OPENCLAW_PACKAGE_JSON, encoding="utf-8")
            index_source = _OPENCLAW_PLUGIN_TS
        else:
            package_path.write_text(_AIDERDESK_PACKAGE_JSON, encoding="utf-8")
            index_source = _AIDERDESK_EXTENSION_TS
        index_path.write_text(_render_typescript_source(index_source), encoding="utf-8")
        bridge_path.write_text(self._render_guardian_bridge(abs_path), encoding="utf-8")

        gitleaks_installed, gitleaks_message = self.verify_gitleaks_installed()
        scanner_notice, no_scanner_available = self._secret_scanning_setup_notice(
            gitleaks_installed
        )

        message = f"✓ Successfully configured {ide_name} extension at {ext_dir}\n"
        message += "  Created: index.ts, package.json, ai-guardian-bridge.ts\n"
        message += f"\n  {gitleaks_message}\n"

        message += scanner_notice

        message += "\n  Next steps:\n"
        step = 1
        if no_scanner_available:
            message += (
                f"  {step}. Install a configured scanner or update "
                "`secret_scanning.engines` to select an available scanner\n"
            )
            step += 1
        message += f"  {step}. Run: cd {ext_dir} && npm install\n"
        step += 1
        message += (
            f"  {step}. Restart {ide_name} (extension hot-reloads automatically)\n"
        )

        return True, message

    def _setup_pi_extension(
        self,
        ext_dir: Path,
        dry_run: bool = False,
        enable_mcp: bool = True,
    ) -> Tuple[bool, str]:
        """Install Pi hooks and native MCP registration in one extension."""
        extension_dir = ext_dir / "ai-guardian"
        extension_path = extension_dir / "index.ts"
        package_path = extension_dir / "package.json"
        legacy_path = ext_dir / "ai-guardian.ts"

        if dry_run:
            message = "[DRY RUN] Would configure Pi managed extension:\n"
            message += f"  Create: {extension_path}\n"
            if enable_mcp:
                message += f"  Create: {package_path}\n"
            if legacy_path.is_file():
                message += (
                    f"  Migrate/remove generated legacy extension: {legacy_path}\n"
                )
            return True, message

        migrated_legacy = False
        if legacy_path.is_file():
            try:
                legacy_source = legacy_path.read_text(encoding="utf-8")
            except OSError as exc:
                return False, f"Unable to read legacy Pi extension {legacy_path}: {exc}"
            if _TYPESCRIPT_VERSION_MARKER not in legacy_source:
                return (
                    False,
                    f"Refusing to migrate user-owned Pi extension: {legacy_path}. "
                    "Remove it manually before installing the managed extension.",
                )
            try:
                legacy_path.unlink()
                migrated_legacy = True
            except OSError as exc:
                return (
                    False,
                    f"Unable to remove legacy Pi extension {legacy_path}: {exc}",
                )

        extension_dir.mkdir(parents=True, exist_ok=True)
        abs_path = _resolve_binary_path()
        extension_path.write_text(
            _render_pi_extension_source(enable_mcp, abs_path), encoding="utf-8"
        )
        package_path.write_text(
            _PI_PACKAGE_JSON if enable_mcp else _PI_HOOKS_ONLY_PACKAGE_JSON,
            encoding="utf-8",
        )

        identity_registered = True
        if enable_mcp:
            from ai_guardian.setup.mcp import _register_mcp_identity

            identity_registered = _register_mcp_identity(abs_path)

        gitleaks_installed, gitleaks_message = self.verify_gitleaks_installed()
        scanner_notice, no_scanner_available = self._secret_scanning_setup_notice(
            gitleaks_installed
        )
        message = f"✓ Successfully configured Pi managed extension at {extension_dir}\n"
        message += "  Created: index.ts and package.json\n"
        if migrated_legacy:
            message += f"  Migrated legacy extension: {legacy_path}\n"
        if enable_mcp:
            message += (
                "  MCP server: registered through Pi's native extension API "
                f"for /mcp (Pi {PI_MCP_MIN_VERSION}+ required)\n"
            )
            if not identity_registered:
                message += (
                    "  ⚠️  WARNING: MCP identity registration failed; MCP tools "
                    "will fail closed until setup succeeds.\n"
                )
        message += f"\n  {gitleaks_message}\n"
        message += scanner_notice
        message += "\n  Next steps:\n"
        step = 1
        if no_scanner_available:
            message += (
                f"  {step}. Install a configured scanner or update "
                "`secret_scanning.engines` to select an available scanner\n"
            )
            step += 1
        message += f"  {step}. Restart Pi for the extension to load\n"
        return True, message

    def _setup_single_file_extension(
        self,
        ide_type: str,
        ide_config: Dict,
        ext_dir: Path,
        dry_run: bool = False,
    ) -> Tuple[bool, str]:
        """Install a single-file extension in a host discovery directory."""
        ide_name = ide_config["name"]
        extension_path = ext_dir / ide_config.get("extension_file", "ai-guardian.ts")

        if dry_run:
            return (
                True,
                f"[DRY RUN] Would configure {ide_name} extension:\n"
                f"  Create: {extension_path}\n",
            )

        ext_dir.mkdir(parents=True, exist_ok=True)
        content = _render_guardian_command(
            _render_typescript_source(_PI_EXTENSION_TS), _resolve_binary_path()
        )
        extension_path.write_text(content, encoding="utf-8")

        gitleaks_installed, gitleaks_message = self.verify_gitleaks_installed()
        scanner_notice, no_scanner_available = self._secret_scanning_setup_notice(
            gitleaks_installed
        )
        message = (
            f"✓ Successfully configured {ide_name} extension at {extension_path}\n"
        )
        message += f"\n  {gitleaks_message}\n"
        message += scanner_notice
        message += "\n  Next steps:\n"
        if no_scanner_available:
            message += (
                "  1. Install a configured scanner or update "
                "`secret_scanning.engines` to select an available scanner\n"
            )
            message += (
                "  2. Restart or reload the extension for changes to take effect\n"
            )
        else:
            message += (
                "  1. Restart or reload the extension for changes to take effect\n"
            )
        return True, message

    def _is_setup_already_configured(
        self,
        ide_type: str,
        config_path: Path,
        *,
        scope: str = "user",
        project_dir: Optional[str] = None,
        enable_mcp: bool = True,
    ) -> bool:
        """Return whether setup would require force to replace existing hooks."""
        ide_config = self.IDE_CONFIGS.get(ide_type, {})
        if ide_type == "dummy-agent" or ide_config.get("mcp_only"):
            return False
        if ide_type == "qwen":
            return False
        if ide_type == "omp":
            hook = config_path / "ai-guardian.ts"
            if not hook.is_file():
                return False
            try:
                return _TYPESCRIPT_VERSION_MARKER in hook.read_text(encoding="utf-8")
            except OSError:
                return False

        generated_artifact = (
            ide_config.get("plugin_file")
            or ide_config.get("extension_based")
            or ide_config.get("extension_file")
        )
        if self.expected_hook_manifest(ide_type) and not generated_artifact:
            verification = self.verify_hooks_for_ide(
                ide_type, scope=scope, project_dir=project_dir
            )
            already_configured = not verification.get("diagnostics") and (
                verification.get("healthy") is True
            )
        else:
            already_configured = self.check_hooks_configured(config_path, ide_type)

        if already_configured and ide_type == "pi":
            pi_index = config_path / "ai-guardian" / "index.ts"
            pi_legacy = config_path / "ai-guardian.ts"
            if pi_legacy.is_file() or not pi_index.is_file():
                already_configured = False
            if already_configured:
                try:
                    pi_source = pi_index.read_text(encoding="utf-8")
                except OSError:
                    pi_source = ""
                current_mcp_mode = "const PI_MCP_ENABLED = true;" in pi_source
                if current_mcp_mode != enable_mcp:
                    already_configured = False
                else:
                    from ai_guardian.setup.mcp import verify_pi_mcp_extension

                    mcp_status = verify_pi_mcp_extension(
                        scope=scope, project_dir=project_dir
                    ).get("mcp_status")
                    if mcp_status in {
                        "identity_missing",
                        "stale",
                        "invalid",
                        "executable_changed",
                        "identity_invalid",
                    }:
                        already_configured = False
        if already_configured and ide_type == "omp":
            omp_hook = config_path / "ai-guardian.ts"
            if not omp_hook.is_file():
                already_configured = False
            else:
                try:
                    omp_source = omp_hook.read_text(encoding="utf-8")
                except OSError:
                    omp_source = ""
                if _TYPESCRIPT_VERSION_MARKER not in omp_source:
                    already_configured = False
        return already_configured

    def setup_ide_hooks(
        self,
        ide_type: str,
        dry_run: bool = False,
        force: bool = False,
        scope: str = "user",
        project_dir: Optional[str] = None,
        enable_mcp: bool = True,
    ) -> Tuple[bool, str]:
        """Configure hooks and append any applicable upstream CLI advisory."""
        self._last_cli_stability_warning = None
        success, message = self._setup_ide_hooks(
            ide_type,
            dry_run=dry_run,
            force=force,
            scope=scope,
            project_dir=project_dir,
            enable_mcp=enable_mcp,
        )
        if not success or dry_run:
            return success, message

        advisory = _cli_stability_warning(ide_type)
        if advisory:
            self._last_cli_stability_warning = advisory
            message = f"{message.rstrip()}\n\n  ⚠️ WARNING: {advisory['message']}\n"
        return success, message

    def _setup_ide_hooks(
        self,
        ide_type: str,
        dry_run: bool = False,
        force: bool = False,
        scope: str = "user",
        project_dir: Optional[str] = None,
        enable_mcp: bool = True,
    ) -> Tuple[bool, str]:
        """
        Setup IDE hooks for the specified IDE.

        Args:
            ide_type: IDE type ('claude' or 'cursor')
            dry_run: If True, show what would be changed without applying
            force: If True, overwrite existing hooks
            scope: Cursor/Pi setup scope. Defaults to ``user``; ``project`` is
                used only for an explicitly selected workspace.
            project_dir: Existing workspace directory for Cursor/Pi project setup.
            enable_mcp: Whether Pi's managed extension should bridge the local
                MCP server. Other integrations ignore this option.

        Returns:
            tuple: (success: bool, message: str)
        """
        try:
            if ide_type not in self.IDE_CONFIGS:
                return False, f"Unknown IDE type: {ide_type}"

            if ide_type in ("cursor", "pi", "omp", "goose", "kilo", "qwen"):
                if project_dir and scope == "user":
                    scope = "project"
                if scope not in ("user", "project"):
                    return (
                        False,
                        f"{self.IDE_CONFIGS[ide_type]['name']} setup scope must be 'user' or 'project'.",
                    )
                if scope == "project":
                    if not project_dir:
                        return (
                            False,
                            f"{self.IDE_CONFIGS[ide_type]['name']} project setup requires a project directory.",
                        )
                    project_path = Path(project_dir).expanduser()
                    if not project_path.is_dir():
                        return (
                            False,
                            f"{self.IDE_CONFIGS[ide_type]['name']} project directory does not exist or is not "
                            f"a directory: {project_path}",
                        )
                    project_dir = str(
                        project_path.absolute()
                        if ide_type in ("kilo", "qwen")
                        else project_path.resolve()
                    )
                else:
                    project_dir = None

            # Dummy agent fires hooks internally — no config file to write.
            if ide_type == "dummy-agent":
                import shutil

                binary = shutil.which("ai-guardian")
                if binary:
                    return (
                        True,
                        "Dummy Agent is built into ai-guardian. Run: ai-guardian dummy-agent",
                    )
                return False, "ai-guardian binary not found in PATH"

            ide_config = self.IDE_CONFIGS[ide_type]
            config_path_value = self.get_config_path(
                ide_type, scope=scope, project_dir=project_dir
            )
            if config_path_value is None:
                return False, f"Unknown IDE type: {ide_type}"
            config_path = Path(config_path_value).expanduser()
            ide_name = ide_config["name"]

            if ide_type == "qwen" and scope == "project" and project_dir:
                try:
                    ensure_project_path_no_symlink(config_path, project_dir)
                except ValueError as exc:
                    return False, f"Refusing unsafe Qwen Code project path: {exc}"

            if ide_type == "kilo" and scope == "project" and project_dir:
                try:
                    ensure_project_path_no_symlink(
                        config_path / "ai-guardian.ts", project_dir
                    )
                    ensure_project_path_no_symlink(
                        config_path
                        / ide_config.get("bridge_file", "ai-guardian-bridge.ts"),
                        project_dir,
                    )
                except ValueError as exc:
                    return False, f"Refusing unsafe Kilo project path: {exc}"

            if ide_type == "goose":
                from ai_guardian.setup.goose import setup_goose_hooks

                return setup_goose_hooks(self, config_path, dry_run=dry_run)

            if ide_config.get("mcp_only"):
                if enable_mcp:
                    mcp_message = (
                        "MCP advisor configuration will be installed by default. "
                        "Use --no-mcp to remove it."
                    )
                else:
                    mcp_message = "Existing AI Guardian MCP advisor configuration will be removed."
                msg = f"{ide_name} does not support hooks.\n{mcp_message}\n"
                integration = get_ide_integration(ide_type)
                if integration is not None and integration.rules_supported:
                    msg += (
                        "Use --rules to install guidelines file.\n"
                        f"  ai-guardian setup --ide {ide_type} --rules"
                    )
                return True, msg

            # Event-based hook files can be repaired in place, but existing
            # generated plugins/extensions require explicit overwrite approval.
            already_configured = not force and self._is_setup_already_configured(
                ide_type,
                config_path,
                scope=scope,
                project_dir=project_dir,
                enable_mcp=enable_mcp,
            )
            if already_configured:
                return (
                    False,
                    f"ai-guardian hooks already configured for {ide_name}. Use --force to overwrite.",
                )

            if ide_type == "codex":
                codex_diagnostic = self._codex_setup_diagnostic()
                if codex_diagnostic:
                    return False, codex_diagnostic

            if ide_type == "omp":
                if not force:
                    existing = config_path / "ai-guardian.ts"
                    if existing.is_file():
                        try:
                            existing_source = existing.read_text(encoding="utf-8")
                        except OSError:
                            existing_source = ""
                        if _TYPESCRIPT_VERSION_MARKER not in existing_source:
                            return (
                                False,
                                f"Refusing to overwrite user-owned OMP hook: {existing}. Use --force to replace it.",
                            )
                if dry_run:
                    return (
                        True,
                        f"[DRY RUN] Would configure OMP hook at {config_path / 'ai-guardian.ts'}",
                    )
                config_path.mkdir(parents=True, exist_ok=True)
                target = config_path / "ai-guardian.ts"
                target.write_text(
                    _render_omp_hook_source(_resolve_binary_path()), encoding="utf-8"
                )
                return (
                    True,
                    f"Successfully configured Oh My Pi hook at {target}. Restart omp to load it.",
                )

            if ide_type == "pi":
                if not force:
                    existing_index = config_path / "ai-guardian" / "index.ts"
                    if existing_index.is_file():
                        try:
                            existing_source = existing_index.read_text(encoding="utf-8")
                        except OSError:
                            existing_source = ""
                        if _TYPESCRIPT_VERSION_MARKER not in existing_source:
                            return (
                                False,
                                f"Refusing to overwrite user-owned Pi extension: {existing_index}. "
                                "Use --force to replace it.",
                            )
                return self._setup_pi_extension(
                    config_path, dry_run=dry_run, enable_mcp=enable_mcp
                )

            # Plugin-file IDEs (OpenCode, Kilo): drop one .ts file in plugin dir
            if ide_config.get("plugin_file"):
                return self._setup_plugin_file(
                    ide_type,
                    ide_config,
                    config_path,
                    dry_run,
                    project_dir=project_dir if scope == "project" else None,
                )

            if ide_config.get("extension_file"):
                return self._setup_single_file_extension(
                    ide_type, ide_config, config_path, dry_run
                )

            # Extension-based IDEs (AiderDesk): create TypeScript extension
            if ide_config.get("extension_based"):
                return self._setup_extension_based_hooks(
                    ide_type, ide_config, config_path, dry_run
                )

            # Script-based IDEs (Cline, ZooCode): create executable scripts
            if ide_config.get("script_based"):
                return self._setup_script_based_hooks(
                    ide_type, ide_config, config_path, dry_run
                )

            # Load existing config or create new
            existing_config, config_error = _load_cli_config(config_path)
            if config_error:
                return False, config_error
            if existing_config is None:
                existing_config = {}
            schema_error = _hook_config_schema_error(
                existing_config, config_path, ide_type
            )
            if schema_error:
                return False, schema_error
            original_config = deepcopy(existing_config)

            obsolete_removed = []
            if force:
                obsolete_removed = self._remove_obsolete_owned_hooks(
                    existing_config, ide_type
                )

            # Resolve absolute path and substitute into hook templates
            abs_path = _resolve_binary_path()
            resolved_hooks = _substitute_command(
                ide_config["hooks"], abs_path, ide_type
            )

            # Merge hooks
            hook_warnings: List[str] = []
            if ide_type == "claude":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "cursor":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "copilot":
                # GitHub Copilot: merge hooks at top level
                merged_config = existing_config.copy()
                for event_name in self.expected_hook_manifest("copilot"):
                    merged_config[event_name] = resolved_hooks[event_name]
                # Fall through to common config-write path (don't return early)
            elif ide_type == "grok":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "codex":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "windsurf":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type in ("gemini", "qwen"):
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "augment":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "antigravity":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )
            elif ide_type == "crush":
                merged_config, hook_warnings = self.merge_hooks(
                    existing_config, resolved_hooks, ide_type
                )

            # Upgrade any pre-existing ai-guardian commands to include --ide
            _upgrade_ide_flag(merged_config, ide_type)

            self._last_merged_config = merged_config

            if dry_run:
                # Show what would be changed
                message = (
                    f"[DRY RUN] Would configure {ide_name} hooks at {config_path}:\n"
                )
                message += json.dumps(merged_config, indent=2)
                return True, message

            if original_config == merged_config:
                return (
                    True,
                    f"{ide_name} hooks already match the requested configuration at "
                    f"{config_path}; no changes needed.",
                )

            backup_ok, _, backup_error = self._backup_before_write(
                config_path, operation=f"{ide_name} hook setup"
            )
            if not backup_ok:
                return False, backup_error or "Unable to back up host configuration"

            # Ensure parent directory exists
            config_path.parent.mkdir(parents=True, exist_ok=True)

            # Write merged config
            try:
                _validate_vbs_wrapper_path(config_path.parent)
            except ValueError as exc:
                return False, str(exc)
            if ide_type == "qwen" and scope == "project" and project_dir:
                write_project_text_no_symlink(
                    config_path, json.dumps(merged_config, indent=2) + "\n", project_dir
                )
            else:
                with open(config_path, "w", encoding="utf-8") as f:
                    json.dump(merged_config, f, indent=2)
                    f.write("\n")  # Add trailing newline

            # Generate VBS wrapper on Windows for fully hidden execution
            vbs_path = _create_vbs_wrapper(
                f"{abs_path} --ide {ide_type}", config_path.parent
            )

            # Verify Gitleaks installation
            gitleaks_installed, gitleaks_message = self.verify_gitleaks_installed()
            scanner_notice, no_scanner_available = self._secret_scanning_setup_notice(
                gitleaks_installed
            )

            message = f"✓ Successfully configured {ide_name} hooks at {config_path}\n"
            if ide_type == "codex":
                message += f"  Coverage: {CODEX_COVERAGE_NOTE}\n"
                active_layers = [
                    layer
                    for layer in self.get_codex_config_layers()
                    if layer["hooks_json_exists"] or layer["inline_hooks"]
                ]
                if active_layers:
                    message += (
                        "  Codex loads hooks from all active layers; preserved "
                        "active Codex layers: "
                        + ", ".join(layer["directory"] for layer in active_layers)
                        + "\n"
                    )
            if obsolete_removed:
                message += (
                    "  Removed obsolete AI Guardian hook events: "
                    + ", ".join(obsolete_removed)
                    + "\n"
                )
            message += f"\n  {gitleaks_message}\n"

            if vbs_path:
                message += (
                    f"\n  Windows: VBS wrapper created at {vbs_path}\n"
                    f"  To fully hide console windows, change the hook command to:\n"
                    f'    wscript.exe "{vbs_path}"\n'
                )

            # Display hook ordering warnings if any
            if hook_warnings:
                message += "\n  Hook Ordering:\n"
                for warning in hook_warnings:
                    message += f"  {warning}\n"
                message += (
                    "\n  📚 For more information about hook ordering, see:\n"
                    "     https://github.com/RedHatProductSecurity/ai-guardian/blob/main/docs/HOOK_ORDERING.md\n"
                )

            message += scanner_notice

            message += "\n  Next steps:\n"
            step = 1
            if no_scanner_available:
                message += (
                    f"  {step}. Install a configured scanner or update "
                    "`secret_scanning.engines` to select an available scanner\n"
                )
                step += 1
            message += f"  {step}. Restart {ide_name} for changes to take effect\n"
            step += 1
            message += (
                f'  {step}. Test with: echo \'{{"prompt": "test"}}\' | ai-guardian\n'
            )

            return True, message

        except Exception as e:
            return False, f"Error setting up IDE hooks: {e}"

    def migrate_pattern_server_config(self, config: Dict) -> Tuple[bool, Dict]:
        """
        Migrate pattern_server config to per-engine format (Issue #530).

        Two-stage migration:
          Stage 1: root pattern_server → secret_scanning.pattern_server
          Stage 2: secret_scanning.pattern_server → engines[].pattern_server

        Args:
            config: Configuration dictionary to migrate

        Returns:
            tuple: (migrated: bool, updated_config: dict)
        """
        migrated = False

        # Stage 1: root pattern_server → secret_scanning.pattern_server
        if "pattern_server" in config:
            root_ps = config.pop("pattern_server")
            if "secret_scanning" not in config:
                config["secret_scanning"] = {}
            ss = config["secret_scanning"]
            if "pattern_server" not in ss:
                ss["pattern_server"] = root_ps
            migrated = True

        # Stage 2: secret_scanning.pattern_server → per-engine
        ss = config.get("secret_scanning", {})
        if isinstance(ss, dict) and "pattern_server" in ss:
            ps_config = ss.pop("pattern_server")
            migrated = True

            if ps_config is None:
                return migrated, config

            engines = ss.get("engines", ["gitleaks"])
            inserted = False
            for i, engine_spec in enumerate(engines):
                is_gitleaks_str = (
                    isinstance(engine_spec, str) and engine_spec == "gitleaks"
                )
                is_gitleaks_dict = (
                    isinstance(engine_spec, dict)
                    and engine_spec.get("type") == "gitleaks"
                )

                if is_gitleaks_str:
                    engines[i] = {"type": "gitleaks", "pattern_server": ps_config}
                    inserted = True
                    break
                elif is_gitleaks_dict:
                    if "pattern_server" not in engine_spec:
                        engine_spec["pattern_server"] = ps_config
                    inserted = True
                    break

            if not inserted:
                engines.insert(0, {"type": "gitleaks", "pattern_server": ps_config})

            ss["engines"] = engines

        return migrated, config

    def setup_remote_config(self, url: str, dry_run: bool = False) -> Tuple[bool, str]:
        """
        Add remote config URL to ai-guardian config.

        Args:
            url: Remote config URL to add
            dry_run: If True, show what would be changed without applying

        Returns:
            tuple: (success: bool, message: str)
        """
        try:
            # Get config path
            config_dir = get_config_dir()
            config_path = config_dir / "ai-guardian.json"

            # Load existing config or create new
            config = {}
            if config_path.exists():
                try:
                    with open(config_path, "r", encoding="utf-8") as f:
                        config = json.load(f)
                except json.JSONDecodeError as e:
                    return False, f"Invalid JSON in {config_path}: {e}"

            # Check if remote_configs section exists
            if "remote_configs" not in config:
                config["remote_configs"] = {"urls": []}
            elif "urls" not in config["remote_configs"]:
                config["remote_configs"]["urls"] = []

            # Check if URL already exists
            existing_urls = [
                entry.get("url") if isinstance(entry, dict) else entry
                for entry in config["remote_configs"]["urls"]
            ]
            if url in existing_urls:
                return False, f"Remote config URL already exists: {url}"

            # Add new URL with enabled flag
            new_entry = {"url": url, "enabled": True}
            config["remote_configs"]["urls"].append(new_entry)

            if dry_run:
                message = f"[DRY RUN] Would add remote config to {config_path}:\n"
                message += json.dumps(config, indent=2)
                return True, message

            # Ensure parent directory exists
            config_path.parent.mkdir(parents=True, exist_ok=True)

            backup_ok, _, backup_error = self._backup_before_write(
                config_path, operation="Remote configuration setup"
            )
            if not backup_ok:
                return False, backup_error or "Unable to back up configuration"

            # Write config
            with open(config_path, "w", encoding="utf-8") as f:
                json.dump(config, f, indent=2)
                f.write("\n")  # Add trailing newline

            message = f"✓ Successfully added remote config URL to {config_path}\n"
            message += f"  URL: {url}\n"

            return True, message

        except Exception as e:
            return False, f"Error setting up remote config: {e}"

    def check_and_migrate_pattern_server(
        self, dry_run: bool = False, interactive: bool = True
    ) -> Tuple[bool, str]:
        """
        Check for deprecated pattern_server config and migrate to per-engine format.

        Handles both:
        - Root-level pattern_server (deprecated in v1.7.0)
        - secret_scanning.pattern_server (deprecated in v1.7.x, Issue #530)

        Args:
            dry_run: If True, show what would be changed without applying
            interactive: If True, prompt user for confirmation

        Returns:
            tuple: (success: bool, message: str)
        """
        try:
            config_dir = get_config_dir()
            config_path = config_dir / "ai-guardian.json"

            if not config_path.exists():
                return True, "No ai-guardian.json found - nothing to migrate"

            try:
                with open(config_path, "r", encoding="utf-8") as f:
                    config = json.load(f)
            except json.JSONDecodeError as e:
                return False, f"Invalid JSON in {config_path}: {e}"

            migrated, updated_config = self.migrate_pattern_server_config(config)

            if not migrated:
                return (
                    True,
                    "✓ Configuration already using per-engine pattern_server format",
                )

            message = "Found deprecated pattern_server configuration.\n"
            message += "Will migrate to per-engine format: secret_scanning.engines[].pattern_server\n\n"

            if dry_run:
                message += f"[DRY RUN] Would update {config_path}:\n"
                message += json.dumps(updated_config, indent=2)
                return True, message

            if interactive:
                print(message)
                print(f"Config file: {config_path}")
                try:
                    response = input("\nMigrate now? [y/N]: ")
                    if response.lower() not in ["y", "yes"]:
                        return False, "Migration cancelled"
                except KeyboardInterrupt:
                    return False, "\nMigration cancelled"

            backup_ok, backup_path, backup_error = self._backup_before_write(
                config_path, operation="Pattern server migration"
            )
            if not backup_ok:
                return False, backup_error or "Unable to back up configuration"

            with open(config_path, "w", encoding="utf-8") as f:
                json.dump(updated_config, f, indent=2)
                f.write("\n")

            message = "✓ Successfully migrated pattern_server configuration\n"
            message += f"  Config file: {config_path}\n"
            message += f"  Backup: {backup_path}\n"
            message += "\n  Changes:\n"
            message += "  • Moved pattern_server to per-engine format (engines[].pattern_server)\n"

            return True, message

        except Exception as e:
            return False, f"Error migrating pattern_server config: {e}"


# --- Pre-commit hook functions ---


def _auto_install_hook(
    git_root_path: Path,
    hooks_dir: Path,
    git_template: Path,
    yaml_template: Path,
    log_violations: bool = False,
) -> Tuple[bool, str]:
    """
    Automatically install pre-commit hook.

    Only called when allow_auto_install=True and no existing hooks detected.

    Args:
        git_root_path: Git repository root
        hooks_dir: .git/hooks directory
        git_template: Path to git hook template
        yaml_template: Path to YAML template

    Returns:
        Tuple of (success, message)
    """
    import shutil

    # Check if pre-commit framework is available
    try:
        subprocess.run(["pre-commit", "--version"], capture_output=True, check=True)
        has_precommit_framework = True
    except (subprocess.CalledProcessError, FileNotFoundError):
        has_precommit_framework = False

    try:
        if has_precommit_framework:
            # Install pre-commit framework config
            dest = git_root_path / ".pre-commit-config.yaml"
            content = yaml_template.read_text(encoding="utf-8")
            if log_violations:
                content = content.replace(
                    "scan --exit-code", "scan --exit-code --log-violations"
                )
            dest.write_text(content, encoding="utf-8")

            # Run pre-commit install
            try:
                subprocess.run(
                    ["pre-commit", "install"],
                    cwd=git_root_path,
                    check=True,
                    capture_output=True,
                )
                return True, (
                    f"✅ Auto-installed pre-commit framework hook!\n"
                    f"  Config: {dest}\n"
                    f"\n"
                    f"The hook will run automatically on 'git commit'.\n"
                    f"To skip: git commit --no-verify"
                )
            except subprocess.CalledProcessError as e:
                return True, (
                    f"✅ Created {dest}\n"
                    f"⚠️  Run 'pre-commit install' to activate\n"
                    f"Error: {e}"
                )
        else:
            # Install git hook
            dest = hooks_dir / "pre-commit"
            content = git_template.read_text(encoding="utf-8")
            if log_violations:
                content = content.replace(
                    "scan --diff --staged --exit-code",
                    "scan --diff --staged --exit-code --log-violations",
                )
            dest.write_text(content, encoding="utf-8")
            os.chmod(dest, 0o755)

            return True, (
                f"✅ Auto-installed git hook!\n"
                f"  Location: {dest}\n"
                f"\n"
                f"The hook will run automatically on 'git commit'.\n"
                f"To skip: git commit --no-verify"
            )
    except Exception as e:
        return False, f"Error auto-installing hook: {e}"


def uninstall_precommit_hooks(
    dry_run: bool = False, interactive: bool = True
) -> Tuple[bool, str]:
    """
    Remove AI Guardian pre-commit hooks.

    Only removes hooks that were installed by AI Guardian.
    For integrated hooks, shows instructions for manual removal.

    Args:
        dry_run: If True, show what would be removed without doing it
        interactive: If True, prompt for confirmation

    Returns:
        Tuple of (success, message)
    """
    # Find git root
    try:
        git_root = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False, "Error: Not in a git repository"

    git_root_path = Path(git_root)
    hooks_dir = git_root_path / ".git" / "hooks"
    git_hook = hooks_dir / "pre-commit"
    yaml_config = git_root_path / ".pre-commit-config.yaml"

    removed = []
    cannot_remove = []

    # Check git hook
    if git_hook.exists():
        try:
            with open(git_hook, "r") as f:
                content = f.read()
                # Check if this is our hook
                if (
                    "AI Guardian pre-commit hook" in content
                    or "ai-guardian scan" in content
                ):
                    if interactive and not dry_run:
                        response = input(f"Remove git hook at {git_hook}? [y/N]: ")
                        if response.lower() != "y":
                            return False, "Removal cancelled"

                    if not dry_run:
                        git_hook.unlink()
                        removed.append(f"Git hook: {git_hook}")
                    else:
                        removed.append(f"Would remove git hook: {git_hook}")
                else:
                    cannot_remove.append(
                        f"Git hook at {git_hook} doesn't appear to be AI Guardian's.\n"
                        f"  To remove AI Guardian from this hook, manually edit and remove:\n"
                        f"  'ai-guardian scan --exit-code .'"
                    )
        except Exception as e:
            cannot_remove.append(f"Error checking git hook: {e}")

    # Check pre-commit config
    if yaml_config.exists():
        try:
            with open(yaml_config, "r") as f:
                content = f.read()
                # Check if this is entirely our config or mixed
                if "# AI Guardian pre-commit hook configuration" in content:
                    # This is our file
                    if interactive and not dry_run:
                        response = input(
                            f"Remove pre-commit config at {yaml_config}? [y/N]: "
                        )
                        if response.lower() != "y":
                            return False, "Removal cancelled"

                    if not dry_run:
                        yaml_config.unlink()
                        removed.append(f"Pre-commit config: {yaml_config}")
                    else:
                        removed.append(f"Would remove config: {yaml_config}")
                elif "ai-guardian" in content.lower():
                    cannot_remove.append(
                        f"Found ai-guardian in {yaml_config}\n"
                        f"  This appears to be a mixed configuration.\n"
                        f"  To remove AI Guardian, manually edit {yaml_config} and remove the ai-guardian entry."
                    )
        except Exception as e:
            cannot_remove.append(f"Error checking pre-commit config: {e}")

    # Build message
    if not removed and not cannot_remove:
        return True, "No AI Guardian pre-commit hooks found."

    message = []
    if removed:
        message.append("✅ Removed AI Guardian hooks:\n")
        for item in removed:
            message.append(f"  • {item}")
        message.append("")

    if cannot_remove:
        message.append("⚠️  Manual removal required:\n")
        for item in cannot_remove:
            message.append(f"  {item}\n")

    return True, "\n".join(message)


def _is_sample_hook(content: str) -> bool:
    """Return True if content looks like a git sample hook (not a real hook)."""
    return (
        content.startswith("#!/bin/sh")
        and "sample" in content.lower()
        and len(content) < 500
    )


def _has_ai_guardian_line(content: str) -> bool:
    """Return True if content already contains an ai-guardian scan command."""
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if "ai-guardian" in stripped and "scan" in stripped:
            return True
    return False


_AG_SCAN_LINE = "ai-guardian scan --exit-code ."


def _build_scan_line(log_violations: bool = False) -> str:
    """Build the ai-guardian scan command line with resolved binary path."""
    from ai_guardian.setup.utils import _resolve_binary_path

    abs_path = _resolve_binary_path()
    lv = " --log-violations" if log_violations else ""
    if abs_path != "ai-guardian":
        return f"{abs_path} scan --exit-code{lv} ."
    return f"ai-guardian scan --exit-code{lv} ."


def _update_ai_guardian_line(content: str, log_violations: bool = False) -> str:
    """Replace existing ai-guardian scan line with current resolved path."""
    scan_line = _build_scan_line(log_violations=log_violations)
    lines = content.splitlines(keepends=True)
    updated = []
    for line in lines:
        stripped = line.strip()
        if (
            not stripped.startswith("#")
            and "ai-guardian" in stripped
            and "scan" in stripped
        ):
            indent = line[: len(line) - len(line.lstrip())]
            updated.append(f"{indent}{scan_line}\n")
        else:
            updated.append(line)
    return "".join(updated)


def _append_ai_guardian_line(content: str, log_violations: bool = False) -> str:
    """Append ai-guardian scan command to existing hook content."""
    scan_line = _build_scan_line(log_violations=log_violations)
    if not content.endswith("\n"):
        content += "\n"
    content += f"\n# AI Guardian security scan\n{scan_line}\n"
    return content


def install_precommit_hooks(
    dry_run: bool = False,
    interactive: bool = True,
    allow_auto_install: bool = False,
    log_violations: bool = False,
    force: bool = False,
) -> Tuple[bool, str]:
    """
    Install pre-commit hook for git workflow.

    Behavior matrix:
      - No existing hook         → install fresh
      - Existing, has ai-guardian → update ai-guardian line in place
      - Existing, no ai-guardian  → append ai-guardian scan line
      - --force with existing     → backup + replace entire hook

    Args:
        dry_run: If True, show what would be done without applying
        interactive: If True, show interactive prompts (unused, kept for compat)
        allow_auto_install: Deprecated, kept for backward compat (ignored)
        force: If True, replace existing hook entirely (backup saved)

    Returns:
        Tuple of (success, message)
    """
    try:
        git_root = subprocess.check_output(
            ["git", "rev-parse", "--show-toplevel"],
            stderr=subprocess.DEVNULL,
            text=True,
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return False, "Error: Not in a git repository"

    git_root_path = Path(git_root)
    hooks_dir = git_root_path / ".git" / "hooks"

    if not hooks_dir.exists():
        return False, f"Error: Git hooks directory not found: {hooks_dir}"

    import ai_guardian

    package_dir = Path(ai_guardian.__file__).parent
    for parent_level in ["..", "../..", "../../.."]:
        potential_template_dir = (package_dir / parent_level / "templates").resolve()
        if potential_template_dir.exists():
            template_dir = potential_template_dir
            break
    else:
        template_dir = package_dir.parent / "templates"

    git_template = template_dir / "pre-commit.sh"
    yaml_template = template_dir / ".pre-commit-config.yaml"

    if not git_template.exists() or not yaml_template.exists():
        return False, f"Error: Templates not found in {template_dir}"

    hook_path = hooks_dir / "pre-commit"

    # Read existing hook content (if any real hook exists)
    existing_content = None
    if hook_path.exists() and not hook_path.is_symlink():
        try:
            with open(hook_path, "r", encoding="utf-8") as f:
                content = f.read()
            if content.strip() and not _is_sample_hook(content):
                existing_content = content
        except Exception:
            existing_content = ""

    # --- No existing hook: install fresh ---
    if existing_content is None:
        if dry_run:
            return True, f"[DRY RUN] Would install pre-commit hook at {hook_path}"
        return _auto_install_hook(
            git_root_path,
            hooks_dir,
            git_template,
            yaml_template,
            log_violations=log_violations,
        )

    # --- Force: backup + replace ---
    if force:
        if dry_run:
            return True, (
                f"[DRY RUN] Would replace pre-commit hook at {hook_path}\n"
                f"  Backup would be saved as {hook_path}.bak"
            )
        import shutil

        backup_path = Path(f"{hook_path}.bak")
        shutil.copy2(hook_path, backup_path)
        content = git_template.read_text(encoding="utf-8")
        if log_violations:
            content = content.replace(
                "scan --diff --staged --exit-code",
                "scan --diff --staged --exit-code --log-violations",
            )
        Path(hook_path).write_text(content, encoding="utf-8")
        os.chmod(hook_path, 0o755)
        return True, (
            f"Pre-commit hook replaced at {hook_path}\n"
            f"  Backup saved: {backup_path}\n"
            f"\n"
            f"The hook will run automatically on 'git commit'.\n"
            f"To skip: git commit --no-verify"
        )

    # --- Existing hook already has ai-guardian: update in place ---
    if _has_ai_guardian_line(existing_content):
        updated = _update_ai_guardian_line(
            existing_content, log_violations=log_violations
        )
        if updated == existing_content:
            return True, f"Pre-commit hook at {hook_path} already up to date."

        if dry_run:
            return True, (f"[DRY RUN] Would update ai-guardian command in {hook_path}")
        with open(hook_path, "w", encoding="utf-8") as f:
            f.write(updated)
        return True, f"Updated ai-guardian command in {hook_path}"

    # --- Existing hook without ai-guardian: append ---
    updated = _append_ai_guardian_line(existing_content, log_violations=log_violations)
    if dry_run:
        return True, (f"[DRY RUN] Would append ai-guardian scan to {hook_path}")
    with open(hook_path, "w", encoding="utf-8") as f:
        f.write(updated)
    os.chmod(hook_path, 0o755)
    return True, (
        f"Appended ai-guardian scan to existing hook at {hook_path}\n"
        f"\n"
        f"The hook will run automatically on 'git commit'.\n"
        f"To skip: git commit --no-verify"
    )


# --- IDE extension/plugin template constants ---

# AiderDesk extension file contents (Issue #639)
_AIDERDESK_PACKAGE_JSON = """\
{
  "name": "ai-guardian-aiderdesk",
  "version": "1.0.0",
  "description": "AI Guardian security extension for AiderDesk",
  "main": "index.ts",
  "dependencies": {
    "@aiderdesk/extensions": ">=0.55.0"
  }
}
"""


_AI_GUARDIAN_BRIDGE_TS = _load_typescript_template("ai-guardian-bridge.ts")

_AIDERDESK_EXTENSION_TS = _load_typescript_template("aiderdesk-extension.ts")


# Pi extension file contents.
_PI_EXTENSION_TS = _load_typescript_template("pi-extension.ts")
_OMP_HOOK_TS = _load_typescript_template("omp-hook.ts")

PI_MCP_MIN_VERSION = "0.99.0"

_PI_PACKAGE_JSON = """\
{
  "name": "ai-guardian-pi-extension",
  "private": true,
  "type": "module",
  "description": "Managed AI Guardian extension for Pi",
  "main": "index.ts"
}
"""

_PI_HOOKS_ONLY_PACKAGE_JSON = _PI_PACKAGE_JSON

# OpenCode plugin file contents (Issue #640)
_OPENCODE_PLUGIN_TS = _load_typescript_template("opencode-plugin-v1.ts")

_OPENCODE_PLUGIN_V2_TS = _load_typescript_template("opencode-plugin-v2.ts")

_KILO_PLUGIN_TS = _load_typescript_template("kilo-plugin-v1.ts")

_OPENCLAW_PACKAGE_JSON = """\
{
  "name": "ai-guardian-openclaw",
  "version": "1.0.0",
  "description": "AI Guardian security plugin for OpenClaw",
  "main": "index.ts",
  "openclaw": {
    "hooks": ["ai-guardian"]
  },
  "dependencies": {
    "openclaw": ">=0.1.0"
  }
}
"""

_OPENCLAW_PLUGIN_TS = _load_typescript_template("openclaw-plugin.ts")
