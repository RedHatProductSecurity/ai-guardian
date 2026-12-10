"""Isolated end-to-end checks for every supported IDE integration.

The command-hook integrations are installed into a temporary home/project and
every managed lifecycle event is invoked with the applicable allow, block, or
post-tool-output payloads. Plugin and extension integrations are verified at
the generated-source boundary because their host runtimes are not available in
this repository's test environment. Junie and ChatGPT desktop are verified as
MCP-only; ChatGPT host installation/load remains unverified.

Set AI_GUARDIAN_TEST_IDE to run one IDE from the matrix. Without it, the test
runs the complete local matrix. OpenCode's versioned plugin contract runs both
generations when OpenCode is selected; AI_GUARDIAN_TEST_OPENCODE_GENERATION
selects only v1 or v2 and requires AI_GUARDIAN_TEST_IDE=opencode. The
release-readiness workflow sets these variables per matrix job so a failure
identifies the IDE generation and hook event under test.
"""

import contextlib
import io
import json
import os
import platform
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple, Union
from unittest.mock import patch

import pytest

from ai_guardian.setup import (
    _MCP_IDE_CONFIGS,
    _install_mcp_config,
    get_mcp_config_path,
)
from ai_guardian.setup.hooks import IDESetup
from ai_guardian.setup.utils import _resolve_opencode_config, _strip_jsonc_comments
from ai_guardian.ide_registry import (
    SUPPORTED_IDE_TYPES,
    get_e2e_event_cases,
    get_ide_integration,
)

EXTERNAL_IDES = SUPPORTED_IDE_TYPES

POST_OUTPUT_MARKER = "E2E_GUARDIAN_MARKER_A1B2C3D4E5F6G7H8"
POST_OUTPUT_PATTERN = r"E2E_GUARDIAN_MARKER_[A-Z0-9]{16}"
OPENCODE_VERSION_CASES = (
    ("1.18.31", "v1", "@opencode-ai/plugin"),
    ("2.0.22", "v2", None),
)


EVENT_CASES = {ide_type: get_e2e_event_cases(ide_type) for ide_type in EXTERNAL_IDES}


def _selected_ides() -> Tuple[str, ...]:
    requested = os.environ.get("AI_GUARDIAN_TEST_IDE")
    if requested:
        if requested not in EXTERNAL_IDES:
            raise AssertionError(
                f"AI_GUARDIAN_TEST_IDE={requested!r} is not in the E2E matrix"
            )
        return (requested,)
    return EXTERNAL_IDES


def _opencode_version_cases_for_selection(
    requested_generation: Optional[str], selected_ides: Tuple[str, ...]
) -> Tuple[Tuple[str, str, Optional[str]], ...]:
    """Select only the requested OpenCode generation, or both for local runs."""
    if not requested_generation:
        return OPENCODE_VERSION_CASES if "opencode" in selected_ides else ()
    if requested_generation not in {"v1", "v2"}:
        raise ValueError(
            "AI_GUARDIAN_TEST_OPENCODE_GENERATION must be either 'v1' or 'v2'"
        )
    if selected_ides != ("opencode",):
        raise ValueError(
            "AI_GUARDIAN_TEST_OPENCODE_GENERATION requires "
            "AI_GUARDIAN_TEST_IDE=opencode"
        )
    return tuple(
        case for case in OPENCODE_VERSION_CASES if case[1] == requested_generation
    )


def _selected_opencode_version_cases() -> Tuple[Tuple[str, str, Optional[str]], ...]:
    return _opencode_version_cases_for_selection(
        os.environ.get("AI_GUARDIAN_TEST_OPENCODE_GENERATION"), _selected_ides()
    )


def _walk_commands(value: Any) -> Iterable[str]:
    if isinstance(value, dict):
        command = value.get("command")
        if isinstance(command, str):
            yield command
        for child in value.values():
            yield from _walk_commands(child)
    elif isinstance(value, list):
        for child in value:
            yield from _walk_commands(child)


def _write_guardian_config(config_dir: Path, blocked_dir: Path) -> None:
    """Write a scanner-only config with deterministic synthetic fixtures."""
    custom_secret_pattern = {
        "id": "synthetic-hook-output-marker",
        "match_type": "regex",
        "regex": POST_OUTPUT_PATTERN,
        "description": "synthetic hook-output marker",
    }
    custom_redaction_pattern = {
        "pattern": POST_OUTPUT_PATTERN,
        "redaction_strategy": "full_redact",
        "strategy": "full_redact",
        "type": "synthetic hook-output marker",
    }
    config = {
        "secret_scanning": {
            "enabled": True,
            "engines": [{"type": "toml-patterns"}],
            "execution_strategy": "first-match",
            "min_entropy": 0.0,
            "stopwords": [],
            "additional_patterns": [custom_secret_pattern],
        },
        "secret_redaction": {
            "enabled": True,
            "action": "warn",
            "preserve_format": False,
            "log_redactions": False,
            "additional_patterns": [custom_redaction_pattern],
        },
        "directory_rules": {
            "action": "block",
            "rules": [{"mode": "deny", "paths": [str(blocked_dir)]}],
        },
        "permissions": {"enabled": False, "rules": []},
        "prompt_injection": {"enabled": False},
        "context_poisoning": {"enabled": False},
        "scan_pii": {"enabled": False},
        "scan_offensive": {"enabled": False},
        "canary_detection": {"enabled": False},
        "exfil_detection": {"enabled": False},
        "config_file_scanning": {"enabled": False},
        "supply_chain": {"enabled": False},
        "code_scanning": {"enabled": False},
        "image_scanning": {"enabled": False},
        "transcript_scanning": {"enabled": False},
        "annotations": {"enabled": False},
    }
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "ai-guardian.json").write_text(
        json.dumps(config, indent=2) + "\n", encoding="utf-8"
    )


@pytest.fixture
def isolated_ide_environment(tmp_path, monkeypatch):
    """Provide a disposable HOME, project, and AI Guardian configuration."""
    home = tmp_path / "home"
    project = tmp_path / "project"
    xdg_home = tmp_path / "xdg"
    blocked_dir = project / "blocked-fixture"
    blocked_file = blocked_dir / "synthetic.txt"
    config_dir = Path(os.environ["AI_GUARDIAN_CONFIG_DIR"])

    home.mkdir()
    project.mkdir()
    blocked_dir.mkdir(parents=True)
    blocked_file.write_text("safe synthetic fixture\n", encoding="utf-8")

    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(xdg_home))
    monkeypatch.setenv("CLAUDE_CONFIG_DIR", str(home / "claude"))
    monkeypatch.setenv("CODEX_HOME", str(home / "codex"))
    monkeypatch.setenv("QWEN_HOME", str(home / ".qwen"))
    monkeypatch.setenv("QWEN_RUNTIME_DIR", str(home / "qwen-runtime"))
    monkeypatch.setenv("QWEN_CODE_SYSTEM_SETTINGS_PATH", str(home / "qwen-system.json"))
    monkeypatch.setenv(
        "QWEN_CODE_SYSTEM_DEFAULTS_PATH", str(home / "qwen-defaults.json")
    )
    monkeypatch.setenv(
        "QWEN_CODE_HOOK_APPROVALS_PATH", str(home / "qwen-approvals.json")
    )
    monkeypatch.delenv("AI_GUARDIAN_IDE_TYPE", raising=False)
    monkeypatch.delenv("AI_GUARDIAN_DAEMON_URL", raising=False)
    monkeypatch.delenv("KILO_CONFIG_DIR", raising=False)
    monkeypatch.delenv("KILO_CONFIG", raising=False)
    monkeypatch.delenv("GOOSE_PATH_ROOT", raising=False)
    monkeypatch.chdir(project)

    _write_guardian_config(config_dir, blocked_dir)

    return {
        "home": home,
        "project": project,
        "blocked_file": blocked_file,
        "config_dir": config_dir,
    }


def _install_and_verify(ide_type: str) -> Tuple[IDESetup, Dict[str, Any]]:
    setup = IDESetup()
    # Setup and MCP helpers print human-facing status text. Keep the matrix
    # output focused on assertion failures, which include IDE/event names.
    with (
        contextlib.redirect_stdout(io.StringIO()),
        contextlib.redirect_stderr(io.StringIO()),
    ):
        success, message = setup.setup_ide_hooks(ide_type, force=True)
        assert success, f"{ide_type}/setup: {message}"
        _install_mcp_config(setup, ide_type)

    verification = setup.verify_hooks_for_ide(ide_type)
    assert verification["healthy"], (
        f"{ide_type}/verification: " f"{json.dumps(verification, sort_keys=True)}"
    )
    configured, detail = setup.check_hooks_for_ide(ide_type, integrity=True)
    assert configured, f"{ide_type}/integrity: {detail}"
    return setup, verification


def _read_json_config(path: Path) -> Dict[str, Any]:
    raw = path.read_text(encoding="utf-8")
    if path.suffix == ".jsonc":
        raw = _strip_jsonc_comments(raw)
    return json.loads(raw) if raw.strip() else {}


def _mcp_config_path(
    ide_type: str, scope: str = "user", project_dir: Optional[str] = None
) -> Optional[Path]:
    return get_mcp_config_path(ide_type, scope=scope, project_dir=project_dir)


def _assert_mcp_registration(
    ide_type: str,
    opencode_generation: Optional[str] = None,
    *,
    scope: str = "user",
    project_dir: Optional[str] = None,
) -> None:
    """Verify MCP registration, including the intentional Copilot limitation."""
    spec = _MCP_IDE_CONFIGS[ide_type]
    path = _mcp_config_path(ide_type, scope=scope, project_dir=project_dir)
    if path is None:
        if ide_type == "pi":
            from ai_guardian.setup.mcp import verify_pi_mcp_extension

            status = verify_pi_mcp_extension()
            assert status["mcp_registration"] == "extension"
            assert Path(status["mcp_extension_path"]).is_file()
            source = Path(status["mcp_extension_path"]).read_text(encoding="utf-8")
            assert "registerMcpServer" in source
            assert status["mcp_status"] == "healthy"
            return
        # Copilot has no local MCP config target; its hook integration is
        # verified below.
        assert ide_type == "copilot"
        return

    assert path.is_file(), f"{ide_type}/mcp-config: {path} was not created"
    if path.suffix.lower() == ".toml":
        from ai_guardian.setup.mcp import _load_toml_text

        config = _load_toml_text(path.read_text(encoding="utf-8"))
    else:
        config = _read_json_config(path)

    if ide_type == "chatgpt":
        from ai_guardian.setup.mcp import CHATGPT_PLUGIN_NAME, verify_mcp_config

        verification = verify_mcp_config("chatgpt")
        assert verification["mcp_status"] == "healthy"
        assert verification["mcp_host_installation_status"] == "unverified"
        plugin_dir = Path(verification["mcp_plugin_path"])
        manifest = _read_json_config(plugin_dir / "plugin.json")
        marketplace = _read_json_config(Path(verification["mcp_marketplace_path"]))
        assert manifest["name"] == CHATGPT_PLUGIN_NAME
        assert "hooks" not in manifest["extensions"]["com.openai"]
        assert any(
            entry.get("name") == CHATGPT_PLUGIN_NAME
            and entry.get("source", {}).get("path") == "./ai-guardian-chatgpt"
            for entry in marketplace["plugins"]
        )

    if ide_type == "opencode":
        from ai_guardian.opencode_support import detect_opencode_runtime

        generation = opencode_generation or detect_opencode_runtime().get("generation")
        if generation not in {"v1", "v2"}:
            generation = "v1"
        mcp_config = config.get("mcp", {})
        assert isinstance(
            mcp_config, dict
        ), "opencode/mcp-config: mcp must be an object"
        servers = mcp_config.get("servers", {}) if generation == "v2" else mcp_config
        assert isinstance(
            servers, dict
        ), f"opencode/mcp-config: {generation} server container must be an object"
        entry = servers.get("ai-guardian")
    elif ide_type == "kilo":
        entry = config.get("mcp", {}).get("ai-guardian")
    else:
        entry = config.get(spec["config_key"], {}).get("ai-guardian")

    assert isinstance(entry, dict), f"{ide_type}/mcp-config: entry missing"
    if ide_type == "opencode":
        command = entry.get("command", [])
        assert command and command[-1] == "mcp-server"
        assert not command[0].rstrip().endswith(" -m ai_guardian")
        if generation == "v2":
            assert "ai-guardian" not in mcp_config
            assert "enabled" not in entry
        else:
            assert entry.get("enabled") is True
    else:
        if ide_type == "kilo":
            assert entry.get("type") == "local"
            command = entry.get("command", [])
            assert command and command[-1] == "mcp-server"
            assert not command[0].rstrip().endswith(" -m ai_guardian")
            assert entry.get("enabled") is True
        elif ide_type in ("chatgpt", "omp"):
            from ai_guardian.setup.mcp import _resolved_mcp_command

            expected_command = _resolved_mcp_command()
            if ide_type == "omp" and expected_command[1:] == [
                "-m",
                "ai_guardian",
                "mcp-server",
            ]:
                expected_command[0] = sys.executable
            assert entry.get("command") == expected_command[0]
            assert entry.get("args") == expected_command[1:]
        elif ide_type == "qwen":
            from ai_guardian.setup.mcp import _resolved_mcp_command

            expected_command = _resolved_mcp_command()
            assert entry.get("command") == expected_command[0]
            assert entry.get("args") == expected_command[1:]
        else:
            from ai_guardian.setup.mcp import _resolved_mcp_command

            expected_command = _resolved_mcp_command()
            assert entry.get("command") == expected_command[0]
            assert entry.get("args") == expected_command[1:]
            assert entry.get("command"), f"{ide_type}/mcp-config: command missing"
        if ide_type == "cursor":
            assert entry.get("type") == "stdio"


def _json_event_value(config: Dict[str, Any], ide_type: str, event_name: str) -> Any:
    if ide_type == "antigravity":
        # hooks.json is keyed by hook NAME at the document root; our events
        # live under our own block rather than under a "hooks" object.
        owned = config.get("ai-guardian", {})
        return owned.get(event_name) if isinstance(owned, dict) else None
    if ide_type == "copilot":
        return config.get(event_name)
    if ide_type == "gemini":
        hooks = config.get("hooks", {})
        return hooks.get(event_name) if isinstance(hooks, dict) else None
    if ide_type == "windsurf":
        return config.get("hooks", {}).get(event_name)
    return config.get("hooks", {}).get(event_name)


def _command_for_event(setup: IDESetup, ide_type: str, event_name: str) -> str:
    path = Path(setup.get_config_path(ide_type)).expanduser()
    config = _read_json_config(path)
    commands = [
        command
        for command in _walk_commands(_json_event_value(config, ide_type, event_name))
        if f"--ide {ide_type}" in command
    ]
    assert commands, f"{ide_type}/{event_name}: generated command missing"
    return commands[0]


def _script_for_event(setup: IDESetup, ide_type: str, case_name: str) -> Path:
    config = setup.IDE_CONFIGS[ide_type]
    script_names = {
        "allow": "PromptSubmit" if ide_type == "kiro" else "UserPromptSubmit",
        "block": "PreToolUse",
        "post": "PostToolUse",
    }
    script_name = script_names[case_name]
    hooks_dir = Path(setup.get_config_path(ide_type)).expanduser()
    candidates = [hooks_dir / script_name]
    if platform.system() == "Windows":
        candidates.extend(
            [
                hooks_dir / f"{script_name}.bat",
                hooks_dir / f"{script_name}.ps1",
            ]
        )
    existing = [candidate for candidate in candidates if candidate.is_file()]
    assert existing, f"{ide_type}/{script_name}: generated script missing"
    assert script_name in config["hook_scripts"]
    content = existing[0].read_text(encoding="utf-8")
    assert f"--ide {ide_type}" in content, f"{ide_type}/{script_name}: IDE flag missing"
    return existing[0]


def _payload(
    ide_type: str,
    case_name: str,
    event_name: str,
    environment: Dict[str, Path],
) -> Dict[str, Any]:
    project = environment["project"]
    blocked_file = environment["blocked_file"]
    if ide_type == "qwen":
        payload = {
            "hook_event_name": event_name,
            "session_id": "isolated-qwen-e2e",
            "cwd": str(project),
        }
        if event_name == "UserPromptSubmit":
            payload["prompt"] = (
                POST_OUTPUT_MARKER if case_name == "block" else "Describe this project."
            )
        elif event_name == "PreToolUse":
            payload.update(
                tool_name="read_file" if case_name == "block" else "run_shell_command",
                tool_use_id="qwen-e2e-call",
                tool_input=(
                    {"file_path": str(blocked_file)}
                    if case_name == "block"
                    else {"command": "pwd"}
                ),
            )
        elif event_name == "PostToolUse":
            payload.update(
                tool_name="run_shell_command",
                tool_use_id="qwen-e2e-call",
                tool_input={"command": "pwd"},
                tool_response={
                    "llmContent": (
                        POST_OUTPUT_MARKER
                        if case_name == "block"
                        else "clean synthetic output"
                    ),
                    "returnDisplay": "synthetic display",
                },
            )
        return payload
    if ide_type == "goose":
        payload = {
            "event": event_name,
            "session_id": "isolated-ide-e2e",
            "working_dir": str(project),
        }
        if event_name == "PreToolUse":
            payload.update(
                {
                    # This scanner-only fixture disables ordinary permissions.
                    # Exercise directory_rules through a native file-read tool,
                    # as for the other IDEs, not an ungoverned shell command.
                    "tool_name": "read_image" if case_name == "block" else "shell",
                    "tool_call_id": "e2e-call",
                    "tool_input": (
                        {"source": str(blocked_file)}
                        if case_name == "block"
                        else {"command": "pwd"}
                    ),
                }
            )
        elif event_name == "PostToolUse":
            payload.update(
                {
                    "tool_name": "shell",
                    "tool_input": {"command": "pwd"},
                    "tool_output": {
                        "content": [{"type": "text", "text": "clean synthetic output"}]
                    },
                }
            )
        elif event_name == "UserPromptSubmit":
            payload["message"] = "Describe this project."
        return payload
    payload: Dict[str, Any] = {
        "cwd": str(project),
        "session_id": "isolated-ide-e2e",
    }

    if ide_type == "antigravity":
        payload = {
            "conversationId": "isolated-ide-e2e",
            "workspacePaths": [str(project)],
        }
    elif ide_type == "cursor":
        payload["cursor_version"] = "synthetic"
    elif ide_type in ("cline", "zoocode"):
        payload["clineVersion"] = "synthetic"
    elif ide_type == "kiro":
        payload["kiro_version"] = "synthetic"
    elif ide_type == "gemini":
        transcript = project / "gemini-transcript.jsonl"
        transcript.write_text("{}\n", encoding="utf-8")
        payload["transcript_path"] = str(transcript)
    elif ide_type == "codex":
        payload.update({"codex_version": "synthetic", "model": "synthetic-model"})
    elif ide_type == "augment":
        payload["is_mcp_tool"] = False
    elif ide_type == "grok":
        payload = {
            "workspaceRoot": str(project),
            "sessionId": "isolated-ide-e2e",
        }

    payload_event_name = event_name
    if ide_type == "kiro":
        payload_event_name = {
            "PromptSubmit": "prompt_submit",
            "PreToolUse": "pre_tool_use",
            "PostToolUse": "post_tool_use",
        }.get(event_name, event_name)

    if ide_type == "grok":
        payload["hookEventName"] = payload_event_name
    elif ide_type == "crush":
        payload["event"] = payload_event_name
    elif ide_type == "antigravity":
        # The event is declared by --hook-event, never named in the payload.
        pass
    elif ide_type == "windsurf":
        payload["agent_action_name"] = payload_event_name
    else:
        payload["hook_event_name"] = payload_event_name

    if case_name == "allow":
        if ide_type == "crush":
            payload.update(
                {
                    "tool_name": "Read",
                    "tool_input": {"file_path": str(project / "README.md")},
                }
            )
        elif ide_type == "antigravity":
            payload["invocationNum"] = 1
        elif ide_type == "grok":
            payload["userPrompt"] = "List the files in this synthetic project."
        else:
            payload["prompt"] = "List the files in this synthetic project."
        return payload

    if case_name == "block":
        if ide_type == "cursor":
            if event_name == "beforeShellExecution":
                command = f"cat {blocked_file}"
                payload.update(
                    {
                        "command": command,
                        "tool_input": {"command": command},
                    }
                )
            else:
                payload.update(
                    {
                        "tool_name": "Read",
                        "file_path": str(blocked_file),
                        "content": "safe synthetic fixture",
                    }
                )
        elif ide_type == "copilot":
            payload.update(
                {
                    "toolName": "Read",
                    "toolArgs": json.dumps({"file_path": str(blocked_file)}),
                }
            )
        elif ide_type == "grok":
            payload.update(
                {
                    "toolName": "read_file",
                    "toolInput": {"path": str(blocked_file)},
                }
            )
        elif ide_type == "windsurf":
            payload.update(
                {
                    "tool_name": "Read",
                    "tool_input": {"file_path": str(blocked_file)},
                    "tool_info": {
                        "name": "Read",
                        "file_path": str(blocked_file),
                    },
                }
            )
        elif ide_type == "antigravity":
            payload.update(
                {
                    "toolCall": {
                        "name": "view_file",
                        "args": {"AbsolutePath": str(blocked_file)},
                    },
                    "stepIdx": 1,
                }
            )
            return payload
        else:
            tool_name = "view" if ide_type == "augment" else "Read"
            payload.update(
                {
                    "tool_name": tool_name,
                    "tool_input": {"file_path": str(blocked_file)},
                }
            )
        return payload

    if case_name == "post":
        if ide_type == "antigravity":
            # PostToolUse carries the originating toolCall and an error field;
            # it carries no tool output at all, so nothing can be redacted.
            payload.update(
                {
                    "toolCall": {"name": "run_command", "args": {"CommandLine": "ls"}},
                    "stepIdx": 2,
                    "error": "",
                }
            )
            return payload
        if ide_type == "grok":
            payload.update(
                {
                    "toolName": "run_terminal_command",
                    "toolOutput": {"output": POST_OUTPUT_MARKER},
                }
            )
        else:
            tool_name = "launch-process" if ide_type == "augment" else "Bash"
            payload.update(
                {
                    "tool_name": tool_name,
                    "tool_response": {"output": POST_OUTPUT_MARKER},
                }
            )
        if ide_type == "windsurf":
            payload["tool_info"] = {"name": "Bash"}
        return payload

    raise AssertionError(f"Unknown E2E case: {case_name}")


def _run_command(
    command: Union[str, List[str]],
    payload: Dict[str, Any],
    environment: Dict[str, Path],
) -> subprocess.CompletedProcess:
    if isinstance(command, str):
        command_args = shlex.split(command, posix=platform.system() != "Windows")
    else:
        command_args = command
    return subprocess.run(
        command_args,
        cwd=environment["project"],
        env=os.environ.copy(),
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        timeout=30,
    )


def _json_output(result: subprocess.CompletedProcess) -> Any:
    if not result.stdout.strip():
        return None
    try:
        return json.loads(result.stdout)
    except json.JSONDecodeError:
        return None


def _response_is_blocked(value: Any) -> bool:
    if isinstance(value, dict):
        if value.get("permission") == "deny":
            return True
        if value.get("permissionDecision") == "deny":
            return True
        if value.get("decision") in ("block", "deny"):
            return True
        if value.get("cancel") is True:
            return True
        if value.get("continue") is False:
            return True
        return any(_response_is_blocked(child) for child in value.values())
    if isinstance(value, list):
        return any(_response_is_blocked(child) for child in value)
    return False


def _contains_transform(value: Any) -> bool:
    if isinstance(value, dict):
        if any(
            key in value
            for key in (
                "updatedToolOutput",
                "updatedMCPToolOutput",
                "updated_mcp_tool_output",
                "modifiedToolOutput",
                "modifiedResult",
            )
        ):
            return True
        return any(_contains_transform(child) for child in value.values())
    if isinstance(value, list):
        return any(_contains_transform(child) for child in value)
    return False


def _assert_runtime_case(
    ide_type: str,
    case_name: str,
    event_name: str,
    command: Union[str, List[str]],
    environment: Dict[str, Path],
) -> None:
    result = _run_command(
        command,
        _payload(ide_type, case_name, event_name, environment),
        environment,
    )
    response = _json_output(result)
    label = f"{ide_type}/{event_name}/{case_name}"

    if case_name == "allow":
        assert result.returncode == 0, f"{label}: allow returned {result.returncode}"
        assert not _response_is_blocked(response), f"{label}: allow response denied"
    elif case_name == "block":
        if ide_type == "qwen":
            assert (
                result.returncode == 0
            ), f"{label}: expected a scanner denial, not a failed hook"
            assert POST_OUTPUT_MARKER not in result.stdout
            if event_name == "PreToolUse":
                specific = response.get("hookSpecificOutput", {})
                assert specific.get("hookEventName") == "PreToolUse"
                assert specific.get("permissionDecision") == "deny"
            else:
                assert response.get("decision") in {"block", "deny"}
                assert response.get("continue") is False
        assert result.returncode != 0 or _response_is_blocked(
            response
        ), f"{label}: block path was allowed"
    elif case_name == "post":
        combined_output = f"{result.stdout}\n{result.stderr}"
        assert result.returncode == 0, f"{label}: post returned {result.returncode}"
        assert (
            POST_OUTPUT_MARKER not in combined_output
        ), f"{label}: output was not redacted"
        assert _contains_transform(response) or any(
            marker in combined_output.upper() for marker in ("HIDDEN", "REDACTED")
        ), f"{label}: redaction response was not returned"


def _assert_plugin_or_extension_bridge(setup: IDESetup, ide_type: str) -> None:
    """Assert the generated plugin or extension satisfies its IDE contract."""
    config = setup.IDE_CONFIGS[ide_type]
    root = Path(setup.get_config_path(ide_type)).expanduser()
    if ide_type == "pi":
        root = root / "ai-guardian"
    if config.get("extension_file"):
        source_path = root / config["extension_file"]
    else:
        source_path = root / (
            "ai-guardian.ts" if config.get("plugin_file") else "index.ts"
        )
    bridge_path = root / config["bridge_file"] if config.get("bridge_file") else None
    package_path = root / "package.json"
    assert source_path.is_file(), f"{ide_type}/setup: plugin source missing"
    if bridge_path is not None:
        assert bridge_path.is_file(), f"{ide_type}/setup: shared bridge missing"
    if config.get("extension_based") and not config.get("extension_file"):
        assert package_path.is_file(), f"{ide_type}/setup: package manifest missing"
    source = source_path.read_text(encoding="utf-8")
    assert ide_type in source, f"{ide_type}/setup: IDE attribution missing"
    if bridge_path is not None:
        bridge = bridge_path.read_text(encoding="utf-8")
        assert (
            "execFileSync" in bridge
            and "AI_GUARDIAN_IDE_TYPE" in bridge
            and "--ide" in bridge
        ), f"{ide_type}/setup: shared process bridge missing"

    if ide_type == "opencode":
        is_v2 = "ai-guardian-opencode-generation: v2" in source
        if is_v2:
            required_events = (
                "ctx.session.hook('prompt'",
                "ctx.tool.hook('execute.before'",
                "ctx.tool.hook('execute.after'",
            )
            registration = _read_json_config(_resolve_opencode_config())
            assert str(source_path) not in registration.get("plugins", [])
            assert str(source_path) not in registration.get("plugin", [])
        else:
            required_events = (
                "tool.execute.before",
                "chat.message",
                "tool.execute.after",
            )
            registration = _read_json_config(_resolve_opencode_config())
            assert str(source_path) in registration.get("plugin", [])
    elif ide_type == "pi":
        required_events = (
            'pi.on("input"',
            'pi.on("before_provider_request"',
            'pi.on("tool_call"',
            'pi.on("tool_result"',
            'pi.on("message_end"',
            'pi.on("user_bash"',
            'pi.on("session_start"',
            'pi.on("session_shutdown"',
        )
    elif ide_type == "kilo":
        required_events = (
            "async 'tool.execute.before'",
            "async 'tool.execute.after'",
            "kilo_plugin_api: 'v1'",
        )
    else:
        required_events = ("prompt_submit", "pre_tool_use", "post_tool_use")
    for event_name in required_events:
        assert event_name in source, f"{ide_type}/{event_name}: bridge missing"


@pytest.mark.parametrize(
    "opencode_version,generation,plugin_package",
    [pytest.param(*case, id=case[1]) for case in _selected_opencode_version_cases()],
)
def test_opencode_versioned_plugin_setup(
    opencode_version,
    generation,
    plugin_package,
    isolated_ide_environment,
    monkeypatch,
):
    """Verify both generated plugin contracts in isolated homes."""
    monkeypatch.setenv("AI_GUARDIAN_OPENCODE_VERSION", opencode_version)
    setup, verification = _install_and_verify("opencode")

    assert verification["opencode_generation"] == generation
    _assert_mcp_registration("opencode", opencode_generation=generation)
    _assert_plugin_or_extension_bridge(setup, "opencode")

    source_path = (
        Path(setup.get_config_path("opencode")).expanduser() / "ai-guardian.ts"
    )
    source = source_path.read_text(encoding="utf-8")
    if plugin_package:
        assert plugin_package in source
    else:
        assert "@opencode/plugin" not in source
        assert "export default {" in source


@pytest.mark.parametrize("ide_type", _selected_ides(), ids=_selected_ides())
def test_install_verify_and_exercise_ide_integration(
    ide_type, isolated_ide_environment
):
    """Install, verify, and exercise the generated integration for one IDE."""
    if ide_type == "goose" and platform.system() == "Windows":
        pytest.skip(
            "Goose command hooks require POSIX sh; native Windows is not qualified"
        )
    if ide_type == "opencode":
        pytest.skip(
            "OpenCode is covered by generation-specific plugin and MCP contracts"
        )

    setup, verification = _install_and_verify(ide_type)
    _assert_mcp_registration(ide_type)
    if ide_type == "qwen":
        user_path = Path(setup.get_config_path("qwen")).expanduser()
        before = user_path.read_bytes()
        project = isolated_ide_environment["project"]
        context = project / "QWEN.md"
        context.write_text("User-owned project instructions", encoding="utf-8")
        success, message = setup.setup_ide_hooks(
            "qwen", scope="project", project_dir=str(project)
        )
        assert success, f"qwen/project-setup: {message}"
        _install_mcp_config(setup, "qwen", scope="project", project_dir=str(project))
        project_verification = setup.verify_ide_setup(
            "qwen", scope="project", project_dir=str(project)
        )
        assert project_verification["healthy"], project_verification
        assert project_verification["project_hook_approval"] == "unverified"
        _assert_mcp_registration("qwen", scope="project", project_dir=str(project))
        assert user_path.read_bytes() == before
        assert context.read_text(encoding="utf-8") == "User-owned project instructions"
    if ide_type == "omp":
        hook = Path(verification["config_path"]).expanduser() / "ai-guardian.ts"
        source = hook.read_text(encoding="utf-8")
        assert 'hook_source: "omp"' in source
        assert 'pi.on("tool_call"' in source
        assert 'pi.on("tool_result"' in source
        assert "return { block: true" in source
        mcp_path = Path(_mcp_config_path(ide_type)).expanduser()
        assert mcp_path.is_file()
        return

    if ide_type == "cursor":
        cloud_project = isolated_ide_environment["project"] / "cloud-project"
        cloud_project.mkdir()
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            success, message = setup.setup_ide_hooks(
                "cursor",
                force=True,
                scope="project",
                project_dir=str(cloud_project),
            )
            assert success, f"cursor/project-setup: {message}"

        project_verification = setup.verify_ide_setup(
            "cursor", scope="project", project_dir=str(cloud_project)
        )
        assert project_verification["healthy"], (
            "cursor/project-verification: "
            f"{json.dumps(project_verification, sort_keys=True)}"
        )
        assert (cloud_project / ".cursor" / "hooks.json").is_file()
        assert project_verification["mcp_status"] == "external"
        assert not (cloud_project / ".cursor" / "mcp.json").exists()

    if ide_type == "kilo":
        kilo_project = isolated_ide_environment["project"] / "kilo-project"
        kilo_project.mkdir()
        with (
            contextlib.redirect_stdout(io.StringIO()),
            contextlib.redirect_stderr(io.StringIO()),
        ):
            success, message = setup.setup_ide_hooks(
                "kilo",
                force=True,
                scope="project",
                project_dir=str(kilo_project),
            )
            assert success, f"kilo/project-setup: {message}"
            _install_mcp_config(
                setup, "kilo", scope="project", project_dir=str(kilo_project)
            )

        project_verification = setup.verify_ide_setup(
            "kilo", scope="project", project_dir=str(kilo_project)
        )
        assert project_verification["healthy"], (
            "kilo/project-verification: "
            f"{json.dumps(project_verification, sort_keys=True)}"
        )
        _assert_mcp_registration("kilo", scope="project", project_dir=str(kilo_project))
        assert (kilo_project / ".kilo" / "plugin" / "ai-guardian.ts").is_file()
        assert (kilo_project / "kilo.json").is_file()
        assert (
            Path(setup.get_config_path("kilo"))
            .expanduser()
            .joinpath("ai-guardian.ts")
            .is_file()
        )

    if setup.IDE_CONFIGS[ide_type].get("mcp_only"):
        assert verification["events"] == {}
        return

    if setup.IDE_CONFIGS[ide_type].get("plugin_file") or setup.IDE_CONFIGS[
        ide_type
    ].get("extension_based"):
        _assert_plugin_or_extension_bridge(setup, ide_type)
        return

    # Windows setup is structurally verified above. The CI runtime matrix is
    # Linux because .bat execution depends on the host command interpreter.
    if platform.system() == "Windows":
        return

    if not setup.IDE_CONFIGS[ide_type].get("script_based"):
        managed_events = set(setup.expected_hook_manifest(ide_type))
        for event_name in EVENT_CASES[ide_type]:
            assert event_name in managed_events, (
                f"{ide_type}/{event_name}: E2E test event is not "
                "in the managed hook manifest"
            )

    for event_name, cases in EVENT_CASES[ide_type].items():
        for case_name in cases:
            if setup.IDE_CONFIGS[ide_type].get("script_based"):
                command: Union[str, List[str]] = [
                    str(_script_for_event(setup, ide_type, case_name))
                ]
            else:
                command = _command_for_event(setup, ide_type, event_name)
            _assert_runtime_case(
                ide_type,
                case_name,
                event_name,
                command,
                isolated_ide_environment,
            )

    if ide_type == "cursor":
        # These events are adapter-recognized upstream events, not managed
        # AI Guardian hooks. Invoke the same installed command through a
        # managed hook to verify normalization without adding them to setup's
        # required manifest.
        cursor_command = _command_for_event(setup, ide_type, "beforeSubmitPrompt")
        mcp_command = cursor_command
        mcp_result = _run_command(
            mcp_command,
            {
                "cursor_version": "synthetic",
                "hook_event_name": "beforeMCPExecution",
                "mcp_server_name": "synthetic-server",
                "tool_name": "read_file",
                "tool_input": {"path": "README.md"},
            },
            isolated_ide_environment,
        )
        assert mcp_result.returncode == 0
        assert _json_output(mcp_result).get("permission") == "allow"

        failure_command = cursor_command
        failure_result = _run_command(
            failure_command,
            {
                "cursor_version": "synthetic",
                "hook_event_name": "postToolUseFailure",
                "mcp_server_name": "synthetic-server",
                "tool_name": "read_file",
                "error_message": "synthetic failure detail",
            },
            isolated_ide_environment,
        )
        assert failure_result.returncode == 0
        assert _json_output(failure_result) == {}


@pytest.mark.parametrize("event", ["UserPromptSubmit", "PreToolUse", "PostToolUse"])
def test_qwen_malformed_native_payload_is_a_failed_hook(
    event, isolated_ide_environment
):
    """Qwen's installed onFailure:block consumes a nonzero process failure."""
    if "qwen" not in _selected_ides():
        pytest.skip("Qwen is not selected in this isolated matrix job")
    setup, _ = _install_and_verify("qwen")
    data = _payload("qwen", "allow", event, isolated_ide_environment)
    del data["prompt" if event == "UserPromptSubmit" else "tool_input"]
    result = _run_command(
        _command_for_event(setup, "qwen", event), data, isolated_ide_environment
    )
    if event == "PostToolUse":
        assert (
            result.returncode == 0
        ), f"qwen/{event}: malformed payload failed to block"
        response = _json_output(result)
        assert response.get("decision") == "block"
        assert response.get("continue") is False
    else:
        assert result.returncode != 0, f"qwen/{event}: malformed payload allowed"
        assert (
            not result.stdout.strip()
        ), "Failure must not emit an apparent allow decision"
