"""Canonical inventory and matching for supported agent configuration paths.

The setup and MCP registries already know how supported integrations relocate
their user configuration.  This module combines those resolvers with the
documented project-local artifact roots so the tool policy does not maintain a
second collection of unrelated glob patterns.
"""

import logging
import os
import posixpath
import re
import shlex
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from ai_guardian.config.utils import get_project_dir
from ai_guardian.ide_paths import (
    get_explicit_ide_config_path,
    get_ide_home,
)
from ai_guardian.ide_registry import SUPPORTED_IDE_REGISTRY

AGENT_CONFIG_PROTECTION_SECTION = "agent_config_protection"
logger = logging.getLogger(__name__)

_FILE_MUTATION_TOOLS = frozenset(
    {
        "write",
        "edit",
        "notebookedit",
        "delete",
        "remove",
        "removefile",
        "removefiles",
        "move",
        "movefile",
        "rename",
        "renamefile",
        "copy",
        "copyfile",
        "savefile",
        "str-replace-editor",
        "save-file",
        "remove-files",
        "apply_patch",
        "patch",
        "write_file",
        "edit_file",
        "delete_file",
        "move_file",
        "copy_file",
        "rename_file",
        "create_file",
        # Grok's native file mutation name is normalized to Edit by the hook
        # adapter, but direct policy callers can still receive it unchanged.
        "search_replace",
    }
)

SHELL_TOOL_NAMES = frozenset(
    {
        "bash",
        "shell",
        "powershell",
        "pwsh",
        "run_command",
        "shell_exec",
        "send_command_input",
        "launch-process",
        "execute_command",
        "terminal",
        "run_shell_command",
        # Grok's native shell tool name; the hook adapter normally maps it to
        # the canonical Bash name before policy evaluation.
        "run_terminal_command",
    }
)

_SHELL_MUTATING_COMMANDS = frozenset(
    {
        "add-content",
        "attrib",
        "chattr",
        "chmod",
        "chown",
        "clear-content",
        "copy",
        "copy-item",
        "cp",
        "curl",
        "dd",
        "del",
        "erase",
        "install",
        "ln",
        "mkdir",
        "mkfile",
        "move",
        "move-item",
        "mv",
        "new-item",
        "nano",
        "out-file",
        "remove-item",
        "rename",
        "rename-item",
        "rm",
        "rmdir",
        "rsync",
        "scp",
        "sed",
        "set-content",
        "set-item",
        "tee",
        "touch",
        "truncate",
        "vim",
        "vi",
        "wget",
        "emacs",
        "unlink",
    }
)

_SHELL_OPERATORS = frozenset({">", ">>", "<>", "|&"})
_SHELL_COMMAND_SEPARATORS = frozenset(
    {";", "&&", "||", "|", "|&", "&", "(", ")", "`", "{", "}"}
)
_SCRIPT_WRAPPERS = frozenset(
    {"bash", "cmd", "dash", "fish", "ksh", "powershell", "pwsh", "sh", "zsh"}
)
_INTERPRETERS = frozenset(
    {
        "node",
        "nodejs",
        "perl",
        "pypy",
        "pypy3",
        "python",
        "python3",
        "ruby",
    }
)
_INLINE_SCRIPT_OPTIONS = frozenset(
    {
        "-c",
        "-c=",
        "-command",
        "-cmd",
        "-e",
        "-eval",
        "-ic",
        "-lc",
        "-p",
        "--eval",
        "--print",
        "/c",
        "/k",
    }
)
_PATH_BOUNDARY_CHARS = r"A-Za-z0-9_.$%+@\-"
_PATH_ARGUMENT_KEYS = (
    "file_path",
    "filePath",
    "path",
    "target",
    "target_path",
    "targetPath",
    "source",
    "source_path",
    "sourcePath",
    "destination",
    "destination_path",
    "destinationPath",
    "new_path",
    "newPath",
    "old_path",
    "oldPath",
    "notebook_path",
    "notebookPath",
    "filename",
    "file",
    "files",
    "file_paths",
    "filePaths",
    "paths",
)

_PROJECT_ARTIFACTS: Dict[str, Tuple[Tuple[str, bool], ...]] = {
    "claude": ((".claude", True), (".mcp.json", False)),
    "cursor": ((".cursor", True),),
    "copilot": ((".github/hooks", True), (".github/skills", True)),
    "grok": ((".grok", True),),
    "goose": (
        (".agents/plugins", True),
        (".config/goose", True),
        (".goosehints", False),
    ),
    "codex": ((".codex", True),),
    "windsurf": ((".windsurf", True), (".codeium/windsurf", True)),
    "gemini": ((".gemini", True),),
    "qwen": ((".qwen", True), (".mcp.json", False), ("QWEN.md", False)),
    "antigravity": ((".agents", True),),
    "cline": ((".clinerules", True),),
    "zoocode": ((".clinerules", True),),
    "kiro": ((".kiro", True),),
    "aiderdesk": ((".aider-desk", True),),
    "openclaw": ((".openclaw", True),),
    "opencode": (
        ("opencode.json", False),
        ("opencode.jsonc", False),
        (".opencode", True),
    ),
    "kilo": (
        ("kilo.json", False),
        ("kilo.jsonc", False),
        ("opencode.json", False),
        ("opencode.jsonc", False),
        (".kilo", True),
        (".kilocode", True),
    ),
    "pi": ((".pi", True),),
    "omp": ((".omp", True),),
    "augment": ((".augment", True),),
    "crush": ((".crush.json", False), (".crush", True)),
    "junie": ((".junie", True),),
}

_GLOBAL_ARTIFACT_ROOTS: Dict[str, Tuple[str, ...]] = {
    "claude": ("~/.claude",),
    "cursor": ("~/.cursor",),
    "copilot": ("~/.github/hooks", "~/.copilot"),
    "grok": ("~/.grok",),
    "goose": ("~/.config/goose", "~/.agents/plugins"),
    "codex": ("~/.codex",),
    "windsurf": ("~/.windsurf", "~/.codeium/windsurf"),
    "gemini": ("~/.gemini",),
    "qwen": ("~/.qwen",),
    "antigravity": ("~/.gemini/config",),
    "cline": ("~/.cline",),
    "zoocode": ("~/.cline",),
    "kiro": ("~/.kiro",),
    "aiderdesk": ("~/.aider-desk",),
    "openclaw": ("~/.openclaw",),
    "opencode": ("~/.config/opencode",),
    "kilo": ("~/.config/kilo", "~/.kilo", "~/.kilocode"),
    "pi": ("~/.pi",),
    "omp": ("~/.omp",),
    "augment": ("~/.augment",),
    "crush": ("~/.config/crush",),
    "junie": ("~/.junie",),
}


@dataclass(frozen=True)
class ProtectedAgentPath:
    """One normalized protected path or directory root."""

    path: str
    integration: str
    scope: str
    recursive: bool = False
    kind: str = "configuration"


@dataclass(frozen=True)
class AgentConfigMatch:
    """A protected inventory rule and the safe target extracted from input."""

    rule: ProtectedAgentPath
    operation_target: str


def is_shell_tool_name(tool_name: Optional[str]) -> bool:
    """Return whether a tool name executes shell or process commands."""
    return isinstance(tool_name, str) and tool_name.lower() in SHELL_TOOL_NAMES


def is_file_mutation_tool(tool_name: Optional[str]) -> bool:
    """Return whether a tool can mutate a file or directory directly."""
    return isinstance(tool_name, str) and tool_name.lower() in _FILE_MUTATION_TOOLS


def is_agent_config_mutation_tool(tool_name: Optional[str]) -> bool:
    """Return whether *tool_name* needs the agent-config protection check."""
    return is_shell_tool_name(tool_name) or is_file_mutation_tool(tool_name)


def is_agent_config_protection_enabled(config: Optional[Dict]) -> bool:
    """Resolve the protection setting with a secure default.

    This setting is deliberately stricter than the generic feature helper:
    only an actual boolean ``false`` is an explicit opt-out.  Missing sections,
    malformed values, and time-based objects all remain enabled.
    """
    section = (
        config.get(AGENT_CONFIG_PROTECTION_SECTION)
        if isinstance(config, dict)
        else None
    )
    if not isinstance(section, dict):
        return True
    value = section.get("enabled")
    return value if isinstance(value, bool) else True


def _expand_path(value: str) -> str:
    return os.path.expanduser(os.path.expandvars(str(value).strip().strip("'\"")))


def _is_windows_absolute(value: str) -> bool:
    return bool(re.match(r"^[A-Za-z]:/", value)) or value.startswith("//")


def _is_absolute_path(value: str) -> bool:
    expanded = _expand_path(value).replace("\\", "/")
    return Path(expanded).is_absolute() or _is_windows_absolute(expanded)


def _normalize_path(value: str, base_dir: str) -> str:
    """Normalize a path for cross-platform comparison without requiring it to exist."""
    expanded = _expand_path(value).replace("\\", "/")
    if _is_windows_absolute(expanded):
        normalized = posixpath.normpath(expanded)
    else:
        path = Path(expanded)
        if not path.is_absolute():
            path = Path(base_dir) / path
        try:
            normalized = path.resolve(strict=False).as_posix()
        except OSError:
            normalized = posixpath.normpath(path.as_posix())
    if normalized != "/":
        normalized = normalized.rstrip("/")
    return normalized.casefold()


def _path_variants(path: str, project_dir: str) -> Tuple[str, ...]:
    """Return textual spellings commonly used by shell commands."""
    normalized = path.replace("\\", "/").casefold()
    variants = {normalized, normalized.replace("/", "\\")}
    try:
        home = Path.home().resolve(strict=False).as_posix().casefold()
        if normalized.startswith(home.rstrip("/") + "/"):
            relative_home = normalized[len(home.rstrip("/")) + 1 :]
            windows_relative_home = relative_home.replace("/", "\\")
            variants.update({f"~/{relative_home}", "~\\" + windows_relative_home})
    except OSError:
        logger.debug("Unable to resolve the current home directory for path variants")
    try:
        project = _normalize_path(project_dir, project_dir)
        if normalized.startswith(project.rstrip("/") + "/"):
            relative = normalized[len(project.rstrip("/")) + 1 :]
            variants.update({relative, f"./{relative}", relative.replace("/", "\\")})
    except (OSError, ValueError):
        logger.debug("Unable to resolve the active project directory for path variants")
    return tuple(item for item in variants if item)


def _safe_path(value: Optional[str], base_dir: str) -> Optional[str]:
    if not isinstance(value, str) or not value.strip():
        return None
    return _normalize_path(value, base_dir)


def _iter_nested_path_values(value, key: Optional[str] = None) -> Iterable[str]:
    if isinstance(value, dict):
        for child_key, child_value in value.items():
            yield from _iter_nested_path_values(child_value, str(child_key))
    elif isinstance(value, (list, tuple)):
        for child in value:
            yield from _iter_nested_path_values(child, key)
    elif key in _PATH_ARGUMENT_KEYS and isinstance(value, str):
        yield value


def _shell_tokens(command: str) -> List[str]:
    normalized = command.replace("\r\n", "\n").replace("\r", "\n").replace("\n", ";")
    for posix in (True, False):
        try:
            lexer = shlex.shlex(
                normalized,
                posix=posix,
                punctuation_chars=";&|()<>`{}",
            )
            lexer.whitespace_split = True
            lexer.commenters = ""
            tokens = list(lexer)
            if tokens:
                return tokens
        except (TypeError, ValueError):
            continue
    return []


def _shell_segments(tokens: Sequence[str]) -> List[List[str]]:
    """Split shell tokens so mutation state cannot leak across commands."""
    segments: List[List[str]] = []
    current: List[str] = []
    for token in tokens:
        if token in _SHELL_COMMAND_SEPARATORS:
            if current:
                segments.append(current)
                current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    return segments


def _clean_shell_token(token: str) -> str:
    value = str(token).strip()
    while len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        value = value[1:-1].strip()
    return value.rstrip(",;")


def _token_path_values(token: str) -> Tuple[str, ...]:
    """Return path-like spellings from one shell argument."""
    value = _clean_shell_token(token)
    if not value:
        return ()
    values = [value]
    if "=" in value and not value.startswith(("==", "!=")):
        _, assigned = value.split("=", 1)
        assigned = _clean_shell_token(assigned)
        if assigned:
            values.append(assigned)
    return tuple(values)


def _inline_script_values(tokens: Sequence[str]) -> Tuple[str, ...]:
    """Return code strings passed to supported shell/interpreter wrappers."""
    values: List[str] = []
    wrapper_names = _SCRIPT_WRAPPERS | _INTERPRETERS
    for index, token in enumerate(tokens):
        if _token_basename(token) not in wrapper_names:
            continue
        for option_index in range(index + 1, len(tokens)):
            raw_option = _clean_shell_token(tokens[option_index]).casefold()
            option = raw_option.split("=", 1)[0]
            if raw_option in _INLINE_SCRIPT_OPTIONS or option in _INLINE_SCRIPT_OPTIONS:
                if "=" in tokens[option_index]:
                    code = tokens[option_index].split("=", 1)[1]
                elif option_index + 1 < len(tokens):
                    code = tokens[option_index + 1]
                else:
                    code = ""
                if code:
                    values.append(_clean_shell_token(code))
                break
            if option.startswith("-") or option.startswith("/"):
                continue
            break
    return tuple(values)


def _inline_code_mutates(code: str) -> bool:
    """Recognize common write/delete APIs without treating display text as a target."""
    if not isinstance(code, str) or not code.strip():
        return False
    patterns = (
        r"\b(?:Path|path)\s*\([^)]*\)\s*\.\s*"
        r"(?:write_text|write_bytes|unlink|rename|replace|mkdir|makedirs|rmdir|touch|chmod)\s*\(",
        r"\b(?:os|fs(?:\.promises)?|File|Files|shutil|FileUtils)\s*\.\s*"
        r"(?:write(?:File|FileSync)?|appendFile(?:Sync)?|unlink(?:Sync)?|"
        r"rm(?:Sync)?|rename(?:Sync)?|mkdir(?:Sync)?|copy(?:File)?(?:Sync)?|"
        r"cp(?:Sync)?|move|rmtree|copytree|remove|replace|delete|chmod)\s*\(",
        r"\b(?:open|io\.open)\s*\([^)]*,\s*['\"][^'\"]*[wax+][^'\"]*['\"]",
        r"\b(?:open|io\.open)\s*\([^)]*,\s*mode\s*=\s*['\"][^'\"]*[wax+][^'\"]*['\"]",
        r"\b(?:subprocess|child_process)\s*\.\s*"
        r"(?:run|call|check_call|Popen|exec|execFile|spawn)\s*\([^)]*\b"
        r"(?:rm|rmdir|mv|move|cp|copy|chmod|touch|mkdir|unlink|del|erase)\b",
        r"\b(?:subprocess|child_process)\s*\.\s*"
        r"(?:run|call|check_call|Popen|exec|execFile|spawn)\s*\([^)]*(?:>>?|<>)",
        r"\b(?:os|child_process)\s*\.\s*system\s*\([^)]*\b"
        r"(?:rm|rmdir|mv|move|cp|copy|chmod|touch|mkdir|unlink|del|erase)\b",
        r"\b(?:os|child_process)\s*\.\s*system\s*\([^)]*(?:>>?|<>)",
    )
    return any(re.search(pattern, code, re.IGNORECASE) for pattern in patterns)


def _split_inline_arguments(value: str) -> Tuple[str, ...]:
    """Split a small function-call argument list without evaluating it."""
    parts: List[str] = []
    start = 0
    quote: Optional[str] = None
    escaped = False
    depth = 0
    for index, char in enumerate(value):
        if escaped:
            escaped = False
            continue
        if char == "\\" and quote:
            escaped = True
            continue
        if quote:
            if char == quote:
                quote = None
            continue
        if char in "'\"":
            quote = char
        elif char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        elif char == "," and depth == 0:
            parts.append(value[start:index].strip())
            start = index + 1
    parts.append(value[start:].strip())
    return tuple(part for part in parts if part)


def _inline_mutation_fragments(code: str) -> Tuple[str, ...]:
    """Return only arguments that can be filesystem mutation targets."""
    fragments: List[str] = []
    path_methods = (
        r"write_text|write_bytes|unlink|rename|replace|mkdir|makedirs|"
        r"rmdir|touch|chmod"
    )
    path_pattern = re.compile(
        rf"\b(?:Path|path)\s*\((?P<args>[^()]*)\)\s*\.\s*"
        rf"(?P<method>{path_methods})\s*\(",
        re.IGNORECASE,
    )
    for match in path_pattern.finditer(code):
        arguments = _split_inline_arguments(match.group("args"))
        if arguments:
            fragments.append(arguments[0])
        if match.group("method").casefold() in {"rename", "replace"}:
            if len(arguments) > 1:
                fragments.append(arguments[1])

    open_pattern = re.compile(
        r"\b(?:open|io\.open)\s*\((?P<args>[^()]*)\)", re.IGNORECASE
    )
    for match in open_pattern.finditer(code):
        arguments = _split_inline_arguments(match.group("args"))
        if arguments:
            fragments.append(arguments[0])

    module_methods = (
        r"write(?:File|FileSync)?|appendFile(?:Sync)?|unlink(?:Sync)?|"
        r"rm(?:Sync)?|rename(?:Sync)?|mkdir(?:Sync)?|copy(?:File)?(?:Sync)?|"
        r"cp(?:Sync)?|move|rmtree|copytree|remove|replace|delete|chmod"
    )
    module_pattern = re.compile(
        rf"\b(?:os|fs(?:\.promises)?|File|Files|shutil|FileUtils)\s*\.\s*"
        rf"(?P<method>{module_methods})\s*\((?P<args>[^()]*)\)",
        re.IGNORECASE,
    )
    for match in module_pattern.finditer(code):
        arguments = _split_inline_arguments(match.group("args"))
        if not arguments:
            continue
        fragments.append(arguments[0])
        if (
            match.group("method").casefold()
            in {
                "copy",
                "copyfile",
                "copyfilesync",
                "cp",
                "cpsync",
                "move",
                "rename",
                "replace",
            }
            and len(arguments) > 1
        ):
            fragments.append(arguments[1])

    command_pattern = re.compile(
        r"\b(?:subprocess|child_process|os)\s*\.\s*"
        r"(?:run|call|check_call|Popen|exec|execFile|spawn|system)\s*"
        r"\((?P<args>[^()]*)\)",
        re.IGNORECASE,
    )
    fragments.extend(match.group("args") for match in command_pattern.finditer(code))
    return tuple(fragments)


def _shell_segment_mutates(segment: Sequence[str]) -> bool:
    """Return whether one shell segment can perform a filesystem mutation."""
    if any(token in _SHELL_OPERATORS for token in segment):
        return True

    for index, token in enumerate(segment):
        basename = _token_basename(token)
        if basename in _SHELL_MUTATING_COMMANDS:
            if basename == "sed":
                return any(
                    item in {"-i", "--in-place"} or item.startswith("-i")
                    for item in segment[index + 1 :]
                )
            return True
        if basename == "git" and index + 1 < len(segment):
            if _clean_shell_token(segment[index + 1]).casefold() in {
                "mv",
                "rm",
                "config",
                "clean",
            }:
                return True
        if basename in _SCRIPT_WRAPPERS | _INTERPRETERS:
            inline_values = _inline_script_values(segment)
            if inline_values:
                return any(_inline_code_mutates(value) for value in inline_values)
            return True
    return False


def _shell_target_tokens(segment: Sequence[str]) -> Tuple[str, ...]:
    """Return likely operation operands, excluding inline script content."""
    candidates: List[str] = []
    for index, token in enumerate(segment):
        if token in _SHELL_OPERATORS:
            if index + 1 < len(segment):
                candidates.append(segment[index + 1])

    inline_values = _inline_script_values(segment)
    for index, token in enumerate(segment):
        basename = _token_basename(token)
        if basename in _SCRIPT_WRAPPERS | _INTERPRETERS and inline_values:
            continue
        if basename in _SHELL_MUTATING_COMMANDS:
            candidates.extend(segment[index + 1 :])
        elif basename == "git" and index + 1 < len(segment):
            if _clean_shell_token(segment[index + 1]).casefold() in {
                "mv",
                "rm",
                "config",
                "clean",
            }:
                candidates.extend(segment[index + 2 :])
        elif basename in _SCRIPT_WRAPPERS | _INTERPRETERS and not inline_values:
            candidates.extend(segment[index + 1 :])
    return tuple(candidates)


def _token_basename(token: str) -> str:
    cleaned = _clean_shell_token(token).replace("\\", "/")
    return cleaned.rstrip("/").rsplit("/", 1)[-1].casefold()


class AgentConfigInventory:
    """Resolved user and active-workspace agent configuration inventory."""

    def __init__(self, paths: Sequence[ProtectedAgentPath], project_dir: str):
        self.paths = tuple(paths)
        self.project_dir = project_dir

    @property
    def protected_paths(self) -> Tuple[str, ...]:
        """Return normalized protected paths for diagnostics and tests."""
        return tuple(item.path for item in self.paths)

    def match_path(
        self, candidate: str, *, base_dir: Optional[str] = None
    ) -> Optional[ProtectedAgentPath]:
        """Return the inventory item containing *candidate*, if any."""
        candidate_key = _safe_path(candidate, base_dir or self.project_dir)
        if not candidate_key:
            return None
        for item in self.paths:
            if candidate_key == item.path:
                return item
            if item.recursive and candidate_key.startswith(item.path.rstrip("/") + "/"):
                return item
        return None

    def _match_token(
        self, token: str, *, base_dir: str, split_assignment: bool = True
    ) -> Optional[AgentConfigMatch]:
        values = _token_path_values(token) if split_assignment else (token,)
        for value in values:
            matched = self.match_path(value, base_dir=base_dir)
            if matched is not None:
                return AgentConfigMatch(matched, _normalize_path(value, base_dir))
        return None

    def _match_text(self, text: str, *, base_dir: str) -> Optional[AgentConfigMatch]:
        """Match complete path spellings in inline code, never substrings."""
        if not isinstance(text, str) or not text:
            return None
        normalized_text = text.replace("\\", "/")
        for item in self.paths:
            variants = _path_variants(item.path, self.project_dir) + _path_variants(
                item.path, base_dir
            )
            for variant in sorted(set(variants), key=len, reverse=True):
                normalized_variant = variant.replace("\\", "/")
                if not normalized_variant:
                    continue
                suffix_boundary = _PATH_BOUNDARY_CHARS
                if not item.recursive:
                    suffix_boundary += "/"
                pattern = (
                    rf"(?<![{_PATH_BOUNDARY_CHARS}])"
                    rf"{re.escape(normalized_variant)}"
                    rf"(?![{suffix_boundary}])"
                )
                match = re.search(pattern, normalized_text, re.IGNORECASE)
                if match:
                    operation_target = _normalize_path(match.group(0), base_dir)
                    if self.match_path(operation_target, base_dir=base_dir) is not None:
                        return AgentConfigMatch(item, operation_target)
        return None

    def _match_inline_code(
        self, code: str, *, base_dir: str, depth: int
    ) -> Optional[AgentConfigMatch]:
        for fragment in _inline_mutation_fragments(code):
            nested_tokens = _shell_tokens(fragment)
            for nested_segment in _shell_segments(nested_tokens):
                matched = self._match_shell_segment(
                    nested_segment, base_dir=base_dir, depth=depth + 1
                )
                if matched is not None:
                    return matched
            matched = self._match_text(fragment, base_dir=base_dir)
            if matched is not None:
                return matched
        return None

    def _match_shell_segment(
        self,
        segment: Sequence[str],
        *,
        base_dir: str,
        depth: int = 0,
    ) -> Optional[AgentConfigMatch]:
        if depth > 6:
            return None

        # Shell and interpreter wrappers carry a second command in one quoted
        # argument.  Evaluate that command independently so a read-only segment
        # cannot inherit mutation state from an unrelated sibling command.
        for script in _inline_script_values(segment):
            nested_tokens = _shell_tokens(script)
            for nested_segment in _shell_segments(nested_tokens):
                matched = self._match_shell_segment(
                    nested_segment, base_dir=base_dir, depth=depth + 1
                )
                if matched is not None:
                    return matched

        if not _shell_segment_mutates(segment):
            return None

        for token in _shell_target_tokens(segment):
            matched = self._match_token(token, base_dir=base_dir)
            if matched is not None:
                return matched

        for script in _inline_script_values(segment):
            if _inline_code_mutates(script):
                matched = self._match_inline_code(
                    script, base_dir=base_dir, depth=depth
                )
                if matched is not None:
                    return matched
        return None

    def match_mutation_details(
        self, tool_name: str, tool_input: Dict, hook_data: Optional[Dict] = None
    ) -> Optional[AgentConfigMatch]:
        """Return the matched rule and the operation target, if protected."""
        if is_file_mutation_tool(tool_name):
            for value in _iter_nested_path_values(tool_input):
                matched = self._match_token(
                    value, base_dir=self.project_dir, split_assignment=False
                )
                if matched is not None:
                    return matched
            return None

        if not is_shell_tool_name(tool_name):
            return None

        command = None
        if isinstance(tool_input, dict):
            for key in (
                "command",
                "commandLine",
                "CommandLine",
                "commandline",
                "script",
                "cmd",
            ):
                if isinstance(tool_input.get(key), str):
                    command = tool_input[key]
                    break
        if command is None and isinstance(hook_data, dict):
            for key in (
                "command",
                "commandLine",
                "CommandLine",
                "commandline",
                "script",
                "cmd",
            ):
                if isinstance(hook_data.get(key), str):
                    command = hook_data[key]
                    break
        if not command:
            return None

        execution_dir = self.project_dir
        if isinstance(hook_data, dict):
            candidate_dir = hook_data.get("working_dir") or hook_data.get("cwd")
            if isinstance(candidate_dir, str) and _is_absolute_path(candidate_dir):
                execution_dir = _normalize_path(candidate_dir, self.project_dir)

        tokens = _shell_tokens(command)
        for segment in _shell_segments(tokens):
            matched = self._match_shell_segment(segment, base_dir=execution_dir)
            if matched is not None:
                return matched
        return None

    def match_mutation(
        self, tool_name: str, tool_input: Dict, hook_data: Optional[Dict] = None
    ) -> Optional[ProtectedAgentPath]:
        """Return the protected target of a direct or shell mutation."""
        matched = self.match_mutation_details(tool_name, tool_input, hook_data)
        return matched.rule if matched is not None else None


def _add_path(
    paths: List[ProtectedAgentPath],
    seen: set,
    value: Optional[str],
    integration: str,
    scope: str,
    project_dir: str,
    *,
    recursive: bool = False,
    kind: str = "configuration",
) -> None:
    if not value:
        return
    normalized = _safe_path(value, project_dir)
    if not normalized:
        return
    identity = (normalized, integration, scope, recursive)
    if identity in seen:
        return
    seen.add(identity)
    paths.append(
        ProtectedAgentPath(
            path=normalized,
            integration=integration,
            scope=scope,
            recursive=recursive,
            kind=kind,
        )
    )


def _add_project_artifacts(
    paths: List[ProtectedAgentPath],
    seen: set,
    project_dir: str,
) -> None:
    for integration in SUPPORTED_IDE_REGISTRY:
        for relative, recursive in _PROJECT_ARTIFACTS.get(integration.key, ()):
            _add_path(
                paths,
                seen,
                _join_project_path(project_dir, relative),
                integration.key,
                "project",
                project_dir,
                recursive=recursive,
                kind="project configuration",
            )


def _join_project_path(project_dir: str, relative: str) -> str:
    if _is_windows_absolute(project_dir):
        return project_dir.rstrip("\\/") + "/" + relative
    return str(Path(project_dir) / relative)


def build_agent_config_inventory(
    project_dir: Optional[str] = None,
) -> AgentConfigInventory:
    """Build the protected user/global and active-project path inventory."""
    raw_project = str(project_dir or get_project_dir())
    if _is_windows_absolute(raw_project.replace("\\", "/")):
        active_project = raw_project.replace("\\", "/").casefold().rstrip("/")
    else:
        active_project = str(Path(raw_project).expanduser().resolve())
    paths: List[ProtectedAgentPath] = []
    seen: set = set()

    # Imports stay local: setup hooks and MCP modules both import ide_paths.
    from ai_guardian.setup.hooks import IDESetup
    from ai_guardian.setup.mcp import get_mcp_config_path, get_pi_extension_dir

    setup = IDESetup()
    global_directory_integrations = {
        "aiderdesk",
        "chatgpt",
        "kilo",
        "openclaw",
        "opencode",
    }
    for integration in SUPPORTED_IDE_REGISTRY:
        key = integration.key
        global_roots = _GLOBAL_ARTIFACT_ROOTS.get(key, ())
        if key == "goose":
            from ai_guardian.goose_support import (
                goose_config_dir,
                goose_plugins_dir,
                goose_user_settings_path,
            )

            global_roots = (
                str(goose_config_dir()),
                str(goose_plugins_dir()),
                str(goose_user_settings_path().parent),
            )
        relocated_home = get_ide_home(key)
        if key == "kilo":
            default_config_root = (
                Path(os.environ.get("XDG_CONFIG_HOME", "~/.config")).expanduser()
                / "kilo"
            )
            global_roots = tuple(
                str(root) for root in (relocated_home, default_config_root) if root
            ) + ("~/.kilo", "~/.kilocode")
        elif relocated_home is not None:
            global_roots = (str(relocated_home),)
        for root in global_roots:
            _add_path(
                paths,
                seen,
                root,
                key,
                "global",
                active_project,
                recursive=True,
                kind="managed integration root",
            )
        if key == "qwen":
            _add_path(
                paths,
                seen,
                os.environ.get("QWEN_CODE_HOOK_APPROVALS_PATH"),
                key,
                "global",
                active_project,
                kind="hook approval configuration",
            )
            _add_path(
                paths,
                seen,
                "~/.agents/skills",
                key,
                "global",
                active_project,
                recursive=True,
                kind="shared agent skills",
            )
            # Qwen Code v0.29.4 also loads system settings/defaults outside
            # QWEN_HOME; defaults follow the selected system settings file.
            system_settings = os.environ.get("QWEN_CODE_SYSTEM_SETTINGS_PATH") or {
                "darwin": "/Library/Application Support/QwenCode/settings.json",
                "win32": "C:/ProgramData/qwen-code/settings.json",
            }.get(sys.platform, "/etc/qwen-code/settings.json")
            system_defaults = os.environ.get(
                "QWEN_CODE_SYSTEM_DEFAULTS_PATH"
            ) or posixpath.join(
                posixpath.dirname(system_settings.replace("\\", "/")),
                "system-defaults.json",
            )
            for system_path in (system_settings, system_defaults):
                _add_path(
                    paths,
                    seen,
                    system_path,
                    key,
                    "system",
                    active_project,
                    kind="system configuration",
                )
        try:
            setup_path = setup.get_config_path(key, scope="user")
        except (OSError, ValueError) as exc:
            logger.warning("Unable to resolve %s user hook path: %s", key, exc)
            setup_path = None

        if key == "pi":
            try:
                _add_path(
                    paths,
                    seen,
                    str(get_pi_extension_dir(scope="user")),
                    key,
                    "global",
                    active_project,
                    recursive=True,
                    kind="managed extension",
                )
            except (OSError, ValueError) as exc:
                logger.warning(
                    "Unable to resolve %s managed extension path: %s", key, exc
                )
        elif setup_path and _is_absolute_path(setup_path):
            _add_path(
                paths,
                seen,
                setup_path,
                key,
                "global",
                active_project,
                recursive=key in global_directory_integrations,
                kind=(
                    "managed integration artifact"
                    if key in global_directory_integrations
                    else "hook configuration"
                ),
            )

        try:
            mcp_path = get_mcp_config_path(key, scope="user")
        except (OSError, ValueError) as exc:
            logger.warning("Unable to resolve %s MCP path: %s", key, exc)
            mcp_path = None
        if key == "crush":
            mcp_path = get_explicit_ide_config_path(key) or Path(
                "~/.config/crush/crush.json"
            )
        if mcp_path and _is_absolute_path(str(mcp_path)):
            _add_path(
                paths,
                seen,
                str(mcp_path),
                key,
                "global",
                active_project,
                kind="MCP configuration",
            )

        if key == "kilo":
            explicit_config = get_explicit_ide_config_path(key)
            if explicit_config:
                _add_path(
                    paths,
                    seen,
                    str(explicit_config),
                    key,
                    "global",
                    active_project,
                    kind="explicit agent configuration",
                )

        if key == "opencode":
            config_path = get_explicit_ide_config_path(key)
            if config_path is None:
                try:
                    from ai_guardian.ide_paths import resolve_opencode_config

                    config_path = resolve_opencode_config()
                except OSError as exc:
                    logger.warning("Unable to resolve OpenCode config path: %s", exc)
                    config_path = None
            if config_path:
                config_dir = Path(config_path).expanduser().parent
                _add_path(
                    paths,
                    seen,
                    str(config_dir / "plugins"),
                    key,
                    "global",
                    active_project,
                    recursive=True,
                    kind="managed plugin",
                )
                _add_path(
                    paths,
                    seen,
                    str(config_dir / "ai-guardian"),
                    key,
                    "global",
                    active_project,
                    recursive=True,
                    kind="managed bridge",
                )
        if key == "chatgpt":
            _add_path(
                paths,
                seen,
                str(Path.home() / ".agents" / "plugins" / "marketplace.json"),
                key,
                "global",
                active_project,
                kind="marketplace configuration",
            )

    # Project paths intentionally use the active workspace directly.  No IDE
    # home environment variable is consulted for this layer.
    _add_project_artifacts(paths, seen, active_project)
    return AgentConfigInventory(paths, active_project)


def get_protected_agent_paths(project_dir: Optional[str] = None) -> Tuple[str, ...]:
    """Return the normalized protected paths for the active workspace."""
    return build_agent_config_inventory(project_dir).protected_paths


def build_managed_goose_inventory(
    project_dir: Optional[str] = None,
) -> AgentConfigInventory:
    """Protect the owned Goose plugin even when general agent config guards are off.

    Goose's plugin settings can deactivate command hooks, so their controlling
    file paths are reserved even before installation. Inventory construction must
    not probe a request-selected plugin directory to decide this boundary.
    Unrelated plugins, other provider files, and project hints are governed only
    by the configurable, general inventory above.
    """
    from ai_guardian.goose_support import (
        goose_config_dir,
        goose_hook_path,
        goose_user_settings_path,
    )

    active_project = project_dir or get_project_dir()
    paths: List[ProtectedAgentPath] = []
    seen: set = set()
    for scope in ("user", "project"):
        root = goose_hook_path(scope, active_project).parent.parent
        _add_path(
            paths,
            seen,
            str(root),
            "goose",
            scope,
            active_project,
            recursive=True,
            kind="managed security plugin",
        )
    controls = (
        (goose_config_dir() / "config.yaml", "user"),
        (goose_user_settings_path(), "user"),
        (Path(active_project) / ".config/goose/settings.json", "project"),
        (Path(active_project) / ".config/goose/settings.local.json", "project"),
    )
    for path, scope in controls:
        _add_path(
            paths,
            seen,
            str(path),
            "goose",
            scope,
            active_project,
            kind="security plugin control",
        )
    return AgentConfigInventory(paths, active_project)


__all__ = [
    "AGENT_CONFIG_PROTECTION_SECTION",
    "AgentConfigMatch",
    "AgentConfigInventory",
    "ProtectedAgentPath",
    "SHELL_TOOL_NAMES",
    "build_agent_config_inventory",
    "build_managed_goose_inventory",
    "get_protected_agent_paths",
    "is_agent_config_mutation_tool",
    "is_agent_config_protection_enabled",
    "is_file_mutation_tool",
    "is_shell_tool_name",
]
