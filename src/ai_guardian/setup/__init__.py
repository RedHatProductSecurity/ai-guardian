#!/usr/bin/env python3
"""
Setup Command for ai-guardian

Thin orchestrator that delegates to focused setup modules.
All symbols are re-exported for backward compatibility.
"""

import contextlib
import io
import json
import logging
import os
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from ai_guardian.config.utils import get_cache_dir, get_config_dir

logger = logging.getLogger(__name__)

_PROJECT_SCOPED_IDES = frozenset(
    {"cursor", "grok", "kilo", "pi", "omp", "goose", "qwen"}
)


def _supports_project_scope(ide_type: Optional[str]) -> bool:
    """Return whether setup supports an explicit project-local target."""
    return ide_type in _PROJECT_SCOPED_IDES


def _normalize_project_setup_target(
    ide_type: Optional[str], scope: str, project_dir: Optional[str]
) -> tuple:
    """Validate and normalize the requested setup target.

    Cursor's normal installation target is the local user configuration. Pi
    uses the same explicit user/project selector for its global or project
    extension directory. Project targets are deliberately opt-in so setup does
    not change an unrelated user installation.
    """
    if ide_type not in _PROJECT_SCOPED_IDES:
        if project_dir or scope != "user":
            return (
                scope,
                project_dir,
                "Project-scoped setup is supported only for Cursor, Grok, Kilo, Pi, OMP, Goose, and Qwen Code.",
            )
        return "user", None, None

    # Treat an explicitly supplied project directory as an explicit project
    # request for callers using the Python API directly.  The CLI sets the
    # scope explicitly as well, but this keeps the API hard to misuse.
    if project_dir and scope == "user":
        scope = "project"

    if scope not in ("user", "project"):
        return (
            scope,
            project_dir,
            f"{ide_type} setup scope must be 'user' or 'project'.",
        )

    if scope == "user":
        return scope, None, None

    if not project_dir:
        return (
            scope,
            project_dir,
            f"{ide_type} project setup requires a project directory.",
        )

    path = Path(project_dir).expanduser()
    if not path.is_dir():
        return (
            scope,
            project_dir,
            f"{ide_type} project directory does not exist or is not a directory: {path}",
        )
    return scope, str(path.resolve()), None


# --- Canonical imports used by orchestrator functions ---

from ai_guardian.setup.utils import (
    _notify_daemon_reload,
    _resolve_binary_path,
    _split_resolved_binary,
    _strip_deprecated_config_keys,
)
from ai_guardian.setup.config import (
    create_default_config,
    _get_default_config_template,
)
from ai_guardian.setup.hooks import (
    IDESetup,
    _auto_install_hook,
    install_precommit_hooks,
    uninstall_precommit_hooks,
)
from ai_guardian.setup.mcp import (
    _MCP_IDE_CONFIGS,
    _MCP_SERVER_ENTRY,
    _codex_mcp_entry,
    _handle_mcp_setup,
    _install_mcp_config,
    _remove_mcp_config,
    get_mcp_config_path,
    verify_mcp_config,
)
from ai_guardian.setup.rules import (
    _RULES_IDE_CONFIGS,
    _RULES_FILE_CONTENT,
    _handle_rules_setup,
)

# --- Re-exports for backward compatibility ---
# These symbols are imported by tests and other modules via
# ``from ai_guardian.setup import X``.

from ai_guardian.setup.utils import (  # noqa: F811,F401
    _create_vbs_wrapper,
    _is_ai_guardian_command,
    _strip_jsonc_comments,
    _substitute_command,
    _upgrade_ide_flag,
    _walk_commands,
)
from ai_guardian.setup.hooks import (  # noqa: F811,F401
    _AIDERDESK_EXTENSION_TS,
    _AIDERDESK_PACKAGE_JSON,
    _AI_GUARDIAN_BRIDGE_TS,
    _OPENCODE_PLUGIN_TS,
    _OPENCODE_PLUGIN_V2_TS,
    _KILO_PLUGIN_TS,
    _PI_EXTENSION_TS,
    _PI_HOOKS_ONLY_PACKAGE_JSON,
    _PI_PACKAGE_JSON,
    _OPENCLAW_PACKAGE_JSON,
    _OPENCLAW_PLUGIN_TS,
)


def _clean_ide_types(value: Any) -> List[str]:
    """Return unique IDE keys while preserving the discovery order."""
    if not isinstance(value, (list, tuple, set)):
        return []
    return list(dict.fromkeys(item for item in value if isinstance(item, str)))


def _list_installed_ides_for_setup(setup: IDESetup) -> List[str]:
    """Discover installed integrations using the same evidence as the tray."""
    for method_name in ("list_installed_ides", "list_detected_ides"):
        method = getattr(setup, method_name, None)
        if not callable(method):
            continue
        try:
            raw_discovered = method()
        except Exception as exc:
            logger.warning("Unable to discover installed IDEs: %s", exc)
            continue
        # Older test doubles and third-party callers may not implement the
        # installed-integration method yet.  Fall back only for an invalid
        # result; an empty, valid result is an authoritative no-op.
        if isinstance(raw_discovered, (list, tuple, set)):
            return _clean_ide_types(raw_discovered)
    return []


def _discover_unconfigured_ides(setup: IDESetup) -> Tuple[List[str], List[str]]:
    """Return installed integrations whose hooks or MCP are not healthy."""
    installed = _list_installed_ides_for_setup(setup)
    unconfigured: List[str] = []
    checker = getattr(setup, "check_hooks_for_ide", None)
    for ide_type in installed:
        try:
            status = checker(ide_type, integrity=True) if callable(checker) else False
        except Exception as exc:
            # A failed integrity check should remain actionable.  The setup
            # implementation performs its own format validation before writing
            # an existing host configuration, so a malformed file is not
            # silently overwritten.
            logger.warning(
                "Unable to verify %s setup; treating it as pending: %s",
                ide_type,
                exc,
            )
            unconfigured.append(ide_type)
            continue

        if isinstance(status, tuple):
            configured = bool(status[0]) if status else False
        elif isinstance(status, dict):
            configured = status.get("healthy") is True
        else:
            configured = status is True
        if not configured:
            unconfigured.append(ide_type)
    return installed, unconfigured


def _select_automatic_setup_ides(
    setup: IDESetup,
    unconfigured: List[str],
    *,
    interactive: bool,
    dry_run: bool,
    force: bool,
) -> Optional[List[str]]:
    """Select automatic setup targets, defaulting to all pending integrations."""
    if len(unconfigured) == 1:
        name = setup.IDE_CONFIGS.get(unconfigured[0], {}).get("name", unconfigured[0])
        print(f"Detected IDE needing setup: {name}")
        return list(unconfigured)

    print("Installed IDE/CLI integrations that need AI Guardian setup:")
    for index, ide_type in enumerate(unconfigured, 1):
        name = setup.IDE_CONFIGS.get(ide_type, {}).get("name", ide_type)
        print(f"  {index}. {name}")

    # --yes is represented by ``interactive=False``. Dry-run also avoids a
    # prompt because it cannot apply any of the selected changes; ``--force``
    # only controls overwrite behavior and must not silently select every IDE.
    if not interactive or dry_run:
        print("Configuring all unconfigured integrations.")
        return list(unconfigured)

    try:
        choice = (
            input(
                "\nSelect integrations to configure [Enter=all, numbers, or s=skip]: "
            )
            .strip()
            .lower()
        )
    except (EOFError, KeyboardInterrupt):
        print("\nSetup skipped.")
        return None

    if not choice or choice in {"a", "all", "y", "yes"}:
        return list(unconfigured)
    if choice in {"s", "skip", "n", "no", "none", "q", "quit"}:
        print("Setup skipped.")
        return None

    tokens = choice.replace(",", " ").split()
    try:
        indexes = [int(token) for token in tokens]
    except ValueError:
        print(
            "Error: Enter 'all', 'skip', or a comma-separated list of numbers.",
            file=sys.stderr,
        )
        return None
    if not indexes or any(index < 1 or index > len(unconfigured) for index in indexes):
        print("Error: Invalid integration selection.", file=sys.stderr)
        return None

    selected = list(dict.fromkeys(unconfigured[index - 1] for index in indexes))
    return selected


def _setup_single_ide(
    setup: IDESetup,
    ide_type: str,
    *,
    dry_run: bool,
    force: bool,
    no_mcp: Optional[bool],
    rules: Optional[bool],
    scope: str,
    project_dir: Optional[str],
) -> bool:
    """Install one integration's hooks, MCP registration, and optional rules."""
    if ide_type not in setup.IDE_CONFIGS:
        print(f"Error: Unknown IDE type: {ide_type}", file=sys.stderr)
        print(f"Supported IDEs: {', '.join(setup.IDE_CONFIGS.keys())}", file=sys.stderr)
        return False

    scope, project_dir, target_error = _normalize_project_setup_target(
        ide_type, scope, project_dir
    )
    if target_error:
        print(f"Error: {target_error}", file=sys.stderr)
        return False

    hook_kwargs: Dict[str, Any] = {"dry_run": dry_run, "force": force}
    if ide_type in ("pi", "chatgpt"):
        hook_kwargs["enable_mcp"] = not bool(no_mcp)
    if _supports_project_scope(ide_type) and (scope != "user" or project_dir):
        hook_kwargs.update({"scope": scope, "project_dir": project_dir})
    success, message = setup.setup_ide_hooks(ide_type, **hook_kwargs)
    mcp_repair = False
    # The tray's explicit setup action must be able to repair OpenCode MCP
    # without forcing replacement of a verified, already healthy plugin.
    can_repair_mcp = ide_type in ("codex", "cursor", "pi", "goose") or (
        ide_type == "opencode" and not no_mcp
    )
    if not success and can_repair_mcp:
        try:
            hook_verification = setup.verify_hooks_for_ide(
                ide_type,
                scope=scope if _supports_project_scope(ide_type) else "user",
                project_dir=project_dir if _supports_project_scope(ide_type) else None,
            )
            mcp_repair = (
                isinstance(hook_verification, dict)
                and hook_verification.get("healthy") is True
            )
        except Exception as exc:
            logger.debug(
                "Unable to verify existing %s hooks during setup repair: %s",
                ide_type,
                exc,
            )
            mcp_repair = False
    print(message)

    setup_success = bool(success or mcp_repair)
    if setup_success:
        mcp_kwargs: Dict[str, Any] = {"dry_run": dry_run}
        if no_mcp:
            mcp_kwargs["no_mcp"] = True
        if _supports_project_scope(ide_type) and (scope != "user" or project_dir):
            mcp_kwargs.update({"scope": scope, "project_dir": project_dir})
        mcp_setup_result = _handle_mcp_setup(setup, ide_type, **mcp_kwargs)
        if ide_type == "chatgpt" and mcp_setup_result is False:
            return False

    if setup_success and rules:
        _handle_rules_setup(ide_type, dry_run=dry_run, force=force)

    return setup_success


def setup_hooks(
    ide_type: Optional[str] = None,
    remote_config_url: Optional[str] = None,
    dry_run: bool = False,
    force: bool = False,
    interactive: bool = True,
    migrate_pattern_server: bool = False,
    create_config: bool = False,
    permissive: bool = False,
    pre_commit: bool = False,
    log_violations: bool = False,
    auto_install_hooks: bool = False,
    uninstall_hooks: bool = False,
    install_scanner: Optional[List[str]] = None,
    use_pinned: bool = False,
    json_output: bool = False,
    profile: Optional[str] = None,
    save_profile: Optional[str] = None,
    list_profiles: bool = False,
    no_mcp: Optional[bool] = None,
    rules: Optional[bool] = None,
    scope: str = "user",
    project_dir: Optional[str] = None,
) -> bool:
    """
    Setup IDE hooks with optional remote config and default config creation.

    Args:
        ide_type: Supported IDE type or None to set up installed integrations
            that fail hook/MCP integrity checks
        remote_config_url: Optional remote config URL to add
        dry_run: If True, show what would be changed without applying
        force: If True, overwrite existing hooks
        interactive: If True, prompt for confirmation and multi-integration
            selection
        migrate_pattern_server: If True, check and migrate old pattern_server config
        create_config: If True, create default ai-guardian.json config
        permissive: If True with create_config, use permissive config (permissions disabled)
        pre_commit: If True, install pre-commit hooks for git
        log_violations: If True, include --log-violations in pre-commit scan command
        auto_install_hooks: If True, allow automatic hook installation (default: False for safety)
        uninstall_hooks: If True, remove AI Guardian pre-commit hooks
        install_scanner: Optional list of scanner names to install (gitleaks, betterleaks, or leaktk)
        json_output: If True, output only clean JSON (suppresses all log text)
        profile: Optional security profile to apply (use with create_config)
        save_profile: Optional name to save current config as a custom profile
        list_profiles: If True, list available security profiles
        no_mcp: If True, skip MCP server installation (MCP is installed by default)
        scope: Project-capable integration setup scope. Defaults to ``user``; use ``project``
            only for an explicitly selected workspace.
        project_dir: Existing workspace directory for project-scoped setup.

    Returns:
        bool: True if successful, False otherwise
    """
    if profile and not create_config and not list_profiles and not save_profile:
        if json_output:
            print(
                json.dumps(
                    {
                        "success": False,
                        "error": "--profile requires --create-config",
                    },
                    indent=2,
                )
            )
        else:
            print("Error: --profile requires --create-config", file=sys.stderr)
            print(
                "Usage: ai-guardian setup --create-config --profile @strict",
                file=sys.stderr,
            )
        return False

    # JSON output mode: clean JSON only, no log text (Issue #518)
    if json_output and not list_profiles and not save_profile:
        return _setup_hooks_json_output(
            ide_type=ide_type,
            dry_run=dry_run,
            force=force,
            create_config=create_config,
            permissive=permissive,
            profile=profile,
            no_mcp=no_mcp,
            rules=rules,
            scope=scope,
            project_dir=project_dir,
        )

    setup = IDESetup()
    config_needs_reload = False

    # Handle profile listing if requested
    if list_profiles:
        from ai_guardian.profile_manager import format_profile_list

        print(format_profile_list())
        return True

    # Handle saving current config as a profile
    if save_profile:
        from ai_guardian.profile_manager import save_profile as _save_profile

        config_dir = get_config_dir()
        config_path = config_dir / "ai-guardian.json"
        if not config_path.exists():
            print(
                "Error: No config file found. Create one first with --create-config",
                file=sys.stderr,
            )
            return False
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                config = json.load(f)
        except json.JSONDecodeError as e:
            print(f"Error: Invalid JSON in {config_path}: {e}", file=sys.stderr)
            return False
        success, message = _save_profile(save_profile, config)
        print(message)
        return success

    if profile and permissive:
        print(
            "Warning: --profile overrides --permissive, ignoring --permissive",
            file=sys.stderr,
        )

    # Handle scanner installation if requested (NEW in v1.6.0)
    if install_scanner:
        if dry_run:
            if use_pinned:
                print(
                    f"[DRY RUN] Would install pinned scanner(s): {', '.join(install_scanner)}"
                )
            else:
                print(
                    f"[DRY RUN] Would install scanner(s): {', '.join(install_scanner)}"
                )
        else:
            try:
                from ai_guardian.scanners.installer import ScannerInstaller

                installer = ScannerInstaller()

                for scanner_name in install_scanner:
                    print(f"\n🛡️  Installing {scanner_name} scanner...\n")

                    success = installer.install(
                        scanner_name,
                        use_pinned=use_pinned,
                        ensure_only=not use_pinned,
                    )

                    if success:
                        if installer.verify_installation(scanner_name):
                            print(f"\n✓ {scanner_name} is ready to use\n")
                        else:
                            print(
                                f"\n⚠  Installation completed but {scanner_name} verification failed"
                            )
                            print("Make sure ~/.local/bin is in your PATH\n")
                            if interactive:
                                response = input(
                                    "Continue with IDE setup anyway? (y/n): "
                                )
                                if response.lower() != "y":
                                    return False
                    else:
                        print(f"\n✗ Failed to install {scanner_name}\n")
                        if interactive:
                            response = input("Continue with IDE setup anyway? (y/n): ")
                            if response.lower() != "y":
                                return False

            except Exception as e:
                print(f"Error installing scanner: {e}")
                if interactive:
                    response = input("Continue with IDE setup anyway? (y/n): ")
                    if response.lower() != "y":
                        return False

    # Handle pre-commit hook uninstallation if requested
    if pre_commit and uninstall_hooks:
        success, message = uninstall_precommit_hooks(
            dry_run=dry_run, interactive=interactive
        )
        print(message)
        return success

    # Handle pre-commit hook installation if requested
    if pre_commit:
        success, message = install_precommit_hooks(
            dry_run=dry_run,
            interactive=interactive,
            allow_auto_install=auto_install_hooks,
            log_violations=log_violations,
            force=force,
        )
        print(message)
        if not success:
            return False
        # If only installing pre-commit (no IDE setup or config), return early
        if (
            ide_type is None
            and not remote_config_url
            and not migrate_pattern_server
            and not create_config
        ):
            return success

    # Handle default config creation if requested
    if create_config:
        config_success, message = create_default_config(
            permissive=permissive,
            dry_run=dry_run,
            json_output=False,
            profile=profile,
            force=force,
        )
        print(message)
        if not config_success:
            return False
        config_needs_reload = not dry_run

    # Handle pattern_server migration if requested
    if migrate_pattern_server:
        success, message = setup.check_and_migrate_pattern_server(
            dry_run=dry_run, interactive=interactive
        )
        print(message)
        if not success and not message.endswith("cancelled"):
            return False
        # If only migrating (no IDE setup or remote config), return early
        if ide_type is None and not remote_config_url:
            if config_needs_reload and not dry_run:
                _notify_daemon_reload()
            return success

    # Handle remote config setup if requested
    if remote_config_url:
        success, message = setup.setup_remote_config(remote_config_url, dry_run=dry_run)
        print(message)
        if not success:
            return False
        # If only setting up remote config (no IDE setup), return early
        if ide_type is None and not migrate_pattern_server:
            if config_needs_reload and not dry_run:
                _notify_daemon_reload()
            return success

    automatic_detection = ide_type is None
    if automatic_detection:
        installed_ides, unconfigured_ides = _discover_unconfigured_ides(setup)
        if not installed_ides:
            if create_config:
                print(
                    "No installed supported IDE/CLI integrations found; "
                    "configuration was created without installing hooks."
                )
                if config_needs_reload:
                    _notify_daemon_reload()
                return True
            print(
                "Error: No installed supported IDE/CLI integration was found."
                " Specify an IDE with --ide after installing one.",
                file=sys.stderr,
            )
            print("\nSupported integrations:", file=sys.stderr)
            for name in setup.IDE_CONFIGS.values():
                print(f"  - {name.get('name', 'unknown')}", file=sys.stderr)
            return False
        if not unconfigured_ides:
            print("All installed IDE/CLI integrations are already configured.")
            if config_needs_reload:
                _notify_daemon_reload()
            return True
        selected_ides = _select_automatic_setup_ides(
            setup,
            unconfigured_ides,
            interactive=interactive,
            dry_run=dry_run,
            force=force,
        )
        if not selected_ides:
            if config_needs_reload:
                _notify_daemon_reload()
            return False
    elif isinstance(ide_type, str):
        selected_ides = [ide_type]
    else:
        print("Error: IDE type is required.", file=sys.stderr)
        return False

    # Validate all targets before prompting or changing any integration.
    for selected_ide in selected_ides:
        if selected_ide not in setup.IDE_CONFIGS:
            print(f"Error: Unknown IDE type: {selected_ide}", file=sys.stderr)
            print(
                f"Supported IDEs: {', '.join(setup.IDE_CONFIGS.keys())}",
                file=sys.stderr,
            )
            if config_needs_reload:
                _notify_daemon_reload()
            return False

        _, _, target_error = _normalize_project_setup_target(
            selected_ide, scope, project_dir
        )
        if target_error:
            print(f"Error: {target_error}", file=sys.stderr)
            if config_needs_reload:
                _notify_daemon_reload()
            return False

    # A single automatic target keeps the historical confirmation prompt.  A
    # multi-target selection is itself the confirmation, just like the tray.
    single_target_confirmation = len(selected_ides) == 1 and (
        not automatic_detection or len(unconfigured_ides) == 1
    )
    if single_target_confirmation and interactive and not dry_run and not force:
        selected_ide = selected_ides[0]
        normalized_scope, normalized_project, target_error = (
            _normalize_project_setup_target(selected_ide, scope, project_dir)
        )
        if target_error:
            print(f"Error: {target_error}", file=sys.stderr)
            if config_needs_reload:
                _notify_daemon_reload()
            return False
        ide_name = setup.IDE_CONFIGS[selected_ide]["name"]
        ide_config_path = setup.get_config_path(
            selected_ide,
            scope=(
                normalized_scope if _supports_project_scope(selected_ide) else "user"
            ),
            project_dir=(
                normalized_project if _supports_project_scope(selected_ide) else None
            ),
        )

        overwrite_existing = False
        existing_setup_check = getattr(setup, "_is_setup_already_configured", None)
        if callable(existing_setup_check) and isinstance(ide_config_path, (str, Path)):
            try:
                overwrite_existing = (
                    existing_setup_check(
                        selected_ide,
                        Path(ide_config_path).expanduser(),
                        scope=(
                            normalized_scope
                            if _supports_project_scope(selected_ide)
                            else "user"
                        ),
                        project_dir=(
                            normalized_project
                            if _supports_project_scope(selected_ide)
                            else None
                        ),
                        enable_mcp=not bool(no_mcp),
                    )
                    is True
                )
            except Exception as exc:
                logger.warning(
                    "Unable to check whether %s hooks need overwrite confirmation: %s",
                    selected_ide,
                    exc,
                )

        if overwrite_existing:
            print(f"\nAI Guardian hooks are already configured for {ide_name}.")
            print(f"Config file: {ide_config_path}")
            prompt = "\nForce setup and overwrite the existing configuration? [y/N]: "
        elif selected_ide == "chatgpt":
            if no_mcp:
                print("\nThis will remove the AI Guardian ChatGPT MCP advisor plugin.")
            else:
                print(
                    "\nThis will configure the AI Guardian ChatGPT MCP advisor plugin."
                )
            print(f"Plugin source: {ide_config_path}")
            prompt = "\nContinue? [y/N]: "
        else:
            print(f"\nThis will configure ai-guardian hooks for {ide_name}")
            print(f"Config file: {ide_config_path}")
            prompt = "\nContinue? [y/N]: "

        try:
            response = input(prompt).strip().lower()
        except (EOFError, KeyboardInterrupt):
            if overwrite_existing:
                print("\nSetup skipped; existing configuration was not changed.")
            else:
                print("\nAborted.")
            if config_needs_reload:
                _notify_daemon_reload()
            return False
        if response not in ["y", "yes"]:
            if overwrite_existing:
                print("Setup skipped; existing configuration was not changed.")
            else:
                print("Aborted.")
            if config_needs_reload:
                _notify_daemon_reload()
            return False
        if overwrite_existing:
            force = True

    setup_results = [
        _setup_single_ide(
            setup,
            selected_ide,
            dry_run=dry_run,
            force=force,
            no_mcp=no_mcp,
            rules=rules,
            scope=scope,
            project_dir=project_dir,
        )
        for selected_ide in selected_ides
    ]
    setup_success = bool(setup_results) and all(setup_results)
    if (any(setup_results) or config_needs_reload) and not dry_run:
        _notify_daemon_reload()

    return setup_success


def _setup_hooks_json_output(
    ide_type: Optional[str] = None,
    dry_run: bool = False,
    force: bool = False,
    create_config: bool = False,
    permissive: bool = False,
    profile: Optional[str] = None,
    no_mcp: Optional[bool] = None,
    rules: Optional[bool] = None,
    scope: str = "user",
    project_dir: Optional[str] = None,
) -> bool:
    """Run setup and output results as clean JSON with no log text (Issue #518)."""
    setup = IDESetup()
    result: Dict[str, Any] = {"success": True, "dry_run": dry_run}

    # Handle ai-guardian config creation
    if create_config:
        if profile:
            from ai_guardian.profile_manager import load_profile, ProfileNotFoundError

            try:
                ag_config = load_profile(profile)
            except (ProfileNotFoundError, json.JSONDecodeError) as e:
                print(json.dumps({"success": False, "error": str(e)}, indent=2))
                return False
        else:
            ag_config = _get_default_config_template(permissive)

        ag_config = _strip_deprecated_config_keys(ag_config)
        result["ai_guardian_config"] = ag_config

        if not dry_run:
            config_dir = get_config_dir()
            config_path = config_dir / "ai-guardian.json"
            from ai_guardian.setup.config import _write_default_config
            from ai_guardian.storage import StorageError

            try:
                created = _write_default_config(ag_config, force=force)
            except (OSError, StorageError) as e:
                print(json.dumps({"success": False, "error": str(e)}, indent=2))
                return False
            if not created:
                result["config_preserved"] = True
                result["config_path"] = str(config_path)

    # Auto-detect IDE if not specified. JSON mode is always non-interactive,
    # so it configures every pending integration and reports each result.
    if ide_type is None:
        installed_ides, unconfigured_ides = _discover_unconfigured_ides(setup)
        result["installed"] = installed_ides
        result["needs_setup"] = unconfigured_ides
        if not installed_ides:
            if create_config:
                print(json.dumps(result, indent=2))
                return True
            print(
                json.dumps(
                    {
                        "success": False,
                        "error": "No IDE detected. Specify --ide flag.",
                    },
                    indent=2,
                )
            )
            return False
        if not unconfigured_ides:
            result["configured"] = installed_ides
            result["message"] = (
                "All installed IDE/CLI integrations are already configured."
            )
            print(json.dumps(result, indent=2))
            return True
        for selected_ide in unconfigured_ides:
            _, _, target_error = _normalize_project_setup_target(
                selected_ide, scope, project_dir
            )
            if target_error:
                result["success"] = False
                result["error"] = target_error
                print(json.dumps(result, indent=2))
                return False
        if len(unconfigured_ides) > 1:
            child_results = []
            for selected_ide in unconfigured_ides:
                child_output = io.StringIO()
                with (
                    contextlib.redirect_stdout(child_output),
                    contextlib.redirect_stderr(io.StringIO()),
                ):
                    child_success = _setup_hooks_json_output(
                        ide_type=selected_ide,
                        dry_run=dry_run,
                        force=force,
                        create_config=False,
                        no_mcp=no_mcp,
                        rules=rules,
                        scope=scope,
                        project_dir=project_dir,
                    )
                try:
                    child_result = json.loads(child_output.getvalue())
                except (TypeError, ValueError):
                    child_result = {
                        "success": bool(child_success),
                        "ide": selected_ide,
                        "error": "IDE setup did not produce valid JSON output.",
                    }
                child_results.append(child_result)
            result["ides"] = unconfigured_ides
            result["results"] = child_results
            result["success"] = bool(child_results) and all(
                isinstance(child, dict) and child.get("success") is True
                for child in child_results
            )
            print(json.dumps(result, indent=2))
            return result["success"]
        ide_type = unconfigured_ides[0]

    if ide_type not in setup.IDE_CONFIGS:
        print(
            json.dumps(
                {
                    "success": False,
                    "error": f"Unknown IDE type: {ide_type}",
                },
                indent=2,
            )
        )
        return False

    scope, project_dir, target_error = _normalize_project_setup_target(
        ide_type, scope, project_dir
    )
    if target_error:
        print(
            json.dumps(
                {
                    "success": False,
                    "error": target_error,
                },
                indent=2,
            )
        )
        return False

    result["ide"] = ide_type
    config_path_value = setup.get_config_path(
        ide_type,
        scope=scope if _supports_project_scope(ide_type) else "user",
        project_dir=project_dir if _supports_project_scope(ide_type) else None,
    )
    result["config_path"] = (
        str(Path(config_path_value).expanduser())
        if config_path_value is not None
        else None
    )
    if _supports_project_scope(ide_type):
        result["scope"] = scope

    # Run IDE hook setup with all print output suppressed
    _devnull = io.StringIO()
    with contextlib.redirect_stdout(_devnull), contextlib.redirect_stderr(_devnull):
        hook_kwargs: Dict[str, Any] = {"dry_run": dry_run, "force": force}
        if ide_type in ("pi", "chatgpt"):
            hook_kwargs["enable_mcp"] = not bool(no_mcp)
        if _supports_project_scope(ide_type) and (scope != "user" or project_dir):
            hook_kwargs.update({"scope": scope, "project_dir": project_dir})
        success, message = setup.setup_ide_hooks(ide_type, **hook_kwargs)

    mcp_repair = False
    if not success and ide_type in ("codex", "cursor", "pi"):
        try:
            hook_verification = setup.verify_hooks_for_ide(
                ide_type,
                scope=scope if _supports_project_scope(ide_type) else "user",
                project_dir=project_dir if _supports_project_scope(ide_type) else None,
            )
            mcp_repair = (
                isinstance(hook_verification, dict)
                and hook_verification.get("healthy") is True
            )
        except Exception as exc:
            logger.debug(
                "Unable to verify existing %s hooks during setup repair: %s",
                ide_type,
                exc,
            )
            mcp_repair = False

    setup_success = success or mcp_repair
    result["success"] = setup_success
    if setup_success and setup._last_merged_config is not None:
        result["hooks"] = setup._last_merged_config
    elif not setup_success:
        result["error"] = message
    stability_warning = getattr(setup, "_last_cli_stability_warning", None)
    if setup_success and isinstance(stability_warning, dict):
        result["warnings"] = [stability_warning]

    # MCP server always installed by default (Issue #477, #808, #1377)
    mcp_setup_result = None
    if setup_success:
        with contextlib.redirect_stdout(_devnull), contextlib.redirect_stderr(_devnull):
            if no_mcp:
                mcp_kwargs: Dict[str, Any] = {"no_mcp": True, "dry_run": dry_run}
                if _supports_project_scope(ide_type) and (
                    scope != "user" or project_dir
                ):
                    mcp_kwargs.update({"scope": scope, "project_dir": project_dir})
                mcp_setup_result = _handle_mcp_setup(setup, ide_type, **mcp_kwargs)
            else:
                mcp_kwargs = {"dry_run": dry_run}
                if _supports_project_scope(ide_type) and (
                    scope != "user" or project_dir
                ):
                    mcp_kwargs.update({"scope": scope, "project_dir": project_dir})
                mcp_setup_result = _handle_mcp_setup(setup, ide_type, **mcp_kwargs)

    if ide_type == "chatgpt" and setup_success:
        if mcp_setup_result is False:
            setup_success = False
            result["success"] = False
        if dry_run:
            from ai_guardian.setup.mcp import _chatgpt_paths

            chatgpt_paths = _chatgpt_paths()
            result.update(
                {
                    "mcp_installed": None,
                    "mcp_status": "would_remove" if no_mcp else "would_install",
                    "mcp_registration": "local-plugin",
                    "mcp_config_path": str(chatgpt_paths["mcp"]),
                    "mcp_plugin_path": str(chatgpt_paths["plugin_dir"]),
                    "mcp_manifest_path": str(chatgpt_paths["manifest"]),
                    "mcp_marketplace_path": str(chatgpt_paths["marketplace"]),
                    "mcp_plugin_name": "ai-guardian-chatgpt-advisor",
                    "mcp_host_installation_status": "unverified",
                }
            )
        else:
            from ai_guardian.setup.mcp import verify_mcp_config

            mcp_verification = verify_mcp_config("chatgpt")
            result.update(mcp_verification)
            if mcp_setup_result is False:
                result["error"] = mcp_verification.get(
                    "mcp_diagnostic", "Unable to configure the ChatGPT advisor plugin."
                )

    # Include local MCP configuration in JSON output. Cursor Cloud MCP is
    # registered through Cursor's dashboard/team settings or API, not a local
    # project file, so report that external registration separately.
    if setup_success and not no_mcp and ide_type != "chatgpt":
        if ide_type == "cursor" and scope == "project":
            result["mcp_config_path"] = None
            result["mcp_status"] = "external"
            result["mcp_registration"] = "cursor-cloud"
        elif ide_type == "pi":
            from ai_guardian.setup.mcp import verify_pi_mcp_extension

            result.update(
                verify_pi_mcp_extension(
                    scope=scope if _supports_project_scope(ide_type) else "user",
                    project_dir=(
                        project_dir if _supports_project_scope(ide_type) else None
                    ),
                )
            )
        else:
            mcp_path = get_mcp_config_path(
                ide_type,
                scope=scope if _supports_project_scope(ide_type) else "user",
                project_dir=project_dir if _supports_project_scope(ide_type) else None,
            )
            result["mcp_config_path"] = str(mcp_path) if mcp_path else None
            if mcp_path is not None:
                abs_path = _resolve_binary_path()
                if ide_type == "codex":
                    mcp_entry = _codex_mcp_entry(abs_path)
                else:
                    mcp_entry = dict(_MCP_SERVER_ENTRY)
                    resolved_command = [*_split_resolved_binary(abs_path), "mcp-server"]
                    mcp_entry["command"] = resolved_command[0]
                    mcp_entry["args"] = resolved_command[1:]
                    if ide_type == "cursor":
                        mcp_entry["type"] = "stdio"
                result["mcp_servers"] = {"ai-guardian": mcp_entry}
            else:
                result["mcp_status"] = "unsupported"
                result["mcp_registration"] = "none"

    if setup_success and ide_type == "pi" and no_mcp:
        from ai_guardian.setup.mcp import verify_pi_mcp_extension

        result.update(
            verify_pi_mcp_extension(
                scope=scope if _supports_project_scope(ide_type) else "user",
                project_dir=project_dir if _supports_project_scope(ide_type) else None,
            )
        )

    # Handle rules/guidelines file setup (Issue #637)
    if setup_success and rules:
        with contextlib.redirect_stdout(_devnull), contextlib.redirect_stderr(_devnull):
            _handle_rules_setup(ide_type, dry_run=dry_run, force=force)
        rules_config = _RULES_IDE_CONFIGS.get(ide_type)
        if rules_config:
            result["rules_path"] = str(
                Path(rules_config["rules_dir"]) / rules_config["rules_file"]
            )

    print(json.dumps(result, indent=2))
    return result.get("success", False)
