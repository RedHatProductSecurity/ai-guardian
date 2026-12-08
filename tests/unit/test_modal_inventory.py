"""Review guard for modal launch surfaces, not a call-graph or desktop proof.

New low-level launches must be classified here and in docs/MODAL_PROVIDERS.md.
Function identities and counts deliberately ignore line numbers and formatting.
"""

import ast
from collections import Counter
from importlib.util import resolve_name
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SOURCE = ROOT / "src" / "ai_guardian"
NATIVE_EXECUTABLES = {"osascript", "zenity", "kdialog", "powershell", "pwsh"}
LAUNCHES = {
    "tkinter.Tk": "tk-root",
    "tkinter.Toplevel": "tk-child",
    "ai_guardian.ui.modal.create_tk_root": "tk-root-helper",
    "nicegui.ui.run": "browser-server",
    "nicegui.ui.dialog": "browser-dialog",
    "ai_guardian.ui.modal.run_nicegui_modal": "browser-helper",
    "ai_guardian.ui.modal.run_native_command": "native-helper",
}


def _launches(source, *, package="ai_guardian"):
    """Find imported launch aliases and native subprocesses in their own scope.

    Native command detection conservatively inventories every subprocess call in
    a function containing a native executable literal. It does not interpret
    shell scripts, generated code, or dynamically constructed executable names.
    """
    tree = ast.parse(source)
    aliases = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                aliases[alias.asname or alias.name.split(".")[0]] = (
                    alias.name if alias.asname else alias.name.split(".")[0]
                )
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                module = resolve_name("." * node.level + module, package)
            for alias in node.names:
                aliases[alias.asname or alias.name] = f"{module}.{alias.name}"

    def name(node):
        if isinstance(node, ast.Name):
            return aliases.get(node.id, node.id)
        if isinstance(node, ast.Attribute):
            return f"{name(node.value)}.{node.attr}"
        return ""

    found = Counter()
    native_scopes = set()
    subprocesses = Counter()

    class Visitor(ast.NodeVisitor):
        scope = ()

        def visit_FunctionDef(self, node):
            previous = self.scope
            self.scope = (*previous, node.name)
            self.generic_visit(node)
            self.scope = previous

        visit_AsyncFunctionDef = visit_FunctionDef
        visit_ClassDef = visit_FunctionDef

        def visit_Constant(self, node):
            if isinstance(node.value, str):
                executable = node.value.rsplit("/", 1)[-1].removesuffix(".exe")
                if executable in NATIVE_EXECUTABLES:
                    native_scopes.add(self.scope)

        def visit_Call(self, node):
            called = name(node.func)
            kind = LAUNCHES.get(called)
            if kind:
                found[(".".join(self.scope), kind)] += 1
            if called in {
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_call",
                "subprocess.check_output",
            }:
                subprocesses[self.scope] += 1
            self.generic_visit(node)

    Visitor().visit(tree)
    for scope in native_scopes:
        if subprocesses[scope]:
            found[(".".join(scope), "native-process")] += subprocesses[scope]
    return found


# Reviewed function:count entries, grouped by primitive. Most are implementations
# beneath run_modal, not independent entry points. The support and embedded Web
# Console exceptions are explicitly separated below; never allow whole modules.
REVIEWED = {
    "tk-root": """
tray/dialog_placement.py:_show_tkinter_message 1
ui/modal.py:create_tk_root 1
ui/support_review.py:show_review 1
""",  # Support is the isolated user-only consent exception.
    "tk-root-helper": """
daemon/working_dir.py:_show_tkinter_directory 1
tray/proactive_prompt.py:ProactivePromptDialog._show_ide_choices_tkinter 1
tray/proactive_prompt.py:ProactivePromptDialog._show_snooze_tkinter 1
tray/proactive_prompt.py:ProactivePromptDialog._show_tkinter 1
tray/sandbox_dialog.py:_show_tkinter_form 1
tray/sandbox_dialog.py:_show_tkinter_progress 1
tray/sandbox_dialog.py:_show_tkinter_log 1
tray/sandbox_dialog.py:_show_tkinter_confirmation 1
tray/sandbox_dialog.py:_show_tkinter_upload_confirmation 1
ui/ask_dialog_tk.py:_TkinterAskDialog.run 1
ui/pause_controls.py:_show_tkinter 1
ui/tray_prompt.py:_TkinterPromptApp.run 1
ui/tray_prompt.py:_show_tkinter_file_picker 1
""",
    "tk-child": """
tray/sandbox_dialog.py:_show_local_image_picker 1
ui/ask_dialog_tk.py:_TkinterAskDialog._show_config_editor 1
ui/ask_dialog_tk.py:_TkinterAskDialog._on_allow_always 1
ui/ask_dialog_tk.py:_TkinterAskDialog._on_suppress_in_source 1
ui/ask_dialog_tk.py:_TkinterAskDialog._on_ignore_file 1
ui/ask_dialog_tk.py:_TkinterAskDialog._show_aiguardignore_editor 1
ui/support_review.py:_show_file_preview 1
""",  # Owned provider subwindows; support preview retains native-only consent.
    "browser-server": """
ui/modal.py:run_nicegui_modal 1
web/app.py:WebConsole.run 1
""",  # The long-lived Web Console server is not a standalone modal.
    "browser-helper": """
tray/dialog_placement.py:_show_nicegui_message 1
tray/proactive_prompt.py:ProactivePromptDialog._run_nicegui_prompt 1
tray/sandbox_dialog.py:_render_nicegui_form 1
tray/sandbox_dialog.py:_render_nicegui_confirmation 1
tray/sandbox_dialog.py:_render_nicegui_log 1
ui/pause_controls.py:_show_nicegui 1
ui/tray_prompt.py:_NiceGuiPromptApp.run 1
ui/tray_target_selector.py:TrayTargetSelectorApp._run_nicegui 1
web/ask_dialog_nicegui.py:_NiceGuiAskDialog.run 1
""",
    "browser-dialog": """
tray/proactive_prompt.py:ProactivePromptDialog._open_nicegui_snooze 1
tray/sandbox_dialog.py:_render_nicegui_form.browse_image 1
web/ask_dialog_nicegui.py:_show_nicegui_config_editor 1
web/ask_dialog_nicegui.py:_show_nicegui_suppress_in_source 1
web/ask_dialog_nicegui.py:_show_nicegui_ignore_file 1
web/ask_dialog_nicegui.py:_show_nicegui_ignore_file.on_confirm 1
web/ask_dialog_nicegui.py:_NiceGuiAskDialog.run.main_page.show_editor 1
web/components/content_viewer.py:show_content_viewer 1
web/components/header.py:_open_project_browse_dialog 1
web/components/help_panel.py:add_help_button 1
web/components/help_panel.py:field_help_icon 1
web/components/ssh_connections.py:create_ssh_connections.prepare 1
web/components/ssh_connections.py:create_ssh_connections.update_saved.remove 1
web/pages/config_editor.py:create_config_editor_page.do_save 1
web/pages/directory_scan.py:_open_browse_dialog 1
web/pages/directory_scan.py:_show_allow_all_dialog 1
web/pages/directory_scan.py:_show_ignore_all_files_dialog 1
web/pages/directory_scan.py:_show_ignore_all_files_dialog.on_confirm 1
web/pages/health_check.py:create_health_check_page.refresh.do_fix 1
web/pages/logs.py:create_logs_page._handle_clear 1
web/pages/metrics.py:create_metrics_page.handle_reset 1
web/pages/permission_rules.py:create_permission_rules_page.refresh.do_edit_rule 1
web/pages/permission_rules.py:create_permission_rules_page.refresh.do_edit_pat 1
web/pages/permission_rules.py:create_permission_rules_page.refresh.do_add_pat 1
web/pages/permission_rules.py:create_permission_rules_page.refresh.show_add_dialog 1
web/pages/proactive_prompts.py:create_proactive_prompts_page.refresh._on_reset 1
web/pages/sdk_agents.py:_show_edit_dialog 1
web/pages/sdk_agents.py:_show_add_dialog 1
web/pages/tray_plugins.py:_show_editor_dialog 1
web/pages/tray_plugins.py:_show_new_dialog 1
web/pages/tray_plugins.py:_show_view_dialog 1
web/pages/tray_plugins.py:create_tray_plugins_page._render_table._on_delete 1
web/pages/violations.py:_render_violation_card.show_details 1
web/pages/violations.py:_render_violation_card.show_correlated 1
web/pages/violations.py:_show_pattern_editor_dialog 1
web/pages/violations.py:_show_config_editor_dialog 1
web/pages/violations.py:_show_suppress_in_source_flow 1
web/pages/violations.py:_show_ignore_file_flow 1
web/pages/violations.py:_show_ignore_file_flow.on_confirm 1
""",  # First six are provider internals; the rest belong to an existing browser page.
    "native-helper": """
daemon/working_dir.py:_choose_directory_macos 1
daemon/working_dir.py:_choose_directory_linux 1
daemon/working_dir.py:_choose_directory_windows 1
tray/plugins.py:_show_native_message 3
tray/plugins.py:_show_linux_action_dialog 1
tray/plugins.py:_show_native_cocoa_choice_dialog 1
tray/sandbox_dialog.py:_show_native_confirmation 3
ui/native_form.py:NativeForm.__call__ 1
ui/native_form.py:NativeForm._linux_form 1
ui/tray_prompt.py:_native_file_picker_impl 3
""",
    "native-process": """
tray/plugins.py:_show_linux_snooze_dialog 1
daemon/client.py:start_daemon_background 3
daemon/desktop.py:WindowsDesktop._create_lnk 1
daemon/multi_client.py:_launch_macos 3
tray/notification_action_worker.py:_show_plain_notification 1
tray/notifications.py:show_notification 2
tray/plugins.py:send_notification 3
ui/monitor.py:list_monitors 1
web/ask_dialog_nicegui.py:_NiceGuiAskDialog.run 2
""",  # Snooze is a later native step; others are non-modal launch/notify/query/focus.
}


def test_modal_launch_inventory_matches_reviewed_functions():
    actual = {}
    for path in sorted(SOURCE.rglob("*.py")):
        package = ".".join(("ai_guardian", *path.relative_to(SOURCE).parent.parts))
        for (function, kind), count in _launches(
            path.read_text(encoding="utf-8"), package=package
        ).items():
            actual[(path.relative_to(SOURCE).as_posix(), function, kind)] = count
    expected = {}
    for kind, entries in REVIEWED.items():
        for entry in entries.splitlines():
            if entry:
                identity, count = entry.split()
                path, function = identity.split(":", 1)
                expected[(path, function, kind)] = int(count)
    assert actual == expected, (
        "Review new/removed modal surfaces and update docs/MODAL_PROVIDERS.md.\n"
        f"Unreviewed: { {key: value for key, value in actual.items() if expected.get(key) != value} }\n"
        f"Removed: {set(expected) - set(actual)}"
    )


@pytest.mark.parametrize(
    ("source", "kind"),
    [
        ("import tkinter as toolkit\ndef launch():\n toolkit.Tk()", "tk-root"),
        ("from tkinter import Toplevel as Child\ndef launch():\n Child()", "tk-child"),
        (
            "from ai_guardian.ui.modal import create_tk_root as root\ndef launch():\n root()",
            "tk-root-helper",
        ),
        (
            "from nicegui import ui as browser\ndef launch():\n browser.run()",
            "browser-server",
        ),
        ("from nicegui import ui\nasync def launch():\n ui.dialog()", "browser-dialog"),
        (
            "from ai_guardian.ui.modal import run_nicegui_modal as show\ndef launch():\n show('Review')",
            "browser-helper",
        ),
        (
            "from ai_guardian.ui.modal import run_native_command as show\ndef launch():\n show([])",
            "native-helper",
        ),
        (
            "import subprocess as child\ndef launch():\n command=['zenity', '--info']\n child.run(command)",
            "native-process",
        ),
        (
            "from subprocess import Popen as start\ndef launch():\n start(['/usr/bin/osascript'])",
            "native-process",
        ),
        (
            "import subprocess\ndef launch():\n subprocess.run(['powershell.exe'])",
            "native-process",
        ),
    ],
)
def test_inventory_detects_new_launches_and_aliases(source, kind):
    assert _launches(source) == Counter({("launch", kind): 1})


@pytest.mark.parametrize(
    "imports,call",
    [
        ("from .modal import create_tk_root as root", "root()"),
        ("from . import modal as toolkit", "toolkit.create_tk_root()"),
        ("from ..ui.modal import create_tk_root", "create_tk_root()"),
    ],
)
def test_inventory_detects_relative_imports(imports, call):
    source = f"{imports}\ndef launch():\n {call}"
    assert _launches(source, package="ai_guardian.ui") == Counter(
        {("launch", "tk-root-helper"): 1}
    )


def test_inventory_counts_nested_launches_without_treating_text_as_code():
    source = '''
from nicegui import ui
class Dialog:
    def show(self):
        """ui.run() is example text, not a launch."""
        ui.dialog()
        def later():
            ui.dialog()
            ui.dialog()
'''
    assert _launches(source) == Counter(
        {
            ("Dialog.show", "browser-dialog"): 1,
            ("Dialog.show.later", "browser-dialog"): 2,
        }
    )
