"""Resources submenu UX contract; browser actions never use shell commands.

Manual desktop verification:
1. On Linux, macOS, and Windows where the native tray is available, open the
   global tray menu with no daemon connected. Confirm Resources is a root item
   immediately above About and remains enabled while About keeps its existing
   availability behavior. Repeat with one and multiple daemons; Resources must
   remain in the root menu, never inside a per-daemon submenu.
2. Open Resources and verify exactly these entries, in order: Ask anything in
   NotebookLM, Documentation, GitHub repository, and PyPI.
3. Select each entry and confirm the system default browser opens the matching
   destination. Do not expect a terminal or shell window to appear.
4. For a development install, Documentation opens the Read the Docs latest
   path and PyPI opens the unversioned project path. For a released install,
   both paths include the installed version as documented in issue #2952.
"""

from ai_guardian.tray.menu import get_resource_urls


def test_resources_contract_has_the_four_ordered_entries():
    assert [label for label, _url in get_resource_urls("1.24.0-dev")] == [
        "Ask anything in NotebookLM",
        "Documentation",
        "GitHub repository",
        "PyPI",
    ]
