"""Repository tools must not resolve to a dependency's ``scripts`` package."""

from importlib.machinery import PathFinder
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]


@pytest.mark.parametrize(
    "module_name",
    [
        "early_bird",
        "nightly_rc",
        "release_candidate",
        "resolve_release_merge",
        "check_scanner_versions",
    ],
)
def test_repository_tools_win_over_installed_scripts_package(tmp_path, module_name):
    """A regular third-party package must not shadow local namespace tools."""
    site_packages = tmp_path / "site-packages"
    installed_scripts = site_packages / "scripts"
    installed_scripts.mkdir(parents=True)
    (installed_scripts / "__init__.py").write_text(
        'raise AssertionError("Third-party scripts must not be imported")\n',
        encoding="utf-8",
    )

    # Exercise Python's actual package precedence without a cached sys.modules
    # entry or importing/executing release tooling as part of the regression.
    package = PathFinder.find_spec("scripts", [str(ROOT), str(site_packages)])
    assert package is not None
    assert package.origin is not None
    assert Path(package.origin) == ROOT / "scripts" / "__init__.py"
    module = PathFinder.find_spec(
        f"scripts.{module_name}", package.submodule_search_locations
    )
    assert module is not None
    assert module.origin is not None
    assert Path(module.origin) == ROOT / "scripts" / f"{module_name}.py"
