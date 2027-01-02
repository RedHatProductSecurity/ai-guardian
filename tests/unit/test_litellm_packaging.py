"""The integration stays optional and ships its exact compatibility boundary."""

import json
from importlib.resources import files
from pathlib import Path

try:
    import tomllib
except ImportError:
    import tomli as tomllib

from ai_guardian.middleware.litellm import (
    PINNED_VERSION,
    SUPPORTED_LITELLM_VERSIONS,
    capabilities,
)

ROOT = Path(__file__).parents[2]


def test_litellm_is_optional_and_exactly_pinned():
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert all(
        not requirement.startswith("litellm")
        for requirement in project["project"]["dependencies"]
    )
    assert project["project"]["optional-dependencies"]["litellm"] == [
        f"litellm=={PINNED_VERSION}"
    ]


def test_packaged_compatibility_metadata_matches_runtime_boundary():
    metadata = json.loads(
        files("ai_guardian.middleware.litellm")
        .joinpath("compatibility.json")
        .read_text()
    )
    assert metadata["contract"] == "ai-guardian.middleware"
    assert metadata["contract_version"] == 1
    assert metadata["runtime_version"] == PINNED_VERSION
    assert metadata["supported_runtime_versions"] == list(SUPPORTED_LITELLM_VERSIONS)
    assert metadata["optional_extras"] == {"litellm": PINNED_VERSION}
    assert (
        metadata["guardrail_class"]
        == "ai_guardian.middleware.litellm.guardrail.AIGuardianGuardrail"
    )
    assert capabilities()["registration_verified"] is False


def test_release_matrix_exercises_pinned_native_probe():
    import yaml

    workflow = yaml.safe_load(
        (ROOT / ".github/workflows/release-readiness.yml").read_text()
    )
    job = workflow["jobs"]["litellm-middleware-runtime"]
    assert job["uses"] == "./.github/workflows/litellm-runtime-contract.yml"
    assert job["with"]["source_ref"] == "${{ inputs.source_ref || github.sha }}"
    runtime = yaml.safe_load(
        (ROOT / ".github/workflows/litellm-runtime-contract.yml").read_text()
    )
    matrix_jobs = [
        definition
        for definition in runtime["jobs"].values()
        if "strategy" in definition
    ]
    assert len(matrix_jobs) == 1
    runtime_job = matrix_jobs[0]
    assert runtime_job["strategy"]["matrix"]["python-version"] == [
        "3.10",
        "3.12",
        "3.14",
    ]
    assert runtime_job["strategy"]["matrix"]["litellm_version"] == [
        "1.112.2",
        "1.113.0",
        "1.116.0",
    ]
    commands = "\n".join(step.get("run", "") for step in runtime_job["steps"])
    assert '"litellm[proxy]==${LITELLM_VERSION}"' in commands
    assert '"${WHEEL_PATH}[dev]"' in commands
    assert "--runtime-version" in commands
    assert "scripts/litellm_ci.py" in commands
    qualifier = (ROOT / "scripts/litellm_ci.py").read_text()
    assert "tests/unit/test_litellm_compatibility_probe.py" in qualifier
    assert "tests/ux/test_litellm_contract.py" in qualifier
