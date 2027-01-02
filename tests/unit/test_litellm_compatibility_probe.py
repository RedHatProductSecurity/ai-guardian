"""Optional real pinned-runtime proof; base installations skip without LiteLLM."""

import importlib.util
import os
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path

import pytest

os.environ.setdefault("LITELLM_LOCAL_MODEL_COST_MAP", "True")
try:
    installed = version("litellm")
except PackageNotFoundError:
    installed = None

pytestmark = pytest.mark.skipif(
    installed is None, reason="optional LiteLLM runtime is not installed"
)


@pytest.mark.asyncio
async def test_qualified_router_and_pre_delivery_probe():
    assert installed in {
        "1.112.2",
        "1.113.0",
        "1.116.0",
    }, "unqualified LiteLLM runtime installed"
    path = Path(__file__).parents[2] / "scripts" / "litellm_compatibility_probe.py"
    spec = importlib.util.spec_from_file_location("litellm_compatibility_probe", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    results = await module.run_probe()
    assert results["litellm_version"] == installed
    assert all(
        value is True for key, value in results.items() if key != "litellm_version"
    )
