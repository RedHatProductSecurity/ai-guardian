"""Verify the installed wheel carries the Bifrost compatibility contract."""

import json
import zipfile
from pathlib import Path

from hatchling.builders.wheel import WheelBuilder

ROOT = Path(__file__).resolve().parents[2]


def test_wheel_contains_bifrost_compatibility_resource(tmp_path):
    wheel_path = next(
        WheelBuilder(str(ROOT)).build(
            directory=str(tmp_path / "dist"), versions=["standard"]
        )
    )

    with zipfile.ZipFile(wheel_path) as wheel:
        resource_name = "ai_guardian/middleware/bifrost/compatibility.json"
        assert resource_name in wheel.namelist()
        metadata = json.loads(wheel.read(resource_name))

    assert metadata["plugin"] == "ai-guardian-bifrost"
    assert metadata["schema_version"] == 3
    assert len(metadata["variants"]) == 1
    assert metadata["variants"][0]["tested_hosts"] == [
        {
            "version": "2.6.0",
            "revision": "172617bb045c6f43d697843c115e64f0155ed143",
            "go": "1.27.4",
        }
    ]
