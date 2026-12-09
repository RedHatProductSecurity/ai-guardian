"""Regression checks for the Bifrost plugin compatibility contract."""

import json
from pathlib import Path

ROOT = Path(__file__).parents[2]
METADATA = ROOT / "go" / "bifrost-middleware" / "compatibility.json"
PLUGIN = ROOT / "go" / "bifrost-middleware" / "plugin.go"
STREAM = ROOT / "go" / "bifrost-middleware" / "stream.go"


def test_bifrost_metadata_pins_qualified_build_inputs():
    metadata = json.loads(METADATA.read_text(encoding="utf-8"))

    assert metadata["schema_version"] == 3
    assert len(metadata["variants"]) == 1
    variant = metadata["variants"][0]
    assert variant["compatibility_range"] == ">=2.6.0,<=2.9.0"
    assert variant["bifrost"]["revision"] == (
        "172617bb045c6f43d697843c115e64f0155ed143"
    )
    assert {host["version"] for host in variant["tested_hosts"]} == {
        "2.6.0",
        "2.7.0",
        "2.8.0",
        "2.9.0",
    }


def test_bifrost_metadata_keeps_windows_out_of_native_plugin_artifacts():
    metadata = json.loads(METADATA.read_text(encoding="utf-8"))

    for variant in metadata["variants"]:
        assert [item["architecture"] for item in variant["platforms"]] == [
            "amd64",
            "arm64",
        ]
        assert variant["unsupported"][0]["os"] == "windows"


def test_bifrost_streaming_hook_uses_bounded_pause_resume_gate():
    source = PLUGIN.read_text(encoding="utf-8")
    stream_source = STREAM.read_text(encoding="utf-8")

    assert "func HTTPTransportStreamChunkHook" in source
    assert "return inspectStream(ctx, response, bifrostErr)" in source
    assert "ctx.PauseStream()" in stream_source
    assert "ctx.GetAccumulatedResponse()" in stream_source
    assert "ctx.ResumeStream()" in stream_source
    assert "ctx.ClearPausedStreamBuffer()" in stream_source
