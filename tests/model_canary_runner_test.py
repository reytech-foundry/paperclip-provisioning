#!/usr/bin/env python3
"""Host-free checks for the reviewed canary request construction (REYA-568)."""
import hashlib
import importlib.util
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CANARY = ROOT / "tests" / "fixtures" / "model_routing" / "canary"


def load_module():
    path = ROOT / "scripts" / "model_canary_runner.py"
    spec = importlib.util.spec_from_file_location("model_canary_runner", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["model_canary_runner"] = module
    spec.loader.exec_module(module)
    return module


RUNNER = load_module()


def main():
    manifest, fixtures, manifest_sha = RUNNER.load_canary(CANARY)
    assert manifest_sha == hashlib.sha256((CANARY / "manifest.json").read_bytes()).hexdigest()
    assert manifest_sha == "681e355503cb755a1a64eb6b84b576e4d53c2cabd0d31206a0d9f8d14867043e"
    assert set(fixtures) == set(manifest["fixtures"])

    dumped = RUNNER.dump_requests(CANARY)
    assert dumped["manifest_sha256"] == manifest_sha
    assert [item["id"] for item in dumped["requests"]] == [item["id"] for item in manifest["requests"]]
    by_id = {item["id"]: item for item in dumped["requests"]}

    for manifest_request in manifest["requests"]:
        item = by_id[manifest_request["id"]]
        body = item["body"]
        expected_keys = {"model", "messages", "max_tokens", "stream"}
        if manifest_request["tools"]:
            expected_keys.add("tools")
        assert set(body) == expected_keys, (manifest_request["id"], sorted(body))
        assert body["model"] == manifest_request["alias"]
        assert body["messages"] == fixtures[manifest_request["prompt_fixture"]]["messages"]
        assert body["max_tokens"] == manifest_request["max_output_tokens"]
        assert body["stream"] is bool(manifest_request["stream"])
        assert "tool_choice" not in body, manifest_request["id"]
        assert "functions" not in body and "function_call" not in body
        if manifest_request["tools"]:
            assert body["tools"] == [fixtures[manifest_request["tool_schema_fixture"]]]
            assert body["tools"][0]["function"]["name"] == "fixture_echo"
            assert item["provider"] == manifest_request["provider"]
        else:
            assert "tools" not in body

    for request_id, provider, alias in (
        ("canary-synthetic-architect-tool", "moonshot", "architect"),
        ("canary-synthetic-executor-tool", "deepseek", "default"),
    ):
        item = by_id[request_id]
        assert item["provider"] == provider
        assert item["body"]["model"] == alias
        assert item["body"]["stream"] is False
        assert item["body"]["max_tokens"] == 128
        assert set(item["body"]) == {"model", "messages", "max_tokens", "stream", "tools"}

    for request_id, provider, alias, stream, max_tokens in (
        ("post-migration-synthetic-architect-tool-stream", "moonshot", "architect", True, 256),
        ("post-migration-synthetic-executor-tool-stream", "deepseek", "default", True, 128),
    ):
        item = by_id[request_id]
        assert item["provider"] == provider
        assert item["body"]["model"] == alias
        assert item["body"]["stream"] is stream
        assert item["body"]["max_tokens"] == max_tokens
        assert len(item["body"]["tools"]) == 1
        assert "tool_choice" not in item["body"]

    result = subprocess.run(
        [
            sys.executable,
            str(ROOT / "scripts" / "model_canary_runner.py"),
            "--dump-requests",
            "--request-ids",
            "canary-synthetic-architect-tool,canary-synthetic-executor-tool",
        ],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    cli = json.loads(result.stdout)
    assert [item["id"] for item in cli["requests"]] == [
        "canary-synthetic-architect-tool",
        "canary-synthetic-executor-tool",
    ]
    assert "tool_choice" not in result.stdout

    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / "canary"
        shutil.copytree(CANARY, copy)
        (copy / "tool-schema.json").write_text('{"type":"function"}\n', encoding="utf-8")
        try:
            RUNNER.load_canary(copy)
        except ValueError as exc:
            assert "tool-schema.json" in str(exc)
        else:
            raise AssertionError("tampered canary fixture unexpectedly passed")

    print("model_canary_runner=pass manifest_sha256=" + manifest_sha)


if __name__ == "__main__":
    main()
