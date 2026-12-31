#!/usr/bin/env python3
"""Host-free checks for the reviewed canary request construction (REYA-568)."""
import contextlib
import hashlib
import importlib.util
import io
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

    for phase, request_id in (
        ("initial", "post-migration-synthetic-architect-tool-stream"),
        ("initial", "renewal-synthetic-architect-basic"),
        ("renewal", "canary-synthetic-architect-basic"),
        ("post_migration", "canary-synthetic-architect-basic"),
    ):
        with tempfile.TemporaryDirectory() as tmp:
            result_path = Path(tmp) / "result.json"
            state_path = Path(tmp) / "state.json"
            bad = subprocess.run(
                [
                    sys.executable,
                    str(ROOT / "scripts" / "model_canary_runner.py"),
                    "--phase",
                    phase,
                    "--request-ids",
                    request_id,
                    "--result",
                    str(result_path),
                    "--state",
                    str(state_path),
                ],
                capture_output=True,
                text=True,
            )
            assert bad.returncode != 0, (phase, request_id)
            assert "not in phase" in bad.stderr, (phase, request_id, bad.stderr)
            assert not result_path.exists(), (phase, request_id)
            assert not state_path.exists(), (phase, request_id)

    fake_bridges = {
        "cto": {"agentId": "cto"},
        "chief-of-staff": {"agentId": "chief-of-staff"},
    }

    def fake_mint_factory():
        counter = {"n": 0}

        def fake_mint(bridge, scope):
            counter["n"] += 1
            return "tok-" + bridge["agentId"], {
                "agentId": bridge["agentId"],
                "clientId": "pc-agent-" + bridge["agentId"],
                "kid": "k",
                "scope": scope,
                "aud": "aud",
                "roles": [],
                "iat": 100,
                "exp": 150,
                "jti": "jti-%d" % counter["n"],
                "fingerprint": "fp-%d" % counter["n"],
            }

        return fake_mint

    def run_phase(argv, http_json_fn, http_stream_fn):
        saved = (
            RUNNER.load_bridges,
            RUNNER.mint,
            RUNNER.http_json,
            RUNNER.http_stream,
            sys.argv,
        )
        RUNNER.load_bridges = lambda: fake_bridges
        RUNNER.mint = fake_mint_factory()
        RUNNER.http_json = http_json_fn
        RUNNER.http_stream = http_stream_fn
        sys.argv = ["model_canary_runner.py"] + argv
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                return RUNNER.main()
        finally:
            (
                RUNNER.load_bridges,
                RUNNER.mint,
                RUNNER.http_json,
                RUNNER.http_stream,
                sys.argv,
            ) = saved

    def ok_json_payload(body):
        if body.get("tools"):
            message = {
                "role": "assistant",
                "content": None,
                "tool_calls": [
                    {
                        "id": "tc-1",
                        "type": "function",
                        "function": {
                            "name": "fixture_echo",
                            "arguments": '{"text":"SYNTHETIC_TOOL_OK"}',
                        },
                    }
                ],
            }
            finish = "tool_calls"
        else:
            message = {"role": "assistant", "content": "SYNTHETIC_OK"}
            finish = "stop"
        return json.dumps(
            {
                "id": "cmpl-1",
                "object": "chat.completion",
                "choices": [{"index": 0, "finish_reason": finish, "message": message}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }
        )

    with tempfile.TemporaryDirectory() as tmp:
        result_path = Path(tmp) / "post-result.json"
        state_path = Path(tmp) / "post-state.json"
        posts = []
        streams = []

        def http_json_post(method, path, token, body=None, timeout=180):
            posts.append({"method": method, "path": path, "token": token, "body": body})
            return 200, ok_json_payload(body)

        def http_stream_post(path, token, body, timeout=180):
            streams.append({"path": path, "token": token, "body": body})
            chunk = {
                "id": "cmpl-2",
                "object": "chat.completion.chunk",
                "choices": [
                    {
                        "index": 0,
                        "delta": {
                            "tool_calls": [
                                {
                                    "index": 0,
                                    "function": {
                                        "name": "fixture_echo",
                                        "arguments": '{"text":"SYNTHETIC_TOOL_OK"}',
                                    },
                                }
                            ]
                        },
                    }
                ],
            }
            end = {
                "id": "cmpl-2",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
            }
            return 200, [
                "data: " + json.dumps(chunk),
                "data: " + json.dumps(end),
                "data: [DONE]",
            ]

        rc = run_phase(
            [
                "--phase",
                "post_migration",
                "--result",
                str(result_path),
                "--state",
                str(state_path),
            ],
            http_json_post,
            http_stream_post,
        )
        assert rc == 0
        res = json.loads(result_path.read_text(encoding="utf-8"))
        expected_post_ids = [
            "post-migration-synthetic-architect-basic",
            "post-migration-synthetic-architect-tool-stream",
            "post-migration-synthetic-executor-basic",
            "post-migration-synthetic-executor-tool-stream",
        ]
        assert res["executed_ids"] == expected_post_ids
        assert res["expected_ids"] == expected_post_ids
        assert res["post_migration_ok"] is True
        assert [entry["id"] for entry in res["requests"]] == expected_post_ids
        assert res["upstream_attempts"] == {"moonshot": 2, "deepseek": 2, "total": 4}
        assert len(posts) == 2 and len(streams) == 2
        assert [p["body"] for p in posts] == [
            by_id["post-migration-synthetic-architect-basic"]["body"],
            by_id["post-migration-synthetic-executor-basic"]["body"],
        ]
        assert [s["body"] for s in streams] == [
            by_id["post-migration-synthetic-architect-tool-stream"]["body"],
            by_id["post-migration-synthetic-executor-tool-stream"]["body"],
        ]
        assert all("tool_choice" not in p["body"] for p in posts + streams)
        assert all(entry["ok"] for entry in res["requests"])

        result_path.unlink()
        rc = run_phase(
            [
                "--phase",
                "post_migration",
                "--request-ids",
                "post-migration-synthetic-executor-tool-stream",
                "--result",
                str(result_path),
                "--state",
                str(state_path),
            ],
            http_json_post,
            http_stream_post,
        )
        assert rc == 0
        res = json.loads(result_path.read_text(encoding="utf-8"))
        assert res["executed_ids"] == ["post-migration-synthetic-executor-tool-stream"]
        assert res["upstream_attempts"] == {"moonshot": 0, "deepseek": 1, "total": 1}
        assert len(streams) == 3 and len(posts) == 2

    with tempfile.TemporaryDirectory() as tmp:
        result_path = Path(tmp) / "initial-result.json"
        state_path = Path(tmp) / "initial-state.json"
        chats = []

        def http_json_fail(method, path, token, body=None, timeout=180):
            if method == "GET" and path == "/v1/models":
                ids = ["architect"] if token == "tok-cto" else ["default"]
                return 200, json.dumps({"data": [{"id": ids[0]}]})
            chats.append(body)
            return 500, json.dumps({"error": {"type": "server_error", "code": "upstream"}})

        def http_stream_unused(path, token, body, timeout=180):
            chats.append(body)
            return 500, ["upstream error"]

        rc = run_phase(
            [
                "--phase",
                "initial",
                "--result",
                str(result_path),
                "--state",
                str(state_path),
            ],
            http_json_fail,
            http_stream_unused,
        )
        assert rc == 1
        res = json.loads(result_path.read_text(encoding="utf-8"))
        assert res["state"] == "initial_failed"
        assert res["executed_ids"] == ["canary-synthetic-architect-basic"]
        assert len(chats) == 1
        assert res["upstream_attempts"] == {"moonshot": 1, "deepseek": 0, "total": 1}

    print("model_canary_runner=pass manifest_sha256=" + manifest_sha)


if __name__ == "__main__":
    main()
