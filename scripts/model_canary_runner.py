#!/usr/bin/env python3
"""Reviewed model-routing canary runner (REYA-450, P1 remediation REYA-568).

Request bodies are derived exactly from the reviewed manifest and fixture
files. Tool requests send only the manifest tool schema; no forced tool_choice
is added because it is not part of the reviewed manifest/fixtures.
"""
import argparse
import base64
import glob
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_FIXTURE_DIR = ROOT / "tests" / "fixtures" / "model_routing" / "canary"
GATEWAY = "https://gateway.reytech.de"
AGENTS_DIR = "/run/paperclip/agents"
ASSERTION_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"


def b64u(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def load_canary(fixture_dir):
    fixture_dir = Path(fixture_dir)
    manifest_bytes = (fixture_dir / "manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))
    fixtures = {}
    for name, meta in manifest["fixtures"].items():
        raw = (fixture_dir / name).read_bytes()
        if len(raw) != meta["bytes"]:
            raise ValueError(f"fixture byte count mismatch: {name}")
        if hashlib.sha256(raw).hexdigest() != meta["sha256"]:
            raise ValueError(f"fixture sha256 mismatch: {name}")
        if len(raw) > manifest["limits"]["max_input_tokens_per_request"]:
            raise ValueError(f"fixture exceeds input bound: {name}")
        fixtures[name] = json.loads(raw.decode("utf-8"))
    return manifest, fixtures, hashlib.sha256(manifest_bytes).hexdigest()


def build_chat_request(request, fixtures):
    prompt = fixtures[request["prompt_fixture"]]
    body = {
        "model": request["alias"],
        "messages": prompt["messages"],
        "max_tokens": int(request["max_output_tokens"]),
        "stream": bool(request["stream"]),
    }
    if request["tools"]:
        if request.get("tool_schema_fixture") not in fixtures:
            raise ValueError(f"missing tool schema fixture for {request['id']}")
        body["tools"] = [fixtures[request["tool_schema_fixture"]]]
    return body


def requests_by_id(manifest):
    out = {}
    for request in manifest["requests"]:
        if request["id"] in out:
            raise ValueError("duplicate manifest request id: " + request["id"])
        out[request["id"]] = request
    return out


def dump_requests(fixture_dir, selected_ids=None):
    manifest, fixtures, manifest_sha = load_canary(fixture_dir)
    selected = set(selected_ids) if selected_ids else None
    out = []
    for request in manifest["requests"]:
        if selected is not None and request["id"] not in selected:
            continue
        out.append(
            {
                "id": request["id"],
                "provider": request["provider"],
                "identity": request["identity"],
                "alias": request["alias"],
                "path": request["path"],
                "method": request["method"],
                "body": build_chat_request(request, fixtures),
            }
        )
    return {"manifest_sha256": manifest_sha, "requests": out}


def load_bridges():
    out = {}
    for path in sorted(glob.glob(AGENTS_DIR + "/*/config/bridge.json")):
        with open(path, encoding="utf-8") as fh:
            bridge = json.load(fh)
        agent_id = bridge.get("agentId")
        if agent_id:
            bridge["_dir"] = os.path.dirname(os.path.dirname(path))
            out[agent_id] = bridge
    return out


def decode_jwt_payload(token):
    parts = token.split(".")
    if len(parts) != 3:
        return {}
    pad = "=" * ((4 - len(parts[1]) % 4) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(parts[1] + pad))
    except Exception:
        return {}


def mint(bridge, scope):
    key_path = os.path.join(bridge["_dir"], "secrets", "private-key.pem")
    with open(key_path, "rb") as fh:
        private_key = serialization.load_pem_private_key(fh.read(), password=None)
    now = int(time.time())
    client_id = bridge["clientId"]
    endpoint = bridge["tokenEndpoint"]
    header = {"alg": "RS256", "typ": "JWT", "kid": bridge["kid"]}
    claims = {
        "iss": client_id,
        "sub": client_id,
        "aud": endpoint,
        "jti": str(uuid.uuid4()),
        "iat": now,
        "nbf": now,
        "exp": now + 50,
    }
    signing_input = (
        b64u(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64u(json.dumps(claims, separators=(",", ":")).encode())
    )
    sig = private_key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    assertion = signing_input + "." + b64u(sig)
    form = urllib.parse.urlencode(
        {
            "grant_type": "client_credentials",
            "scope": scope,
            "client_assertion_type": ASSERTION_TYPE,
            "client_assertion": assertion,
        }
    ).encode()
    req = urllib.request.Request(
        endpoint,
        data=form,
        method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.load(response)
            token = data.get("access_token")
            if not token:
                raise RuntimeError("no access_token in response")
            payload = decode_jwt_payload(token)
            meta = {
                "agentId": bridge["agentId"],
                "clientId": client_id,
                "kid": bridge["kid"],
                "scope": payload.get("scope"),
                "aud": payload.get("aud"),
                "roles": (payload.get("realm_access") or {}).get("roles"),
                "iat": payload.get("iat"),
                "exp": payload.get("exp"),
                "jti": payload.get("jti"),
                "fingerprint": hashlib.sha256(token.encode()).hexdigest()[:16],
            }
            return token, meta
    except urllib.error.HTTPError as exc:
        body = exc.read(400).decode("utf-8", "replace")
        try:
            doc = json.loads(body)
            err = {k: doc.get(k) for k in ("error", "error_description", "error_uri")}
        except Exception:
            err = {"raw": body[:200]}
        return None, {"agentId": bridge["agentId"], "token_error": {"status": exc.code, **err}}


def http_json(method, path, token, body=None, timeout=180):
    headers = {"Authorization": "Bearer " + token, "Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    req = urllib.request.Request(GATEWAY + path, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            return response.status, response.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(2000).decode("utf-8", "replace")


def http_stream(path, token, body, timeout=180):
    headers = {
        "Authorization": "Bearer " + token,
        "Accept": "text/event-stream",
        "Content-Type": "application/json",
    }
    req = urllib.request.Request(
        GATEWAY + path, data=json.dumps(body).encode(), method="POST", headers=headers
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as response:
            lines = []
            for raw in response:
                line = raw.decode("utf-8", "replace").strip()
                if line:
                    lines.append(line)
                if len(lines) > 5000:
                    break
            return response.status, lines
    except urllib.error.HTTPError as exc:
        return exc.code, [exc.read(2000).decode("utf-8", "replace")]


def sanitize_err(raw):
    try:
        doc = json.loads(raw)
        err = doc.get("error")
        if isinstance(err, dict):
            return {"error_type": err.get("type"), "code": err.get("code")}
        return {"error": str(err)[:80]}
    except Exception:
        return {"raw_len": len(raw)}


def parse_selected(value):
    if not value:
        return None
    return {item.strip() for item in value.split(",") if item.strip()}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["initial", "renewal", "all"], default="all")
    parser.add_argument("--result", default="/tmp/reya560-canary-result.json")
    parser.add_argument("--state", default="/tmp/reya560-canary-state.json")
    parser.add_argument("--fixture-dir", default=os.environ.get("CANARY_FIXTURES", str(DEFAULT_FIXTURE_DIR)))
    parser.add_argument("--request-ids", default="", help="comma-separated manifest request ids to execute")
    parser.add_argument("--dump-requests", action="store_true", help="print manifest-derived request bodies without network")
    args = parser.parse_args()
    selected = parse_selected(args.request_ids)
    manifest, fixtures, _ = load_canary(args.fixture_dir)
    manifest_requests = requests_by_id(manifest)
    if selected:
        unknown = selected - set(manifest_requests)
        if unknown:
            parser.error("unknown request ids: " + ",".join(sorted(unknown)))
    if args.dump_requests:
        print(json.dumps(dump_requests(args.fixture_dir, selected), indent=2))
        return 0

    bridges = load_bridges()
    res = {
        "phase": args.phase,
        "gateway": GATEWAY,
        "identities": {},
        "model_discovery": {},
        "requests": [],
        "denials": [],
        "upstream_attempts": {"moonshot": 0, "deepseek": 0, "total": 0},
    }
    state = {}
    if os.path.exists(args.state):
        with open(args.state, encoding="utf-8") as fh:
            state = json.load(fh)

    if args.phase in ("initial", "all"):
        arch_b, exec_b = bridges.get("cto"), bridges.get("chief-of-staff")
        if not arch_b or not exec_b:
            print(json.dumps({"error": "required bridge configs missing", "agents": sorted(bridges)}))
            sys.exit(2)
        tokens = {}
        for role, bridge, alias in [("architect", arch_b, "architect"), ("executor", exec_b, "default")]:
            token, meta = mint(bridge, "llm.infer")
            res["identities"][role] = {"alias": alias, "expected_model": alias, **meta}
            if not token:
                print(json.dumps(res, indent=2))
                sys.exit(3)
            tokens[role] = token
            state[role] = {
                "iat": meta.get("iat"),
                "jti": meta.get("jti"),
                "fingerprint": meta.get("fingerprint"),
                "minted_at": int(time.time()),
            }
            status, raw = http_json("GET", "/v1/models", token)
            ids = []
            if status == 200:
                try:
                    ids = [model.get("id") for model in json.loads(raw).get("data", [])]
                except Exception:
                    ids = []
            res["model_discovery"][role] = {
                "status": status,
                "ids": ids,
                "expected": [alias],
                "ok": status == 200 and ids == [alias],
            }

        prompt_basic = fixtures["prompt-basic.json"]

        def chat(role, alias, request_id):
            manifest_request = manifest_requests[request_id]
            provider = manifest_request["provider"]
            body = build_chat_request(manifest_request, fixtures)
            entry = {
                "id": request_id,
                "role": role,
                "alias": alias,
                "provider": provider,
                "phase": manifest_request["phase"],
                "stream": bool(manifest_request["stream"]),
                "tools": bool(manifest_request["tools"]),
                "max_output_tokens": manifest_request["max_output_tokens"],
            }
            res["upstream_attempts"]["total"] += 1
            res["upstream_attempts"][provider] += 1
            if manifest_request["stream"]:
                status, lines = http_stream(manifest_request["path"], tokens[role], body)
                entry["status"] = status
                if status == 200:
                    ok_chunk = any('"chat.completion.chunk"' in line for line in lines)
                    done = any(line.strip() == "data: [DONE]" for line in lines)
                    entry["ok"] = ok_chunk and done
                    entry["sse_objects"] = "chat.completion.chunk" if ok_chunk else None
                    entry["terminator"] = "data: [DONE]" if done else None
                    try:
                        first = next(line for line in lines if line.startswith("data: {"))
                        doc = json.loads(first[6:])
                        entry["usage"] = doc.get("usage")
                        delta = (doc.get("choices") or [{}])[0].get("delta") or {}
                        entry["tool_call_delta"] = bool(delta.get("tool_calls"))
                    except Exception:
                        pass
                else:
                    entry["ok"] = False
                    entry["error"] = sanitize_err(lines[0] if lines else "")
            else:
                status, raw = http_json(manifest_request["method"], manifest_request["path"], tokens[role], body)
                entry["status"] = status
                if status == 200:
                    try:
                        doc = json.loads(raw)
                        choice = (doc.get("choices") or [{}])[0]
                        msg = choice.get("message") or {}
                        entry["usage"] = doc.get("usage")
                        entry["finish_reason"] = choice.get("finish_reason")
                        entry["message_role"] = msg.get("role")
                        entry["has_tool_calls"] = bool(msg.get("tool_calls"))
                        if manifest_request["tools"]:
                            tc = (msg.get("tool_calls") or [{}])[0]
                            fn = tc.get("function") or {}
                            entry["tool_name"] = fn.get("name")
                            entry["tool_arguments_is_json"] = isinstance(fn.get("arguments"), str)
                            entry["ok"] = entry["has_tool_calls"] and fn.get("name") == "fixture_echo"
                        else:
                            entry["content_present"] = isinstance(msg.get("content"), str) and len(msg.get("content") or "") > 0
                            entry["ok"] = all(k in doc for k in ("id", "object", "choices", "usage")) and msg.get("role") == "assistant"
                    except Exception as exc:
                        entry["ok"] = False
                        entry["parse_error"] = type(exc).__name__
                else:
                    entry["ok"] = False
                    entry["error"] = sanitize_err(raw)
            res["requests"].append(entry)
            return entry.get("ok", False)

        ok = True
        for role, alias in [("architect", "architect"), ("executor", "default")]:
            for request_id in (
                f"canary-synthetic-{role}-basic",
                f"canary-synthetic-{role}-stream",
                f"canary-synthetic-{role}-tool",
            ):
                if selected is not None and request_id not in selected:
                    continue
                ok = chat(role, alias, request_id) and ok
            if not ok:
                break

        def denial(name, method, path, token, body=None, expect=(401, 403, 404)):
            status, raw = http_json(method, path, token, body)
            res["denials"].append(
                {"id": name, "status": status, "ok": status in expect, "error": sanitize_err(raw)}
            )

        if ok and selected is None:
            denial(
                "architect-token-default-alias",
                "POST",
                "/v1/chat/completions",
                tokens["architect"],
                {"model": "default", "messages": prompt_basic["messages"], "max_tokens": 16},
                expect=(403,),
            )
            denial(
                "executor-token-architect-alias",
                "POST",
                "/v1/chat/completions",
                tokens["executor"],
                {"model": "architect", "messages": prompt_basic["messages"], "max_tokens": 16},
                expect=(403,),
            )
            denial(
                "unknown-model",
                "POST",
                "/v1/chat/completions",
                tokens["executor"],
                {"model": "unknown-model", "messages": prompt_basic["messages"], "max_tokens": 16},
                expect=(404,),
            )
            denial(
                "unlisted-path",
                "POST",
                "/v1/embeddings",
                tokens["executor"],
                {"input": "synthetic"},
                expect=(403, 404),
            )
            denial(
                "llm-token-mcp-path",
                "POST",
                "/mcp",
                tokens["executor"],
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                expect=(401, 403),
            )
            mcp_tok, mcp_meta = mint(arch_b, "target:mcp-disabled")
            res["identities"]["mcp_only"] = mcp_meta
            if mcp_tok:
                denial("mcp-token-llm-models", "GET", "/v1/models", mcp_tok, expect=(401, 403))
            else:
                res["denials"].append({"id": "mcp-token-llm-models", "ok": False, "token_error": True})
            comb_tok, comb_meta = mint(arch_b, "llm.infer target:mcp-disabled")
            res["identities"]["combined"] = comb_meta
            if comb_tok:
                denial("combined-token-llm-models", "GET", "/v1/models", comb_tok, expect=(401, 403))
                denial(
                    "combined-token-mcp-path",
                    "POST",
                    "/mcp",
                    comb_tok,
                    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                    expect=(401, 403),
                )
            else:
                res["denials"].append({"id": "combined-token-llm-models", "ok": False, "token_error": True})

        with open(args.state, "w", encoding="utf-8") as fh:
            json.dump(state, fh, indent=2)
        res["state"] = "initial_complete" if ok else "initial_failed"
        if args.phase == "initial":
            with open(args.result, "w", encoding="utf-8") as fh:
                json.dump(res, fh, indent=2)
            print(json.dumps(res, indent=2))
            return 0 if ok else 1

    if args.phase in ("renewal", "all"):
        if args.phase == "renewal":
            res = {
                "phase": "renewal",
                "gateway": GATEWAY,
                "identities": {},
                "requests": [],
                "upstream_attempts": {"moonshot": 0, "deepseek": 0, "total": 0},
            }
        my_bridges = load_bridges()
        arch_b, exec_b = my_bridges.get("cto"), my_bridges.get("chief-of-staff")
        waits = [max(0, (state.get(role, {}).get("minted_at", 0) + 62) - int(time.time())) for role in ("architect", "executor")]
        wait = max(waits) if waits else 62
        if wait > 0:
            time.sleep(wait)
        ok = True
        for role, bridge, alias in [("architect", arch_b, "architect"), ("executor", exec_b, "default")]:
            request_id = f"renewal-synthetic-{role}-basic"
            if selected is not None and request_id not in selected:
                continue
            token, meta = mint(bridge, "llm.infer")
            prev = state.get(role, {})
            meta["fresh_jti"] = meta.get("jti") != prev.get("jti")
            meta["fresh_fingerprint"] = meta.get("fingerprint") != prev.get("fingerprint")
            meta["seconds_since_prior_mint"] = int(time.time()) - prev.get("minted_at", 0)
            if role in res.get("identities", {}):
                res["identities"][role]["renewal"] = meta
            else:
                res["identities"][role] = meta
            if not token:
                ok = False
                continue
            manifest_request = manifest_requests[request_id]
            body = build_chat_request(manifest_request, fixtures)
            provider = manifest_request["provider"]
            res["upstream_attempts"]["total"] += 1
            res["upstream_attempts"][provider] += 1
            status, raw = http_json(manifest_request["method"], manifest_request["path"], token, body)
            entry = {
                "id": request_id,
                "role": role,
                "alias": alias,
                "provider": provider,
                "phase": manifest_request["phase"],
                "status": status,
            }
            if status == 200:
                try:
                    doc = json.loads(raw)
                    entry["usage"] = doc.get("usage")
                    entry["ok"] = all(k in doc for k in ("id", "object", "choices", "usage"))
                except Exception:
                    entry["ok"] = False
            else:
                entry["ok"] = False
                entry["error"] = sanitize_err(raw)
            res["requests"].append(entry)
            ok = (
                ok
                and entry.get("ok", False)
                and meta.get("fresh_jti", False)
                and meta.get("seconds_since_prior_mint", 0) >= 60
            )
        res["renewal_ok"] = ok

    with open(args.result, "w", encoding="utf-8") as fh:
        json.dump(res, fh, indent=2)
    print(json.dumps(res, indent=2))
    return 0 if all(r.get("ok", False) for r in res.get("requests", [])) and all(d.get("ok", False) for d in res.get("denials", [])) else 1


if __name__ == "__main__":
    sys.exit(main())
