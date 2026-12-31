#!/usr/bin/env python3
"""Model-routing render, fake-upstream routing, denial and failure tests (REYA-445).

The render checks always run. The fake-upstream checks run against the pinned
Agentgateway v1.6.0 binary when one is available via AGENTGATEWAY_BIN or PATH.
No real provider is contacted and no secret value is written to configuration,
process arguments, or test output.
"""
import base64
import copy
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
ISSUER_BASE = "https://keycloak.example.com/realms/"
GATEWAY_AUDIENCE = "agentgateway"
KID = "pc-shared-kid"
MOONSHOT_MODEL = "kimi-k3.1-pro"
DEEPSEEK_MODEL = "deepseek-flash"
FAKE_MOONSHOT_KEY = "test-fixture-moonshot-secret"
FAKE_DEEPSEEK_KEY = "test-fixture-deepseek-secret"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


REALMS = load_module("llm_routing_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
DISABLED = load_module("llm_routing_disabled", "tests/disabled_features_test.py")


def inventory_document(llm_enabled=True, extra_grant=False):
    roles = [
        {"name": "executor", "description": "Base execution role"},
        {"name": "architect", "description": "CTO-only architect model role"},
        {
            "name": "echo_reader",
            "description": "Read-only echo access",
            "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
        },
    ]
    if extra_grant:
        roles.append({"name": "reviewer", "description": "Additional specialized model role"})
    doc = {
        "agent_identity": {
            "client_id_prefix": "pc-agent-",
            "claim_namespace": "paperclip",
            "gateway_audience": GATEWAY_AUDIENCE,
        },
        "keycloak_realms": [
            {
                "name": "paperclip",
                "execution_role": "executor",
                "service_targets": [
                    {
                        "name": "echo",
                        "serviceAudience": "svc-echo",
                        "scope": "target:echo",
                        "permissions": ["echo.read", "echo.write"],
                    }
                ],
                "roles": roles,
                "agents": [
                    {
                        "agent_id": "cto",
                        "agent_name": "Disposable CTO",
                        "target": "echo",
                        "roles": ["executor", "architect", "echo_reader"],
                    },
                    {
                        "agent_id": "worker",
                        "agent_name": "Disposable Worker",
                        "target": "echo",
                        "roles": ["executor", "echo_reader"],
                    },
                ],
            },
            {
                "name": "research",
                "execution_role": "executor",
                "service_targets": [
                    {
                        "name": "echo",
                        "serviceAudience": "svc-echo-research",
                        "scope": "target:echo-research",
                        "permissions": ["echo.read"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base execution role"},
                    {"name": "architect", "description": "Colliding role name, not registered in research"},
                    {
                        "name": "echo_reader",
                        "description": "Read-only echo access",
                        "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "builder",
                        "agent_name": "Disposable Builder",
                        "target": "echo",
                        "roles": ["executor", "architect", "echo_reader"],
                    }
                ],
            },
        ],
        "llm": {
            "enabled": bool(llm_enabled),
            "model_grants": [
                {
                    "realm": "paperclip",
                    "alias": "architect",
                    "specialized_role": "architect",
                    "clients": ["pc-agent-cto"],
                }
            ],
        },
    }
    if extra_grant:
        doc["keycloak_realms"][0]["agents"].append(
            {"agent_id": "lead", "agent_name": "Disposable Lead", "target": "echo", "roles": ["executor", "reviewer", "echo_reader"]}
        )
        doc["llm"]["model_grants"].append(
            {"realm": "paperclip", "alias": "reviewer", "specialized_role": "reviewer", "clients": ["pc-agent-lead"]}
        )
    return doc


def render_config(model, overrides=None):
    overrides = dict(overrides or {})
    overrides["keycloak_realms_model"] = model
    text, _ = DISABLED.render("agentgateway", "config.yaml.j2", overrides)
    return yaml.safe_load(text)


def test_render_contracts():
    disabled_model = REALMS.normalize_inventory(inventory_document(llm_enabled=False))
    disabled = render_config(disabled_model)
    assert "llm" not in disabled
    assert disabled["mcp"]["policies"]["jwtAuth"]["mode"] == "strict"
    assert all(p["audiences"] == [GATEWAY_AUDIENCE] for p in disabled["mcp"]["policies"]["jwtAuth"]["providers"])
    disabled_rule = disabled["mcp"]["policies"]["authorization"]["rules"][0]["require"]
    assert 'jwt.scope == "target:echo"' in disabled_rule
    assert 'jwt.scope == "target:echo-research"' in disabled_rule
    disabled_text = yaml.safe_dump(disabled)
    for forbidden in ("apiKey", "baseUrl", "MOONSHOT", "DEEPSEEK", "*"):
        assert forbidden not in disabled_text, forbidden

    model = REALMS.normalize_inventory(inventory_document(llm_enabled=True))
    real = render_config(model)
    assert set(real) >= {"config", "gateways", "mcp", "llm"}
    llm = real["llm"]
    providers = llm["policies"]["jwtAuth"]["providers"]
    assert llm["policies"]["jwtAuth"]["mode"] == "strict"
    assert [p["issuer"] for p in providers] == [ISSUER_BASE + "paperclip", ISSUER_BASE + "research"]
    assert all(p["audiences"] == [GATEWAY_AUDIENCE] for p in providers)
    assert all(p["jwks"]["url"].endswith("/realms/" + ("paperclip" if i == 0 else "research") + "/protocol/openid-connect/certs") for i, p in enumerate(providers))
    assert "preserveToken" not in llm["policies"]["jwtAuth"]
    assert "auth" not in yaml.safe_dump(llm["models"]) or "passthrough" not in yaml.safe_dump(llm["models"])
    global_rule = llm["policies"]["authorization"]["rules"][0]["require"]
    assert 'jwt.scope == "llm.infer"' in global_rule
    assert 'request.path == "/v1/models"' in global_rule
    assert 'request.path == "/v1/chat/completions"' in global_rule
    assert 'request.method == "GET"' in global_rule and 'request.method == "POST"' in global_rule
    for agent_id in ("cto", "worker", "builder"):
        assert f'jwt.azp == "pc-agent-{agent_id}"' in global_rule
    assert 'request.startTime < timestamp(jwt.exp)' in global_rule
    assert '"executor" in jwt.realm_access.roles' in global_rule
    assert 'jwt.sub != ""' in global_rule and 'jwt.jti != ""' in global_rule
    assert 'jwt.exp - jwt.iat <= 120' in global_rule
    assert 'jwt.aud == "agentgateway"' in global_rule
    assert 'size(jwt.aud) == 1 && jwt.aud[0] == "agentgateway"' in global_rule

    models = {m["name"]: m for m in llm["models"]}
    assert list(models) == ["architect", "default"]
    assert "*" not in models
    assert "virtualModels" not in llm
    architect = models["architect"]
    assert architect["provider"] == {"custom": {"formats": [{"type": "completions"}]}}
    assert architect["params"]["model"] == MOONSHOT_MODEL
    assert architect["params"]["baseUrl"] == "https://api.moonshot.ai/v1"
    assert architect["params"]["apiKey"] == "$MOONSHOT_API_KEY"
    arch_rule = architect["authorization"]["rules"][0]["require"]
    assert '"architect" in jwt.realm_access.roles' in arch_rule
    assert 'jwt.iss == "https://keycloak.example.com/realms/paperclip"' in arch_rule
    assert 'jwt.azp == "pc-agent-cto"' in arch_rule
    assert "pc-agent-builder" not in arch_rule
    default = models["default"]
    assert default["provider"] == "deepseek"
    assert "baseUrl" not in default["params"]
    assert default["params"]["model"] == DEEPSEEK_MODEL
    assert default["params"]["apiKey"] == "$DEEPSEEK_API_KEY"
    default_rule = default["authorization"]["rules"][0]["require"]
    assert '"executor" in jwt.realm_access.roles' in default_rule
    assert '!("architect" in jwt.realm_access.roles)' in default_rule
    assert '"architect" in jwt.realm_access.roles' in default_rule  # only under negation for paperclip
    # Research's colliding architect role is not registered, so builder gets default.
    research_clause = default_rule[default_rule.index("pc-agent-builder"):]
    assert "architect" not in research_clause
    assert '"executor" in jwt.realm_access.roles' in research_clause
    real_text = yaml.safe_dump(real)
    for forbidden in ("test-fixture", "sk-", "openai", "serverless"):
        assert forbidden not in real_text, forbidden
    for entry in llm["models"]:
        assert "127.0.0.1" not in str(entry["params"].get("baseUrl", ""))
        assert "localhost" not in str(entry["params"].get("baseUrl", ""))

    # Fake render differs only by explicit test-only baseUrl overrides.
    fake_model = REALMS.normalize_inventory(inventory_document(llm_enabled=True))
    fake = render_config(
        fake_model,
        {
            "agentgateway_llm_base_url_overrides": {
                "architect": "http://127.0.0.1:3901/v1",
                "default": "http://127.0.0.1:3902/v1",
            }
        },
    )
    fake_models = {m["name"]: m for m in fake["llm"]["models"]}
    assert fake_models["architect"]["params"]["baseUrl"] == "http://127.0.0.1:3901/v1"
    assert fake_models["default"]["params"]["baseUrl"] == "http://127.0.0.1:3902/v1"
    real_cmp = copy.deepcopy(real)
    fake_cmp = copy.deepcopy(fake)
    for cfg in (real_cmp, fake_cmp):
        for m in cfg["llm"]["models"]:
            m["params"].pop("baseUrl", None)
    assert real_cmp == fake_cmp

    # Extra specialized role must also be excluded from default (extension contract).
    ext_model = REALMS.normalize_inventory(inventory_document(llm_enabled=True, extra_grant=True))
    ext_text, _ = DISABLED.render("agentgateway", "config.yaml.j2", {"keycloak_realms_model": ext_model})
    ext_cfg = yaml.safe_load(ext_text)
    # Unregistered alias is rejected by role assertion rather than silently rendered.
    assert not any(m["name"] == "reviewer" for m in ext_cfg["llm"]["models"])
    ext_default = {m["name"]: m for m in ext_cfg["llm"]["models"]}["default"]["authorization"]["rules"][0]["require"]
    assert '!("reviewer" in jwt.realm_access.roles)' in ext_default

    # Environment mapping: gateway-only provider secrets only when enabled.
    env_text, _ = DISABLED.render(
        "agentgateway",
        "agentgateway.env.j2",
        {
            "keycloak_realms_model": model,
            "opencode_moonshot_token": "fixture-moonshot",
            "opencode_deepseek_token": "fixture-deepseek",
        },
    )
    assert "MOONSHOT_API_KEY=fixture-moonshot" in env_text
    assert "DEEPSEEK_API_KEY=fixture-deepseek" in env_text
    off_env, _ = DISABLED.render(
        "agentgateway",
        "agentgateway.env.j2",
        {
            "keycloak_realms_model": disabled_model,
            "opencode_moonshot_token": "fixture-moonshot",
            "opencode_deepseek_token": "fixture-deepseek",
        },
    )
    assert "MOONSHOT_API_KEY" not in off_env and "DEEPSEEK_API_KEY" not in off_env

    # Task wiring: secrets missing prevent enablement, templates stay no_log/0640.
    tasks = yaml.safe_load((ROOT / "roles/agentgateway/tasks/main.yml").read_text(encoding="utf-8"))
    by_name = {t.get("name"): t for t in tasks if isinstance(t, dict)}
    assert "Require gateway-only provider credentials and exact aliases when model access is enabled" in by_name
    env_task = by_name["Write the optional Agentgateway environment secrets file"]
    assert env_task["no_log"] is True
    assert env_task["ansible.builtin.template"]["mode"] == "0640"
    validate_task = by_name["Validate the rendered configuration with the pinned Agentgateway binary"]
    assert validate_task["no_log"] is True
    assert "agentgateway_effective_env_secrets_map" in str(validate_task["environment"])
    config_task = by_name["Write the strict-JWT Agentgateway configuration"]
    assert config_task["ansible.builtin.template"]["mode"] == "0640"
    defaults = yaml.safe_load((ROOT / "roles/agentgateway/defaults/main.yml").read_text(encoding="utf-8"))
    assert set(defaults["agentgateway_llm_models"]) == {"architect", "default"}
    assert [(p["method"], p["path"]) for p in defaults["agentgateway_llm_allowed_paths"]] == [
        ("GET", "/v1/models"),
        ("POST", "/v1/chat/completions"),
    ]


# --- fake upstream and gateway harness -------------------------------------------------

class FakeState:
    def __init__(self, name):
        self.name = name
        self.requests = []
        self.mode = "ok"
        self.lock = threading.Lock()

    def reset(self, mode="ok"):
        with self.lock:
            self.requests = []
            self.mode = mode

    def record(self, path, headers, body):
        with self.lock:
            self.requests.append({
                "path": path,
                "method": headers.get(":method"),
                "authorization": headers.get("authorization"),
                "model": body.get("model") if isinstance(body, dict) else None,
                "stream": body.get("stream") if isinstance(body, dict) else None,
                "has_tools": bool(body.get("tools")) if isinstance(body, dict) else False,
                "body": body,
            })
            return self.mode

    def snapshot(self):
        with self.lock:
            return list(self.requests)


def make_handler(state):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0") or "0")
            raw = self.rfile.read(length) if length else b"{}"
            try:
                body = json.loads(raw.decode("utf-8")) if raw else {}
            except Exception:
                body = {}
            headers = {k.lower(): v for k, v in self.headers.items()}
            mode = state.record(self.path, headers, body)
            if mode == "close":
                self.close_connection = True
                try:
                    self.connection.close()
                except Exception:
                    pass
                return
            if mode.startswith("status_"):
                code = int(mode.split("_", 1)[1])
                payload = json.dumps({"error": {"message": "fixture upstream failure", "type": "fixture"}}).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if mode == "timeout":
                time.sleep(2.0)
            if mode == "midstream":
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(b'data: {"id":"chatcmpl-fixture","choices":[{"index":0,"delta":{"role":"assistant","content":"par"}}]}\n\n')
                self.wfile.flush()
                self.close_connection = True
                try:
                    self.connection.close()
                except Exception:
                    pass
                return
            response_model = body.get("model") if isinstance(body, dict) else None
            model = response_model or "fixture"
            if body.get("stream"):
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Cache-Control", "no-cache")
                self.send_header("Connection", "close")
                self.end_headers()
                chunks = [
                    {"id": "chatcmpl-fixture", "object": "chat.completion.chunk", "model": model,
                     "choices": [{"index": 0, "delta": {"role": "assistant", "content": "hello"}, "finish_reason": None}]},
                ]
                if body.get("tools"):
                    chunks.append({
                        "id": "chatcmpl-fixture", "object": "chat.completion.chunk", "model": model,
                        "choices": [{"index": 0, "delta": {"tool_calls": [
                            {"index": 0, "id": "call_fixture_1", "type": "function",
                             "function": {"name": "echo", "arguments": "{\"text\":\"fixture\"}"}}]},
                            "finish_reason": None}],
                    })
                    chunks.append({
                        "id": "chatcmpl-fixture", "object": "chat.completion.chunk", "model": model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "tool_calls"}],
                    })
                else:
                    chunks.append({
                        "id": "chatcmpl-fixture", "object": "chat.completion.chunk", "model": model,
                        "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                    })
                for chunk in chunks:
                    self.wfile.write(("data: " + json.dumps(chunk) + "\n\n").encode())
                self.wfile.write(b"data: [DONE]\n\n")
                self.wfile.flush()
                self.close_connection = True
                return
            message = {"role": "assistant", "content": "hello"}
            finish = "stop"
            if body.get("tools"):
                message = {"role": "assistant", "content": None, "tool_calls": [
                    {"id": "call_fixture_1", "type": "function",
                     "function": {"name": "echo", "arguments": "{\"text\":\"fixture\"}"}}
                ]}
                finish = "tool_calls"
            payload = json.dumps({
                "id": "chatcmpl-fixture",
                "object": "chat.completion",
                "created": 1800000000,
                "model": model,
                "choices": [{"index": 0, "message": message, "finish_reason": finish}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2, "total_tokens": 5},
            }).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    return Handler


class FakeUpstream:
    def __init__(self, name):
        self.state = FakeState(name)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.state))
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def port(self):
        return self.server.server_address[1]

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def b64url(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def generate_keypair():
    from cryptography.hazmat.primitives.asymmetric import rsa
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    numbers = key.public_key().public_numbers()
    return key, numbers


def public_jwk(key, kid=KID):
    numbers = key.public_key().public_numbers()
    return {
        "kty": "RSA",
        "kid": kid,
        "use": "sig",
        "alg": "RS256",
        "n": b64url(numbers.n.to_bytes((numbers.n.bit_length() + 7) // 8, "big")),
        "e": b64url(numbers.e.to_bytes((numbers.e.bit_length() + 7) // 8, "big")),
    }


def sign_jwt(key, claims, kid=KID, alg="RS256"):
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding
    header = {"alg": alg, "typ": "JWT"}
    if kid is not None:
        header["kid"] = kid
    signing_input = (b64url(json.dumps(header, separators=(",", ":")).encode()) + "." +
                     b64url(json.dumps(claims, separators=(",", ":")).encode()))
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64url(signature)


def token_for(key, issuer, azp, roles, scope="llm.infer", *, aud=None, exp_offset=120, now=None,
              override=None, kid=KID, signing_key=None, sub=None):
    now = int(time.time()) if now is None else now
    claims = {
        "iss": issuer,
        "sub": sub or ("service-account-" + azp),
        "aud": aud if aud is not None else [GATEWAY_AUDIENCE],
        "jti": hashlib.sha256(f"{azp}-{time.time_ns()}".encode()).hexdigest()[:32],
        "iat": now,
        "exp": now + exp_offset,
        "azp": azp,
        "scope": scope,
        "realm_access": {"roles": list(roles)},
    }
    if override:
        for name, value in override.items():
            if value is None:
                claims.pop(name, None)
            else:
                claims[name] = value
    return sign_jwt(signing_key or key, claims, kid=kid)


def http_call(url, token=None, method="GET", body=None, timeout=8.0, extra_headers=None):
    data = None
    headers = {}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    if extra_headers:
        headers.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read()
            return resp.status, dict(resp.headers), raw
    except urllib.error.HTTPError as exc:
        return exc.code, dict(exc.headers), exc.read()
    except Exception as exc:  # timeout or truncated stream
        return None, {}, str(exc).encode()


def wait_ready(port, stats_port, proc):
    deadline = time.time() + 15
    while time.time() < deadline:
        if proc.poll() is not None:
            raise AssertionError("agentgateway exited early")
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{stats_port}/metrics", timeout=1) as r:
                if b"agentgateway_config_synchronized 1" in r.read():
                    return
        except Exception:
            pass
        time.sleep(0.1)
    raise AssertionError("agentgateway did not become ready")


def test_fake_upstream_routing():
    binary = os.environ.get("AGENTGATEWAY_BIN") or shutil.which("agentgateway")
    if not binary:
        print("agentgateway_llm_live=skip reason=binary_unavailable")
        return
    try:
        version = json.loads(subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout)
    except Exception:
        print("agentgateway_llm_live=skip reason=version_unreadable")
        return
    if version.get("version") != "1.6.0":
        print(f"agentgateway_llm_live=skip reason=version_{version.get('version')}")
        return
    try:
        from cryptography.hazmat.primitives.asymmetric import rsa  # noqa: F401
    except Exception:
        print("agentgateway_llm_live=skip reason=cryptography_unavailable")
        return

    moonshot = FakeUpstream("moonshot")
    deepseek = FakeUpstream("deepseek")
    tmp = tempfile.TemporaryDirectory()
    proc = None
    try:
        paperclip_key, _ = generate_keypair()
        research_key, _ = generate_keypair()
        paperclip_wrong = generate_keypair()[0]
        tmp_path = Path(tmp.name)
        for realm, key in (("paperclip", paperclip_key), ("research", research_key)):
            (tmp_path / f"{realm}-jwks.json").write_text(json.dumps({"keys": [public_jwk(key)]}), encoding="utf-8")

        model = REALMS.normalize_inventory(inventory_document(llm_enabled=True))
        cfg = render_config(
            model,
            {
                "agentgateway_llm_base_url_overrides": {
                    "architect": f"http://127.0.0.1:{moonshot.port}/v1",
                    "default": f"http://127.0.0.1:{deepseek.port}/v1",
                }
            },
        )
        port = free_port()
        admin_port, stats_port, readiness_port = free_port(), free_port(), free_port()
        cfg["gateways"]["default"]["port"] = port
        cfg["config"]["adminAddr"] = f"127.0.0.1:{admin_port}"
        cfg["config"]["statsAddr"] = f"127.0.0.1:{stats_port}"
        cfg["config"]["readinessAddr"] = f"127.0.0.1:{readiness_port}"
        for provider in cfg["mcp"]["policies"]["jwtAuth"]["providers"]:
            realm = provider["issuer"].rsplit("/", 1)[-1]
            provider["jwks"] = {"file": str(tmp_path / f"{realm}-jwks.json")}
        for provider in cfg["llm"]["policies"]["jwtAuth"]["providers"]:
            realm = provider["issuer"].rsplit("/", 1)[-1]
            provider["jwks"] = {"file": str(tmp_path / f"{realm}-jwks.json")}
        config_path = tmp_path / "config.yaml"
        config_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")

        env = dict(os.environ)
        env["MOONSHOT_API_KEY"] = FAKE_MOONSHOT_KEY
        env["DEEPSEEK_API_KEY"] = FAKE_DEEPSEEK_KEY
        log_path = tmp_path / "gateway.log"
        log_handle = open(log_path, "wb")
        proc = subprocess.Popen(
            [binary, "-f", str(config_path)],
            cwd=tmp.name,
            env=env,
            stdout=log_handle,
            stderr=subprocess.STDOUT,
        )
        wait_ready(port, stats_port, proc)

        issuer_pc = ISSUER_BASE + "paperclip"
        issuer_res = ISSUER_BASE + "research"
        pc_cto = token_for(paperclip_key, issuer_pc, "pc-agent-cto", ["executor", "architect"])
        pc_worker = token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"])
        pc_worker_scalar_aud = token_for(
            paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], aud=GATEWAY_AUDIENCE,
        )
        res_builder = token_for(research_key, issuer_res, "pc-agent-builder", ["executor", "architect"])
        mcp_token = token_for(
            paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], scope="target:echo",
            aud=[GATEWAY_AUDIENCE, "svc-echo"],
            override={"paperclip": {"agent_id": "worker", "targets": ["echo"], "permissions": ["echo.read"]}},
        )

        base_url = f"http://127.0.0.1:{port}"

        def chat(token, model_name, *, stream=False, tools=False, path="/v1/chat/completions", timeout=8.0):
            body = {
                "model": model_name,
                "messages": [{"role": "user", "content": "fixture prompt"}],
            }
            if stream:
                body["stream"] = True
            if tools:
                body["tools"] = [{"type": "function", "function": {"name": "echo", "description": "fixture", "parameters": {"type": "object", "properties": {"text": {"type": "string"}}}}}]
            return http_call(base_url + path, token=token, method="POST", body=body, timeout=timeout)

        def models(token):
            status, _, raw = http_call(base_url + "/v1/models", token=token)
            try:
                ids = sorted(item["id"] for item in json.loads(raw).get("data", []))
            except Exception:
                ids = None
            return status, ids, raw

        # 1. Model listing is authorization-aware and never calls a provider.
        assert models(pc_cto)[:2] == (200, ["architect"])
        assert models(pc_worker)[:2] == (200, ["default"])
        assert models(pc_worker_scalar_aud)[:2] == (200, ["default"])
        assert models(res_builder)[:2] == (200, ["default"])
        assert moonshot.state.snapshot() == [] and deepseek.state.snapshot() == []

        status, _, raw = chat(pc_worker_scalar_aud, "default")
        assert status == 200, (status, raw[:300])
        assert deepseek.state.snapshot()[-1]["model"] == DEEPSEEK_MODEL
        assert moonshot.state.snapshot() == []
        deepseek.state.reset()

        # 2. Exact routing, model IDs and provider-only credentials (non-streaming).
        status, _, raw = chat(pc_cto, "architect")
        assert status == 200, (status, raw[:300])
        assert moonshot.state.snapshot()[-1]["model"] == MOONSHOT_MODEL
        assert moonshot.state.snapshot()[-1]["path"] == "/v1/chat/completions"
        assert moonshot.state.snapshot()[-1]["authorization"] == "Bearer " + FAKE_MOONSHOT_KEY
        assert deepseek.state.snapshot() == []
        moonshot.state.reset()
        status, _, raw = chat(pc_worker, "default")
        assert status == 200, (status, raw[:300])
        assert deepseek.state.snapshot()[-1]["model"] == DEEPSEEK_MODEL
        assert deepseek.state.snapshot()[-1]["path"] == "/v1/chat/completions"
        assert deepseek.state.snapshot()[-1]["authorization"] == "Bearer " + FAKE_DEEPSEEK_KEY
        assert moonshot.state.snapshot() == []
        deepseek.state.reset()

        # 3. Streaming and tool-call shapes pass through the provider facade.
        status, _, raw = chat(pc_cto, "architect", stream=True, timeout=8)
        assert status == 200 and b"data: [DONE]" in raw and b"hello" in raw, (status, raw[:300])
        assert moonshot.state.snapshot()[-1]["model"] == MOONSHOT_MODEL and moonshot.state.snapshot()[-1]["stream"] is True
        assert deepseek.state.snapshot() == []
        moonshot.state.reset()
        status, _, raw = chat(pc_worker, "default", tools=True)
        assert status == 200
        parsed = json.loads(raw)
        assert parsed["choices"][0]["message"]["tool_calls"][0]["function"]["name"] == "echo"
        assert deepseek.state.snapshot()[-1]["model"] == DEEPSEEK_MODEL and deepseek.state.snapshot()[-1]["has_tools"] is True
        assert moonshot.state.snapshot() == []
        deepseek.state.reset()
        status, _, raw = chat(pc_cto, "architect", stream=True, tools=True)
        assert status == 200 and b"tool_calls" in raw and b"call_fixture_1" in raw
        moonshot.state.reset()

        # 4. Denials happen before any provider call.
        combined = token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], scope="target:echo llm.infer")
        for denied_token in (mcp_token, combined):
            status, ids, raw = models(denied_token)
            assert status == 403 and ids is None, (status, raw[:200])
        assert moonshot.state.snapshot() == [] and deepseek.state.snapshot() == []

        def expect_denied(token, model_name, expected=403, **kwargs):
            moonshot.state.reset()
            deepseek.state.reset()
            status, _, raw = chat(token, model_name, **kwargs)
            assert status == expected, (expected, status, raw[:300])
            assert moonshot.state.snapshot() == [] and deepseek.state.snapshot() == [], (model_name, moonshot.state.snapshot(), deepseek.state.snapshot())
            return raw

        expect_denied(pc_cto, "default", 403)
        expect_denied(pc_worker, "architect", 403)
        expect_denied(res_builder, "architect", 403)
        expect_denied(mcp_token, "default", 403)
        expect_denied(combined, "default", 403)
        # Unapproved identities and negative claims fail closed with no upstream call.
        cases = [
            ("unapproved_identity", token_for(paperclip_key, issuer_pc, "pc-agent-unknown", ["executor"]), "default", 403),
            ("missing_executor_role", token_for(paperclip_key, issuer_pc, "pc-agent-worker", []), "default", 403),
            ("architect_without_executor", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["architect"]), "default", 403),
            ("combined_scope", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], scope="llm.infer target:echo"), "default", 403),
            ("mcp_only_scope", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], scope="target:echo"), "default", 403),
            ("expired", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], exp_offset=-10), "default", 403),
            ("wrong_issuer", token_for(paperclip_key, issuer_pc + "-wrong", "pc-agent-worker", ["executor"]), "default", 401),
            ("wrong_audience", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], aud=["other-audience"]), "default", 401),
            ("wrong_scalar_audience", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], aud="other-audience"), "default", 401),
            ("duplicate_gateway_audience", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], aud=[GATEWAY_AUDIENCE, GATEWAY_AUDIENCE]), "default", 403),
            ("missing_sub", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"sub": None}), "default", 403),
            ("empty_sub", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"sub": ""}), "default", 403),
            ("missing_jti", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"jti": None}), "default", 403),
            ("missing_iat", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"iat": None}), "default", 403),
            ("lifetime_121", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], exp_offset=121), "default", 403),
            ("mcp_audience_on_llm", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], aud=[GATEWAY_AUDIENCE, "svc-echo"]), "default", 403),
            ("missing_exp", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"exp": None}), "default", 401),
            ("wrong_key", token_for(paperclip_wrong, issuer_pc, "pc-agent-cto", ["executor", "architect"]), "architect", 401),
            ("missing_kid", token_for(paperclip_key, issuer_pc, "pc-agent-cto", ["executor", "architect"], kid=None), "architect", 401),
            ("cross_realm_issuer_for_client", token_for(paperclip_key, issuer_res, "pc-agent-cto", ["executor", "architect"]), "architect", 401),
            ("client_from_other_realm", token_for(paperclip_key, issuer_pc, "pc-agent-builder", ["executor"]), "default", 403),
            ("executor_only_requests_architect", token_for(paperclip_key, issuer_pc, "pc-agent-cto", ["executor"]), "architect", 403),
            ("missing_azp", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"azp": None}), "default", 403),
            ("missing_scope", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"scope": None}), "default", 403),
            ("missing_realm_access", token_for(paperclip_key, issuer_pc, "pc-agent-worker", ["executor"], override={"realm_access": None}), "default", 403),
        ]
        for name, token, model_name, expected in cases:
            moonshot.state.reset(); deepseek.state.reset()
            status, _, raw = chat(token, model_name)
            assert status == expected, (name, expected, status, raw[:300])
            assert moonshot.state.snapshot() == [] and deepseek.state.snapshot() == [], name

        # 5. MCP/LLM single-purpose isolation (neither path accepts the other's or combined scope).
        moonshot.state.reset(); deepseek.state.reset()
        mcp_headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
        mcp_body = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "fixture", "version": "1"}}}
        # MCP Profile-A token still passes MCP authz (503 only because this
        # fixture declares no MCP backends), while combined and LLM-only tokens
        # are denied before any backend selection.
        status, _, raw = http_call(base_url + "/mcp", token=mcp_token, method="POST", body=mcp_body, extra_headers=mcp_headers)
        assert status == 503, (status, raw[:300])
        for token in (combined, pc_worker):
            status, _, raw = http_call(base_url + "/mcp", token=token, method="POST", body=mcp_body, extra_headers=mcp_headers)
            assert status == 403, (status, raw[:300])
        assert moonshot.state.snapshot() == [] and deepseek.state.snapshot() == []

        # 6. Unknown models, malformed bodies and unlisted paths fail before upstream calls.
        moonshot.state.reset(); deepseek.state.reset()
        status, _, raw = chat(pc_worker, "gpt-4o")
        assert status == 404, (status, raw[:300])
        status, _, raw = chat(pc_worker, "unknown-model")
        assert status == 404, (status, raw[:300])
        status, _, raw = http_call(base_url + "/v1/chat/completions", token=pc_worker, method="POST", body={"messages": []})
        assert status == 400, (status, raw[:300])
        status, _, raw = http_call(base_url + "/v1/chat/completions", token=pc_worker, method="POST", body={"model": 123, "messages": [{"role": "user", "content": "fixture"}]})
        assert status in (400, 422), (status, raw[:300])
        for path in ("/v1/embeddings", "/v1/responses"):
            status, _, raw = http_call(base_url + path, token=pc_worker, method="POST", body={"model": "default", "input": "fixture"})
            assert status == 403, (path, status, raw[:300])
        assert moonshot.state.snapshot() == [] and deepseek.state.snapshot() == []

        # 7. Multi-realm isolation: colliding kid, role name, and cross-realm tokens.
        moonshot.state.reset(); deepseek.state.reset()
        status, _, raw = chat(res_builder, "default")
        assert status == 200, (status, raw[:300])
        assert deepseek.state.snapshot()[-1]["model"] == DEEPSEEK_MODEL
        assert moonshot.state.snapshot() == []
        res_arch_wrong_key = token_for(paperclip_wrong, issuer_res, "pc-agent-builder", ["executor", "architect"])
        expect_denied(res_arch_wrong_key, "default", 401)
        # Same kid on both realms: a research-issued token cannot authorize paperclip's client.
        cross = token_for(research_key, issuer_res, "pc-agent-cto", ["executor", "architect"])
        expect_denied(cross, "architect", 403)

        # 8. Failure injection: terminal sanitized failures, no fallback and one attempt.
        def failure_case(token, model_name, mode, target, other, expected_status=None, **kwargs):
            target.state.reset(mode)
            other.state.reset()
            status, _, raw = chat(token, model_name, **kwargs)
            assert status is None or status >= 400 or status == 200, (status, raw[:200])
            if expected_status is not None:
                assert status == expected_status, (expected_status, status, raw[:300])
            assert len(target.state.snapshot()) <= 1, (mode, len(target.state.snapshot()))
            assert other.state.snapshot() == [], (mode, other.state.snapshot())
            if status is not None:
                assert FAKE_MOONSHOT_KEY.encode() not in raw and FAKE_DEEPSEEK_KEY.encode() not in raw
                assert pc_cto.encode() not in raw and pc_worker.encode() not in raw
            target.state.reset("ok")
            other.state.reset("ok")

        for code in (401, 408, 429, 500):
            failure_case(pc_cto, "architect", f"status_{code}", moonshot, deepseek, expected_status=code)
            failure_case(pc_worker, "default", f"status_{code}", deepseek, moonshot, expected_status=code)
        failure_case(pc_cto, "architect", "close", moonshot, deepseek)
        failure_case(pc_worker, "default", "close", deepseek, moonshot)
        failure_case(pc_cto, "architect", "midstream", moonshot, deepseek, stream=True)
        failure_case(pc_worker, "default", "midstream", deepseek, moonshot, stream=True)
        # Client-side timeout still makes exactly one upstream attempt and no fallback.
        moonshot.state.reset("timeout"); deepseek.state.reset()
        status, _, raw = chat(pc_cto, "architect", timeout=0.5)
        assert status is None
        assert len(moonshot.state.snapshot()) == 1 and deepseek.state.snapshot() == []
        time.sleep(2.2)
        moonshot.state.reset("ok")

        # 9. Gateway logs must not contain provider keys or bearer tokens.
        log_handle.flush()
        log_text = log_path.read_text(encoding="utf-8", errors="replace")
        for secret in (FAKE_MOONSHOT_KEY, FAKE_DEEPSEEK_KEY, pc_cto, pc_worker, mcp_token):
            assert secret not in log_text
    finally:
        if proc is not None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            log_handle.close()
        except Exception:
            pass
        moonshot.close()
        deepseek.close()
        tmp.cleanup()
    print("agentgateway_llm_live=pass version=1.6.0")


def main():
    test_render_contracts()
    test_fake_upstream_routing()
    print("agentgateway_llm_routing_tests=pass")


if __name__ == "__main__":
    main()
