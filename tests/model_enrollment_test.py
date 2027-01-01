#!/usr/bin/env python3
"""Host-free adapter/provisioning model enrollment tests (REYA-446)."""
import contextlib
import importlib.util
import io
import json
import os
import stat
import sys
import tempfile
from pathlib import Path

from jinja2 import Environment

ROOT = Path(__file__).resolve().parent.parent
UUID_A = "00000000-0000-4000-8000-000000000000"
UUID_B = "11111111-1111-4111-8111-111111111111"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


NORMALIZE = load_module("enrollment_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
MIGRATE = load_module("enrollment_migrate_models", "roles/podman_environment/files/migrate_agent_models.py")
ENSURE = load_module("enrollment_ensure_agents", "roles/podman_environment/files/ensure_paperclip_agents.py")
PROVISION = load_module("enrollment_provision", "roles/podman_environment/files/provision_paperclip.py")


def jinja_env():
    env = Environment(trim_blocks=True, lstrip_blocks=False)
    env.filters["to_json"] = lambda value: json.dumps(value)
    return env


def render(template_name, **ctx):
    env = jinja_env()
    text = (ROOT / "roles/podman_environment/templates" / template_name).read_text(encoding="utf-8")
    return env.from_string(text).render(**ctx)


def inventory(enabled=False):
    return {
        "agent_identity": {
            "client_id_prefix": "pc-agent-",
            "claim_namespace": "paperclip",
            "gateway_audience": "agentgateway",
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
                        "permissions": ["echo.read"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base role"},
                    {"name": "architect", "description": "Architect model role"},
                    {
                        "name": "echo_reader",
                        "description": "Read-only echo access",
                        "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "cto1",
                        "agent_name": "CTO One",
                        "target": "echo",
                        "roles": ["executor", "architect", "echo_reader"],
                    },
                    {
                        "agent_id": "worker1",
                        "agent_name": "Worker One",
                        "target": "echo",
                        "roles": ["executor", "echo_reader"],
                    },
                ],
            }
        ],
        "llm": {
            "enabled": enabled,
            "model_grants": (
                [
                    {
                        "realm": "paperclip",
                        "alias": "architect",
                        "specialized_role": "architect",
                        "clients": ["pc-agent-cto1"],
                    }
                ]
                if enabled
                else []
            ),
        },
    }


def enrolled_model():
    model = NORMALIZE.normalize_inventory(inventory(enabled=True))
    return model


def test_feature_off_templates_preserve_v114_behavior():
    model = NORMALIZE.normalize_inventory(inventory(enabled=False))
    oc = json.loads(render("opencode.json.j2", letsencrypt_environment="production", keycloak_realms_model=model))
    assert set(oc) == {"$schema", "mcp"}
    assert set(oc["mcp"]) == {"agentgateway"}
    assert "provider" not in oc and "enabled_providers" not in oc and "plugin" not in oc
    item = model["agents"][0]
    bridge = json.loads(render(
        "bridge.json.j2",
        keycloak_realms_model=model,
        agentgateway_issuer="https://keycloak.example/realms/paperclip",
        agentgateway_domain="gateway.example",
        item={**item, "kid": "k", "identity": model["agents"][0]["identity"]},
    ))
    assert "llm" not in bridge
    initial = json.loads(render("initial-agents.json.j2", keycloak_realms_model=model))
    assert all("opencode_model" not in entry for entry in initial)


def test_feature_on_renders_exact_facade_aliases_and_plugin():
    model = enrolled_model()
    cto = next(a for a in model["agents"] if a["agent_id"] == "cto1")
    worker = next(a for a in model["agents"] if a["agent_id"] == "worker1")
    ctx = {
        "keycloak_realms_model": model,
        "agentgateway_domain": "gateway.example",
        "agentgateway_issuer": "https://keycloak.example/realms/paperclip",
        "letsencrypt_environment": "production",
    }
    oc = json.loads(render("opencode.json.j2", item=cto, **ctx))
    assert oc["enabled_providers"] == ["agentgateway"]
    assert set(oc["provider"]) == {"agentgateway"}
    provider = oc["provider"]["agentgateway"]
    assert provider["npm"] == "@ai-sdk/openai-compatible"
    assert provider["options"] == {
        "baseURL": "https://gateway.example/v1",
        "timeout": False,
        "headerTimeout": False,
        "chunkTimeout": False,
    }
    assert set(provider["models"]) == {"architect"}
    assert oc["model"] == "agentgateway/architect"
    assert oc["small_model"] == "agentgateway/architect"
    assert oc["agent"] == {
        "title": {"disable": True},
        "summary": {"disable": True},
        "compaction": {"disable": True},
    }
    assert oc["compaction"] == {"auto": False}
    assert oc["plugin"] == [[
        "/opt/keycloak-mcp-helper/dist/plugin/opencode-agentgateway-auth.js",
        {"configPath": "/run/paperclip/config/bridge.json"},
    ]]
    assert oc["mcp"]["agentgateway"]["environment"]["KEYCLOAK_MCP_CONFIG"] == "/run/paperclip/config/bridge.json"
    oc_worker = json.loads(render("opencode.json.j2", item=worker, **ctx))
    assert oc_worker["model"] == "agentgateway/default"
    assert oc_worker["small_model"] == "agentgateway/default"
    assert set(oc_worker["provider"]["agentgateway"]["models"]) == {"default"}

    bridge_cto = json.loads(render(
        "bridge.json.j2", item={**cto, "kid": "k", "identity": cto["identity"]}, **ctx
    ))
    assert bridge_cto["llm"] == {
        "scope": "llm.infer",
        "gatewayOrigin": "https://gateway.example",
        "allowedPaths": ["/v1/models", "/v1/chat/completions"],
        "aliases": {
            "architect": {"requiredRoles": ["architect"], "forbiddenRoles": []},
        },
    }
    bridge_worker = json.loads(render(
        "bridge.json.j2", item={**worker, "kid": "k", "identity": worker["identity"]}, **ctx
    ))
    assert bridge_worker["llm"]["aliases"] == {
        "default": {"requiredRoles": [], "forbiddenRoles": ["architect"]},
    }

    initial = json.loads(render("initial-agents.json.j2", **ctx))
    by_id = {entry["agent_id"]: entry for entry in initial}
    assert by_id["cto1"]["opencode_model"] == "agentgateway/architect"
    assert by_id["worker1"]["opencode_model"] == "agentgateway/default"


def test_new_agent_defaults_feature_off_and_on():
    for module in (ENSURE, PROVISION):
        assert module.resolve_new_agent_model({"agent_id": "a"}) is None
        assert module.resolve_new_agent_model({"agent_id": "a", "opencode_model": "agentgateway/architect"}) == "agentgateway/architect"
        try:
            module.resolve_new_agent_model({"agent_id": "a", "opencode_model": None})
        except SystemExit:
            pass
        else:
            raise AssertionError("null managed model must fail closed")
        assert module.build_new_agent_body("Alpha")["adapterConfig"] == {"model": "openai/gpt-5.2-codex"}
        assert module.build_new_agent_body("Architect", adapter_config={"model": "agentgateway/architect"})["adapterConfig"] == {
            "model": "agentgateway/architect"
        }


def test_migration_map_validates_plans_applies_and_backs_up_prior_models():
    entries = MIGRATE.load_map(str(ROOT / "roles/podman_environment/files/model-migration-map.example.json"))
    assert [entry["to"] for entry in entries] == ["agentgateway/architect", "agentgateway/default"]
    assert entries[0]["agent_id"] == UUID_A and entries[1]["agent_id"] == UUID_B

    agents = {
        UUID_A: {"id": UUID_A, "name": "CTO One", "adapterConfig": {"model": "openai/gpt-5.2-codex", "temperature": 0.1}},
        UUID_B: {"id": UUID_B, "name": "Worker One", "adapterConfig": {"model": "openai/gpt-5.2-codex"}},
        "22222222-2222-4222-8222-222222222222": {"id": "22222222-2222-4222-8222-222222222222", "name": "Untouched", "adapterConfig": {"model": "openai/gpt-5.2-codex"}},
    }
    planned = MIGRATE.plan_entries(entries, agents)
    assert all(item["action"] == "change" for item in planned)

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        map_path = tmp / "map.json"
        map_path.write_text(json.dumps({"schema": MIGRATE.MAP_SCHEMA, "entries": entries}), encoding="utf-8")
        token_file = tmp / "token.json"
        token_file.write_text(json.dumps({"token": "test-token"}), encoding="utf-8")
        backup_path = tmp / "backup.json"
        calls = {"patch": [], "get": []}

        def fake_http(method, url, token=None, body=None, expect=(200, 201)):
            assert token == "test-token"
            assert "test-token" not in url
            if method == "GET" and url.endswith("/api/companies"):
                return 200, {"companies": [{"id": "company-uuid"}]}
            if method == "GET" and url.endswith("/api/companies/company-uuid/agents"):
                calls["get"].append(url)
                return 200, {"agents": list(agents.values())}
            if method == "PATCH":
                calls["patch"].append((url, body))
                uuid = url.rsplit("/", 1)[-1]
                agents[uuid] = {**agents[uuid], **body}
                return 200, agents[uuid]
            raise AssertionError((method, url, body))

        original_http = MIGRATE.http
        original_argv = sys.argv
        MIGRATE.http = fake_http
        try:
            out = io.StringIO()
            sys.argv = [
                "migrate_agent_models.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--map", str(map_path),
                "--backup-out", str(backup_path),
            ]
            with contextlib.redirect_stdout(out):
                MIGRATE.main()
            assert calls["patch"] == []
            assert "model_migration=plan entries=2 would_change=2 changed=0" in out.getvalue()

            out = io.StringIO()
            sys.argv = [
                "migrate_agent_models.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--map", str(map_path),
                "--backup-out", str(backup_path),
                "--apply",
            ]
            with contextlib.redirect_stdout(out):
                MIGRATE.main()
            assert "model_migration=applied entries=2 changed=1 patched=2" in out.getvalue()
            assert len(calls["patch"]) == 2
            assert all("22222222-2222-4222-8222-222222222222" not in url for url, _ in calls["patch"])
            assert agents[UUID_A]["adapterConfig"] == {"model": "agentgateway/architect", "temperature": 0.1}
            assert agents[UUID_B]["adapterConfig"] == {"model": "agentgateway/default"}
            backup = json.loads(backup_path.read_text(encoding="utf-8"))
            assert backup["schema"] == MIGRATE.BACKUP_SCHEMA
            assert backup["agents"][UUID_A]["model"] == "openai/gpt-5.2-codex"
            assert backup["agents"][UUID_A]["adapterConfig"] == {"model": "openai/gpt-5.2-codex", "temperature": 0.1}
            assert stat.S_IMODE(backup_path.stat().st_mode) == 0o600

            # Idempotent second apply records no PATCHes or changes and must
            # preserve the original pre-migration backup.
            calls["patch"].clear()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                MIGRATE.main()
            assert "patched=0" in out.getvalue() and calls["patch"] == []
            backup_after_apply = backup_path.read_text(encoding="utf-8")
            assert json.loads(backup_after_apply)["agents"][UUID_A]["model"] == "openai/gpt-5.2-codex"

            # Repeated plan mode with --backup-out also preserves the original backup.
            out = io.StringIO()
            sys.argv = [
                "migrate_agent_models.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--map", str(map_path),
                "--backup-out", str(backup_path),
            ]
            with contextlib.redirect_stdout(out):
                MIGRATE.main()
            assert backup_path.read_text(encoding="utf-8") == backup_after_apply

            # Rollback restores exactly the recorded prior adapterConfig.
            out = io.StringIO()
            sys.argv = [
                "migrate_agent_models.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--rollback",
                "--backup-in", str(backup_path),
            ]
            with contextlib.redirect_stdout(out):
                MIGRATE.main()
            assert "model_migration=rollback restored=2" in out.getvalue()
            assert agents[UUID_A]["adapterConfig"] == {"model": "openai/gpt-5.2-codex", "temperature": 0.1}
            assert agents[UUID_B]["adapterConfig"] == {"model": "openai/gpt-5.2-codex"}
        finally:
            MIGRATE.http = original_http
            sys.argv = original_argv


def test_migration_refuses_mismatched_current_or_unknown_agent():
    entries = [{"agent_id": UUID_A, "agent_slug": "cto1", "from": "openai/gpt-5.2-codex", "to": "agentgateway/architect"}]
    with tempfile.TemporaryDirectory() as td:
        bad = Path(td) / "bad.json"
        cases = [
            {"schema": MIGRATE.MAP_SCHEMA, "entries": [{**entries[0], "to": "agentgateway/*"}]},
            {"schema": MIGRATE.MAP_SCHEMA, "entries": [{**entries[0], "to": "other/model"}]},
            {"schema": MIGRATE.MAP_SCHEMA, "entries": [{**entries[0], "to": "agentgateway/"}]},
            {"schema": MIGRATE.MAP_SCHEMA, "entries": [{**entries[0], "extra": "x"}]},
            {"schema": MIGRATE.MAP_SCHEMA, "entries": []},
            {"schema": MIGRATE.MAP_SCHEMA, "entries": [{**entries[0], "agent_id": "not-uuid"}]},
        ]
        for index, doc in enumerate(cases):
            bad.write_text(json.dumps(doc), encoding="utf-8")
            try:
                MIGRATE.load_map(str(bad))
            except SystemExit:
                pass
            else:
                raise AssertionError(f"invalid migration map case {index} accepted")
    agents = {UUID_A: {"id": UUID_A, "adapterConfig": {"model": "other/model"}}}
    try:
        MIGRATE.plan_entries(entries, agents)
    except SystemExit as exc:
        assert "does not match map from" in str(exc)
    else:
        raise AssertionError("mismatched current model must fail closed")
    try:
        MIGRATE.plan_entries(entries, {})
    except SystemExit as exc:
        assert "is not present" in str(exc)
    else:
        raise AssertionError("missing agent must fail closed")


def main():
    tests = [
        (name, fn)
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    assert tests, "no model enrollment tests discovered"
    failed = []
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001 - test runner reports all failures
            failed.append(name)
            print(f"FAIL model_enrollment_test.{name}: {type(exc).__name__}: {exc}")
        else:
            print(f"PASS model_enrollment_test.{name}")
    if failed:
        raise SystemExit(f"model_enrollment_test: {len(failed)} failed: {', '.join(failed)}")
    print(f"model_enrollment_test=pass tests={len(tests)}")


if __name__ == "__main__":
    main()
