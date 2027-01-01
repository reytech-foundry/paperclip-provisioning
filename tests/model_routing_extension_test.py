#!/usr/bin/env python3
"""Fake-only end-to-end check of docs/model-routing-extension-guide.md.

Uses a clean disposable fixture adding an exact `reviewer` alias/role (no real
provider, credential or host) and proves that the documented extension renders
through provisioning/gateway/OpenCode templates while unregistered roles,
aliases and paths remain denied.
"""
import importlib.util
import json
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


REALMS = load_module("extension_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
MIGRATE = load_module("extension_migrate_models", "roles/podman_environment/files/migrate_agent_models.py")
ENSURE = load_module("extension_ensure_agents", "roles/podman_environment/files/ensure_paperclip_agents.py")
PROVISION = load_module("extension_provision", "roles/podman_environment/files/provision_paperclip.py")
DISABLED = load_module("extension_disabled_features", "tests/disabled_features_test.py")
ENV = DISABLED.env


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def reviewer_inventory():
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
                    {"name": "executor", "description": "Base execution role"},
                    {"name": "architect", "description": "Architect model role"},
                    {"name": "reviewer", "description": "Reviewer model role"},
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
                        "agent_id": "reviewer1",
                        "agent_name": "Reviewer One",
                        "target": "echo",
                        "roles": ["executor", "reviewer", "echo_reader"],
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
            "enabled": True,
            "model_grants": [
                {
                    "realm": "paperclip",
                    "alias": "architect",
                    "specialized_role": "architect",
                    "clients": ["pc-agent-cto1"],
                },
                {
                    "realm": "paperclip",
                    "alias": "reviewer",
                    "specialized_role": "reviewer",
                    "clients": ["pc-agent-reviewer1"],
                },
            ],
        },
    }


def render(role, template_name, **overrides):
    text, _ = DISABLED.render(role, template_name, overrides)
    return text


def test_reviewer_extension_renders_exact_alias_role_and_paths():
    model = REALMS.normalize_inventory(reviewer_inventory())
    llm = model["llm"]
    assert llm["enabled"] is True
    assert {a: b for a, b in enumerate(llm["specialized_roles"]["paperclip"])} == {0: "architect", 1: "reviewer"}
    aliases = {grant["alias"] for grant in llm["model_grants"]}
    assert aliases == {"architect", "reviewer"}
    by_id = {a["agent_id"]: a for a in llm["agents"]}
    assert by_id["reviewer1"]["selected_alias"] == "reviewer"
    assert by_id["worker1"]["selected_alias"] == "default"
    assert by_id["cto1"]["selected_alias"] == "architect"

    ctx = {
        "keycloak_realms_model": model,
        "agentgateway_domain": "gateway.example",
        "agentgateway_issuer": "https://keycloak.example/realms/paperclip",
        "letsencrypt_environment": "production",
    }
    reviewer = next(a for a in model["agents"] if a["agent_id"] == "reviewer1")
    worker = next(a for a in model["agents"] if a["agent_id"] == "worker1")
    cto = next(a for a in model["agents"] if a["agent_id"] == "cto1")

    oc = json.loads(render("podman_environment", "opencode.json.j2", **ctx, item=reviewer))
    assert set(oc["provider"]["agentgateway"]["models"]) == {"reviewer"}
    assert oc["model"] == "agentgateway/reviewer"
    assert oc["small_model"] == "agentgateway/reviewer"
    assert oc["provider"]["agentgateway"]["options"]["timeout"] is False
    assert oc["agent"]["title"]["disable"] is True
    assert oc["agent"]["summary"]["disable"] is True
    assert oc["agent"]["compaction"]["disable"] is True
    assert oc["compaction"]["auto"] is False

    bridge_reviewer = json.loads(render(
        "podman_environment",
        "bridge.json.j2",
        **ctx,
        item={**reviewer, "kid": "k", "identity": reviewer["identity"]},
    ))
    assert bridge_reviewer["llm"]["allowedPaths"] == ["/v1/models", "/v1/chat/completions"]
    assert "/v1/embeddings" not in bridge_reviewer["llm"]["allowedPaths"]
    assert bridge_reviewer["llm"]["aliases"] == {
        "reviewer": {"requiredRoles": ["reviewer"], "forbiddenRoles": ["architect"]},
    }

    bridge_worker = json.loads(render(
        "podman_environment",
        "bridge.json.j2",
        **ctx,
        item={**worker, "kid": "k", "identity": worker["identity"]},
    ))
    assert bridge_worker["llm"]["aliases"] == {
        "default": {"requiredRoles": [], "forbiddenRoles": ["architect", "reviewer"]},
    }

    bridge_cto = json.loads(render(
        "podman_environment",
        "bridge.json.j2",
        **ctx,
        item={**cto, "kid": "k", "identity": cto["identity"]},
    ))
    assert bridge_cto["llm"]["aliases"] == {
        "architect": {"requiredRoles": ["architect"], "forbiddenRoles": ["reviewer"]},
    }

    initial = json.loads(render("podman_environment", "initial-agents.json.j2", **ctx))
    selected = {entry["agent_id"]: entry["opencode_model"] for entry in initial}
    assert selected == {
        "cto1": "agentgateway/architect",
        "reviewer1": "agentgateway/reviewer",
        "worker1": "agentgateway/default",
    }

    # Gateway registry extension: exact alias/role/client accepted and rendered.
    models = load_yaml(ROOT / "roles/agentgateway/defaults/main.yml")["agentgateway_llm_models"]
    models = {**models, "reviewer": {
        "provider": "custom",
        "formats": ["completions"],
        "upstream_model": "fixture-reviewer-model",
        "base_url": "https://reviewer.example.invalid/v1",
        "api_key_env": "REVIEWER_API_KEY",
    }}
    vault_fixture = {
        "opencode_moonshot_token": "fixture-a",
        "opencode_deepseek_token": "fixture-b",
        "reviewer_api_key": "fixture-c",
    }
    gateway_text = render(
        "agentgateway",
        "config.yaml.j2",
        keycloak_realms_model=model,
        agentgateway_llm_models=models,
    )
    gateway = yaml.safe_load(gateway_text)
    rendered_models = {m["name"]: m for m in gateway["llm"]["models"]}
    assert set(rendered_models) == {"architect", "default", "reviewer"}
    reviewer_rule = rendered_models["reviewer"]["authorization"]["rules"][0]["require"]
    assert '"reviewer" in jwt.realm_access.roles' in reviewer_rule
    assert 'jwt.azp == "pc-agent-reviewer1"' in reviewer_rule
    default_rule = rendered_models["default"]["authorization"]["rules"][0]["require"]
    assert '!("reviewer" in jwt.realm_access.roles)' in default_rule
    assert "/v1/embeddings" not in gateway_text

    env_text = render(
        "agentgateway",
        "agentgateway.env.j2",
        agentgateway_llm_enabled=True,
        agentgateway_llm_models=models,
        **vault_fixture,
    )
    assert "REVIEWER_API_KEY=fixture-c" in env_text
    assert "MOONSHOT_API_KEY=fixture-a" in env_text
    assert "DEEPSEEK_API_KEY=fixture-b" in env_text

    # New-agent resolution and migration accept the documented exact alias.
    for module in (ENSURE, PROVISION):
        assert module.resolve_new_agent_model({"agent_id": "reviewer1", "opencode_model": "agentgateway/reviewer"}) == "agentgateway/reviewer"
    entries = MIGRATE.load_map(str(ROOT / "roles/podman_environment/files/model-migration-map.example.json"))
    assert entries
    import tempfile
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "map.json"
        path.write_text(json.dumps({
            "schema": MIGRATE.MAP_SCHEMA,
            "entries": [{
                "agent_id": "00000000-0000-4000-8000-000000000000",
                "agent_slug": "reviewer1",
                "from": "openai/gpt-5.2-codex",
                "to": "agentgateway/reviewer",
            }],
        }), encoding="utf-8")
        loaded = MIGRATE.load_map(str(path))
        assert loaded[0]["to"] == "agentgateway/reviewer"


def test_unregistered_role_alias_and_path_remain_denied():
    # Granting an alias to a client that does not hold the specialized role fails closed.
    doc = reviewer_inventory()
    doc["llm"]["model_grants"][1] = {
        "realm": "paperclip",
        "alias": "reviewer",
        "specialized_role": "reviewer",
        "clients": ["pc-agent-worker1"],
    }
    try:
        REALMS.normalize_inventory(doc)
    except ValueError as exc:
        assert "does not hold specialized role 'reviewer'" in str(exc)
    else:
        raise AssertionError("grant_without_role accepted")

    # Unknown specialized role is rejected.
    doc = reviewer_inventory()
    doc["llm"]["model_grants"].append({
        "realm": "paperclip",
        "alias": "unknown",
        "specialized_role": "not_a_role",
        "clients": ["pc-agent-worker1"],
    })
    try:
        REALMS.normalize_inventory(doc)
    except ValueError as exc:
        assert "unknown role 'not_a_role'" in str(exc)
    else:
        raise AssertionError("unregistered role accepted")

    # Tampered selected alias does not render a managed model selection.
    model = REALMS.normalize_inventory(reviewer_inventory())
    for agent in model["llm"]["agents"]:
        if agent["agent_id"] == "worker1":
            agent["selected_alias"] = "unregistered"
    ctx = {
        "keycloak_realms_model": model,
        "agentgateway_domain": "gateway.example",
        "agentgateway_issuer": "https://keycloak.example/realms/paperclip",
        "letsencrypt_environment": "production",
    }
    worker = next(a for a in model["agents"] if a["agent_id"] == "worker1")
    oc = json.loads(render("podman_environment", "opencode.json.j2", **ctx, item=worker))
    assert "model" not in oc and "small_model" not in oc
    initial = json.loads(render("podman_environment", "initial-agents.json.j2", **ctx))
    by_id = {entry["agent_id"]: entry for entry in initial}
    assert by_id["worker1"]["opencode_model"] is None

    # Adapter/script validators reject wildcard and non-managed model formats.
    for module in (ENSURE, PROVISION):
        for bad in ("agentgateway/*", "agentgateway/", "reviewer/model", "openai/gpt-5.2-codex", None):
            try:
                module.resolve_new_agent_model({"agent_id": "x", "opencode_model": bad})
            except SystemExit:
                pass
            else:
                raise AssertionError(f"bad managed model accepted by {module.__name__}: {bad!r}")

    # The gateway/helper rendered path allowlist is exact and rejects unlisted paths.
    bridge_text = render(
        "podman_environment",
        "bridge.json.j2",
        keycloak_realms_model=REALMS.normalize_inventory(reviewer_inventory()),
        agentgateway_domain="gateway.example",
        agentgateway_issuer="https://keycloak.example/realms/paperclip",
        item={
            **next(a for a in REALMS.normalize_inventory(reviewer_inventory())["agents"] if a["agent_id"] == "reviewer1"),
            "kid": "k",
            "identity": next(a for a in REALMS.normalize_inventory(reviewer_inventory())["agents"] if a["agent_id"] == "reviewer1")["identity"],
        },
    )
    bridge = json.loads(bridge_text)
    assert bridge["llm"]["allowedPaths"] == ["/v1/models", "/v1/chat/completions"]
    assert "/v1/embeddings" not in bridge_text

    # Role assertion is generalized (no hardcoded MOONSHOT/DEEPSEEK allowlist).
    tasks = yaml.safe_load((ROOT / "roles/agentgateway/tasks/main.yml").read_text(encoding="utf-8"))
    by_name = {t.get("name"): t for t in tasks if isinstance(t, dict)}
    assertion = by_name["Require gateway-only provider credentials and exact aliases when model access is enabled"]
    text = yaml.safe_dump(assertion)
    assert "MOONSHOT_API_KEY" not in text and "DEEPSEEK_API_KEY" not in text
    assert "managed_aliases" in text
    assert "default_grant.alias" not in text
    assert "agentgateway_llm_provider_secrets_map" not in text
    validation_tasks = yaml.safe_load(
        (ROOT / "roles/agentgateway/tasks/validate.yml").read_text(encoding="utf-8")
    )
    validation_by_name = {t.get("name"): t for t in validation_tasks if isinstance(t, dict)}
    resolved_assertion = validation_by_name[
        "Require resolved gateway secrets for every declared model and MCP target"
    ]
    assert "agentgateway_effective_env_secrets_map" in yaml.safe_dump(resolved_assertion)


def main():
    tests = [
        ("test_reviewer_extension_renders_exact_alias_role_and_paths", test_reviewer_extension_renders_exact_alias_role_and_paths),
        ("test_unregistered_role_alias_and_path_remain_denied", test_unregistered_role_alias_and_path_remain_denied),
    ]
    for name, fn in tests:
        fn()
        print(f"PASS model_routing_extension_test.{name}")
    print("model_routing_extension_test=pass")


if __name__ == "__main__":
    main()
