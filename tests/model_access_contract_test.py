#!/usr/bin/env python3
"""Host-free model-access identity contract tests (REYA-443)."""
import base64
import copy
import importlib.util
import json
import os
import subprocess
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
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


REALMS = load_module("model_access_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
VERIFY = load_module("model_access_verify_profile_a", "scripts/verify_profile_a.py")
CLAIMS = load_module(
    "model_access_service_account_claims",
    "roles/podman_environment/files/configure_service_account_claims.py",
)
RECONCILE_SCOPE = load_module(
    "model_access_reconcile_llm_scope",
    "roles/podman_environment/files/reconcile_llm_scope.py",
)
FIXTURE = ROOT / "tests/fixtures/model_access/llm-token-profiles.json"
DISABLED = load_module("model_access_disabled_features", "tests/disabled_features_test.py")


def shared():
    return {
        "client_id_prefix": "pc-agent-",
        "claim_namespace": "paperclip",
        "gateway_audience": "agentgateway",
    }


def model_document(llm=None, with_llm_key=True):
    doc = {
        "agent_identity": shared(),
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
                "roles": [
                    {"name": "executor", "description": "Base execution role"},
                    {"name": "architect", "description": "CTO-only architect model role"},
                    {"name": "reviewer", "description": "Additional specialized model role"},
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
                        "agent_id": "lead1",
                        "agent_name": "Lead One",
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
                    {"name": "architect", "description": "Same role name, not registered in this realm"},
                    {
                        "name": "echo_reader",
                        "description": "Read-only echo access",
                        "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "builder1",
                        "agent_name": "Builder One",
                        "target": "echo",
                        "roles": ["executor", "architect", "echo_reader"],
                    }
                ],
            },
        ],
    }
    if with_llm_key:
        doc["llm"] = llm if llm is not None else disabled_llm()
    return doc


def disabled_llm():
    return {"enabled": False, "model_grants": []}


def enabled_llm():
    return {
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
                "clients": ["pc-agent-lead1"],
            },
        ],
    }


def expect_llm_fail(doc, fragment):
    try:
        REALMS.normalize_inventory(doc)
    except ValueError as exc:
        assert fragment in str(exc), (fragment, str(exc))
        return
    raise AssertionError("invalid model access input unexpectedly accepted: " + fragment)


def test_feature_off_is_inert_and_validated():
    absent = REALMS.normalize_inventory(model_document(with_llm_key=False))
    disabled = REALMS.normalize_inventory(model_document())
    configured_disabled = REALMS.normalize_inventory(model_document(enabled_llm() | {"enabled": False}))
    for model in (absent, disabled, configured_disabled):
        llm = model["llm"]
        assert llm["enabled"] is False
        assert llm["scope"] == "llm.infer"
        assert llm["model_grants"] == []
        assert llm["specialized_roles"] == {"paperclip": [], "research": []}
        assert llm["managed_aliases"] == []
        assert all(entry["enrolled"] is False for entry in llm["agents"])
        assert all(entry["llm_scope"] is None for entry in llm["agents"])
        assert all(entry["authorized_aliases"] == [] for entry in llm["agents"])
        assert all(entry["selected_alias"] is None for entry in llm["agents"])
        assert all(entry["aliases"] == {} for entry in llm["agents"])
    assert [entry["agent_id"] for entry in disabled["llm"]["agents"]] == [
        "cto1", "lead1", "worker1", "builder1",
    ]
    # Existing identity, tool-role and execution-role behavior is unchanged.
    cto = next(a for a in absent["agents"] if a["agent_id"] == "cto1")
    assert cto["roles"] == ["executor", "architect", "echo_reader"]
    assert cto["tool_rules"] == [{"target": "echo", "tool": "echo", "permission": "echo.read"}]
    assert cto["identity"]["executor_role"] == "executor"
    # Even feature-off input is validated rather than silently accepted.
    bad = model_document({"enabled": False, "model_grants": [{"realm": "paperclip", "alias": "default", "specialized_role": "architect", "clients": ["pc-agent-cto1"]}]})
    expect_llm_fail(bad, "reserved")


def test_feature_on_grants_default_exclusion_and_aliases():
    model = REALMS.normalize_inventory(model_document(enabled_llm()))
    llm = model["llm"]
    assert llm["enabled"] is True
    assert llm["scope"] == "llm.infer"
    assert llm["model_grants"] == [
        {
            "realm": "paperclip",
            "alias": "architect",
            "specialized_role": "architect",
            "default_access": "revoke",
            "clients": [{"agent_id": "cto1", "client_id": "pc-agent-cto1"}],
        },
        {
            "realm": "paperclip",
            "alias": "reviewer",
            "specialized_role": "reviewer",
            "default_access": "revoke",
            "clients": [{"agent_id": "lead1", "client_id": "pc-agent-lead1"}],
        },
    ]
    assert llm["specialized_roles"] == {"paperclip": ["architect", "reviewer"], "research": []}
    assert llm["managed_aliases"] == ["architect", "default", "reviewer"]
    # A colliding role name in a realm where it is not registered as a
    # specialized model role neither grants a model nor excludes default.
    agents = {entry["agent_id"]: entry for entry in llm["agents"]}
    assert agents["cto1"]["authorized_aliases"] == ["architect"]
    assert agents["cto1"]["selected_alias"] == "architect"
    assert agents["cto1"]["aliases"] == {
        "architect": {"required_roles": ["architect"], "forbidden_roles": ["reviewer"]},
    }
    assert agents["lead1"]["authorized_aliases"] == ["reviewer"]
    assert agents["lead1"]["selected_alias"] == "reviewer"
    assert agents["lead1"]["aliases"] == {
        "reviewer": {"required_roles": ["reviewer"], "forbidden_roles": ["architect"]},
    }
    assert agents["worker1"]["authorized_aliases"] == ["default"]
    assert agents["worker1"]["selected_alias"] == "default"
    assert agents["worker1"]["aliases"] == {
        "default": {"required_roles": [], "forbidden_roles": ["architect", "reviewer"]},
    }
    assert agents["builder1"]["authorized_aliases"] == ["default"]
    assert agents["builder1"]["selected_alias"] == "default"
    assert agents["builder1"]["aliases"] == {
        "default": {"required_roles": [], "forbidden_roles": []},
    }
    assert all(entry["enrolled"] is True and entry["llm_scope"] == "llm.infer" for entry in agents.values())

    # A registered specialized role assigned to a client that is not in its
    # grant list is denied both the alias and default (role assignment alone
    # does not enroll the client).
    orphan = model_document(enabled_llm())
    orphan["keycloak_realms"][0]["agents"].append({
        "agent_id": "orphan1",
        "agent_name": "Orphan One",
        "target": "echo",
        "roles": ["executor", "architect", "echo_reader"],
    })
    orphan_model = REALMS.normalize_inventory(orphan)
    orphan_llm = {entry["agent_id"]: entry for entry in orphan_model["llm"]["agents"]}["orphan1"]
    assert orphan_llm["authorized_aliases"] == []
    assert orphan_llm["selected_alias"] is None
    assert orphan_llm["aliases"] == {}


def test_invalid_model_grant_matrix_fails_closed():
    base = model_document(enabled_llm())

    def mutate(fn):
        doc = copy.deepcopy(base)
        fn(doc)
        return doc

    def grant(doc):
        return doc["llm"]["model_grants"][0]

    cases = [
        (lambda d: d["llm"].__setitem__("enabled", "true"), "must be a boolean"),
        (lambda d: d["llm"].__setitem__("extra", True), "unknown field"),
        (lambda d: d["llm"].__setitem__("model_grants", {}), "must be a list"),
        (lambda d: grant(d).__setitem__("alias", "default"), "reserved"),
        (lambda d: grant(d).__setitem__("alias", "bad alias"), "must match"),
        (lambda d: grant(d).__setitem__("realm", "missing"), "unknown realm"),
        (lambda d: grant(d).__setitem__("specialized_role", "missing"), "unknown role"),
        (lambda d: grant(d).__setitem__("specialized_role", "executor"), "must differ from the realm execution role"),
        (lambda d: grant(d).__setitem__("clients", []), "must list explicit enrolled per-agent clients"),
        (lambda d: grant(d).__setitem__("clients", ["pc-agent-missing"]), "unknown client"),
        (lambda d: grant(d).__setitem__("clients", ["pc-agent-worker1"]), "does not hold specialized role"),
        (lambda d: grant(d).__setitem__("clients", ["pc-agent-cto1", "pc-agent-cto1"]), "duplicate client"),
        (lambda d: grant(d).__setitem__("extra", True), "unknown field"),
        (lambda d: d["llm"]["model_grants"][1].__setitem__("alias", "architect"), "duplicate model grant"),
        (lambda d: d["llm"]["model_grants"][1].__setitem__("default_access", "keep"), "must be 'retain' or 'revoke'"),
        (lambda d: d["llm"]["model_grants"][1].__setitem__("default_access", None), "must be 'retain' or 'revoke'"),
        (lambda d: d["keycloak_realms"][0]["roles"][1].__setitem__("tools", [{"target": "echo", "tool": "cloud", "permission": "echo.write"}]), "must not grant MCP tools"),
        (
            lambda d: (
                d["llm"]["model_grants"][1].__setitem__("specialized_role", "architect"),
                d["llm"]["model_grants"][1].__setitem__("clients", ["pc-agent-cto1"]),
            ),
            "ambiguous model selection",
        ),
        (
            lambda d: (
                d["llm"]["model_grants"][1].__setitem__("specialized_role", "architect"),
                d["llm"]["model_grants"][1].__setitem__("clients", ["pc-agent-cto1"]),
                d["llm"]["model_grants"][1].__setitem__("default_access", "retain"),
            ),
            "conflicting default_access",
        ),
    ]
    for mutate_fn, fragment in cases:
        expect_llm_fail(mutate(mutate_fn), fragment)

    # Null/absent llm is the disabled default.
    doc = copy.deepcopy(base)
    doc["llm"] = None
    assert REALMS.normalize_inventory(doc)["llm"]["enabled"] is False


def multi_alias_document(extra_alias=False):
    doc = {
        "agent_identity": shared(),
        "keycloak_realms": [
            {
                "name": "example-realm",
                "execution_role": "runner",
                "service_targets": [
                    {
                        "name": "example",
                        "serviceAudience": "svc-example",
                        "scope": "target:example",
                        "permissions": ["example.read"],
                    }
                ],
                "roles": [
                    {"name": "runner", "description": "Base execution role"},
                    {"name": "role-one", "description": "First specialist role"},
                    {"name": "role-two", "description": "Second specialist role"},
                    {"name": "role-shared", "description": "Shared specialist role"},
                    {
                        "name": "example_reader",
                        "description": "Example tool role",
                        "tools": [{"target": "example", "tool": "example", "permission": "example.read"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "dual1",
                        "agent_name": "Dual One",
                        "target": "example",
                        "roles": ["runner", "role-one", "example_reader"],
                    },
                    {
                        "agent_id": "single1",
                        "agent_name": "Single One",
                        "target": "example",
                        "roles": ["runner", "role-two", "example_reader"],
                    },
                    {
                        "agent_id": "multi1",
                        "agent_name": "Multi One",
                        "target": "example",
                        "roles": ["runner", "role-one", "role-shared", "example_reader"],
                    },
                    {
                        "agent_id": "plain1",
                        "agent_name": "Plain One",
                        "target": "example",
                        "roles": ["runner", "example_reader"],
                    },
                ],
            }
        ],
        "llm": {
            "enabled": True,
            "model_grants": [
                {
                    "realm": "example-realm",
                    "alias": "alpha-alias",
                    "specialized_role": "role-one",
                    "default_access": "retain",
                    "clients": ["pc-agent-dual1"],
                },
                {
                    "realm": "example-realm",
                    "alias": "beta-alias",
                    "specialized_role": "role-two",
                    "clients": ["pc-agent-single1"],
                },
                {
                    "realm": "example-realm",
                    "alias": "gamma-alias",
                    "specialized_role": "role-one",
                    "default_access": "retain",
                    "clients": ["pc-agent-multi1"],
                },
                {
                    "realm": "example-realm",
                    "alias": "delta-alias",
                    "specialized_role": "role-shared",
                    "default_access": "retain",
                    "clients": ["pc-agent-multi1"],
                },
            ],
        },
    }
    if extra_alias:
        doc["llm"]["model_grants"].append({
            "realm": "example-realm",
            "alias": "epsilon-alias",
            "specialized_role": "role-one",
            "default_access": "retain",
            "clients": ["pc-agent-dual1"],
        })
    return doc


def multi_alias_registry(extra_alias=False):
    aliases = ["alpha-alias", "beta-alias", "default", "delta-alias", "gamma-alias"]
    if extra_alias:
        aliases.append("epsilon-alias")
    return {
        alias: {
            "provider": "custom",
            "formats": ["completions"],
            "upstream_model": "fixture-model-" + alias,
            "base_url": "https://models.example.test/v1",
            "api_key_env": "EXAMPLE_API_KEY",
        }
        for alias in aliases
    }


def render_multi_alias_config(model, registry):
    text, _ = DISABLED.render(
        "agentgateway",
        "config.yaml.j2",
        {
            "keycloak_realms_model": model,
            "agentgateway_llm_models": registry,
            "keycloak_domain": "keycloak.example.test",
            "agentgateway_domain": "gateway.example.test",
        },
    )
    return yaml.safe_load(text)


def render_multi_alias_agent(model, agent):
    ctx = {
        "keycloak_realms_model": model,
        "keycloak_domain": "keycloak.example.test",
        "agentgateway_domain": "gateway.example.test",
        "agentgateway_issuer": "https://keycloak.example.test/realms/example-realm",
        "letsencrypt_environment": "production",
    }
    opencode_text, _ = DISABLED.render("podman_environment", "opencode.json.j2", {**ctx, "item": agent})
    bridge_text, _ = DISABLED.render(
        "podman_environment",
        "bridge.json.j2",
        {**ctx, "item": {**agent, "kid": "fixture-kid", "identity": agent["identity"]}},
    )
    return json.loads(opencode_text), json.loads(bridge_text)


def test_multi_alias_contract_acceptance():
    model = REALMS.normalize_inventory(multi_alias_document())
    llm = model["llm"]
    assert llm["managed_aliases"] == ["alpha-alias", "beta-alias", "default", "delta-alias", "gamma-alias"]
    assert [grant["default_access"] for grant in llm["model_grants"]] == ["retain", "revoke", "retain", "retain"]
    agents = {entry["agent_id"]: entry for entry in llm["agents"]}
    assert agents["dual1"]["authorized_aliases"] == ["alpha-alias", "default"]
    assert agents["dual1"]["selected_alias"] == "default"
    assert agents["dual1"]["aliases"] == {
        "alpha-alias": {"required_roles": ["role-one"], "forbidden_roles": ["role-shared", "role-two"]},
        "default": {"required_roles": [], "forbidden_roles": ["role-shared", "role-two"]},
    }
    assert agents["single1"]["authorized_aliases"] == ["beta-alias"]
    assert agents["single1"]["selected_alias"] == "beta-alias"
    assert agents["single1"]["aliases"] == {
        "beta-alias": {"required_roles": ["role-two"], "forbidden_roles": ["role-one", "role-shared"]},
    }
    assert agents["multi1"]["authorized_aliases"] == ["default", "delta-alias", "gamma-alias"]
    assert agents["multi1"]["selected_alias"] == "default"
    assert agents["multi1"]["aliases"]["gamma-alias"] == {
        "required_roles": ["role-one"],
        "forbidden_roles": ["role-two"],
    }
    assert agents["multi1"]["aliases"]["delta-alias"] == {
        "required_roles": ["role-shared"],
        "forbidden_roles": ["role-two"],
    }
    assert agents["plain1"]["authorized_aliases"] == ["default"]
    assert agents["plain1"]["aliases"] == {
        "default": {"required_roles": [], "forbidden_roles": ["role-one", "role-shared", "role-two"]},
    }

    gateway = render_multi_alias_config(model, multi_alias_registry())
    models = {entry["name"]: entry for entry in gateway["llm"]["models"]}
    assert set(models) == set(llm["managed_aliases"])
    alpha_rule = models["alpha-alias"]["authorization"]["rules"][0]["require"]
    assert 'jwt.azp == "pc-agent-dual1"' in alpha_rule
    assert '"role-one" in jwt.realm_access.roles' in alpha_rule
    assert '!("role-two" in jwt.realm_access.roles)' in alpha_rule
    assert "pc-agent-single1" not in alpha_rule
    assert "pc-agent-plain1" not in alpha_rule
    beta_rule = models["beta-alias"]["authorization"]["rules"][0]["require"]
    assert 'jwt.azp == "pc-agent-single1"' in beta_rule
    assert "pc-agent-dual1" not in beta_rule
    assert "pc-agent-multi1" not in beta_rule
    default_rule = models["default"]["authorization"]["rules"][0]["require"]
    for retained in ("pc-agent-dual1", "pc-agent-multi1", "pc-agent-plain1"):
        assert retained in default_rule
    assert "pc-agent-single1" not in default_rule

    by_id = {agent["agent_id"]: agent for agent in model["agents"]}
    opencodes = {}
    bridges = {}
    for agent_id, agent in by_id.items():
        opencodes[agent_id], bridges[agent_id] = render_multi_alias_agent(model, agent)
    assert set(opencodes["dual1"]["provider"]["agentgateway"]["models"]) == {"alpha-alias", "default"}
    assert opencodes["dual1"]["model"] == "agentgateway/default"
    assert set(opencodes["single1"]["provider"]["agentgateway"]["models"]) == {"beta-alias"}
    assert opencodes["single1"]["model"] == "agentgateway/beta-alias"
    assert set(opencodes["multi1"]["provider"]["agentgateway"]["models"]) == {
        "default", "delta-alias", "gamma-alias",
    }
    assert opencodes["multi1"]["model"] == "agentgateway/default"
    assert bridges["dual1"]["llm"]["aliases"] == {
        "alpha-alias": {"requiredRoles": ["role-one"], "forbiddenRoles": ["role-shared", "role-two"]},
        "default": {"requiredRoles": [], "forbiddenRoles": ["role-shared", "role-two"]},
    }
    assert set(bridges["single1"]["llm"]["aliases"]) == {"beta-alias"}
    assert "requiredRoles" not in bridges["single1"]["llm"]
    assert "forbiddenRoles" not in bridges["single1"]["llm"]
    initial_text, _ = DISABLED.render("podman_environment", "initial-agents.json.j2", {"keycloak_realms_model": model})
    initial = {entry["agent_id"]: entry for entry in json.loads(initial_text)}
    assert initial["dual1"]["opencode_model"] == "agentgateway/default"
    assert initial["single1"]["opencode_model"] == "agentgateway/beta-alias"
    assert initial["multi1"]["opencode_model"] == "agentgateway/default"
    assert initial["plain1"]["opencode_model"] == "agentgateway/default"

    # Adding an alias in inventory alone (model registry + grant) renders all
    # staged configs without any code/template change.
    extra = REALMS.normalize_inventory(multi_alias_document(extra_alias=True))
    assert "epsilon-alias" in extra["llm"]["managed_aliases"]
    extra_gateway = render_multi_alias_config(extra, multi_alias_registry(extra_alias=True))
    extra_models = {entry["name"]: entry for entry in extra_gateway["llm"]["models"]}
    extra_rule = extra_models["epsilon-alias"]["authorization"]["rules"][0]["require"]
    assert 'jwt.azp == "pc-agent-dual1"' in extra_rule
    assert '"role-one" in jwt.realm_access.roles' in extra_rule
    assert "pc-agent-single1" not in extra_rule
    extra_by_id = {agent["agent_id"]: agent for agent in extra["agents"]}
    extra_oc, extra_bridge = render_multi_alias_agent(extra, extra_by_id["dual1"])
    assert set(extra_oc["provider"]["agentgateway"]["models"]) == {
        "alpha-alias", "default", "epsilon-alias",
    }
    assert set(extra_bridge["llm"]["aliases"]) == {"alpha-alias", "default", "epsilon-alias"}
    single_oc, single_bridge = render_multi_alias_agent(extra, extra_by_id["single1"])
    assert set(single_oc["provider"]["agentgateway"]["models"]) == {"beta-alias"}
    assert set(single_bridge["llm"]["aliases"]) == {"beta-alias"}
    extra_initial_text, _ = DISABLED.render("podman_environment", "initial-agents.json.j2", {"keycloak_realms_model": extra})
    extra_initial = {entry["agent_id"]: entry for entry in json.loads(extra_initial_text)}
    assert extra_initial["dual1"]["opencode_model"] == "agentgateway/default"

    # Fail closed: grant without role, ambiguous selection without default,
    # and unregistered alias assertion wiring.
    grant_without_role = multi_alias_document()
    grant_without_role["llm"]["model_grants"][1]["specialized_role"] = "role-one"
    try:
        REALMS.normalize_inventory(grant_without_role)
    except ValueError as exc:
        assert "does not hold specialized role 'role-one'" in str(exc)
    else:
        raise AssertionError("grant without role accepted")

    ambiguous = multi_alias_document()
    ambiguous["keycloak_realms"][0]["agents"][1]["roles"].append("role-shared")
    ambiguous["llm"]["model_grants"].append({
        "realm": "example-realm",
        "alias": "zeta-alias",
        "specialized_role": "role-shared",
        "clients": ["pc-agent-single1"],
    })
    try:
        REALMS.normalize_inventory(ambiguous)
    except ValueError as exc:
        assert "ambiguous model selection" in str(exc)
    else:
        raise AssertionError("ambiguous multi-alias selection accepted")

    tasks = yaml.safe_load((ROOT / "roles/agentgateway/tasks/main.yml").read_text(encoding="utf-8"))
    by_name = {t.get("name"): t for t in tasks if isinstance(t, dict)}
    assertion = by_name["Require gateway-only provider credentials and exact aliases when model access is enabled"]
    assert "managed_aliases" in yaml.safe_dump(assertion)
    assert "default_grant" not in yaml.safe_dump(assertion)



def test_keycloak_task_wiring_for_scope_and_mapper_placement():
    tasks = yaml.safe_load((ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8"))
    by_name = {t.get("name"): t for t in tasks if isinstance(t, dict)}

    target_scope = by_name["Create or reconcile the fixed target client scope for each declared agent"]
    target_module = target_scope["middleware_automation.keycloak.keycloak_client_scope"]
    assert target_module["protocol_mappers_behavior"] == "exact"
    assert target_module["attributes"]["include.in.token.scope"] == "true"
    mappers = {m["name"]: m for m in target_module["protocol_mappers"]}
    assert set(mappers) == {"profile-a-service-audience", "profile-a-namespace"}
    assert mappers["profile-a-service-audience"]["protocolMapper"] == "oidc-audience-mapper"
    assert mappers["profile-a-service-audience"]["config"]["included.custom.audience"] == "{{ item.target_def.serviceAudience }}"
    namespace = mappers["profile-a-namespace"]
    assert namespace["protocolMapper"] == "oidc-usermodel-attribute-mapper"
    assert namespace["config"]["user.attribute"] == "paperclip_mcp_namespace"
    assert namespace["config"]["claim.name"] == "{{ keycloak_realms_model.shared.claim_namespace }}"
    assert namespace["config"]["jsonType.label"] == "JSON"

    llm_scope = by_name["Create or reconcile the optional llm.infer client scope when model access is enabled"]
    llm_module = llm_scope["middleware_automation.keycloak.keycloak_client_scope"]
    assert llm_module["name"] == "llm.infer"
    assert llm_module["protocol_mappers"] == []
    assert llm_module["protocol_mappers_behavior"] == "exact"
    assert llm_module["attributes"]["include.in.token.scope"] == "true"
    when = llm_scope["when"] if isinstance(llm_scope["when"], list) else [llm_scope["when"]]
    assert any("keycloak_realms_model.llm.enabled" in str(entry) for entry in when)

    client_task = by_name["Create or reconcile signed-JWT Keycloak clients for declared agents"]
    client_module = client_task["middleware_automation.keycloak.keycloak_client"]
    assert {m["name"] for m in client_module["protocol_mappers"]} == {
        "profile-a-gateway-audience", "profile-a-executor-role",
    }
    assert client_module["full_scope_allowed"] is False
    assert client_module["default_client_scopes"] == []
    optional_expr = client_module["optional_client_scopes"]
    assert "item.target_def.scope" in str(optional_expr) and "llm.infer" in str(optional_expr)
    assert "keycloak_realms_model.llm.enabled" in str(optional_expr)
    reconcile_task = by_name["Remove stale llm.infer optional client scope attachments when model access is disabled"]
    assert "reconcile_llm_scope.py" in reconcile_task["ansible.builtin.script"]["cmd"]
    assert "changed=1" in reconcile_task["changed_when"]
    reconcile_when = reconcile_task["when"] if isinstance(reconcile_task["when"], list) else [reconcile_task["when"]]
    assert any("llm.enabled" in str(entry) for entry in reconcile_when)
    assert any("ansible_check_mode" in str(entry) for entry in reconcile_when)

    disabled_helper = load_module("model_access_disabled_helper", "tests/disabled_features_test.py")
    item = {"target_def": {"scope": "target:echo"}}
    disabled_rendered = yaml.safe_load(
        disabled_helper.env.from_string(optional_expr).render(
            item=item, keycloak_realms_model={"llm": {"enabled": False}}
        )
    )
    enabled_rendered = yaml.safe_load(
        disabled_helper.env.from_string(optional_expr).render(
            item=item, keycloak_realms_model={"llm": {"enabled": True}}
        )
    )
    assert disabled_rendered == ["target:echo"]
    assert enabled_rendered == ["target:echo", "llm.infer"]

    claims_task = by_name["Assign each declared agent's MCP namespace claim to its service-account profile"]
    assert "configure_service_account_claims.py" in claims_task["ansible.builtin.script"]["cmd"]
    for value in claims_task["environment"].values():
        assert "keycloak_admin_password" in value

    for rel in (
        "playbooks/install.yml",
        "playbooks/verify.yml",
        "roles/keycloak/tasks/main.yml",
        "roles/podman_environment/tasks/main.yml",
    ):
        text = (ROOT / rel).read_text(encoding="utf-8")
        assert text.count("'llm': llm | default({})") == 2, rel


def test_service_account_namespace_attribute_is_dynamic_and_idempotent():
    agent = {
        "agent_id": "alpha1",
        "target": "echo",
        "permissions": ["echo.read", "echo.write"],
    }
    user = {"id": "sa-id", "username": "service-account-pc-agent-alpha1", "attributes": {"unrelated": ["keep"]}}
    updated, changed = CLAIMS.apply_namespace_attribute(user, agent)
    assert changed is True
    assert updated["attributes"]["unrelated"] == ["keep"]
    assert json.loads(updated["attributes"][CLAIMS.NAMESPACE_ATTRIBUTE][0]) == {
        "agent_id": "alpha1",
        "targets": ["echo"],
        "permissions": ["echo.read", "echo.write"],
    }
    assert CLAIMS.apply_namespace_attribute(updated, agent)[1] is False
    assert "attributes" not in user or "paperclip_mcp_namespace" not in user["attributes"]

    default_profile = {
        "attributes": [{"name": "username"}],
        "groups": [{"name": "user-metadata"}],
        "unmanagedAttributePolicy": "ENABLED",
    }
    merged, changed = CLAIMS.merge_namespace_attribute_profile(default_profile)
    assert changed is True
    assert merged["attributes"][0] == {"name": "username"}
    managed = merged["attributes"][1]
    assert managed["name"] == CLAIMS.NAMESPACE_ATTRIBUTE
    assert managed["permissions"]["view"] == ["admin"]
    assert managed["permissions"]["edit"] == ["admin"]
    assert managed["multivalued"] is False
    assert merged["groups"] == [{"name": "user-metadata"}]
    assert merged["unmanagedAttributePolicy"] == "ENABLED"
    assert "attributes" in default_profile and len(default_profile["attributes"]) == 1
    assert CLAIMS.merge_namespace_attribute_profile(merged)[1] is False


def test_fresh_realm_user_profile_provisioning_uses_supported_api():
    state = {
        "profile": {
            "attributes": [{"name": "username"}],
            "groups": [{"name": "user-metadata", "attributes": []}],
            "unmanagedAttributePolicy": "ENABLED",
        },
        "user": {
            "id": "sa-uuid",
            "username": "service-account-pc-agent-alpha1",
            "enabled": True,
            "attributes": {"unrelated": ["keep"]},
        },
        "profile_gets": 0,
        "profile_puts": 0,
        "component_gets": 0,
        "user_puts": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, status, payload=None):
            body = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _body(self):
            length = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(length).decode()) if length else None

        def do_POST(self):
            if self.path == "/realms/master/protocol/openid-connect/token":
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                self._send(200, {"access_token": "test-admin-token", "expires_in": 60})
            else:
                self._send(404)

        def do_GET(self):
            assert self.headers.get("Authorization") == "Bearer test-admin-token"
            path = self.path.split("?", 1)[0]
            if path == "/admin/realms/paperclip/users/profile":
                state["profile_gets"] += 1
                self._send(200, state["profile"])
            elif path == "/admin/realms/paperclip/components":
                state["component_gets"] += 1
                self._send(200, [])
            elif path == "/admin/realms/paperclip/clients":
                assert "clientId=pc-agent-alpha1" in self.path
                self._send(200, [{"id": "client-uuid", "clientId": "pc-agent-alpha1"}])
            elif path == "/admin/realms/paperclip/clients/client-uuid/service-account-user":
                self._send(200, {"id": "sa-uuid"})
            elif path == "/admin/realms/paperclip/users/sa-uuid":
                self._send(200, state["user"])
            else:
                self._send(404)

        def do_PUT(self):
            assert self.headers.get("Authorization") == "Bearer test-admin-token"
            path = self.path.split("?", 1)[0]
            body = self._body()
            if path == "/admin/realms/paperclip/users/profile":
                state["profile_puts"] += 1
                state["profile"] = body
                self._send(204)
            elif path == "/admin/realms/paperclip/users/sa-uuid":
                state["user_puts"] += 1
                state["user"] = {**state["user"], "attributes": body.get("attributes", {})}
                self._send(204)
            else:
                self._send(404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        model = {
            "agents": [{
                "agent_id": "alpha1",
                "realm": "paperclip",
                "target": "echo",
                "permissions": ["echo.read"],
                "identity": {"client_id_prefix": "pc-agent-"},
            }]
        }
        cmd = [
            sys.executable,
            str(ROOT / "roles/podman_environment/files/configure_service_account_claims.py"),
            "--base-url", f"http://127.0.0.1:{server.server_address[1]}",
            "--admin-user", "admin",
            "--model-b64", base64.b64encode(json.dumps(model).encode()).decode(),
        ]
        env = {**os.environ, "KEYCLOAK_ADMIN_PASSWORD": "super-secret-password"}
        first = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
        assert first.returncode == 0, first.stderr
        assert first.stdout == "service_account_claims=ok changed=1\n"
        assert "super-secret-password" not in first.stdout + first.stderr
        assert "test-admin-token" not in first.stdout + first.stderr
        assert state["component_gets"] == 0
        assert state["profile_gets"] == 1 and state["profile_puts"] == 1
        managed = [a for a in state["profile"]["attributes"] if a.get("name") == CLAIMS.NAMESPACE_ATTRIBUTE]
        assert len(managed) == 1
        assert managed[0]["permissions"] == {"view": ["admin"], "edit": ["admin"]}
        assert state["profile"]["attributes"][0] == {"name": "username"}
        assert state["profile"]["groups"] == [{"name": "user-metadata", "attributes": []}]
        assert state["profile"]["unmanagedAttributePolicy"] == "ENABLED"
        assert state["user"]["attributes"]["unrelated"] == ["keep"]
        assert json.loads(state["user"]["attributes"][CLAIMS.NAMESPACE_ATTRIBUTE][0]) == {
            "agent_id": "alpha1",
            "targets": ["echo"],
            "permissions": ["echo.read"],
        }

        second = subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)
        assert second.returncode == 0, second.stderr
        assert second.stdout == "service_account_claims=ok changed=0\n"
        assert state["profile_puts"] == 1
        assert state["user_puts"] == 1
    finally:
        server.shutdown()
        server.server_close()



def test_feature_off_reconcile_removes_stale_llm_scope_attachment():
    state = {
        "scopes": {
            ("paperclip", "client-a"): [
                {"id": "scope-llm-a", "name": "llm.infer"},
                {"id": "scope-target-a", "name": "target:echo"},
            ],
            ("research", "client-b"): [
                {"id": "scope-llm-b", "name": "llm.infer"},
                {"id": "scope-target-b", "name": "target:echo-research"},
            ],
        },
        "deletes": [],
        "token_posts": 0,
        "scope_gets": 0,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def _send(self, status, payload=None):
            body = b"" if payload is None else json.dumps(payload).encode()
            self.send_response(status)
            if payload is not None:
                self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            if body:
                self.wfile.write(body)

        def do_POST(self):
            if self.path == "/realms/master/protocol/openid-connect/token":
                length = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(length)
                state["token_posts"] += 1
                self._send(200, {"access_token": "test-admin-token", "expires_in": 60})
            else:
                self._send(404)

        def do_GET(self):
            assert self.headers.get("Authorization") == "Bearer test-admin-token"
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            query = urllib.parse.parse_qs(parsed.query)
            if path == "/admin/realms/paperclip/clients":
                assert query.get("clientId") == ["pc-agent-alpha1"]
                self._send(200, [{"id": "client-a", "clientId": "pc-agent-alpha1"}])
            elif path == "/admin/realms/research/clients":
                assert query.get("clientId") == ["pc-agent-beta1"]
                self._send(200, [{"id": "client-b", "clientId": "pc-agent-beta1"}])
            elif path == "/admin/realms/paperclip/clients/client-a/optional-client-scopes":
                state["scope_gets"] += 1
                self._send(200, state["scopes"][("paperclip", "client-a")])
            elif path == "/admin/realms/research/clients/client-b/optional-client-scopes":
                state["scope_gets"] += 1
                self._send(200, state["scopes"][("research", "client-b")])
            else:
                self._send(404)

        def do_DELETE(self):
            assert self.headers.get("Authorization") == "Bearer test-admin-token"
            path = urllib.parse.urlparse(self.path).path
            for (realm, uuid), scopes in state["scopes"].items():
                prefix = f"/admin/realms/{realm}/clients/{uuid}/optional-client-scopes/"
                if path.startswith(prefix):
                    scope_id = path[len(prefix):]
                    remaining = [s for s in scopes if s["id"] != scope_id]
                    if len(remaining) == len(scopes):
                        self._send(404)
                        return
                    state["scopes"][(realm, uuid)] = remaining
                    state["deletes"].append((realm, uuid, scope_id))
                    self._send(204)
                    return
            self._send(404)

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        def model(enabled):
            return {
                "llm": {"enabled": enabled},
                "agents": [
                    {
                        "agent_id": "alpha1",
                        "realm": "paperclip",
                        "target": "echo",
                        "permissions": ["echo.read"],
                        "identity": {"client_id_prefix": "pc-agent-"},
                    },
                    {
                        "agent_id": "beta1",
                        "realm": "research",
                        "target": "echo",
                        "permissions": ["echo.read"],
                        "identity": {"client_id_prefix": "pc-agent-"},
                    },
                ],
            }

        def run(enabled):
            payload = base64.b64encode(json.dumps(model(enabled)).encode()).decode()
            cmd = [
                sys.executable,
                str(ROOT / "roles/podman_environment/files/reconcile_llm_scope.py"),
                "--base-url", f"http://127.0.0.1:{server.server_address[1]}",
                "--admin-user", "admin",
                "--model-b64", payload,
            ]
            env = {**os.environ, "KEYCLOAK_ADMIN_PASSWORD": "super-secret-password"}
            return subprocess.run(cmd, capture_output=True, text=True, env=env, timeout=30)

        first = run(False)
        assert first.returncode == 0, first.stderr
        assert first.stdout == "llm_scope_reconcile=ok changed=1\n"
        assert "super-secret-password" not in first.stdout + first.stderr
        assert "test-admin-token" not in first.stdout + first.stderr
        assert state["deletes"] == [
            ("paperclip", "client-a", "scope-llm-a"),
            ("research", "client-b", "scope-llm-b"),
        ]
        assert state["scopes"][("paperclip", "client-a")] == [
            {"id": "scope-target-a", "name": "target:echo"}
        ]
        assert state["scopes"][("research", "client-b")] == [
            {"id": "scope-target-b", "name": "target:echo-research"}
        ]

        second = run(False)
        assert second.returncode == 0, second.stderr
        assert second.stdout == "llm_scope_reconcile=ok changed=0\n"
        assert len(state["deletes"]) == 2

        token_posts = state["token_posts"]
        enabled = run(True)
        assert enabled.returncode == 0, enabled.stderr
        assert enabled.stdout == "llm_scope_reconcile=ok changed=0\n"
        assert state["token_posts"] == token_posts
    finally:
        server.shutdown()
        server.server_close()


def test_llm_token_validator_fixtures_and_combined_scope_rejection():
    fixture = json.loads(FIXTURE.read_text(encoding="utf-8"))
    now = fixture["now"]
    mcp_expected = {
        "issuer": fixture["issuer"],
        "agent_id": fixture["agent_id"],
        "client_id": fixture["client_id"],
        "gateway_audience": fixture["gateway_audience"],
        "service_audience": fixture["service_audience"],
        "scope": fixture["target_scope"],
        "target": fixture["target"],
        "permissions": fixture["permissions"],
        "executor_role": fixture["executor_role"],
        "roles": ["executor", "echo_reader"],
        "claim_namespace": fixture["claim_namespace"],
    }
    llm_expected = {
        "issuer": fixture["issuer"],
        "client_id": fixture["client_id"],
        "gateway_audience": fixture["gateway_audience"],
        "scope": fixture["llm_scope"],
        "executor_role": fixture["executor_role"],
        "aliases": {"base": {"required_roles": ["echo_reader"], "forbidden_roles": ["architect"]}},
        "expected_sub": "service-account-alpha1",
        "claim_namespace": fixture["claim_namespace"],
    }
    mcp_token = fixture["mcp_token"]
    llm_token = fixture["llm_token"]
    assert VERIFY.validate_payload(mcp_token, mcp_expected) == []
    assert VERIFY.validate_llm_payload(llm_token, llm_expected) == []
    scalar_llm = copy.deepcopy(llm_token)
    scalar_llm["aud"] = fixture["gateway_audience"]
    assert VERIFY.validate_llm_payload(scalar_llm, llm_expected) == []
    wrong_scalar_llm = copy.deepcopy(scalar_llm)
    wrong_scalar_llm["aud"] = "other-audience"
    assert VERIFY.validate_llm_payload(wrong_scalar_llm, llm_expected) != []
    assert VERIFY.validate_llm_payload(mcp_token, llm_expected) != []
    assert VERIFY.validate_payload(llm_token, mcp_expected) != []
    combined = fixture["combined_token"]
    assert VERIFY.validate_payload(combined, mcp_expected) != []
    assert VERIFY.validate_llm_payload(combined, llm_expected) != []

    architect_token = fixture["architect_llm_token"]
    architect_expected = {
        **llm_expected,
        "client_id": "pc-agent-cto1",
        "expected_sub": "service-account-cto1",
        "aliases": {"specialist": {"required_roles": ["architect"], "forbidden_roles": []}},
    }
    assert VERIFY.validate_llm_payload(architect_token, architect_expected) == []
    assert VERIFY.validate_llm_payload(
        architect_token,
        {**architect_expected, "aliases": {"base": {"required_roles": [], "forbidden_roles": ["architect"]}}},
    ) != []
    missing_architect = copy.deepcopy(architect_token)
    missing_architect["realm_access"]["roles"] = ["executor"]
    assert VERIFY.validate_llm_payload(missing_architect, architect_expected) != []

    base = fixture["llm_token"]
    for name, mutation in fixture["llm_invalid_tokens"].items():
        payload = copy.deepcopy(base)
        for key, value in mutation.items():
            if value is None:
                payload.pop(key, None)
            else:
                payload[key] = copy.deepcopy(value)
        errors = VERIFY.validate_llm_payload(payload, llm_expected)
        assert errors, name

    # Extra specialized roles are rejected unless their exact role is expected.
    other_role = copy.deepcopy(base)
    other_role["realm_access"]["roles"] = ["executor", "other_specialist"]
    assert VERIFY.validate_llm_payload(
        other_role,
        {**llm_expected, "aliases": {"base": {"required_roles": [], "forbidden_roles": ["other_specialist"]}}},
    ) != []
    # Time is not compared to wall clock in pure payload validation, but
    # structural temporal claims are bounded exactly as Profile-A is.
    assert VERIFY.validate_llm_payload({**base, "iat": now - 121, "exp": now}, llm_expected) != []


def test_identity_docs_and_glossary_contract():
    glossary = (ROOT / "docs/glossary.md").read_text(encoding="utf-8")
    for term in (
        "Managed model alias",
        "Architect role",
        "Executor role",
        "Specialized model role",
        "Model grant matrix",
        "Allowed gateway path",
        "LLM scope",
        "MCP Profile-A",
        "LLM token profile",
        "Gateway provider credential",
    ):
        assert f"**{term}**" in glossary, term
    adr = (ROOT / "docs/adr/0002-model-access-identity-contract.md").read_text(encoding="utf-8")
    for phrase in (
        "llm.infer",
        "combined",
        "target client scope",
        "model grant matrix",
        "default",
        "deny-by-default",
    ):
        assert phrase.lower() in adr.lower(), phrase
    config = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
    assert "model_grants" in config and "llm.infer" in config
    assert "architect" in config and "CTO" in config


def main():
    test_feature_off_is_inert_and_validated()
    test_feature_on_grants_default_exclusion_and_aliases()
    test_invalid_model_grant_matrix_fails_closed()
    test_multi_alias_contract_acceptance()
    test_keycloak_task_wiring_for_scope_and_mapper_placement()
    test_service_account_namespace_attribute_is_dynamic_and_idempotent()
    test_fresh_realm_user_profile_provisioning_uses_supported_api()
    assert RECONCILE_SCOPE.stale_llm_scope_ids([
        {"id": "a", "name": "llm.infer"},
        {"id": "b", "name": "target:echo"},
    ]) == ["a"]
    test_feature_off_reconcile_removes_stale_llm_scope_attachment()
    test_llm_token_validator_fixtures_and_combined_scope_rejection()
    test_identity_docs_and_glossary_contract()
    print("model_access_contract_tests=pass")


if __name__ == "__main__":
    main()
