#!/usr/bin/env python3
"""Host-free wiring tests for per-realm enrollment, staging and gateway policies."""
import base64
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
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


REALMS = load_module("wiring_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
DISABLED = load_module("wiring_disabled_helpers", "tests/disabled_features_test.py")


def two_realm_document():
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
                        "permissions": ["echo.read", "echo.write"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base Profile-A execution role"},
                    {
                        "name": "echo_reader",
                        "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
                    },
                    {
                        "name": "echo_writer",
                        "tools": [{"target": "echo", "tool": "echo_write", "permission": "echo.write"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "alpha1",
                        "agent_name": "Alpha One",
                        "target": "echo",
                        "roles": ["executor", "echo_reader", "echo_writer"],
                    }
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
                    {"name": "executor", "description": "Base Profile-A execution role"},
                    {
                        "name": "echo_reader",
                        "description": "Same role name in a different realm",
                        "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "beta1",
                        "agent_name": "Beta One",
                        "target": "echo",
                        "roles": ["executor", "echo_reader"],
                    }
                ],
            },
        ],
    }


def test_two_realm_gateway_and_bridge_rendering():
    model = REALMS.normalize_inventory(two_realm_document())
    gw_text, _ = DISABLED.render("agentgateway", "config.yaml.j2", {"keycloak_realms_model": model})
    cfg = yaml.safe_load(gw_text)
    policies = cfg["mcp"]["policies"]
    providers = policies["jwtAuth"]["providers"]
    assert [p["issuer"] for p in providers] == [
        "https://keycloak.example.com/realms/paperclip",
        "https://keycloak.example.com/realms/research",
    ]
    assert [p["jwks"]["url"] for p in providers] == [
        "https://keycloak.example.com/realms/paperclip/protocol/openid-connect/certs",
        "https://keycloak.example.com/realms/research/protocol/openid-connect/certs",
    ]
    assert all(p["audiences"] == ["agentgateway"] for p in providers)
    rules = policies["authorization"]["rules"]
    assert len(rules) == 1
    expr = rules[0]["require"]
    # Each agent is bound to its own realm issuer, client, execution role, expiry and tools.
    assert '(jwt.iss == "https://keycloak.example.com/realms/paperclip" && jwt.azp == "pc-agent-alpha1"' in expr
    assert '"executor" in jwt.realm_access.roles' in expr
    assert 'request.startTime < timestamp(jwt.exp)' in expr
    assert 'mcp.tool.name == "echo" && "echo.read" in jwt.paperclip.permissions' in expr
    assert 'mcp.tool.name == "echo_write" && "echo.write" in jwt.paperclip.permissions' in expr
    assert '(jwt.iss == "https://keycloak.example.com/realms/research" && jwt.azp == "pc-agent-beta1"' in expr
    # The research agent must not inherit echo_writer just because paperclip's role name repeats.
    beta_clause = expr[expr.index("pc-agent-beta1"):]
    assert "echo_write" not in beta_clause
    assert "svc-echo-research" not in expr  # audience bound by jwtAuth provider config

    env = DISABLED.env
    for agent, expected_issuer, expected_tools in (
        (model["agents"][0], "https://keycloak.example.com/realms/paperclip", 2),
        (model["agents"][1], "https://keycloak.example.com/realms/research", 1),
    ):
        item = dict(agent)
        item["kid"] = "pc-test-kid"
        rendered = json.loads(
            env.from_string((ROOT / "roles/podman_environment/templates/bridge.json.j2").read_text(encoding="utf-8")).render(
                item=item,
                keycloak_domain="keycloak.example.com",
                agentgateway_domain="gateway.example.com",
                agentgateway_issuer="unused",
                agent_identity=model["shared"],
            )
        )
        assert rendered["issuer"] == expected_issuer
        assert rendered["tokenEndpoint"] == expected_issuer + "/protocol/openid-connect/token"
        assert rendered["clientId"] == "pc-agent-" + agent["agent_id"]
        assert rendered["identity"]["executorRole"] == "executor"
        assert len(rendered["identity"]["serviceTargets"]) == 1
        assert rendered["identity"]["serviceTargets"][0]["name"] == "echo"
        assert len(rendered["identity"]["toolRules"]) == expected_tools
        assert rendered["identity"]["toolRules"] == agent["tool_rules"]
        assert rendered["identity"]["serviceTargets"][0]["permissions"] == agent["identity"]["service_targets"][0]["permissions"]

    initial = DISABLED.env.from_string(
        (ROOT / "roles/podman_environment/templates/initial-agents.json.j2").read_text(encoding="utf-8")
    ).render(keycloak_realms_model=model)
    rendered_agents = json.loads(initial)
    assert [a["agent_id"] for a in rendered_agents] == ["alpha1", "beta1"]
    assert [a["realm"] for a in rendered_agents] == ["paperclip", "research"]


def test_tasks_wire_per_realm_jwks_scopes_and_role_reconciliation():
    tasks_text = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "config/realms/{{ item.item.name }}/realm-jwks.json" in tasks_text
    assert "config/realms/{{ item.realm }}/realm-jwks.json" in tasks_text
    assert "reconcile_keycloak_roles.py" in tasks_text
    assert "realm: \"{{ item.realm }}\"" in tasks_text
    assert "role_names: \"{{ item.roles }}\"" in tasks_text
    assert "paperclip_mcp_namespace" in tasks_text
    assert "configure_service_account_claims.py" in tasks_text
    assert "realm: \"{{ keycloak_realm }}\"" not in tasks_text
    kc_tasks_text = (ROOT / "roles/keycloak/tasks/main.yml").read_text(encoding="utf-8")
    assert "loop: \"{{ keycloak_realms_model.realms }}\"" in kc_tasks_text
    role = load_module("wiring_reconcile_roles", "roles/podman_environment/files/reconcile_keycloak_roles.py")
    assert hasattr(role, "remove_roles")


def test_pinned_agentgateway_validation_when_available():
    binary = os.environ.get("AGENTGATEWAY_BIN") or shutil.which("agentgateway")
    if not binary:
        print("agentgateway_validation=skip reason=binary_unavailable")
        return
    try:
        version = json.loads(subprocess.run([binary, "--version"], capture_output=True, text=True, check=True).stdout)
    except Exception:
        print("agentgateway_validation=skip reason=version_unreadable")
        return
    if version.get("version") != "1.6.0":
        print(f"agentgateway_validation=skip reason=version_{version.get('version')}")
        return
    model = REALMS.normalize_inventory(two_realm_document())
    gw_text, _ = DISABLED.render("agentgateway", "config.yaml.j2", {"keycloak_realms_model": model})
    cfg = yaml.safe_load(gw_text)
    with tempfile.TemporaryDirectory() as td:
        jwks_path = Path(td) / "jwks.json"
        jwks_path.write_text('{"keys": []}\n', encoding="utf-8")
        for provider in cfg["mcp"]["policies"]["jwtAuth"]["providers"]:
            provider["jwks"] = {"file": str(jwks_path)}
        cfg_path = Path(td) / "config.yaml"
        cfg_path.write_text(yaml.safe_dump(cfg, sort_keys=False), encoding="utf-8")
        result = subprocess.run(
            [binary, "--validate-only", "-f", str(cfg_path)],
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert "Configuration is valid!" in result.stdout + result.stderr
    print("agentgateway_validation=pass version=1.6.0")


def main():
    test_two_realm_gateway_and_bridge_rendering()
    test_tasks_wire_per_realm_jwks_scopes_and_role_reconciliation()
    test_pinned_agentgateway_validation_when_available()
    print("declarative_realms_wiring_tests=pass")


if __name__ == "__main__":
    main()
