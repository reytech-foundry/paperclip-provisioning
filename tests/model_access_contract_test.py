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
        assert llm["default_grant"] == {"alias": "default", "realms": []}
        assert all(entry["enrolled"] is False for entry in llm["agents"])
        assert all(entry["llm_scope"] is None for entry in llm["agents"])
        assert all(entry["authorized_aliases"] == [] for entry in llm["agents"])
        assert all(entry["selected_alias"] is None for entry in llm["agents"])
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
            "clients": [{"agent_id": "cto1", "client_id": "pc-agent-cto1"}],
        },
        {
            "realm": "paperclip",
            "alias": "reviewer",
            "specialized_role": "reviewer",
            "clients": [{"agent_id": "lead1", "client_id": "pc-agent-lead1"}],
        },
    ]
    assert llm["specialized_roles"] == {"paperclip": ["architect", "reviewer"], "research": []}
    paperclip_default = next(r for r in llm["default_grant"]["realms"] if r["realm"] == "paperclip")
    assert paperclip_default == {
        "realm": "paperclip",
        "execution_role": "executor",
        "excluded_roles": ["architect", "reviewer"],
        "clients": [{"agent_id": "worker1", "client_id": "pc-agent-worker1"}],
    }
    research_default = next(r for r in llm["default_grant"]["realms"] if r["realm"] == "research")
    # A colliding role name in a realm where it is not registered as a
    # specialized model role neither grants a model nor excludes default.
    assert research_default["excluded_roles"] == []
    assert research_default["clients"] == [{"agent_id": "builder1", "client_id": "pc-agent-builder1"}]
    agents = {entry["agent_id"]: entry for entry in llm["agents"]}
    assert agents["cto1"]["authorized_aliases"] == ["architect"]
    assert agents["cto1"]["selected_alias"] == "architect"
    assert agents["lead1"]["authorized_aliases"] == ["reviewer"]
    assert agents["lead1"]["selected_alias"] == "reviewer"
    assert agents["worker1"]["authorized_aliases"] == ["default"]
    assert agents["worker1"]["selected_alias"] == "default"
    assert agents["builder1"]["authorized_aliases"] == ["default"]
    assert agents["builder1"]["selected_alias"] == "default"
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
    orphan_default = next(r for r in orphan_model["llm"]["default_grant"]["realms"] if r["realm"] == "paperclip")
    assert {"agent_id": "orphan1", "client_id": "pc-agent-orphan1"} not in orphan_default["clients"]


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
        (lambda d: d["llm"]["model_grants"][1].__setitem__("specialized_role", "architect"), "already authorizes another model alias"),
        (lambda d: d["llm"]["model_grants"][1].__setitem__("clients", ["pc-agent-cto1"]), "more than one model grant"),
        (lambda d: d["keycloak_realms"][0]["roles"][1].__setitem__("tools", [{"target": "echo", "tool": "cloud", "permission": "echo.write"}]), "must not grant MCP tools"),
        (
            lambda d: d["keycloak_realms"][0]["agents"][1]["roles"].append("architect"),
            "holds multiple specialized model roles",
        ),
    ]
    for mutate_fn, fragment in cases:
        expect_llm_fail(mutate(mutate_fn), fragment)

    # Null/absent llm is the disabled default.
    doc = copy.deepcopy(base)
    doc["llm"] = None
    assert REALMS.normalize_inventory(doc)["llm"]["enabled"] is False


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
        "required_roles": ["echo_reader"],
        "forbidden_roles": [],
        "expected_architect": False,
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
        "required_roles": [],
        "expected_architect": True,
    }
    assert VERIFY.validate_llm_payload(architect_token, architect_expected) == []
    assert VERIFY.validate_llm_payload(architect_token, {**architect_expected, "expected_architect": False}) != []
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
        {**llm_expected, "forbidden_roles": ["other_specialist"]},
    ) != []
    # Time is not compared to wall clock in pure payload validation, but
    # structural temporal claims are bounded exactly as Profile-A is.
    assert VERIFY.validate_llm_payload({**base, "iat": now - 121, "exp": now}, llm_expected) != []


def test_identity_docs_and_glossary_contract():
    glossary = (ROOT / "docs/glossary.md").read_text(encoding="utf-8")
    for term in (
        "Inventory ownership",
        "Export package ownership",
        "Convention over mapping",
        "Executor role",
        "Specialized model role",
        "Model grant matrix",
        "Authorized aliases",
        "Selected alias",
        "Managed model alias",
        "Allowed gateway path",
        "LLM scope",
        "MCP Profile-A",
        "LLM token profile",
        "Gateway provider credential",
        "Structure-only company export",
        "Instruction-bundle verification",
        "Runtime tool manifest",
        "Tool-release promotion pipeline",
        "Review governance",
    ):
        assert f"**{term}**" in glossary, term
    adr = (ROOT / "docs/adr/0002-model-access-identity-contract.md").read_text(encoding="utf-8")
    for phrase in (
        "llm.infer",
        "combined",
        "target client scope",
        "model grant matrix",
        "default_access",
        "authorized_aliases",
        "selected_alias",
        "deny-by-default",
        "api_key_env",
        "lowercase",
    ):
        assert phrase.lower() in adr.lower(), phrase
    config = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
    for phrase in (
        "model_grants", "llm.infer", "default_access", "authorized_aliases",
        "company_export_", "company_skills_", "instruction_assertions",
        "runtime tools", "review governance", "lowercase(api_key_env)",
    ):
        assert phrase.lower() in config.lower(), phrase


def main():
    test_feature_off_is_inert_and_validated()
    test_feature_on_grants_default_exclusion_and_aliases()
    test_invalid_model_grant_matrix_fails_closed()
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
