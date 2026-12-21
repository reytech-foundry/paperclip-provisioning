#!/usr/bin/env python3
"""Remove stale managed Keycloak realm role assignments from enrolled agents.

Desired roles are added by the Ansible Keycloak modules. This helper reconciles
removals: it compares current service-account role mappings and client role
scopes in each agent's assigned realm with the inventory's desired roles and
removes only roles that provisioning previously managed (or that are declared
in that realm) and are no longer assigned. Unrelated users, clients, roles and
realms are never deleted.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request


def request(method, url, token=None, body=None, expect=(200, 201, 204)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        if exc.code in expect:
            return exc.code, None
        raw = exc.read().decode(errors="replace")
        raise SystemExit(f"reconcile_keycloak_roles: HTTP {exc.code} {method} {url}: {raw[:300]}")


def get_token(base, admin_realm, admin_user, password):
    body = urllib.parse.urlencode({
        "grant_type": "password",
        "client_id": "admin-cli",
        "username": admin_user,
        "password": password,
    }).encode()
    req = urllib.request.Request(
        base.rstrip("/") + f"/realms/{admin_realm}/protocol/openid-connect/token",
        data=body,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            payload = json.loads(resp.read().decode())
    except Exception as exc:
        raise SystemExit(f"reconcile_keycloak_roles: admin authentication failed: {exc}")
    token = payload.get("access_token")
    if not token:
        raise SystemExit("reconcile_keycloak_roles: admin token missing")
    return token


def load_state(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        if isinstance(doc, dict) and isinstance(doc.get("managed"), dict):
            return doc
    except (OSError, ValueError):
        pass
    return {"schema": "paperclip-provisioning-role-state/v1", "managed": {}}


def save_state(path, doc):
    rendered = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    try:
        with open(path, encoding="utf-8") as fh:
            if fh.read() == rendered:
                return False
    except OSError:
        pass
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return True


def role_name_map(roles):
    return {
        str(role.get("name")): role
        for role in (roles or [])
        if isinstance(role, dict) and isinstance(role.get("name"), str)
    }


def remove_roles(url, token, roles):
    if not roles:
        return False
    body = [{"id": role["id"], "name": role["name"]} for role in roles if role.get("id")]
    if not body:
        return False
    request("DELETE", url, token, body, expect=(204, 404))
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-realm", default="master")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--model-b64", required=True)
    parser.add_argument("--state-file", required=True)
    args = parser.parse_args()

    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not password:
        raise SystemExit("reconcile_keycloak_roles: KEYCLOAK_ADMIN_PASSWORD is required")
    model = json.loads(base64.b64decode(args.model_b64).decode("utf-8"))
    realms = {realm["name"]: realm for realm in model.get("realms", [])}
    state = load_state(args.state_file)
    managed = state["managed"]
    base = args.base_url.rstrip("/")
    token = get_token(base, args.admin_realm, args.admin_user, password)
    changed = False

    for agent in model.get("agents", []):
        realm_name = agent["realm"]
        realm = realms.get(realm_name, {})
        desired = set(agent.get("roles", []))
        declared = {role["name"] for role in realm.get("roles", []) if isinstance(role, dict) and role.get("name")}
        client_id = f"{agent['identity']['client_id_prefix']}{agent['agent_id']}"
        state_key = f"{realm_name}:{client_id}"
        previous = set(managed.get(state_key, []))
        stale_candidates = (previous | declared) - desired
        realm_q = urllib.parse.quote(realm_name, safe="")

        status, clients = request(
            "GET",
            f"{base}/admin/realms/{realm_q}/clients?clientId={urllib.parse.quote(client_id)}",
            token,
        )
        match = [c for c in (clients or []) if c.get("clientId") == client_id]
        if status != 200 or len(match) != 1:
            raise SystemExit(f"reconcile_keycloak_roles: client {client_id!r} not found once in realm {realm_name!r}")
        client_uuid = match[0]["id"]

        status, sa = request(
            "GET",
            f"{base}/admin/realms/{realm_q}/clients/{urllib.parse.quote(client_uuid)}/service-account-user",
            token,
        )
        if status != 200 or not isinstance(sa, dict) or not sa.get("id"):
            raise SystemExit(f"reconcile_keycloak_roles: service account missing for {client_id!r}")
        sa_id = sa["id"]

        sa_url = f"{base}/admin/realms/{realm_q}/users/{urllib.parse.quote(sa_id)}/role-mappings/realm"
        _, current_sa_roles = request("GET", sa_url, token)
        current_sa = role_name_map(current_sa_roles)
        stale_sa = [current_sa[name] for name in sorted(stale_candidates) if name in current_sa]
        changed |= remove_roles(sa_url, token, stale_sa)

        scope_url = (
            f"{base}/admin/realms/{realm_q}/clients/{urllib.parse.quote(client_uuid)}"
            "/scope-mappings/realm"
        )
        _, current_scope_roles = request("GET", scope_url, token)
        current_scope = role_name_map(current_scope_roles)
        stale_scope = [current_scope[name] for name in sorted(stale_candidates) if name in current_scope]
        changed |= remove_roles(scope_url, token, stale_scope)

        managed[state_key] = sorted(desired)

    if save_state(args.state_file, state):
        changed = True
    print(f"keycloak_role_reconcile=ok changed={1 if changed else 0}")


if __name__ == "__main__":
    main()
