#!/usr/bin/env python3
"""Remove stale managed optional llm.infer client-scope attachments when disabled.

The pinned Keycloak client module treats ``client_scopes_behavior: idempotent``
as a subset check, so it adds a newly desired optional scope but does not remove
an extra scope that is no longer declared. This helper reconciles removals for
declared agent clients when model access is disabled, without touching the
target scope or any other client scope, so MCP Profile-A behavior stays intact.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

LLM_SCOPE = "llm.infer"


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
        raise SystemExit(
            f"reconcile_llm_scope: HTTP {exc.code} {method} {url}: {raw[:300]}"
        )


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
        raise SystemExit(f"reconcile_llm_scope: admin authentication failed: {exc}")
    token = payload.get("access_token")
    if not token:
        raise SystemExit("reconcile_llm_scope: admin token missing")
    return token


def stale_llm_scope_ids(scopes):
    """Return the IDs of attached llm.infer optional client scopes."""
    return [
        scope["id"]
        for scope in (scopes or [])
        if isinstance(scope, dict)
        and scope.get("id")
        and scope.get("name") == LLM_SCOPE
    ]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-realm", default="master")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--model-b64", required=True)
    args = parser.parse_args()

    model = json.loads(base64.b64decode(args.model_b64).decode("utf-8"))
    if (model.get("llm") or {}).get("enabled"):
        print("llm_scope_reconcile=ok changed=0")
        return 0

    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not password:
        raise SystemExit("reconcile_llm_scope: KEYCLOAK_ADMIN_PASSWORD is required")
    base = args.base_url.rstrip("/")
    token = get_token(base, args.admin_realm, args.admin_user, password)
    changed = False

    for agent in model.get("agents", []):
        realm_name = agent["realm"]
        realm_q = urllib.parse.quote(realm_name, safe="")
        prefix = agent.get("identity", {}).get("client_id_prefix", "pc-agent-")
        client_id = f"{prefix}{agent['agent_id']}"
        status, clients = request(
            "GET",
            f"{base}/admin/realms/{realm_q}/clients?clientId={urllib.parse.quote(client_id)}",
            token,
        )
        match = [c for c in (clients or []) if c.get("clientId") == client_id]
        if status != 200 or len(match) != 1:
            raise SystemExit(
                f"reconcile_llm_scope: client {client_id!r} not found once in realm {realm_name!r}"
            )
        client_uuid = urllib.parse.quote(match[0]["id"], safe="")
        scopes_url = (
            f"{base}/admin/realms/{realm_q}/clients/{client_uuid}/optional-client-scopes"
        )
        status, scopes = request("GET", scopes_url, token)
        if status != 200 or not isinstance(scopes, list):
            raise SystemExit(
                f"reconcile_llm_scope: optional client scopes unreadable for {client_id!r}"
            )
        for scope_id in stale_llm_scope_ids(scopes):
            request(
                "DELETE",
                scopes_url + "/" + urllib.parse.quote(scope_id, safe=""),
                token,
                expect=(204, 404),
            )
            changed = True

    print(f"llm_scope_reconcile=ok changed={1 if changed else 0}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
