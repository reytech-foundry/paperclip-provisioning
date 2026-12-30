#!/usr/bin/env python3
"""Set each declared agent's service-account MCP namespace attribute.

The optional MCP target client scope derives the signed namespace claim from a
per-service-account user attribute, so agents with different identities or
permission unions can share one target scope without embedding per-agent values
in shared mapper configuration. Only the managed attribute is changed; other
attributes on the service-account user are preserved.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

NAMESPACE_ATTRIBUTE = "paperclip_mcp_namespace"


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
            f"configure_service_account_claims: HTTP {exc.code} {method} {url}: {raw[:300]}"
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
        raise SystemExit(f"configure_service_account_claims: admin authentication failed: {exc}")
    token = payload.get("access_token")
    if not token:
        raise SystemExit("configure_service_account_claims: admin token missing")
    return token


def desired_namespace_value(agent):
    return {
        "agent_id": agent["agent_id"],
        "targets": [agent["target"]],
        "permissions": list(agent.get("permissions", [])),
    }


def desired_namespace_attribute(agent):
    return json.dumps(desired_namespace_value(agent), separators=(",", ":"), sort_keys=True)


def apply_namespace_attribute(user_doc, agent):
    """Return (updated_user, changed) without mutating the input document."""
    desired = desired_namespace_attribute(agent)
    attributes = dict(user_doc.get("attributes") or {})
    current = attributes.get(NAMESPACE_ATTRIBUTE)
    unchanged = isinstance(current, list) and len(current) == 1 and current[0] == desired
    if unchanged:
        return user_doc, False
    attributes[NAMESPACE_ATTRIBUTE] = [desired]
    updated = dict(user_doc)
    updated["attributes"] = attributes
    return updated, True


USER_PROFILE_PROVIDER_TYPE = "org.keycloak.userprofile.UserProfileProvider"


def merge_namespace_attribute_profile(component):
    """Declare the managed namespace attribute in the realm user profile.

    Keycloak 26 ignores unmanaged user attributes by default, and an admin-only
    unmanaged policy would not expose the value to token mappers. Declaring the
    attribute as managed keeps it stored and readable for the signed namespace
    claim while preserving every unrelated user-profile attribute and setting.
    Return (updated_component, changed) without mutating the input.
    """
    updated = dict(component)
    config = dict(component.get("config") or {})
    raw = config.get("kc.user.profile.config")
    if isinstance(raw, list) and raw:
        raw = raw[0]
    if isinstance(raw, str):
        try:
            profile = json.loads(raw)
        except ValueError:
            raise SystemExit("configure_service_account_claims: malformed realm user profile configuration")
    elif isinstance(raw, dict):
        profile = dict(raw)
    else:
        profile = {}
    if not isinstance(profile, dict):
        raise SystemExit("configure_service_account_claims: malformed realm user profile configuration")
    attributes = profile.get("attributes")
    if not isinstance(attributes, list):
        attributes = []
    if any(isinstance(item, dict) and item.get("name") == NAMESPACE_ATTRIBUTE for item in attributes):
        return component, False
    attributes = list(attributes) + [{
        "name": NAMESPACE_ATTRIBUTE,
        "displayName": "Paperclip MCP namespace",
        "validations": {"length": {"max": 4096}},
        "annotations": {},
        "permissions": {"view": ["admin"], "edit": ["admin"]},
        "multivalued": False,
    }]
    profile = dict(profile)
    profile["attributes"] = attributes
    config["kc.user.profile.config"] = [json.dumps(profile, separators=(",", ":"), sort_keys=True)]
    updated["config"] = config
    return updated, True


def ensure_namespace_user_profile_attribute(base, realm_q, token):
    status, components = request(
        "GET",
        f"{base}/admin/realms/{realm_q}/components?type={urllib.parse.quote(USER_PROFILE_PROVIDER_TYPE, safe='')}",
        token,
    )
    profile_component = next(
        (
            component for component in (components or [])
            if isinstance(component, dict)
            and component.get("providerId") == "declarative-user-profile"
        ),
        None,
    )
    if status != 200 or profile_component is None or not profile_component.get("id"):
        raise SystemExit(
            f"configure_service_account_claims: declarative user profile missing in realm {urllib.parse.unquote(realm_q)!r}"
        )
    updated, changed = merge_namespace_attribute_profile(profile_component)
    if not changed:
        return False
    payload = {
        key: updated[key]
        for key in ("id", "name", "providerId", "providerType", "parentId", "config")
        if key in updated
    }
    request(
        "PUT",
        f"{base}/admin/realms/{realm_q}/components/{urllib.parse.quote(profile_component['id'])}",
        token,
        payload,
        expect=(204,),
    )
    return True


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--admin-realm", default="master")
    parser.add_argument("--admin-user", required=True)
    parser.add_argument("--model-b64", required=True)
    args = parser.parse_args()

    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not password:
        raise SystemExit("configure_service_account_claims: KEYCLOAK_ADMIN_PASSWORD is required")
    model = json.loads(base64.b64decode(args.model_b64).decode("utf-8"))
    base = args.base_url.rstrip("/")
    token = get_token(base, args.admin_realm, args.admin_user, password)
    changed = False
    policy_seen = set()

    for agent in model.get("agents", []):
        realm_name = agent["realm"]
        realm_q = urllib.parse.quote(realm_name, safe="")
        if realm_name not in policy_seen:
            changed = ensure_namespace_user_profile_attribute(base, realm_q, token) or changed
            policy_seen.add(realm_name)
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
                f"configure_service_account_claims: client {client_id!r} not found once in realm {realm_name!r}"
            )
        client_uuid = match[0]["id"]
        status, sa = request(
            "GET",
            f"{base}/admin/realms/{realm_q}/clients/{urllib.parse.quote(client_uuid)}/service-account-user",
            token,
        )
        if status != 200 or not isinstance(sa, dict) or not sa.get("id"):
            raise SystemExit(f"configure_service_account_claims: service account missing for {client_id!r}")
        sa_id = sa["id"]
        status, user_doc = request(
            "GET",
            f"{base}/admin/realms/{realm_q}/users/{urllib.parse.quote(sa_id)}",
            token,
        )
        if status != 200 or not isinstance(user_doc, dict):
            raise SystemExit(f"configure_service_account_claims: service account user unreadable for {client_id!r}")
        updated, agent_changed = apply_namespace_attribute(user_doc, agent)
        if not agent_changed:
            continue
        payload = {
            key: updated[key]
            for key in (
                "id", "username", "enabled", "email", "emailVerified",
                "firstName", "lastName", "requiredActions", "attributes", "notBefore",
            )
            if key in updated
        }
        request(
            "PUT",
            f"{base}/admin/realms/{realm_q}/users/{urllib.parse.quote(sa_id)}",
            token,
            payload,
            expect=(204,),
        )
        changed = True

    print(f"service_account_claims=ok changed={1 if changed else 0}")


if __name__ == "__main__":
    main()
