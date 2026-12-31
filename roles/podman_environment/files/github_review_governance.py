#!/usr/bin/env python3
"""Inventory-driven GitHub review governance contracts.

This module is pure and side-effect free. It validates an operator-declared
``github_review_governance`` inventory section, renders target configuration
with distinct vault-resolved tokens per identity, verifies tool separation by
role class, checks live token permission evidence when available, and evaluates
GitHub branch-protection or repository-ruleset policy documents against the
declared requirements. Tool, identity, target and repository names come only
from the inventory; nothing here hardcodes them.
"""
import argparse
import base64
import fnmatch
import json
import os
import re
import sys
import urllib.error
import urllib.request

SCHEMA = "paperclip-provisioning-github-review-governance/v1"
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ENV_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
KINDS = {"review", "write"}
CAPABILITIES = {"read", "write", "commit", "push", "approve"}
REVIEW_CAPABILITIES = {"read", "approve"}
WRITE_CAPABILITIES = {"read", "write", "commit", "push"}
WRITE_SCOPES = {"repo", "public_repo", "write:org", "write:packages", "write:discussion", "delete_repo"}
WRITE_SCOPE_PREFIXES = ("write:", "admin:", "delete_")
ADMIN_SCOPE_PREFIXES = ("admin:", "delete_")
REPO_WRITE_SCOPES = {"repo", "public_repo"}
SECTION_KEYS = {"mcp_targets", "service_targets", "roles", "identities", "repositories"}
MCP_TARGET_KEYS = {"name", "url", "kind", "header"}
SERVICE_TARGET_KEYS = {"name", "mcp_target", "kind", "serviceAudience", "scope", "permissions"}
ROLE_KEYS = {"name", "kind", "description", "tools"}
GRANT_KEYS = {"target", "tool", "permission", "capabilities"}
IDENTITY_KEYS = {"name", "kind", "service_target", "roles", "token_env", "github_login"}
REPOSITORY_KEYS = {
    "name",
    "branch",
    "review_identity",
    "required_approving_reviews",
    "dismiss_stale_reviews",
    "require_pull_request",
    "block_direct_pushes",
}


def _fail(path, message):
    raise ValueError(f"{path}: {message}")


def _mapping(value, path):
    if not isinstance(value, dict):
        _fail(path, "must be a mapping")
    return value


def _list(value, path):
    if not isinstance(value, list):
        _fail(path, "must be a list")
    return value


def _non_empty(value, path):
    if not isinstance(value, str) or value.strip() == "":
        _fail(path, "must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        _fail(path, "must not contain control characters")
    return value


def _ident(value, path):
    _non_empty(value, path)
    if not IDENT_RE.fullmatch(value):
        _fail(path, "must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
    return value


def _unknown_keys(raw, allowed, path):
    unknown = sorted(set(raw) - allowed)
    if unknown:
        _fail(path, "unknown field(s): " + ", ".join(unknown))


def _bool(value, path, default):
    if value is None:
        return default
    if not isinstance(value, bool):
        _fail(path, "must be a boolean")
    return value


def _token_env_for(name):
    return "GITHUB_" + re.sub(r"[^A-Za-z0-9]+", "_", name).upper().strip("_") + "_TOKEN"


def _capabilities(raw, path):
    values = _list(raw, path)
    if not values:
        _fail(path, "must be a non-empty list")
    result = []
    for index, value in enumerate(values):
        value = _non_empty(value, f"{path}[{index}]")
        if value not in CAPABILITIES:
            _fail(f"{path}[{index}]", f"unknown capability {value!r}")
        if value in result:
            _fail(f"{path}[{index}]", f"duplicate capability {value!r}")
        result.append(value)
    return result


def _normalize_mcp_targets(raw_targets):
    targets = []
    names = set()
    urls = set()
    for index, raw in enumerate(raw_targets):
        path = f"github_review_governance.mcp_targets[{index}]"
        raw = _mapping(raw, path)
        _unknown_keys(raw, MCP_TARGET_KEYS, path)
        name = _ident(raw.get("name"), f"{path}.name")
        if name in names:
            _fail(f"{path}.name", f"duplicate MCP target {name!r}")
        names.add(name)
        url = _non_empty(raw.get("url"), f"{path}.url")
        if not url.startswith("https://"):
            _fail(f"{path}.url", "must be an https URL")
        if url in urls:
            _fail(f"{path}.url", f"duplicate MCP target URL {url!r}")
        urls.add(url)
        kind = _non_empty(raw.get("kind"), f"{path}.kind")
        if kind not in KINDS:
            _fail(f"{path}.kind", 'must be "review" or "write"')
        target = {"name": name, "url": url, "kind": kind}
        if raw.get("header") is not None:
            header = _non_empty(raw["header"], f"{path}.header")
            if not re.fullmatch(r"[A-Za-z0-9-]+", header):
                _fail(f"{path}.header", "must be a safe HTTP header name")
            target["header"] = header
        targets.append(target)
    if not targets:
        _fail("github_review_governance.mcp_targets", "must be a non-empty list")
    return targets


def _normalize_service_targets(raw_targets, mcp_targets_by_name):
    targets = []
    names = set()
    scopes = set()
    audiences = set()
    for index, raw in enumerate(raw_targets):
        path = f"github_review_governance.service_targets[{index}]"
        raw = _mapping(raw, path)
        _unknown_keys(raw, SERVICE_TARGET_KEYS, path)
        name = _ident(raw.get("name"), f"{path}.name")
        if name in names:
            _fail(f"{path}.name", f"duplicate service target {name!r}")
        names.add(name)
        mcp_target = _ident(raw.get("mcp_target"), f"{path}.mcp_target")
        if mcp_target not in mcp_targets_by_name:
            _fail(f"{path}.mcp_target", f"unknown MCP target {mcp_target!r}")
        kind = _non_empty(raw.get("kind"), f"{path}.kind")
        if kind not in KINDS:
            _fail(f"{path}.kind", 'must be "review" or "write"')
        if kind != mcp_targets_by_name[mcp_target]["kind"]:
            _fail(
                f"{path}.kind",
                f"kind {kind!r} does not match MCP target {mcp_target!r} kind "
                f"{mcp_targets_by_name[mcp_target]['kind']!r}",
            )
        audience = _non_empty(raw.get("serviceAudience"), f"{path}.serviceAudience")
        if audience in audiences:
            _fail(f"{path}.serviceAudience", f"duplicate serviceAudience {audience!r}")
        audiences.add(audience)
        scope = _non_empty(raw.get("scope"), f"{path}.scope")
        if scope in scopes:
            _fail(f"{path}.scope", f"duplicate scope {scope!r}")
        scopes.add(scope)
        permissions = _list(raw.get("permissions"), f"{path}.permissions")
        if not permissions:
            _fail(f"{path}.permissions", "must be a non-empty list")
        normalized_permissions = []
        for p_index, permission in enumerate(permissions):
            permission = _non_empty(permission, f"{path}.permissions[{p_index}]")
            if permission in normalized_permissions:
                _fail(f"{path}.permissions[{p_index}]", f"duplicate permission {permission!r}")
            normalized_permissions.append(permission)
        targets.append({
            "name": name,
            "mcp_target": mcp_target,
            "kind": kind,
            "serviceAudience": audience,
            "scope": scope,
            "permissions": normalized_permissions,
        })
    if not targets:
        _fail("github_review_governance.service_targets", "must be a non-empty list")
    kinds = {target["kind"] for target in targets}
    for kind in sorted(KINDS):
        if kind not in kinds:
            _fail("github_review_governance.service_targets", f"must declare a {kind!r} target")
    return targets


def _normalize_roles(raw_roles, service_targets_by_name):
    roles = []
    names = set()
    for index, raw in enumerate(raw_roles):
        path = f"github_review_governance.roles[{index}]"
        raw = _mapping(raw, path)
        _unknown_keys(raw, ROLE_KEYS, path)
        name = _ident(raw.get("name"), f"{path}.name")
        if name in names:
            _fail(f"{path}.name", f"duplicate role {name!r}")
        names.add(name)
        kind = _non_empty(raw.get("kind"), f"{path}.kind")
        if kind not in KINDS:
            _fail(f"{path}.kind", 'must be "review" or "write"')
        description = raw.get("description", "")
        if not isinstance(description, str):
            _fail(f"{path}.description", "must be a string")
        raw_tools = _list(raw.get("tools", []), f"{path}.tools")
        if not raw_tools:
            _fail(f"{path}.tools", "must grant at least one tool")
        tools = []
        seen_rules = set()
        for t_index, raw_grant in enumerate(raw_tools):
            grant_path = f"{path}.tools[{t_index}]"
            raw_grant = _mapping(raw_grant, grant_path)
            _unknown_keys(raw_grant, GRANT_KEYS, grant_path)
            target = _ident(raw_grant.get("target"), f"{grant_path}.target")
            if target not in service_targets_by_name:
                _fail(f"{grant_path}.target", f"unknown service target {target!r}")
            if service_targets_by_name[target]["kind"] != kind:
                _fail(
                    f"{grant_path}.target",
                    f"role kind {kind!r} cannot grant target {target!r} of kind "
                    f"{service_targets_by_name[target]['kind']!r}",
                )
            tool = _non_empty(raw_grant.get("tool"), f"{grant_path}.tool")
            permission = _non_empty(raw_grant.get("permission"), f"{grant_path}.permission")
            if permission not in service_targets_by_name[target]["permissions"]:
                _fail(
                    f"{grant_path}.permission",
                    f"permission {permission!r} is not mapped to target {target!r}",
                )
            capabilities = _capabilities(raw_grant.get("capabilities"), f"{grant_path}.capabilities")
            key = (target, tool)
            if key in seen_rules:
                _fail(grant_path, f"duplicate tool grant {target}/{tool}")
            seen_rules.add(key)
            tools.append({
                "target": target,
                "tool": tool,
                "permission": permission,
                "capabilities": capabilities,
            })
        roles.append({
            "name": name,
            "kind": kind,
            "description": description,
            "tools": tools,
        })
    if not roles:
        _fail("github_review_governance.roles", "must be a non-empty list")
    kinds = {role["kind"] for role in roles}
    for kind in sorted(KINDS):
        if kind not in kinds:
            _fail("github_review_governance.roles", f"must declare a {kind!r} role")
    return roles


def _normalize_identities(raw_identities, service_targets_by_name, roles_by_name):
    identities = []
    names = set()
    token_envs = set()
    token_vaults = set()
    for index, raw in enumerate(raw_identities):
        path = f"github_review_governance.identities[{index}]"
        raw = _mapping(raw, path)
        _unknown_keys(raw, IDENTITY_KEYS, path)
        name = _ident(raw.get("name"), f"{path}.name")
        if name in names:
            _fail(f"{path}.name", f"duplicate identity {name!r}")
        names.add(name)
        kind = _non_empty(raw.get("kind"), f"{path}.kind")
        if kind not in KINDS:
            _fail(f"{path}.kind", 'must be "review" or "write"')
        service_target = _ident(raw.get("service_target"), f"{path}.service_target")
        if service_target not in service_targets_by_name:
            _fail(f"{path}.service_target", f"unknown service target {service_target!r}")
        if service_targets_by_name[service_target]["kind"] != kind:
            _fail(
                f"{path}.service_target",
                f"identity kind {kind!r} cannot bind service target {service_target!r} "
                f"of kind {service_targets_by_name[service_target]['kind']!r}",
            )
        raw_roles = _list(raw.get("roles"), f"{path}.roles")
        if not raw_roles:
            _fail(f"{path}.roles", "must assign at least one role")
        assigned = []
        for r_index, role_name in enumerate(raw_roles):
            role_name = _non_empty(role_name, f"{path}.roles[{r_index}]")
            if role_name not in roles_by_name:
                _fail(f"{path}.roles[{r_index}]", f"unknown role {role_name!r}")
            if roles_by_name[role_name]["kind"] != kind:
                _fail(
                    f"{path}.roles[{r_index}]",
                    f"identity kind {kind!r} cannot hold role {role_name!r} of kind "
                    f"{roles_by_name[role_name]['kind']!r}",
                )
            if role_name in assigned:
                _fail(f"{path}.roles[{r_index}]", f"duplicate role assignment {role_name!r}")
            assigned.append(role_name)
        token_env = raw.get("token_env")
        if token_env is None or token_env == "":
            token_env = _token_env_for(name)
        else:
            token_env = _non_empty(token_env, f"{path}.token_env")
        if not ENV_RE.fullmatch(token_env):
            _fail(f"{path}.token_env", "must match ^[A-Z][A-Z0-9_]*$")
        token_vault = token_env.lower()
        if token_env in token_envs:
            _fail(f"{path}.token_env", f"duplicate token env {token_env!r}")
        if token_vault in token_vaults:
            _fail(f"{path}.token_vault", f"duplicate vault token {token_vault!r}")
        token_envs.add(token_env)
        token_vaults.add(token_vault)
        github_login = raw.get("github_login")
        if github_login is not None:
            github_login = _non_empty(github_login, f"{path}.github_login")
            if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9-]{0,99}", github_login):
                _fail(f"{path}.github_login", "must be a valid GitHub login")
        entry = {
            "name": name,
            "kind": kind,
            "service_target": service_target,
            "mcp_target": service_targets_by_name[service_target]["mcp_target"],
            "roles": assigned,
            "token_env": token_env,
            "token_vault": token_vault,
        }
        if github_login is not None:
            entry["github_login"] = github_login
        identities.append(entry)
    if not identities:
        _fail("github_review_governance.identities", "must be a non-empty list")
    kinds = {identity["kind"] for identity in identities}
    for kind in sorted(KINDS):
        if kind not in kinds:
            _fail("github_review_governance.identities", f"must declare a {kind!r} identity")
    return identities


def _normalize_repositories(raw_repositories, identities_by_name):
    repositories = []
    seen = set()
    for index, raw in enumerate(raw_repositories):
        path = f"github_review_governance.repositories[{index}]"
        raw = _mapping(raw, path)
        _unknown_keys(raw, REPOSITORY_KEYS, path)
        name = _non_empty(raw.get("name"), f"{path}.name")
        if not REPO_RE.fullmatch(name):
            _fail(f"{path}.name", "must be an owner/repository name")
        if name in seen:
            _fail(f"{path}.name", f"duplicate repository {name!r}")
        seen.add(name)
        branch = _non_empty(raw.get("branch"), f"{path}.branch")
        review_identity = _ident(raw.get("review_identity"), f"{path}.review_identity")
        if review_identity not in identities_by_name:
            _fail(f"{path}.review_identity", f"unknown identity {review_identity!r}")
        if identities_by_name[review_identity]["kind"] != "review":
            _fail(f"{path}.review_identity", "must reference a review identity")
        required = raw.get("required_approving_reviews", 1)
        if not isinstance(required, int) or isinstance(required, bool) or required < 1:
            _fail(f"{path}.required_approving_reviews", "must be a positive integer")
        repositories.append({
            "name": name,
            "branch": branch,
            "review_identity": review_identity,
            "review_login": identities_by_name[review_identity].get("github_login")
            or identities_by_name[review_identity]["name"],
            "required_approving_reviews": required,
            "dismiss_stale_reviews": _bool(
                raw.get("dismiss_stale_reviews"), f"{path}.dismiss_stale_reviews", True
            ),
            "require_pull_request": _bool(
                raw.get("require_pull_request"), f"{path}.require_pull_request", True
            ),
            "block_direct_pushes": _bool(
                raw.get("block_direct_pushes"), f"{path}.block_direct_pushes", True
            ),
        })
    if not repositories:
        _fail("github_review_governance.repositories", "must be a non-empty list")
    return repositories


def _derived_tool_rules(identity, roles_by_name):
    grants = []
    seen = set()
    for role_name in identity["roles"]:
        for grant in roles_by_name[role_name]["tools"]:
            if grant["target"] != identity["service_target"]:
                _fail(
                    f"github_review_governance.identities[{identity['name']}]",
                    f"assigned role {role_name!r} grants target {grant['target']!r} outside "
                    f"the identity's bound target {identity['service_target']!r}",
                )
            key = (grant["target"], grant["tool"])
            if key in seen:
                continue
            seen.add(key)
            grants.append(dict(grant))
    return grants


def separation_errors(model):
    """Return all tool/identity separation violations for a normalized model."""
    errors = []
    roles_by_name = {role["name"]: role for role in model.get("roles", [])}
    for identity in model.get("identities", []):
        grants = _derived_tool_rules(identity, roles_by_name)
        identity["tool_rules"] = grants
        identity["permissions"] = sorted({grant["permission"] for grant in grants})
        if identity["kind"] == "review":
            for grant in grants:
                forbidden = sorted(set(grant["capabilities"]) - REVIEW_CAPABILITIES)
                if forbidden:
                    errors.append(
                        f"review identity {identity['name']!r} tool "
                        f"{grant['target']}/{grant['tool']} has forbidden capabilities "
                        + ",".join(forbidden)
                    )
            if not any("approve" in grant["capabilities"] for grant in grants):
                errors.append(
                    f"review identity {identity['name']!r} has no approval capability"
                )
        elif identity["kind"] == "write":
            for grant in grants:
                if "approve" in grant["capabilities"]:
                    errors.append(
                        f"write identity {identity['name']!r} tool "
                        f"{grant['target']}/{grant['tool']} has approval capability"
                    )
                forbidden = sorted(set(grant["capabilities"]) - WRITE_CAPABILITIES)
                if forbidden:
                    errors.append(
                        f"write identity {identity['name']!r} tool "
                        f"{grant['target']}/{grant['tool']} has forbidden capabilities "
                        + ",".join(forbidden)
                    )
    for role in model.get("roles", []):
        allowed = REVIEW_CAPABILITIES if role["kind"] == "review" else WRITE_CAPABILITIES
        for grant in role["tools"]:
            forbidden = sorted(set(grant["capabilities"]) - allowed)
            if forbidden:
                errors.append(
                    f"role {role['name']!r} ({role['kind']}) tool "
                    f"{grant['target']}/{grant['tool']} has forbidden capabilities "
                    + ",".join(forbidden)
                )
            if role["kind"] == "write" and "approve" in grant["capabilities"]:
                errors.append(
                    f"write role {role['name']!r} tool {grant['target']}/{grant['tool']} "
                    "has approval capability"
                )
    kinds = {role["kind"] for role in model.get("roles", [])}
    for kind in sorted(KINDS):
        if kind not in kinds:
            errors.append(f"no {kind!r} role declared")
    return errors


def normalize_inventory(raw_section):
    if raw_section is None:
        return {"schema": SCHEMA, "enabled": False, "identities": [], "mcp_targets": []}
    path = "github_review_governance"
    raw = _mapping(raw_section, path)
    _unknown_keys(raw, SECTION_KEYS, path)
    for required in ("mcp_targets", "service_targets", "roles", "identities", "repositories"):
        if required not in raw:
            _fail(f"{path}.{required}", "is required")
    mcp_targets = _normalize_mcp_targets(
        _list(raw["mcp_targets"], f"{path}.mcp_targets")
    )
    mcp_by_name = {target["name"]: target for target in mcp_targets}
    service_targets = _normalize_service_targets(
        _list(raw["service_targets"], f"{path}.service_targets"), mcp_by_name
    )
    service_by_name = {target["name"]: target for target in service_targets}
    roles = _normalize_roles(_list(raw["roles"], f"{path}.roles"), service_by_name)
    roles_by_name = {role["name"]: role for role in roles}
    identities = _normalize_identities(
        _list(raw["identities"], f"{path}.identities"), service_by_name, roles_by_name
    )
    identities_by_name = {identity["name"]: identity for identity in identities}
    repositories = _normalize_repositories(
        _list(raw["repositories"], f"{path}.repositories"), identities_by_name
    )
    model = {
        "schema": SCHEMA,
        "enabled": True,
        "mcp_targets": mcp_targets,
        "service_targets": service_targets,
        "roles": roles,
        "identities": identities,
        "repositories": repositories,
    }
    for identity in model["identities"]:
        identity["tool_rules"] = _derived_tool_rules(identity, roles_by_name)
    for mcp_target in model["mcp_targets"]:
        bound = [
            identity
            for identity in model["identities"]
            if identity["mcp_target"] == mcp_target["name"]
        ]
        if len(bound) != 1:
            _fail(
                f"{path}.mcp_targets[{mcp_target['name']}]",
                "must bind exactly one declared identity",
            )
        mcp_target["identity"] = bound[0]["name"]
        mcp_target["token_env"] = bound[0]["token_env"]
    errors = separation_errors(model)
    if errors:
        _fail(path, "; ".join(errors))
    return model


def render_target_config(model, vault):
    """Render gateway target config and env values from a normalized model.

    Each identity token env resolves to its vault variable by convention
    (lowercased env name). Missing, duplicate or shared token values fail
    closed so review and write identities cannot silently reuse one credential.
    """
    if not model or not model.get("enabled"):
        return {"identities": [], "mcp_targets": [], "env_secrets": {}}
    vault = vault or {}
    env_secrets = {}
    seen_values = {}
    identities = []
    for identity in model["identities"]:
        vault_name = identity["token_vault"]
        value = vault.get(vault_name)
        if not isinstance(value, str) or value.strip() == "":
            raise ValueError(
                f"vault token {vault_name!r} is required for identity {identity['name']!r}"
            )
        if value in seen_values:
            raise ValueError(
                f"identity {identity['name']!r} shares a token value with {seen_values[value]!r}"
            )
        seen_values[value] = identity["name"]
        env_secrets[identity["token_env"]] = value
        identities.append({
            "name": identity["name"],
            "kind": identity["kind"],
            "service_target": identity["service_target"],
            "mcp_target": identity["mcp_target"],
            "roles": list(identity["roles"]),
            "tool_rules": [dict(rule) for rule in identity.get("tool_rules", [])],
            "token_env": identity["token_env"],
            "token_vault": identity["token_vault"],
        })
    targets = []
    for mcp_target in model["mcp_targets"]:
        bound = [
            identity
            for identity in model["identities"]
            if identity["mcp_target"] == mcp_target["name"]
        ]
        if len(bound) != 1:
            raise ValueError(
                f"MCP target {mcp_target['name']!r} must bind exactly one identity"
            )
        target = {
            "name": mcp_target["name"],
            "url": mcp_target["url"],
            "token_env": bound[0]["token_env"],
            "identity": bound[0]["name"],
            "kind": mcp_target["kind"],
        }
        if mcp_target.get("header") is not None:
            target["header"] = mcp_target["header"]
        targets.append(target)
    return {
        "identities": identities,
        "mcp_targets": targets,
        "env_secrets": env_secrets,
    }


def _normalize_scopes(scopes):
    if isinstance(scopes, str):
        return {part.strip() for part in scopes.split(",") if part.strip()}
    if isinstance(scopes, list):
        return {str(scope).strip() for scope in scopes if str(scope).strip()}
    return None


def verify_token_permissions(kind, observation):
    """Verify token permission evidence. Returns (status, errors).

    status is "pass", "fail" or "unavailable". Observations may carry a GitHub
    ``permissions`` collaborator map, classic OAuth ``scopes``, or explicit
    ``capabilities``. Fail closed on contradictory, insufficient or unknown
    shapes: positive read/review evidence is required for review identities and
    positive repository write evidence is required for write identities.
    """
    if kind not in KINDS:
        return "fail", [f"unknown identity kind {kind!r}"]
    if not isinstance(observation, dict):
        return "fail", ["observation must be a mapping"]
    status = observation.get("status")
    if status is not None and status != 200:
        return "fail", [f"token probe returned HTTP {status}"]
    permissions = observation.get("permissions")
    scopes = _normalize_scopes(observation.get("scopes"))
    capabilities = observation.get("capabilities")
    errors = []
    if isinstance(permissions, dict):
        if kind == "review":
            for key in ("push", "admin", "maintain"):
                if permissions.get(key) is True:
                    errors.append(f"token identity has {key} repository permission")
            if permissions.get("pull") is not True:
                errors.append("token identity lacks read (pull) repository permission")
            return ("fail" if errors else "pass"), errors
        for key in ("admin", "maintain"):
            if permissions.get(key) is True:
                errors.append(f"write identity has {key} repository permission")
        if permissions.get("push") is not True:
            errors.append("write identity lacks push (write) repository permission")
        if permissions.get("pull") is not True:
            errors.append("write identity lacks read (pull) repository permission")
        return ("fail" if errors else "pass"), errors
    if scopes is not None:
        admin_scopes = sorted(
            scope
            for scope in scopes
            if scope in ADMIN_SCOPE_PREFIXES or scope.startswith(ADMIN_SCOPE_PREFIXES)
        )
        if admin_scopes:
            errors.append("token has administrative scopes: " + ",".join(admin_scopes))
        if kind == "review":
            write_scopes = sorted(
                scope
                for scope in scopes
                if scope in WRITE_SCOPES or scope.startswith(WRITE_SCOPE_PREFIXES)
            )
            if write_scopes:
                errors.append("token has write scopes: " + ",".join(write_scopes))
            if not errors:
                errors.append(
                    "classic token scopes cannot prove read/review-only repository access; "
                    "supply repository permissions or fine-grained capabilities evidence"
                )
            return "fail", errors
        if not any(scope in REPO_WRITE_SCOPES for scope in scopes):
            errors.append(
                "write token lacks repository write scope (repo or public_repo)"
            )
        return ("fail" if errors else "pass"), errors
    if isinstance(capabilities, dict):
        if kind == "review":
            contents = capabilities.get("contents")
            if contents in ("write", "admin"):
                errors.append(f"review token capability contents={contents!r} is not read-only")
            elif contents != "read":
                errors.append("review token lacks explicit read contents capability")
            for key in ("administration", "pull_requests_merge", "workflows"):
                value = capabilities.get(key)
                if value in ("write", "admin"):
                    errors.append(f"review token capability {key}={value!r} is not read-only")
                elif value not in (None, "none"):
                    errors.append(f"review token capability {key}={value!r} is not 'none'")
            if capabilities.get("pull_requests") != "write":
                errors.append("review token lacks pull request review (write) capability")
            return ("fail" if errors else "pass"), errors
        contents = capabilities.get("contents")
        if contents == "admin":
            errors.append("write token capability contents='admin' is over-privileged")
        elif contents != "write":
            errors.append("write token lacks contents write capability")
        administration = capabilities.get("administration")
        if administration in ("write", "admin"):
            errors.append("write token has administration capability")
        elif administration not in (None, "none"):
            errors.append(f"write token administration capability {administration!r} is invalid")
        if capabilities.get("pull_requests_merge") in ("write", "admin"):
            errors.append("write token has merge/approval capability")
        if capabilities.get("pull_requests") in ("admin", "approve"):
            errors.append("write token has approval capability")
        return ("fail" if errors else "pass"), errors
    return "unavailable", ["token API returned no observable permissions or scopes"]


def fetch_token_observation(base_url, repository, token, timeout=20):
    """Read-only GitHub API probe for token permission evidence.

    Returns an observation dict with ``status`` and either ``scopes`` (classic
    token header), ``permissions`` (repository collaborator map) or neither
    when the API exposes no permission information. Never returns or logs the
    token value.
    """
    url = base_url.rstrip("/") + "/repos/" + repository
    request = urllib.request.Request(url, method="GET")
    request.add_header("Accept", "application/vnd.github+json")
    request.add_header("Authorization", "Bearer " + token)
    request.add_header("User-Agent", "paperclip-provisioning-github-review-governance")
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
        status = getattr(response, "status", None) or response.getcode()
        headers = {str(k).lower(): v for k, v in response.headers.items()}
        body = json.loads(response.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as exc:
        return {"status": exc.code}
    except Exception:
        return {"status": None}
    observation = {"status": status}
    for header_name, header_value in headers.items():
        if header_name == "x-oauth-scopes":
            observation["scopes"] = str(header_value)
    if isinstance(body, dict) and isinstance(body.get("permissions"), dict):
        observation["permissions"] = body["permissions"]
    return observation


def _list_of_names(values):
    result = set()
    for value in values or []:
        if isinstance(value, str):
            result.add(value.lower())
        elif isinstance(value, dict):
            reviewer = value.get("reviewer", value)
            if isinstance(reviewer, str):
                result.add(reviewer.lower())
            elif isinstance(reviewer, dict):
                for key in ("login", "name", "slug"):
                    if isinstance(reviewer.get(key), str):
                        result.add(reviewer[key].lower())
            for key in ("login", "name", "slug", "username"):
                if isinstance(value.get(key), str):
                    result.add(value[key].lower())
    return result


def _bypass_names(values):
    result = set()
    for value in values or []:
        if isinstance(value, str):
            result.add(value.lower())
        elif isinstance(value, dict):
            actor = value.get("actor", value)
            if isinstance(actor, str):
                result.add(actor.lower())
            elif isinstance(actor, dict):
                for key in ("login", "name", "slug", "id", "actor_id"):
                    if actor.get(key) is not None:
                        result.add(str(actor[key]).lower())
            for key in ("login", "name", "slug"):
                if isinstance(value.get(key), str):
                    result.add(value[key].lower())
    return result


def _enabled(value, default=None):
    if isinstance(value, bool):
        return value
    if isinstance(value, dict):
        inner = value.get("enabled")
        if isinstance(inner, bool):
            return inner
    return default


def evaluate_policy(requirement, document):
    """Evaluate a branch-protection or ruleset policy document.

    Returns a list of error strings; an empty list means the document satisfies
    the inventory requirement. Unknown shapes fail closed.
    """
    errors = []
    if not isinstance(document, dict):
        return ["policy document must be a mapping"]
    login = requirement["review_login"].lower()
    required_count = requirement["required_approving_reviews"]

    if "rules" in document or "enforcement" in document or "bypass_actors" in document:
        target = document.get("target")
        if target != "branch":
            errors.append(f"ruleset target is {target!r}, expected 'branch'")
        branch = requirement["branch"]
        branch_ref = branch if branch.startswith("refs/heads/") else "refs/heads/" + branch
        conditions = document.get("conditions")
        if not isinstance(conditions, dict):
            errors.append("ruleset conditions must be a mapping")
            ref_name = {}
        else:
            ref_name = conditions.get("ref_name")
            if not isinstance(ref_name, dict):
                errors.append("ruleset conditions.ref_name must be a mapping")
                ref_name = {}
        include = ref_name.get("include")
        if not isinstance(include, list) or not include:
            errors.append("ruleset conditions.ref_name.include must be a non-empty list")
        else:
            covered = any(
                isinstance(pattern, str)
                and (pattern == "~ALL" or fnmatch.fnmatchcase(branch_ref, pattern))
                for pattern in include
            )
            if not covered:
                errors.append(
                    f"ruleset does not include required branch {branch_ref!r}"
                )
        exclude = ref_name.get("exclude")
        if isinstance(exclude, list):
            excluded = any(
                isinstance(pattern, str) and fnmatch.fnmatchcase(branch_ref, pattern)
                for pattern in exclude
            )
            if excluded:
                errors.append(f"ruleset excludes required branch {branch_ref!r}")
        enforcement = document.get("enforcement")
        if enforcement != "active":
            errors.append(f"ruleset enforcement is {enforcement!r}, expected 'active'")
        bypass = _bypass_names(document.get("bypass_actors"))
        if requirement["block_direct_pushes"] and document.get("bypass_actors"):
            errors.append("ruleset has bypass actors that permit direct pushes")
        if requirement["block_direct_pushes"] and login in bypass:
            errors.append("review identity is listed as a ruleset bypass actor")
        pull_request = None
        for rule in document.get("rules") or []:
            if isinstance(rule, dict) and rule.get("type") == "pull_request":
                pull_request = rule
                break
        if requirement["require_pull_request"] and pull_request is None:
            errors.append("ruleset lacks a pull_request rule")
        if pull_request is not None:
            parameters = pull_request.get("parameters")
            if not isinstance(parameters, dict):
                errors.append("pull_request rule parameters must be a mapping")
                parameters = {}
            count = parameters.get("required_approving_review_count")
            if not isinstance(count, int) or isinstance(count, bool) or count < required_count:
                errors.append(
                    f"required_approving_review_count is {count!r}, expected at least {required_count}"
                )
            if requirement["dismiss_stale_reviews"] and parameters.get("dismiss_stale_reviews_on_push") is not True:
                errors.append("dismiss_stale_reviews_on_push is not true")
            reviewers = _list_of_names(parameters.get("required_reviewers"))
            if login not in reviewers:
                errors.append(
                    f"review identity {requirement['review_login']!r} is not a required reviewer"
                )
            if "allowed_merge_methods" in parameters and not parameters["allowed_merge_methods"]:
                errors.append("pull_request rule has no allowed merge methods")
        if requirement["require_pull_request"] is False and requirement["block_direct_pushes"] and pull_request is None:
            errors.append("block_direct_pushes requires a pull_request rule")
        return errors

    if "required_pull_request_reviews" in document or "enforce_admins" in document:
        reviews = document.get("required_pull_request_reviews")
        if requirement["require_pull_request"] and reviews is None:
            errors.append("branch protection lacks required_pull_request_reviews")
        if requirement["block_direct_pushes"] and _enabled(document.get("enforce_admins"), False) is not True:
            errors.append("branch protection does not enforce requirements for administrators")
        if isinstance(reviews, dict):
            count = reviews.get("required_approving_review_count")
            if not isinstance(count, int) or isinstance(count, bool) or count < required_count:
                errors.append(
                    f"required_approving_review_count is {count!r}, expected at least {required_count}"
                )
            if requirement["dismiss_stale_reviews"] and reviews.get("dismiss_stale_reviews") is not True:
                errors.append("dismiss_stale_reviews is not true")
            reviewers = _list_of_names(reviews.get("required_reviewers"))
            if login not in reviewers:
                errors.append(
                    f"review identity {requirement['review_login']!r} is not a required reviewer"
                )
        elif reviews is not None:
            errors.append("required_pull_request_reviews must be a mapping")
        return errors

    return ["unrecognized policy document shape; expected branch protection or repository ruleset"]


def verify_all(model, policy_documents=None, token_observations=None, require_live=False):
    """Run all offline checks and return a structured report."""
    report = {"schema": SCHEMA, "ok": True, "separation": [], "policy": {}, "tokens": {}}
    errors = separation_errors(model)
    report["separation"] = errors
    if errors:
        report["ok"] = False
    policy_documents = policy_documents or {}
    for requirement in model.get("repositories", []):
        document = policy_documents.get(requirement["name"])
        if document is None:
            errs = ["policy document was not supplied"]
        else:
            errs = evaluate_policy(requirement, document)
        report["policy"][requirement["name"]] = errs
        if errs:
            report["ok"] = False
    token_observations = token_observations or {}
    for identity in model.get("identities", []):
        observation = token_observations.get(identity["name"])
        if observation is None:
            status = "fail" if require_live else "unavailable"
            errs = ["live token observation was not supplied"] if require_live else []
        else:
            status, errs = verify_token_permissions(identity["kind"], observation)
            if require_live and status == "unavailable":
                status = "fail"
                if not errs:
                    errs = ["live token evidence is unavailable"]
        report["tokens"][identity["name"]] = {"status": status, "errors": errs}
        if status == "fail":
            report["ok"] = False
    return report


def _load_json_argument(path):
    with open(path, encoding="utf-8") as handle:
        text = handle.read()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError:
            raise
        return yaml.safe_load(text)


def _select_inventory_section(raw, section_name):
    if not isinstance(raw, dict):
        raise ValueError("inventory must be a mapping")
    if section_name in raw:
        return raw[section_name]
    all_group = raw.get("all")
    if isinstance(all_group, dict):
        variables = all_group.get("vars")
        if isinstance(variables, dict) and section_name in variables:
            return variables[section_name]
    raise ValueError(f"inventory has no {section_name!r} section")


def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="command", required=True)

    def add_inventory(parser_obj):
        group = parser_obj.add_mutually_exclusive_group(required=True)
        group.add_argument("--inventory")
        group.add_argument("--inventory-b64")
        parser_obj.add_argument("--section", default="github_review_governance")

    normalize = sub.add_parser("normalize")
    add_inventory(normalize)

    verify = sub.add_parser("verify")
    add_inventory(verify)
    verify.add_argument("--policy-dir")
    verify.add_argument("--token-observations")
    verify.add_argument("--require-live", action="store_true")

    probe = sub.add_parser("probe-token")
    add_inventory(probe)
    probe.add_argument("--identity", required=True)
    probe.add_argument("--base-url", default="https://api.github.com")
    probe.add_argument("--repository")

    policy = sub.add_parser("policy-check")
    add_inventory(policy)
    policy.add_argument("--requirement", required=True)
    policy.add_argument("--policy", required=True)

    args = parser.parse_args()
    try:
        if args.inventory_b64 is not None:
            raw = json.loads(base64.b64decode(args.inventory_b64).decode("utf-8"))
        else:
            raw = _load_json_argument(args.inventory)
        section = _select_inventory_section(raw, args.section)
        model = normalize_inventory(section)
    except Exception as exc:
        print(f"github_review_governance=fail reason={exc}", file=sys.stderr)
        return 2
    if args.command == "normalize":
        print("github_review_governance_normalize=ok " + json.dumps(model, sort_keys=True))
        return 0
    if args.command == "probe-token":
        identity = next(
            (item for item in model.get("identities", []) if item["name"] == args.identity),
            None,
        )
        if identity is None:
            print(
                f"github_review_governance=fail reason=unknown identity {args.identity!r}",
                file=sys.stderr,
            )
            return 2
        token = os.environ.get(identity["token_env"], "")
        if not token:
            print(
                f"github_review_governance=fail reason=environment variable "
                f"{identity['token_env']} is empty",
                file=sys.stderr,
            )
            return 2
        repository = args.repository
        if not repository and model.get("repositories"):
            repository = model["repositories"][0]["name"]
        if not repository:
            print("github_review_governance=fail reason=no repository to probe", file=sys.stderr)
            return 2
        observation = fetch_token_observation(args.base_url, repository, token)
        print(json.dumps({"identity": identity["name"], "kind": identity["kind"], "observation": observation}, sort_keys=True))
        return 0
    if args.command == "policy-check":
        requirement = next(
            (item for item in model.get("repositories", []) if item["name"] == args.requirement),
            None,
        )
        if requirement is None:
            print(
                f"github_review_governance=fail reason=unknown repository {args.requirement!r}",
                file=sys.stderr,
            )
            return 2
        errors = evaluate_policy(requirement, _load_json_argument(args.policy))
        if errors:
            print("policy_check=fail " + "; ".join(errors), file=sys.stderr)
            return 2
        print(f"policy_check=ok repository={args.requirement}")
        return 0
    policy_documents = {}
    if args.policy_dir:
        for requirement in model.get("repositories", []):
            path = os.path.join(args.policy_dir, requirement["name"].replace("/", "__") + ".json")
            if os.path.isfile(path):
                policy_documents[requirement["name"]] = _load_json_argument(path)
    observations = _load_json_argument(args.token_observations) if args.token_observations else {}
    report = verify_all(
        model,
        policy_documents=policy_documents,
        token_observations=observations,
        require_live=args.require_live,
    )
    print(("verify=pass " if report["ok"] else "verify=fail ") + json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 2


if __name__ == "__main__":
    raise SystemExit(main())
