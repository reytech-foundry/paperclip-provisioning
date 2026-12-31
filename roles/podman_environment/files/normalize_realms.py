#!/usr/bin/env python3
"""Normalize and validate the declarative Keycloak realm/role/agent inventory.

The human-maintained ``keycloak_realms`` schema is the authoritative identity
inventory. When it is absent, the legacy ``keycloak_realm``, ``agent_identity``
and ``initial_agents`` inputs are normalized into one equivalent realm so
existing inventories keep their behavior. Validation is pure and side-effect
free: provisioning runs it before creating or changing any host or Keycloak
resource.
"""
import argparse
import base64
import json
import re
import sys

SCHEMA = "paperclip-provisioning-keycloak-realms/v1"
IDENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
CLAIM_NAMESPACE_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)

SHARED_FIELDS = ("client_id_prefix", "claim_namespace", "gateway_audience")
LEGACY_IDENTITY_FIELDS = ("executor_role", "service_targets", "tool_rules")
REALM_KEYS = {"name", "execution_role", "service_targets", "roles", "agents"}
TARGET_KEYS = {"name", "serviceAudience", "scope", "permissions", "executionServiceClient"}
ROLE_KEYS = {"name", "description", "tools"}
GRANT_KEYS = {"target", "tool", "permission"}
AGENT_KEYS = {"agent_id", "agent_name", "target", "roles", "paperclip_agent_id", "role", "adapter_type"}
LLM_SCOPE = "llm.infer"
DEFAULT_MODEL_ALIAS = "default"
LLM_KEYS = {"enabled", "model_grants"}
LLM_GRANT_KEYS = {"realm", "alias", "specialized_role", "default_access", "clients"}
LLM_DEFAULT_ACCESS_VALUES = {"retain", "revoke"}

LEGACY_DEFAULTS = {
    "client_id_prefix": "pc-agent-",
    "claim_namespace": "paperclip",
    "gateway_audience": "agentgateway",
    "executor_role": "executor",
    "service_targets": [],
    "tool_rules": [],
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


def _normalize_shared(identity, path="agent_identity"):
    if not isinstance(identity, dict):
        _fail(path, "must be a mapping")
    shared = {}
    for field in SHARED_FIELDS:
        value = _non_empty(identity.get(field), f"{path}.{field}")
        shared[field] = value
    if not CLAIM_NAMESPACE_RE.fullmatch(shared["claim_namespace"]):
        _fail(f"{path}.claim_namespace", "must be a safe identifier")
    return shared


def _normalize_target(raw, path):
    raw = _mapping(raw, path)
    _unknown_keys(raw, TARGET_KEYS, path)
    name = _ident(raw.get("name"), f"{path}.name")
    service_audience = _non_empty(raw.get("serviceAudience"), f"{path}.serviceAudience")
    scope = _non_empty(raw.get("scope"), f"{path}.scope")
    raw_permissions = _list(raw.get("permissions"), f"{path}.permissions")
    if not raw_permissions:
        _fail(f"{path}.permissions", "must be a non-empty list")
    permissions = []
    seen_permissions = set()
    for index, permission in enumerate(raw_permissions):
        permission = _non_empty(permission, f"{path}.permissions[{index}]")
        if permission in seen_permissions:
            _fail(f"{path}.permissions", f"duplicate permission {permission}")
        seen_permissions.add(permission)
        permissions.append(permission)
    execution_client = raw.get("executionServiceClient")
    if execution_client is None or execution_client == "":
        execution_client = f"{service_audience}-client"
    else:
        execution_client = _non_empty(execution_client, f"{path}.executionServiceClient")
    return {
        "name": name,
        "serviceAudience": service_audience,
        "scope": scope,
        "executionServiceClient": execution_client,
        "permissions": permissions,
    }


def _normalize_grant(raw, path, targets_by_name):
    raw = _mapping(raw, path)
    _unknown_keys(raw, GRANT_KEYS, path)
    target = _non_empty(raw.get("target"), f"{path}.target")
    tool = _non_empty(raw.get("tool"), f"{path}.tool")
    permission = _non_empty(raw.get("permission"), f"{path}.permission")
    if target not in targets_by_name:
        _fail(f"{path}.target", f"unknown service target {target!r}")
    if permission not in targets_by_name[target]["permissions"]:
        _fail(f"{path}.permission", f"permission {permission!r} is not mapped to target {target!r}")
    return {"target": target, "tool": tool, "permission": permission}


def _normalize_role(raw, path, targets_by_name):
    raw = _mapping(raw, path)
    _unknown_keys(raw, ROLE_KEYS, path)
    name = _ident(raw.get("name"), f"{path}.name")
    description = raw.get("description", "")
    if not isinstance(description, str):
        _fail(f"{path}.description", "must be a string")
    raw_tools = raw.get("tools", [])
    raw_tools = _list(raw_tools, f"{path}.tools")
    tools = []
    seen_rules = set()
    for index, grant in enumerate(raw_tools):
        tool = _normalize_grant(grant, f"{path}.tools[{index}]", targets_by_name)
        key = (tool["target"], tool["tool"])
        if key in seen_rules:
            _fail(f"{path}.tools[{index}]", f"duplicate tool rule {tool['target']}/{tool['tool']}")
        seen_rules.add(key)
        tools.append(tool)
    return {"name": name, "description": description, "tools": tools}


def _agent_extras(raw, path, normalized):
    for field in ("paperclip_agent_id", "role", "adapter_type"):
        if field not in raw:
            continue
        value = _non_empty(raw[field], f"{path}.{field}")
        if field == "paperclip_agent_id" and not UUID_RE.fullmatch(value):
            _fail(f"{path}.paperclip_agent_id", "must be a UUID")
        normalized[field] = value


def _resolve_agent_grants(realm_name, agent, roles_by_name):
    grants = []
    by_rule = {}
    for role_name in agent["roles"]:
        role = roles_by_name[role_name]
        for grant in role["tools"]:
            if grant["target"] != agent["target"]:
                _fail(
                    f"keycloak_realms[{realm_name}].agents[{agent['agent_id']}]",
                    f"assigned role {role_name!r} grants target {grant['target']!r} "
                    f"outside the agent's fixed target {agent['target']!r}",
                )
            key = (grant["target"], grant["tool"])
            if key in by_rule:
                if by_rule[key] != grant["permission"]:
                    _fail(
                        f"keycloak_realms[{realm_name}].agents[{agent['agent_id']}]",
                        f"roles assign conflicting permissions for tool {grant['target']}/{grant['tool']}",
                    )
                continue
            by_rule[key] = grant["permission"]
            grants.append(dict(grant))
    if not grants:
        _fail(
            f"keycloak_realms[{realm_name}].agents[{agent['agent_id']}]",
            "has no role-derived tool grant in this MCP-only phase",
        )
    used_permissions = {grant["permission"] for grant in grants}
    target_def = agent["target_def"]
    permissions = [p for p in target_def["permissions"] if p in used_permissions]
    return grants, permissions


def _normalize_realms_schema(raw_realms, shared):
    if not isinstance(raw_realms, list) or not raw_realms:
        _fail("keycloak_realms", "must be a non-empty list")
    realms = []
    realm_names = set()
    agents_by_id = {}
    for realm_index, raw_realm in enumerate(raw_realms):
        path = f"keycloak_realms[{realm_index}]"
        raw_realm = _mapping(raw_realm, path)
        _unknown_keys(raw_realm, REALM_KEYS, path)
        name = _ident(raw_realm.get("name"), f"{path}.name")
        if name in realm_names:
            _fail(f"{path}.name", f"duplicate realm {name!r}")
        realm_names.add(name)
        realm_path = f"keycloak_realms[{name}]"
        for required in ("service_targets", "roles", "agents"):
            if required not in raw_realm:
                _fail(f"{realm_path}.{required}", "is required")

        execution_role = _ident(raw_realm.get("execution_role"), f"{realm_path}.execution_role")

        raw_targets = _list(raw_realm.get("service_targets"), f"{realm_path}.service_targets")
        targets = []
        targets_by_name = {}
        scopes = set()
        audiences = set()
        for index, raw_target in enumerate(raw_targets):
            target = _normalize_target(raw_target, f"{realm_path}.service_targets[{index}]")
            if target["name"] in targets_by_name:
                _fail(f"{realm_path}.service_targets[{index}].name", f"duplicate service target {target['name']!r}")
            if target["scope"] in scopes:
                _fail(f"{realm_path}.service_targets[{index}].scope", f"duplicate scope {target['scope']!r}")
            if target["serviceAudience"] in audiences:
                _fail(f"{realm_path}.service_targets[{index}].serviceAudience", f"duplicate serviceAudience {target['serviceAudience']!r}")
            scopes.add(target["scope"])
            audiences.add(target["serviceAudience"])
            targets_by_name[target["name"]] = target
            targets.append(target)

        raw_roles = _list(raw_realm.get("roles"), f"{realm_path}.roles")
        roles = []
        roles_by_name = {}
        for index, raw_role in enumerate(raw_roles):
            role = _normalize_role(raw_role, f"{realm_path}.roles[{index}]", targets_by_name)
            if role["name"] in roles_by_name:
                _fail(f"{realm_path}.roles[{index}].name", f"duplicate role {role['name']!r}")
            roles_by_name[role["name"]] = role
            roles.append(role)
        if execution_role not in roles_by_name:
            _fail(f"{realm_path}.execution_role", f"role {execution_role!r} must be declared in roles")

        raw_agents = _list(raw_realm.get("agents"), f"{realm_path}.agents")
        agents = []
        for index, raw_agent in enumerate(raw_agents):
            agent_path = f"{realm_path}.agents[{index}]"
            raw_agent = _mapping(raw_agent, agent_path)
            _unknown_keys(raw_agent, AGENT_KEYS, agent_path)
            agent_id = _ident(raw_agent.get("agent_id"), f"{agent_path}.agent_id")
            if agent_id in agents_by_id:
                _fail(
                    f"{agent_path}.agent_id",
                    f"agent {agent_id!r} already appears in realm {agents_by_id[agent_id]!r}",
                )
            agents_by_id[agent_id] = name
            agent_name = raw_agent.get("agent_name", agent_id)
            agent_name = _non_empty(agent_name, f"{agent_path}.agent_name")
            target_name = _non_empty(raw_agent.get("target"), f"{agent_path}.target")
            if target_name not in targets_by_name:
                _fail(f"{agent_path}.target", f"unknown service target {target_name!r}")
            raw_roles_list = _list(raw_agent.get("roles"), f"{agent_path}.roles")
            if not raw_roles_list:
                _fail(f"{agent_path}.roles", "must assign at least the execution role")
            assigned_roles = []
            for role_index, role_name in enumerate(raw_roles_list):
                role_name = _non_empty(role_name, f"{agent_path}.roles[{role_index}]")
                if role_name not in roles_by_name:
                    _fail(f"{agent_path}.roles[{role_index}]", f"unknown role {role_name!r}")
                if role_name in assigned_roles:
                    _fail(f"{agent_path}.roles[{role_index}]", f"duplicate role assignment {role_name!r}")
                assigned_roles.append(role_name)
            if execution_role not in assigned_roles:
                _fail(f"{agent_path}.roles", f"must include the realm execution role {execution_role!r}")
            target_def = targets_by_name[target_name]
            agent = {
                "realm": name,
                "agent_id": agent_id,
                "agent_name": agent_name,
                "target": target_name,
                "roles": assigned_roles,
                "target_def": target_def,
            }
            _agent_extras(raw_agent, agent_path, agent)
            grants, permissions = _resolve_agent_grants(name, agent, roles_by_name)
            agent["tool_rules"] = grants
            agent["permissions"] = permissions
            agent["identity"] = {
                "client_id_prefix": shared["client_id_prefix"],
                "claim_namespace": shared["claim_namespace"],
                "gateway_audience": shared["gateway_audience"],
                "executor_role": execution_role,
                "service_targets": [target_def],
                "tool_rules": grants,
            }
            agent["legacy_compat"] = False
            agents.append(agent)

        realms.append({
            "name": name,
            "execution_role": execution_role,
            "service_targets": targets,
            "roles": roles,
            "agents": agents,
        })

    flat_agents = []
    for realm in realms:
        flat_agents.extend(realm["agents"])
    return {
        "schema": SCHEMA,
        "legacy": False,
        "shared": shared,
        "realms": realms,
        "agents": flat_agents,
    }


def _normalize_llm(raw_llm, model):
    """Validate the opt-in multi-alias model entitlement contract.

    The input is deny-by-default: only exact realm + alias + specialized role
    + per-agent client entries grant a specialized model. A client may appear
    in any number of grants and a specialized role may authorize any number of
    aliases. Each grant selects whether its clients retain the generated
    ``default`` alias (``default_access: retain``) or lose it (the default,
    ``revoke``). The ``default`` alias is never accepted as an input alias.
    """
    path = "llm"
    if raw_llm is None:
        raw_llm = {}
    raw_llm = _mapping(raw_llm, path)
    _unknown_keys(raw_llm, LLM_KEYS, path)
    enabled = raw_llm.get("enabled", False)
    if not isinstance(enabled, bool):
        _fail(f"{path}.enabled", "must be a boolean")
    raw_grants = raw_llm.get("model_grants", [])
    raw_grants = _list(raw_grants, f"{path}.model_grants")

    realms = {realm["name"]: realm for realm in model["realms"]}
    clients_by_realm = {}
    for realm in model["realms"]:
        clients_by_realm[realm["name"]] = {
            model["shared"]["client_id_prefix"] + agent["agent_id"]: agent
            for agent in realm["agents"]
        }

    grants = []
    seen_realm_alias = set()
    for index, raw_grant in enumerate(raw_grants):
        grant_path = f"{path}.model_grants[{index}]"
        raw_grant = _mapping(raw_grant, grant_path)
        _unknown_keys(raw_grant, LLM_GRANT_KEYS, grant_path)
        realm_name = _non_empty(raw_grant.get("realm"), f"{grant_path}.realm")
        if realm_name not in realms:
            _fail(f"{grant_path}.realm", f"unknown realm {realm_name!r}")
        realm = realms[realm_name]
        alias = _ident(raw_grant.get("alias"), f"{grant_path}.alias")
        if alias == DEFAULT_MODEL_ALIAS:
            _fail(f"{grant_path}.alias", "'default' is reserved for the generated default grant")
        if (realm_name, alias) in seen_realm_alias:
            _fail(f"{grant_path}.alias", f"duplicate model grant for {realm_name!r}/{alias!r}")
        seen_realm_alias.add((realm_name, alias))
        default_access = raw_grant.get("default_access", "revoke")
        if not isinstance(default_access, str) or default_access not in LLM_DEFAULT_ACCESS_VALUES:
            _fail(f"{grant_path}.default_access", "must be 'retain' or 'revoke'")
        role_name = _ident(raw_grant.get("specialized_role"), f"{grant_path}.specialized_role")
        roles_by_name = {role["name"]: role for role in realm["roles"]}
        if role_name not in roles_by_name:
            _fail(f"{grant_path}.specialized_role", f"unknown role {role_name!r} in realm {realm_name!r}")
        if role_name == realm["execution_role"]:
            _fail(
                f"{grant_path}.specialized_role",
                "specialized model role must differ from the realm execution role",
            )
        if roles_by_name[role_name]["tools"]:
            _fail(
                f"{grant_path}.specialized_role",
                "specialized model role must not grant MCP tools; role grants affect MCP only and specialized roles grant only model aliases",
            )

        raw_clients = _list(raw_grant.get("clients"), f"{grant_path}.clients")
        if not raw_clients:
            _fail(f"{grant_path}.clients", "must list explicit enrolled per-agent clients")
        resolved_clients = []
        seen_local = set()
        for client_index, client_id in enumerate(raw_clients):
            client_id = _non_empty(client_id, f"{grant_path}.clients[{client_index}]")
            if client_id in seen_local:
                _fail(f"{grant_path}.clients[{client_index}]", f"duplicate client {client_id!r}")
            seen_local.add(client_id)
            if client_id not in clients_by_realm[realm_name]:
                _fail(
                    f"{grant_path}.clients[{client_index}]",
                    f"unknown client {client_id!r} in realm {realm_name!r}",
                )
            agent = clients_by_realm[realm_name][client_id]
            if role_name not in agent["roles"]:
                _fail(
                    f"{grant_path}.clients[{client_index}]",
                    f"client {client_id!r} does not hold specialized role {role_name!r}",
                )
            resolved_clients.append({"agent_id": agent["agent_id"], "client_id": client_id})
        grants.append({
            "realm": realm_name,
            "alias": alias,
            "specialized_role": role_name,
            "default_access": default_access,
            "clients": resolved_clients,
        })

    registered_by_realm = {name: set() for name in realms}
    for grant in grants:
        registered_by_realm[grant["realm"]].add(grant["specialized_role"])
    grants_by_client = {}
    for grant in grants:
        for client in grant["clients"]:
            grants_by_client.setdefault((grant["realm"], client["client_id"]), []).append(grant)
    managed_aliases = sorted({DEFAULT_MODEL_ALIAS} | {grant["alias"] for grant in grants}) if enabled else []

    if not enabled:
        return {
            "enabled": False,
            "scope": LLM_SCOPE,
            "managed_aliases": [],
            "model_grants": [],
            "specialized_roles": {name: [] for name in realms},
            "agents": [
                {
                    "realm": realm["name"],
                    "agent_id": agent["agent_id"],
                    "client_id": model["shared"]["client_id_prefix"] + agent["agent_id"],
                    "enrolled": False,
                    "llm_scope": None,
                    "authorized_aliases": [],
                    "selected_alias": None,
                    "aliases": {},
                }
                for realm in model["realms"]
                for agent in realm["agents"]
            ],
        }

    agents_llm = []
    for realm in model["realms"]:
        registered = sorted(registered_by_realm[realm["name"]])
        registered_set = set(registered)
        for agent in realm["agents"]:
            client_id = model["shared"]["client_id_prefix"] + agent["agent_id"]
            agent_path = f"keycloak_realms[{realm['name']}].agents[{agent['agent_id']}]"
            client_grants = grants_by_client.get((realm["name"], client_id), [])
            if not client_grants:
                held_specialized = [role for role in agent["roles"] if role in registered_set]
                if held_specialized:
                    authorized = []
                    selected = None
                    alias_map = {}
                else:
                    authorized = [DEFAULT_MODEL_ALIAS]
                    selected = DEFAULT_MODEL_ALIAS
                    alias_map = {
                        DEFAULT_MODEL_ALIAS: {
                            "required_roles": [],
                            "forbidden_roles": registered,
                        }
                    }
            else:
                access_values = {grant["default_access"] for grant in client_grants}
                if len(access_values) > 1:
                    _fail(agent_path, "conflicting default_access values across model grants")
                retain_default = "retain" in access_values
                specialized_aliases = sorted({grant["alias"] for grant in client_grants})
                granted_roles = sorted({grant["specialized_role"] for grant in client_grants})
                forbidden_roles = sorted(role for role in registered if role not in granted_roles)
                authorized = sorted(specialized_aliases + ([DEFAULT_MODEL_ALIAS] if retain_default else []))
                if DEFAULT_MODEL_ALIAS in authorized:
                    selected = DEFAULT_MODEL_ALIAS
                elif len(specialized_aliases) == 1:
                    selected = specialized_aliases[0]
                else:
                    _fail(
                        agent_path,
                        "ambiguous model selection: multiple specialized aliases without authorized default",
                    )
                alias_map = {}
                for alias in authorized:
                    if alias == DEFAULT_MODEL_ALIAS:
                        required_roles = []
                    else:
                        required_roles = sorted({
                            grant["specialized_role"] for grant in client_grants if grant["alias"] == alias
                        })
                    alias_map[alias] = {
                        "required_roles": required_roles,
                        "forbidden_roles": forbidden_roles,
                    }
            agents_llm.append({
                "realm": realm["name"],
                "agent_id": agent["agent_id"],
                "client_id": client_id,
                "enrolled": True,
                "llm_scope": LLM_SCOPE,
                "authorized_aliases": authorized,
                "selected_alias": selected,
                "aliases": alias_map,
            })
    return {
        "enabled": True,
        "scope": LLM_SCOPE,
        "managed_aliases": managed_aliases,
        "model_grants": grants,
        "specialized_roles": {name: sorted(registered_by_realm[name]) for name in realms},
        "agents": agents_llm,
    }

def _legacy_non_empty(value, field):
    if not isinstance(value, str) or value.strip() == "":
        raise ValueError(f"{field} must be a non-empty string")
    return value


def _normalize_agent_identity(identity):
    if not isinstance(identity, dict):
        raise ValueError("agent_identity must be a mapping")
    normalized = dict(identity)
    for field in ("client_id_prefix", "claim_namespace", "gateway_audience", "executor_role"):
        _legacy_non_empty(identity.get(field), f"agent_identity.{field}")

    raw_targets = identity.get("service_targets")
    if not isinstance(raw_targets, list):
        raise ValueError("agent_identity.service_targets must be a list")
    targets = []
    names = set()
    for index, target in enumerate(raw_targets):
        if not isinstance(target, dict):
            raise ValueError(f"agent_identity.service_targets[{index}] must be a mapping")
        name = _legacy_non_empty(target.get("name"), f"service_targets[{index}].name")
        if name in names:
            raise ValueError(f"duplicate service target {name}")
        names.add(name)
        service_audience = _legacy_non_empty(
            target.get("serviceAudience"), f"service_targets[{index}].serviceAudience"
        )
        scope = _legacy_non_empty(target.get("scope"), f"service_targets[{index}].scope")
        permissions = target.get("permissions")
        if not isinstance(permissions, list) or not permissions:
            raise ValueError(f"service_targets[{index}].permissions must be a non-empty list")
        permissions = [
            _legacy_non_empty(permission, f"service_targets[{index}].permissions[{p_index}]")
            for p_index, permission in enumerate(permissions)
        ]
        execution_client = target.get("executionServiceClient")
        if execution_client is None or execution_client == "":
            execution_client = f"{service_audience}-client"
        else:
            execution_client = _legacy_non_empty(
                execution_client, f"service_targets[{index}].executionServiceClient"
            )
        targets.append(
            {
                "name": name,
                "serviceAudience": service_audience,
                "scope": scope,
                "executionServiceClient": execution_client,
                "permissions": permissions,
            }
        )

    target_map = {target["name"]: set(target["permissions"]) for target in targets}
    raw_rules = identity.get("tool_rules")
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise ValueError("agent_identity.tool_rules must be a list")
    rules = []
    seen_rules = set()
    for index, rule in enumerate(raw_rules):
        if not isinstance(rule, dict):
            raise ValueError(f"tool_rules[{index}] must be a mapping")
        target = _legacy_non_empty(rule.get("target"), f"tool_rules[{index}].target")
        tool = _legacy_non_empty(rule.get("tool"), f"tool_rules[{index}].tool")
        permission = _legacy_non_empty(rule.get("permission"), f"tool_rules[{index}].permission")
        if target not in target_map:
            raise ValueError(f"tool_rules[{index}] references unknown target {target}")
        if permission not in target_map[target]:
            raise ValueError(f"tool_rules[{index}] permission {permission} is not mapped to {target}")
        key = (target, tool)
        if key in seen_rules:
            raise ValueError(f"duplicate tool rule {target}/{tool}")
        seen_rules.add(key)
        rules.append({"target": target, "tool": tool, "permission": permission})

    for target in targets:
        if any(rule["target"] == target["name"] for rule in rules):
            continue
        rules.append(
            {
                "target": target["name"],
                "tool": target["name"],
                "permission": target["permissions"][0],
            }
        )

    normalized["service_targets"] = targets
    normalized["tool_rules"] = rules
    return normalized


def _legacy_identity_input(raw_identity, require_full):
    if raw_identity is None:
        raw_identity = {}
    raw_identity = _mapping(raw_identity, "agent_identity")
    if require_full:
        merged = dict(raw_identity)
        for field in SHARED_FIELDS + ("executor_role",):
            if merged.get(field) is None or merged.get(field) == "":
                merged[field] = LEGACY_DEFAULTS[field]
        if merged.get("service_targets") is None:
            merged["service_targets"] = []
        if merged.get("tool_rules") is None:
            merged["tool_rules"] = []
        return _normalize_agent_identity(merged)

    merged = dict(LEGACY_DEFAULTS)
    merged.update(raw_identity)
    if merged.get("service_targets"):
        return _normalize_agent_identity(merged)
    for field in SHARED_FIELDS + ("executor_role",):
        _non_empty(merged.get(field), f"agent_identity.{field}")
    if not CLAIM_NAMESPACE_RE.fullmatch(merged["claim_namespace"]):
        _fail("agent_identity.claim_namespace", "must be a safe identifier")
    merged["service_targets"] = []
    merged["tool_rules"] = []
    return merged


def _normalize_legacy(inventory):
    identity = _legacy_identity_input(
        inventory.get("agent_identity"),
        require_full=bool(inventory.get("initial_agents")),
    )
    shared = _normalize_shared(identity)
    executor_role = _ident(identity.get("executor_role"), "agent_identity.executor_role")
    targets = []
    targets_by_name = {}
    scopes = set()
    audiences = set()
    for index, raw_target in enumerate(identity.get("service_targets") or []):
        target = _normalize_target(raw_target, f"agent_identity.service_targets[{index}]")
        if target["name"] in targets_by_name:
            _fail(f"agent_identity.service_targets[{index}].name", f"duplicate service target {target['name']!r}")
        if target["scope"] in scopes:
            _fail(f"agent_identity.service_targets[{index}].scope", f"duplicate scope {target['scope']!r}")
        if target["serviceAudience"] in audiences:
            _fail(f"agent_identity.service_targets[{index}].serviceAudience", f"duplicate serviceAudience {target['serviceAudience']!r}")
        scopes.add(target["scope"])
        audiences.add(target["serviceAudience"])
        targets_by_name[target["name"]] = target
        targets.append(target)

    raw_rules = identity.get("tool_rules") or []
    if not isinstance(raw_rules, list):
        _fail("agent_identity.tool_rules", "must be a list")
    rules = []
    seen_rules = set()
    for index, raw_rule in enumerate(raw_rules):
        grant = _normalize_grant(raw_rule, f"agent_identity.tool_rules[{index}]", targets_by_name)
        key = (grant["target"], grant["tool"])
        if key in seen_rules:
            _fail(f"agent_identity.tool_rules[{index}]", f"duplicate tool rule {grant['target']}/{grant['tool']}")
        seen_rules.add(key)
        rules.append(grant)

    raw_agents = inventory.get("initial_agents")
    if raw_agents is None:
        raw_agents = []
    if not isinstance(raw_agents, list):
        _fail("initial_agents", "must be a list")
    seen_agents = set()
    raw_agent_specs = []
    for index, raw_agent in enumerate(raw_agents):
        path = f"initial_agents[{index}]"
        raw_agent = _mapping(raw_agent, path)
        agent_id = _ident(raw_agent.get("agent_id"), f"{path}.agent_id")
        if agent_id in seen_agents:
            _fail(f"{path}.agent_id", f"duplicate agent {agent_id!r}")
        seen_agents.add(agent_id)
        agent_name = _non_empty(raw_agent.get("agent_name", agent_id), f"{path}.agent_name")
        target_name = _non_empty(raw_agent.get("target"), f"{path}.target")
        if target_name not in targets_by_name:
            _fail(f"{path}.target", f"unknown service target {target_name!r}")
        spec = {
            "realm": _non_empty(inventory.get("keycloak_realm", "paperclip"), "keycloak_realm"),
            "agent_id": agent_id,
            "agent_name": agent_name,
            "target": target_name,
            "target_def": targets_by_name[target_name],
        }
        _agent_extras(raw_agent, path, spec)
        raw_agent_specs.append(spec)

    realm_name = _non_empty(inventory.get("keycloak_realm", "paperclip"), "keycloak_realm")
    if not IDENT_RE.fullmatch(realm_name):
        _fail("keycloak_realm", "must match ^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

    distinct_targets = []
    for spec in raw_agent_specs:
        if spec["target"] not in distinct_targets:
            distinct_targets.append(spec["target"])

    def rules_for_target(target_name):
        return [dict(rule) for rule in rules if rule["target"] == target_name]

    description = "Agent executor role validated by the helper and Agentgateway"
    roles = [{"name": executor_role, "description": description, "tools": []}]
    agent_role_names = {}
    if len(distinct_targets) <= 1:
        roles[0]["tools"] = rules_for_target(distinct_targets[0]) if distinct_targets else []
        for spec in raw_agent_specs:
            agent_role_names[spec["agent_id"]] = [executor_role]
    else:
        for target_name in distinct_targets:
            role_name = f"{executor_role}-{target_name}"
            roles.append({
                "name": role_name,
                "description": f"Legacy tool grants for target {target_name}",
                "tools": rules_for_target(target_name),
            })
        for spec in raw_agent_specs:
            agent_role_names[spec["agent_id"]] = [executor_role, f"{executor_role}-{spec['target']}"]

    primary_target = targets[0] if targets else None
    agents = []
    for spec in raw_agent_specs:
        target_def = spec["target_def"]
        grants = rules_for_target(spec["target"])
        permissions = list(target_def["permissions"])
        spec["roles"] = agent_role_names[spec["agent_id"]]
        spec["tool_rules"] = grants
        spec["permissions"] = permissions
        spec["identity"] = {
            "client_id_prefix": shared["client_id_prefix"],
            "claim_namespace": shared["claim_namespace"],
            "gateway_audience": shared["gateway_audience"],
            "executor_role": executor_role,
            "service_targets": [target_def],
            "tool_rules": grants,
        }
        spec["legacy_compat"] = True
        agents.append(spec)

    realm = {
        "name": realm_name,
        "execution_role": executor_role,
        "service_targets": targets,
        "roles": roles,
        "agents": agents,
    }
    _ = primary_target
    return {
        "schema": SCHEMA,
        "legacy": True,
        "shared": shared,
        "realms": [realm],
        "agents": agents,
    }


def normalize_inventory(inventory):
    inventory = _mapping(inventory, "inventory")
    if "keycloak_realms" in inventory and inventory.get("keycloak_realms") is not None:
        conflicts = []
        if inventory.get("keycloak_realm") not in (None, ""):
            conflicts.append("keycloak_realm")
        if inventory.get("initial_agents"):
            conflicts.append("initial_agents")
        raw_identity = inventory.get("agent_identity")
        if isinstance(raw_identity, dict):
            for field in LEGACY_IDENTITY_FIELDS:
                if raw_identity.get(field):
                    conflicts.append(f"agent_identity.{field}")
        elif raw_identity is not None:
            _fail("agent_identity", "must be a mapping")
        if conflicts:
            _fail(
                "keycloak_realms",
                "cannot be combined with legacy enrollment field(s): " + ", ".join(conflicts),
            )
        shared = _normalize_shared(inventory.get("agent_identity"), "agent_identity")
        model = _normalize_realms_schema(inventory.get("keycloak_realms"), shared)
    else:
        model = _normalize_legacy(inventory)
    model["llm"] = _normalize_llm(inventory.get("llm"), model)
    return model


def main():
    parser = argparse.ArgumentParser()
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--inventory-b64")
    group.add_argument("--inventory")
    args = parser.parse_args()
    try:
        if args.inventory_b64 is not None:
            raw = json.loads(base64.b64decode(args.inventory_b64).decode("utf-8"))
        else:
            with open(args.inventory, encoding="utf-8") as fh:
                raw = json.load(fh)
        normalized = normalize_inventory(raw)
    except Exception as exc:
        print(f"realms_normalization=fail reason={exc}", file=sys.stderr)
        return 2
    print("realms_normalization=ok " + json.dumps(normalized, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
