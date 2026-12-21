#!/usr/bin/env python3
"""Normalize and validate the declared Profile-A identity for the helper schema.

The installed keycloak-mcp-helper bridge schema requires every service target to
carry name, serviceAudience, scope, executionServiceClient and a non-empty
permissions list, and requires a non-empty toolRules list whose targets and
permissions map to those service targets. Reviewed inventories may predate
those fields, so provisioning fills the two derived defaults (a stable
executionServiceClient and a per-target default tool rule) while keeping every
explicit operator value and failing closed on malformed input.
"""
import argparse
import base64
import json
import sys


def _non_empty(value, field):
    if not isinstance(value, str) or value.strip() == "":
        raise ValueError(f"{field} must be a non-empty string")
    return value


def normalize_agent_identity(identity):
    if not isinstance(identity, dict):
        raise ValueError("agent_identity must be a mapping")
    normalized = dict(identity)
    for field in ("client_id_prefix", "claim_namespace", "gateway_audience", "executor_role"):
        _non_empty(identity.get(field), f"agent_identity.{field}")

    raw_targets = identity.get("service_targets")
    if not isinstance(raw_targets, list):
        raise ValueError("agent_identity.service_targets must be a list")
    targets = []
    names = set()
    for index, target in enumerate(raw_targets):
        if not isinstance(target, dict):
            raise ValueError(f"agent_identity.service_targets[{index}] must be a mapping")
        name = _non_empty(target.get("name"), f"service_targets[{index}].name")
        if name in names:
            raise ValueError(f"duplicate service target {name}")
        names.add(name)
        service_audience = _non_empty(
            target.get("serviceAudience"), f"service_targets[{index}].serviceAudience"
        )
        scope = _non_empty(target.get("scope"), f"service_targets[{index}].scope")
        permissions = target.get("permissions")
        if not isinstance(permissions, list) or not permissions:
            raise ValueError(f"service_targets[{index}].permissions must be a non-empty list")
        permissions = [
            _non_empty(permission, f"service_targets[{index}].permissions[{p_index}]")
            for p_index, permission in enumerate(permissions)
        ]
        execution_client = target.get("executionServiceClient")
        if execution_client is None or execution_client == "":
            execution_client = f"{service_audience}-client"
        else:
            execution_client = _non_empty(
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
        target = _non_empty(rule.get("target"), f"tool_rules[{index}].target")
        tool = _non_empty(rule.get("tool"), f"tool_rules[{index}].tool")
        permission = _non_empty(rule.get("permission"), f"tool_rules[{index}].permission")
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--identity-b64", required=True)
    args = parser.parse_args()
    try:
        raw = json.loads(base64.b64decode(args.identity_b64).decode("utf-8"))
        normalized = normalize_agent_identity(raw)
    except Exception as exc:
        print(f"identity_normalization=fail reason={exc}", file=sys.stderr)
        return 2
    print(json.dumps(normalized, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
