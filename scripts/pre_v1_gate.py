#!/usr/bin/env python3
"""Host-free pre-V-1 gate for the operator-executed disposable-host runbook.

Validates a placeholder inventory and plaintext vault template, renders the
inventory through the provisioning render path, and emits sanitized evidence.
Offline, deterministic and invented-fixture friendly; never prints values.
"""
import argparse
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PLACEHOLDER_RE = re.compile(r"^(REPLACE_WITH_[A-Z0-9_]+|REPLACE-WITH-[A-Z0-9-]+)$")
RESERVED_DOMAIN_RE = re.compile(r"^(?:[a-z0-9-]+\.)+(?:example\.com|example\.org|example\.net|invalid|test)$")
RESERVED_EMAIL_RE = re.compile(r"^[a-z0-9._+-]+@(?:[a-z0-9-]+\.)*(?:example\.com|example\.org|example\.net|invalid)$")
SECRET_PATTERNS = (
    ("private_key_block", re.compile(r"BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("provider_key", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("aws_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}")),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("command_substitution", re.compile(r"\$\s*\(")),
    ("vault_encrypted_header", re.compile(r"^\$ANSIBLE_VAULT")),
)
BASE_VAULT_KEYS = (
    "service_user_password",
    "service_user_password_salt",
    "paperclip_db_password",
    "keycloak_admin_password",
    "keycloak_db_password",
    "agentgateway_client_api_key",
)


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def is_placeholder(value):
    return isinstance(value, str) and bool(PLACEHOLDER_RE.fullmatch(value.strip()))


def is_repo_placeholder(value):
    if not isinstance(value, str):
        return False
    parts = value.strip().split("/")
    return len(parts) == 2 and all(PLACEHOLDER_RE.fullmatch(part) for part in parts)


def is_reserved_domain(value):
    return isinstance(value, str) and bool(RESERVED_DOMAIN_RE.fullmatch(value.strip()))


def is_reserved_email(value):
    return isinstance(value, str) and bool(RESERVED_EMAIL_RE.fullmatch(value.strip()))


def iter_scalars(value, path=""):
    if isinstance(value, dict):
        for key, item in value.items():
            child = f"{path}.{key}" if path else str(key)
            yield from iter_scalars(item, child)
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield from iter_scalars(item, f"{path}[{index}]")
    else:
        yield path, value


def secret_findings(document, label, check_backticks=False):
    findings = []
    for path, value in iter_scalars(document):
        if not isinstance(value, str):
            continue
        for name, pattern in SECRET_PATTERNS:
            if pattern.search(value):
                findings.append(f"{label}:{path}:{name}")
        if check_backticks and "`" in value:
            findings.append(f"{label}:{path}:command_substitution")
    return findings


def _token_env_for(name):
    return "GITHUB_" + re.sub(r"[^A-Za-z0-9]+", "_", str(name)).upper().strip("_") + "_TOKEN"


def expected_vault_keys(vars_):
    keys = set(BASE_VAULT_KEYS)
    for spec in (vars_.get("agentgateway_llm_models") or {}).values():
        if isinstance(spec, dict) and spec.get("api_key_env"):
            keys.add(str(spec["api_key_env"]).lower())
    for identity in ((vars_.get("github_review_governance") or {}).get("identities") or []):
        if not isinstance(identity, dict):
            continue
        token_env = identity.get("token_env") or _token_env_for(identity.get("name", ""))
        keys.add(str(token_env).lower())
    dumped = yaml.safe_dump(vars_)
    for match in re.finditer(r"\{\{\s*([a-z_][a-z0-9_]*)\s*\|\s*default\(", dumped):
        name = match.group(1)
        if name not in vars_:
            keys.add(name)
    return sorted(keys)


def validate_inventory(inventory_doc):
    errors = []
    if not isinstance(inventory_doc, dict) or "all" not in inventory_doc:
        return ["inventory:missing_all_group"]
    hosts = ((inventory_doc.get("all") or {}).get("hosts") or {})
    if not hosts:
        errors.append("inventory:missing_host")
    for host_name, host in hosts.items():
        if not isinstance(host, dict):
            errors.append(f"inventory:hosts.{host_name}:not_mapping")
            continue
        if not is_placeholder(host.get("ansible_host")):
            errors.append(f"inventory:hosts.{host_name}.ansible_host:not_placeholder")
        key_file = host.get("ansible_ssh_private_key_file")
        if isinstance(key_file, str) and "PRIVATE KEY" in key_file:
            errors.append(f"inventory:hosts.{host_name}.ansible_ssh_private_key_file:contains_key_material")
    vars_ = ((inventory_doc.get("all") or {}).get("vars") or {})
    if not isinstance(vars_, dict) or not vars_:
        errors.append("inventory:missing_vars")
        return errors

    for key in ("paperclip_domain", "keycloak_domain", "agentgateway_domain"):
        value = vars_.get(key)
        if not (is_placeholder(value) or is_reserved_domain(value)):
            errors.append(f"inventory:vars.{key}:not_placeholder")
    for key in ("letsencrypt_email", "paperclip_admin_email"):
        value = vars_.get(key)
        if not (is_placeholder(value) or is_reserved_email(value)):
            errors.append(f"inventory:vars.{key}:not_reserved_placeholder_email")
    company_name = vars_.get("paperclip_company_name")
    if not (is_placeholder(company_name) or (isinstance(company_name, str) and company_name.lower().startswith("example"))):
        errors.append("inventory:vars.paperclip_company_name:not_placeholder")
    if not is_placeholder(vars_.get("company_export_company_name")):
        errors.append("inventory:vars.company_export_company_name:not_placeholder")

    approval_roles = set()
    review_service_target = None
    governance = vars_.get("github_review_governance")
    if not isinstance(governance, dict):
        errors.append("inventory:vars.github_review_governance:missing")
    else:
        identities = {item.get("name"): item for item in (governance.get("identities") or []) if isinstance(item, dict)}
        kinds = {name: item.get("kind") for name, item in identities.items()}
        if "review" not in kinds or kinds.get("review") != "review":
            errors.append("governance:missing_review_identity")
        if "engineer" not in kinds or kinds.get("engineer") != "write":
            errors.append("governance:missing_write_identity")
        for name in ("review", "engineer"):
            login = (identities.get(name) or {}).get("github_login")
            if login is not None and not is_placeholder(login):
                errors.append(f"governance:identities.{name}.github_login:not_placeholder")
        roles = {item.get("name"): item for item in (governance.get("roles") or []) if isinstance(item, dict)}

        def role_caps(role_name):
            return {
                capability
                for tool in ((roles.get(role_name) or {}).get("tools") or [])
                if isinstance(tool, dict)
                for capability in (tool.get("capabilities") or [])
            }

        review_identity = identities.get("review") or {}
        write_identity = identities.get("engineer") or {}
        review_roles = [str(role_name) for role_name in (review_identity.get("roles") or [])]
        write_roles = [str(role_name) for role_name in (write_identity.get("roles") or [])]
        review_service_target = review_identity.get("service_target")
        for identity_name, identity in identities.items():
            for role_name in (identity.get("roles") or []):
                if str(role_name) not in roles:
                    errors.append(f"governance:identities.{identity_name}.roles.{role_name}:unknown_role")
        review_caps = {capability for role_name in review_roles for capability in role_caps(role_name)}
        write_caps = {capability for role_name in write_roles for capability in role_caps(role_name)}
        approval_roles = {role_name for role_name in roles if "approve" in role_caps(role_name)}
        if "approve" not in review_caps:
            errors.append("governance:review_identity:cannot_approve")
        if "approve" in write_caps:
            errors.append("governance:write_identity:has_approval_capability")
        for role_name in sorted(approval_roles - set(review_roles)):
            errors.append(f"governance:roles.{role_name}:approve_outside_review_identity")
        for identity_name, identity in identities.items():
            if identity_name == "review":
                continue
            held_roles = {str(role_name) for role_name in (identity.get("roles") or [])}
            if held_roles & approval_roles:
                errors.append(f"governance:identities.{identity_name}:holds_approval_role")
        for repo in (governance.get("repositories") or []):
            if not isinstance(repo, dict):
                errors.append("governance:repository:not_mapping")
                continue
            if not is_repo_placeholder(repo.get("name")):
                errors.append("governance:repositories.name:not_placeholder")
            if not is_placeholder(repo.get("branch")):
                errors.append("governance:repositories.branch:not_placeholder")
            if repo.get("review_identity") != "review":
                errors.append("governance:repositories.review_identity:not_review")

    assertions = vars_.get("agent_instruction_assertions") or []
    if not any(
        isinstance(item, dict)
        and (item.get("scope") or {}).get("all_agents") is True
        and (item.get("required_markers") or [])
        for item in assertions
    ):
        errors.append("inventory:instruction_assertions:missing_all_agents_marker")

    skills_count = vars_.get("company_skills_expected_count")
    if not isinstance(skills_count, int) or skills_count <= 0:
        errors.append("inventory:company_skills_expected_count:missing_positive_int")
    if vars_.get("company_skills_attach") != "all":
        errors.append("inventory:company_skills_attach:not_all")

    models = vars_.get("agentgateway_llm_models") or {}
    if "default" not in models:
        errors.append("inventory:agentgateway_llm_models:missing_default_alias")
    agent_identity = vars_.get("agent_identity") or {}
    client_prefix = agent_identity.get("client_id_prefix")
    if not isinstance(client_prefix, str) or not client_prefix:
        errors.append("inventory:agent_identity.client_id_prefix:missing")
        client_prefix = ""
    realm_roles = {}
    realm_agents = {}
    agent_records = []
    for realm in (vars_.get("keycloak_realms") or []):
        if not isinstance(realm, dict):
            continue
        realm_name = str(realm.get("name"))
        realm_roles[realm_name] = {
            str(role.get("name"))
            for role in (realm.get("roles") or [])
            if isinstance(role, dict)
        }
        realm_agents[realm_name] = {}
        for agent in (realm.get("agents") or []):
            if isinstance(agent, dict):
                agent_id = str(agent.get("agent_id"))
                roles = {str(role_name) for role_name in (agent.get("roles") or [])}
                realm_agents[realm_name][agent_id] = roles
                agent_records.append((realm_name, agent_id, str(agent.get("target")), roles))
    if not any(realm_agents.values()):
        errors.append("inventory:keycloak_realms:missing_agents")
    for realm_name, agent_id, target, roles in agent_records:
        if roles & approval_roles and target != review_service_target:
            errors.append(
                f"inventory:keycloak_realms.{realm_name}.agents.{agent_id}:approval_role_without_review_target"
            )
    grants = ((vars_.get("llm") or {}).get("model_grants") or [])
    for grant in grants:
        alias = grant.get("alias")
        if alias not in models:
            errors.append(f"inventory:llm.model_grants:{alias}:unknown_alias")
        grant_realm = str(grant.get("realm"))
        if grant_realm not in realm_roles:
            errors.append(f"inventory:llm.model_grants:{alias}:unknown_realm")
        role = grant.get("specialized_role")
        if grant_realm in realm_roles and str(role) not in realm_roles[grant_realm]:
            errors.append(f"inventory:llm.model_grants:{alias}:unknown_specialized_role")
        if grant.get("default_access") not in ("retain", "revoke"):
            errors.append(f"inventory:llm.model_grants:{alias}:invalid_default_access")
        clients = grant.get("clients") or []
        if not clients:
            errors.append(f"inventory:llm.model_grants:{alias}:no_clients")
        for client in clients:
            client_text = str(client)
            agent_id = (
                client_text[len(client_prefix):]
                if client_prefix and client_text.startswith(client_prefix)
                else None
            )
            if grant_realm in realm_agents and agent_id in realm_agents[grant_realm]:
                if str(role) not in realm_agents[grant_realm][agent_id]:
                    errors.append(f"inventory:llm.model_grants:{alias}:client_without_specialized_role")
            else:
                errors.append(f"inventory:llm.model_grants:{alias}:unknown_client")
    return errors


def validate_vault(vault_doc, inventory_vars):
    errors = []
    if not isinstance(vault_doc, dict):
        return ["vault:not_mapping"]
    expected = expected_vault_keys(inventory_vars)
    for key in expected:
        if key not in vault_doc:
            errors.append(f"vault:{key}:missing")
            continue
        value = vault_doc.get(key)
        if not is_placeholder(value):
            errors.append(f"vault:{key}:not_placeholder")
    for key, value in vault_doc.items():
        if not isinstance(value, str) or not value:
            errors.append(f"vault:{key}:empty_or_not_string")
        elif not is_placeholder(value):
            errors.append(f"vault:{key}:not_placeholder")
    return errors


def validate_documents(inventory_doc, vault_doc):
    errors = validate_inventory(inventory_doc)
    inventory_vars = (((inventory_doc or {}).get("all") or {}).get("vars") or {}) if isinstance(inventory_doc, dict) else {}
    errors.extend(validate_vault(vault_doc, inventory_vars))
    errors.extend(secret_findings(inventory_doc, "inventory"))
    errors.extend(secret_findings(vault_doc, "vault", check_backticks=True))
    return errors


def load_render_module():
    path = ROOT / "scripts/render_production_rollout.py"
    spec = importlib.util.spec_from_file_location("pre_v1_render_production_rollout", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["pre_v1_render_production_rollout"] = module
    spec.loader.exec_module(module)
    return module


def render_summary(inventory_path, inventory_vars):
    render = load_render_module()
    evidence = render.render_evidence(Path(inventory_path), allow_pending=False)
    agents = sorted(evidence["rendered"]["per_agent"].keys())
    aliases = evidence["rendered_models"]["aliases"]
    providers = {
        alias: {
            "api_key_ref": spec.get("api_key_ref"),
        }
        for alias, spec in evidence["rendered_models"]["providers"].items()
    }
    errors = []
    declared = []
    for realm in (inventory_vars.get("keycloak_realms") or []):
        declared.extend(str(agent.get("agent_id")) for agent in (realm.get("agents") or []) if isinstance(agent, dict))
    if sorted(declared) != agents:
        errors.append("render:agent_set_mismatch")
    if "default" not in aliases:
        errors.append("render:missing_default_alias")
    if not evidence["semantic_diff"]["real_vs_fake_gateway"]["equal_after_removing_base_url_overrides"]:
        errors.append("render:real_vs_fake_semantic_mismatch")
    if not evidence["semantic_diff"]["real_vs_fake_gateway"]["real_render_has_no_fake_endpoint"]:
        errors.append("render:fake_endpoint_in_real_render")
    summary = {
        "render_status": evidence["status"],
        "render_mode": evidence["render_mode"],
        "agent_count": len(agents),
        "agents": agents,
        "aliases": aliases,
        "providers": providers,
        "gateway_env_variable_names": evidence["gateway_env"]["feature_on_variable_names"],
        "environment_config_image": evidence["rendered"]["environment_config_image"],
        "semantic_checks": {
            "real_vs_fake_equal_without_base_url_overrides": evidence["semantic_diff"]["real_vs_fake_gateway"][
                "equal_after_removing_base_url_overrides"
            ],
            "real_render_has_no_fake_endpoint": evidence["semantic_diff"]["real_vs_fake_gateway"][
                "real_render_has_no_fake_endpoint"
            ],
        },
    }
    return summary, errors


def run_gate(inventory_path, vault_path, render=True):
    inventory_path = Path(inventory_path).resolve()
    vault_path = Path(vault_path).resolve()
    inventory_doc = load_yaml(inventory_path)
    vault_doc = load_yaml(vault_path)
    errors = validate_documents(inventory_doc, vault_doc)
    inventory_vars = (((inventory_doc or {}).get("all") or {}).get("vars") or {}) if isinstance(inventory_doc, dict) else {}
    expected = expected_vault_keys(inventory_vars)
    summary = None
    if not errors and render:
        try:
            summary, render_errors = render_summary(inventory_path, inventory_vars)
            errors.extend(render_errors)
        except SystemExit as exc:
            errors.append("render:failed:" + str(exc))
        except Exception as exc:
            errors.append("render:failed:" + type(exc).__name__)
    secret_names = {name for name, _ in SECRET_PATTERNS}
    secret_errors = [e for e in errors if e.rsplit(":", 1)[-1] in secret_names]
    render_errors = [e for e in errors if e.startswith("render:")]
    other_errors = [e for e in errors if e not in secret_errors and e not in render_errors]
    evidence = {
        "schema": "paperclip-provisioning-pre-v1-gate/v1",
        "status": "fail" if errors else "pass",
        "inventory_sha256": sha256_text(Path(inventory_path).read_text(encoding="utf-8")),
        "vault_template_sha256": sha256_text(Path(vault_path).read_text(encoding="utf-8")),
        "expected_vault_key_count": len(expected),
        "checks": {
            "placeholder_values": "fail" if other_errors else "pass",
            "secret_scan": "fail" if secret_errors else "pass",
            "render": "fail" if render_errors else ("skipped" if errors else "pass"),
        },
        "render": summary,
        "errors": errors,
    }
    return evidence


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--inventory", required=True)
    parser.add_argument("--vault-template", required=True)
    parser.add_argument("--out")
    args = parser.parse_args()
    evidence = run_gate(args.inventory, args.vault_template)
    text = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    if evidence["status"] != "pass":
        sys.exit(1)


if __name__ == "__main__":
    main()
