#!/usr/bin/env python3
"""Render the reviewed production rollout package from a non-secret binding.

The binding file replaces the placeholders in
docs/production-rollout/production-binding.template.json with the supplied
production host, realm and enrolled-agent facts recorded on REYA-442. It must
never contain credential values. This script is deterministic, read-only with
respect to any host, and writes only local package artifacts:

  inventory-fragment.yml
  migration-map.json
  render-real.yaml
  render-fake.yaml
  render-evidence.json

It reuses the same normalize_realms.py validator and template renderer as the
host-free checks, so the rendered config matches the installation path.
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
BINDING_SCHEMA = "paperclip-provisioning-production-binding/v1"
EVIDENCE_SCHEMA = "paperclip-provisioning-production-render-evidence/v1"
FAKE_OVERRIDES = {
    "architect": "http://127.0.0.1:3901/v1",
    "default": "http://127.0.0.1:3902/v1",
}
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MODEL_RE = re.compile(r"^[^/\s]+/\S+$")
SECRET_VALUE_RE = re.compile(
    r"sk-[A-Za-z0-9]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
)
SECRET_KEY_RE = re.compile(r"(secret|password|token|api[_-]?key|private[_-]?key)", re.I)
ALLOWED_ROOT = {"schema", "host", "realm"}
ALLOWED_HOST = {
    "address",
    "ansible_user",
    "ssh_private_key_file",
    "paperclip_domain",
    "keycloak_domain",
    "agentgateway_domain",
    "letsencrypt_environment",
    "agentgateway_audience",
    "client_id_prefix",
    "claim_namespace",
}
ALLOWED_REALM = {"name", "execution_role", "service_targets", "roles", "agents"}
ALLOWED_AGENT = {
    "agent_id",
    "agent_slug",
    "paperclip_agent_id",
    "agent_name",
    "client_id",
    "target",
    "roles",
    "prior_model",
}


def fail(message):
    raise SystemExit("production_package: " + message)


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path):
    return sha256_bytes(Path(path).read_bytes())


def normalize_binding(raw):
    if not isinstance(raw, dict):
        fail("binding must be a JSON object")
    unknown = sorted(set(raw) - ALLOWED_ROOT)
    if unknown:
        fail("binding has unknown field(s): " + ", ".join(unknown))
    if raw.get("schema") != BINDING_SCHEMA:
        fail(f"binding schema must be {BINDING_SCHEMA}")
    host = raw.get("host")
    if not isinstance(host, dict):
        fail("host must be an object")
    unknown = sorted(set(host) - ALLOWED_HOST)
    if unknown:
        fail("host has unknown field(s): " + ", ".join(unknown))
    for field in ("address", "ansible_user", "paperclip_domain", "keycloak_domain",
                  "agentgateway_domain", "agentgateway_audience", "client_id_prefix",
                  "claim_namespace"):
        if not isinstance(host.get(field), str) or not host[field].strip():
            fail(f"host.{field} must be a non-empty string")
    if host.get("letsencrypt_environment") not in ("staging", "production"):
        fail("host.letsencrypt_environment must be staging or production")
    if "<" in host["address"] or ">" in host["address"]:
        fail("host.address still contains a placeholder")
    realm = raw.get("realm")
    if not isinstance(realm, dict):
        fail("realm must be an object")
    unknown = sorted(set(realm) - ALLOWED_REALM)
    if unknown:
        fail("realm has unknown field(s): " + ", ".join(unknown))
    for field in ("name", "execution_role"):
        if not isinstance(realm.get(field), str) or not realm[field].strip():
            fail(f"realm.{field} must be a non-empty string")
    if not isinstance(realm.get("service_targets"), list) or not realm["service_targets"]:
        fail("realm.service_targets must be a non-empty list")
    if not isinstance(realm.get("roles"), list) or not realm["roles"]:
        fail("realm.roles must be a non-empty list")
    if not isinstance(realm.get("agents"), list) or not realm["agents"]:
        fail("realm.agents must be a non-empty list")

    seen_ids = set()
    seen_clients = set()
    seen_slugs = set()
    architects = []
    for item in realm["agents"]:
        if not isinstance(item, dict):
            fail("realm.agents entries must be objects")
        unknown = sorted(set(item) - ALLOWED_AGENT)
        if unknown:
            fail("realm.agents entry has unknown field(s): " + ", ".join(unknown))
        agent_id = item.get("agent_id")
        slug = item.get("agent_slug")
        paperclip_id = item.get("paperclip_agent_id")
        client_id = item.get("client_id")
        if not isinstance(agent_id, str) or not slug or not SLUG_RE.fullmatch(slug):
            fail("each agent needs a valid agent_id and agent_slug")
        if agent_id in seen_ids:
            fail(f"duplicate agent_id {agent_id!r}")
        seen_ids.add(agent_id)
        if slug in seen_slugs:
            fail(f"duplicate agent_slug {slug!r}")
        seen_slugs.add(slug)
        if not isinstance(paperclip_id, str) or not UUID_RE.fullmatch(paperclip_id):
            fail(f"agent {agent_id} paperclip_agent_id must be a Paperclip UUID")
        expected_client = host["client_id_prefix"] + agent_id
        if client_id != expected_client:
            fail(f"agent {agent_id} client_id must be {expected_client!r} (prefix + agent_id)")
        if client_id in seen_clients:
            fail(f"duplicate client_id {client_id!r}")
        seen_clients.add(client_id)
        prior = item.get("prior_model")
        if not isinstance(prior, str) or not MODEL_RE.fullmatch(prior):
            fail(f"agent {agent_id} prior_model must be a provider/model string")
        roles = item.get("roles")
        if not isinstance(roles, list) or not roles:
            fail(f"agent {agent_id} roles must be a non-empty list")
        if realm["execution_role"] not in roles:
            fail(f"agent {agent_id} roles must include {realm['execution_role']!r}")
        if "architect" in roles:
            architects.append(item)
        if not isinstance(item.get("agent_name"), str) or not item["agent_name"].strip():
            fail(f"agent {agent_id} agent_name must be a non-empty string")
        if not isinstance(item.get("target"), str) or not item["target"].strip():
            fail(f"agent {agent_id} target must be a non-empty string")
    if len(architects) != 1:
        fail("exactly one enrolled agent (the CTO identity) must hold the architect role")
    architect_roles = [r for r in realm["roles"] if isinstance(r, dict) and r.get("name") == "architect"]
    if len(architect_roles) != 1:
        fail("realm.roles must declare exactly one architect role")
    if architect_roles[0].get("tools"):
        fail("the architect role must not grant MCP tools")
    return raw, host, realm, architects[0]


def scan_for_secrets(value, path="binding"):
    if isinstance(value, dict):
        for key, child in value.items():
            if key != "ssh_private_key_file" and SECRET_KEY_RE.search(str(key)):
                fail(f"{path}.{key} looks like a credential field; use aliases only")
            scan_for_secrets(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            scan_for_secrets(child, f"{path}[{index}]")
    elif isinstance(value, str) and SECRET_VALUE_RE.search(value):
        fail(f"{path} contains secret-like material")


def inventory_fragment(host, realm, cto):
    agents = []
    for item in realm["agents"]:
        agents.append({
            "agent_id": item["agent_id"],
            "agent_name": item["agent_name"],
            "paperclip_agent_id": item["paperclip_agent_id"],
            "target": item["target"],
            "roles": list(item["roles"]),
        })
    doc = {
        "keycloak_realms": [{
            "name": realm["name"],
            "execution_role": realm["execution_role"],
            "service_targets": realm["service_targets"],
            "roles": realm["roles"],
            "agents": agents,
        }],
        "llm": {
            "enabled": True,
            "model_grants": [{
                "realm": realm["name"],
                "alias": "architect",
                "specialized_role": "architect",
                "clients": [cto["client_id"]],
            }],
        },
    }
    comments = [
        "# Production inventory fragment (bound from a non-secret binding file).",
        f"# Host: {host['address']} | Realm: {realm['name']}",
        "# Exact enrolled per-agent client IDs (derived from client_id_prefix + agent_id):",
    ]
    for item in realm["agents"]:
        marker = " [architect]" if item is cto else " [default]"
        comments.append(f"#   {item['agent_id']}: {item['client_id']}{marker}")
    comments.append("# Merge into the supplied host inventory; never place credential values here.")
    return "\n".join(comments) + "\n" + yaml.safe_dump(doc, sort_keys=False, allow_unicode=True)


def migration_map(realm, cto):
    entries = []
    for item in realm["agents"]:
        entries.append({
            "agent_id": item["paperclip_agent_id"],
            "agent_slug": item["agent_slug"],
            "from": item["prior_model"],
            "to": "agentgateway/architect" if item is cto else "agentgateway/default",
        })
    return {"schema": "paperclip-provisioning-model-migration/v1", "entries": entries}


def render_hashes(text, parsed):
    return {
        "raw_sha256": sha256_bytes(text.encode("utf-8")),
        "pyyaml_sha256": sha256_bytes(yaml.safe_dump(parsed, sort_keys=True).encode("utf-8")),
        "canonical_json_sha256": sha256_bytes(json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")),
    }


def semantic_diff(real, fake):
    differences = []
    def walk(a, b, path):
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b)):
                walk(a.get(key), b.get(key), f"{path}.{key}" if path else key)
        elif isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
            for index, (left, right) in enumerate(zip(a, b)):
                walk(left, right, f"{path}[{index}]")
        elif a != b:
            differences.append({"path": path, "real": a, "fake": b})
    walk(real, fake, "")
    return differences


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binding", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--label", default="")
    args = parser.parse_args()

    binding_path = Path(args.binding)
    try:
        raw = json.loads(binding_path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail(f"cannot read binding: {exc}")
    scan_for_secrets(raw)
    raw, host, realm, cto = normalize_binding(raw)

    normalize_realms = load_module("production_package_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
    renderer = load_module("production_package_renderer", "tests/disabled_features_test.py")
    migration = load_module("production_package_migration", "roles/podman_environment/files/migrate_agent_models.py")

    fragment_text = inventory_fragment(host, realm, cto)
    fragment_path = Path(args.out) / "inventory-fragment.yml"
    fragment_path.parent.mkdir(parents=True, exist_ok=True)
    fragment_path.write_text(fragment_text, encoding="utf-8")
    fragment_doc = yaml.safe_load(fragment_text)

    inventory_input = {
        "keycloak_realms": fragment_doc["keycloak_realms"],
        "llm": fragment_doc["llm"],
        "agent_identity": {
            "client_id_prefix": host["client_id_prefix"],
            "claim_namespace": host["claim_namespace"],
            "gateway_audience": host["agentgateway_audience"],
        },
    }
    try:
        model = normalize_realms.normalize_inventory(inventory_input)
    except ValueError as exc:
        fail(f"normalized realm validation failed: {exc}")

    domain_overrides = {
        "keycloak_domain": host["keycloak_domain"],
        "agentgateway_domain": host["agentgateway_domain"],
        "paperclip_domain": host["paperclip_domain"],
        "agentgateway_audience": host["agentgateway_audience"],
    }
    real_text, _ = renderer.render(
        "agentgateway", "config.yaml.j2", {"keycloak_realms_model": model, **domain_overrides}
    )
    real = yaml.safe_load(real_text)
    fake_text, _ = renderer.render(
        "agentgateway",
        "config.yaml.j2",
        {
            "keycloak_realms_model": model,
            "agentgateway_llm_base_url_overrides": dict(FAKE_OVERRIDES),
            **domain_overrides,
        },
    )
    fake = yaml.safe_load(fake_text)
    disabled_model = normalize_realms.normalize_inventory({
        **inventory_input,
        "llm": {"enabled": False, "model_grants": []},
    })
    disabled_text, _ = renderer.render(
        "agentgateway", "config.yaml.j2", {"keycloak_realms_model": disabled_model, **domain_overrides}
    )
    disabled = yaml.safe_load(disabled_text)

    expected_aliases = ["architect", "default"]
    models = {entry["name"]: entry for entry in real.get("llm", {}).get("models", [])}
    if list(models) != expected_aliases:
        fail(f"rendered alias set is {list(models)}, expected {expected_aliases}")
    if models["architect"]["params"].get("model") != "kimi-k3.1-pro":
        fail("architect model mismatch")
    if models["architect"]["params"].get("baseUrl") != "https://api.moonshot.ai/v1":
        fail("architect baseUrl mismatch")
    if models["architect"]["params"].get("apiKey") != "$MOONSHOT_API_KEY":
        fail("architect apiKey must reference MOONSHOT_API_KEY only")
    if models["default"]["params"].get("model") != "deepseek-flash":
        fail("default model mismatch")
    if "baseUrl" in models["default"]["params"]:
        fail("real default render must keep the native DeepSeek base URL (no baseUrl override)")
    if models["default"]["params"].get("apiKey") != "$DEEPSEEK_API_KEY":
        fail("default apiKey must reference DEEPSEEK_API_KEY only")
    if "llm" in disabled:
        fail("feature-off render unexpectedly contains an llm section")
    if "apiKey" in disabled_text or "MOONSHOT_API_KEY" in disabled_text or "DEEPSEEK_API_KEY" in disabled_text:
        fail("feature-off render leaked provider references")
    differences = semantic_diff(real, fake)
    allowed_paths = {
        "llm.models[0].params.baseUrl",
        "llm.models[1].params.baseUrl",
    }
    if {d["path"] for d in differences} != allowed_paths:
        fail("fake/real semantic diff is not limited to the two baseUrl overrides: " + repr(differences))
    expected_diff = [
        {"path": "llm.models[0].params.baseUrl", "real": "https://api.moonshot.ai/v1", "fake": FAKE_OVERRIDES["architect"]},
        {"path": "llm.models[1].params.baseUrl", "real": None, "fake": FAKE_OVERRIDES["default"]},
    ]
    if differences != expected_diff:
        fail("unexpected semantic diff values: " + repr(differences))

    migration_doc = migration_map(realm, cto)
    migration_path = Path(args.out) / "migration-map.json"
    migration_path.write_text(json.dumps(migration_doc, indent=2) + "\n", encoding="utf-8")
    entries = migration.load_map(str(migration_path))
    if len(entries) != len(realm["agents"]):
        fail("migration map entry count mismatch")
    if any(e["to"] not in ("agentgateway/architect", "agentgateway/default") for e in entries):
        fail("migration map contains an unapproved target selection")
    if [e["to"] for e in entries].count("agentgateway/architect") != 1:
        fail("migration map must map exactly one identity to agentgateway/architect")

    real_path = Path(args.out) / "render-real.yaml"
    fake_path = Path(args.out) / "render-fake.yaml"
    disabled_path = Path(args.out) / "render-feature-off.yaml"
    real_path.write_text(real_text, encoding="utf-8")
    fake_path.write_text(fake_text, encoding="utf-8")
    disabled_path.write_text(disabled_text, encoding="utf-8")

    evidence = {
        "schema": EVIDENCE_SCHEMA,
        "label": args.label,
        "binding": {
            "path": str(binding_path),
            "sha256": sha256_file(binding_path),
        },
        "target": {
            "address": host["address"],
            "paperclip_domain": host["paperclip_domain"],
            "keycloak_domain": host["keycloak_domain"],
            "agentgateway_domain": host["agentgateway_domain"],
            "letsencrypt_environment": host["letsencrypt_environment"],
            "realm": realm["name"],
            "architect_client_id": cto["client_id"],
            "client_ids": [item["client_id"] for item in realm["agents"]],
            "agent_ids": [
                {
                    "agent_id": item["agent_id"],
                    "agent_slug": item["agent_slug"],
                    "paperclip_agent_id": item["paperclip_agent_id"],
                    "client_id": item["client_id"],
                    "from": item["prior_model"],
                    "to": "agentgateway/architect" if item is cto else "agentgateway/default",
                }
                for item in realm["agents"]
            ],
        },
        "inventory_fragment": {
            "path": fragment_path.name,
            "sha256": sha256_file(fragment_path),
        },
        "migration_map": {
            "path": migration_path.name,
            "sha256": sha256_file(migration_path),
            "schema": migration_doc["schema"],
            "entries": len(migration_doc["entries"]),
            "prior_selection_backup_schema": migration.BACKUP_SCHEMA,
            "prior_selection_backup_mode": "0600",
        },
        "renders": {
            "real": {"path": real_path.name, **render_hashes(real_text, real)},
            "fake": {"path": fake_path.name, **render_hashes(fake_text, fake)},
            "feature_off": {"path": disabled_path.name, **render_hashes(disabled_text, disabled)},
            "semantic_diff": {
                "only_model_base_url_overrides": True,
                "real_per_model_base_url": {
                    "architect": models["architect"]["params"].get("baseUrl"),
                    "default": models["default"]["params"].get("baseUrl"),
                },
                "differences": differences,
            },
        },
        "checks": {
            "realm_normalization": "ok",
            "migration_map_validation": "ok",
            "real_aliases": expected_aliases,
            "real_providers": {
                "architect": "custom/completions kimi-k3.1-pro",
                "default": "deepseek deepseek-flash native preset",
            },
            "feature_off_no_llm": True,
            "provider_keys_gateway_only_variable_names": ["$MOONSHOT_API_KEY", "$DEEPSEEK_API_KEY"],
        },
    }
    evidence_path = Path(args.out) / "render-evidence.json"
    evidence_path.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "production_package_render": "ok",
        "real_pyyaml_sha256": evidence["renders"]["real"]["pyyaml_sha256"],
        "fake_pyyaml_sha256": evidence["renders"]["fake"]["pyyaml_sha256"],
        "migration_entries": len(entries),
        "evidence": str(evidence_path),
    }, sort_keys=True))


if __name__ == "__main__":
    main()
