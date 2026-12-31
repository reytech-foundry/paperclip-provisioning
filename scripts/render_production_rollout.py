#!/usr/bin/env python3
"""Render the production rollout package for a supplied disposable host.

Reads a production inventory fragment, normalizes the declarative realm model
with the reviewed provisioning code, renders the feature-on configuration at
the canonical provider URLs (no fake overrides), and emits sanitized hashes and
semantic diffs. It never reads vault values or writes secret values.

While readiness inputs are pending the template contains explicit PENDING
markers. Rendering such a template requires --allow-pending and is recorded as
a structural template render; a final production render must have no PENDING
values.
"""
import argparse
import copy
import hashlib
import importlib.util
import json
import re
import sys
from pathlib import Path

import yaml
from jinja2 import Environment, pass_context

ROOT = Path(__file__).resolve().parent.parent


def ansible_bool(value):
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def ansible_to_json(value):
    return json.dumps(value)


def ansible_regex_replace(value, pattern, replacement=""):
    return re.sub(pattern, replacement, str(value))


def ansible_combine(*dicts):
    merged = {}
    for item in dicts:
        merged.update(item or {})
    return merged


def ansible_zip(*iterables):
    return list(zip(*iterables))


def ansible_extract(key, container, *morekeys):
    value = container[key]
    for extra in morekeys:
        value = value[extra]
    return value


@pass_context
def ansible_lookup(context, plugin, *terms, **kwargs):
    if plugin != "vars":
        raise ValueError("unsupported lookup: " + str(plugin))
    default = kwargs.get("default", "")
    values = [context.get(term, default) for term in terms]
    if kwargs.get("wantlist", False):
        return values
    return ",".join(str(value) for value in values)


ENV = Environment(trim_blocks=True, lstrip_blocks=False)
ENV.filters["bool"] = ansible_bool
ENV.filters["to_json"] = ansible_to_json
ENV.filters["regex_replace"] = ansible_regex_replace
ENV.filters["combine"] = ansible_combine
ENV.filters["zip"] = ansible_zip
ENV.filters["extract"] = ansible_extract
ENV.globals["lookup"] = ansible_lookup


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def resolve_strings(values):
    resolved = dict(values)
    resolved["vars"] = resolved
    for _ in range(10):
        changed = False
        for key, value in list(resolved.items()):
            if key == "vars":
                continue
            if isinstance(value, str) and ("{{" in value or "{%" in value):
                try:
                    rendered = ENV.from_string(value).render(**resolved)
                    parsed = yaml.safe_load(rendered)
                except Exception:
                    continue
                if parsed != value:
                    resolved[key] = parsed
                    changed = True
        if not changed:
            break
    return resolved


def build_context(inventory_vars):
    lock = load_yaml(ROOT / "components.lock.yml")
    ctx = {"components_lock": lock}
    for defaults_path in sorted((ROOT / "roles").glob("*/defaults/main.yml")):
        if defaults_path.parts[-3].startswith(("geerlingguy.", "nginxinc.")):
            continue
        data = load_yaml(defaults_path) or {}
        for key, value in data.items():
            ctx.setdefault(key, value)
    ctx.update(inventory_vars)
    return resolve_strings(ctx)


def render_template(role, name, ctx, **overrides):
    merged = dict(ctx)
    merged.update(overrides)
    path = ROOT / "roles" / role / "templates" / name
    return ENV.from_string(path.read_text(encoding="utf-8")).render(**merged)


def sha256_text(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def semantic_hash(obj):
    return hashlib.sha256(
        json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def load_normalize():
    path = ROOT / "roles/podman_environment/files/normalize_realms.py"
    spec = importlib.util.spec_from_file_location("production_rollout_normalize_realms", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["production_rollout_normalize_realms"] = module
    spec.loader.exec_module(module)
    return module


def find_pending(value, path="inventory"):
    found = []
    if isinstance(value, dict):
        for key, item in value.items():
            found.extend(find_pending(item, f"{path}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            found.extend(find_pending(item, f"{path}[{index}]"))
    elif isinstance(value, str) and "PENDING" in value:
        found.append(path)
    return found


def diff_paths(left, right, prefix=""):
    differences = []
    if isinstance(left, dict) and isinstance(right, dict):
        for key in sorted(set(left) | set(right)):
            path = f"{prefix}.{key}" if prefix else key
            if key not in left or key not in right:
                differences.append(path)
            else:
                differences.extend(diff_paths(left[key], right[key], path))
    elif isinstance(left, list) and isinstance(right, list):
        if len(left) != len(right):
            differences.append(prefix or "<root>")
        else:
            for index, (l_item, r_item) in enumerate(zip(left, right)):
                differences.extend(diff_paths(l_item, r_item, f"{prefix}[{index}]"))
    elif left != right:
        differences.append(prefix or "<root>")
    return differences


def render_agent_artifacts(model, ctx, enabled=True):
    artifacts = {}
    for agent in model["agents"]:
        agent_id = agent["agent_id"]
        opencode = render_template(
            "podman_environment",
            "opencode.json.j2",
            ctx,
            keycloak_realms_model=model,
            item=agent,
            letsencrypt_environment=ctx.get("letsencrypt_environment", "staging"),
        )
        bridge = render_template(
            "podman_environment",
            "bridge.json.j2",
            ctx,
            keycloak_realms_model=model,
            item={**agent, "kid": "PENDING_AGENT_KID", "identity": agent["identity"]},
            agentgateway_domain=ctx["agentgateway_domain"],
        )
        artifacts[agent_id] = {
            "opencode": json.loads(opencode),
            "bridge": json.loads(bridge),
            "opencode_sha256": sha256_text(opencode),
            "bridge_sha256": sha256_text(bridge),
        }
    initial = render_template(
        "podman_environment",
        "initial-agents.json.j2",
        ctx,
        keycloak_realms_model=model,
    )
    artifacts["_initial_agents"] = {
        "document": json.loads(initial),
        "sha256": sha256_text(initial),
    }
    return artifacts


def render_evidence(inventory_path, allow_pending=False):
    inventory = load_yaml(inventory_path)
    vars_ = dict(inventory["all"]["vars"])
    # Placeholder vault values let the convention resolver derive env variable
    # names; values are never recorded or hashed.
    vars_.setdefault("opencode_moonshot_token", "__PENDING_VAULT_VALUE__")
    vars_.setdefault("opencode_deepseek_token", "__PENDING_VAULT_VALUE__")
    pending = find_pending(inventory)
    if pending and not allow_pending:
        raise SystemExit(
            "production_render: inventory still contains PENDING readiness placeholders "
            f"({len(pending)} paths); fill readiness inputs or pass --allow-pending for a structural template render"
        )

    ctx = build_context(vars_)
    normalize = load_normalize()
    model = normalize.normalize_inventory(vars_)
    disabled_vars = copy.deepcopy(vars_)
    disabled_vars["llm"] = {"enabled": False, "model_grants": []}
    disabled_model = normalize.normalize_inventory(disabled_vars)
    disabled_ctx = build_context(disabled_vars)

    # Feature-on canonical (real) Agentgateway configuration.
    real_gateway_text = render_template(
        "agentgateway", "config.yaml.j2", ctx, keycloak_realms_model=model
    )
    real_gateway = yaml.safe_load(real_gateway_text)
    fake_gateway_text = render_template(
        "agentgateway",
        "config.yaml.j2",
        ctx,
        keycloak_realms_model=model,
        agentgateway_llm_base_url_overrides={
            "architect": "http://127.0.0.1:3901/v1",
            "default": "http://127.0.0.1:3902/v1",
        },
    )
    fake_gateway = yaml.safe_load(fake_gateway_text)
    off_gateway_text = render_template(
        "agentgateway", "config.yaml.j2", disabled_ctx, keycloak_realms_model=disabled_model
    )
    off_gateway = yaml.safe_load(off_gateway_text)

    # Provider credential env mapping (values never rendered or hashed here).
    env_text = render_template("agentgateway", "agentgateway.env.j2", ctx, keycloak_realms_model=model)
    env_names = sorted(line.split("=", 1)[0] for line in env_text.splitlines() if line.strip())
    off_env_text = render_template(
        "agentgateway", "agentgateway.env.j2", disabled_ctx, keycloak_realms_model=disabled_model
    )
    off_env_names = sorted(line.split("=", 1)[0] for line in off_env_text.splitlines() if line.strip())

    real_agents = render_agent_artifacts(model, ctx)
    off_agents = render_agent_artifacts(disabled_model, disabled_ctx)

    environment_config = render_template(
        "podman_environment", "environment-config.json.j2", ctx, keycloak_realms_model=model
    )
    environment_config_doc = json.loads(environment_config)

    # Semantic diffs.
    real_cmp = copy.deepcopy(real_gateway)
    fake_cmp = copy.deepcopy(fake_gateway)
    real_overrides = {}
    for config in (real_cmp, fake_cmp):
        for entry in config.get("llm", {}).get("models", []):
            real_overrides.setdefault(entry["name"], {})
            if "baseUrl" in entry.get("params", {}):
                real_overrides[entry["name"]]["fake" if config is fake_cmp else "real"] = entry["params"].pop("baseUrl")
    real_vs_fake_equal_without_baseurl = real_cmp == fake_cmp

    gateway_added = sorted(set(real_gateway) - set(off_gateway))
    gateway_removed = sorted(set(off_gateway) - set(real_gateway))
    gateway_shared_keys_equal = all(
        real_gateway.get(key) == off_gateway.get(key) for key in set(real_gateway) & set(off_gateway)
    )

    opencode_diff = {}
    bridge_diff = {}
    for agent in model["agents"]:
        agent_id = agent["agent_id"]
        on_oc = real_agents[agent_id]["opencode"]
        off_oc = off_agents[agent_id]["opencode"]
        opencode_diff[agent_id] = {
            "added_top_level": sorted(set(on_oc) - set(off_oc)),
            "removed_top_level": sorted(set(off_oc) - set(on_oc)),
            "mcp_identical": on_oc.get("mcp") == off_oc.get("mcp"),
        }
        on_bridge = real_agents[agent_id]["bridge"]
        off_bridge = off_agents[agent_id]["bridge"]
        bridge_diff[agent_id] = {
            "added_top_level": sorted(set(on_bridge) - set(off_bridge)),
            "removed_top_level": sorted(set(off_bridge) - set(on_bridge)),
            "unchanged_without_llm": {k: v for k, v in on_bridge.items() if k != "llm"}
            == {k: v for k, v in off_bridge.items() if k != "llm"},
        }

    on_initial = real_agents["_initial_agents"]["document"]
    off_initial = off_agents["_initial_agents"]["document"]
    initial_ids = [item.get("agent_id") for item in on_initial]
    initial_diff = {
        "entries": len(on_initial),
        "opencode_models": {
            item.get("agent_id"): item.get("opencode_model") for item in on_initial
        },
        "unchanged_without_opencode_model": [
            {k: v for k, v in item.items() if k != "opencode_model"} for item in on_initial
        ]
        == off_initial,
        "ids": initial_ids,
    }

    lock = load_yaml(ROOT / "components.lock.yml")
    adapter = lock["components"]["adapter"]
    helper = lock["components"]["helper"]
    registry = load_yaml(ROOT / "docs/model-routing-registry.yml")

    per_agent_summary = {}
    for agent in model["agents"]:
        agent_id = agent["agent_id"]
        per_agent_summary[agent_id] = {
            "opencode_sha256": real_agents[agent_id]["opencode_sha256"],
            "bridge_sha256": real_agents[agent_id]["bridge_sha256"],
            "selected_alias": next(
                (item["selected_alias"] for item in model["llm"]["agents"] if item["agent_id"] == agent_id),
                None,
            ),
        }

    evidence = {
        "schema": "paperclip-provisioning-production-rollout-render/v1",
        "status": "pending-readiness-inputs" if pending else "final",
        "inventory_path": str(Path(inventory_path).resolve().relative_to(ROOT.resolve())),
        "inventory_sha256": sha256_text(Path(inventory_path).read_text(encoding="utf-8")),
        "pending_placeholder_count": len(pending),
        "pending_placeholder_paths": pending,
        "render_mode": "structural-template-render" if pending else "real-production-render",
        "real_provider_overrides": {},
        "lock": {
            "release": lock["release"],
            "components_lock_sha256": sha256_text((ROOT / "components.lock.yml").read_text(encoding="utf-8")),
            "adapter_version": adapter["version"],
            "adapter_release_tag": adapter["release_tag"],
            "helper_version": helper["version"],
            "runtime_image": adapter["runtime_image"]["repository"] + "@" + adapter["runtime_image"]["digest"],
            "runtime_image_tag": adapter["runtime_image"]["tag"],
            "runtime_image_platform": adapter["runtime_image"]["platform"],
            "adapter_provenance_attestation_url": adapter["provenance"]["attestation_url"],
            "runtime_image_provenance_attestation_url": adapter["runtime_image"]["provenance_attestation_url"],
            "agentgateway_version": lock["compatible"]["agentgateway"],
            "opencode_version": lock["compatible"]["opencode"],
            "node_version": lock["compatible"]["node"],
            "keycloak_image": lock["compatible"]["keycloak_image"],
        },
        "registry": {
            "schema": registry["schema"],
            "aliases": [item["alias"] for item in registry["aliases"]],
            "paths": [f"{item['method']} {item['path']}" for item in registry["public_paths"]],
            "registry_sha256": sha256_text((ROOT / "docs/model-routing-registry.yml").read_text(encoding="utf-8")),
        },
        "rendered": {
            "agentgateway_config_sha256": sha256_text(real_gateway_text),
            "agentgateway_config_semantic_sha256": semantic_hash(real_gateway),
            "feature_off_agentgateway_config_sha256": sha256_text(off_gateway_text),
            "per_agent": per_agent_summary,
            "initial_agents_sha256": real_agents["_initial_agents"]["sha256"],
            "environment_config_sha256": sha256_text(environment_config),
            "environment_config_image": environment_config_doc.get("image"),
        },
        "gateway_env": {
            "feature_on_variable_names": env_names,
            "feature_off_variable_names": off_env_names,
            "values_hashed_or_recorded": False,
        },
        "semantic_diff": {
            "feature_on_vs_feature_off_gateway": {
                "only_in_feature_on_top_level": gateway_added,
                "only_in_feature_off_top_level": gateway_removed,
                "shared_top_level_equal": gateway_shared_keys_equal,
                "mcp_identical": real_gateway.get("mcp") == off_gateway.get("mcp"),
            },
            "real_vs_fake_gateway": {
                "equal_after_removing_base_url_overrides": real_vs_fake_equal_without_baseurl,
                "base_url_differences": real_overrides,
                "real_render_has_no_fake_endpoint": all(
                    "127.0.0.1" not in str(entry.get("params", {}).get("baseUrl", ""))
                    and "localhost" not in str(entry.get("params", {}).get("baseUrl", ""))
                    and ":3901" not in str(entry.get("params", {}).get("baseUrl", ""))
                    and ":3902" not in str(entry.get("params", {}).get("baseUrl", ""))
                    for entry in real_gateway.get("llm", {}).get("models", [])
                ),
            },
            "feature_on_vs_feature_off_opencode": opencode_diff,
            "feature_on_vs_feature_off_bridge": bridge_diff,
            "feature_on_vs_feature_off_initial_agents": initial_diff,
        },
        "rendered_models": {
            "aliases": [entry["name"] for entry in real_gateway.get("llm", {}).get("models", [])],
            "providers": {
                entry["name"]: {
                    "provider": entry.get("provider"),
                    "model": entry.get("params", {}).get("model"),
                    "base_url": entry.get("params", {}).get("baseUrl"),
                    "api_key_ref": entry.get("params", {}).get("apiKey"),
                }
                for entry in real_gateway.get("llm", {}).get("models", [])
            },
        },
    }
    return evidence


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--inventory",
        default=str(ROOT / "docs/production-rollout/inventory-fragment.yml"),
        help="production inventory fragment YAML",
    )
    parser.add_argument("--allow-pending", action="store_true")
    parser.add_argument("--out")
    args = parser.parse_args()
    evidence = render_evidence(Path(args.inventory), allow_pending=args.allow_pending)
    text = json.dumps(evidence, indent=2, sort_keys=True) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
