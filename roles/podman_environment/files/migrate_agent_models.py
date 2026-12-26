#!/usr/bin/env python3
"""Apply or roll back the explicit disposable-host per-agent model migration.

The reviewed map is the only way a saved Paperclip agent's model selection is
changed by provisioning. It records the expected prior model and the selected
managed alias for each explicitly listed agent, writes a prior-selection backup
before any mutation, and never modifies agents not listed in the map. Plan mode
is the default; --apply is required to PATCH saved agents.

No credential value is read, written or printed. The backup stores the prior
adapterConfig (which is expected to contain non-secret model settings only) at
mode 0600.
"""
import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAP_SCHEMA = "paperclip-provisioning-model-migration/v1"
BACKUP_SCHEMA = "paperclip-provisioning-model-migration-backup/v1"
MANAGED_MODEL_RE = re.compile(r"^agentgateway/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
MODEL_RE = re.compile(r"^[^/\s]+/\S+$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def http(method, url, token=None, body=None, expect=(200, 201)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        if exc.code in expect:
            try:
                return exc.code, (json.loads(raw) if raw else None)
            except ValueError:
                return exc.code, raw
        raise SystemExit(f"model_migration: HTTP {exc.code} {method} {url}: {raw[:300]}")


def load_map(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"model_migration: cannot read map: {exc}")
    if not isinstance(doc, dict) or doc.get("schema") != MAP_SCHEMA:
        raise SystemExit(f"model_migration: map schema must be {MAP_SCHEMA}")
    entries = doc.get("entries")
    if not isinstance(entries, list) or not entries:
        raise SystemExit("model_migration: map entries must be a non-empty list")
    seen = set()
    normalized = []
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise SystemExit(f"model_migration: entries[{index}] must be an object")
        allowed = {"agent_id", "agent_slug", "from", "to"}
        extra = sorted(set(entry) - allowed)
        if extra:
            raise SystemExit(f"model_migration: entries[{index}] has unknown field(s): {', '.join(extra)}")
        agent_id = entry.get("agent_id")
        if not isinstance(agent_id, str) or not UUID_RE.fullmatch(agent_id):
            raise SystemExit(f"model_migration: entries[{index}].agent_id must be a Paperclip UUID")
        if agent_id in seen:
            raise SystemExit(f"model_migration: duplicate agent_id {agent_id}")
        seen.add(agent_id)
        slug = entry.get("agent_slug")
        if slug is not None and (not isinstance(slug, str) or not SLUG_RE.fullmatch(slug)):
            raise SystemExit(f"model_migration: entries[{index}].agent_slug is invalid")
        prior = entry.get("from")
        if prior is not None and (not isinstance(prior, str) or not MODEL_RE.fullmatch(prior)):
            raise SystemExit(f"model_migration: entries[{index}].from must be a provider/model or null")
        target = entry.get("to")
        if not isinstance(target, str) or not MANAGED_MODEL_RE.fullmatch(target):
            raise SystemExit(
                f"model_migration: entries[{index}].to must be agentgateway/<exact-alias> matching "
                "^agentgateway/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$"
            )
        if prior == target:
            raise SystemExit(f"model_migration: entries[{index}] from and to are identical")
        normalized.append({"agent_id": agent_id, "agent_slug": slug, "from": prior, "to": target})
    return normalized


def write_backup(path, agents):
    doc = {"schema": BACKUP_SCHEMA, "createdAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "agents": agents}
    rendered = json.dumps(doc, indent=2, sort_keys=True) + "\n"
    parent = os.path.dirname(path) or "."
    os.makedirs(parent, exist_ok=True)
    tmp = f"{path}.tmp.{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(rendered)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return doc


def read_existing_backup(path):
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"model_migration: existing backup is unreadable; refusing to overwrite: {exc}")
    if (
        not isinstance(doc, dict)
        or doc.get("schema") != BACKUP_SCHEMA
        or not isinstance(doc.get("agents"), dict)
    ):
        raise SystemExit("model_migration: existing backup has an invalid schema; refusing to overwrite")
    return doc["agents"]


def preserve_backup(path, agents):
    """Record prior selections without ever overwriting an existing record.

    Only entries that are about to change are recorded. A repeated plan/apply
    after migration sees ``already_current`` entries and keeps the original
    pre-migration backup byte-for-byte so rollback still restores the original
    selection.
    """
    existing = read_existing_backup(path)
    merged = dict(existing)
    for agent_id, record in agents.items():
        if agent_id not in merged:
            merged[agent_id] = record
    if not merged:
        return existing
    if merged == existing and os.path.exists(path):
        return existing
    write_backup(path, merged)
    return merged


def backup_record(item):
    return {
        "agent_name": str(item["agent"].get("name") or ""),
        "agent_slug": item["agent_slug"],
        "adapterConfig": (
            item["agent"].get("adapterConfig")
            if isinstance(item["agent"].get("adapterConfig"), dict)
            else {}
        ),
        "model": item["prior_model"],
        "migrated_to": item["to"],
    }


def resolve_company(api, token, company_id=None):
    if company_id:
        return company_id
    _, companies = http("GET", api + "/api/companies", token)
    items = companies.get("companies", companies) if isinstance(companies, dict) else companies
    if not isinstance(items, list) or not items or not items[0].get("id"):
        raise SystemExit("model_migration: no Paperclip company available")
    return str(items[0]["id"])


def list_agents(api, token, company_id):
    path = urllib.parse.quote(str(company_id), safe="")
    _, payload = http("GET", api + f"/api/companies/{path}/agents", token)
    agents = payload.get("agents", payload) if isinstance(payload, dict) else payload
    if not isinstance(agents, list):
        raise SystemExit("model_migration: unexpected agents listing response")
    return {str(item.get("id")): item for item in agents if isinstance(item, dict)}


def current_model(agent):
    config = agent.get("adapterConfig") if isinstance(agent.get("adapterConfig"), dict) else {}
    model = config.get("model")
    return model if isinstance(model, str) and model.strip() else None


def plan_entries(entries, agents):
    planned = []
    for entry in entries:
        agent = agents.get(entry["agent_id"])
        if agent is None:
            raise SystemExit(f"model_migration: mapped agent {entry['agent_id']} is not present")
        prior = current_model(agent)
        if prior == entry["to"]:
            planned.append({**entry, "action": "already_current", "prior_model": prior, "agent": agent})
        elif prior != entry["from"]:
            raise SystemExit(
                f"model_migration: agent {entry['agent_id']} current model {prior!r} does not match map from {entry['from']!r}"
            )
        else:
            planned.append({**entry, "action": "change", "prior_model": prior, "agent": agent})
    return planned


def apply(api, token, planned, backup_path):
    backup_agents = {
        item["agent_id"]: backup_record(item)
        for item in planned
        if item["action"] == "change"
    }
    preserve_backup(backup_path, backup_agents)
    changed = 0
    for item in planned:
        if item["action"] != "change":
            continue
        config = dict(item["agent"].get("adapterConfig") or {})
        config["model"] = item["to"]
        http(
            "PATCH",
            api + f"/api/agents/{urllib.parse.quote(item['agent_id'], safe='')}",
            token,
            {"adapterConfig": config},
        )
        changed += 1
    return changed


def rollback(api, token, backup_path, agents):
    try:
        with open(backup_path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise SystemExit(f"model_migration: cannot read backup: {exc}")
    if not isinstance(doc, dict) or doc.get("schema") != BACKUP_SCHEMA:
        raise SystemExit(f"model_migration: backup schema must be {BACKUP_SCHEMA}")
    recorded = doc.get("agents")
    if not isinstance(recorded, dict) or not recorded:
        raise SystemExit("model_migration: backup has no agents")
    restored = 0
    for agent_id, prior in recorded.items():
        agent = agents.get(agent_id)
        if agent is None:
            raise SystemExit(f"model_migration: backup agent {agent_id} is not present")
        current = current_model(agent)
        if current != prior.get("migrated_to"):
            raise SystemExit(
                f"model_migration: agent {agent_id} current model {current!r} is not the migrated model"
            )
        http(
            "PATCH",
            api + f"/api/agents/{urllib.parse.quote(agent_id, safe='')}",
            token,
            {"adapterConfig": prior.get("adapterConfig") if isinstance(prior.get("adapterConfig"), dict) else {}},
        )
        restored += 1
    return restored


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--company-id")
    parser.add_argument("--map")
    parser.add_argument("--backup-out")
    parser.add_argument("--backup-in")
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--rollback", action="store_true")
    args = parser.parse_args()

    with open(args.token_file, encoding="utf-8") as fh:
        token = json.load(fh)["token"]
    api = args.base_url.rstrip("/")
    agents = list_agents(api, token, resolve_company(api, token, args.company_id))

    if args.rollback:
        if not args.backup_in:
            raise SystemExit("model_migration: --rollback requires --backup-in")
        restored = rollback(api, token, args.backup_in, agents)
        print(f"model_migration=rollback restored={restored} changed=1")
        return

    if not args.map:
        raise SystemExit("model_migration: --map is required")
    entries = load_map(args.map)
    planned = plan_entries(entries, agents)
    to_change = sum(1 for item in planned if item["action"] == "change")
    if args.apply:
        if not args.backup_out:
            raise SystemExit("model_migration: --apply requires --backup-out")
        changed = apply(api, token, planned, args.backup_out)
        print(f"model_migration=applied entries={len(planned)} changed={1 if changed else 0} patched={changed}")
    else:
        if args.backup_out:
            preserve_backup(args.backup_out, {
                item["agent_id"]: backup_record(item)
                for item in planned
                if item["action"] == "change"
            })
        print(f"model_migration=plan entries={len(planned)} would_change={to_change} changed=0")


if __name__ == "__main__":
    main()
