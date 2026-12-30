#!/usr/bin/env python3
"""Resolve or create saved Paperclip agents and write a verified UUID map.

Paperclip passes the saved agent's UUID to the environment provider when it
requests a sandbox lease. Provisioning stages each agent's credentials under
the inventory slug for Keycloak enrollment, so this script runs before the
per-agent credential trees are staged and maps every declared initial agent
slug to its saved Paperclip UUID. Missing agents are created without an
environment binding so Paperclip cannot start a lifecycle probe before the
per-agent config/secrets tree exists; binding happens after staging and uses
this map.
"""
import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

SCHEMA = "paperclip-provisioning-agent-map/v1"
DEFAULT_OPENCODE_LOCAL_MODEL = "openai/gpt-5.2-codex"
MANAGED_OPENCODE_MODEL_RE = re.compile(r"^agentgateway/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
UUID_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
)
OPENCODE_MODEL_RE = re.compile(r"^[^/\s]+/\S+$")


def resolve_new_agent_model(spec):
    """Return the feature-on selected model or the legacy default.

    The feature-on initial-agents document carries ``opencode_model`` (possibly
    null for an agent with no authorized alias). When that key is present the
    value must be one of the two managed aliases; a null or unknown value fails
    closed instead of silently falling back to a direct provider.
    """
    if not isinstance(spec, dict) or "opencode_model" not in spec:
        return None
    value = spec.get("opencode_model")
    if not isinstance(value, str) or not MANAGED_OPENCODE_MODEL_RE.fullmatch(value):
        raise SystemExit(
            f"paperclip_id_map: agent {spec.get('agent_id')!r} has no authorized managed model alias"
        )
    return value


def build_new_agent_body(name, role="engineer", adapter_type="opencode_local",
                         adapter_config=None, default_environment_id=None):
    config = dict(adapter_config or {})
    body = {
        "name": name,
        "role": role or "engineer",
        "adapterType": adapter_type,
        "adapterConfig": config,
        "defaultEnvironmentId": default_environment_id,
    }
    if adapter_type == "opencode_local":
        model = config.get("model")
        if not isinstance(model, str) or not OPENCODE_MODEL_RE.fullmatch(model.strip()):
            config["model"] = DEFAULT_OPENCODE_LOCAL_MODEL
        else:
            config["model"] = model.strip()
        # Keep pre-staging creation on the legacy opencode_local runner. Stock
        # Paperclip otherwise routes an unbound new agent to paperclip_runner,
        # which validates adapterConfig.model before create defaults apply.
        body["runner"] = "legacy"
    return body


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
        raise SystemExit(f"paperclip_id_map: HTTP {exc.code} {method} {url}: {raw[:500]}")


def validate_specs(initial_agents):
    if not isinstance(initial_agents, list):
        raise SystemExit("paperclip_id_map: initial agents must be a JSON list")
    seen_slugs = set()
    seen_explicit = set()
    specs = []
    for spec in initial_agents:
        if not isinstance(spec, dict):
            raise SystemExit("paperclip_id_map: initial agent entries must be objects")
        slug = str(spec.get("agent_id", "")).strip()
        if not SLUG_RE.fullmatch(slug):
            raise SystemExit(f"paperclip_id_map: invalid inventory agent_id {slug!r}")
        if slug in seen_slugs:
            raise SystemExit(f"paperclip_id_map: duplicate inventory agent_id {slug!r}")
        seen_slugs.add(slug)
        name = str(spec.get("agent_name") or slug).strip()
        if not name:
            raise SystemExit(f"paperclip_id_map: missing agent_name for {slug!r}")
        explicit = spec.get("paperclip_agent_id")
        if explicit is not None:
            explicit = str(explicit).strip()
            if not UUID_RE.fullmatch(explicit):
                raise SystemExit(
                    f"paperclip_id_map: agent {slug!r} has an invalid paperclip_agent_id"
                )
            if explicit in seen_explicit:
                raise SystemExit(
                    f"paperclip_id_map: duplicate paperclip_agent_id for {slug!r}"
                )
            seen_explicit.add(explicit)
        specs.append({"slug": slug, "name": name, "explicit": explicit, "spec": spec})
    return specs


def write_map(path, doc):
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


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--company-name", default="Paperclip")
    parser.add_argument("--initial-agents", required=True)
    parser.add_argument("--map-out", required=True)
    args = parser.parse_args()

    with open(args.initial_agents, encoding="utf-8") as fh:
        specs = validate_specs(json.load(fh))
    if not specs:
        doc = {"schema": SCHEMA, "agents": {}}
        changed = write_map(args.map_out, doc)
        print(f"paperclip_id_map=ok changed={1 if changed else 0}")
        return

    with open(args.token_file, encoding="utf-8") as fh:
        token = json.load(fh)["token"]
    api = args.base_url.rstrip("/")
    mutated = False

    _, companies = http("GET", api + "/api/companies", token)
    comp_list = companies.get("companies", companies) if isinstance(companies, dict) else companies
    if comp_list:
        company = comp_list[0]
    else:
        _, created = http("POST", api + "/api/companies", token, {"name": args.company_name})
        company = created.get("company", created)
        mutated = True
    company_id = company["id"]
    company_path = urllib.parse.quote(str(company_id), safe="")

    def list_agents():
        _, payload = http("GET", api + f"/api/companies/{company_path}/agents", token)
        items = payload.get("agents", payload) if isinstance(payload, dict) else payload
        if not isinstance(items, list):
            raise SystemExit("paperclip_id_map: unexpected agents listing response")
        return [item for item in items if isinstance(item, dict)]

    agents = list_agents()
    mapping = {}
    seen_uuids = set()
    for spec in specs:
        slug = spec["slug"]
        explicit = spec["explicit"]
        entry = None
        if explicit is not None:
            matches = [item for item in agents if str(item.get("id")) == explicit]
            if len(matches) != 1:
                raise SystemExit(
                    f"paperclip_id_map: declared paperclip_agent_id for {slug!r} was not found exactly once"
                )
            entry = matches[0]
        else:
            matches = [item for item in agents if str(item.get("id")) == slug]
            if not matches:
                matches = [item for item in agents if item.get("name") == spec["name"]]
            if len(matches) > 1:
                raise SystemExit(
                    f"paperclip_id_map: multiple saved Paperclip agents match {spec['name']!r}"
                )
            if matches:
                entry = matches[0]
        if entry is None:
            selected_model = resolve_new_agent_model(spec.get("spec"))
            adapter_config = {"model": selected_model} if selected_model is not None else None
            body = build_new_agent_body(spec["name"], adapter_config=adapter_config)
            _, created = http("POST", api + f"/api/companies/{company_path}/agents", token, body)
            entry = created.get("agent", created)
            mutated = True
            agents.append(entry)
        uuid_value = str(entry.get("id", "")).strip()
        if not UUID_RE.fullmatch(uuid_value):
            raise SystemExit(
                f"paperclip_id_map: saved Paperclip agent for {slug!r} has an unsafe/missing UUID"
            )
        if uuid_value in seen_uuids:
            raise SystemExit(
                f"paperclip_id_map: multiple inventory agents resolved to the same Paperclip UUID"
            )
        seen_uuids.add(uuid_value)
        mapping[slug] = {
            "agent_name": str(entry.get("name") or spec["name"]),
            "paperclip_agent_id": uuid_value,
        }

    doc = {"schema": SCHEMA, "agents": mapping}
    if write_map(args.map_out, doc):
        mutated = True
    print(f"paperclip_id_map=ok changed={1 if mutated else 0}")


if __name__ == "__main__":
    main()
