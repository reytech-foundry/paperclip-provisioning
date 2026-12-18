#!/usr/bin/env python3
"""Install/configure the environment plugin, default environment and agent bindings."""
import argparse, json, os, sys, time, urllib.error, urllib.parse, urllib.request

def http(method, url, token=None, body=None, expect=(200, 201)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code in expect:
            try:
                return e.code, json.loads(raw) if raw else None
            except ValueError:
                return e.code, raw
        raise SystemExit(f"paperclip_api: HTTP {e.code} {method} {url}: {raw[:500]}")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base-url", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--plugin-path", required=True)
    p.add_argument("--plugin-id", default="paperclip.podman-environment")
    p.add_argument("--driver", default="paperclip-podman")
    p.add_argument("--company-name", default="Paperclip")
    p.add_argument("--environment-name", default="paperclip-podman")
    p.add_argument("--environment-config", required=True)
    p.add_argument("--initial-agents", required=True)
    p.add_argument("--install-dir", required=True)
    a = p.parse_args()
    with open(a.token_file, encoding="utf-8") as fh:
        token = json.load(fh)["token"]
    with open(a.environment_config, encoding="utf-8") as fh:
        env_cfg = json.load(fh)
    with open(a.initial_agents, encoding="utf-8") as fh:
        initial_agents = json.load(fh)
    api = a.base_url.rstrip("/")
    mutated = False

    _, companies = http("GET", api + "/api/companies", token)
    comp_list = companies.get("companies", companies) if isinstance(companies, dict) else companies
    if not comp_list:
        _, created = http("POST", api + "/api/companies", token, {"name": a.company_name})
        company = created.get("company", created)
        mutated = True
    else:
        company = comp_list[0]
    company_id = company["id"]

    _, plugins = http("GET", api + "/api/plugins", token)
    plist = plugins.get("plugins", plugins) if isinstance(plugins, dict) else plugins
    plugin = next((x for x in plist if x.get("pluginKey") == a.plugin_id or x.get("pluginId") == a.plugin_id or x.get("name") == a.plugin_id), None)
    if plugin is None:
        _, installed = http("POST", api + "/api/plugins/install", token,
                            {"packageName": a.plugin_path, "isLocalPath": True})
        plugin = installed.get("plugin", installed)
        mutated = True
    plugin_id = plugin.get("id") or plugin.get("pluginKey")
    status = plugin.get("status")
    if status not in ("ready", "healthy"):
        http("POST", api + f"/api/plugins/{urllib.parse.quote(plugin_id, safe='')}/enable", token, {})
        mutated = True
    _, cfg = http("GET", api + f"/api/plugins/{urllib.parse.quote(plugin_id, safe='')}/config?companyId={urllib.parse.quote(company_id, safe='')}", token)
    current_cfg = cfg.get("configJson", cfg) if isinstance(cfg, dict) else None
    if current_cfg != {}:
        http("POST", api + f"/api/plugins/{urllib.parse.quote(plugin_id, safe='')}/config", token,
             {"companyId": company_id, "configJson": {}})
        mutated = True
    _, health = http("GET", api + f"/api/plugins/{urllib.parse.quote(plugin_id, safe='')}/health", token)
    h = health.get("health", health)
    if not (h.get("healthy") is True or h.get("status") in ("ready", "healthy")):
        raise SystemExit("paperclip_api: plugin health is not ready: " + json.dumps(h)[:400])

    _, envs = http("GET", api + f"/api/companies/{company_id}/environments", token)
    elist = envs.get("environments", envs) if isinstance(envs, dict) else envs
    env = next((x for x in elist if x.get("name") == a.environment_name), None)
    payload = {
        "name": a.environment_name,
        "description": "Rootless Podman sandbox environment installed by paperclip-provisioning",
        "driver": "sandbox",
        "status": "active",
        "config": env_cfg,
        "envVars": {},
        "metadata": {"managedBy": "paperclip-provisioning"},
    }
    if env is None:
        _, created_env = http("POST", api + f"/api/companies/{company_id}/environments", token, payload)
        env = created_env.get("environment", created_env)
        mutated = True
    else:
        drift = (
            env.get("description") != payload["description"]
            or env.get("driver") != payload["driver"]
            or env.get("status") != payload["status"]
            or any(env.get("config", {}).get(k) != v for k, v in payload["config"].items())
            or env.get("envVars", {}) != payload["envVars"]
            or env.get("metadata", {}).get("managedBy") != payload["metadata"]["managedBy"]
        )
        if drift:
            http("PATCH", api + f"/api/environments/{urllib.parse.quote(str(env['id']), safe='')}", token, payload)
            mutated = True
    env_id = env["id"]
    _, probe = http("POST", api + f"/api/environments/{urllib.parse.quote(env_id, safe='')}/probe", token, {})
    if probe.get("ok") is not True:
        raise SystemExit("paperclip_api: environment probe failed: " + json.dumps(probe)[:600])
    active = []
    for _ in range(60):
        _, leases = http("GET", api + f"/api/environments/{urllib.parse.quote(env_id, safe='')}/leases", token)
        llist = leases.get("leases", leases) if isinstance(leases, dict) else leases
        active = [
            l for l in llist
            if l.get("cleanupStatus") == "pending_cleanup"
            or l.get("status") not in ("released", "destroyed", "expired", "failed")
        ]
        if not active:
            break
        time.sleep(0.5)
    if active:
        raise SystemExit("paperclip_api: probe left active leases: " + json.dumps([l.get("id") for l in active]))

    status, settings = http("GET", api + "/api/instance/settings", token)
    if not (isinstance(settings, dict) and settings.get("defaultEnvironmentId") == env_id):
        http("PATCH", api + "/api/instance/settings", token, {"defaultEnvironmentId": env_id})
        mutated = True

    _, agents_payload = http("GET", api + f"/api/companies/{company_id}/agents", token)
    agents = agents_payload.get("agents", agents_payload) if isinstance(agents_payload, dict) else agents_payload
    by_id = {str(x.get("id")): x for x in agents}
    bound = []
    for spec in initial_agents:
        aid = str(spec.get("agent_id", "")).strip()
        if not aid:
            raise SystemExit("paperclip_api: initial agent entry missing agent_id")
        existing = by_id.get(aid)
        if existing is None:
            entry = next((x for x in agents if x.get("name") == spec.get("agent_name") or x.get("id") == aid), None)
        else:
            entry = existing
        if entry is None:
            body = {
                "name": spec.get("agent_name") or aid,
                "role": spec.get("role") or "engineer",
                "adapterType": spec.get("adapter_type") or "opencode_local",
                "adapterConfig": {},
                "defaultEnvironmentId": env_id,
            }
            _, created_agent = http("POST", api + f"/api/companies/{company_id}/agents", token, body)
            entry = created_agent.get("agent", created_agent)
            mutated = True
        elif entry.get("defaultEnvironmentId") != env_id:
            http("PATCH", api + f"/api/agents/{urllib.parse.quote(str(entry['id']), safe='')}", token,
                 {"defaultEnvironmentId": env_id})
            mutated = True
        bound.append(entry.get("id"))
    state = {
        "pluginId": plugin_id,
        "pluginStatus": h.get("status"),
        "environmentId": env_id,
        "environmentName": a.environment_name,
        "companyId": company_id,
        "boundAgentIds": bound,
        "probeOk": True,
        "instanceDefaultEnvironmentSet": True,
    }
    state_path = a.install_dir + "/installed-state.json"
    rendered = json.dumps(state, indent=2) + "\n"
    if not os.path.exists(state_path) or open(state_path, encoding="utf-8").read() != rendered:
        with open(state_path, "w", encoding="utf-8") as fh:
            fh.write(rendered)
        mutated = True
    print("paperclip_provisioning=ok changed=%d" % (1 if mutated else 0))

if __name__ == "__main__":
    main()
