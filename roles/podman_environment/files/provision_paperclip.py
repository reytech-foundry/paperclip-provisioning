#!/usr/bin/env python3
"""Install/configure the environment plugin, default environment and agent bindings."""
import argparse, json, os, re, subprocess, sys, time, urllib.error, urllib.parse, urllib.request
from pathlib import Path

ATTEMPT_RE = re.compile(r"^pc-eg-[a-f0-9]{8}$")
DEFAULT_OPENCODE_LOCAL_MODEL = "openai/gpt-5.2-codex"
MANAGED_OPENCODE_MODEL_RE = re.compile(r"^agentgateway/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
OPENCODE_MODEL_RE = re.compile(r"^[^/\s]+/\S+$")
TERMINAL_LEASE_STATUSES = ("released", "destroyed", "expired", "failed")
SYSFS_NET_DIR = Path("/sys/class/net")
SYSTEMCTL_BIN = "systemctl"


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


PLUGIN_READY_STATUSES = ("ready", "healthy")


def _plugin_path(record):
    value = record.get("packagePath") if isinstance(record, dict) else None
    return os.path.realpath(value) if isinstance(value, str) and value else ""


def _plugin_route_id(record, fallback):
    return str(record.get("id") or record.get("pluginKey") or fallback)


def _staged_plugin_version(plugin_dir):
    version = None
    for name in ("plugin.manifest.json", "package.json"):
        path = os.path.join(plugin_dir, name)
        if not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as exc:
            raise SystemExit(f"paperclip_api: cannot read {path}: {exc}")
        if isinstance(doc, dict) and doc.get("version"):
            version = str(doc["version"])
    return version


def _plugin_matches(record, package_path, expected_version=None):
    if _plugin_path(record) != os.path.realpath(package_path):
        return False
    if record.get("status") not in PLUGIN_READY_STATUSES:
        return False
    if expected_version and str(record.get("version")) != expected_version:
        return False
    return True


def find_plugin(api, token, plugin_id):
    _, plugins = http("GET", api + "/api/plugins", token)
    plist = plugins.get("plugins", plugins) if isinstance(plugins, dict) else plugins
    if not isinstance(plist, list):
        raise SystemExit("paperclip_api: plugin list response is malformed")
    return next(
        (x for x in plist if isinstance(x, dict) and (
            x.get("pluginKey") == plugin_id or x.get("pluginId") == plugin_id
            or x.get("id") == plugin_id or x.get("name") == plugin_id
        )),
        None,
    )


def switch_active_plugin(api, token, plugin_id, current, package_path):
    """Activate the staged plugin before environment config is validated.

    Paperclip validates config.image against the *currently loaded* adapter's
    pinned runtime image digest. After a rollback to an older adapter version,
    the staged current adapter must be switched in before PATCHing the
    environment back to the current digest.
    """
    expected_version = _staged_plugin_version(package_path)
    if current is not None and _plugin_matches(current, package_path, expected_version):
        return current, False
    if current is not None:
        route_id = _plugin_route_id(current, plugin_id)
        if current.get("status") != "uninstalled":
            http("DELETE", api + f"/api/plugins/{urllib.parse.quote(route_id, safe='')}", token, expect=(200, 204))
    http(
        "POST",
        api + "/api/plugins/install",
        token,
        {"packageName": package_path, "isLocalPath": True},
        expect=(200, 201),
    )
    updated = find_plugin(api, token, plugin_id)
    if updated is None or not _plugin_matches(updated, package_path, expected_version):
        raise SystemExit(
            f"paperclip_api: plugin did not activate from {package_path}: "
            + json.dumps({k: (updated or {}).get(k) for k in ("packagePath", "version", "status")})
        )
    return updated, True


def resolve_new_agent_model(spec):
    """Return the feature-on selected managed model, or None for feature-off.

    When the rendered initial-agents document carries ``opencode_model`` the
    value must be one of the two managed aliases; null or unknown fails closed
    rather than falling back to a direct provider.
    """
    if not isinstance(spec, dict) or "opencode_model" not in spec:
        return None
    value = spec.get("opencode_model")
    if not isinstance(value, str) or not MANAGED_OPENCODE_MODEL_RE.fullmatch(value):
        raise SystemExit(
            f"paperclip_api: agent {spec.get('agent_id')!r} has no authorized managed model alias"
        )
    return value


def reconciled_agent_binding_patch(entry, env_id):
    """Clear an explicit managed environment binding so the agent inherits the instance default.

    The instance default environment is set to the managed Podman environment by
    this script. Keeping agents on inheritance lets Paperclip resolve the declared
    gateway alias catalog for the model picker (the non-local environment model
    lookup returns the adapter's built-in catalog instead of PAPERCLIP_ADAPTER_MODELS).
    """
    if not env_id or not isinstance(entry, dict):
        return None
    if entry.get("defaultEnvironmentId") == env_id:
        return {"defaultEnvironmentId": None}
    return None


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
        body["runner"] = "legacy"
    return body


def _run(argv, timeout=30):
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)


def _lease_pending_cleanup(lease):
    return lease.get("status") == "pending_cleanup" or lease.get("cleanupStatus") == "pending_cleanup"


def _lease_live(lease):
    return not _lease_pending_cleanup(lease) and lease.get("status") not in TERMINAL_LEASE_STATUSES


def _lease_active(lease):
    return _lease_pending_cleanup(lease) or _lease_live(lease)


def _list_leases(api, token, env_id):
    _, leases = http("GET", api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}/leases", token)
    llist = leases.get("leases", leases) if isinstance(leases, dict) else leases
    if not isinstance(llist, list):
        return []
    return [lease for lease in llist if isinstance(lease, dict)]


def _other_live_leases(api, token, target_env_id):
    """Best-effort proof that no other environment holds a live attempt lease.

    If the instance cannot be enumerated safely, report live so stale-bridge
    scanning stays conservative and only explicitly recorded pending attempts
    are cleaned.
    """
    try:
        _, companies = http("GET", api + "/api/companies", token)
        comp_list = companies.get("companies", companies) if isinstance(companies, dict) else companies
        if not isinstance(comp_list, list):
            return True
        for company in comp_list:
            if not isinstance(company, dict) or not company.get("id"):
                continue
            cid = company["id"]
            _, envs = http("GET", api + f"/api/companies/{urllib.parse.quote(str(cid), safe='')}/environments", token)
            elist = envs.get("environments", envs) if isinstance(envs, dict) else envs
            if not isinstance(elist, list):
                return True
            for other in elist:
                if not isinstance(other, dict) or not other.get("id"):
                    continue
                if str(other["id"]) == str(target_env_id):
                    continue
                if any(_lease_live(lease) for lease in _list_leases(api, token, other["id"])):
                    return True
        return False
    except (Exception, SystemExit):
        return True


def _valid_restricted_config(cfg):
    return (
        isinstance(cfg, dict)
        and cfg.get("bridgeOwner") != "external"
        and isinstance(cfg.get("bridgeHelperPath"), str)
        and cfg["bridgeHelperPath"].startswith("/")
        and isinstance(cfg.get("bridgeSubnet"), str)
        and isinstance(cfg.get("bridgeGateway"), str)
        and cfg.get("attachMode", "bridge_name") in ("netns", "bridge_name")
    )


def _discover_attempt_bridges():
    if not SYSFS_NET_DIR.is_dir():
        return []
    names = []
    for entry in SYSFS_NET_DIR.iterdir():
        if ATTEMPT_RE.fullmatch(entry.name):
            names.append(entry.name)
    return sorted(set(names))


def _wait_for_api(api, token, timeout):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            req = urllib.request.Request(api + "/api/companies")
            req.add_header("Authorization", "Bearer " + token)
            with urllib.request.urlopen(req, timeout=5) as r:
                if r.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def _restart_paperclip(service):
    if not re.fullmatch(r"[A-Za-z0-9_.@-]+", service or ""):
        raise SystemExit("paperclip_api: invalid Paperclip service name for cleanup recovery")
    try:
        result = _run([SYSTEMCTL_BIN, "restart", service], timeout=60)
    except Exception as exc:
        raise SystemExit(f"paperclip_api: could not restart {service} for cleanup recovery: {exc.__class__.__name__}")
    if result.returncode != 0:
        raise SystemExit(f"paperclip_api: could not restart {service} for cleanup recovery: rc={result.returncode}")


def _cleanup_attempt_egress(cfg, attempt):
    helper = cfg["bridgeHelperPath"]
    subnet = cfg["bridgeSubnet"]
    gateway = cfg["bridgeGateway"]
    mode = cfg.get("attachMode", "bridge_name")
    commands = (
        ("token_revoke", [helper, "token", "--bridge", attempt, "--subnet", subnet, "--gateway", gateway, "--revoke"]),
        ("bridge_destroy", [helper, "destroy", "--bridge", attempt, "--subnet", subnet, "--gateway", gateway, "--mode", mode]),
    )
    failures = []
    for label, argv in commands:
        try:
            result = _run(argv, timeout=30)
            if result.returncode != 0:
                failures.append(f"{label}:rc={result.returncode}")
        except Exception as exc:
            failures.append(f"{label}:{exc.__class__.__name__}")
    if failures:
        raise SystemExit(
            f"paperclip_api: stale restricted-egress cleanup failed for {attempt}: "
            + ", ".join(failures)
        )


def recover_restricted_egress(api, token, env, env_cfg, service, recovery_timeout=60):
    """Clean exact stale attempt resources and retry pending_cleanup leases."""
    leases = _list_leases(api, token, env["id"])
    pending = [lease for lease in leases if _lease_pending_cleanup(lease)]
    live = [lease for lease in leases if _lease_live(lease)]
    if live:
        if pending:
            raise SystemExit(
                "paperclip_api: cannot recover pending cleanup while live leases exist: "
                + json.dumps(sorted(str(lease.get("id")) for lease in pending))
            )
        return False

    fallback = {}
    if env_cfg.get("networkMode") == "restricted_egress" and isinstance(env_cfg.get("restrictedEgress"), dict):
        fallback = env_cfg["restrictedEgress"]
    attempts = {}
    pending_configs = []
    for lease in pending:
        meta = lease.get("metadata") if isinstance(lease.get("metadata"), dict) else {}
        cfg = meta.get("restrictedEgress") if isinstance(meta.get("restrictedEgress"), dict) else fallback
        if _valid_restricted_config(cfg):
            pending_configs.append(cfg)
        attempt = meta.get("attemptId")
        if isinstance(attempt, str) and ATTEMPT_RE.fullmatch(attempt):
            attempts[attempt] = cfg

    helper_cfg = fallback if _valid_restricted_config(fallback) else next(
        (cfg for cfg in pending_configs if _valid_restricted_config(cfg)), {}
    )
    if _valid_restricted_config(helper_cfg) and not _other_live_leases(api, token, env["id"]):
        for name in _discover_attempt_bridges():
            attempts.setdefault(name, helper_cfg)

    changed = False
    for attempt, cfg in sorted(attempts.items()):
        if not _valid_restricted_config(cfg):
            continue
        _cleanup_attempt_egress(cfg, attempt)
        changed = True

    if pending:
        _restart_paperclip(service)
        if not _wait_for_api(api, token, recovery_timeout):
            raise SystemExit("paperclip_api: Paperclip API did not return after cleanup recovery restart")
        deadline = time.time() + recovery_timeout
        remaining = pending
        while time.time() < deadline:
            leases = _list_leases(api, token, env["id"])
            if any(_lease_live(lease) for lease in leases):
                raise SystemExit("paperclip_api: live leases appeared during cleanup recovery")
            remaining = [lease for lease in leases if _lease_pending_cleanup(lease)]
            if not remaining:
                break
            time.sleep(0.5)
        if remaining:
            raise SystemExit(
                "paperclip_api: pending_cleanup leases did not clear after restart: "
                + json.dumps(sorted(str(lease.get("id")) for lease in remaining))
            )
        changed = True
    return changed


def wait_for_clean_leases(api, token, env_id, timeout=30):
    deadline = time.time() + timeout
    active = []
    while time.time() < deadline:
        leases = _list_leases(api, token, env_id)
        active = [lease for lease in leases if _lease_active(lease)]
        if not active:
            return []
        time.sleep(0.5)
    return active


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
    p.add_argument("--agent-map", default="")
    p.add_argument("--install-dir", required=True)
    p.add_argument("--paperclip-service", default="paperclip")
    a = p.parse_args()
    with open(a.token_file, encoding="utf-8") as fh:
        token = json.load(fh)["token"]
    with open(a.environment_config, encoding="utf-8") as fh:
        env_cfg = json.load(fh)
    with open(a.initial_agents, encoding="utf-8") as fh:
        initial_agents = json.load(fh)
    agent_map = {}
    if a.agent_map:
        with open(a.agent_map, encoding="utf-8") as fh:
            mapped = json.load(fh)
        if not isinstance(mapped, dict) or mapped.get("schema") != "paperclip-provisioning-agent-map/v1" or not isinstance(mapped.get("agents"), dict):
            raise SystemExit("paperclip_api: verified agent map is missing or malformed")
        agent_map = mapped["agents"]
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

    plugin = find_plugin(api, token, a.plugin_id)
    plugin, plugin_switched = switch_active_plugin(api, token, a.plugin_id, plugin, a.plugin_path)
    mutated = mutated or plugin_switched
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
    if env is not None:
        if recover_restricted_egress(api, token, env, env_cfg, a.paperclip_service):
            mutated = True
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

    def probe_once():
        _, probe = http("POST", api + f"/api/environments/{urllib.parse.quote(env_id, safe='')}/probe", token, {})
        if probe.get("ok") is not True:
            raise SystemExit("paperclip_api: environment probe failed: " + json.dumps(probe)[:600])
        return wait_for_clean_leases(api, token, env_id)

    active = probe_once()
    if active and all(_lease_pending_cleanup(lease) for lease in active):
        if recover_restricted_egress(api, token, env, env_cfg, a.paperclip_service):
            mutated = True
        active = probe_once()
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
        mapped = agent_map.get(aid) if agent_map else None
        if agent_map:
            if not isinstance(mapped, dict) or not str(mapped.get("paperclip_agent_id", "")).strip():
                raise SystemExit(f"paperclip_api: verified agent map missing entry for {aid!r}")
            expected_id = str(mapped["paperclip_agent_id"]).strip()
            entry = by_id.get(expected_id)
            if entry is None:
                raise SystemExit(
                    f"paperclip_api: mapped saved Paperclip agent {expected_id} for {aid!r} is missing"
                )
        else:
            existing = by_id.get(aid)
            if existing is None:
                entry = next((x for x in agents if x.get("name") == spec.get("agent_name") or x.get("id") == aid), None)
            else:
                entry = existing
            if entry is None:
                selected_model = resolve_new_agent_model(spec)
                body = build_new_agent_body(
                    spec.get("agent_name") or aid,
                    role=spec.get("role") or "engineer",
                    adapter_type=spec.get("adapter_type") or "opencode_local",
                    adapter_config=({"model": selected_model} if selected_model is not None else None),
                )
                _, created_agent = http("POST", api + f"/api/companies/{company_id}/agents", token, body)
                entry = created_agent.get("agent", created_agent)
                mutated = True
        binding_patch = reconciled_agent_binding_patch(entry, env_id)
        if binding_patch:
            http("PATCH", api + f"/api/agents/{urllib.parse.quote(str(entry['id']), safe='')}", token,
                 binding_patch)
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
        "agentsInheritInstanceDefault": True,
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
