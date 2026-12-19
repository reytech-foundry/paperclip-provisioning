#!/usr/bin/env python3
"""Read-only verification of Paperclip, Keycloak, Agentgateway and the adapter."""
import argparse, json, os, re, subprocess, sys, urllib.error, urllib.request, yaml

def fail(msg):
    print("verify=fail " + msg, file=sys.stderr)
    sys.exit(2)

def get(url, token=None, verify=None):
    req = urllib.request.Request(url)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode()
            return r.status, (json.loads(raw) if raw and raw.lstrip()[0] in "{[" else raw)
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, (json.loads(raw) if raw and raw.lstrip()[0] in "{[" else raw)
        except ValueError:
            return e.code, raw
    except Exception as e:
        return None, str(e)

def readiness_ok(status, body):
    return (
        status == 200
        and isinstance(body, str)
        and re.search(r"(?m)^agentgateway_config_synchronized\s+1\s*$", body) is not None
    )

def load_initial_agents(path):
    try:
        with open(path, encoding="utf-8") as fh:
            declared = json.load(fh)
    except Exception:
        return None
    if not isinstance(declared, list) or len(declared) == 0:
        return None
    if any(not isinstance(x, dict) or not str(x.get("agent_id", "")).strip() for x in declared):
        return None
    return declared

def declared_agent_checks(declared, agents, env_id):
    out = {}
    if not declared:
        out["declared_agents_nonempty"] = False
        return out
    out["declared_agents_nonempty"] = True
    if not isinstance(agents, list) or not agents:
        out["agents_present"] = False
        return out
    out["agents_present"] = True
    for spec in declared:
        aid = str(spec.get("agent_id", ""))
        name = spec.get("agent_name")
        entry = next((x for x in agents if str(x.get("id")) == aid or (name and x.get("name") == name)), None)
        out[f"declared_agent_{aid}_present"] = entry is not None
        out[f"declared_agent_{aid}_podman_default"] = bool(entry is not None and entry.get("defaultEnvironmentId") == env_id)
    return out

def self_test():
    if readiness_ok(404, "route not found"):
        raise SystemExit("readiness self-test accepted 404")
    if readiness_ok(200, "ok") or not readiness_ok(200, "# HELP x\nagentgateway_config_synchronized 1\n"):
        raise SystemExit("readiness self-test metric check failed")
    if load_initial_agents("/nonexistent") is not None:
        raise SystemExit("missing initial-agents accepted")
    declared = [{"agent_id": "a1", "agent_name": "Agent One"}]
    agents = [{"id": "u1", "name": "Agent One", "defaultEnvironmentId": "env1"}]
    ok = declared_agent_checks(declared, agents, "env1")
    if not (ok.get("declared_agents_nonempty") and ok.get("declared_agent_a1_present") and ok.get("declared_agent_a1_podman_default")):
        raise SystemExit("declared agent positive self-test failed")
    unbound = declared_agent_checks(declared, [{"id": "u1", "name": "Agent One", "defaultEnvironmentId": "other"}], "env1")
    if unbound.get("declared_agent_a1_podman_default"):
        raise SystemExit("unbound declared agent accepted")
    missing = declared_agent_checks(declared, [], "env1")
    if missing.get("declared_agent_a1_present"):
        raise SystemExit("missing declared agent accepted")
    if declared_agent_checks([], agents, "env1").get("declared_agents_nonempty"):
        raise SystemExit("empty initial-agents accepted")
    print("verify_state_self_test=pass")

def https_get(host, path, staging, ca_file):
    args = ["curl", "--fail-with-body", "-sS", "--max-time", "20", "--resolve", f"{host}:443:127.0.0.1", f"https://{host}{path}"]
    if staging:
        args += ["--cacert", ca_file]
    r = subprocess.run(args, capture_output=True, text=True)
    return r.returncode, r.stdout, r.stderr

def service_active(name):
    r = subprocess.run(["systemctl", "is-active", name], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.strip() == "active"

def main():
    if "--self-test" in sys.argv:
        self_test()
        return
    p = argparse.ArgumentParser()
    p.add_argument("--self-test", action="store_true")
    p.add_argument("--lock", required=True)
    p.add_argument("--paperclip-url", required=True)
    p.add_argument("--keycloak-url", required=True)
    p.add_argument("--agentgateway-url", required=True)
    p.add_argument("--agentgateway-metrics-url", required=True)
    p.add_argument("--paperclip-domain", required=True)
    p.add_argument("--keycloak-domain", required=True)
    p.add_argument("--agentgateway-domain", required=True)
    p.add_argument("--realm", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--staging-ca-file", required=True)
    p.add_argument("--letsencrypt-environment", default="staging")
    p.add_argument("--runtime-dir", default="/run/paperclip")
    p.add_argument("--network-mode", default="none")
    p.add_argument("--initial-agents", required=True)
    a = p.parse_args()
    if a.self_test:
        self_test()
        return
    staging = a.letsencrypt_environment == "staging"
    with open(a.lock, encoding="utf-8") as fh:
        lock = yaml.safe_load(fh)
    checks = {}
    checks["paperclip_service"] = service_active("paperclip")
    checks["agentgateway_service"] = service_active("agentgateway")
    checks["docker_service"] = service_active("docker")
    checks["nginx_service"] = service_active("nginx")
    rc, out, err = https_get(a.paperclip_domain, "/", staging, a.staging_ca_file)
    checks["paperclip_https"] = rc == 0
    rc, out, err = https_get(a.keycloak_domain, "/realms/" + a.realm + "/.well-known/openid-configuration", staging, a.staging_ca_file)
    checks["keycloak_https"] = rc == 0
    if rc == 0:
        try:
            disc = json.loads(out)
            checks["keycloak_issuer"] = disc.get("issuer") == "https://" + a.keycloak_domain + "/realms/" + a.realm
            checks["keycloak_token_endpoint"] = disc.get("token_endpoint") == "https://" + a.keycloak_domain + "/realms/" + a.realm + "/protocol/openid-connect/token"
            checks["keycloak_jwks"] = disc.get("jwks_uri") == "https://" + a.keycloak_domain + "/realms/" + a.realm + "/protocol/openid-connect/certs"
        except Exception:
            checks["keycloak_issuer"] = False
    rc, out, err = https_get(a.agentgateway_domain, "/mcp", staging, a.staging_ca_file)
    checks["agentgateway_https_reachable"] = rc in (0, 22)  # 401/403 without token is expected
    st, metrics = get(a.agentgateway_metrics_url)
    checks["agentgateway_readiness"] = readiness_ok(st, metrics)
    st, key = get(a.keycloak_url + "/realms/" + a.realm)
    checks["keycloak_realm"] = st == 200 and isinstance(key, dict) and key.get("realm") == a.realm
    try:
        with open(a.token_file, encoding="utf-8") as fh:
            token = json.load(fh)["token"]
    except Exception:
        token = None
    checks["board_token_present"] = bool(token)
    declared = load_initial_agents(a.initial_agents)
    checks["initial_agents_file_present"] = os.path.isfile(a.initial_agents)
    checks["initial_agents_declared_valid"] = declared is not None
    if token:
        st, plugins = get(a.paperclip_url + "/api/plugins", token)
        plist = plugins.get("plugins", plugins) if isinstance(plugins, dict) else (plugins or [])
        plugin = next((x for x in plist if x.get("pluginKey") == lock["components"]["adapter"]["plugin_id"]), None)
        checks["adapter_plugin_installed"] = plugin is not None
        if plugin:
            pid = plugin.get("id") or plugin.get("pluginKey")
            st, health = get(a.paperclip_url + "/api/plugins/" + str(pid) + "/health", token)
            h = health.get("health", health) if isinstance(health, dict) else {}
            checks["adapter_plugin_healthy"] = st == 200 and (h.get("healthy") is True or h.get("status") in ("ready", "healthy"))
        st, companies = get(a.paperclip_url + "/api/companies", token)
        clist = companies.get("companies", companies) if isinstance(companies, dict) else (companies or [])
        checks["company_present"] = bool(clist)
        if clist:
            cid = clist[0]["id"]
            st, envs = get(a.paperclip_url + f"/api/companies/{cid}/environments", token)
            elist = envs.get("environments", envs) if isinstance(envs, dict) else (envs or [])
            env = next((x for x in elist if x.get("name") == "paperclip-podman"), None)
            checks["podman_environment_present"] = env is not None
            if env:
                cfg = env.get("config", {})
                checks["podman_environment_provider"] = cfg.get("provider") == lock["components"]["adapter"]["driver"]
                checks["podman_environment_image"] = cfg.get("image") == lock["components"]["adapter"]["runtime_image"]["repository"] + "@" + lock["components"]["adapter"]["runtime_image"]["digest"]
                checks["podman_environment_network_none"] = (
                    cfg.get("networkMode") == "none" if a.network_mode == "none" else True
                )
                checks["podman_environment_network_mode"] = cfg.get("networkMode") == a.network_mode
                restricted = cfg.get("restrictedEgress")
                if a.network_mode == "restricted_egress":
                    checks["podman_environment_restricted_egress_present"] = isinstance(restricted, dict)
                    if isinstance(restricted, dict):
                        required_restricted = (
                            "policyGatePath", "varsPath", "proxyUser", "proxyPort",
                            "bridgeSubnet", "bridgeGateway", "bridgeOwner",
                            "attachMode", "netnsDir", "tokenPython", "tokenHelperPath",
                            "tokenTtlSeconds", "noProxy", "elevation",
                        )
                        checks["podman_environment_restricted_egress_fields"] = all(
                            k in restricted for k in required_restricted
                        )
                        checks["podman_environment_restricted_paths"] = all(
                            isinstance(restricted.get(k), str) and os.path.isfile(restricted[k])
                            for k in ("policyGatePath", "varsPath", "tokenHelperPath")
                        )
                        if restricted.get("bridgeOwner") == "helper":
                            checks["podman_environment_restricted_bridge_helper"] = (
                                isinstance(restricted.get("bridgeHelperPath"), str)
                                and os.path.isfile(restricted["bridgeHelperPath"])
                            )
                        checks["podman_environment_restricted_proxy_config"] = os.path.isfile(
                            "/etc/paperclip-egress/proxy.json"
                        )
                elif restricted is not None:
                    checks["podman_environment_restricted_egress_absent"] = False
                st, settings = get(a.paperclip_url + "/api/instance/settings", token)
                checks["instance_default_environment"] = isinstance(settings, dict) and settings.get("defaultEnvironmentId") == env["id"]
                st, agents = get(a.paperclip_url + f"/api/companies/{cid}/agents", token)
                alist = agents.get("agents", agents) if isinstance(agents, dict) else (agents or [])
                checks["agents_podman_default"] = isinstance(alist, list) and len(alist) > 0 and all(x.get("defaultEnvironmentId") == env["id"] for x in alist)
                checks.update(declared_agent_checks(declared, alist, env["id"]))
    if not any(k.startswith("declared_agent_") or k == "declared_agents_nonempty" for k in checks):
        checks.update(declared_agent_checks(declared, None, None))
    checks["runtime_dir"] = os.path.isdir(a.runtime_dir)
    checks["no_host_opencode"] = subprocess.run(["sh", "-c", "command -v opencode >/dev/null 2>&1"], capture_output=True).returncode != 0
    checks["no_opendesign"] = not any(os.path.exists(x) for x in ("/opt/opendesign", "/etc/opendesign", "/home/paperclip/opendesign"))
    checks["staging_warning_expected"] = True
    if staging:
        checks["tls_verification_uses_staging_ca"] = checks.get("paperclip_https", False) and checks.get("keycloak_https", False)
    failed = sorted(k for k, v in checks.items() if not v)
    print(json.dumps({"verify": "pass" if not failed else "fail", "failed": failed, "checks": checks}, sort_keys=True))
    print("verify=pass" if not failed else "verify=fail")
    if failed:
        print("failed_checks=" + ",".join(failed), file=sys.stderr)
        sys.exit(2)

if __name__ == "__main__":
    main()
