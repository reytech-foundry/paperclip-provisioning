#!/usr/bin/env python3
"""Idempotent rollback of the versioned Podman environment and enrollment."""
import argparse, base64, json, os, re, shutil, subprocess, sys, urllib.error, urllib.parse, urllib.request

SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

def http(method, url, token=None, body=None, expect=(200, 201, 204)):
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
        raise SystemExit(f"rollback_api: HTTP {e.code} {method} {url}: {raw[:400]}")

def kc_admin(base, realm, user, password):
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": user, "password": password}).encode()
    req = urllib.request.Request(base.rstrip("/") + f"/realms/{realm}/protocol/openid-connect/token", data=body, method="POST")
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())["access_token"]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--base-url", required=True)
    p.add_argument("--token-file", required=True)
    p.add_argument("--stage-root", default="/opt/paperclip-provisioning")
    p.add_argument("--current-version", required=True)
    p.add_argument("--previous-version", required=True)
    p.add_argument("--agents-dir", default="/run/paperclip/agents")
    p.add_argument("--runtime-dir", default="/run/paperclip")
    p.add_argument("--keycloak-admin-url", default="http://127.0.0.1:8081")
    p.add_argument("--keycloak-admin-realm", default="master")
    p.add_argument("--keycloak-admin-user", default="admin")
    p.add_argument("--realm", default="paperclip")
    p.add_argument("--identity-b64", required=True)
    a = p.parse_args()
    identity = json.loads(base64.b64decode(a.identity_b64).decode())
    prefix = identity.get("client_id_prefix", "pc-agent-")
    scopes = [t.get("scope") for t in identity.get("service_targets", []) if t.get("scope")]
    token = json.load(open(a.token_file, encoding="utf-8"))["token"]
    api = a.base_url.rstrip("/")
    current_dir = os.path.join(a.stage_root, a.current_version)
    prev_dir = os.path.join(a.stage_root, a.previous_version)
    state = json.load(open(os.path.join(current_dir, "installed-state.json"), encoding="utf-8"))
    prev_state = json.load(open(os.path.join(prev_dir, "installed-state.json"), encoding="utf-8"))
    prev_cfg = json.load(open(os.path.join(prev_dir, "environment-config.json"), encoding="utf-8"))
    agents = json.load(open(os.path.join(current_dir, "initial-agents.json"), encoding="utf-8"))
    agent_ids = [str(x.get("agent_id")) for x in agents if x.get("agent_id")]
    staged_ids = set()
    agent_map_path = os.path.join(current_dir, "agent-map.json")
    if os.path.isfile(agent_map_path):
        try:
            mapped = json.load(open(agent_map_path, encoding="utf-8"))
            if isinstance(mapped, dict) and isinstance(mapped.get("agents"), dict):
                for entry in mapped["agents"].values():
                    if isinstance(entry, dict) and entry.get("paperclip_agent_id"):
                        staged_ids.add(str(entry["paperclip_agent_id"]))
        except (OSError, ValueError):
            pass
    for bound_id in state.get("boundAgentIds", []):
        if bound_id:
            staged_ids.add(str(bound_id))
    changed = False

    # Remove enrolled Keycloak clients and target scopes.
    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not password:
        password = sys.stdin.readline().rstrip("\n") if not sys.stdin.isatty() else ""
    if password.endswith("\r"):
        password = password[:-1]
    admin = kc_admin(a.keycloak_admin_url, a.keycloak_admin_realm, a.keycloak_admin_user, password)
    kc = a.keycloak_admin_url.rstrip("/")
    hdr = {"Authorization": "Bearer " + admin}
    for aid in agent_ids:
        cid = prefix + aid
        req = urllib.request.Request(kc + f"/admin/realms/{a.realm}/clients?clientId={urllib.parse.quote(cid)}", headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                clients = json.loads(r.read().decode())
        except urllib.error.HTTPError:
            clients = []
        for c in clients or []:
            if c.get("clientId") == cid:
                http("DELETE", kc + f"/admin/realms/{a.realm}/clients/{c['id']}", admin, expect=(204, 404))
                changed = True
    for scope in scopes:
        req = urllib.request.Request(kc + f"/admin/realms/{a.realm}/client-scopes", headers=hdr)
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                all_scopes = json.loads(r.read().decode())
        except urllib.error.HTTPError:
            all_scopes = []
        for sc in all_scopes or []:
            if sc.get("name") == scope:
                http("DELETE", kc + f"/admin/realms/{a.realm}/client-scopes/{sc['id']}", admin, expect=(204, 404))
                changed = True

    # Remove per-agent private keys, helper/bridge/OpenCode configs and staging files.
    # Include the saved Paperclip UUID tree (current staging) and the legacy
    # inventory-slug tree (older versions) without traversing outside agents_dir.
    for aid in sorted(set(agent_ids) | staged_ids):
        if not SAFE_AGENT_ID_RE.fullmatch(aid):
            raise SystemExit("rollback_api: unsafe staged agent directory name")
        adir = os.path.join(a.agents_dir, aid)
        if os.path.exists(adir):
            shutil.rmtree(adir)
            changed = True
    for fname in ("realm-jwks.json", "staging-ca-roots.pem"):
        path = os.path.join(a.runtime_dir, "config", fname)
        if os.path.exists(path):
            os.unlink(path)
            changed = True
    extracted = os.path.join(current_dir, "extracted")
    if os.path.exists(extracted):
        shutil.rmtree(extracted)
        changed = True

    # Restore the prior version's environment configuration and binding.
    env_id = prev_state.get("environmentId") or state.get("environmentId")
    st, env = http("GET", api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}", token)
    env = env.get("environment", env) if isinstance(env, dict) else env
    if env is None:
        raise SystemExit("rollback_api: target environment not found")
    desired = {
        "name": env.get("name"),
        "description": env.get("description"),
        "driver": env.get("driver", "sandbox"),
        "status": "active",
        "config": prev_cfg,
        "envVars": {},
        "metadata": {"managedBy": "paperclip-provisioning"},
    }
    current_cfg = env.get("config") if isinstance(env.get("config"), dict) else {}
    config_matches = all(current_cfg.get(k) == v for k, v in prev_cfg.items())
    other_matches = all(env.get(k) == v for k, v in desired.items() if k not in ("name", "config"))
    if not config_matches or not other_matches:
        http("PATCH", api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}", token, desired)
        changed = True
    prev_default = prev_state.get("instanceDefaultEnvironmentId") or env_id
    st, settings = http("GET", api + "/api/instance/settings", token)
    if not (isinstance(settings, dict) and settings.get("defaultEnvironmentId") == prev_default):
        http("PATCH", api + "/api/instance/settings", token, {"defaultEnvironmentId": prev_default})
        changed = True
    for aid in prev_state.get("boundAgentIds", []):
        st, agents_payload = http("GET", api + f"/api/companies/{prev_state.get('companyId', state.get('companyId'))}/agents", token)
        alist = agents_payload.get("agents", agents_payload) if isinstance(agents_payload, dict) else agents_payload
        ent = next((x for x in alist if str(x.get("id")) == str(aid)), None)
        if ent and ent.get("defaultEnvironmentId") != env_id:
            http("PATCH", api + f"/api/agents/{urllib.parse.quote(str(aid), safe='')}", token, {"defaultEnvironmentId": env_id})
            changed = True
    print("rollback=ok changed=%d" % (1 if changed else 0))

if __name__ == "__main__":
    main()
