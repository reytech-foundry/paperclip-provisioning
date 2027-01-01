#!/usr/bin/env python3
"""Failure-safe, idempotent rollback of the versioned Podman environment."""
import argparse, base64, json, os, re, shutil, sys, urllib.error, urllib.parse, urllib.request

SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
PLUGIN_READY_STATUSES = ("ready", "healthy")


class RollbackError(RuntimeError):
    pass


def _decode(raw):
    return json.loads(raw) if raw else None


def http(method, url, token=None, body=None, expect=(200, 201, 204)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, _decode(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code in expect:
            try:
                return e.code, _decode(raw)
            except ValueError:
                return e.code, raw
        raise RollbackError(f"rollback_api: HTTP {e.code} {method} {url}: {raw[:400]}")
    except (urllib.error.URLError, OSError) as e:
        raise RollbackError(f"rollback_api: {method} {url} failed: {e}")


def kc_admin(base, realm, user, password):
    if not password:
        raise RollbackError("rollback_api: Keycloak admin password is required")
    body = urllib.parse.urlencode({"grant_type": "password", "client_id": "admin-cli", "username": user, "password": password}).encode()
    req = urllib.request.Request(base.rstrip("/") + f"/realms/{realm}/protocol/openid-connect/token", data=body, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return _decode(r.read().decode())["access_token"]
    except urllib.error.HTTPError as e:
        raise RollbackError(f"rollback_api: Keycloak admin login failed: HTTP {e.code}")
    except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
        raise RollbackError(f"rollback_api: Keycloak admin login failed: {e}")


def kc_http_json(method, url, token=None, body=None, expect=(200, 201, 204)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if body is not None:
        req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, _decode(r.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        if e.code in expect:
            try:
                return e.code, _decode(raw)
            except ValueError:
                return e.code, raw
        raise RollbackError(f"rollback_api: HTTP {e.code} {method} {url}: {raw[:400]}")
    except (urllib.error.URLError, OSError) as e:
        raise RollbackError(f"rollback_api: {method} {url} failed: {e}")


def read_json(path, label):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError) as exc:
        raise RollbackError(f"rollback_api: cannot read {label} at {path}: {exc}")


def read_plugin_manifest(plugin_dir, expected_plugin_id=None):
    if not os.path.isdir(plugin_dir):
        raise RollbackError(f"rollback_api: extracted plugin directory is missing: {plugin_dir}")
    manifest_path = os.path.join(plugin_dir, "plugin.manifest.json")
    package_path = os.path.join(plugin_dir, "package.json")
    if not os.path.isfile(package_path):
        raise RollbackError(f"rollback_api: extracted plugin package.json is missing: {plugin_dir}")
    manifest = {}
    if os.path.isfile(manifest_path):
        manifest = read_json(manifest_path, "plugin manifest")
        if not isinstance(manifest, dict):
            raise RollbackError(f"rollback_api: plugin manifest is malformed: {manifest_path}")
    package = read_json(package_path, "plugin package.json")
    if not isinstance(package, dict):
        raise RollbackError(f"rollback_api: plugin package.json is malformed: {plugin_dir}")
    plugin_id = manifest.get("id") if manifest else None
    if expected_plugin_id and plugin_id and plugin_id != expected_plugin_id:
        raise RollbackError(
            f"rollback_api: extracted plugin at {plugin_dir} is {plugin_id!r}, expected {expected_plugin_id!r}"
        )
    entrypoints = manifest.get("entrypoints")
    if isinstance(entrypoints, dict) and isinstance(entrypoints.get("worker"), str):
        worker = os.path.join(plugin_dir, entrypoints["worker"])
        if not os.path.isfile(worker):
            raise RollbackError(f"rollback_api: plugin worker entrypoint is missing: {worker}")
    version = manifest.get("version") or package.get("version")
    return {
        "id": plugin_id,
        "version": version,
    }


def find_plugin(api, token, plugin_id):
    _, payload = http("GET", api + "/api/plugins", token)
    plist = payload.get("plugins", payload) if isinstance(payload, dict) else payload
    if not isinstance(plist, list):
        raise RollbackError("rollback_api: plugin list response is malformed")
    plugin = next(
        (x for x in plist if isinstance(x, dict) and (
            x.get("pluginKey") == plugin_id or x.get("pluginId") == plugin_id or x.get("id") == plugin_id
            or x.get("name") == plugin_id
        )),
        None,
    )
    if plugin is None:
        raise RollbackError(f"rollback_api: plugin {plugin_id!r} is not installed")
    return plugin


def _plugin_path(record):
    value = record.get("packagePath") if isinstance(record, dict) else None
    return os.path.realpath(value) if isinstance(value, str) and value else ""


def _plugin_matches(record, package_path, expected_version=None):
    if _plugin_path(record) != os.path.realpath(package_path):
        return False
    if record.get("status") not in PLUGIN_READY_STATUSES:
        return False
    if expected_version and record.get("version") != expected_version:
        return False
    return True


def _plugin_route_id(record, fallback):
    return str(record.get("id") or record.get("pluginKey") or fallback)


def switch_plugin(api, token, plugin_id, package_path, expected_version=None):
    record = find_plugin(api, token, plugin_id)
    if _plugin_matches(record, package_path, expected_version):
        return record, False
    route_id = _plugin_route_id(record, plugin_id)
    if record.get("status") != "uninstalled":
        http("DELETE", api + f"/api/plugins/{urllib.parse.quote(route_id, safe='')}", token)
    http(
        "POST",
        api + "/api/plugins/install",
        token,
        {"packageName": package_path, "isLocalPath": True},
        expect=(200, 201),
    )
    updated = find_plugin(api, token, plugin_id)
    if not _plugin_matches(updated, package_path, expected_version):
        raise RollbackError(
            f"rollback_api: plugin did not activate from {package_path}: "
            + json.dumps({k: updated.get(k) for k in ("packagePath", "version", "status")})
        )
    health_id = _plugin_route_id(updated, plugin_id)
    _, health = http("GET", api + f"/api/plugins/{urllib.parse.quote(health_id, safe='')}/health", token)
    health = health.get("health", health) if isinstance(health, dict) else {}
    if not (health.get("healthy") is True or health.get("status") in PLUGIN_READY_STATUSES):
        raise RollbackError(
            f"rollback_api: plugin health check failed after activating {package_path}: "
            + json.dumps(health)[:400]
        )
    return updated, True


def desired_agent_environment_id(prev_state, env_id):
    """Return the agent environment binding expected for the previous version."""
    return None if prev_state.get("agentsInheritInstanceDefault") else env_id


def desired_environment_payload(environment, config):
    return {
        "name": environment.get("name"),
        "description": environment.get("description"),
        "driver": environment.get("driver", "sandbox"),
        "status": "active",
        "config": config,
        "envVars": {},
        "metadata": {"managedBy": "paperclip-provisioning"},
    }


def environment_matches(environment, desired, previous_config):
    current_cfg = environment.get("config") if isinstance(environment.get("config"), dict) else {}
    config_matches = all(current_cfg.get(k) == v for k, v in previous_config.items())
    other_matches = all(environment.get(k) == v for k, v in desired.items() if k not in ("name", "config"))
    return config_matches and other_matches


def parse_args():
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
    p.add_argument("--plugin-id", default="paperclip.podman-environment")
    return p.parse_args()


def main():
    a = parse_args()
    try:
        identity = json.loads(base64.b64decode(a.identity_b64).decode())
    except (ValueError, UnicodeDecodeError) as exc:
        raise RollbackError(f"rollback_api: identity payload is invalid: {exc}")
    token_payload = read_json(a.token_file, "Paperclip board token")
    try:
        token = token_payload["token"]
    except (KeyError, TypeError):
        raise RollbackError(f"rollback_api: board token file {a.token_file} is missing token")

    api = a.base_url.rstrip("/")
    current_dir = os.path.join(a.stage_root, a.current_version)
    prev_dir = os.path.join(a.stage_root, a.previous_version)
    prev_extracted = os.path.join(prev_dir, "extracted", "environment-plugin")
    current_extracted = os.path.join(current_dir, "extracted")

    # ---- Preflight: read and validate every input before any mutation ----
    state = read_json(os.path.join(current_dir, "installed-state.json"), "current installed state")
    prev_state = read_json(os.path.join(prev_dir, "installed-state.json"), "previous installed state")
    prev_cfg = read_json(os.path.join(prev_dir, "environment-config.json"), "previous environment config")
    agents = read_json(os.path.join(current_dir, "initial-agents.json"), "current initial agents")
    if not isinstance(prev_cfg, dict):
        raise RollbackError("rollback_api: previous environment-config.json is malformed")
    if not isinstance(agents, list):
        raise RollbackError("rollback_api: current initial-agents.json is malformed")
    default_prefix = identity.get("client_id_prefix", "pc-agent-")
    default_scopes = [t.get("scope") for t in identity.get("service_targets", []) if t.get("scope")]
    agent_meta = {}
    scopes_by_realm = {}
    for spec in (agents if isinstance(agents, list) else []):
        if not isinstance(spec, dict) or not spec.get("agent_id"):
            continue
        aid = str(spec["agent_id"])
        spec_identity = spec.get("identity") if isinstance(spec.get("identity"), dict) else identity
        realm_name = str(spec.get("realm") or a.realm)
        agent_meta[aid] = {
            "realm": realm_name,
            "prefix": spec_identity.get("client_id_prefix", default_prefix),
        }
        if isinstance(spec.get("identity"), dict):
            spec_scopes = [
                t.get("scope")
                for t in spec["identity"].get("service_targets", [])
                if t.get("scope")
            ]
        else:
            spec_scopes = default_scopes
        scopes_by_realm.setdefault(realm_name, set()).update(s for s in spec_scopes if s)
    agent_ids = [str(x.get("agent_id")) for x in agents if isinstance(x, dict) and x.get("agent_id")]
    staged_ids = set()
    agent_map_path = os.path.join(current_dir, "agent-map.json")
    if os.path.isfile(agent_map_path):
        try:
            mapped = read_json(agent_map_path, "agent map")
            if isinstance(mapped, dict) and isinstance(mapped.get("agents"), dict):
                for entry in mapped["agents"].values():
                    if isinstance(entry, dict) and entry.get("paperclip_agent_id"):
                        staged_ids.add(str(entry["paperclip_agent_id"]))
        except RollbackError:
            pass
    for bound_id in state.get("boundAgentIds", []):
        if bound_id:
            staged_ids.add(str(bound_id))
    for aid in sorted(set(agent_ids) | staged_ids):
        if not SAFE_AGENT_ID_RE.fullmatch(aid):
            raise RollbackError("rollback_api: unsafe staged agent directory name")

    prev_manifest = read_plugin_manifest(prev_extracted, a.plugin_id)

    plugin_before = find_plugin(api, token, a.plugin_id)
    original_plugin_path = plugin_before.get("packagePath")
    if not isinstance(original_plugin_path, str) or not original_plugin_path:
        raise RollbackError("rollback_api: active plugin has no local package path; cannot restore it on failure")
    if not os.path.isdir(original_plugin_path):
        raise RollbackError(f"rollback_api: active plugin path is missing: {original_plugin_path}")
    original_manifest = read_plugin_manifest(original_plugin_path, a.plugin_id)

    env_id = prev_state.get("environmentId") or state.get("environmentId")
    if not env_id:
        raise RollbackError("rollback_api: no environment id recorded in installed state")
    _, env_payload = http("GET", api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}", token)
    env_before = env_payload.get("environment", env_payload) if isinstance(env_payload, dict) else env_payload
    if not isinstance(env_before, dict):
        raise RollbackError("rollback_api: target environment not found")
    env_desired = desired_environment_payload(env_before, prev_cfg)
    env_needs_patch = not environment_matches(env_before, env_desired, prev_cfg)

    prev_default = prev_state.get("instanceDefaultEnvironmentId") or env_id
    _, settings_before = http("GET", api + "/api/instance/settings", token)
    settings_needs_patch = not (
        isinstance(settings_before, dict) and settings_before.get("defaultEnvironmentId") == prev_default
    )

    company_id = prev_state.get("companyId", state.get("companyId"))
    _, agents_payload = http("GET", api + f"/api/companies/{urllib.parse.quote(str(company_id), safe='')}/agents", token)
    agent_list = agents_payload.get("agents", agents_payload) if isinstance(agents_payload, dict) else agents_payload
    if not isinstance(agent_list, list):
        raise RollbackError("rollback_api: agent list response is malformed")
    agents_by_id = {str(x.get("id")): x for x in agent_list if isinstance(x, dict)}
    prev_bound_ids = [str(x) for x in prev_state.get("boundAgentIds", []) if x]
    desired_agent_env_id = desired_agent_environment_id(prev_state, env_id)
    agent_patches = []
    for aid in prev_bound_ids:
        entry = agents_by_id.get(aid)
        if entry and entry.get("defaultEnvironmentId") != desired_agent_env_id:
            agent_patches.append(aid)
    original_agent_bindings = {
        aid: agents_by_id[aid].get("defaultEnvironmentId") for aid in set(prev_bound_ids) if aid in agents_by_id
    }

    # Validate Keycloak reachability and snapshot the exact resources to remove
    # before touching any state on the host.
    password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if not password:
        password = sys.stdin.readline().rstrip("\n") if not sys.stdin.isatty() else ""
    if password.endswith("\r"):
        password = password[:-1]
    admin = kc_admin(a.keycloak_admin_url, a.keycloak_admin_realm, a.keycloak_admin_user, password)
    kc = a.keycloak_admin_url.rstrip("/")
    clients_to_delete = []
    for aid in sorted(set(agent_ids)):
        meta = agent_meta.get(aid, {"realm": a.realm, "prefix": default_prefix})
        realm_q = urllib.parse.quote(meta["realm"], safe="")
        cid = meta["prefix"] + aid
        _, clients = kc_http_json(
            "GET",
            kc + f"/admin/realms/{realm_q}/clients?clientId={urllib.parse.quote(cid)}",
            admin,
        )
        for c in clients or []:
            if isinstance(c, dict) and c.get("clientId") == cid and c.get("id"):
                clients_to_delete.append((meta["realm"], str(c["id"])))
    realms_in_agents = set(scopes_by_realm) | {m["realm"] for m in agent_meta.values()} | {a.realm}
    scopes_to_delete = []
    for realm_name in sorted(realms_in_agents):
        realm_q = urllib.parse.quote(realm_name, safe="")
        wanted_scopes = scopes_by_realm.get(realm_name, set())
        if not wanted_scopes:
            continue
        _, all_scopes = kc_http_json("GET", kc + f"/admin/realms/{realm_q}/client-scopes", admin)
        for sc in all_scopes or []:
            if isinstance(sc, dict) and sc.get("name") in wanted_scopes and sc.get("id"):
                scopes_to_delete.append((realm_name, str(sc["id"])))
    clients_to_delete = sorted(set(clients_to_delete))
    scopes_to_delete = sorted(set(scopes_to_delete))

    original_env_payload = {
        "name": env_before.get("name"),
        "description": env_before.get("description"),
        "driver": env_before.get("driver", "sandbox"),
        "status": env_before.get("status", "active"),
        "config": env_before.get("config") if isinstance(env_before.get("config"), dict) else {},
        "envVars": env_before.get("envVars") if isinstance(env_before.get("envVars"), dict) else {},
        "metadata": env_before.get("metadata") if isinstance(env_before.get("metadata"), dict) else {},
    }
    original_settings = settings_before.get("defaultEnvironmentId") if isinstance(settings_before, dict) else None

    plugin_needs_switch = not _plugin_matches(
        plugin_before, prev_extracted, prev_manifest.get("version")
    )

    changed = False
    plugin_switch_attempted = False
    plugin_switched = False
    env_patched = False
    settings_patched = False
    agents_patched = []

    def compensate():
        problems = []
        try:
            if plugin_switch_attempted:
                switch_plugin(api, token, a.plugin_id, original_plugin_path, original_manifest.get("version"))
        except Exception as exc:
            problems.append(f"restore plugin: {exc}")
        try:
            if env_patched:
                http(
                    "PATCH",
                    api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}",
                    token,
                    original_env_payload,
                )
        except Exception as exc:
            problems.append(f"restore environment: {exc}")
        try:
            if settings_patched:
                http("PATCH", api + "/api/instance/settings", token, {"defaultEnvironmentId": original_settings})
        except Exception as exc:
            problems.append(f"restore settings: {exc}")
        for aid in agents_patched:
            try:
                original_value = original_agent_bindings.get(aid)
                http(
                    "PATCH",
                    api + f"/api/agents/{urllib.parse.quote(str(aid), safe='')}",
                    token,
                    {"defaultEnvironmentId": original_value},
                )
            except Exception as exc:
                problems.append(f"restore agent {aid}: {exc}")
        if problems:
            raise RollbackError("rollback_api: compensation failed: " + "; ".join(problems))

    try:
        # ---- Phase 1: activate the previous adapter and restore API binding ----
        if plugin_needs_switch:
            plugin_switch_attempted = True
            _, plugin_switched = switch_plugin(api, token, a.plugin_id, prev_extracted, prev_manifest.get("version"))
            changed = changed or plugin_switched
        if env_needs_patch:
            http(
                "PATCH",
                api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}",
                token,
                env_desired,
            )
            env_patched = True
            changed = True
        if settings_needs_patch:
            http("PATCH", api + "/api/instance/settings", token, {"defaultEnvironmentId": prev_default})
            settings_patched = True
            changed = True
        for aid in agent_patches:
            http(
                "PATCH",
                api + f"/api/agents/{urllib.parse.quote(str(aid), safe='')}",
                token,
                {"defaultEnvironmentId": desired_agent_env_id},
            )
            agents_patched.append(aid)
            changed = True

        # Verify the switch before any destructive cleanup.
        active_plugin = find_plugin(api, token, a.plugin_id)
        if not _plugin_matches(active_plugin, prev_extracted, prev_manifest.get("version")):
            raise RollbackError("rollback_api: previous adapter plugin is not active after switching")
        _, env_after_payload = http("GET", api + f"/api/environments/{urllib.parse.quote(str(env_id), safe='')}", token)
        env_after = env_after_payload.get("environment", env_after_payload) if isinstance(env_after_payload, dict) else env_after_payload
        if not isinstance(env_after, dict) or not environment_matches(env_after, env_desired, prev_cfg):
            raise RollbackError("rollback_api: environment configuration did not converge to the previous version")
        _, settings_after = http("GET", api + "/api/instance/settings", token)
        if not (isinstance(settings_after, dict) and settings_after.get("defaultEnvironmentId") == prev_default):
            raise RollbackError("rollback_api: instance default environment did not converge")
        if prev_bound_ids:
            _, agents_after_payload = http(
                "GET",
                api + f"/api/companies/{urllib.parse.quote(str(company_id), safe='')}/agents",
                token,
            )
            alist = agents_after_payload.get("agents", agents_after_payload) if isinstance(agents_after_payload, dict) else agents_after_payload
            after_by_id = {str(x.get("id")): x for x in (alist or []) if isinstance(x, dict)}
            for aid in prev_bound_ids:
                entry = after_by_id.get(aid)
                if entry and entry.get("defaultEnvironmentId") != desired_agent_env_id:
                    raise RollbackError(f"rollback_api: agent {aid} did not converge to the previous environment")
    except Exception as exc:
        try:
            compensate()
        except RollbackError as comp_exc:
            raise RollbackError(f"rollback_api: {exc}; additionally {comp_exc}") from exc
        raise RollbackError(f"rollback_api: rollback aborted before destructive cleanup: {exc}") from exc

    # ---- Phase 2: destructive cleanup (only after the switch is verified) ----
    for realm_name, client_id in clients_to_delete:
        realm_q = urllib.parse.quote(realm_name, safe="")
        kc_http_json("DELETE", kc + f"/admin/realms/{realm_q}/clients/{urllib.parse.quote(client_id)}", admin, expect=(204, 404))
        changed = True
    for realm_name, scope_id in scopes_to_delete:
        realm_q = urllib.parse.quote(realm_name, safe="")
        kc_http_json("DELETE", kc + f"/admin/realms/{realm_q}/client-scopes/{urllib.parse.quote(scope_id)}", admin, expect=(204, 404))
        changed = True

    for aid in sorted(set(agent_ids) | staged_ids):
        adir = os.path.join(a.agents_dir, aid)
        if os.path.exists(adir):
            shutil.rmtree(adir)
            changed = True
    for fname in ("realm-jwks.json", "staging-ca-roots.pem"):
        path = os.path.join(a.runtime_dir, "config", fname)
        if os.path.exists(path):
            os.unlink(path)
            changed = True
    realm_jwks_dir = os.path.join(a.runtime_dir, "config", "realms")
    if os.path.isdir(realm_jwks_dir):
        shutil.rmtree(realm_jwks_dir)
        changed = True
    active_path = _plugin_path(find_plugin(api, token, a.plugin_id))
    current_extracted_real = os.path.realpath(current_extracted)
    if os.path.exists(current_extracted) and active_path != current_extracted_real:
        shutil.rmtree(current_extracted)
        changed = True

    print("rollback=ok changed=%d" % (1 if changed else 0))


if __name__ == "__main__":
    try:
        main()
    except RollbackError as exc:
        raise SystemExit(str(exc))
