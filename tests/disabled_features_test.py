#!/usr/bin/env python3
"""Host-free template/assertion tests for disabled optional features."""
import copy
import json
import re
import subprocess
import sys
import tempfile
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


env = Environment(trim_blocks=True, lstrip_blocks=False)
env.filters["bool"] = ansible_bool
env.filters["to_json"] = ansible_to_json
env.filters["regex_replace"] = ansible_regex_replace
env.filters["combine"] = ansible_combine
env.filters["zip"] = ansible_zip
env.filters["extract"] = ansible_extract
env.globals["lookup"] = ansible_lookup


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
                    rendered = env.from_string(value).render(**resolved)
                    parsed = yaml.safe_load(rendered)
                except Exception:
                    continue
                if parsed != value:
                    resolved[key] = parsed
                    changed = True
        if not changed:
            break
    return resolved


def merged_context(role, overrides=None):
    inventory = load_yaml(ROOT / "inventory.example.yml")
    lock = load_yaml(ROOT / "components.lock.yml")
    ctx = {"components_lock": lock}
    for defaults_path in sorted((ROOT / "roles").glob("*/defaults/main.yml")):
        if defaults_path.parts[-3].startswith(("geerlingguy.", "nginxinc.")):
            continue
        data = load_yaml(defaults_path) or {}
        for key, value in data.items():
            ctx.setdefault(key, value)
    for key, value in inventory["all"]["vars"].items():
        ctx[key] = value
    ctx.update(overrides or {})
    return resolve_strings(ctx)


def render(role, template_name, overrides=None):
    ctx = merged_context(role, overrides)
    path = ROOT / "roles" / role / "templates" / template_name
    return env.from_string(path.read_text(encoding="utf-8")).render(**ctx), ctx


def find_task(tasks, name):
    for task in tasks:
        if isinstance(task, dict) and task.get("name") == name:
            return task
    raise AssertionError("task not found: " + name)


def when_text(task):
    when = task.get("when")
    if isinstance(when, list):
        return " ".join(str(x) for x in when)
    if when is None:
        return ""
    return str(when)


def main():
    inventory = load_yaml(ROOT / "inventory.example.yml")
    inv = inventory["all"]["vars"]
    lock = load_yaml(ROOT / "components.lock.yml")

    # 1. Defaults: optional features disabled and neutral empty maps.
    assert inv["letsencrypt_environment"] == "staging"
    assert inv["letsencrypt_challenge"] == "webroot"
    assert inv["podman_network_mode"] == "none"
    assert inv["egress_allowlist"] == []
    assert inv["initial_agents"] == []
    assert inv["agentgateway_mcp_targets"] == []
    assert "agentgateway_env_secret_overrides" not in inv
    assert "agentgateway_env_secrets_map" not in inv
    assert inv["opencode_provider_tokens"] == {}
    assert inv["agent_identity"]["service_targets"] == []
    assert inv["agent_identity"]["tool_rules"] == []
    for flag in (
        "agentgateway_ui_enabled",
        "company_export_enabled",
        "company_skills_enabled",
        "dns_acme_enabled",
        "restricted_egress_enabled",
    ):
        assert inv[flag] is False, flag
    assert inv["company_skills_source"] == ""
    assert inv["company_skills_ref"] == ""
    assert inv["company_skills_expected_count"] == 0
    assert inv["company_skills_attach"] == "all"
    assert inv["component_mirror_base_url"] == ""
    assert inv["component_cosign_public_key_path"] == "paperclip-podman-adapter-cosign.pub"
    assert inv["component_helper_cosign_public_key_path"] == "keycloak-mcp-helper-cosign.pub"
    assert inv["runtime_image_registry_mirror"] == ""
    assert re.fullmatch(r"v[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?", str(lock["release"]))
    assert "draft" not in str(lock).lower()

    # 2. Agentgateway with targets/UI/secrets disabled.
    agw_text, agw_ctx = render("agentgateway", "config.yaml.j2")
    agw = yaml.safe_load(agw_text)
    assert agw["mcp"]["targets"] == []
    assert "  targets: []" in agw_text
    assert set(agw["gateways"].keys()) == {"default"}
    assert "ui-gateway" not in agw_text and "\nui:" not in agw_text
    policies = agw["mcp"]["policies"]
    assert policies["jwtAuth"]["mode"] == "strict"
    providers = policies["jwtAuth"]["providers"]
    assert len(providers) == 1
    assert providers[0]["issuer"].startswith("https://")
    assert providers[0]["audiences"] == ["agentgateway"]
    assert providers[0]["jwks"]["url"].startswith("https://")
    for forbidden in ("apiKey", "apiKeys", "static", "fallback"):
        assert forbidden not in policies, forbidden
    rules = policies["authorization"]["rules"]
    assert rules == [{"require": "false"}], rules
    expiry_text, _ = render(
        "agentgateway",
        "config.yaml.j2",
        {"initial_agents": [{"agent_id": "alpha1", "agent_name": "Alpha One", "target": "echo"}]},
    )
    expiry_cfg = yaml.safe_load(expiry_text)
    expiry_rules = expiry_cfg["mcp"]["policies"]["authorization"]["rules"]
    assert len(expiry_rules) == 1
    expr = expiry_rules[0]["require"]
    assert 'jwt.iss == "https://keycloak.example.com/realms/paperclip"' in expr, expr
    assert 'jwt.azp == "pc-agent-alpha1"' in expr, expr
    assert '"executor" in jwt.realm_access.roles' in expr, expr
    assert "request.startTime < timestamp(jwt.exp)" in expr, expr
    assert "mcp.methodName" in expr, expr
    for forbidden in ("backendAuth", "value:", "client_secret", "api_key"):
        assert forbidden not in agw_text, forbidden
    env_text, _ = render("agentgateway", "agentgateway.env.j2")
    assert env_text.strip() == ""

    # Non-empty targets render as a valid YAML block sequence under Ansible's
    # trim_blocks default, and the env map renders one KEY=value line per entry.
    fixture_targets = [
        {
            "name": "echo",
            "url": "http://127.0.0.1:3901/mcp",
            "token_env": "AGW_ECHO_TOKEN",
        },
        {
            "name": "echo-header",
            "url": "https://example.invalid/mcp",
            "token_env": "AGW_ECHO_HEADER_TOKEN",
            "header": "X-Api-Key",
        },
    ]
    fixture_vault = {
        "agw_echo_token": "test-fixture-token",
        "agw_echo_header_token": "test-fixture-header-token",
    }
    fixture_secrets = {
        "AGW_ECHO_TOKEN": "test-fixture-token",
        "AGW_ECHO_HEADER_TOKEN": "test-fixture-header-token",
    }
    targets_text, _ = render(
        "agentgateway",
        "config.yaml.j2",
        {"agentgateway_mcp_targets": fixture_targets},
    )
    targets_cfg = yaml.safe_load(targets_text)
    assert targets_cfg["mcp"]["targets"] == [
        {
            "name": "echo",
            "mcp": {"host": "http://127.0.0.1:3901/mcp"},
            "policies": {
                "backendAuth": {"key": {"value": "$AGW_ECHO_TOKEN"}},
            },
        },
        {
            "name": "echo-header",
            "mcp": {"host": "https://example.invalid/mcp"},
            "policies": {
                "backendAuth": {
                    "key": {
                        "value": "$AGW_ECHO_HEADER_TOKEN",
                        "location": {
                            "header": {"name": "X-Api-Key", "prefix": ""},
                        },
                    },
                },
            },
        },
    ], targets_cfg["mcp"]["targets"]
    assert "targets:  - name:" not in targets_text
    targets_env_text, _ = render(
        "agentgateway",
        "agentgateway.env.j2",
        {"agentgateway_mcp_targets": fixture_targets, **fixture_vault},
    )
    assert targets_env_text.splitlines() == [
        "AGW_ECHO_TOKEN=test-fixture-token",
        "AGW_ECHO_HEADER_TOKEN=test-fixture-header-token",
    ], targets_env_text

    # Config/env changes must restart Agentgateway before readiness is checked.
    agw_tasks = load_yaml(ROOT / "roles/agentgateway/tasks/main.yml")
    agw_task_names = [t.get("name") for t in agw_tasks if isinstance(t, dict)]
    flush_name = "Flush pending Agentgateway restarts before readiness"
    readiness_name = "Wait for the Agentgateway readiness metric to report synchronized configuration"
    assert flush_name in agw_task_names, flush_name
    assert readiness_name in agw_task_names, readiness_name
    assert agw_task_names.index(flush_name) < agw_task_names.index(readiness_name)
    flush_task = find_task(agw_tasks, flush_name)
    assert (
        flush_task.get("ansible.builtin.meta") == "flush_handlers"
        or flush_task.get("meta") == "flush_handlers"
    )
    for notify_name in (
        "Write the strict-JWT Agentgateway configuration",
        "Write the optional Agentgateway environment secrets file",
    ):
        notify = find_task(agw_tasks, notify_name).get("notify")
        assert notify == "Restart agentgateway", (notify_name, notify)

    # Validate-only must receive the same environment secrets the unit loads,
    # while staying no_log so secret values are not logged.
    validate_name = "Validate the rendered configuration with the pinned Agentgateway binary"
    validate_task = find_task(agw_tasks, validate_name)
    assert validate_task.get("no_log") is True, validate_name
    validate_env_expr = validate_task.get("environment")
    assert isinstance(validate_env_expr, str) and "agentgateway_effective_env_secrets_map" in validate_env_expr
    staging_ctx = merged_context(
        "agentgateway",
        {
            "agentgateway_mcp_targets": fixture_targets,
            **fixture_vault,
            "letsencrypt_environment": "staging",
        },
    )
    staging_env = yaml.safe_load(env.from_string(validate_env_expr).render(**staging_ctx))
    assert staging_env["AGW_ECHO_TOKEN"] == "test-fixture-token", staging_env
    assert staging_env["AGW_ECHO_HEADER_TOKEN"] == "test-fixture-header-token", staging_env
    assert staging_env["SSL_CERT_FILE"] == "/etc/agentgateway/staging-ca-roots.pem", staging_env
    prod_ctx = merged_context(
        "agentgateway",
        {
            "agentgateway_mcp_targets": fixture_targets,
            **fixture_vault,
            "letsencrypt_environment": "production",
        },
    )
    prod_env = yaml.safe_load(env.from_string(validate_env_expr).render(**prod_ctx))
    assert prod_env == fixture_secrets, prod_env

    # No static API-key fallback credential is consumed by any role/playbook.
    for path in list((ROOT / "roles").rglob("*")) + list((ROOT / "playbooks").rglob("*")):
        if path.is_file() and path.suffix in (".yml", ".yaml", ".j2", ".py", ".sh"):
            if any(part.startswith(("geerlingguy.", "nginxinc.")) for part in path.parts):
                continue
            assert "agentgateway_client_api_key" not in path.read_text(errors="ignore"), path

    # UI disabled even when a UI domain is supplied renders no UI gateway/config.
    ui_text, _ = render("agentgateway", "config.yaml.j2", {"agentgateway_ui_domain": "ui.example.com"})
    ui_cfg = yaml.safe_load(ui_text)
    assert set(ui_cfg["gateways"].keys()) == {"default"}
    assert "ui" not in ui_cfg

    # 3. Reverse proxy guards: optional vhosts only installed when enabled/domained.
    rp_tasks = load_yaml(ROOT / "roles/reverse_proxy/tasks/main.yml")
    ui_install = find_task(rp_tasks, "Install the optional Agentgateway UI vhost definition")
    assert "reverse_proxy_agentgateway_ui_enabled | bool" in when_text(ui_install)
    assert "reverse_proxy_agentgateway_ui_domain | length > 0" in when_text(ui_install)
    ui_remove = find_task(rp_tasks, "Remove the optional Agentgateway UI vhost definition when disabled")
    assert "not (reverse_proxy_agentgateway_ui_enabled | bool)" in when_text(ui_remove)
    gw_install = find_task(rp_tasks, "Install the Agentgateway TLS vhost definition when a domain is set")
    assert "reverse_proxy_agentgateway_domain | length > 0" in when_text(gw_install)
    gw_remove = find_task(rp_tasks, "Remove the Agentgateway vhost definition when no domain is set")
    assert "reverse_proxy_agentgateway_domain | length == 0" in when_text(gw_remove)
    vhost_text = (ROOT / "roles/reverse_proxy/tasks/enable_vhosts.yml").read_text(encoding="utf-8")
    assert "reverse_proxy_agentgateway_ui_enabled | bool" in vhost_text
    assert "reverse_proxy_agentgateway_ui_port" in (
        ROOT / "roles/reverse_proxy/defaults/main.yml"
    ).read_text(encoding="utf-8")

    # 4. TLS: staging default, explicit production opt-in, reuse, no DNS/UI extra.
    tls_ctx = merged_context("tls_certificates")
    assert tls_ctx["tls_certificates_environment"] == "staging"
    assert tls_ctx["tls_certificates_extra_domains"] == ["gateway.example.com"]
    prod_ctx = merged_context("tls_certificates", {"letsencrypt_environment": "production"})
    assert prod_ctx["tls_certificates_environment"] == "production"
    ui_enabled_ctx = merged_context(
        "tls_certificates",
        {
            "agentgateway_ui_enabled": True,
            "agentgateway_ui_domain": "ui.example.com",
            "agentgateway_domain": "",
        },
    )
    assert ui_enabled_ctx["tls_certificates_extra_domains"] == ["ui.example.com"]
    ui_no_domain_ctx = merged_context(
        "tls_certificates",
        {"agentgateway_ui_enabled": True, "agentgateway_ui_domain": ""},
    )
    assert ui_no_domain_ctx["tls_certificates_extra_domains"] == ["gateway.example.com"]
    tls_tasks_text = (ROOT / "roles/tls_certificates/tasks/main.yml").read_text(encoding="utf-8")
    assert "--force-renewal" not in tls_tasks_text
    assert "not (item.stat.exists | default(false)) or" in tls_tasks_text
    assert "--staging" in tls_tasks_text and "tls_certificates_environment == 'staging'" in tls_tasks_text
    for path in (ROOT / "roles").rglob("*"):
        if path.is_file() and not any(p.startswith(("geerlingguy.", "nginxinc.")) for p in path.parts):
            text = path.read_text(errors="ignore")
            assert "certbot_cloudflare_api_token" not in text, path
            assert "dns_cloudflare" not in text, path

    # 5. Podman environment defaults: none network, empty agents, helper-only OpenCode.
    env_json_text, env_ctx = render("podman_environment", "environment-config.json.j2")
    env_cfg = json.loads(env_json_text)
    image = (
        lock["components"]["adapter"]["runtime_image"]["repository"]
        + "@"
        + lock["components"]["adapter"]["runtime_image"]["digest"]
    )
    assert env_cfg == {
        "provider": "paperclip-podman",
        "image": image,
        "runtimeDir": "/run/paperclip",
        "cgroupRoot": inv["podman_cgroup_root"],
        "podmanBinary": "/usr/bin/podman",
        "rootless": True,
        "networkMode": "none",
        "subuidUser": "paperclip",
        "remoteCwd": "/workspace",
        "workspaceSizeMb": 4096,
    }, env_cfg
    assert env_ctx["podman_environment_network_mode"] == "none"
    assert "restrictedEgress" not in env_cfg
    fixture_identity = {
        "client_id_prefix": "pc-agent-",
        "claim_namespace": "paperclip",
        "gateway_audience": "agentgateway",
        "executor_role": "executor",
        "service_targets": [{"name": "echo"}],
        "tool_rules": [],
    }
    restricted_text, restricted_ctx = render(
        "podman_environment",
        "environment-config.json.j2",
        {
            "podman_network_mode": "restricted_egress",
            "restricted_egress_enabled": True,
            "agent_identity": fixture_identity,
            "egress_allowlist": ["allowed.example"],
        },
    )
    restricted_cfg = json.loads(restricted_text)
    assert restricted_cfg["networkMode"] == "restricted_egress"
    assert restricted_cfg["restrictedEgress"] == {
        "policyGatePath": "/usr/local/lib/paperclip-egress/policy-gate.sh",
        "varsPath": "/etc/paperclip-egress/vars.env",
        "proxyUser": "paperclip-egress",
        "proxyPort": 3128,
        "bridgeSubnet": "10.88.0.0/29",
        "bridgeGateway": "10.88.0.1",
        "bridgeOwner": "helper",
        "bridgeHelperPath": "/usr/local/lib/paperclip-egress/attempt-bridge.sh",
        "attachMode": "netns",
        "netnsDir": "/run/netns",
        "tokenPython": "/usr/bin/python3",
        "tokenHelperPath": "/usr/local/lib/paperclip-egress/register_token.py",
        "tokenTtlSeconds": 900,
        "noProxy": "127.0.0.1,localhost",
        "elevation": ["sudo", "-n"],
    }, restricted_cfg
    assert restricted_ctx["podman_environment_network_mode"] == "restricted_egress"
    pe_defaults = load_yaml(ROOT / "roles/podman_environment/defaults/main.yml")
    assert pe_defaults["podman_environment_restricted_egress_enabled"].startswith("{{")
    pe_tasks_text = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "validate_environment_config.py" in pe_tasks_text
    assert "restricted_egress_enabled" in pe_tasks_text

    def run_validator(doc):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump(doc, fh)
            path = fh.name
        try:
            return subprocess.run(
                [sys.executable, str(ROOT / "roles/podman_environment/files/validate_environment_config.py"), "--config", path],
                capture_output=True,
                text=True,
            )
        finally:
            __import__("os").unlink(path)

    assert run_validator(env_cfg).returncode == 0
    assert run_validator(restricted_cfg).returncode == 0
    invalid_cases = []
    invalid_cases.append(("missing_restrictedEgress", {k: v for k, v in restricted_cfg.items() if k != "restrictedEgress"}))
    bad = copy.deepcopy(restricted_cfg)
    bad["restrictedEgress"].pop("policyGatePath")
    invalid_cases.append(("missing_policyGatePath", bad))
    bad = copy.deepcopy(restricted_cfg)
    bad["restrictedEgress"]["proxyPort"] = 0
    invalid_cases.append(("invalid_proxyPort", bad))
    bad = copy.deepcopy(restricted_cfg)
    bad["restrictedEgress"]["bridgeGateway"] = "10.89.0.1"
    invalid_cases.append(("gateway_outside_subnet", bad))
    bad = copy.deepcopy(restricted_cfg)
    bad["restrictedEgress"]["attachMode"] = "netns"
    bad["restrictedEgress"]["bridgeOwner"] = "adapter"
    invalid_cases.append(("netns_without_helper", bad))
    bad = copy.deepcopy(restricted_cfg)
    bad["restrictedEgress"]["tokenTtlSeconds"] = 10
    invalid_cases.append(("ttl_out_of_range", bad))
    bad = copy.deepcopy(restricted_cfg)
    bad["restrictedEgress"]["unknownOption"] = "x"
    invalid_cases.append(("unknown_restricted_option", bad))
    bad = copy.deepcopy(restricted_cfg)
    bad["privileged"] = True
    invalid_cases.append(("forbidden_top_level_option", bad))
    bad = copy.deepcopy(env_cfg)
    bad["restrictedEgress"] = restricted_cfg["restrictedEgress"]
    invalid_cases.append(("restricted_block_with_none_mode", bad))
    for name, doc in invalid_cases:
        result = run_validator(doc)
        assert result.returncode != 0, (name, result.stdout, result.stderr)
    initial_text, _ = render("podman_environment", "initial-agents.json.j2")
    assert initial_text.strip() == "[]"
    assert json.loads(initial_text) == []
    oc_text, _ = render("podman_environment", "opencode.json.j2")
    oc = json.loads(oc_text)
    assert set(oc.keys()) == {"$schema", "mcp"}
    assert set(oc["mcp"].keys()) == {"agentgateway"}
    assert "/opt/keycloak-mcp-helper/" in " ".join(oc["mcp"]["agentgateway"]["command"])
    for forbidden in ("provider", "model", "apiKey", "token"):
        assert forbidden not in oc_text, forbidden

    # 5b. Persistent runtime credentials survive restarts and reboot.
    rp_defaults = load_yaml(ROOT / "roles/rootless_podman/defaults/main.yml")
    assert rp_defaults["rootless_podman_runtime_dir"] == "/run/paperclip"
    assert rp_defaults["rootless_podman_runtime_state_dir"] == "{{ rootless_podman_runtime_state_root }}/runtime"
    dropin_text = (ROOT / "roles/rootless_podman/templates/50-cgroup-delegation.conf.j2").read_text(encoding="utf-8")
    assert "RuntimeDirectory=paperclip" not in dropin_text
    assert "Environment=XDG_RUNTIME_DIR={{ rootless_podman_runtime_dir }}" in dropin_text
    assert "RequiresMountsFor={{ rootless_podman_runtime_dir }}/agents {{ rootless_podman_runtime_dir }}/config" in dropin_text
    mount_tpl = (ROOT / "roles/rootless_podman/templates/paperclip-runtime.mount.j2").read_text(encoding="utf-8")
    mount_render = env.from_string(mount_tpl).render(
        mount={
            "unit": "run-paperclip-agents.mount",
            "source": "/var/lib/paperclip/runtime/agents",
            "target": "/run/paperclip/agents",
            "mode": "0711",
        }
    )
    for expected in (
        "What=/var/lib/paperclip/runtime/agents",
        "Where=/run/paperclip/agents",
        "Options=bind",
        "Before=local-fs.target paperclip.service",
        "WantedBy=local-fs.target",
    ):
        assert expected in mount_render, expected
    tmpfiles_text = env.from_string(
        (ROOT / "roles/rootless_podman/templates/paperclip-runtime.tmpfiles.j2").read_text(encoding="utf-8")
    ).render(
        rootless_podman_runtime_dir="/run/paperclip",
        rootless_podman_user="paperclip",
        rootless_podman_group="paperclip",
    )
    assert "d /run/paperclip 0700 paperclip paperclip -" in tmpfiles_text
    rp_tasks = load_yaml(ROOT / "roles/rootless_podman/tasks/main.yml")
    rp_names = [t.get("name") for t in rp_tasks if isinstance(t, dict)]
    required_tasks = [
        "Preserve existing runtime credentials before enabling persistent storage",
        "Install the tmpfiles rule that restores the runtime directory at boot",
        "Install persistent runtime bind-mount units",
        "Enable and start persistent runtime mounts",
        "Delegate the Paperclip cgroup subtree and runtime directory",
    ]
    for name in required_tasks:
        assert name in rp_names, name
    assert rp_names.index("Enable and start persistent runtime mounts") < rp_names.index(
        "Delegate the Paperclip cgroup subtree and runtime directory"
    )

    pe_tasks = load_yaml(ROOT / "roles/podman_environment/tasks/main.yml")
    enrollment_tasks = [
        "Prepare each declared initial agent certificate directory and RSA keypair",
        "Create or reconcile the fixed target client scope for each declared agent",
        "Create or reconcile signed-JWT Keycloak clients for declared agents",
        "Allow the assigned realm roles in each client scope with fullScopeAllowed disabled",
        "Assign the Profile-A realm roles to each service account",
        "Render the canonical helper bridge configuration per agent",
        "Render the per-agent OpenCode configuration using the image helper only",
        "Stage each agent realm JWKS into its own config tree",
        "Stage the staging public CA roots into every agent config tree when in staging",
    ]
    for name in enrollment_tasks:
        task = find_task(pe_tasks, name)
        cond = when_text(task)
        assert "keycloak_realms_model.agents" in cond and "length > 0" in cond, (name, cond)
    pe_tasks_text = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "host_opencode=absent" in pe_tasks_text and "host_opendesign=absent" in pe_tasks_text
    assert "no host OpenCode" in pe_tasks_text.lower() or "host OpenCode" in pe_tasks_text

    # 6. Company export/import disabled by default; supported ansible-core 2.16 guard.
    ci_defaults = load_yaml(ROOT / "roles/company_export/defaults/main.yml")
    assert ci_defaults["company_export_enabled"] is False
    assert ci_defaults["company_export_repo_url"] == ""
    assert ci_defaults["company_export_ref"] == ""
    assert ci_defaults["company_export_company_name"] == ""
    assert ci_defaults["company_export_collision_policy"] == "skip"
    ci_tasks = load_yaml(ROOT / "roles/company_export/tasks/main.yml")

    def flatten_tasks(tasks, inherited_when=""):
        flattened = []
        for task in tasks:
            if not isinstance(task, dict):
                continue
            own_when = when_text(task)
            combined = " && ".join(part for part in (inherited_when, own_when) if part)
            if "block" in task:
                flattened.extend(flatten_tasks(task["block"], combined))
            else:
                flattened.append((task, combined))
        return flattened

    flat = flatten_tasks(ci_tasks)
    names = [task.get("name") for task, _ in flat]
    for task, effective_when in flat:
        meta_value = task.get("ansible.builtin.meta", task.get("meta"))
        assert meta_value != "end_role", "meta: end_role is unsupported on ansible-core 2.16.3"
        assert "company_export_enabled | bool" in effective_when, task.get("name")
    assert_idx = next(
        i for i, (task, _) in enumerate(flat)
        if task.get("name") == "Require explicit company export inputs when enabled"
    )
    plan_idx = next(
        i for i, (task, _) in enumerate(flat)
        if task.get("name") == "Validate the pinned company export package and compute required bindings"
    )
    apply_idx = next(
        i for i, (task, _) in enumerate(flat)
        if task.get("name") == "Apply the pinned structure-only company export"
    )
    assert assert_idx < plan_idx < apply_idx
    assert "company_export_bootstrap.py" in str(flat[plan_idx][0])
    assert "company_export_bootstrap.py" in str(flat[apply_idx][0])
    assert "Do nothing when company export is disabled (default)" not in names

    # 6b. Restricted egress uses the same supported guard and no role uses meta: end_role.
    re_tasks = load_yaml(ROOT / "roles/restricted_egress/tasks/main.yml")
    re_flat = flatten_tasks(re_tasks)
    assert re_flat, "restricted_egress tasks must exist inside the guarded block"
    for task, effective_when in re_flat:
        assert task.get("ansible.builtin.meta", task.get("meta")) != "end_role"
        assert "restricted_egress_enabled" in effective_when, task.get("name")
        assert "podman_network_mode" in effective_when, task.get("name")

    def task_dicts(node):
        if isinstance(node, dict):
            if any(key in node for key in ("name", "ansible.builtin.meta", "meta", "block")):
                yield node
            for value in node.values():
                yield from task_dicts(value)
        elif isinstance(node, list):
            for item in node:
                yield from task_dicts(item)

    role_task_files = [
        path
        for path in sorted((ROOT / "roles").glob("*/tasks/*.yml"))
        if not path.parts[-3].startswith(("geerlingguy.", "nginxinc."))
    ]
    assert role_task_files
    for path in role_task_files + sorted((ROOT / "playbooks").rglob("*.yml")):
        for task in task_dicts(load_yaml(path)):
            meta_value = task.get("ansible.builtin.meta", task.get("meta"))
            assert meta_value != "end_role", path

    # 7. No host OpenCode/OpenDesign installation paths in public roles/playbooks.
    for bad in ("roles/opencode", "roles/opendesign"):
        assert not (ROOT / bad).exists(), bad
    install_text = (ROOT / "playbooks/install.yml").read_text(encoding="utf-8")
    assert "name: opencode" not in install_text and "opendesign" not in install_text.lower()
    for path in list((ROOT / "roles").rglob("*")) + list((ROOT / "playbooks").rglob("*")):
        if path.is_file() and not any(p.startswith(("geerlingguy.", "nginxinc.")) for p in path.parts):
            text = path.read_text(errors="ignore")
            assert "@opencode/cli" not in text, path

    # 8. Collections discovery and clean-host prerequisites.
    ansible_cfg = (ROOT / "ansible.cfg").read_text(encoding="utf-8")
    assert "collections_path" not in ansible_cfg, "project-relative collections_path must not be configured"
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "python3-venv" in readme and "cosign" in readme
    assert "./collections" not in readme or "project-relative" in readme
    sp_defaults = load_yaml(ROOT / "roles/system_packages/defaults/main.yml")
    assert sp_defaults["system_packages_cosign_version"] == "2.5.2"
    assert sp_defaults["system_packages_cosign_sha256"] == "bcfeae05557a9f313ee4392d2f335d0ff69ebbfd232019e3736fb04999fe1734"
    components_doc = (ROOT / "docs/components.md").read_text(encoding="utf-8")
    assert sp_defaults["system_packages_cosign_version"] in readme
    assert sp_defaults["system_packages_cosign_version"] in components_doc
    sp_tasks = load_yaml(ROOT / "roles/system_packages/tasks/main.yml")
    cosign_task = find_task(sp_tasks, "Install pinned cosign for component provenance verification")
    assert "sha256:{{ system_packages_cosign_sha256 }}" == cosign_task["ansible.builtin.get_url"]["checksum"]

    print("disabled_features=pass")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as exc:
        print("disabled_features=fail: " + str(exc), file=sys.stderr)
        raise
