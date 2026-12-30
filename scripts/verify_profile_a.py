#!/usr/bin/env python3
"""Read-only verification of signed-JWT clients and Profile-A access tokens."""
import http.client as http_client
import argparse, base64, json, os, pwd, re, ssl, stat, subprocess, sys, tempfile, time, urllib.error, urllib.parse, urllib.request, uuid, yaml

SAFE_AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

FORBIDDEN = {
    "project", "projectid", "task", "taskid", "session", "sessionid",
    "environment", "environmentid", "openbao", "openbaopath", "openbaopolicy",
    "vault", "mount", "mountpath", "secret", "secrets", "secretid",
    "secretref", "secretreference", "policy", "accessor", "namespace",
}

def b64u_dec(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

def b64u_enc(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

def norm_pem(value):
    return "".join((value or "").split())

def find_forbidden(value, prefix=""):
    hits = []
    if isinstance(value, list):
        for i, item in enumerate(value):
            hits += find_forbidden(item, f"{prefix}[{i}].")
    elif isinstance(value, dict):
        for key, child in value.items():
            if key.lower().replace("_", "").replace("-", "") in FORBIDDEN:
                hits.append(prefix + key)
            hits += find_forbidden(child, f"{prefix}{key}.")
    return hits

def validate_payload(payload, exp):
    errors = []
    if payload.get("iss") != exp["issuer"]:
        errors.append("ISS_MISMATCH")
    if not isinstance(payload.get("sub"), str) or not payload.get("sub"):
        errors.append("SUB_MISSING")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not (16 <= len(jti) <= 128):
        errors.append("JTI_INVALID")
    iat, expc = payload.get("iat"), payload.get("exp")
    if not isinstance(iat, int) or iat < 0:
        errors.append("IAT_INVALID")
    if not isinstance(expc, int) or expc < 0:
        errors.append("EXP_INVALID")
    if isinstance(iat, int) and isinstance(expc, int):
        if expc - iat <= 0 or expc - iat > 120:
            errors.append("LIFETIME_INVALID")
    if "nbf" in payload:
        nbf = payload.get("nbf")
        if not isinstance(nbf, int) or nbf < 0:
            errors.append("NBF_INVALID")
        elif isinstance(iat, int) and nbf > iat + 15:
            errors.append("NBF_AFTER_IAT")
    aud = payload.get("aud")
    want_aud = {exp["gateway_audience"], exp["service_audience"]}
    if not (isinstance(aud, list) and len(aud) == 2 and set(aud) == want_aud):
        errors.append("AUD_INVALID")
    if payload.get("azp") != exp["client_id"]:
        errors.append("AZP_INVALID")
    if payload.get("scope") != exp["scope"]:
        errors.append("SCOPE_INVALID")
    ns = payload.get(exp["claim_namespace"])
    if not isinstance(ns, dict):
        errors.append("NAMESPACE_MISSING")
        ns = {}
    if ns.get("service") is not None:
        errors.append("PROFILE_CONFUSION_SERVICE")
    if ns.get("agent_id") != exp["agent_id"]:
        errors.append("AGENT_MISMATCH")
    targets = ns.get("targets")
    if not isinstance(targets, list) or targets != [exp["target"]]:
        errors.append("TARGETS_INVALID")
    if ns.get("permissions") != exp["permissions"]:
        errors.append("PERMISSIONS_INVALID")
    roles = (payload.get("realm_access") or {}).get("roles") if isinstance(payload.get("realm_access"), dict) else None
    if not isinstance(roles, list) or exp["executor_role"] not in roles:
        errors.append("EXECUTOR_ROLE_MISSING")
    for required_role in exp.get("roles", []):
        if not isinstance(roles, list) or required_role not in roles:
            errors.append("ROLE_MISSING")
    if find_forbidden(payload):
        errors.append("FORBIDDEN_CLAIM")
    return errors

def validate_llm_payload(payload, exp):
    """Validate the single-purpose LLM token profile.

    Only the LLM scope and identity/role/temporal claims are accepted. The
    MCP target namespace claim, service audience, and combined scopes are
    rejected so a token cannot satisfy both profiles at once.
    """
    errors = []
    if payload.get("iss") != exp["issuer"]:
        errors.append("ISS_MISMATCH")
    subject = payload.get("sub")
    if not isinstance(subject, str) or not subject:
        errors.append("SUB_MISSING")
    elif exp.get("expected_sub") and subject != exp["expected_sub"]:
        errors.append("SUB_MISMATCH")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not (16 <= len(jti) <= 128):
        errors.append("JTI_INVALID")
    iat, expc = payload.get("iat"), payload.get("exp")
    if not isinstance(iat, int) or iat < 0:
        errors.append("IAT_INVALID")
    if not isinstance(expc, int) or expc < 0:
        errors.append("EXP_INVALID")
    if isinstance(iat, int) and isinstance(expc, int):
        if expc - iat <= 0 or expc - iat > 120:
            errors.append("LIFETIME_INVALID")
    if "nbf" in payload:
        nbf = payload.get("nbf")
        if not isinstance(nbf, int) or nbf < 0:
            errors.append("NBF_INVALID")
        elif isinstance(iat, int) and nbf > iat + 15:
            errors.append("NBF_AFTER_IAT")
    aud = payload.get("aud")
    gateway_audience = exp["gateway_audience"]
    if not (
        (isinstance(aud, str) and aud == gateway_audience)
        or (isinstance(aud, list) and len(aud) == 1 and aud[0] == gateway_audience)
    ):
        errors.append("AUD_INVALID")
    if payload.get("azp") != exp["client_id"]:
        errors.append("AZP_INVALID")
    if payload.get("scope") != exp["scope"]:
        errors.append("SCOPE_INVALID")
    if exp["claim_namespace"] in payload:
        errors.append("MCP_NAMESPACE_PRESENT")
    roles = (payload.get("realm_access") or {}).get("roles") if isinstance(payload.get("realm_access"), dict) else None
    if not isinstance(roles, list) or exp["executor_role"] not in roles:
        errors.append("EXECUTOR_ROLE_MISSING")
    for required_role in exp.get("required_roles", []):
        if not isinstance(roles, list) or required_role not in roles:
            errors.append("ROLE_MISSING")
    for forbidden_role in exp.get("forbidden_roles", []):
        if isinstance(roles, list) and forbidden_role in roles:
            errors.append("ROLE_UNEXPECTED")
    expected_architect = exp.get("expected_architect")
    if expected_architect is True:
        if not isinstance(roles, list) or "architect" not in roles:
            errors.append("ARCHITECT_ROLE_MISSING")
    elif expected_architect is False:
        if isinstance(roles, list) and "architect" in roles:
            errors.append("ARCHITECT_ROLE_UNEXPECTED")
    if find_forbidden(payload):
        errors.append("FORBIDDEN_CLAIM")
    return errors

def validate_integration_config(bridge, opencode, *, expected_target, expected_agent_id, expected_client_id):
    """Validate helper bridge.json and OpenCode MCP config for one enrolled agent.

    Returns a list of error codes grouped by surface (``bridge_*`` or
    ``opencode_*``) so callers can fail closed on either integration defect.
    """
    errors = []
    if not isinstance(bridge, dict):
        return ["bridge_not_object"]
    for key in (
        "issuer", "tokenEndpoint", "clientId", "agentId", "kid",
        "privateKeyPath", "jwksFile", "gatewayUrl",
    ):
        if not isinstance(bridge.get(key), str) or not bridge.get(key):
            errors.append(f"bridge_missing_{key}")
    if bridge.get("clientId") != expected_client_id:
        errors.append("bridge_client_id_mismatch")
    if bridge.get("agentId") != expected_agent_id:
        errors.append("bridge_agent_id_mismatch")
    if bridge.get("target") != expected_target:
        errors.append("bridge_target_mismatch")
    if bridge.get("privateKeyPath") != "/run/paperclip/secrets/private-key.pem":
        errors.append("bridge_private_key_path_mismatch")
    if bridge.get("jwksFile") != "/run/paperclip/config/realm-jwks.json":
        errors.append("bridge_jwks_path_mismatch")

    identity = bridge.get("identity")
    if not isinstance(identity, dict):
        errors.append("bridge_identity_invalid")
        identity = {}
    targets = identity.get("serviceTargets")
    if not isinstance(targets, list) or not targets:
        errors.append("bridge_service_targets_missing")
        targets = []
    target_map = {}
    for target in targets:
        if not isinstance(target, dict):
            errors.append("bridge_service_target_invalid")
            continue
        name = target.get("name")
        if not isinstance(name, str) or not name:
            errors.append("bridge_service_target_name_missing")
            continue
        permissions = target.get("permissions")
        if not isinstance(permissions, list) or not permissions or not all(
            isinstance(permission, str) and permission for permission in permissions
        ):
            errors.append(f"bridge_target_{name}_permissions_invalid")
            permissions = []
        for field in ("serviceAudience", "scope", "executionServiceClient"):
            if not isinstance(target.get(field), str) or not target.get(field):
                errors.append(f"bridge_target_{name}_missing_{field}")
        target_map[name] = set(permissions)
    if expected_target not in target_map:
        errors.append("bridge_expected_target_missing")

    rules = identity.get("toolRules")
    if not isinstance(rules, list) or not rules:
        errors.append("bridge_tool_rules_empty")
        rules = []
    seen_rules = set()
    target_has_rule = set()
    for rule in rules:
        if not isinstance(rule, dict):
            errors.append("bridge_tool_rule_invalid")
            continue
        target = rule.get("target")
        tool = rule.get("tool")
        permission = rule.get("permission")
        if not all(isinstance(value, str) and value for value in (target, tool, permission)):
            errors.append("bridge_tool_rule_field_missing")
            continue
        if target not in target_map:
            errors.append(f"bridge_tool_rule_unknown_target_{target}")
        elif permission not in target_map[target]:
            errors.append(f"bridge_tool_rule_unmapped_permission_{target}_{tool}")
        key = (target, tool)
        if key in seen_rules:
            errors.append(f"bridge_tool_rule_duplicate_{target}_{tool}")
        seen_rules.add(key)
        target_has_rule.add(target)
    if expected_target not in target_has_rule:
        errors.append("bridge_expected_target_tool_rule_missing")

    if not isinstance(opencode, dict):
        errors.append("opencode_not_object")
        return errors
    mcp = opencode.get("mcp")
    entry = mcp.get("agentgateway") if isinstance(mcp, dict) else None
    if not isinstance(entry, dict):
        errors.append("opencode_mcp_agentgateway_missing")
        return errors
    if entry.get("enabled") is not True or entry.get("type") != "local":
        errors.append("opencode_mcp_agentgateway_disabled")
    command = entry.get("command")
    if not (
        isinstance(command, list)
        and command
        and all(isinstance(part, str) for part in command)
        and any(part.endswith("/keycloak-mcp-bridge.js") for part in command)
    ):
        errors.append("opencode_mcp_agentgateway_command_invalid")
    environment = entry.get("environment")
    if not (
        isinstance(environment, dict)
        and isinstance(environment.get("KEYCLOAK_MCP_CONFIG"), str)
        and environment["KEYCLOAK_MCP_CONFIG"].startswith("/run/paperclip/config/")
    ):
        errors.append("opencode_mcp_agentgateway_env_invalid")
    return errors


def self_test():
    now = 1800000000
    exp = {
        "issuer": "https://kc.example/realms/paperclip",
        "agent_id": "alpha1",
        "client_id": "pc-agent-alpha1",
        "gateway_audience": "agentgateway",
        "service_audience": "svc-echo",
        "scope": "target:echo",
        "target": "echo",
        "permissions": ["echo.read"],
        "executor_role": "executor",
        "claim_namespace": "paperclip",
    }
    base = {
        "iss": exp["issuer"], "sub": "agent-sub", "aud": ["svc-echo", "agentgateway"],
        "jti": "a" * 32, "iat": now, "exp": now + 120, "azp": exp["client_id"],
        "scope": exp["scope"], "realm_access": {"roles": ["executor"]},
        "paperclip": {"agent_id": "alpha1", "targets": ["echo"], "permissions": ["echo.read"]},
    }
    def expect(name, mutate, should_pass=False):
        payload = json.loads(json.dumps(base))
        mutate(payload)
        errs = validate_payload(payload, exp)
        if (len(errs) == 0) != should_pass:
            raise SystemExit(f"self-test failed: {name}: {errs}")
    expect("valid", lambda p: None, should_pass=True)
    expect("missing_nbf_allowed", lambda p: p.pop("nbf", None), should_pass=True)
    expect("aud_order_independent", lambda p: p.__setitem__("aud", ["agentgateway", "svc-echo"]), should_pass=True)
    expect("cross_agent_azp", lambda p: p.__setitem__("azp", "pc-agent-beta"))
    expect("cross_agent_agent_id", lambda p: p["paperclip"].__setitem__("agent_id", "beta1"))
    expect("missing_namespace", lambda p: p.pop("paperclip"))
    expect("missing_targets", lambda p: p["paperclip"].pop("targets"))
    expect("service_claim", lambda p: p["paperclip"].__setitem__("service", "svc-echo"))
    expect("forbidden_nested", lambda p: p.__setitem__("ctx", {"environment": "x"}))
    expect("invalid_nbf", lambda p: p.__setitem__("nbf", "now"))
    expect("aud_extra", lambda p: p.__setitem__("aud", ["svc-echo", "agentgateway", "extra"]))
    expect("aud_missing", lambda p: p.__setitem__("aud", ["agentgateway"]))
    expect("aud_duplicate", lambda p: p.__setitem__("aud", ["svc-echo", "svc-echo"]))
    expect("scope_extra", lambda p: p.__setitem__("scope", "target:echo extra"))
    expect("lifetime_121", lambda p: p.__setitem__("exp", now + 121))
    expect("executor_missing", lambda p: p.__setitem__("realm_access", {"roles": []}))
    bridge = {
        "issuer": exp["issuer"],
        "tokenEndpoint": exp["issuer"] + "/protocol/openid-connect/token",
        "clientId": exp["client_id"],
        "agentId": exp["agent_id"],
        "kid": "kid-1",
        "privateKeyPath": "/run/paperclip/secrets/private-key.pem",
        "jwksFile": "/run/paperclip/config/realm-jwks.json",
        "gatewayUrl": "https://gateway.example/mcp",
        "target": "echo",
        "identity": {
            "clientIdPrefix": "pc-agent-",
            "claimNamespace": "paperclip",
            "gatewayAudience": "agentgateway",
            "executorRole": "executor",
            "serviceTargets": [{
                "name": "echo",
                "serviceAudience": "svc-echo",
                "scope": "target:echo",
                "executionServiceClient": "svc-echo-client",
                "permissions": ["echo.read"],
            }],
            "toolRules": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
        },
    }
    opencode = {"mcp": {"agentgateway": {
        "type": "local",
        "command": ["node", "/opt/keycloak-mcp-helper/dist/bin/keycloak-mcp-bridge.js"],
        "environment": {"KEYCLOAK_MCP_CONFIG": "/run/paperclip/config/bridge.json"},
        "enabled": True,
    }}}
    ctx = {"expected_target": "echo", "expected_agent_id": "alpha1", "expected_client_id": "pc-agent-alpha1"}
    if validate_integration_config(bridge, opencode, **ctx):
        raise SystemExit("self-test failed: valid integration config rejected")
    bad_bridge = json.loads(json.dumps(bridge))
    bad_bridge["identity"]["serviceTargets"][0].pop("executionServiceClient")
    if not any(e.startswith("bridge_") for e in validate_integration_config(bad_bridge, opencode, **ctx)):
        raise SystemExit("self-test failed: missing executionServiceClient accepted")
    bad_bridge = json.loads(json.dumps(bridge))
    bad_bridge["identity"]["toolRules"] = []
    if "bridge_tool_rules_empty" not in validate_integration_config(bad_bridge, opencode, **ctx):
        raise SystemExit("self-test failed: empty toolRules accepted")
    bad_opencode = {"mcp": {}}
    if not any(e.startswith("opencode_") for e in validate_integration_config(bridge, bad_opencode, **ctx)):
        raise SystemExit("self-test failed: missing MCP entry accepted")

    llm_exp = {
        "issuer": exp["issuer"],
        "client_id": exp["client_id"],
        "gateway_audience": exp["gateway_audience"],
        "scope": "llm.infer",
        "executor_role": "executor",
        "required_roles": [],
        "forbidden_roles": ["architect"],
        "expected_architect": False,
        "expected_sub": "agent-sub",
        "claim_namespace": exp["claim_namespace"],
    }
    llm_base = {
        "iss": exp["issuer"], "sub": "agent-sub", "aud": ["agentgateway"],
        "jti": "b" * 32, "iat": now, "exp": now + 120, "azp": exp["client_id"],
        "scope": "llm.infer", "realm_access": {"roles": ["executor"]},
    }
    def expect_llm(name, mutate, expected_exp=None, should_pass=False):
        payload = json.loads(json.dumps(llm_base))
        mutate(payload)
        errs = validate_llm_payload(payload, expected_exp or llm_exp)
        if (len(errs) == 0) != should_pass:
            raise SystemExit(f"self-test failed llm: {name}: {errs}")
    expect_llm("valid", lambda p: None, should_pass=True)
    expect_llm("scalar_audience_valid", lambda p: p.__setitem__("aud", "agentgateway"), should_pass=True)
    expect_llm("scalar_audience_wrong", lambda p: p.__setitem__("aud", "other"))
    expect_llm("scalar_audience_empty", lambda p: p.__setitem__("aud", ""))
    expect_llm("combined_scope", lambda p: p.__setitem__("scope", "llm.infer target:echo"))
    expect_llm("target_scope_only", lambda p: p.__setitem__("scope", "target:echo"))
    expect_llm("mcp_audience", lambda p: p.__setitem__("aud", ["agentgateway", "svc-echo"]))
    expect_llm("aud_missing", lambda p: p.__setitem__("aud", []))
    expect_llm("aud_duplicate", lambda p: p.__setitem__("aud", ["agentgateway", "agentgateway"]))
    expect_llm("missing_namespace_ok", lambda p: None, should_pass=True)
    expect_llm("namespace_claim_present", lambda p: p.__setitem__("paperclip", {"agent_id": "alpha1"}))
    expect_llm("missing_sub", lambda p: p.pop("sub", None))
    expect_llm("wrong_subject", lambda p: p.__setitem__("sub", "other-subject"))
    expect_llm("missing_jti", lambda p: p.pop("jti", None))
    expect_llm("lifetime_121", lambda p: p.__setitem__("exp", now + 121))
    expect_llm("executor_missing", lambda p: p.__setitem__("realm_access", {"roles": []}))
    expect_llm("cross_agent_azp", lambda p: p.__setitem__("azp", "pc-agent-beta"))
    expect_llm("architect_unexpected", lambda p: p.__setitem__("realm_access", {"roles": ["executor", "architect"]}))
    expect_llm(
        "architect_expected",
        lambda p: p.__setitem__("realm_access", {"roles": ["executor", "architect"]}),
        expected_exp={**llm_exp, "expected_architect": True, "forbidden_roles": []},
        should_pass=True,
    )
    expect_llm(
        "architect_missing_when_expected",
        lambda p: None,
        expected_exp={**llm_exp, "expected_architect": True, "forbidden_roles": []},
    )
    expect_llm("forbidden_role", lambda p: p.__setitem__("realm_access", {"roles": ["executor", "other_specialist"]}),
               expected_exp={**llm_exp, "forbidden_roles": ["other_specialist"]})
    # Cross-profile isolation: an MCP token cannot satisfy the LLM profile and
    # an LLM token cannot satisfy Profile-A; a combined token satisfies neither.
    if not validate_llm_payload(base, llm_exp):
        raise SystemExit("self-test failed: MCP token accepted as LLM profile")
    if not validate_payload(llm_base, exp):
        raise SystemExit("self-test failed: LLM token accepted as Profile-A")
    combined = json.loads(json.dumps(base))
    combined["scope"] = "target:echo llm.infer"
    if not validate_payload(combined, exp) or not validate_llm_payload(combined, llm_exp):
        raise SystemExit("self-test failed: combined-scope token accepted")
    print("profile_a_self_test=pass")

def http(url, method="GET", token=None, data=None):
    body = urllib.parse.urlencode(data).encode() if data is not None else None
    req = urllib.request.Request(url, data=body, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            raw = r.read().decode()
            return r.status, json.loads(raw) if raw else None
    except urllib.error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            return e.code, json.loads(raw) if raw else raw
        except ValueError:
            return e.code, raw

def build_assertion(key_path, kid, client_id, token_url, now, ttl=60, aud=None, sub=None, iss=None, nbf=True, header_kid=None):
    header = {"alg": "RS256", "typ": "JWT", "kid": header_kid or kid}
    claims = {
        "iss": iss or client_id,
        "sub": sub or client_id,
        "aud": aud or token_url,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + ttl,
    }
    if nbf:
        claims["nbf"] = now
    signing_input = b64u_enc(json.dumps(header, separators=(",", ":")).encode()) + "." + b64u_enc(json.dumps(claims, separators=(",", ":")).encode())
    sig = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key_path], input=signing_input.encode(), capture_output=True, check=True).stdout
    return signing_input + "." + b64u_enc(sig)

def craft_expired_token(fresh_token, key_path, exp):
    parts = fresh_token.split(".")
    header = json.loads(b64u_dec(parts[0]))
    payload = json.loads(b64u_dec(parts[1]))
    now = int(time.time())
    payload["iat"] = now - 125
    payload["exp"] = exp
    if "nbf" in payload:
        payload["nbf"] = now - 125
    signing_input = (
        b64u_enc(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + b64u_enc(json.dumps(payload, separators=(",", ":")).encode())
    )
    signature = subprocess.run(
        ["openssl", "dgst", "-sha256", "-sign", key_path],
        input=signing_input.encode(),
        capture_output=True,
        check=True,
    ).stdout
    return signing_input + "." + b64u_enc(signature)

class _PinnedHTTPSConnection(http_client.HTTPSConnection):
    def __init__(self, connect_host, port, *, server_hostname, **kwargs):
        super().__init__(connect_host, port, **kwargs)
        self._server_hostname = server_hostname

    def connect(self):
        http_client.HTTPConnection.connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._server_hostname)

def _post_pinned(url, body, headers, staging, ca_file, timeout=20):
    parsed = urllib.parse.urlparse(url)
    host = parsed.hostname
    if not host:
        raise ValueError("URL missing host")
    if parsed.scheme not in ("http", "https"):
        raise ValueError("unsupported URL scheme")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    target = urllib.parse.urlunsplit(("", "", parsed.path or "/", parsed.query, ""))
    default_port = 443 if parsed.scheme == "https" else 80
    request_headers = dict(headers)
    request_headers["Host"] = host if port == default_port else f"{host}:{port}"
    if parsed.scheme == "https":
        context = ssl.create_default_context(cafile=ca_file if staging else None)
        conn = _PinnedHTTPSConnection(
            "127.0.0.1", port, server_hostname=host, timeout=timeout, context=context,
        )
    else:
        conn = http_client.HTTPConnection("127.0.0.1", port, timeout=timeout)
    try:
        conn.request("POST", target, body=body, headers=request_headers)
        response = conn.getresponse()
        text = response.read().decode("utf-8", errors="replace")
        return response.status, text
    finally:
        conn.close()

def gateway_mcp_initialize(gateway_url, token, staging, ca_file):
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-06-18",
            "capabilities": {},
            "clientInfo": {"name": "verify-profile-a", "version": "0"},
        },
    }
    headers = {
        "content-type": "application/json",
        "accept": "application/json, text/event-stream",
        "Authorization": "Bearer " + token,
    }
    try:
        code, body = _post_pinned(
            gateway_url,
            json.dumps(payload, separators=(",", ":")).encode("utf-8"),
            headers,
            staging,
            ca_file,
        )
    except Exception as exc:
        return None, str(exc)[:200]
    return code, body[:200]

def token_request(token_url, assertion, scope, staging, ca_file):
    fields = [
        ("grant_type", "client_credentials"),
        ("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer"),
        ("client_assertion", assertion),
    ]
    if scope is not None:
        fields.append(("scope", scope))
    body = urllib.parse.urlencode(fields).encode("utf-8")
    headers = {"content-type": "application/x-www-form-urlencoded"}
    try:
        code, raw = _post_pinned(token_url, body, headers, staging, ca_file)
    except Exception as exc:
        return None, {"http_error": str(exc)[:300]}
    try:
        return code, json.loads(raw) if raw else None
    except ValueError:
        return code, raw[:300]

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--self-test", action="store_true")
    lock_group = p.add_mutually_exclusive_group()
    lock_group.add_argument("--lock")
    lock_group.add_argument("--lock-b64")
    p.add_argument("--keycloak-admin-url", default="http://127.0.0.1:8081")
    p.add_argument("--keycloak-public-url")
    p.add_argument("--realm", default="paperclip")
    p.add_argument("--realms-b64")
    p.add_argument("--admin-user", default="admin")
    p.add_argument("--initial-agents")
    p.add_argument("--agent-map", default="")
    p.add_argument("--agents-dir", default="/run/paperclip/agents")
    p.add_argument("--runtime-dir", default="/run/paperclip")
    p.add_argument("--staging-ca-file", default="")
    p.add_argument("--letsencrypt-environment", default="staging")
    p.add_argument("--service-user", default="paperclip")
    p.add_argument("--identity-b64", required=False)
    p.add_argument("--admin-password-stdin", action="store_true")
    a = p.parse_args()
    if a.self_test:
        self_test()
        return
    staging = a.letsencrypt_environment == "staging"
    if a.realms_b64:
        model = json.loads(base64.b64decode(a.realms_b64).decode("utf-8"))
        shared = model.get("shared", {})
        realm_defs = {r["name"]: r for r in model.get("realms", []) if isinstance(r, dict)}
    else:
        model = None
        shared = {}
        realm_defs = {}
    if a.identity_b64:
        identity_blob = json.loads(base64.b64decode(a.identity_b64))
        agent_identity = identity_blob.get("agent_identity", identity_blob)
    else:
        agent_identity = shared
    fail = []

    def check(name, cond):
        if not cond:
            fail.append(name)

    svc_uid = pwd.getpwnam(a.service_user).pw_uid
    def mode_ok(path, mode, uid=None):
        try:
            st = os.stat(path)
            return stat.S_IMODE(st.st_mode) == mode and (uid is None or st.st_uid == uid)
        except OSError:
            return False

    realm_names = sorted(realm_defs) if realm_defs else [a.realm]
    for realm_name in realm_names:
        check(f"realm_{realm_name}_jwks_mode_0644", mode_ok(
            os.path.join(a.runtime_dir, "config", "realms", realm_name, "realm-jwks.json"), 0o644
        ))
    if model is None or model.get("legacy", False):
        check("realm_jwks_mode_0644", mode_ok(os.path.join(a.runtime_dir, "config", "realm-jwks.json"), 0o644))
    if staging:
        check("staging_ca_mode_0644", mode_ok(os.path.join(a.runtime_dir, "config", "staging-ca-roots.pem"), 0o644))

    secret_files = []
    forbidden_text = []
    for base_dir in (a.runtime_dir, a.agents_dir):
        for root, dirs, files in os.walk(base_dir):
            for name in files:
                full = os.path.join(root, name)
                low = name.lower()
                if low.endswith(".secret") or "clientsecret" in low or "client-secret" in low:
                    secret_files.append(full)
                if low.endswith(".json"):
                    try:
                        text = open(full, encoding="utf-8").read()
                    except OSError:
                        continue
                    for token in ("client_secret", "clientSecretFile", "secretFile", "clientsecret_info"):
                        if token in text:
                            forbidden_text.append(full + ":" + token)
    check("no_secret_files", not secret_files)
    check("no_secret_config_references", not forbidden_text)

    with open(a.initial_agents, encoding="utf-8") as fh:
        agents = json.load(fh)
    if model is not None and model.get("agents"):
        agents = model["agents"]
    agent_map = {}
    if a.agent_map:
        try:
            with open(a.agent_map, encoding="utf-8") as fh:
                mapped = json.load(fh)
            if not isinstance(mapped, dict) or mapped.get("schema") != "paperclip-provisioning-agent-map/v1" or not isinstance(mapped.get("agents"), dict):
                raise ValueError("malformed agent map")
            agent_map = mapped["agents"]
            check("agent_map_valid", True)
        except (OSError, ValueError):
            check("agent_map_valid", False)
            agent_map = {}
        for spec in agents:
            aid = str(spec.get("agent_id", ""))
            entry = agent_map.get(aid)
            stage_id = entry.get("paperclip_agent_id") if isinstance(entry, dict) else None
            check(f"{aid}_agent_map_entry", isinstance(stage_id, str) and bool(SAFE_AGENT_ID_RE.fullmatch(stage_id)))
    admin_password = sys.stdin.readline().rstrip("\n") if a.admin_password_stdin else os.environ.get("KEYCLOAK_ADMIN_PASSWORD", "")
    if admin_password.endswith("\r"):
        admin_password = admin_password[:-1]
    check("kc_admin_password_present", bool(admin_password))
    kc = a.keycloak_admin_url.rstrip("/")
    st, tok = http(kc + "/realms/master/protocol/openid-connect/token", "POST", data={
        "grant_type": "password", "client_id": "admin-cli",
        "username": a.admin_user, "password": admin_password,
    })
    admin = tok.get("access_token") if isinstance(tok, dict) else None
    check("kc_admin_token", st == 200 and bool(admin))
    for spec in agents:
        aid = spec["agent_id"]
        realm = spec.get("realm") or a.realm
        realm_identity = spec.get("identity") if isinstance(spec.get("identity"), dict) else agent_identity
        issuer = a.keycloak_public_url.rstrip("/") + "/realms/" + realm
        token_url = issuer + "/protocol/openid-connect/token"
        executor = realm_identity["executor_role"]
        prefix = realm_identity["client_id_prefix"]
        expected_roles = spec.get("roles") or [executor]
        target_name = spec["target"]
        matches = [t for t in realm_identity["service_targets"] if t["name"] == target_name]
        check(f"{aid}_target_defined", len(matches) == 1)
        if not matches:
            continue
        tdef = matches[0]
        expected_permissions = spec.get("permissions") if "permissions" in spec else tdef.get("permissions", [])
        client_id = prefix + aid
        stage_entry = agent_map.get(aid) if isinstance(agent_map, dict) else None
        stage_id = str(stage_entry.get("paperclip_agent_id", "")).strip() if isinstance(stage_entry, dict) else ""
        if not SAFE_AGENT_ID_RE.fullmatch(stage_id):
            stage_id = aid
        adir = os.path.join(a.agents_dir, stage_id)
        key_file = os.path.join(adir, "secrets", "private-key.pem")
        kid_file = os.path.join(adir, "config", "kid.txt")
        pub_file = os.path.join(adir, "config", "public-key.pem")
        check(f"{aid}_private_key_mode_0600", mode_ok(key_file, 0o600, svc_uid))
        for fname in ("realm-jwks.json", "public-key.pem", "kid.txt", "bridge.json", "opencode.json"):
            check(f"{aid}_config_{fname}_mode_0644", mode_ok(os.path.join(adir, "config", fname), 0o644))
        try:
            with open(os.path.join(adir, "config", "bridge.json"), encoding="utf-8") as fh:
                bridge_doc = json.load(fh)
            with open(os.path.join(adir, "config", "opencode.json"), encoding="utf-8") as fh:
                opencode_doc = json.load(fh)
            integration_errors = validate_integration_config(
                bridge_doc,
                opencode_doc,
                expected_target=target_name,
                expected_agent_id=aid,
                expected_client_id=prefix + aid,
            )
        except (OSError, ValueError):
            integration_errors = ["bridge_or_opencode_unreadable"]
        bridge_realm_checks = (
            isinstance(bridge_doc, dict)
            and bridge_doc.get("issuer") == issuer
            and bridge_doc.get("tokenEndpoint") == token_url
            and bridge_doc.get("identity", {}).get("executorRole") == executor
        )
        realm_jwks_path = os.path.join(a.runtime_dir, "config", "realms", realm, "realm-jwks.json")
        agent_jwks_path = os.path.join(adir, "config", "realm-jwks.json")
        try:
            bridge_realm_checks = bridge_realm_checks and (
                open(realm_jwks_path, encoding="utf-8").read() == open(agent_jwks_path, encoding="utf-8").read()
            )
        except OSError:
            bridge_realm_checks = False
        check(f"{aid}_bridge_realm_issuer_and_jwks", bridge_realm_checks)
        check(f"{aid}_bridge_config_schema", not [e for e in integration_errors if e.startswith("bridge_")])
        check(f"{aid}_opencode_mcp_agentgateway", not [e for e in integration_errors if e.startswith("opencode_")])
        if staging:
            check(f"{aid}_staging_ca_mode_0644", mode_ok(os.path.join(adir, "config", "staging-ca-roots.pem"), 0o644))
        kid = open(kid_file, encoding="utf-8").read().strip() if os.path.exists(kid_file) else ""
        pub = open(pub_file, encoding="utf-8").read() if os.path.exists(pub_file) else ""
        check(f"{aid}_kid_present", bool(kid))
        if not admin:
            continue
        auth_hdr = {"Authorization": "Bearer " + admin}
        def kget(path):
            req = urllib.request.Request(kc + path)
            req.add_header("Authorization", "Bearer " + admin)
            try:
                with urllib.request.urlopen(req, timeout=30) as r:
                    return r.status, json.loads(r.read().decode())
            except urllib.error.HTTPError as e:
                return e.code, None
        st, clients = kget(f"/admin/realms/{realm}/clients?clientId={urllib.parse.quote(client_id)}")
        match = [c for c in (clients or []) if c.get("clientId") == client_id]
        check(f"{aid}_client_present_once", st == 200 and len(match) == 1)
        if not match:
            continue
        c = match[0]
        attrs = c.get("attributes") or {}
        check(f"{aid}_client_enabled", c.get("enabled") is True)
        check(f"{aid}_client_confidential", c.get("publicClient") is False)
        check(f"{aid}_client_jwt_auth", c.get("clientAuthenticatorType") == "client-jwt")
        check(f"{aid}_no_interactive_grants", c.get("standardFlowEnabled") is False and c.get("implicitFlowEnabled") is False and c.get("directAccessGrantsEnabled") is False)
        check(f"{aid}_service_account_only", c.get("serviceAccountsEnabled") is True)
        check(f"{aid}_full_scope_disabled", c.get("fullScopeAllowed") is False)
        try:
            lifespan = int(attrs.get("access.token.lifespan", "0"))
        except ValueError:
            lifespan = 0
        check(f"{aid}_access_token_lifetime_le_120", 0 < lifespan <= 120)
        check(f"{aid}_jwks_url_disabled", attrs.get("use.jwks.url") == "false")
        check(f"{aid}_kid_matches", attrs.get("jwt.credential.kid") == kid)
        check(f"{aid}_public_key_matches", norm_pem(attrs.get("jwt.credential.public.key")) == norm_pem(pub))
        mappers = c.get("protocolMappers") or []
        by_name = {m.get("name"): m for m in mappers}
        check(f"{aid}_only_profile_a_client_mappers", set(by_name) == {
            "profile-a-gateway-audience", "profile-a-executor-role"})
        gw = by_name.get("profile-a-gateway-audience", {})
        role = by_name.get("profile-a-executor-role", {})
        check(f"{aid}_gateway_audience_mapper", (gw.get("config") or {}).get("included.custom.audience") == realm_identity["gateway_audience"])
        check(f"{aid}_executor_role_mapper", (role.get("config") or {}).get("claim.name") == "realm_access.roles")
        check(f"{aid}_target_scope_optional", tdef["scope"] in (c.get("optionalClientScopes") or []))
        check(f"{aid}_default_scopes_cleared", set(c.get("defaultClientScopes") or []) <= {"service_account"})
        # verify target client scope exists with the MCP service-audience and
        # dynamic namespace mappers, while the client no longer carries them.
        st_scopes, scopes = kget(f"/admin/realms/{realm}/client-scopes")
        target_scope = next((s for s in (scopes or []) if isinstance(s, dict) and s.get("name") == tdef["scope"] and s.get("protocol") == "openid-connect"), None)
        check(f"{aid}_target_scope_exists", target_scope is not None)
        scope_attributes = (target_scope or {}).get("attributes") or {}
        check(f"{aid}_target_scope_include_in_token_scope", scope_attributes.get("include.in.token.scope") == "true")
        target_mappers = []
        if target_scope is not None and target_scope.get("id"):
            st_tm, mapped = kget(f"/admin/realms/{realm}/client-scopes/{urllib.parse.quote(target_scope['id'])}/protocol-mappers/models")
            target_mappers = mapped if st_tm == 200 and isinstance(mapped, list) else []
        target_by_name = {m.get("name"): m for m in target_mappers if isinstance(m, dict)}
        check(f"{aid}_target_scope_mappers", set(target_by_name) == {
            "profile-a-service-audience", "profile-a-namespace"})
        svc_scope = target_by_name.get("profile-a-service-audience", {})
        ns_scope = target_by_name.get("profile-a-namespace", {})
        check(f"{aid}_service_audience_mapper", (svc_scope.get("config") or {}).get("included.custom.audience") == tdef["serviceAudience"])
        check(f"{aid}_namespace_mapper", (ns_scope.get("protocolMapper") == "oidc-usermodel-attribute-mapper"
              and (ns_scope.get("config") or {}).get("user.attribute") == "paperclip_mcp_namespace"
              and (ns_scope.get("config") or {}).get("claim.name") == realm_identity["claim_namespace"]
              and (ns_scope.get("config") or {}).get("jsonType.label") == "JSON"))
        # service account executor role mapping and dynamic namespace attribute
        st_sa, sa = kget(f"/admin/realms/{realm}/clients/{c['id']}/service-account-user")
        sa_id = sa.get("id") if isinstance(sa, dict) else None
        st_rm, rms = kget(f"/admin/realms/{realm}/users/{sa_id}/role-mappings/realm") if sa_id else (0, None)
        assigned_names = {r.get("name") for r in (rms or []) if isinstance(r, dict)}
        check(f"{aid}_service_account_executor_role", st_sa == 200 and executor in assigned_names)
        check(f"{aid}_service_account_roles", st_sa == 200 and set(expected_roles) <= assigned_names)
        st_user, sa_user = kget(f"/admin/realms/{realm}/users/{sa_id}") if sa_id else (0, None)
        sa_attrs = (sa_user or {}).get("attributes") if isinstance(sa_user, dict) else {}
        ns_attr_values = sa_attrs.get("paperclip_mcp_namespace") if isinstance(sa_attrs, dict) else None
        ns_attr_value = None
        if isinstance(ns_attr_values, list) and len(ns_attr_values) == 1:
            try:
                ns_attr_value = json.loads(ns_attr_values[0])
            except ValueError:
                ns_attr_value = None
        check(f"{aid}_service_account_namespace_attribute",
              st_user == 200 and ns_attr_value == {
                  "agent_id": aid, "targets": [target_name], "permissions": expected_permissions})

        expected = {
            "issuer": issuer, "agent_id": aid, "client_id": client_id,
            "gateway_audience": realm_identity["gateway_audience"],
            "service_audience": tdef["serviceAudience"], "scope": tdef["scope"],
            "target": target_name, "permissions": expected_permissions,
            "executor_role": executor, "roles": expected_roles,
            "claim_namespace": realm_identity["claim_namespace"],
        }
        now = int(time.time())
        good = build_assertion(key_file, kid, client_id, token_url, now)
        code, body = token_request(token_url, good, tdef["scope"], staging, a.staging_ca_file)
        check(f"{aid}_token_request_ok", code == 200 and isinstance(body, dict) and "access_token" in body)
        if code == 200 and isinstance(body, dict) and "access_token" in body:
            payload = json.loads(b64u_dec(body["access_token"].split(".")[1]))
            errors = validate_payload(payload, expected)
            check(f"{aid}_profile_a_claims", not errors)
            if errors:
                print(f"profile_a_claim_errors[{aid}]=" + ",".join(errors), file=sys.stderr)
            bridge_file = os.path.join(adir, "config", "bridge.json")
            gateway_url = None
            try:
                with open(bridge_file, encoding="utf-8") as fh:
                    gateway_url = json.load(fh).get("gatewayUrl")
            except Exception:
                gateway_url = None
            if gateway_url:
                code, _ = gateway_mcp_initialize(gateway_url, body["access_token"], staging, a.staging_ca_file)
                check(f"{aid}_gateway_valid_token_accepted", code not in (401, 403))
                expired_exp = int(time.time()) - 1
                expired_token = craft_expired_token(body["access_token"], key_file, expired_exp)
                wait = expired_exp + 1.05 - time.time()
                if wait > 0:
                    time.sleep(wait)
                code, _ = gateway_mcp_initialize(gateway_url, expired_token, staging, a.staging_ca_file)
                check(f"{aid}_gateway_expired_token_rejected_exp_plus_1s", code in (401, 403))
        llm_model = (model or {}).get("llm") or {}
        llm_enabled = bool(llm_model.get("enabled"))
        llm_agent = next(
            (entry for entry in llm_model.get("agents", [])
             if isinstance(entry, dict) and entry.get("realm") == realm and entry.get("agent_id") == aid),
            None,
        )
        optional_scopes = c.get("optionalClientScopes") or []
        if llm_enabled:
            check(f"{aid}_llm_scope_optional", "llm.infer" in optional_scopes)
            llm_scope_doc = next(
                (s for s in (scopes or []) if isinstance(s, dict) and s.get("name") == "llm.infer" and s.get("protocol") == "openid-connect"),
                None,
            )
            check(f"{aid}_llm_scope_exists", llm_scope_doc is not None)
            llm_scope_attrs = (llm_scope_doc or {}).get("attributes") or {}
            check(f"{aid}_llm_scope_include_in_token_scope", llm_scope_attrs.get("include.in.token.scope") == "true")
            llm_scope_mappers = []
            if llm_scope_doc is not None and llm_scope_doc.get("id"):
                st_lm, mapped = kget(f"/admin/realms/{realm}/client-scopes/{urllib.parse.quote(llm_scope_doc['id'])}/protocol-mappers/models")
                llm_scope_mappers = mapped if st_lm == 200 and isinstance(mapped, list) else []
            check(f"{aid}_llm_scope_no_mappers", isinstance(llm_scope_mappers, list) and len(llm_scope_mappers) == 0)
            if llm_agent is not None and llm_agent.get("enrolled"):
                specialized_roles = (llm_model.get("specialized_roles") or {}).get(realm, [])
                grant = next(
                    (g for g in llm_model.get("model_grants", [])
                     if isinstance(g, dict) and g.get("realm") == realm
                     and any(cl.get("client_id") == client_id for cl in g.get("clients", []))),
                    None,
                )
                expected_architect = bool(
                    grant is not None and grant.get("alias") == "architect" and grant.get("specialized_role") == "architect"
                )
                expected_llm = {
                    "issuer": issuer,
                    "client_id": client_id,
                    "gateway_audience": realm_identity["gateway_audience"],
                    "scope": "llm.infer",
                    "executor_role": executor,
                    "required_roles": [r for r in expected_roles if r not in (executor, "architect")],
                    "forbidden_roles": [r for r in specialized_roles if r != "architect" and r not in expected_roles],
                    "expected_architect": expected_architect,
                    "expected_sub": sa_id,
                    "claim_namespace": realm_identity["claim_namespace"],
                }
                llm_assertion = build_assertion(key_file, kid, client_id, token_url, int(time.time()))
                llm_code, llm_body = token_request(token_url, llm_assertion, "llm.infer", staging, a.staging_ca_file)
                check(f"{aid}_llm_token_request_ok", llm_code == 200 and isinstance(llm_body, dict) and "access_token" in llm_body)
                if llm_code == 200 and isinstance(llm_body, dict) and "access_token" in llm_body:
                    llm_payload = json.loads(b64u_dec(llm_body["access_token"].split(".")[1]))
                    llm_errors = validate_llm_payload(llm_payload, expected_llm)
                    check(f"{aid}_llm_profile_claims", not llm_errors)
                    if llm_errors:
                        print(f"llm_profile_claim_errors[{aid}]=" + ",".join(llm_errors), file=sys.stderr)
                    check(f"{aid}_llm_token_rejected_by_profile_a", bool(validate_payload(llm_payload, expected)))
                combined_assertion = build_assertion(key_file, kid, client_id, token_url, int(time.time()))
                combined_scope = tdef["scope"] + " llm.infer"
                combined_code, combined_body = token_request(
                    token_url, combined_assertion, combined_scope, staging, a.staging_ca_file
                )
                check(f"{aid}_combined_scope_token_request_ok", combined_code == 200 and isinstance(combined_body, dict) and "access_token" in combined_body)
                if combined_code == 200 and isinstance(combined_body, dict) and "access_token" in combined_body:
                    combined_payload = json.loads(b64u_dec(combined_body["access_token"].split(".")[1]))
                    check(f"{aid}_combined_token_rejected_by_profile_a", bool(validate_payload(combined_payload, expected)))
                    check(f"{aid}_combined_token_rejected_by_llm", bool(validate_llm_payload(combined_payload, expected_llm)))
        else:
            check(f"{aid}_llm_scope_disabled_absent", "llm.infer" not in optional_scopes)
        # replay must fail closed
        rcode, rbody = token_request(token_url, good, tdef["scope"], staging, a.staging_ca_file)
        check(f"{aid}_assertion_replay_rejected", rcode in (400, 401))
        # wrong key must fail closed
        with tempfile.TemporaryDirectory() as td:
            wrong_key = os.path.join(td, "wrong.pem")
            subprocess.run(["openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048", "-out", wrong_key], capture_output=True, check=True)
            wrong = build_assertion(wrong_key, kid, client_id, token_url, int(time.time()))
        code, _ = token_request(token_url, wrong, tdef["scope"], staging, a.staging_ca_file)
        check(f"{aid}_wrong_key_rejected", code in (400, 401))
        # wrong kid must fail closed
        bad_kid = build_assertion(key_file, kid, client_id, token_url, int(time.time()), header_kid="pc-wrong-kid")
        code, _ = token_request(token_url, bad_kid, tdef["scope"], staging, a.staging_ca_file)
        check(f"{aid}_wrong_kid_rejected", code in (400, 401))
        # wrong audience must fail closed
        bad_aud = build_assertion(key_file, kid, client_id, token_url, int(time.time()), aud="https://wrong.example/token")
        code, _ = token_request(token_url, bad_aud, tdef["scope"], staging, a.staging_ca_file)
        check(f"{aid}_wrong_audience_rejected", code in (400, 401))
        # scope extras and wrong scope rejected by Keycloak
        extra = build_assertion(key_file, kid, client_id, token_url, int(time.time()))
        code, _ = token_request(token_url, extra, tdef["scope"] + " extra:scope", staging, a.staging_ca_file)
        check(f"{aid}_scope_extra_rejected", code in (400, 401))
        wrongscope = build_assertion(key_file, kid, client_id, token_url, int(time.time()))
        code, _ = token_request(token_url, wrongscope, "other-scope", staging, a.staging_ca_file)
        check(f"{aid}_wrong_scope_rejected", code in (400, 401))

    if fail:
        print("profile_a=fail", file=sys.stderr)
        print("failed_checks=" + ",".join(fail), file=sys.stderr)
        sys.exit(2)
    print("profile_a=pass")
    print("profile_a_checks=" + str(len(agents)) + "_agents")

if __name__ == "__main__":
    main()
