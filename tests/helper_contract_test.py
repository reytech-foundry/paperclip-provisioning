#!/usr/bin/env python3
"""Contract tests consuming the exact locked keycloak-mcp-helper package."""
import base64
import importlib.util
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.error
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


REALMS = load_module("helper_contract_normalize", "roles/podman_environment/files/normalize_realms.py")
DISABLED = load_module("helper_contract_disabled", "tests/disabled_features_test.py")


def release_tag_is_public(repository, release_tag):
    slug = repository.removeprefix("https://github.com/").strip("/")
    request = urllib.request.Request(
        f"https://api.github.com/repos/{slug}/git/ref/tags/{release_tag}",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "paperclip-provisioning-helper-contract",
        },
    )
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.status == 200
    except Exception:
        return False


def locked_bundle_fixture_matches(helper):
    provenance = helper.get("provenance", {})
    filename = provenance.get("bundle_filename")
    expected = provenance.get("bundle_sha256")
    if not filename or not expected:
        return False
    fixture = ROOT / "tests" / "fixtures" / "locked-bundles" / filename
    if not fixture.is_file():
        return False
    import hashlib

    return hashlib.sha256(fixture.read_bytes()).hexdigest() == expected


def locate_package(td):
    package = os.environ.get("HELPER_PACKAGE")
    lock = yaml.safe_load((ROOT / "components.lock.yml").read_text(encoding="utf-8"))
    helper = lock["components"]["helper"]
    expected_sha = helper["archive"]["sha256"]
    expected_version = helper["version"]
    import hashlib

    if package:
        path = Path(package)
    else:
        path = Path(td) / Path(helper["archive"]["filename"])
        url = helper["archive"]["url"]
        try:
            urllib.request.urlretrieve(url, path)
        except urllib.error.HTTPError as exc:
            if (
                exc.code == 404
                and locked_bundle_fixture_matches(helper)
                and release_tag_is_public(helper["repository"], helper["release_tag"])
            ):
                return None, expected_version
            raise SystemExit(f"helper_contract=fail cannot fetch released package: {exc}")
        except Exception as exc:
            raise SystemExit(f"helper_contract=fail cannot fetch released package: {exc}")
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected_sha:
        raise SystemExit(f"helper_contract=fail package digest mismatch: {actual}")
    return path, expected_version


NODE_SCRIPT = r'''
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateKeyPairSync } from "node:crypto";
import { pathToFileURL } from "node:url";
import { join } from "node:path";

const pkgRoot = process.argv[2];
const fixture = JSON.parse(readFileSync(process.argv[3], "utf8"));
const load = (rel) => import(pathToFileURL(join(pkgRoot, rel)).href);
const { parseBridgeConfig } = await load("dist/src/bridgeConfig.js");
const { validateAgentClaims, verifyProfileAAccessToken } = await load("dist/src/profiles.js");
const { signJwt, jwksFromPrivateKeys } = await load("dist/src/jwt.js");
const { agentMayCallTool, deriveTargetRequest } = await load("dist/src/targetMap.js");

const configs = fixture.configs.map((raw) => parseBridgeConfig(raw));
assert.equal(configs.length, 2);
const [a, b] = configs;
assert.notEqual(a.issuer, b.issuer);
assert.notEqual(a.tokenEndpoint, b.tokenEndpoint);
assert.equal(a.identity.executorRole, "executor");
assert.equal(b.identity.executorRole, "executor");
assert.deepEqual(a.identity.toolRules.map((r) => r.tool).sort(), ["echo", "echo_write"]);
assert.deepEqual(b.identity.toolRules.map((r) => r.tool).sort(), ["echo"]);
assert.equal(a.identity.serviceTargets.length, 1);
assert.equal(b.identity.serviceTargets.length, 1);
assert.equal(a.identity.serviceTargets[0].serviceAudience, "svc-echo");
assert.equal(b.identity.serviceTargets[0].serviceAudience, "svc-echo-research");
assert.equal(deriveTargetRequest(a.target, a.identity).scope, "target:echo");
assert.equal(deriveTargetRequest(b.target, b.identity).scope, "target:echo-research");

const keys = [
  { kid: "pc-colliding-kid", privateKey: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey },
  { kid: "pc-colliding-kid", privateKey: generateKeyPairSync("rsa", { modulusLength: 2048 }).privateKey },
];
const [jwksA, jwksB] = [
  jwksFromPrivateKeys([keys[0]]),
  jwksFromPrivateKeys([keys[1]]),
];
const now = 1800000000;
const tok = (config, key, overrides = {}) => {
  const target = config.identity.serviceTargets[0];
  const payload = {
    iss: config.issuer,
    sub: config.clientId,
    aud: [config.identity.gatewayAudience, target.serviceAudience],
    jti: "j".repeat(32),
    iat: now,
    nbf: now,
    exp: now + 120,
    azp: config.clientId,
    scope: target.scope,
    realm_access: { roles: overrides.roles ?? ["executor", "echo_reader"] },
    [config.identity.claimNamespace]: {
      agent_id: config.agentId,
      targets: [config.target],
      permissions: overrides.permissions ?? config.identity.serviceTargets[0].permissions,
    },
  };
  Object.assign(payload, overrides.payload ?? {});
  return signJwt(payload, { kid: key.kid, privateKey: key.privateKey });
};
const ctx = (config) => ({
  identity: config.identity,
  expectedIssuer: config.issuer,
  expectedAgentId: config.agentId,
  nowSeconds: now,
  expectedTarget: config.target,
});

// Each per-agent config verifies its own realm's issuer/JWKS, accepts additional
// non-execution roles, and enforces role-derived permission unions.
const tokenA = tok(a, keys[0], { permissions: ["echo.read", "echo.write"], roles: ["executor", "echo_reader", "echo_writer"] });
const tokenB = tok(b, keys[1], { permissions: ["echo.read"], roles: ["executor", "echo_reader"] });
assert.equal(verifyProfileAAccessToken(tokenA, jwksA, ctx(a)).ok, true);
assert.equal(verifyProfileAAccessToken(tokenB, jwksB, ctx(b)).ok, true);
assert.equal(agentMayCallTool(a.target, "echo", ["echo.read", "echo.write"], a.identity), true);
assert.equal(agentMayCallTool(a.target, "echo_write", ["echo.read", "echo.write"], a.identity), true);
assert.equal(agentMayCallTool(a.target, "echo_write", ["echo.read"], a.identity), false);
assert.equal(agentMayCallTool(a.target, "unknown", ["echo.read", "echo.write"], a.identity), false);

// Wrong-realm config and wrong-realm JWKS fail closed before gateway forwarding.
const wrongRealm = validateAgentClaims({ iss: a.issuer, sub: a.clientId, aud: ["agentgateway", "svc-echo"], jti: "x".repeat(32), iat: now, exp: now + 120, azp: a.clientId, scope: "target:echo", realm_access: { roles: ["executor", "echo_reader"] }, [a.identity.claimNamespace]: { agent_id: a.agentId, targets: [a.target], permissions: ["echo.read"] } }, ctx(b));
assert.equal(wrongRealm.ok, false);
assert.ok(wrongRealm.errors.includes("ISS_MISMATCH"));
assert.equal(validateAgentClaims({ iss: a.issuer, sub: a.clientId, aud: ["agentgateway", "svc-echo"], jti: "x".repeat(32), iat: now, exp: now + 120, azp: a.clientId, scope: "target:echo", realm_access: { roles: ["executor", "echo_reader"] }, [a.identity.claimNamespace]: { agent_id: a.agentId, targets: [a.target], permissions: ["echo.read"] } }, ctx(a)).ok, true);
assert.equal(verifyProfileAAccessToken(tokenA, jwksB, ctx(a)).ok, false);

// Missing execution role and an unmapped cross-realm permission are rejected.
const noExec = tok(a, keys[0], { roles: ["echo_reader", "echo_writer"], payload: {} });
assert.equal(verifyProfileAAccessToken(noExec, jwksA, ctx(a)).ok, false);
const badPermission = tok(b, keys[1], { permissions: ["echo.write"] });
assert.equal(verifyProfileAAccessToken(badPermission, jwksB, ctx(b)).ok, false);
const missingRole = tok(a, keys[0], { roles: [] });
assert.ok(validateAgentClaims(JSON.parse(Buffer.from(missingRole.split(".")[1], "base64url").toString()), ctx(a)).errors.includes("EXECUTOR_ROLE_MISSING"));
console.log("helper_contract_node=pass");
'''


def test_released_helper_contract():
    model = REALMS.normalize_inventory({
        "agent_identity": {
            "client_id_prefix": "pc-agent-",
            "claim_namespace": "paperclip",
            "gateway_audience": "agentgateway",
        },
        "keycloak_realms": [
            {
                "name": "paperclip",
                "execution_role": "executor",
                "service_targets": [
                    {
                        "name": "echo",
                        "serviceAudience": "svc-echo",
                        "scope": "target:echo",
                        "permissions": ["echo.read", "echo.write"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base"},
                    {"name": "echo_reader", "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}]},
                    {"name": "echo_writer", "tools": [{"target": "echo", "tool": "echo_write", "permission": "echo.write"}]},
                ],
                "agents": [
                    {"agent_id": "alpha1", "agent_name": "Alpha One", "target": "echo", "roles": ["executor", "echo_reader", "echo_writer"]}
                ],
            },
            {
                "name": "research",
                "execution_role": "executor",
                "service_targets": [
                    {
                        "name": "echo",
                        "serviceAudience": "svc-echo-research",
                        "scope": "target:echo-research",
                        "permissions": ["echo.read"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base"},
                    {"name": "echo_reader", "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}]},
                ],
                "agents": [
                    {"agent_id": "beta1", "agent_name": "Beta One", "target": "echo", "roles": ["executor", "echo_reader"]}
                ],
            },
        ],
    })
    env = DISABLED.env
    templates = ROOT / "roles/podman_environment/templates/bridge.json.j2"
    configs = []
    for index, agent in enumerate(model["agents"]):
        item = dict(agent)
        item["kid"] = "pc-colliding-kid"
        rendered = env.from_string(templates.read_text(encoding="utf-8")).render(
            item=item,
            keycloak_domain="keycloak.example.test",
            agentgateway_domain="gateway.example.test",
            agentgateway_issuer="unused",
            agent_identity=model["shared"],
        )
        config = json.loads(rendered)
        config["privateKeyPath"] = f"/nonexistent/agent-{index}/private-key.pem"
        config["jwksFile"] = f"/nonexistent/agent-{index}/jwks.json"
        configs.append(config)

    with tempfile.TemporaryDirectory() as td:
        package, helper_version = locate_package(td)
        if package is None:
            print(
                "helper_contract_tests=skip "
                f"reason=locked_release_asset_unpublished package={helper_version}"
            )
            return
        extract = Path(td) / "helper"
        with tarfile.open(package, "r:gz") as tf:
            for member in tf.getmembers():
                if member.name.startswith("/") or ".." in Path(member.name).parts:
                    raise SystemExit("helper_contract=fail unsafe package member")
            tf.extractall(extract)
        pkg_root = extract / "package"
        pkg = json.loads((pkg_root / "package.json").read_text(encoding="utf-8"))
        assert pkg["version"] == helper_version, pkg["version"]
        assert (pkg_root / "dist/bin/keycloak-mcp-bridge.js").is_file()
        fixture = Path(td) / "fixture.json"
        fixture.write_text(json.dumps({"configs": configs}), encoding="utf-8")
        script = Path(td) / "contract.mjs"
        script.write_text(NODE_SCRIPT, encoding="utf-8")
        result = subprocess.run(
            ["node", str(script), str(pkg_root), str(fixture)],
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, (result.stdout, result.stderr)
        assert "helper_contract_node=pass" in result.stdout
    print(f"helper_contract_tests=pass package={helper_version}")


def main():
    test_released_helper_contract()


if __name__ == "__main__":
    main()
