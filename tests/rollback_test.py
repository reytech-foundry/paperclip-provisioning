#!/usr/bin/env python3
"""Host-free regression tests for failure-safe side-by-side rollback."""
import contextlib
import importlib.util
import io
import json
import os
import sys
import tempfile
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_ID = "paperclip.podman-environment"
DRIVER = "paperclip-podman"
UUID_A = "11111111-1111-4111-8111-111111111111"
CURRENT_VERSION = "1.0.4"
PREVIOUS_VERSION = "1.0.3"
CURRENT_DIGEST = "sha256:" + "a" * 64
PREVIOUS_DIGEST = "sha256:" + "b" * 64
IMAGE_REPO = "ghcr.io/reytech-foundry/paperclip-podman-runtime"


def load_rollback():
    path = ROOT / "roles/podman_environment/files/rollback_paperclip.py"
    spec = importlib.util.spec_from_file_location("r41_rollback", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules["r41_rollback"] = module
    spec.loader.exec_module(module)
    return module


def write_json(path, payload):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def make_plugin_dir(path, version):
    (path / "src").mkdir(parents=True, exist_ok=True)
    (path / "src" / "index.js").write_text("export {};\n", encoding="utf-8")
    write_json(path / "package.json", {"name": "paperclip-podman-environment", "version": version})
    write_json(path / "plugin.manifest.json", {
        "id": PLUGIN_ID,
        "version": version,
        "entrypoints": {"worker": "src/index.js"},
    })


class FakePlatform:
    def __init__(self, current_path, prev_path, current_digest, prev_digest):
        self.paths = {os.path.realpath(current_path): current_digest, os.path.realpath(prev_path): prev_digest}
        self.versions = {os.path.realpath(current_path): CURRENT_VERSION, os.path.realpath(prev_path): PREVIOUS_VERSION}
        self.plugin = {
            "id": "plugin-uuid",
            "pluginKey": PLUGIN_ID,
            "packageName": "paperclip-podman-environment",
            "version": CURRENT_VERSION,
            "packagePath": current_path,
            "status": "ready",
        }
        self.environment = {
            "id": "env-1",
            "name": "paperclip-podman",
            "description": "Rootless Podman sandbox environment installed by paperclip-provisioning",
            "driver": "sandbox",
            "status": "active",
            "config": {
                "provider": DRIVER,
                "image": f"{IMAGE_REPO}@{current_digest}",
                "runtimeDir": "/run/paperclip",
                "cgroupRoot": "/sys/fs/cgroup/paperclip.service",
            },
            "envVars": {},
            "metadata": {"managedBy": "paperclip-provisioning"},
        }
        self.settings = {"defaultEnvironmentId": "env-1"}
        self.agents = [{"id": UUID_A, "name": "Alpha One", "defaultEnvironmentId": "env-1"}]
        self.clients = {"kc-client-1": {"id": "kc-client-1", "clientId": "pc-agent-alpha1"}}
        self.scopes = {"kc-scope-1": {"id": "kc-scope-1", "name": "echo"}}
        self.log = []
        self.fail_install_paths = set()
        self.fail_patch_digests = set()
        self.fail_settings = False

    def active_digest(self):
        return self.paths[os.path.realpath(self.plugin["packagePath"])]

    def http(self, method, url, token=None, body=None, expect=(200, 201, 204)):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        if method == "GET" and path == "/api/plugins":
            return 200, {"plugins": [dict(self.plugin)]}
        if method == "DELETE" and path == "/api/plugins/plugin-uuid":
            if self.plugin["status"] == "uninstalled":
                raise RuntimeError("already uninstalled")
            self.log.append(("DELETE_PLUGIN", self.plugin["packagePath"]))
            self.plugin["status"] = "uninstalled"
            return 200, dict(self.plugin)
        if method == "POST" and path == "/api/plugins/install":
            package_path = body["packageName"]
            self.log.append(("INSTALL_PLUGIN", package_path))
            if package_path in self.fail_install_paths:
                raise RUNTIME_HOOK.RollbackError(f"rollback_api: HTTP 400 POST {url}: install failed")
            if self.plugin["status"] != "uninstalled":
                raise RUNTIME_HOOK.RollbackError(f"rollback_api: HTTP 409 POST {url}: Plugin already installed")
            real = os.path.realpath(package_path)
            self.plugin["packagePath"] = package_path
            self.plugin["version"] = self.versions[real]
            self.plugin["status"] = "ready"
            return 200, dict(self.plugin)
        if method == "GET" and path == "/api/plugins/plugin-uuid/health":
            return 200, {"status": self.plugin["status"], "healthy": self.plugin["status"] == "ready"}
        if method == "GET" and path == "/api/environments/env-1":
            return 200, {"environment": json.loads(json.dumps(self.environment))}
        if method == "PATCH" and path == "/api/environments/env-1":
            image = body["config"]["image"]
            digest = image.rsplit("@", 1)[-1]
            if digest in self.fail_patch_digests or digest != self.active_digest():
                raise RUNTIME_HOOK.RollbackError(
                    f"rollback_api: HTTP 422 PATCH {url}: config.image digest {digest} "
                    f"is not the approved runtime image {self.active_digest()}"
                )
            self.log.append(("PATCH_ENV", digest))
            self.environment.update({k: v for k, v in body.items() if k != "config"})
            merged = dict(self.environment["config"])
            merged.update(body["config"])
            self.environment["config"] = merged
            return 200, {"environment": json.loads(json.dumps(self.environment))}
        if method == "GET" and path == "/api/instance/settings":
            return 200, dict(self.settings)
        if method == "PATCH" and path == "/api/instance/settings":
            if self.fail_settings:
                self.fail_settings = False
                raise RUNTIME_HOOK.RollbackError(f"rollback_api: HTTP 500 PATCH {url}: settings failed")
            self.settings.update(body)
            self.log.append(("PATCH_SETTINGS", body["defaultEnvironmentId"]))
            return 200, dict(self.settings)
        if method == "GET" and path == "/api/companies/co-1/agents":
            return 200, {"agents": json.loads(json.dumps(self.agents))}
        if method == "PATCH" and path.startswith("/api/agents/"):
            aid = path.rsplit("/", 1)[-1]
            for agent in self.agents:
                if agent["id"] == aid:
                    agent.update(body)
            self.log.append(("PATCH_AGENT", aid, body["defaultEnvironmentId"]))
            return 200, {"agent": {"id": aid}}
        raise AssertionError((method, url, body))

    def kc_http_json(self, method, url, token=None, body=None, expect=(200, 201, 204)):
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        if method == "GET" and path == "/admin/realms/paperclip/clients":
            cid = urllib.parse.parse_qs(parsed.query).get("clientId", [""])[0]
            return 200, [dict(v) for v in self.clients.values() if v["clientId"] == cid]
        if method == "GET" and path == "/admin/realms/paperclip/client-scopes":
            return 200, [dict(v) for v in self.scopes.values()]
        if method == "DELETE" and path.startswith("/admin/realms/paperclip/clients/"):
            cid = path.rsplit("/", 1)[-1]
            self.clients.pop(cid, None)
            self.log.append(("DELETE_KC_CLIENT", cid))
            return 204, None
        if method == "DELETE" and path.startswith("/admin/realms/paperclip/client-scopes/"):
            sid = path.rsplit("/", 1)[-1]
            self.scopes.pop(sid, None)
            self.log.append(("DELETE_KC_SCOPE", sid))
            return 204, None
        raise AssertionError((method, url, body))


RUNTIME_HOOK = None


def setup_case(td):
    root = Path(td)
    stage = root / "opt"
    current_dir = stage / CURRENT_VERSION
    prev_dir = stage / PREVIOUS_VERSION
    current_extracted = current_dir / "extracted"
    prev_extracted = prev_dir / "extracted"
    current_plugin_dir = current_extracted / "environment-plugin"
    prev_plugin_dir = prev_extracted / "environment-plugin"
    make_plugin_dir(current_plugin_dir, CURRENT_VERSION)
    make_plugin_dir(prev_plugin_dir, PREVIOUS_VERSION)
    write_json(current_dir / "installed-state.json", {
        "pluginId": "plugin-uuid",
        "environmentId": "env-1",
        "companyId": "co-1",
        "boundAgentIds": [UUID_A],
    })
    write_json(prev_dir / "installed-state.json", {
        "pluginId": "plugin-uuid",
        "environmentId": "env-1",
        "companyId": "co-1",
        "boundAgentIds": [UUID_A],
        "instanceDefaultEnvironmentId": "env-1",
    })
    write_json(prev_dir / "environment-config.json", {
        "provider": DRIVER,
        "image": f"{IMAGE_REPO}@{PREVIOUS_DIGEST}",
        "runtimeDir": "/run/paperclip",
        "cgroupRoot": "/sys/fs/cgroup/paperclip.service",
    })
    write_json(current_dir / "initial-agents.json", [{"agent_id": "alpha1", "agent_name": "Alpha One", "target": "echo"}])
    write_json(current_dir / "agent-map.json", {
        "schema": "paperclip-provisioning-agent-map/v1",
        "agents": {"alpha1": {"agent_name": "Alpha One", "paperclip_agent_id": UUID_A}},
    })
    agents_dir = root / "runtime" / "agents"
    for sub in ("config", "secrets"):
        (agents_dir / UUID_A / sub).mkdir(parents=True, exist_ok=True)
    (agents_dir / UUID_A / "secrets" / "private-key.pem").write_text("key\n", encoding="utf-8")
    runtime_dir = root / "runtime"
    config_dir = runtime_dir / "config"
    config_dir.mkdir(parents=True, exist_ok=True)
    (config_dir / "realm-jwks.json").write_text("{}\n", encoding="utf-8")
    (config_dir / "staging-ca-roots.pem").write_text("ca\n", encoding="utf-8")
    token_file = root / "token.json"
    write_json(token_file, {"token": "board-token"})
    platform = FakePlatform(str(current_plugin_dir), str(prev_plugin_dir), CURRENT_DIGEST, PREVIOUS_DIGEST)
    return {
        "root": root,
        "stage": stage,
        "current_dir": current_dir,
        "prev_dir": prev_dir,
        "current_extracted": current_extracted,
        "prev_extracted": prev_extracted,
        "current_plugin_dir": current_plugin_dir,
        "prev_plugin_dir": prev_plugin_dir,
        "agents_dir": agents_dir,
        "runtime_dir": runtime_dir,
        "token_file": token_file,
        "platform": platform,
    }


def run_rollback(case, fail=False):
    module = load_rollback()
    global RUNTIME_HOOK
    RUNTIME_HOOK = module
    platform = case["platform"]
    original_http = module.http
    original_kc_admin = module.kc_admin
    original_kc_http = module.kc_http_json
    original_argv = sys.argv
    original_password = os.environ.get("KEYCLOAK_ADMIN_PASSWORD")
    module.http = platform.http
    module.kc_admin = lambda *args, **kwargs: "admin-token"
    module.kc_http_json = platform.kc_http_json
    os.environ["KEYCLOAK_ADMIN_PASSWORD"] = "test-password"
    import base64
    identity = {"client_id_prefix": "pc-agent-", "service_targets": [{"name": "echo", "scope": "echo"}]}
    sys.argv = [
        "rollback_paperclip.py",
        "--base-url", "http://paperclip.test",
        "--token-file", str(case["token_file"]),
        "--stage-root", str(case["stage"]),
        "--current-version", CURRENT_VERSION,
        "--previous-version", PREVIOUS_VERSION,
        "--agents-dir", str(case["agents_dir"]),
        "--runtime-dir", str(case["runtime_dir"]),
        "--keycloak-admin-url", "http://keycloak.test",
        "--keycloak-admin-user", "admin",
        "--realm", "paperclip",
        "--identity-b64", base64.b64encode(json.dumps(identity).encode()).decode(),
        "--plugin-id", PLUGIN_ID,
    ]
    out = io.StringIO()
    try:
        with contextlib.redirect_stdout(out):
            try:
                module.main()
                error = None
            except module.RollbackError as exc:
                error = exc
        if fail and error is None:
            raise AssertionError("expected rollback failure")
        if not fail and error is not None:
            raise AssertionError(f"unexpected rollback failure: {error}")
        return out.getvalue(), error
    finally:
        module.http = original_http
        module.kc_admin = original_kc_admin
        module.kc_http_json = original_kc_http
        sys.argv = original_argv
        if original_password is None:
            os.environ.pop("KEYCLOAK_ADMIN_PASSWORD", None)
        else:
            os.environ["KEYCLOAK_ADMIN_PASSWORD"] = original_password


def test_rollback_switches_plugin_across_differing_digests_and_is_idempotent():
    with tempfile.TemporaryDirectory() as td:
        case = setup_case(td)
        platform = case["platform"]
        out, error = run_rollback(case)
        assert error is None
        assert "rollback=ok changed=1" in out, out
        assert os.path.realpath(platform.plugin["packagePath"]) == os.path.realpath(case["prev_plugin_dir"])
        assert platform.plugin["status"] == "ready"
        assert platform.environment["config"]["image"].endswith(PREVIOUS_DIGEST)
        assert platform.clients == {} and platform.scopes == {}
        assert not (case["agents_dir"] / UUID_A).exists()
        assert not (case["runtime_dir"] / "config" / "realm-jwks.json").exists()
        assert not (case["runtime_dir"] / "config" / "staging-ca-roots.pem").exists()
        assert not case["current_extracted"].exists()
        assert case["prev_extracted"].is_dir()
        # The old adapter must be loaded before the environment PATCH, and all
        # destructive cleanup must happen only after the switch is verified.
        patch_index = next(i for i, entry in enumerate(platform.log) if entry[0] == "PATCH_ENV")
        delete_kc_index = next(i for i, entry in enumerate(platform.log) if entry[0] == "DELETE_KC_CLIENT")
        assert patch_index < delete_kc_index, platform.log
        assert ("INSTALL_PLUGIN", str(case["prev_plugin_dir"])) in platform.log[:patch_index], platform.log

        # Second run is idempotent and does no further mutation.
        log_len = len(platform.log)
        out2, error2 = run_rollback(case)
        assert error2 is None
        assert "rollback=ok changed=0" in out2, out2
        assert platform.log[log_len:] == [], platform.log[log_len:]


def test_rollback_activation_failure_is_atomic():
    with tempfile.TemporaryDirectory() as td:
        case = setup_case(td)
        platform = case["platform"]
        platform.fail_install_paths.add(str(case["prev_plugin_dir"]))
        _, error = run_rollback(case, fail=True)
        assert error is not None and "aborted before destructive cleanup" in str(error), error
        # Prior current state is restored in full; no destructive cleanup ran.
        assert os.path.realpath(platform.plugin["packagePath"]) == os.path.realpath(case["current_plugin_dir"])
        assert platform.plugin["status"] == "ready"
        assert platform.environment["config"]["image"].endswith(CURRENT_DIGEST)
        assert "kc-client-1" in platform.clients and "kc-scope-1" in platform.scopes
        assert (case["agents_dir"] / UUID_A / "secrets" / "private-key.pem").is_file()
        assert (case["runtime_dir"] / "config" / "realm-jwks.json").is_file()
        assert (case["runtime_dir"] / "config" / "staging-ca-roots.pem").is_file()
        assert case["current_extracted"].is_dir()
        assert not any(entry[0].startswith("DELETE_KC") for entry in platform.log), platform.log


def test_rollback_patch_failure_restores_current_plugin_without_cleanup():
    with tempfile.TemporaryDirectory() as td:
        case = setup_case(td)
        platform = case["platform"]
        platform.fail_patch_digests.add(PREVIOUS_DIGEST)
        _, error = run_rollback(case, fail=True)
        assert error is not None and "aborted before destructive cleanup" in str(error), error
        assert os.path.realpath(platform.plugin["packagePath"]) == os.path.realpath(case["current_plugin_dir"])
        assert platform.plugin["status"] == "ready"
        assert platform.environment["config"]["image"].endswith(CURRENT_DIGEST)
        assert "kc-client-1" in platform.clients and "kc-scope-1" in platform.scopes
        assert (case["agents_dir"] / UUID_A).is_dir()
        assert case["current_extracted"].is_dir()
        assert not any(entry[0].startswith("DELETE_KC") for entry in platform.log), platform.log


def test_rollback_late_failure_restores_environment_under_current_plugin():
    with tempfile.TemporaryDirectory() as td:
        case = setup_case(td)
        platform = case["platform"]
        platform.settings = {"defaultEnvironmentId": "env-other"}
        platform.fail_settings = True
        _, error = run_rollback(case, fail=True)
        assert error is not None and "aborted before destructive cleanup" in str(error), error
        assert os.path.realpath(platform.plugin["packagePath"]) == os.path.realpath(case["current_plugin_dir"])
        assert platform.plugin["status"] == "ready"
        assert platform.environment["config"]["image"].endswith(CURRENT_DIGEST)
        assert "kc-client-1" in platform.clients and "kc-scope-1" in platform.scopes
        assert (case["agents_dir"] / UUID_A).is_dir()
        assert case["current_extracted"].is_dir()
        assert platform.settings["defaultEnvironmentId"] == "env-other"
        # Compensation must reactivate the current plugin before restoring the
        # current-version image, otherwise the previous plugin rejects it.
        restore_install = max(i for i, entry in enumerate(platform.log) if entry[0] == "INSTALL_PLUGIN")
        restore_patch = max(i for i, entry in enumerate(platform.log) if entry[0] == "PATCH_ENV")
        assert restore_install < restore_patch, platform.log


def main():
    test_rollback_switches_plugin_across_differing_digests_and_is_idempotent()
    test_rollback_activation_failure_is_atomic()
    test_rollback_patch_failure_restores_current_plugin_without_cleanup()
    test_rollback_late_failure_restores_environment_under_current_plugin()
    print("rollback_regression_tests=pass")


if __name__ == "__main__":
    main()
