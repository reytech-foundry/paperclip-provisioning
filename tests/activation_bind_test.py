#!/usr/bin/env python3
"""Host-free regression tests for per-agent credential staging and activation binds.

Paperclip passes the saved Paperclip agent UUID to the pinned Podman adapter as
``params.agentId``. The adapter looks up ``<runtimeDir>/agents/<agentId>`` and
fails closed (no binds) when that directory is absent or unsafe. These tests
lock the provisioning layout to that contract: the per-agent tree is staged
under the verified Paperclip UUID from ``agent-map.json`` and a ``podman create``
argv receives exactly the agent's own config/secrets readonly binds, never a
sibling's or an unstaged/foreign agent's binds.
"""
import contextlib
import importlib.util
import io
import json
import os
import re
import stat
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
UUID_A = "11111111-1111-4111-8111-111111111111"
UUID_B = "22222222-2222-4222-8222-222222222222"
UUID_C = "33333333-3333-4333-8333-333333333333"
AGENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


# Mirrors the pinned adapter environment-plugin/src/plugin.js activationBindDirs.
def adapter_activation_bind_dirs(runtime_dir, agent_id):
    if not isinstance(runtime_dir, str) or not runtime_dir.startswith("/") or runtime_dir == "/":
        return []
    if not isinstance(agent_id, str) or not AGENT_ID_RE.fullmatch(agent_id):
        return []
    agents_root = os.path.join(runtime_dir, "agents")
    agent_base = os.path.join(agents_root, agent_id)
    try:
        if os.path.islink(agent_base) or not os.path.isdir(agent_base):
            return []
    except OSError:
        return []
    binds = []
    for sub in ("config", "secrets"):
        source = os.path.join(agent_base, sub)
        try:
            if os.path.islink(source) or not os.path.isdir(source):
                continue
            real_root = os.path.realpath(agents_root)
            real_source = os.path.realpath(source)
            prefix = real_root if real_root.endswith("/") else real_root + "/"
            if not real_source.startswith(prefix) or real_source == real_root:
                continue
            binds.append({"source": source, "target": os.path.join(runtime_dir, sub)})
        except OSError:
            continue
    return binds


def build_create_argv(activation_binds):
    argv = ["podman", "create", "--pull", "never", "--name", "pc-run-bind"]
    for bind in activation_binds:
        source = bind.get("source")
        target = bind.get("target")
        if (
            isinstance(source, str) and source.startswith("/") and ":" not in source and "," not in source
            and isinstance(target, str) and target.startswith("/") and ":" not in target and "," not in target
        ):
            argv.extend(["--volume", f"{source}:{target}:ro"])
    return argv


def volume_args(argv):
    out = []
    for index, value in enumerate(argv):
        if value == "--volume":
            out.append(argv[index + 1])
    return out


# Mirrors stock Paperclip 2026.1214.0 POST /companies/:companyId/agents runner
# selection for an unbound opencode_local create: without runner=legacy the
# default paperclip_runner OpenCode path validates adapterConfig.model before
# adapter create defaults run.
def stock_accepts_agent_create(body):
    adapter_type = body.get("adapterType")
    config = body.get("adapterConfig") if isinstance(body.get("adapterConfig"), dict) else {}
    if adapter_type not in ("opencode_local", "paperclip_runner"):
        return True, None
    if adapter_type == "opencode_local" and body.get("runner") == "legacy":
        return True, None
    provider = config.get("provider")
    harness = "opencode_local" if adapter_type == "opencode_local" or provider in (None, "opencode") else str(provider)
    if harness == "opencode_local":
        model = config.get("model")
        if not isinstance(model, str) or not re.fullmatch(r"[^/\s]+/\S+", model.strip()):
            return False, "paperclip_runner_opencode_model_invalid"
    return True, None


def test_create_argv_has_exact_own_binds():
    with tempfile.TemporaryDirectory() as td:
        root = os.path.join(td, "runtime")
        agents = os.path.join(root, "agents")
        for agent_uuid in (UUID_A, UUID_B):
            for sub in ("config", "secrets"):
                os.makedirs(os.path.join(agents, agent_uuid, sub), mode=0o755 if sub == "config" else 0o711)
        # Verified provisioning map: inventory slug -> saved Paperclip UUID.
        agent_map = {
            "schema": "paperclip-provisioning-agent-map/v1",
            "agents": {
                "alpha1": {"agent_name": "Alpha One", "paperclip_agent_id": UUID_A},
                "beta1": {"agent_name": "Beta One", "paperclip_agent_id": UUID_B},
            },
        }
        bind_a = adapter_activation_bind_dirs(root, agent_map["agents"]["alpha1"]["paperclip_agent_id"])
        argv_a = build_create_argv(bind_a)
        assert volume_args(argv_a) == [
            f"{agents}/{UUID_A}/config:{root}/config:ro",
            f"{agents}/{UUID_A}/secrets:{root}/secrets:ro",
        ], volume_args(argv_a)
        bind_b = adapter_activation_bind_dirs(root, agent_map["agents"]["beta1"]["paperclip_agent_id"])
        assert volume_args(build_create_argv(bind_b)) == [
            f"{agents}/{UUID_B}/config:{root}/config:ro",
            f"{agents}/{UUID_B}/secrets:{root}/secrets:ro",
        ]
        # Foreign/unstaged agent gets no binds (fail closed), even though other
        # agents' staged trees exist beside it.
        assert adapter_activation_bind_dirs(root, UUID_C) == []
        assert volume_args(build_create_argv([])) == []
        # Legacy inventory-slug lookup must not find a tree after UUID staging.
        assert adapter_activation_bind_dirs(root, "alpha1") == []
        # Unsafe ids still fail closed.
        assert adapter_activation_bind_dirs(root, "../alpha1") == []
        assert adapter_activation_bind_dirs(root, "") == []


def test_symlinked_staged_tree_fails_closed():
    with tempfile.TemporaryDirectory() as td:
        root = os.path.join(td, "runtime")
        agents = os.path.join(root, "agents")
        os.makedirs(os.path.join(agents, UUID_A, "config"))
        os.makedirs(os.path.join(agents, UUID_B, "secrets"))
        os.symlink(os.path.join(agents, UUID_B, "secrets"), os.path.join(agents, UUID_A, "secrets"))
        assert adapter_activation_bind_dirs(root, UUID_A) == [
            {"source": os.path.join(agents, UUID_A, "config"), "target": os.path.join(root, "config")}
        ]
        os.symlink(os.path.join(agents, UUID_B), os.path.join(agents, UUID_C))
        assert adapter_activation_bind_dirs(root, UUID_C) == []


def test_role_stages_only_under_verified_paperclip_uuid():
    tasks = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "ensure_paperclip_agents.py" in tasks
    assert "agent-map.json" in tasks
    # Every per-agent staging path resolves through the verified UUID map.
    assert "podman_environment_agent_map.agents[" in tasks
    assert not re.search(r"podman_environment_agents_dir \}\}/\{\{ item(?:\.0)?\.agent_id \}\}", tasks)
    # Binding uses the verified map and never creates a second Paperclip agent.
    provision = (ROOT / "roles/podman_environment/files/provision_paperclip.py").read_text(encoding="utf-8")
    assert "--agent-map" in provision
    assert "verified agent map missing entry" in provision
    verify = (ROOT / "playbooks/verify.yml").read_text(encoding="utf-8")
    assert "--agent-map /opt/paperclip-provisioning/" in verify
    rollback = (ROOT / "roles/podman_environment/files/rollback_paperclip.py").read_text(encoding="utf-8")
    assert "agent-map.json" in rollback and "boundAgentIds" in rollback


def test_ensure_agents_creates_unbound_then_idempotent():
    ensure = load_module("r11_ensure_paperclip_agents", "roles/podman_environment/files/ensure_paperclip_agents.py")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        token_file = tmp / "token.json"
        token_file.write_text(json.dumps({"token": "test-board-token"}), encoding="utf-8")
        agents_file = tmp / "initial-agents.json"
        agents_file.write_text(
            json.dumps([
                {"agent_id": "alpha1", "agent_name": "Alpha One", "target": "echo"},
                {"agent_id": "beta1", "agent_name": "Beta One", "target": "echo"},
            ]),
            encoding="utf-8",
        )
        map_file = tmp / "agent-map.json"
        state = {"companies": [], "agents": [], "posts": []}
        ids = iter([UUID_A, UUID_B])

        def fake_http(method, url, token=None, body=None, expect=(200, 201)):
            if method == "GET" and url.endswith("/api/companies"):
                return 200, {"companies": list(state["companies"])}
            if method == "POST" and url.endswith("/api/companies"):
                state["posts"].append(("company", body))
                company = {"id": "company-uuid", "name": body["name"]}
                state["companies"].append(company)
                return 201, {"company": company}
            if method == "GET" and url.endswith("/api/companies/company-uuid/agents"):
                return 200, {"agents": list(state["agents"])}
            if method == "POST" and url.endswith("/api/companies/company-uuid/agents"):
                ok, code = stock_accepts_agent_create(body)
                if not ok:
                    raise SystemExit(
                        f'paperclip_id_map: HTTP 422 POST .../agents: {{"code":"{code}"}}'
                    )
                state["posts"].append(("agent", body))
                entry = {"id": next(ids), "name": body["name"]}
                state["agents"].append(entry)
                return 201, {"agent": entry}
            raise AssertionError((method, url, body))

        original_http = ensure.http
        original_argv = sys.argv
        ensure.http = fake_http
        try:
            out = io.StringIO()
            sys.argv = [
                "ensure_paperclip_agents.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--company-name", "Paperclip Test",
                "--initial-agents", str(agents_file),
                "--map-out", str(map_file),
            ]
            with contextlib.redirect_stdout(out):
                ensure.main()
            assert "paperclip_id_map=ok changed=1" in out.getvalue()
            doc = json.loads(map_file.read_text(encoding="utf-8"))
            assert doc == {
                "schema": "paperclip-provisioning-agent-map/v1",
                "agents": {
                    "alpha1": {"agent_name": "Alpha One", "paperclip_agent_id": UUID_A},
                    "beta1": {"agent_name": "Beta One", "paperclip_agent_id": UUID_B},
                },
            }, doc
            agent_posts = [body for kind, body in state["posts"] if kind == "agent"]
            assert len(agent_posts) == 2
            for body, name in zip(agent_posts, ["Alpha One", "Beta One"]):
                # Stock-compatible POST body: explicit legacy opencode_local
                # runner plus a valid provider/model so stock Paperclip can
                # never reject an empty-model paperclip_runner route, while
                # remaining unbound until staging completes.
                assert body == {
                    "name": name,
                    "role": "engineer",
                    "adapterType": "opencode_local",
                    "adapterConfig": {"model": "openai/gpt-5.2-codex"},
                    "defaultEnvironmentId": None,
                    "runner": "legacy",
                }, body
                ok, code = stock_accepts_agent_create(body)
                assert ok, code
            first_map_text = map_file.read_text(encoding="utf-8")
            state["posts"].clear()
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ensure.main()
            assert "paperclip_id_map=ok changed=0" in out.getvalue()
            assert state["posts"] == []
            assert map_file.read_text(encoding="utf-8") == first_map_text
            assert stat.S_IMODE(map_file.stat().st_mode) == 0o600
        finally:
            ensure.http = original_http
            sys.argv = original_argv


def test_agent_create_body_matches_stock_model_validation():
    ensure = load_module("r12_ensure_body", "roles/podman_environment/files/ensure_paperclip_agents.py")
    provision = load_module("r12_provision_body", "roles/podman_environment/files/provision_paperclip.py")
    for module in (ensure, provision):
        body = module.build_new_agent_body("Alpha One")
        assert body == {
            "name": "Alpha One",
            "role": "engineer",
            "adapterType": "opencode_local",
            "adapterConfig": {"model": "openai/gpt-5.2-codex"},
            "defaultEnvironmentId": None,
            "runner": "legacy",
        }, body
        ok, code = stock_accepts_agent_create(body)
        assert ok, code
        # Even if a stock version ignored runner, the explicit valid
        # provider/model still satisfies paperclip_runner OpenCode validation.
        without_runner = dict(body)
        without_runner.pop("runner")
        ok, code = stock_accepts_agent_create(without_runner)
        assert ok, code
        empty_model = dict(without_runner)
        empty_model["adapterConfig"] = {}
        ok, code = stock_accepts_agent_create(empty_model)
        assert not ok and code == "paperclip_runner_opencode_model_invalid"
    provisioned = provision.build_new_agent_body("Alpha One", default_environment_id="env-uuid")
    assert provisioned["defaultEnvironmentId"] == "env-uuid"
    assert provisioned["adapterConfig"] == {"model": "openai/gpt-5.2-codex"}
    assert provisioned["runner"] == "legacy"
    # The exact R11 pre-fix POST body failed stock validation.
    r11_body = {
        "name": "Alpha One",
        "role": "engineer",
        "adapterType": "opencode_local",
        "adapterConfig": {},
        "defaultEnvironmentId": None,
    }
    ok, code = stock_accepts_agent_create(r11_body)
    assert not ok and code == "paperclip_runner_opencode_model_invalid"


def test_ensure_agents_reuses_existing_legacy_and_prebound_agents():
    ensure = load_module("r12_ensure_existing", "roles/podman_environment/files/ensure_paperclip_agents.py")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        token_file = tmp / "token.json"
        token_file.write_text(json.dumps({"token": "test-board-token"}), encoding="utf-8")
        agents_file = tmp / "initial-agents.json"
        agents_file.write_text(
            json.dumps([
                {"agent_id": "alpha1", "agent_name": "Alpha One", "target": "echo"},
                {"agent_id": "beta1", "agent_name": "Beta One", "target": "echo"},
            ]),
            encoding="utf-8",
        )
        map_file = tmp / "agent-map.json"
        existing_agents = [
            {
                "id": UUID_A,
                "name": "Alpha One",
                "adapterType": "opencode_local",
                "adapterConfig": {"model": "openai/gpt-5.2-codex"},
                "defaultEnvironmentId": "env-existing",
            },
            {
                "id": UUID_B,
                "name": "Beta One",
                "adapterType": "opencode_local",
                "adapterConfig": {"model": "fixture-provider/fixture-model"},
                "defaultEnvironmentId": None,
            },
        ]

        def fake_http(method, url, token=None, body=None, expect=(200, 201)):
            if method == "GET" and url.endswith("/api/companies"):
                return 200, {"companies": [{"id": "company-uuid"}]}
            if method == "GET" and url.endswith("/api/companies/company-uuid/agents"):
                return 200, {"agents": list(existing_agents)}
            raise AssertionError((method, url, body))

        original_http = ensure.http
        original_argv = sys.argv
        ensure.http = fake_http
        try:
            sys.argv = [
                "ensure_paperclip_agents.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--initial-agents", str(agents_file),
                "--map-out", str(map_file),
            ]
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ensure.main()
            assert "paperclip_id_map=ok changed=1" in out.getvalue()
            doc = json.loads(map_file.read_text(encoding="utf-8"))
            assert doc == {
                "schema": "paperclip-provisioning-agent-map/v1",
                "agents": {
                    "alpha1": {"agent_name": "Alpha One", "paperclip_agent_id": UUID_A},
                    "beta1": {"agent_name": "Beta One", "paperclip_agent_id": UUID_B},
                },
            }, doc
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                ensure.main()
            assert "paperclip_id_map=ok changed=0" in out.getvalue()
            assert len(existing_agents) == 2
            assert existing_agents[0]["defaultEnvironmentId"] == "env-existing"
            assert existing_agents[1]["defaultEnvironmentId"] is None
        finally:
            ensure.http = original_http
            sys.argv = original_argv


def test_ensure_agents_rejects_missing_explicit_uuid():
    ensure = load_module("r11_ensure_paperclip_agents_reject", "roles/podman_environment/files/ensure_paperclip_agents.py")
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        token_file = tmp / "token.json"
        token_file.write_text(json.dumps({"token": "test-board-token"}), encoding="utf-8")
        agents_file = tmp / "initial-agents.json"
        agents_file.write_text(
            json.dumps([{"agent_id": "alpha1", "agent_name": "Alpha One", "target": "echo", "paperclip_agent_id": UUID_A}]),
            encoding="utf-8",
        )
        map_file = tmp / "agent-map.json"

        def fake_http(method, url, token=None, body=None, expect=(200, 201)):
            if method == "GET" and url.endswith("/api/companies"):
                return 200, {"companies": [{"id": "company-uuid"}]}
            if method == "GET" and url.endswith("/api/companies/company-uuid/agents"):
                return 200, {"agents": []}
            raise AssertionError((method, url))

        original_http = ensure.http
        original_argv = sys.argv
        ensure.http = fake_http
        try:
            sys.argv = [
                "ensure_paperclip_agents.py",
                "--base-url", "http://127.0.0.1:3100",
                "--token-file", str(token_file),
                "--initial-agents", str(agents_file),
                "--map-out", str(map_file),
            ]
            try:
                ensure.main()
            except SystemExit as exc:
                assert "not found exactly once" in str(exc), exc
            else:
                raise AssertionError("missing explicit Paperclip agent id was accepted")
            assert not map_file.exists()
        finally:
            ensure.http = original_http
            sys.argv = original_argv


def test_switch_active_plugin_replaces_rolled_back_adapter_path():
    provision = load_module("r41_provision_plugin_switch", "roles/podman_environment/files/provision_paperclip.py")
    with tempfile.TemporaryDirectory() as td:
        staged = Path(td) / "1.0.4" / "extracted" / "environment-plugin"
        (staged / "src").mkdir(parents=True)
        (staged / "src" / "index.js").write_text("export {};\n")
        (staged / "package.json").write_text(json.dumps({"name": "paperclip-podman-environment", "version": "1.0.4"}))
        provision_id = "paperclip.podman-environment"
        (staged / "plugin.manifest.json").write_text(json.dumps({
            "id": provision_id,
            "version": "1.0.4",
            "entrypoints": {"worker": "src/index.js"},
        }))
        old_path = str(Path(td) / "1.0.3" / "extracted" / "environment-plugin")
        state = {"plugin": {
            "id": "plugin-uuid", "pluginKey": provision_id, "version": "1.0.3",
            "packagePath": old_path, "status": "ready",
        }, "calls": []}

        def fake_http(method, url, token=None, body=None, expect=(200, 201)):
            state["calls"].append((method, url, body))
            if method == "GET" and url.endswith("/api/plugins"):
                return 200, {"plugins": [dict(state["plugin"])]}
            if method == "DELETE" and url.endswith("/api/plugins/plugin-uuid"):
                state["plugin"]["status"] = "uninstalled"
                return 204, None
            if method == "POST" and url.endswith("/api/plugins/install"):
                assert body == {"packageName": str(staged), "isLocalPath": True}, body
                state["plugin"].update(
                    packagePath=body["packageName"], version="1.0.4", status="ready"
                )
                return 200, {"plugin": dict(state["plugin"])}
            raise AssertionError((method, url, body))

        original_http = provision.http
        provision.http = fake_http
        try:
            updated, changed = provision.switch_active_plugin(
                "http://127.0.0.1:3100", "tok", "paperclip.podman-environment",
                dict(state["plugin"]), str(staged),
            )
            assert changed is True
            assert updated["version"] == "1.0.4"
            assert updated["packagePath"] == str(staged)
            assert [c[0] for c in state["calls"]] == ["DELETE", "POST", "GET"]
            state["calls"].clear()
            updated, changed = provision.switch_active_plugin(
                "http://127.0.0.1:3100", "tok", "paperclip.podman-environment",
                dict(state["plugin"]), str(staged),
            )
            assert changed is False
            assert state["calls"] == []
        finally:
            provision.http = original_http


def main():
    test_create_argv_has_exact_own_binds()
    test_symlinked_staged_tree_fails_closed()
    test_role_stages_only_under_verified_paperclip_uuid()
    test_ensure_agents_creates_unbound_then_idempotent()
    test_agent_create_body_matches_stock_model_validation()
    test_ensure_agents_reuses_existing_legacy_and_prebound_agents()
    test_ensure_agents_rejects_missing_explicit_uuid()
    test_switch_active_plugin_replaces_rolled_back_adapter_path()
    print("activation_bind_tests=pass")


if __name__ == "__main__":
    main()
