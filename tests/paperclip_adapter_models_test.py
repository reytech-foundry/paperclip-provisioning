#!/usr/bin/env python3
"""Host-free checks for the declared Paperclip gateway model catalog (REYA-578).

Paperclip's agent model picker lists the declared models for opencode_local.
Provisioning must declare the managed gateway aliases from inventory rather than
hardcoding any alias, so the CTO/CoS (and any future enrolled identity) can
select an authorized alias while other identities are still denied at runtime.
"""
import importlib.util
import json
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/gap11/target-inventory.fixture.yml"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


DISABLED = load_module("adapter_models_disabled_features", "tests/disabled_features_test.py")
REALMS = load_module("adapter_models_normalize_realms", "roles/podman_environment/files/normalize_realms.py")


def normalized_fixture():
    doc = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    return REALMS.normalize_inventory(doc["all"]["vars"])


def adapter_models_line(text):
    lines = [line for line in text.splitlines() if line.startswith("PAPERCLIP_ADAPTER_MODELS=")]
    assert len(lines) <= 1, text
    return lines[0] if lines else None


def parse_adapter_models(line):
    assert line.startswith("PAPERCLIP_ADAPTER_MODELS='") and line.endswith("'"), line
    encoded = line[len("PAPERCLIP_ADAPTER_MODELS=") + 1:-1]
    assert "'" not in encoded and "\n" not in encoded, line
    return json.loads(encoded)


def test_paperclip_env_declares_every_managed_gateway_alias_from_inventory():
    model = normalized_fixture()
    aliases = model["llm"]["managed_aliases"]
    assert aliases == ["default", "elevated-alias", "single-alias"], aliases
    text, _ = DISABLED.render("paperclip", "paperclip.env.j2", {"keycloak_realms_model": model})
    line = adapter_models_line(text)
    assert line is not None, text
    payload = parse_adapter_models(line)
    assert payload == {
        "opencode_local": [
            {"id": "agentgateway/default", "label": "agentgateway/default"},
            {"id": "agentgateway/elevated-alias", "label": "agentgateway/elevated-alias"},
            {"id": "agentgateway/single-alias", "label": "agentgateway/single-alias"},
        ]
    }, payload


def test_paperclip_env_omits_declared_catalog_when_model_access_disabled():
    model = normalized_fixture()
    model["llm"] = {"enabled": False, "managed_aliases": [], "agents": []}
    text, _ = DISABLED.render("paperclip", "paperclip.env.j2", {"keycloak_realms_model": model})
    assert adapter_models_line(text) is None, text


def test_paperclip_env_template_and_playbook_do_not_hardcode_aliases():
    template = (ROOT / "roles/paperclip/templates/paperclip.env.j2").read_text(encoding="utf-8")
    assert "PAPERCLIP_ADAPTER_MODELS" in template
    assert "managed_aliases" in template
    for hardcoded in ("kimi-k3-pro", "elevated-alias", "single-alias", "deepseek"):
        assert hardcoded not in template, hardcoded


def test_agents_inherit_instance_default_environment_so_picker_uses_declared_catalog():
    provision = load_module("adapter_models_provision", "roles/podman_environment/files/provision_paperclip.py")
    assert provision.reconciled_agent_binding_patch({"defaultEnvironmentId": "env-1"}, "env-1") == {
        "defaultEnvironmentId": None
    }
    assert provision.reconciled_agent_binding_patch({"defaultEnvironmentId": None}, "env-1") is None
    assert provision.reconciled_agent_binding_patch({"defaultEnvironmentId": "other"}, "env-1") is None
    assert provision.reconciled_agent_binding_patch({"defaultEnvironmentId": None}, "") is None
    assert provision.reconciled_agent_binding_patch(None, "env-1") is None
    source = (ROOT / "roles/podman_environment/files/provision_paperclip.py").read_text(encoding="utf-8")
    assert '"agentsInheritInstanceDefault": True' in source
    assert "default_environment_id=env_id" not in source


def test_rollback_expects_inherited_environment_for_new_state():
    rollback = load_module("adapter_models_rollback", "roles/podman_environment/files/rollback_paperclip.py")
    assert rollback.desired_agent_environment_id({"agentsInheritInstanceDefault": True}, "env-1") is None
    assert rollback.desired_agent_environment_id({}, "env-1") == "env-1"
    assert rollback.desired_agent_environment_id({"agentsInheritInstanceDefault": False}, "env-1") == "env-1"


def test_rollback_main_preserves_inherited_environment():
    support = load_module("adapter_models_rollback_support", "tests/rollback_test.py")
    with tempfile.TemporaryDirectory() as td:
        case = support.setup_case(td)
        platform = case["platform"]
        for state_dir in (case["current_dir"], case["prev_dir"]):
            state_path = state_dir / "installed-state.json"
            state = json.loads(state_path.read_text(encoding="utf-8"))
            state["agentsInheritInstanceDefault"] = True
            support.write_json(state_path, state)
        platform.agents[0]["defaultEnvironmentId"] = None
        out, error = support.run_rollback(case)
        assert error is None, error
        assert "rollback=ok changed=1" in out, out
        assert platform.agents[0]["defaultEnvironmentId"] is None
        assert not any(entry[0] == "PATCH_AGENT" for entry in platform.log), platform.log
        log_len = len(platform.log)
        out2, error2 = support.run_rollback(case)
        assert error2 is None and "rollback=ok changed=0" in out2, out2
        assert platform.log[log_len:] == [], platform.log[log_len:]


def main():
    tests = [
        (name, fn)
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print("paperclip_adapter_models_test=ok")


if __name__ == "__main__":
    main()
