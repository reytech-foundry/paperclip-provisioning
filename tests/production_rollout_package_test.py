#!/usr/bin/env python3
"""Host-free checks for the P1 production rollout package (REYA-557)."""
import importlib.util
import json
import re
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "docs/production-rollout"
INVENTORY = PKG / "inventory-fragment.yml"
EVIDENCE = PKG / "render-evidence.json"
MAP_TEMPLATE = PKG / "model-migration-map.template.json"
SCRIPT = ROOT / "scripts/render_production_rollout.py"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


NORMALIZE = load_module("production_rollout_normalize_realms", "roles/podman_environment/files/normalize_realms.py")
MIGRATE = load_module("production_rollout_migrate_models", "roles/podman_environment/files/migrate_agent_models.py")


def test_inventory_fragment_contract():
    inv = yaml.safe_load(INVENTORY.read_text(encoding="utf-8"))
    vars_ = inv["all"]["vars"]
    model = NORMALIZE.normalize_inventory(vars_)

    assert inv["all"]["hosts"]["paperclip_host"]["ansible_host"] == "107.170.15.87"
    assert inv["all"]["hosts"]["paperclip_host"]["ansible_user"] == "services"
    assert vars_["paperclip_domain"] == "paperclip.reytech.de"
    assert vars_["keycloak_domain"] == "keycloak.reytech.de"
    assert vars_["agentgateway_domain"] == "gateway.reytech.de"
    admin_domain = vars_["paperclip_domain"].split(".", 1)[1]
    expected_admin_email = "admin@" + admin_domain
    assert vars_["letsencrypt_email"] == expected_admin_email
    assert vars_["paperclip_admin_email"] == expected_admin_email
    assert vars_["keycloak_admin_user"] == "admin"
    assert vars_["paperclip_company_name"] == "Paperclip"
    assert vars_["agentgateway_mcp_targets"] == []
    assert vars_["llm"]["enabled"] is True
    assert vars_["llm"]["model_grants"] == [
        {
            "realm": "reytech-foundry",
            "alias": "architect",
            "specialized_role": "architect",
            "clients": ["pc-agent-cto"],
        }
    ]
    assert model["llm"]["model_grants"] == [
        {
            "realm": "reytech-foundry",
            "alias": "architect",
            "specialized_role": "architect",
            "default_access": "revoke",
            "clients": [{"agent_id": "cto", "client_id": "pc-agent-cto"}],
        }
    ]
    realm = vars_["keycloak_realms"][0]
    assert realm["name"] == "reytech-foundry"
    roles = {role["name"]: role for role in realm["roles"]}
    assert "architect" in roles
    assert roles["architect"].get("tools", []) == []
    agents = {agent["agent_id"]: agent for agent in realm["agents"]}
    expected_ids = [
        "cto",
        "chief-of-staff",
        "identity-secrets-engineer",
        "delivery-quality-engineer",
        "pr-review-engineer",
        "platform-runtime-engineer",
        "security-engineer",
    ]
    assert list(agents) == expected_ids
    assert "architect" in agents["cto"]["roles"]
    for agent_id in expected_ids:
        assert "executor" in agents[agent_id]["roles"]
        if agent_id != "cto":
            assert "architect" not in agents[agent_id]["roles"]

    # Normalization grants architect only to the CTO client and default to the other six.
    llm_agents = {item["agent_id"]: item for item in model["llm"]["agents"]}
    assert len(llm_agents) == 7
    assert llm_agents["cto"]["client_id"] == "pc-agent-cto"
    assert llm_agents["cto"]["selected_alias"] == "architect"
    assert llm_agents["cto"]["authorized_aliases"] == ["architect"]
    for agent_id in expected_ids[1:]:
        assert llm_agents[agent_id]["client_id"] == "pc-agent-" + agent_id
        assert llm_agents[agent_id]["selected_alias"] == "default"
        assert llm_agents[agent_id]["authorized_aliases"] == ["default"]

    # Readiness values are bound; no pending placeholder remains in the fragment.
    text = INVENTORY.read_text(encoding="utf-8")
    assert "PENDING" not in text
    assert "model_migration_apply: true" not in text


def test_render_requires_pending_ack_and_matches_evidence():
    rendered = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert rendered.returncode == 0, rendered.stderr
    actual = json.loads(rendered.stdout)
    recorded = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    assert actual == recorded

    # A pending copy still fails closed without the explicit structural flag.
    pending_inventory = json.loads(json.dumps(yaml.safe_load(INVENTORY.read_text(encoding="utf-8"))))
    pending_inventory["all"]["vars"]["paperclip_domain"] = "PENDING-DOMAIN.invalid"
    pending_path = PKG / ".pending-inventory-test.yml"
    pending_path.write_text(yaml.safe_dump(pending_inventory), encoding="utf-8")
    try:
        refused = subprocess.run(
            [sys.executable, str(SCRIPT), "--inventory", str(pending_path)],
            capture_output=True,
            text=True,
        )
        assert refused.returncode != 0
        assert "--allow-pending" in refused.stderr
        allowed = subprocess.run(
            [sys.executable, str(SCRIPT), "--inventory", str(pending_path), "--allow-pending"],
            capture_output=True,
            text=True,
        )
        assert allowed.returncode == 0, allowed.stderr
        assert json.loads(allowed.stdout)["pending_placeholder_count"] == 1
    finally:
        pending_path.unlink(missing_ok=True)


def test_evidence_pins_and_semantic_diff():
    evidence = json.loads(EVIDENCE.read_text(encoding="utf-8"))
    assert evidence["schema"] == "paperclip-provisioning-production-rollout-render/v1"
    assert evidence["status"] == "final"
    assert evidence["render_mode"] == "real-production-render"
    assert evidence["pending_placeholder_count"] == 0
    assert evidence["pending_placeholder_paths"] == []
    assert evidence["inventory_sha256"] == __import__("hashlib").sha256(INVENTORY.read_bytes()).hexdigest()
    assert evidence["real_provider_overrides"] == {}

    lock = yaml.safe_load((ROOT / "components.lock.yml").read_text(encoding="utf-8"))
    pins = evidence["lock"]
    assert pins["adapter_version"] == "1.3.0"
    assert pins["adapter_release_tag"] == "v1.3.0"
    assert pins["helper_version"] == "1.1.2"
    assert pins["runtime_image"] == (
        "ghcr.io/reytech-foundry/paperclip-podman-runtime@"
        "sha256:c97ba1cfa873523438c3f5cf1d7a4fe0442ebb30f670b0bfe456fee5cd9fd05a"
    )
    assert pins["runtime_image_platform"] == "linux/amd64"
    assert pins["agentgateway_version"] == "v1.6.0"
    assert pins["opencode_version"] == "1.18.34"
    assert pins["node_version"] == "24.24.0"
    assert pins["components_lock_sha256"] == __import__("hashlib").sha256(
        (ROOT / "components.lock.yml").read_bytes()
    ).hexdigest()
    # Adapter attestation URL points at the v1.3.0 adapter file-artifact
    # build, distinct from the runtime-image attestation.
    assert pins["adapter_provenance_attestation_url"] == (
        "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/89731190"
    )
    assert pins["runtime_image_provenance_attestation_url"] == (
        "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/89730979"
    )
    assert pins["adapter_provenance_attestation_url"] != pins["runtime_image_provenance_attestation_url"]
    assert "87216884" not in pins["adapter_provenance_attestation_url"]
    assert lock["components"]["adapter"]["provenance"]["attestation_url"] == pins["adapter_provenance_attestation_url"]
    assert lock["components"]["adapter"]["runtime_image"]["provenance_attestation_url"] == pins["runtime_image_provenance_attestation_url"]

    assert evidence["rendered_models"]["aliases"] == ["architect", "default"]
    providers = evidence["rendered_models"]["providers"]
    assert providers["architect"]["provider"] == {"custom": {"formats": [{"type": "completions"}]}}
    assert providers["architect"]["model"] == "kimi-k3.1-pro"
    assert providers["architect"]["base_url"] == "https://api.moonshot.ai/v1"
    assert providers["architect"]["api_key_ref"] == "$MOONSHOT_API_KEY"
    assert providers["default"]["provider"] == "deepseek"
    assert providers["default"]["model"] == "deepseek-flash"
    assert providers["default"]["base_url"] is None
    assert providers["default"]["api_key_ref"] == "$DEEPSEEK_API_KEY"

    diff = evidence["semantic_diff"]
    gw = diff["feature_on_vs_feature_off_gateway"]
    assert gw == {
        "only_in_feature_on_top_level": ["llm"],
        "only_in_feature_off_top_level": [],
        "shared_top_level_equal": True,
        "mcp_identical": True,
    }
    real_fake = diff["real_vs_fake_gateway"]
    assert real_fake["equal_after_removing_base_url_overrides"] is True
    assert real_fake["real_render_has_no_fake_endpoint"] is True
    assert real_fake["base_url_differences"] == {
        "architect": {"fake": "http://127.0.0.1:3901/v1", "real": "https://api.moonshot.ai/v1"},
        "default": {"fake": "http://127.0.0.1:3902/v1"},
    }
    agent_ids = [
        "cto",
        "chief-of-staff",
        "identity-secrets-engineer",
        "delivery-quality-engineer",
        "pr-review-engineer",
        "platform-runtime-engineer",
        "security-engineer",
    ]
    for agent_id in agent_ids:
        oc = diff["feature_on_vs_feature_off_opencode"][agent_id]
        assert oc["mcp_identical"] is True
        assert oc["removed_top_level"] == []
        assert set(oc["added_top_level"]) == {
            "agent", "compaction", "enabled_providers", "model", "plugin", "provider", "small_model",
        }
        br = diff["feature_on_vs_feature_off_bridge"][agent_id]
        assert br == {
            "added_top_level": ["llm"],
            "removed_top_level": [],
            "unchanged_without_llm": True,
        }
    initial = diff["feature_on_vs_feature_off_initial_agents"]
    assert initial["entries"] == 7
    assert initial["ids"] == agent_ids
    assert initial["unchanged_without_opencode_model"] is True
    assert initial["opencode_models"] == {
        "cto": "agentgateway/architect",
        **{agent_id: "agentgateway/default" for agent_id in agent_ids[1:]},
    }
    assert evidence["gateway_env"] == {
        "feature_on_variable_names": ["DEEPSEEK_API_KEY", "MOONSHOT_API_KEY"],
        "feature_off_variable_names": [],
        "values_hashed_or_recorded": False,
    }
    assert evidence["rendered"]["environment_config_image"] == pins["runtime_image"]
    assert evidence["registry"]["aliases"] == ["architect", "default"]
    assert evidence["registry"]["paths"] == ["GET /v1/models", "POST /v1/chat/completions"]


def test_migration_map_template_fails_closed_until_filled():
    doc = json.loads(MAP_TEMPLATE.read_text(encoding="utf-8"))
    assert doc["schema"] == "paperclip-provisioning-model-migration/v1"
    entries = doc["entries"]
    assert len(entries) == 2
    assert entries[0]["to"] == "agentgateway/architect"
    assert entries[1]["to"] == "agentgateway/default"
    assert all("PENDING" in entry["agent_id"] for entry in entries)
    # Fail closed: the pending template cannot be applied by mistake.
    try:
        MIGRATE.load_map(str(MAP_TEMPLATE))
    except SystemExit as exc:
        assert "agent_id" in str(exc)
    else:
        raise AssertionError("pending migration map template unexpectedly passed load_map")


def test_runbooks_cover_required_reversal_and_capture_fields():
    rollback = " ".join((PKG / "rollback-runbook.md").read_text(encoding="utf-8").lower().split())
    for needle in (
        "config-only", "llm.enabled: false", "model_grants: []",
        "playbooks/install.yml", "llm.infer", "moonshot_api_key", "deepseek_api_key",
        "migrate_agent_models.py", "--rollback", "--backup-in", "prior-models-",
        "components.lock.yml", "playbooks/verify.yml", "1.1.2", "1.3.0",
        "sha256:c97ba1cf", "real-provider calls", "no provider call",
        "playbooks/rollback.yml", "current reytech", "0600",
    ):
        assert needle in rollback, needle
    preflight = " ".join((PKG / "preflight-capture.md").read_text(encoding="utf-8").lower().split())
    for needle in (
        "read-only", "current reytech", "supplied", "pending", "components.lock.yml",
        "agentgateway_config_synchronized", "llm.infer", "opencode_moonshot_token",
        "opencode_deepseek_token", "board-token.json", "adapterconfig.model",
        "keycloak", "backup", "never paste tokens", "fail",
    ):
        assert needle in preflight, needle
    readme = " ".join((PKG / "README.md").read_text(encoding="utf-8").lower().split())
    for needle in (
        "pending", "inventory-fragment.yml", "model-migration-map.template.json",
        "render-evidence.json", "preflight-capture.md", "rollback-runbook.md",
        "no host", "secret", "89731190", "89730979",
    ):
        assert needle in readme, needle


def test_no_secret_material_in_package():
    pattern = re.compile(
        r"sk-[A-Za-z0-9]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|"
        r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
    )
    for path in list(PKG.rglob("*")) + [SCRIPT]:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not pattern.search(text), f"possible secret material in {path.relative_to(ROOT)}"


def main():
    test_inventory_fragment_contract()
    test_render_requires_pending_ack_and_matches_evidence()
    test_evidence_pins_and_semantic_diff()
    test_migration_map_template_fails_closed_until_filled()
    test_runbooks_cover_required_reversal_and_capture_fields()
    test_no_secret_material_in_package()
    print("production_rollout_package=pass")


if __name__ == "__main__":
    main()
