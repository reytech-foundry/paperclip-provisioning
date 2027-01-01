#!/usr/bin/env python3
"""Cross-repo host-free acceptance harness for generic contracts (GAP-11, REYA-589).

Offline, deterministic, invented fixtures only. Proves configuration-only
extensibility, the target-inventory fixture render, multi-alias enforcement in
the staged configs, every-agent instruction marker verification, absence of
legacy compatibility paths and the current-tree/proposed-change publication
scans.
"""
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/gap11/target-inventory.fixture.yml"
GAP11_FILES = (
    "docs/verification.md",
    "scripts/publication_tree_scan.py",
    "scripts/release-checks.sh",
    "tests/fixtures/gap11/target-inventory.fixture.yml",
    "tests/gap11_acceptance_test.py",
    "tests/publication_tree_scan_test.py",
    "tests/run-cross-repo-acceptance.sh",
    "tests/run-host-free.sh",
)


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


MODEL = load_module("gap11_model_access_contract", "tests/model_access_contract_test.py")
DISABLED = MODEL.DISABLED
REALMS = MODEL.REALMS
RENDER = load_module("gap11_render_production_rollout", "scripts/render_production_rollout.py")
GOV = load_module("gap11_github_review_governance", "roles/podman_environment/files/github_review_governance.py")
INSTR = load_module("gap11_instruction_bundle_test", "tests/instruction_bundle_verification_test.py")


def fixture_vars():
    doc = yaml.safe_load(FIXTURE.read_text(encoding="utf-8"))
    return doc["all"]["vars"]


def test_extensibility_new_model_alias_provider_by_inventory_and_vault_only():
    doc = MODEL.multi_alias_document(extra_alias=True)
    doc["llm"]["model_grants"].append({
        "realm": "example-realm",
        "alias": "omega-alias",
        "specialized_role": "role-one",
        "default_access": "retain",
        "clients": ["pc-agent-dual1"],
    })
    registry = MODEL.multi_alias_registry(extra_alias=True)
    registry["omega-alias"] = {
        "provider": "custom",
        "formats": ["completions"],
        "upstream_model": "fixture-omega-model",
        "base_url": "https://omega.invented.example/v1",
        "api_key_env": "INVENTED_GATEWAY_KEY",
    }

    model = REALMS.normalize_inventory(doc)
    llm = model["llm"]
    assert "omega-alias" in llm["managed_aliases"]
    agents = {entry["agent_id"]: entry for entry in llm["agents"]}
    assert agents["dual1"]["authorized_aliases"] == ["alpha-alias", "default", "epsilon-alias", "omega-alias"]
    assert "omega-alias" not in agents["single1"]["authorized_aliases"]
    assert "omega-alias" in agents["dual1"]["aliases"]

    # No production defaults or playbook edits name the invented alias/provider.
    defaults_text = (ROOT / "roles/agentgateway/defaults/main.yml").read_text(encoding="utf-8")
    assert "omega-alias" not in defaults_text
    assert "INVENTED_GATEWAY_KEY" not in defaults_text
    install_text = (ROOT / "playbooks/install.yml").read_text(encoding="utf-8")
    assert "INVENTED_GATEWAY_KEY" not in install_text

    # Gateway config renders the invented provider and alias with a secret reference only.
    config_text, _ = DISABLED.render(
        "agentgateway",
        "config.yaml.j2",
        {
            "keycloak_realms_model": model,
            "agentgateway_llm_models": registry,
            "keycloak_domain": "keycloak.example.test",
            "agentgateway_domain": "gateway.example.test",
        },
    )
    config = yaml.safe_load(config_text)
    models = {entry["name"]: entry for entry in config["llm"]["models"]}
    assert models["omega-alias"]["params"]["model"] == "fixture-omega-model"
    assert models["omega-alias"]["params"]["apiKey"] == "$INVENTED_GATEWAY_KEY"
    assert "fixture-omega-secret" not in config_text
    omega_rule = models["omega-alias"]["authorization"]["rules"][0]["require"]
    assert 'jwt.azp == "pc-agent-dual1"' in omega_rule
    assert "pc-agent-single1" not in omega_rule

    # Vault key derives by convention (lower(env)); only the env template holds the value.
    invented_value = "fixture-" + "omega-secret"
    env_text, _ = DISABLED.render(
        "agentgateway",
        "agentgateway.env.j2",
        {
            "keycloak_realms_model": model,
            "agentgateway_llm_models": registry,
            "invented_gateway_key": invented_value,
        },
    )
    assert "INVENTED_GATEWAY_KEY=" + invented_value in env_text.splitlines(), env_text
    missing_env, _ = DISABLED.render(
        "agentgateway",
        "agentgateway.env.j2",
        {"keycloak_realms_model": model, "agentgateway_llm_models": registry},
    )
    assert "INVENTED_GATEWAY_KEY=" in missing_env.splitlines()
    validate_text = (ROOT / "roles/agentgateway/tasks/validate.yml").read_text(encoding="utf-8")
    assert "agentgateway_effective_env_secrets_map" in validate_text
    assert "install.yml" and "validate" in install_text

    # Adding the alias in inventory renders every staged artifact.
    by_id = {agent["agent_id"]: agent for agent in model["agents"]}
    opencode, bridge = MODEL.render_multi_alias_agent(model, by_id["dual1"])
    assert "omega-alias" in opencode["provider"]["agentgateway"]["models"]
    assert opencode["model"] == "agentgateway/default"
    assert "omega-alias" in bridge["llm"]["aliases"]
    single_opencode, single_bridge = MODEL.render_multi_alias_agent(model, by_id["single1"])
    assert "omega-alias" not in single_opencode["provider"]["agentgateway"]["models"]
    assert "omega-alias" not in single_bridge["llm"]["aliases"]
    initial_text, _ = DISABLED.render("podman_environment", "initial-agents.json.j2", {"keycloak_realms_model": model})
    initial = {entry["agent_id"]: entry for entry in json.loads(initial_text)}
    assert initial["dual1"]["opencode_model"] == "agentgateway/default"
    assert initial["single1"]["opencode_model"] == "agentgateway/beta-alias"


def test_target_inventory_fixture_renders_end_to_end():
    vars_ = fixture_vars()
    model = REALMS.normalize_inventory(vars_)
    llm_agents = {entry["agent_id"]: entry for entry in model["llm"]["agents"]}
    assert llm_agents["agent-dual"]["authorized_aliases"] == ["default", "elevated-alias"]
    assert llm_agents["agent-dual"]["selected_alias"] == "default"
    assert llm_agents["agent-single"]["authorized_aliases"] == ["single-alias"]
    assert llm_agents["agent-single"]["selected_alias"] == "single-alias"
    assert llm_agents["agent-plain"]["authorized_aliases"] == ["default"]

    # GitHub review governance fixture normalizes with separation intact.
    gov = GOV.normalize_inventory(vars_["github_review_governance"])
    assert GOV.separation_errors(gov) == []
    assert {identity["kind"] for identity in gov["identities"]} == {"review", "write"}

    # End-to-end production render of the target fixture.
    evidence = RENDER.render_evidence(FIXTURE, allow_pending=False)
    assert evidence["status"] == "final"
    assert evidence["pending_placeholder_count"] == 0
    assert evidence["rendered"]["per_agent"]["agent-dual"]["selected_alias"] == "default"
    assert evidence["rendered"]["per_agent"]["agent-single"]["selected_alias"] == "single-alias"
    assert evidence["rendered"]["per_agent"]["agent-plain"]["selected_alias"] == "default"
    assert sorted(evidence["rendered_models"]["aliases"]) == ["default", "elevated-alias", "single-alias"]
    assert evidence["gateway_env"]["feature_on_variable_names"] == ["INVENTED_INFERENCE_KEY"]
    assert evidence["rendered_models"]["providers"]["default"]["api_key_ref"] == "$INVENTED_INFERENCE_KEY"
    assert evidence["rendered_models"]["providers"]["default"]["base_url"] == "https://inference.invented.example/v1"
    assert evidence["semantic_diff"]["real_vs_fake_gateway"]["real_render_has_no_fake_endpoint"] is True
    assert evidence["semantic_diff"]["feature_on_vs_feature_off_initial_agents"]["unchanged_without_opencode_model"] is True

    # The fixture's every-agent assertion normalizes declaratively.
    assertions = INSTR.VI.normalize_assertions(vars_["agent_instruction_assertions"])
    assert assertions[0]["scope"] == {"all_agents": True}
    assert "EXAMPLE-RIPWIRE-USAGE-DIRECTIVE" in assertions[0]["required_markers"]


def test_instruction_every_agent_marker_passes_and_fails_missing_one():
    vars_ = fixture_vars()
    assertions = INSTR.VI.normalize_assertions(vars_["agent_instruction_assertions"])
    agents = [
        {"id": "agent-a", "name": "Agent Dual", "role": "builder", "urlKey": "agent-dual"},
        {"id": "agent-b", "name": "Agent Single", "role": "inspector", "urlKey": "agent-single"},
        {"id": "agent-c", "name": "Agent Plain", "role": "builder", "urlKey": "agent-plain"},
    ]
    realm_model = {
        "agents": [
            {"agent_id": "agent-dual", "roles": ["executor", "elevated-model"]},
            {"agent_id": "agent-single", "roles": ["executor", "single-model"]},
            {"agent_id": "agent-plain", "roles": ["executor"]},
        ]
    }
    receipt = {
        "schema": INSTR.VI.RECEIPT_SCHEMA,
        "company_id": "company-1",
        "agent_map": {
            "agent-dual": {"agent_id": "agent-a", "name": "Agent Dual"},
            "agent-single": {"agent_id": "agent-b", "name": "Agent Single"},
            "agent-plain": {"agent_id": "agent-c", "name": "Agent Plain"},
        },
    }
    shared = "EXAMPLE-SHARED-RULES-HEADER\nEXAMPLE-RIPWIRE-USAGE-DIRECTIVE\n"

    def bundles(missing_every=False):
        return {
            "agent-a": {"AGENTS.md": "# Dual\n\n" + shared},
            "agent-b": {"AGENTS.md": "# Single\n\n" + shared + "EXAMPLE-REVIEW-ONLY-DIRECTIVE\n"},
            "agent-c": {"AGENTS.md": "# Plain\n\n" + ("missing\n" if missing_every else shared)},
        }

    with tempfile.TemporaryDirectory() as td:
        receipt_path = str(Path(td) / "company-export-receipt.json")
        Path(receipt_path).write_text(json.dumps(receipt), encoding="utf-8")
        api = INSTR.FakeAPI(agents=agents, bundles=bundles())
        result = INSTR.run(api, assertions, receipt_path=receipt_path, realm_model=realm_model)
        assert result["status"] == "pass", result
        failed_api = INSTR.FakeAPI(agents=agents, bundles=bundles(missing_every=True))
        failed = INSTR.run(failed_api, assertions, receipt_path=receipt_path, realm_model=realm_model)
        assert failed["status"] == "fail"
        assert any("agent-plain" in failure and "EXAMPLE-RIPWIRE-USAGE-DIRECTIVE" in failure for failure in failed["failures"]), failed


def test_legacy_compatibility_paths_removed():
    forbidden = (
        "agentgateway_llm_provider_secrets_map",
        "agentgateway_env_secrets_map",
        "default_grant",
        "llm_required_roles",
        "expectedArchitect",
    )
    production_files = []
    for folder in ("roles", "playbooks", "scripts"):
        for path in (ROOT / folder).rglob("*"):
            if path.is_file() and path.suffix in {".yml", ".yaml", ".j2", ".py", ".sh"}:
                production_files.append(path)
    assert production_files
    for path in sorted(production_files):
        text = path.read_text(encoding="utf-8", errors="replace")
        for token in forbidden:
            assert token not in text, f"legacy token {token} found in {path.relative_to(ROOT)}"
    assert not (ROOT / "roles/company_import").exists()
    assert (ROOT / "roles/company_export").exists()
    assert (ROOT / "scripts/publication_gate.py").exists()
    assert not (ROOT / "scripts/publication_scan.py").exists()
    bridge_template = (ROOT / "roles/podman_environment/templates/bridge.json.j2").read_text(encoding="utf-8")
    assert "aliases" in bridge_template
    assert "llm_required_roles" not in bridge_template


def test_gap11_changed_files_pass_publication_gate():
    with tempfile.TemporaryDirectory(prefix="gap11-gate-") as td:
        repo = Path(td)

        def git(*args):
            result = subprocess.run(
                ["git", "-C", str(repo), *args],
                capture_output=True,
                text=True,
                check=False,
            )
            assert result.returncode == 0, result.stderr
            return result.stdout.strip()

        git("init", "-q", "-b", "main")
        git("config", "user.email", "author@example.test")
        git("config", "user.name", "Example Author")
        (repo / "README.md").write_text("# Invented example\n", encoding="utf-8")
        git("add", "-A")
        git("commit", "-q", "-m", "chore: base")
        base = git("rev-parse", "HEAD")
        for rel in GAP11_FILES:
            target = repo / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes((ROOT / rel).read_bytes())
        git("add", "-A")
        git("commit", "-q", "-m", "test(quality): GAP-11 harness (REYA-589)")
        head = git("rev-parse", "HEAD")
        env = dict(os.environ)
        env["GITHUB_REPOSITORY"] = "invented-org/public-example"
        result = subprocess.run(
            [
                sys.executable,
                str(ROOT / "scripts/publication_gate.py"),
                "--root",
                str(repo),
                "--base",
                base,
                "--head",
                head,
            ],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        combined = result.stdout + result.stderr
        assert result.returncode == 0, combined
        assert "publication_gate=pass" in combined


def main():
    tests = [
        test_extensibility_new_model_alias_provider_by_inventory_and_vault_only,
        test_target_inventory_fixture_renders_end_to_end,
        test_instruction_every_agent_marker_passes_and_fails_missing_one,
        test_legacy_compatibility_paths_removed,
        test_gap11_changed_files_pass_publication_gate,
    ]
    for test in tests:
        test()
        print("PASS", test.__name__)
    print("gap11_acceptance_tests=pass")


if __name__ == "__main__":
    main()
