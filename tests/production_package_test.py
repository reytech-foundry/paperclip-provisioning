#!/usr/bin/env python3
"""Host-free checks for the REYA-552 production rollout package."""
import hashlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = ROOT / "docs" / "production-rollout"
FIXTURE = ROOT / "tests" / "fixtures" / "production_package" / "binding.example.json"
SCRIPT = ROOT / "scripts" / "render_production_package.py"
EXPECTED_LOCK_SHA256 = "a6729add53984d59e9503da8445df32a18648adce14cd3875b852ab1a7ef83a6"


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def run_render(binding, out, label=""):
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--binding", str(binding), "--out", str(out), "--label", label],
        cwd=ROOT,
        capture_output=True,
        text=True,
    )


def test_expected_fixture_is_reproducible():
    evidence_committed = json.loads((PACKAGE / "evidence" / "render-evidence.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        result = run_render(FIXTURE.relative_to(ROOT), out, evidence_committed["label"])
        assert result.returncode == 0, result.stdout + result.stderr
        evidence = json.loads((out / "render-evidence.json").read_text(encoding="utf-8"))
        assert evidence == evidence_committed
        for name in (
            "inventory-fragment.yml",
            "migration-map.json",
            "render-real.yaml",
            "render-fake.yaml",
            "render-feature-off.yaml",
        ):
            assert sha256(out / name) == sha256(PACKAGE / "evidence" / name), name
    real = yaml.safe_load((PACKAGE / "evidence" / "render-real.yaml").read_text(encoding="utf-8"))
    assert [m["name"] for m in real["llm"]["models"]] == ["architect", "default"]
    models = {m["name"]: m for m in real["llm"]["models"]}
    assert models["architect"]["params"]["model"] == "kimi-k3.1-pro"
    assert models["architect"]["params"]["baseUrl"] == "https://api.moonshot.ai/v1"
    assert models["architect"]["params"]["apiKey"] == "$MOONSHOT_API_KEY"
    assert models["default"]["params"]["model"] == "deepseek-flash"
    assert "baseUrl" not in models["default"]["params"]
    assert models["default"]["params"]["apiKey"] == "$DEEPSEEK_API_KEY"
    llm_dump = yaml.safe_dump(real["llm"])
    for forbidden in ("sk-", "fixture-moonshot", "fixture-deepseek", "127.0.0.1", "*", "virtualModels"):
        assert forbidden not in llm_dump, forbidden
    assert evidence_committed["renders"]["semantic_diff"]["only_model_base_url_overrides"] is True
    assert len(evidence_committed["renders"]["semantic_diff"]["differences"]) == 2
    for diff in evidence_committed["renders"]["semantic_diff"]["differences"]:
        assert diff["real"] != diff["fake"]

    disabled = yaml.safe_load((PACKAGE / "evidence" / "render-feature-off.yaml").read_text(encoding="utf-8"))
    assert "llm" not in disabled
    disabled_text = (PACKAGE / "evidence" / "render-feature-off.yaml").read_text(encoding="utf-8")
    assert "apiKey" not in disabled_text
    assert "MOONSHOT_API_KEY" not in disabled_text and "DEEPSEEK_API_KEY" not in disabled_text

    migration = json.loads((PACKAGE / "evidence" / "migration-map.json").read_text(encoding="utf-8"))
    assert migration["schema"] == "paperclip-provisioning-model-migration/v1"
    assert [e["to"] for e in migration["entries"]] == ["agentgateway/architect", "agentgateway/default"]
    assert all(e["from"] == "openai/gpt-5.2-codex" for e in migration["entries"])
    assert len({e["agent_id"] for e in migration["entries"]}) == len(migration["entries"])

    docs_text = (PACKAGE / "README.md").read_text(encoding="utf-8")
    for value in (
        evidence_committed["renders"]["real"]["pyyaml_sha256"],
        evidence_committed["renders"]["fake"]["pyyaml_sha256"],
        evidence_committed["renders"]["feature_off"]["pyyaml_sha256"],
        evidence_committed["migration_map"]["sha256"],
    ):
        assert value in docs_text, value


def test_templates_and_runbooks_are_complete():
    template = (PACKAGE / "inventory-fragment.template.yml").read_text(encoding="utf-8")
    for needle in ("llm:", "enabled: true", "model_grants:", "alias: architect",
                   "specialized_role: architect", "clients:", "architect"):
        assert needle in template, needle
    for placeholder in ("<PRODUCTION_REALM_NAME>", "<EXACT_ENROLLED_CTO_AGENT_ID>",
                        "<EXACT_CTO_KEYCLOAK_CLIENT_ID>", "<EXACT_CTO_PAPERCLIP_UUID>"):
        assert placeholder in template, placeholder
    binding = json.loads((PACKAGE / "production-binding.template.json").read_text(encoding="utf-8"))
    assert binding["schema"] == "paperclip-provisioning-production-binding/v1"
    assert "<SUPPLIED_PRODUCTION_HOST_ADDRESS>" == binding["host"]["address"]
    migration = json.loads((PACKAGE / "migration-map.template.json").read_text(encoding="utf-8"))
    assert migration["schema"] == "paperclip-provisioning-model-migration/v1"
    assert migration["entries"][0]["to"] == "agentgateway/architect"
    assert migration["entries"][1]["to"] == "agentgateway/default"

    preflight = (PACKAGE / "preflight-template.md").read_text(encoding="utf-8")
    for needle in ("read-only", "components.lock.yml", "Current per-agent model selections",
                   "backup", "provider credential", "No secret value", "P2/P3"):
        assert needle.lower() in preflight.lower(), needle
    assert "print(json.dumps" in preflight
    rollback = (PACKAGE / "rollback-runbook.md").read_text(encoding="utf-8")
    for needle in ("llm.enabled: false", "model_grants: []", "playbooks/install.yml",
                   "migrate_agent_models.py", "--rollback", "--backup-in",
                   "prior-models-<UTC>.json", "playbooks/verify.yml",
                   "llm_scope_disabled_absent", "llm.infer", "model_migration=rollback",
                   "0600", "Do not use the destructive", "No real provider"):
        assert needle.lower() in rollback.lower(), needle
    assert "playbooks/rollback.yml" not in rollback.split("Do not use the destructive")[0][-50:]


def test_binding_rejects_bad_or_secret_material():
    binding = json.loads(FIXTURE.read_text(encoding="utf-8"))
    cases = []
    bad = json.loads(json.dumps(binding))
    bad["host"]["address"] = "<SUPPLIED_PRODUCTION_HOST_ADDRESS>"
    cases.append(("placeholder", bad))
    bad = json.loads(json.dumps(binding))
    bad["host"]["api_token"] = "not-allowed"
    cases.append(("credential_field", bad))
    bad = json.loads(json.dumps(binding))
    bad["realm"]["agents"][1]["roles"].append("architect")
    cases.append(("two_architects", bad))
    bad = json.loads(json.dumps(binding))
    bad["realm"]["agents"][0]["client_id"] = "pc-agent-other"
    cases.append(("client_id_mismatch", bad))
    bad = json.loads(json.dumps(binding))
    bad["realm"]["agents"][0]["agent_name"] = "sk-1234567890abcdef"
    cases.append(("secret_value", bad))
    with tempfile.TemporaryDirectory() as tmp:
        for name, doc in cases:
            path = Path(tmp) / f"{name}.json"
            path.write_text(json.dumps(doc), encoding="utf-8")
            result = run_render(path, Path(tmp) / name)
            assert result.returncode != 0, name


def test_provider_env_mapping_and_feature_off_env():
    renderer = importlib.util.spec_from_file_location(
        "production_package_env_renderer", ROOT / "tests" / "disabled_features_test.py"
    )
    module = importlib.util.module_from_spec(renderer)
    renderer.loader.exec_module(module)
    normalizer = importlib.util.spec_from_file_location(
        "production_package_env_norm", ROOT / "roles" / "podman_environment" / "files" / "normalize_realms.py"
    )
    norm = importlib.util.module_from_spec(normalizer)
    normalizer.loader.exec_module(norm)
    fragment = yaml.safe_load((PACKAGE / "evidence" / "inventory-fragment.yml").read_text(encoding="utf-8"))
    ident = {"client_id_prefix": "pc-agent-", "claim_namespace": "paperclip", "gateway_audience": "agentgateway"}
    on_model = norm.normalize_inventory({"keycloak_realms": fragment["keycloak_realms"], "llm": fragment["llm"], "agent_identity": ident})
    off_model = norm.normalize_inventory({"keycloak_realms": fragment["keycloak_realms"], "llm": {"enabled": False, "model_grants": []}, "agent_identity": ident})
    on_env, _ = module.render("agentgateway", "agentgateway.env.j2", {
        "keycloak_realms_model": on_model,
        "opencode_moonshot_token": "fixture-moonshot",
        "opencode_deepseek_token": "fixture-deepseek",
    })
    assert "MOONSHOT_API_KEY=fixture-moonshot" in on_env
    assert "DEEPSEEK_API_KEY=fixture-deepseek" in on_env
    assert "opencode" not in on_env
    off_env, _ = module.render("agentgateway", "agentgateway.env.j2", {
        "keycloak_realms_model": off_model,
        "opencode_moonshot_token": "fixture-moonshot",
        "opencode_deepseek_token": "fixture-deepseek",
    })
    assert "MOONSHOT_API_KEY" not in off_env and "DEEPSEEK_API_KEY" not in off_env


def test_lock_metadata_fix_and_validation():
    lock = yaml.safe_load((ROOT / "components.lock.yml").read_text(encoding="utf-8"))
    adapter = lock["components"]["adapter"]
    assert adapter["provenance"]["attestation_url"] == "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/89097359"
    assert "87216884" not in (ROOT / "components.lock.yml").read_text(encoding="utf-8")
    assert sha256(ROOT / "components.lock.yml") == EXPECTED_LOCK_SHA256
    assert adapter["version"] == "1.1.4"
    assert lock["components"]["helper"]["version"] == "1.1.2"
    assert adapter["runtime_image"]["digest"] == "sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31"
    result = subprocess.run(
        [sys.executable, str(ROOT / "roles" / "podman_environment" / "files" / "validate_lock.py"), str(ROOT / "components.lock.yml")],
        capture_output=True, text=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "lock_valid=ok" in result.stdout
    readme = (PACKAGE / "README.md").read_text(encoding="utf-8")
    assert EXPECTED_LOCK_SHA256 in readme
    assert "89097359" in readme


def test_package_contains_no_secret_material():
    secret_pattern = re.compile(
        r"sk-[A-Za-z0-9]{8,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{20,}"
    )
    for path in list(PACKAGE.rglob("*")) + [SCRIPT, FIXTURE]:
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8", errors="ignore")
        assert not secret_pattern.search(text), f"possible secret material in {path.relative_to(ROOT)}"
    binding = json.loads(FIXTURE.read_text(encoding="utf-8"))
    assert "token" not in json.dumps(binding).lower()
    assert "password" not in json.dumps(binding).lower()
    assert "secret" not in json.dumps(binding).lower()


def main():
    tests = [value for name, value in sorted(globals().items()) if name.startswith("test_") and callable(value)]
    for test in tests:
        test()
    print(f"production_package_tests=pass tests={len(tests)}")


if __name__ == "__main__":
    main()
