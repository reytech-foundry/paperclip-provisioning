#!/usr/bin/env python3
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts/pre_v1_gate.py"
INVENTORY = ROOT / "tests/fixtures/v1/disposable-host-placeholder.inventory.yml"
VAULT = ROOT / "tests/fixtures/v1/disposable-host-placeholder.vault.yml"


def load_gate():
    spec = importlib.util.spec_from_file_location("pre_v1_gate_under_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules["pre_v1_gate_under_test"] = module
    spec.loader.exec_module(module)
    return module


class PreV1GateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gate = load_gate()
        cls.inventory = yaml.safe_load(INVENTORY.read_text(encoding="utf-8"))
        cls.vault = yaml.safe_load(VAULT.read_text(encoding="utf-8"))

    def assert_error(self, errors, needle):
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_placeholder_fixture_passes_and_renders_end_to_end(self):
        evidence = self.gate.run_gate(INVENTORY, VAULT)
        self.assertEqual(evidence["status"], "pass", evidence["errors"])
        self.assertEqual(evidence["checks"], {"placeholder_values": "pass", "secret_scan": "pass", "render": "pass"})
        self.assertEqual(evidence["expected_vault_key_count"], 10)
        render = evidence["render"]
        self.assertEqual(render["render_status"], "final")
        self.assertEqual(render["render_mode"], "real-production-render")
        self.assertEqual(render["agent_count"], 7)
        self.assertEqual(render["aliases"], ["default", "kimi-k3-pro"])
        self.assertEqual(render["gateway_env_variable_names"], ["OPENCODE_API_KEY"])
        self.assertEqual(render["providers"]["default"]["api_key_ref"], "$OPENCODE_API_KEY")
        self.assertEqual(render["providers"]["kimi-k3-pro"]["api_key_ref"], "$OPENCODE_API_KEY")
        self.assertTrue(render["semantic_checks"]["real_vs_fake_equal_without_base_url_overrides"])
        self.assertTrue(render["semantic_checks"]["real_render_has_no_fake_endpoint"])
        self.assertNotIn("REPLACE_WITH_", json.dumps(evidence["render"]))

    def test_operator_supplied_values_must_remain_placeholders(self):
        cases = [
            (("all", "hosts", "paperclip_host", "ansible_host"), "198.51.100.10", "ansible_host:not_placeholder"),
            (("all", "vars", "paperclip_domain"), "paperclip.real-company.com", "paperclip_domain:not_placeholder"),
            (("all", "vars", "company_export_company_name"), "Real Company", "company_export_company_name:not_placeholder"),
            (("all", "vars", "paperclip_company_name"), "Acme", "paperclip_company_name:not_placeholder"),
            (("all", "vars", "letsencrypt_email"), "not-an-email", "letsencrypt_email:not_reserved_placeholder_email"),
        ]
        for path, value, needle in cases:
            doc = copy.deepcopy(self.inventory)
            target = doc
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = value
            errors = self.gate.validate_documents(doc, self.vault)
            self.assert_error(errors, needle)

    def test_governance_placeholders_and_identity_separation_fail_closed(self):
        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["github_review_governance"]["repositories"][0]["name"] = "real-org/real-repo"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "repositories.name:not_placeholder")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["github_review_governance"]["repositories"][0]["branch"] = "main"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "repositories.branch:not_placeholder")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["github_review_governance"]["identities"][0]["github_login"] = "real-reviewer"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "github_login:not_placeholder")

        doc = copy.deepcopy(self.inventory)
        roles = doc["all"]["vars"]["github_review_governance"]["roles"]
        contributor = next(role for role in roles if role["kind"] == "write")
        contributor["tools"][0]["capabilities"].append("approve")
        self.assert_error(self.gate.validate_documents(doc, self.vault), "write_identity:has_approval_capability")

        doc = copy.deepcopy(self.inventory)
        reviewer = next(role for role in doc["all"]["vars"]["github_review_governance"]["roles"] if role["kind"] == "review")
        reviewer["tools"] = [tool for tool in reviewer["tools"] if "approve" not in tool["capabilities"]]
        self.assert_error(self.gate.validate_documents(doc, self.vault), "review_identity:cannot_approve")

    def test_instruction_skills_and_dual_alias_contracts_fail_closed(self):
        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["agent_instruction_assertions"] = [
            item for item in doc["all"]["vars"]["agent_instruction_assertions"]
            if not (item.get("scope") or {}).get("all_agents")
        ]
        self.assert_error(self.gate.validate_documents(doc, self.vault), "instruction_assertions:missing_all_agents_marker")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["company_skills_attach"] = "none"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "company_skills_attach:not_all")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["llm"]["model_grants"][0]["clients"].append("pc-agent-security-engineer")
        self.assert_error(self.gate.validate_documents(doc, self.vault), "model_grants:kimi-k3-pro:client_without_specialized_role")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["llm"]["model_grants"][0]["specialized_role"] = "missing-role"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "unknown_specialized_role")

    def test_vault_template_requires_every_expected_key_as_placeholder(self):
        vault = copy.deepcopy(self.vault)
        vault.pop("github_review_token")
        self.assert_error(self.gate.validate_documents(self.inventory, vault), "vault:github_review_token:missing")

        vault = copy.deepcopy(self.vault)
        vault["opencode_api_key"] = "sk-" + "a" * 32
        errors = self.gate.validate_documents(self.inventory, vault)
        self.assert_error(errors, "vault:opencode_api_key:not_placeholder")
        self.assert_error(errors, "opencode_api_key:provider_key")

        vault = copy.deepcopy(self.vault)
        vault["paperclip_db_password"] = "$(openssl rand -hex 32)"
        self.assert_error(self.gate.validate_documents(self.inventory, vault), "command_substitution")

        vault = copy.deepcopy(self.vault)
        vault["github_engineer_token"] = "ghp_" + "A" * 36
        errors = self.gate.validate_documents(self.inventory, vault)
        self.assert_error(errors, "github_token")

    def test_hyphenated_runbook_placeholders_and_secret_scan(self):
        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["github_review_governance"]["identities"][0]["github_login"] = "REPLACE-WITH-REVIEWER-GITHUB-LOGIN"
        self.assertEqual(self.gate.validate_documents(doc, self.vault), [])

        doc = copy.deepcopy(self.inventory)
        doc["all"]["hosts"]["paperclip_host"]["ansible_ssh_private_key_file"] = "-----BEGIN " + "OPENSSH " + "PRIVATE KEY-----"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "private_key_block")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["company_export_token"] = "ghp_" + "B" * 36
        self.assert_error(self.gate.validate_documents(doc, self.vault), "github_token")

    def test_cli_exit_codes_and_sanitized_evidence(self):
        ok = subprocess.run(
            [sys.executable, str(SCRIPT), "--inventory", str(INVENTORY), "--vault-template", str(VAULT)],
            capture_output=True, text=True,
        )
        self.assertEqual(ok.returncode, 0, ok.stderr)
        evidence = json.loads(ok.stdout)
        self.assertEqual(evidence["schema"], "paperclip-provisioning-pre-v1-gate/v1")
        self.assertEqual(evidence["status"], "pass")

        with tempfile.TemporaryDirectory() as td:
            bad_vault = Path(td) / "vault.yml"
            vault = copy.deepcopy(self.vault)
            vault.pop("company_export_github_token")
            bad_vault.write_text(yaml.safe_dump(vault, sort_keys=False), encoding="utf-8")
            bad = subprocess.run(
                [sys.executable, str(SCRIPT), "--inventory", str(INVENTORY), "--vault-template", str(bad_vault)],
                capture_output=True, text=True,
            )
            self.assertNotEqual(bad.returncode, 0)
            evidence = json.loads(bad.stdout)
            self.assertEqual(evidence["status"], "fail")
            self.assertEqual(evidence["checks"]["render"], "skipped")
            self.assertIn("vault:company_export_github_token:missing", evidence["errors"])
            self.assertNotIn("REPLACE_WITH_", bad.stdout)


if __name__ == "__main__":
    unittest.main()
