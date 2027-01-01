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

    def test_approval_capability_is_confined_to_review_identity_and_agent(self):
        doc = copy.deepcopy(self.inventory)
        roles = doc["all"]["vars"]["github_review_governance"]["roles"]
        roles.append(
            {
                "name": "unassigned_approver_role",
                "kind": "review",
                "description": "Invented unattached approval role",
                "tools": [
                    {
                        "target": "example-review-svc",
                        "tool": "example_approve",
                        "permission": "example.approve",
                        "capabilities": ["approve"],
                    }
                ],
            }
        )
        self.assert_error(self.gate.validate_documents(doc, self.vault), "approve_outside_review_identity")

        doc = copy.deepcopy(self.inventory)
        engineer = next(
            item for item in doc["all"]["vars"]["github_review_governance"]["identities"] if item["name"] == "engineer"
        )
        engineer["roles"].append("example_reviewer_role")
        errors = self.gate.validate_documents(doc, self.vault)
        self.assert_error(errors, "holds_approval_role")
        self.assert_error(errors, "write_identity:has_approval_capability")

        doc = copy.deepcopy(self.inventory)
        write_agent = next(
            agent for agent in doc["all"]["vars"]["keycloak_realms"][0]["agents"] if agent["agent_id"] == "chief-of-staff"
        )
        write_agent["roles"].append("example_reviewer_role")
        self.assert_error(self.gate.validate_documents(doc, self.vault), "approval_role_without_review_target")

    def test_client_prefix_and_per_realm_model_grant_lookup(self):
        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["agent_identity"]["client_id_prefix"] = "agent-"
        doc["all"]["vars"]["llm"]["model_grants"][0]["clients"] = ["agent-chief-of-staff", "agent-cto"]
        self.assertEqual(self.gate.validate_documents(doc, self.vault), [])

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["agent_identity"]["client_id_prefix"] = "agent-"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "unknown_client")

        doc = copy.deepcopy(self.inventory)
        realms = doc["all"]["vars"]["keycloak_realms"]
        realm0 = realms[0]
        elevated_role = next(role for role in realm0["roles"] if role["name"] == "model-elevated")
        realm0["roles"] = [role for role in realm0["roles"] if role["name"] != "model-elevated"]
        elevated_agents = [agent for agent in realm0["agents"] if agent["agent_id"] in ("chief-of-staff", "cto")]
        realm0["agents"] = [agent for agent in realm0["agents"] if agent["agent_id"] not in ("chief-of-staff", "cto")]
        realms.append(
            {
                "name": "second-realm",
                "execution_role": "executor",
                "roles": [{"name": "executor", "description": "Base execution role"}, elevated_role],
                "agents": elevated_agents,
            }
        )
        doc["all"]["vars"]["llm"]["model_grants"][0]["realm"] = "second-realm"
        self.assertEqual(self.gate.validate_documents(doc, self.vault), [])

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["llm"]["model_grants"][0]["realm"] = "missing-realm"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "unknown_realm")

    def test_secret_scan_covers_template_wrapped_values(self):
        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["company_export_token"] = "{{ 'ghp_" + "D" * 36 + "' }}"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "company_export_token:github_token")

        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["company_export_token"] = "{{ '$(cat /etc/passwd)' }}"
        self.assert_error(self.gate.validate_documents(doc, self.vault), "company_export_token:command_substitution")

        vault = copy.deepcopy(self.vault)
        vault["github_engineer_token"] = "{{ 'ghp_" + "E" * 36 + "' }}"
        errors = self.gate.validate_documents(self.inventory, vault)
        self.assert_error(errors, "vault:github_engineer_token:not_placeholder")
        self.assert_error(errors, "vault:github_engineer_token:github_token")

    def test_evidence_redacts_provider_model_and_base_url(self):
        doc = copy.deepcopy(self.inventory)
        doc["all"]["vars"]["agentgateway_llm_models"]["default"]["base_url"] = "https://api.private-tenant.com/v1"
        doc["all"]["vars"]["agentgateway_llm_models"]["default"]["upstream_model"] = "private-tenant-model-123"
        with tempfile.TemporaryDirectory(dir=ROOT) as td:
            inventory = Path(td) / "inventory.yml"
            inventory.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            evidence = self.gate.run_gate(inventory, VAULT)
        self.assertEqual(evidence["status"], "pass", evidence["errors"])
        rendered = json.dumps(evidence, sort_keys=True)
        self.assertNotIn("api.private-tenant.com", rendered)
        self.assertNotIn("private-tenant-model-123", rendered)
        self.assertNotIn('"base_url"', rendered)
        self.assertNotIn('"model"', rendered)
        self.assertEqual(
            evidence["render"]["providers"],
            {
                "default": {"api_key_ref": "$OPENCODE_API_KEY"},
                "kimi-k3-pro": {"api_key_ref": "$OPENCODE_API_KEY"},
            },
        )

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
