#!/usr/bin/env python3
"""Host-free declarative instruction-bundle verification tests (REYA-584)."""
import contextlib
import copy
import importlib.util
import io
import json
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "roles/company_export/files/verify_instruction_bundles.py"


def load_module():
    spec = importlib.util.spec_from_file_location("verify_instruction_bundles", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


VI = load_module()

COMPANY = {"id": "company-1", "name": "Chosen Cooperative"}
AGENTS = [
    {"id": "agent-z", "name": "Zephyr Ops", "role": "builder", "urlKey": "zephyr-ops"},
    {"id": "agent-q", "name": "Quill Review", "role": "inspector", "urlKey": "quill-review"},
    {"id": "agent-e", "name": "Ember Audit", "role": "inspector", "urlKey": "ember-audit"},
]
REALM_MODEL = {
    "agents": [
        {"agent_id": "zephyr-ops", "roles": ["executor", "inventory-lead"]},
        {"agent_id": "quill-review", "roles": ["executor"]},
        {"agent_id": "ember-audit", "roles": ["executor", "inventory-lead"]},
    ]
}
RECEIPT = {
    "schema": VI.RECEIPT_SCHEMA,
    "company_id": "company-1",
    "agent_map": {
        "zephyr-ops": {"agent_id": "agent-z", "name": "Zephyr Ops"},
        "quill-review": {"agent_id": "agent-q", "name": "Quill Review"},
        "ember-audit": {"agent_id": "agent-e", "name": "Ember Audit"},
    },
}


def default_bundles():
    return {
        "agent-z": {
            "AGENTS.md": "# Zephyr\n\nMARKER-EVERY\nZEPHYR-ONLY\n",
            "shared/RULES.md": "SHARED-RULE-MARKER\n",
        },
        "agent-q": {
            "AGENTS.md": "# Quill\n\nMARKER-EVERY\nMARKER-REVIEW\nFORBIDDEN-QUILL\n",
        },
        "agent-e": {
            "AGENTS.md": "# Ember\n\nMARKER-EVERY\n",
            "shared/RULES.md": "SHARED-RULE-MARKER\n",
        },
    }


class FakeAPI:
    def __init__(self, agents=None, bundles=None):
        self.companies = [copy.deepcopy(COMPANY)]
        self.agents = copy.deepcopy(agents if agents is not None else AGENTS)
        self.bundles = copy.deepcopy(bundles if bundles is not None else default_bundles())
        self.calls = []

    def __call__(self, method, url, token=None):
        assert method == "GET"
        assert token == "test-token"
        parsed = urllib.parse.urlparse(url)
        path = parsed.path
        query = urllib.parse.parse_qs(parsed.query)
        self.calls.append(path)
        if path == "/api/companies":
            return 200, {"companies": copy.deepcopy(self.companies)}
        if path == "/api/companies/company-1/agents":
            return 200, copy.deepcopy(self.agents)
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[:2] == ["api", "agents"] and parts[3] == "instructions-bundle":
            agent_id = urllib.parse.unquote(parts[2])
            files = self.bundles.get(agent_id, {})
            summaries = [
                {
                    "path": name,
                    "size": len(content),
                    "binary": False,
                    "isEntryFile": name == "AGENTS.md",
                    "editable": True,
                }
                for name, content in sorted(files.items())
            ]
            return 200, {
                "agentId": agent_id,
                "companyId": "company-1",
                "mode": "managed",
                "entryFile": "AGENTS.md",
                "files": summaries,
                "warnings": [],
            }
        if len(parts) == 5 and parts[:2] == ["api", "agents"] and parts[3] == "instructions-bundle" and parts[4] == "file":
            agent_id = urllib.parse.unquote(parts[2])
            rel_path = (query.get("path") or [""])[0]
            files = self.bundles.get(agent_id, {})
            if rel_path not in files:
                raise AssertionError(("missing fixture file", agent_id, rel_path))
            return 200, {"path": rel_path, "content": files[rel_path]}
        raise AssertionError(("unexpected call", method, url))


def run(api, assertions, *, receipt_path="", company_name="Chosen Cooperative", realm_model=REALM_MODEL):
    original = VI.http
    VI.http = api
    try:
        return VI.run_verification(
            base_url="http://paperclip.test",
            token="test-token",
            assertions=assertions,
            receipt_path=receipt_path,
            company_name=company_name,
            realm_model=realm_model,
        )
    finally:
        VI.http = original


def write_receipt(directory, receipt=None):
    path = Path(directory) / "company-export-receipt.json"
    path.write_text(json.dumps(receipt or RECEIPT), encoding="utf-8")
    return str(path)


def expect_value_error(callable_):
    try:
        callable_()
    except ValueError as exc:
        return str(exc)
    raise AssertionError("value error was not raised")


def test_assertion_schema_and_scope_validation():
    normalized = VI.normalize_assertions([
        {"name": "explicit", "scope": {"all_agents": True}, "required_markers": ["MARKER-A"]},
        {"name": "default-scope", "forbidden_markers": ["MARKER-B"]},
        {"name": "by-role", "scope": {"roles": ["builder"]}, "required_markers": ["MARKER-C"]},
        {"name": "by-key", "scope": {"agent_keys": ["zephyr-ops"]}, "forbidden_markers": ["MARKER-D"]},
    ])
    assert normalized[1]["scope"] == {"all_agents": True}
    assert normalized[2]["scope"] == {"roles": ["builder"]}

    invalid = [
        ("not-list", "must be a list"),
        ([{"scope": {"all_agents": True}, "required_markers": ["X"]}], "name"),
        ([{"name": "a", "required_markers": ["X"], "unknown": 1}], "unsupported"),
        ([
            {"name": "dup", "required_markers": ["X"]},
            {"name": "dup", "required_markers": ["Y"]},
        ], "duplicates"),
        ([{"name": "a"}], "at least one"),
        ([{"name": "a", "required_markers": []}], "at least one"),
        ([{"name": "a", "required_markers": "X"}], "must be a list"),
        ([{"name": "a", "required_markers": [""]}], "non-empty"),
        ([{"name": "a", "required_markers": ["X", "X"]}], "duplicate entry"),
        ([{"name": "a", "scope": {}, "required_markers": ["X"]}], "exactly one"),
        ([{"name": "a", "scope": {"all_agents": False}, "required_markers": ["X"]}], "must be true"),
        ([{"name": "a", "scope": {"roles": [], "agent_keys": ["k"]}, "required_markers": ["X"]}], "exactly one"),
        ([{"name": "a", "scope": {"roles": ["r"], "agent_keys": ["k"]}, "required_markers": ["X"]}], "exactly one"),
        ([{"name": "a", "scope": {"roles": []}, "required_markers": ["X"]}], "must not be empty"),
        ([{"name": "a", "scope": {"agent_keys": "k"}, "required_markers": ["X"]}], "must be a list"),
        ([{"name": "a", "scope": {"other": True}, "required_markers": ["X"]}], "unsupported"),
    ]
    for raw, fragment in invalid:
        message = expect_value_error(lambda raw=raw: VI.normalize_assertions(raw))
        assert fragment in message, (raw, message)


def test_absent_assertions_skip_without_api_calls():
    with tempfile.TemporaryDirectory() as td:
        api = FakeAPI()
        receipt = write_receipt(td)
        for value in ([], None):
            result = run(api, value, receipt_path=receipt)
            assert result == {"status": "skip", "assertions": 0, "agents": 0, "checks": 0, "failures": []}
        assert api.calls == []
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "--assertions-b64", "W10="],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert "instruction_verification=skip assertions=0" in proc.stdout


def test_every_agent_marker_requires_all_agents():
    with tempfile.TemporaryDirectory() as td:
        receipt = write_receipt(td)
        assertion = {
            "name": "every-agent-marker",
            "scope": {"all_agents": True},
            "required_markers": ["MARKER-EVERY"],
        }
        assert run(FakeAPI(), [assertion], receipt_path=receipt)["status"] == "pass"

        bundles = default_bundles()
        bundles["agent-q"]["AGENTS.md"] = "# Quill\n\nMARKER-REVIEW\n"
        result = run(FakeAPI(bundles=bundles), [assertion], receipt_path=receipt)
        assert result["status"] == "fail"
        assert len(result["failures"]) == 1
        failure = result["failures"][0]
        assert "every-agent-marker" in failure
        assert "quill-review" in failure
        assert "MARKER-EVERY" in failure
        assert "Quill Review" in failure

        unscoped = {"name": "unscoped-every-agent", "required_markers": ["MARKER-EVERY"]}
        result = run(FakeAPI(bundles=bundles), [unscoped], receipt_path=receipt)
        assert result["status"] == "fail"
        assert "quill-review" in result["failures"][0]


def test_required_and_forbidden_markers_fail_with_actionable_context():
    with tempfile.TemporaryDirectory() as td:
        receipt = write_receipt(td)
        assertions = [
            {
                "name": "required-marker-check",
                "scope": {"agent_keys": ["zephyr-ops"]},
                "required_markers": ["MARKER-NOT-PRESENT"],
            },
            {
                "name": "forbidden-marker-check",
                "scope": {"agent_keys": ["quill-review"]},
                "forbidden_markers": ["FORBIDDEN-QUILL"],
            },
        ]
        result = run(FakeAPI(), assertions, receipt_path=receipt)
        assert result["status"] == "fail"
        assert result["checks"] == 2
        assert any(
            "required-marker-check" in item and "zephyr-ops" in item and "MARKER-NOT-PRESENT" in item
            and "missing required marker" in item
            for item in result["failures"]
        )
        assert any(
            "forbidden-marker-check" in item and "quill-review" in item and "FORBIDDEN-QUILL" in item
            and "contains forbidden marker" in item
            for item in result["failures"]
        )


def test_roles_agent_keys_and_shared_bundle_files_per_scope():
    with tempfile.TemporaryDirectory() as td:
        receipt = write_receipt(td)
        by_paperclip_role = {
            "name": "inspector-review-marker",
            "scope": {"roles": ["inspector"]},
            "required_markers": ["MARKER-REVIEW"],
        }
        bundles = default_bundles()
        bundles["agent-e"]["AGENTS.md"] = "# Ember\n\nMARKER-EVERY\n"
        result = run(FakeAPI(bundles=bundles), [by_paperclip_role], receipt_path=receipt)
        assert result["status"] == "fail"
        assert any("ember-audit" in item and "MARKER-REVIEW" in item for item in result["failures"])
        assert not any("zephyr-ops" in item for item in result["failures"])

        by_inventory_role = {
            "name": "inventory-lead-shared-rules",
            "scope": {"roles": ["inventory-lead"]},
            "required_markers": ["SHARED-RULE-MARKER"],
        }
        assert run(FakeAPI(), [by_inventory_role], receipt_path=receipt)["status"] == "pass"

        bundles["agent-e"].pop("shared/RULES.md")
        result = run(FakeAPI(bundles=bundles), [by_inventory_role], receipt_path=receipt)
        assert result["status"] == "fail"
        assert any("ember-audit" in item and "SHARED-RULE-MARKER" in item for item in result["failures"])

        by_key = {
            "name": "explicit-key-only",
            "scope": {"agent_keys": ["quill-review"]},
            "required_markers": ["MARKER-REVIEW"],
            "forbidden_markers": ["ZEPHYR-ONLY"],
        }
        assert run(FakeAPI(), [by_key], receipt_path=receipt)["status"] == "pass"

        unknown_role = {
            "name": "unknown-role",
            "scope": {"roles": ["no-such-role"]},
            "required_markers": ["MARKER-EVERY"],
        }
        result = run(FakeAPI(), [unknown_role], receipt_path=receipt)
        assert result["status"] == "fail"
        assert "unknown role" in result["failures"][0]

        unknown_key = {
            "name": "unknown-key",
            "scope": {"agent_keys": ["no-such-agent"]},
            "required_markers": ["MARKER-EVERY"],
        }
        result = run(FakeAPI(), [unknown_key], receipt_path=receipt)
        assert result["status"] == "fail"
        assert "unknown agent key" in result["failures"][0]


def test_changing_markers_is_inventory_only_and_bundle_failures_are_actionable():
    with tempfile.TemporaryDirectory() as td:
        receipt = write_receipt(td)
        api = FakeAPI()
        first = run(
            api,
            [{"name": "marker-a", "scope": {"all_agents": True}, "required_markers": ["MARKER-EVERY"]}],
            receipt_path=receipt,
        )
        second = run(
            api,
            [{"name": "marker-b", "scope": {"all_agents": True}, "required_markers": ["MARKER-ABSENT"]}],
            receipt_path=receipt,
        )
        assert first["status"] == "pass"
        assert second["status"] == "fail"
        assert "marker-b" in second["failures"][0] and "MARKER-ABSENT" in second["failures"][0]

        bundles = default_bundles()
        bundles["agent-z"] = {"notes/ONLY.md": "MARKER-EVERY\n"}
        result = run(
            FakeAPI(bundles=bundles),
            [{"name": "bundle-entry", "scope": {"agent_keys": ["zephyr-ops"]}, "required_markers": ["MARKER-EVERY"]}],
            receipt_path=receipt,
        )
        assert result["status"] == "fail"
        assert any("missing entry file" in item and "zephyr-ops" in item for item in result["failures"])

        bundles = default_bundles()
        bundles["agent-z"] = {}
        result = run(
            FakeAPI(bundles=bundles),
            [{"name": "bundle-empty", "scope": {"agent_keys": ["zephyr-ops"]}, "required_markers": ["MARKER-EVERY"]}],
            receipt_path=receipt,
        )
        assert result["status"] == "fail"
        assert any("no managed instruction bundle files" in item and "zephyr-ops" in item for item in result["failures"])


def test_company_resolution_receipt_validation_and_malformed_inputs():
    with tempfile.TemporaryDirectory() as td:
        receipt = write_receipt(td)
        assertion = [{"name": "check", "scope": {"all_agents": True}, "required_markers": ["MARKER-EVERY"]}]

        message = expect_value_error(
            lambda: run(FakeAPI(), assertion, receipt_path=receipt, company_name="Wrong Name")
        )
        assert "does not match" in message

        message = expect_value_error(
            lambda: run(FakeAPI(), assertion, receipt_path=str(Path(td) / "missing.json"), company_name="")
        )
        assert "requires company_export_company_name" in message

        bad_receipt = Path(td) / "bad.json"
        bad_receipt.write_text("{not json", encoding="utf-8")
        message = expect_value_error(lambda: run(FakeAPI(), assertion, receipt_path=str(bad_receipt)))
        assert "unreadable" in message

        bad_schema = Path(td) / "schema.json"
        bad_schema.write_text(json.dumps({"schema": "wrong", "company_id": "company-1"}), encoding="utf-8")
        message = expect_value_error(lambda: run(FakeAPI(), assertion, receipt_path=str(bad_schema)))
        assert "unsupported schema" in message

        missing_receipt_agent = copy.deepcopy(RECEIPT)
        missing_receipt_agent["agent_map"]["ghost-key"] = {"agent_id": "missing-agent"}
        missing_receipt = write_receipt(td, missing_receipt_agent)
        message = expect_value_error(lambda: run(FakeAPI(), assertion, receipt_path=missing_receipt))
        assert "ghost-key" in message and "missing agent" in message

        # No receipt: stable Paperclip urlKey resolves explicit keys; company name resolves the target.
        api = FakeAPI()
        result = run(
            api,
            [{"name": "by-urlkey", "scope": {"agent_keys": ["zephyr-ops"]}, "required_markers": ["SHARED-RULE-MARKER"]}],
            receipt_path=str(Path(td) / "absent.json"),
            company_name="Chosen Cooperative",
        )
        assert result["status"] == "pass"


def test_wiring_defaults_docs_and_no_hardcoded_rules():
    defaults = yaml.safe_load((ROOT / "roles/company_export/defaults/main.yml").read_text(encoding="utf-8"))
    assert defaults["agent_instruction_assertions"] == []
    inventory = yaml.safe_load((ROOT / "inventory.example.yml").read_text(encoding="utf-8"))
    assert inventory["all"]["vars"]["agent_instruction_assertions"] == []
    tasks = (ROOT / "roles/company_export/tasks/main.yml").read_text(encoding="utf-8")
    assert "verify_instruction_bundles.py" in tasks
    assert "agent_instruction_assertions" in tasks
    assert "--receipt-file {{ company_export_receipt_path }}" in tasks
    verify = (ROOT / "playbooks/verify.yml").read_text(encoding="utf-8")
    assert "verify_instruction_bundles.py" in verify
    assert "agent_instruction_assertions" in verify
    assert "instruction_verification=pass" in verify
    assert "instruction_verification=skip" in verify
    config_docs = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
    assert "agent_instruction_assertions" in config_docs
    assert "Instruction-bundle verification" in config_docs
    verification_docs = (ROOT / "docs/verification.md").read_text(encoding="utf-8")
    assert "instruction_bundle_verification_test.py" in verification_docs

    source = SCRIPT.read_text(encoding="utf-8")
    for forbidden in (
        "MARKER-EVERY", "MARKER-REVIEW", "SHARED-RULE-MARKER", "FORBIDDEN-QUILL",
        "Zephyr Ops", "Quill Review", "Ember Audit", "zephyr-ops",
        "quill-review", "ember-audit",
    ):
        assert forbidden not in source, forbidden


def main():
    test_assertion_schema_and_scope_validation()
    test_absent_assertions_skip_without_api_calls()
    test_every_agent_marker_requires_all_agents()
    test_required_and_forbidden_markers_fail_with_actionable_context()
    test_roles_agent_keys_and_shared_bundle_files_per_scope()
    test_changing_markers_is_inventory_only_and_bundle_failures_are_actionable()
    test_company_resolution_receipt_validation_and_malformed_inputs()
    test_wiring_defaults_docs_and_no_hardcoded_rules()
    print("instruction_bundle_verification_tests=pass")


if __name__ == "__main__":
    main()
