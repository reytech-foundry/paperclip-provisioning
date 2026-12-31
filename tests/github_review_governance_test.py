#!/usr/bin/env python3
"""Host-free contract tests for inventory-driven GitHub review governance."""
import copy
import importlib.util
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FIXTURES = ROOT / "tests/fixtures/github_review_governance"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


GOV = load_module("github_review_governance_module", "roles/podman_environment/files/github_review_governance.py")


def invented_section():
    return {
        "mcp_targets": [
            {"name": "quill-review-mcp", "url": "https://mcp-review.invented.example/rpc", "kind": "review", "header": "X-Quill-Auth"},
            {"name": "quill-write-mcp", "url": "https://mcp-write.invented.example/rpc", "kind": "write"},
        ],
        "service_targets": [
            {
                "name": "quill-review-svc",
                "mcp_target": "quill-review-mcp",
                "kind": "review",
                "serviceAudience": "svc-quill-review",
                "scope": "target:quill-review",
                "permissions": ["quill.inspect", "quill.approve"],
            },
            {
                "name": "quill-write-svc",
                "mcp_target": "quill-write-mcp",
                "kind": "write",
                "serviceAudience": "svc-quill-write",
                "scope": "target:quill-write",
                "permissions": ["quill.read", "quill.publish"],
            },
        ],
        "roles": [
            {
                "name": "quill_reviewer_role",
                "kind": "review",
                "description": "Invented review-only role",
                "tools": [
                    {"target": "quill-review-svc", "tool": "ledger_inspect", "permission": "quill.inspect", "capabilities": ["read"]},
                    {"target": "quill-review-svc", "tool": "ledger_sign_off", "permission": "quill.approve", "capabilities": ["approve"]},
                ],
            },
            {
                "name": "quill_writer_role",
                "kind": "write",
                "description": "Invented write-only role",
                "tools": [
                    {"target": "quill-write-svc", "tool": "ledger_read", "permission": "quill.read", "capabilities": ["read"]},
                    {"target": "quill-write-svc", "tool": "ledger_publish", "permission": "quill.publish", "capabilities": ["write", "commit", "push"]},
                ],
            },
        ],
        "identities": [
            {
                "name": "quill-reviewer",
                "kind": "review",
                "service_target": "quill-review-svc",
                "roles": ["quill_reviewer_role"],
                "github_login": "invented-quill-reviewer",
            },
            {
                "name": "quill-writer",
                "kind": "write",
                "service_target": "quill-write-svc",
                "roles": ["quill_writer_role"],
                "github_login": "invented-quill-writer",
            },
        ],
        "repositories": [
            {
                "name": "invented-org/invented-ledger",
                "branch": "trunk",
                "review_identity": "quill-reviewer",
                "required_approving_reviews": 1,
                "dismiss_stale_reviews": True,
                "require_pull_request": True,
                "block_direct_pushes": True,
            }
        ],
    }


def expect_fail(section, fragment):
    try:
        GOV.normalize_inventory(section)
    except ValueError as exc:
        assert fragment in str(exc), (fragment, str(exc))
        return
    raise AssertionError("invalid governance inventory unexpectedly accepted: " + fragment)


def test_inventory_normalization_is_driven_by_declared_names():
    model = GOV.normalize_inventory(invented_section())
    assert model["enabled"] is True
    assert [t["name"] for t in model["mcp_targets"]] == ["quill-review-mcp", "quill-write-mcp"]
    review = next(i for i in model["identities"] if i["kind"] == "review")
    writer = next(i for i in model["identities"] if i["kind"] == "write")
    assert review["name"] == "quill-reviewer"
    assert review["token_env"] == "GITHUB_QUILL_REVIEWER_TOKEN"
    assert review["token_vault"] == "github_quill_reviewer_token"
    assert writer["token_env"] == "GITHUB_QUILL_WRITER_TOKEN"
    assert writer["token_vault"] == "github_quill_writer_token"
    assert review["mcp_target"] == "quill-review-mcp"
    assert writer["mcp_target"] == "quill-write-mcp"
    assert sorted(rule["tool"] for rule in review["tool_rules"]) == ["ledger_inspect", "ledger_sign_off"]
    assert sorted(rule["tool"] for rule in writer["tool_rules"]) == ["ledger_publish", "ledger_read"]
    assert GOV.separation_errors(model) == []

    # Renaming every invented entity and tool follows inventory only.
    renamed = invented_section()
    text = json.dumps(renamed)
    for old, new in (
        ("invented-quill-reviewer", "zephyr-auditor-login"),
        ("invented-quill-writer", "zephyr-publisher-login"),
        ("quill-reviewer", "zephyr-auditor"),
        ("quill-writer", "zephyr-publisher"),
        ("quill-review", "zephyr-audit"),
        ("quill-write", "zephyr-publish"),
        ("quill_reviewer_role", "zephyr_audit_role"),
        ("quill_writer_role", "zephyr_publish_role"),
        ("ledger_inspect", "zephyr_peek"),
        ("ledger_sign_off", "zephyr_attest"),
        ("ledger_read", "zephyr_list"),
        ("ledger_publish", "zephyr_apply"),
        ("invented-org/invented-ledger", "invented-org/zephyr-store"),
    ):
        text = text.replace(old, new)
    renamed = json.loads(text)
    renamed_model = GOV.normalize_inventory(renamed)
    assert GOV.separation_errors(renamed_model) == []
    assert {i["name"] for i in renamed_model["identities"]} == {"zephyr-auditor", "zephyr-publisher"}
    assert renamed_model["identities"][0]["token_env"] == "GITHUB_ZEPHYR_AUDITOR_TOKEN"


def test_review_and_write_tool_separation_follows_inventory_only():
    base = invented_section()
    # A review role granted a write/commit/push tool fails.
    for capability in ("write", "commit", "push"):
        section = copy.deepcopy(base)
        grant = section["roles"][1]["tools"][1]
        grant["target"] = "quill-review-svc"
        grant["tool"] = "invented_apply_change"
        grant["permission"] = "quill.approve"
        grant["capabilities"] = ["read", capability]
        section["roles"][0]["tools"].append(grant)
        expect_fail(section, "review")

    # A write role granted an approval tool fails.
    section = copy.deepcopy(base)
    section["roles"][1]["tools"].append({
        "target": "quill-write-svc", "tool": "invented_mark_approved",
        "permission": "quill.read", "capabilities": ["approve"],
    })
    expect_fail(section, "approval")

    # A review role without any approval capability fails.
    section = copy.deepcopy(base)
    section["roles"][0]["tools"] = [section["roles"][0]["tools"][0]]
    expect_fail(section, "no approval capability")

    # An identity cannot bind a role of the opposite class or share a token env.
    section = copy.deepcopy(base)
    section["identities"][0]["roles"] = ["quill_writer_role"]
    expect_fail(section, "cannot hold role")
    section = copy.deepcopy(base)
    section["identities"][1]["token_env"] = "GITHUB_QUILL_REVIEWER_TOKEN"
    expect_fail(section, "duplicate")

    # Unknown capability and wrong-kind target fail closed.
    section = copy.deepcopy(base)
    section["roles"][0]["tools"][0]["capabilities"] = ["read", "dispatch"]
    expect_fail(section, "unknown capability")
    section = copy.deepcopy(base)
    section["service_targets"][0]["mcp_target"] = "quill-write-mcp"
    expect_fail(section, "does not match MCP target")


def test_target_config_renders_two_identities_with_separate_vault_tokens():
    model = GOV.normalize_inventory(invented_section())
    vault = {
        "github_quill_reviewer_token": "fixture-review-token-not-a-secret",
        "github_quill_writer_token": "fixture-write-token-not-a-secret",
    }
    rendered = GOV.render_target_config(model, vault)
    assert [i["name"] for i in rendered["identities"]] == ["quill-reviewer", "quill-writer"]
    assert rendered["identities"][0]["token_vault"] != rendered["identities"][1]["token_vault"]
    assert rendered["env_secrets"] == {
        "GITHUB_QUILL_REVIEWER_TOKEN": "fixture-review-token-not-a-secret",
        "GITHUB_QUILL_WRITER_TOKEN": "fixture-write-token-not-a-secret",
    }
    assert [t["token_env"] for t in rendered["mcp_targets"]] == [
        "GITHUB_QUILL_REVIEWER_TOKEN",
        "GITHUB_QUILL_WRITER_TOKEN",
    ]
    assert rendered["mcp_targets"][0]["identity"] == "quill-reviewer"
    assert rendered["mcp_targets"][0]["header"] == "X-Quill-Auth"
    assert rendered["mcp_targets"][1]["kind"] == "write"

    # Missing and shared credentials fail closed.
    try:
        GOV.render_target_config(model, {"github_quill_reviewer_token": "only-one"})
    except ValueError as exc:
        assert "github_quill_writer_token" in str(exc)
    else:
        raise AssertionError("missing vault token unexpectedly rendered")
    try:
        GOV.render_target_config(model, {
            "github_quill_reviewer_token": "same",
            "github_quill_writer_token": "same",
        })
    except ValueError as exc:
        assert "shares a token value" in str(exc)
    else:
        raise AssertionError("shared token value unexpectedly rendered")


def test_reviewer_token_permissions_verified_read_only_and_fail_closed():
    assert GOV.verify_token_permissions("review", {
        "status": 200,
        "permissions": {"pull": True, "push": False, "admin": False, "maintain": False, "triage": True},
    }) == ("pass", [])
    status, errors = GOV.verify_token_permissions("review", {
        "status": 200,
        "permissions": {"pull": True, "push": True, "admin": False},
    })
    assert status == "fail" and any("push" in error for error in errors)
    status, errors = GOV.verify_token_permissions("review", {
        "status": 200,
        "permissions": {"pull": False, "push": False, "admin": False},
    })
    assert status == "fail" and any("read (pull)" in error for error in errors)
    # Classic scopes cannot prove read/review-only repository access and must not pass.
    for scopes in ("read:org, user", "", "repo, read:org", "write:packages"):
        status, _ = GOV.verify_token_permissions("review", {"status": 200, "scopes": scopes})
        assert status == "fail", scopes
    status, errors = GOV.verify_token_permissions("review", {
        "status": 200, "scopes": "repo, read:org",
    })
    assert any("write scopes" in error for error in errors)
    # Fine-grained capabilities require positive read contents and review submission,
    # and reject absent or elevated capabilities.
    assert GOV.verify_token_permissions("review", {
        "status": 200,
        "capabilities": {"contents": "read", "pull_requests": "write", "administration": "none", "pull_requests_merge": "none"},
    }) == ("pass", [])
    for capabilities in (
        {"contents": "none", "pull_requests": "write", "administration": "none"},
        {"contents": "read", "administration": "none"},
        {"contents": "read", "pull_requests": "read", "administration": "none"},
        {"contents": "write", "pull_requests": "write", "administration": "none"},
        {"contents": "read", "pull_requests": "write", "administration": "read"},
        {"contents": "read", "pull_requests": "write", "administration": "none", "pull_requests_merge": "write"},
    ):
        status, _ = GOV.verify_token_permissions("review", {
            "status": 200, "capabilities": capabilities,
        })
        assert status == "fail", capabilities
    assert GOV.verify_token_permissions("review", {"status": 200})[0] == "unavailable"
    assert GOV.verify_token_permissions("review", {"status": 401})[0] == "fail"

    # Write identities require positive write capability and still reject merge/approval.
    assert GOV.verify_token_permissions("write", {
        "status": 200,
        "capabilities": {"contents": "write", "administration": "none"},
    }) == ("pass", [])
    status, errors = GOV.verify_token_permissions("write", {
        "status": 200,
        "capabilities": {"contents": "write", "pull_requests_merge": "write", "administration": "none"},
    })
    assert status == "fail" and any("merge/approval" in error for error in errors)
    for capabilities in (
        {"contents": "read", "administration": "none"},
        {"contents": "admin", "administration": "none"},
        {"contents": "write", "administration": "write"},
    ):
        status, _ = GOV.verify_token_permissions("write", {
            "status": 200, "capabilities": capabilities,
        })
        assert status == "fail", capabilities
    assert GOV.verify_token_permissions("write", {
        "status": 200, "scopes": "repo, read:org",
    }) == ("pass", [])
    for scopes in ("read:org, user", "", "repo, admin:org", "delete_repo"):
        status, _ = GOV.verify_token_permissions("write", {"status": 200, "scopes": scopes})
        assert status == "fail", scopes
    assert GOV.verify_token_permissions("write", {
        "status": 200,
        "permissions": {"pull": True, "push": True, "admin": False, "maintain": False},
    }) == ("pass", [])
    status, errors = GOV.verify_token_permissions("write", {
        "status": 200,
        "permissions": {"pull": True, "push": False, "admin": False},
    })
    assert status == "fail" and any("push (write)" in error for error in errors)


def test_policy_check_passes_compliant_and_fails_missing_or_violated_requirement():
    model = GOV.normalize_inventory(invented_section())
    requirement = model["repositories"][0]
    compliant = json.loads((FIXTURES / "ruleset-compliant.json").read_text(encoding="utf-8"))
    assert GOV.evaluate_policy(requirement, compliant) == []

    branch = json.loads((FIXTURES / "branch-protection-compliant.json").read_text(encoding="utf-8"))
    assert GOV.evaluate_policy(requirement, branch) == []

    missing = json.loads((FIXTURES / "ruleset-missing-review.json").read_text(encoding="utf-8"))
    errors = GOV.evaluate_policy(requirement, missing)
    assert any("required_approving_review_count" in error for error in errors)
    assert any("dismiss_stale_reviews_on_push" in error for error in errors)
    assert any("not a required reviewer" in error for error in errors)

    bypass = json.loads((FIXTURES / "ruleset-bypass.json").read_text(encoding="utf-8"))
    errors = GOV.evaluate_policy(requirement, bypass)
    assert any("bypass actors" in error for error in errors)

    # Direct push allowed via bypass, stale approvals allowed, review identity wrong.
    violated = copy.deepcopy(compliant)
    violated["bypass_actors"] = [{"actor_type": "OrganizationAdmin", "bypass_mode": "always"}]
    assert GOV.evaluate_policy(requirement, violated)
    violated = copy.deepcopy(compliant)
    violated["rules"][0]["parameters"]["dismiss_stale_reviews_on_push"] = False
    assert GOV.evaluate_policy(requirement, violated)
    violated = copy.deepcopy(compliant)
    violated["rules"][0]["parameters"]["required_reviewers"] = [
        {"reviewer": {"login": "invented-quill-writer"}}
    ]
    assert GOV.evaluate_policy(requirement, violated)
    violated = copy.deepcopy(compliant)
    violated["enforcement"] = "evaluate"
    assert GOV.evaluate_policy(requirement, violated)
    violated = copy.deepcopy(compliant)
    violated["rules"][0]["parameters"]["required_approving_review_count"] = 0
    assert GOV.evaluate_policy(requirement, violated)
    violated = copy.deepcopy(compliant)
    violated.pop("rules")
    assert GOV.evaluate_policy(requirement, violated)
    assert GOV.evaluate_policy(requirement, {}) == [
        "unrecognized policy document shape; expected branch protection or repository ruleset"
    ]

    # Ruleset must target a branch and cover the declared branch.
    violated = copy.deepcopy(compliant)
    violated["target"] = "tag"
    assert any("target" in error for error in GOV.evaluate_policy(requirement, violated))
    violated = copy.deepcopy(compliant)
    violated["conditions"] = {"ref_name": {"include": ["refs/heads/other"], "exclude": []}}
    assert any("does not include required branch" in error for error in GOV.evaluate_policy(requirement, violated))
    violated = copy.deepcopy(compliant)
    violated["conditions"] = {"ref_name": {"include": ["refs/heads/trunk"], "exclude": ["refs/heads/trunk"]}}
    assert any("excludes required branch" in error for error in GOV.evaluate_policy(requirement, violated))
    violated = copy.deepcopy(compliant)
    violated.pop("conditions")
    assert any("conditions" in error for error in GOV.evaluate_policy(requirement, violated))
    violated = copy.deepcopy(compliant)
    violated["conditions"] = {"ref_name": {"include": ["refs/heads/*"], "exclude": []}}
    assert GOV.evaluate_policy(requirement, violated) == []

    # Branch protection must enforce requirements for admins and require the reviewer.
    violated = copy.deepcopy(branch)
    violated["enforce_admins"]["enabled"] = False
    assert any("administrators" in error for error in GOV.evaluate_policy(requirement, violated))
    violated = copy.deepcopy(branch)
    violated["required_pull_request_reviews"]["dismiss_stale_reviews"] = False
    assert GOV.evaluate_policy(requirement, violated)
    violated = copy.deepcopy(branch)
    violated["required_pull_request_reviews"]["required_reviewers"] = []
    assert GOV.evaluate_policy(requirement, violated)


def test_verify_aggregates_policy_and_token_live_requirement():
    model = GOV.normalize_inventory(invented_section())
    compliant = json.loads((FIXTURES / "ruleset-compliant.json").read_text(encoding="utf-8"))
    observations = {
        "quill-reviewer": {"status": 200, "permissions": {"pull": True, "push": False, "admin": False, "maintain": False}},
        "quill-writer": {"status": 200, "capabilities": {"contents": "write", "administration": "none"}},
    }
    report = GOV.verify_all(
        model,
        policy_documents={"invented-org/invented-ledger": compliant},
        token_observations=observations,
        require_live=True,
    )
    assert report["ok"] is True
    assert report["tokens"]["quill-reviewer"]["status"] == "pass"
    missing_live = GOV.verify_all(
        model,
        policy_documents={"invented-org/invented-ledger": compliant},
        require_live=True,
    )
    assert missing_live["ok"] is False
    optional_live = GOV.verify_all(
        model,
        policy_documents={"invented-org/invented-ledger": compliant},
        require_live=False,
    )
    assert optional_live["ok"] is True
    assert optional_live["tokens"]["quill-reviewer"]["status"] == "unavailable"
    unavailable_observations = {
        "quill-reviewer": {"status": 200},
        "quill-writer": {"status": 200},
    }
    unavailable_optional = GOV.verify_all(
        model,
        policy_documents={"invented-org/invented-ledger": compliant},
        token_observations=unavailable_observations,
        require_live=False,
    )
    assert unavailable_optional["ok"] is True
    assert unavailable_optional["tokens"]["quill-reviewer"]["status"] == "unavailable"
    assert unavailable_optional["tokens"]["quill-writer"]["status"] == "unavailable"
    unavailable_live = GOV.verify_all(
        model,
        policy_documents={"invented-org/invented-ledger": compliant},
        token_observations=unavailable_observations,
        require_live=True,
    )
    assert unavailable_live["ok"] is False
    assert unavailable_live["tokens"]["quill-reviewer"]["status"] == "fail"
    assert unavailable_live["tokens"]["quill-writer"]["status"] == "fail"


def test_cli_reads_ansible_inventory_and_runs_policy_and_token_verification():
    script = ROOT / "roles/podman_environment/files/github_review_governance.py"
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        inventory = tmp / "inventory.yml"
        inventory.write_text(yaml.safe_dump({
            "all": {"hosts": {}, "vars": {"github_review_governance": invented_section()}},
        }), encoding="utf-8")
        policy_dir = tmp / "captures"
        policy_dir.mkdir()
        compliant = (FIXTURES / "ruleset-compliant.json").read_text(encoding="utf-8")
        (policy_dir / "invented-org__invented-ledger.json").write_text(compliant, encoding="utf-8")
        observations = tmp / "observations.json"
        observations.write_text(json.dumps({
            "quill-reviewer": {
                "status": 200,
                "permissions": {"pull": True, "push": False, "admin": False, "maintain": False},
            },
            "quill-writer": {
                "status": 200,
                "capabilities": {"contents": "write", "administration": "none"},
            },
        }), encoding="utf-8")

        def run(*args):
            return subprocess.run(
                [sys.executable, str(script), *args],
                capture_output=True, text=True, check=False,
            )

        normalized = run("normalize", "--inventory", str(inventory))
        assert normalized.returncode == 0, normalized.stderr
        assert "github_review_governance_normalize=ok " in normalized.stdout
        policy_ok = run(
            "policy-check", "--inventory", str(inventory),
            "--requirement", "invented-org/invented-ledger",
            "--policy", str(FIXTURES / "ruleset-compliant.json"),
        )
        assert policy_ok.returncode == 0, policy_ok.stderr
        policy_bad = run(
            "policy-check", "--inventory", str(inventory),
            "--requirement", "invented-org/invented-ledger",
            "--policy", str(FIXTURES / "ruleset-missing-review.json"),
        )
        assert policy_bad.returncode != 0
        verified = run(
            "verify", "--inventory", str(inventory),
            "--policy-dir", str(policy_dir),
            "--token-observations", str(observations),
            "--require-live",
        )
        assert verified.returncode == 0, verified.stdout + verified.stderr
        assert "verify=pass " in verified.stdout
        unavailable_observations = tmp / "observations-unavailable.json"
        unavailable_observations.write_text(json.dumps({
            "quill-reviewer": {"status": 200},
            "quill-writer": {"status": 200},
        }), encoding="utf-8")
        unavailable_live = run(
            "verify", "--inventory", str(inventory),
            "--policy-dir", str(policy_dir),
            "--token-observations", str(unavailable_observations),
            "--require-live",
        )
        assert unavailable_live.returncode != 0
        assert "verify=fail " in unavailable_live.stdout
        assert unavailable_live.stdout.count('"status": "fail"') == 2
        # A missing inventory section fails closed instead of treating the whole file as the section.
        missing = tmp / "missing.yml"
        missing.write_text("all:\n  vars:\n    paperclip_domain: example.test\n", encoding="utf-8")
        absent = run("normalize", "--inventory", str(missing))
        assert absent.returncode != 0
        assert "no 'github_review_governance' section" in absent.stderr


def test_provisioning_templates_and_playbooks_wire_governance_targets():
    disabled = load_module("governance_disabled_features", "tests/disabled_features_test.py")
    model = GOV.normalize_inventory(invented_section())
    vault = {
        "github_quill_reviewer_token": "fixture-review-token-not-a-secret",
        "github_quill_writer_token": "fixture-write-token-not-a-secret",
    }
    rendered = GOV.render_target_config(model, vault)
    text, _ = disabled.render(
        "agentgateway",
        "config.yaml.j2",
        {
            "agentgateway_github_review_governance_model": model,
            "agentgateway_github_review_governance_env_secrets": rendered["env_secrets"],
        },
    )
    cfg = yaml.safe_load(text)
    targets = cfg["mcp"]["targets"]
    assert [t["name"] for t in targets] == ["quill-review-mcp", "quill-write-mcp"]
    assert targets[0]["policies"]["backendAuth"]["key"]["value"] == "$GITHUB_QUILL_REVIEWER_TOKEN"
    assert targets[0]["policies"]["backendAuth"]["key"]["location"]["header"]["name"] == "X-Quill-Auth"
    assert targets[1]["policies"]["backendAuth"]["key"]["value"] == "$GITHUB_QUILL_WRITER_TOKEN"
    env_text, _ = disabled.render(
        "agentgateway",
        "agentgateway.env.j2",
        {
            "agentgateway_github_review_governance_model": model,
            "agentgateway_github_review_governance_env_secrets": rendered["env_secrets"],
        },
    )
    assert "GITHUB_QUILL_REVIEWER_TOKEN=fixture-review-token-not-a-secret" in env_text
    assert "GITHUB_QUILL_WRITER_TOKEN=fixture-write-token-not-a-secret" in env_text
    install = (ROOT / "playbooks/install.yml").read_text(encoding="utf-8")
    verify = (ROOT / "playbooks/verify.yml").read_text(encoding="utf-8")
    assert "github_review_governance.py" in install and "github_review_governance.py" in verify
    assert "github_review_governance_normalize=ok " in install
    assert "lookup('vars', identity.token_vault, default='')" in install
    assert "lookup('vars', identity.token_vault, default='')" in verify
    assert "agentgateway_github_review_governance_env_secrets" in verify
    tasks = yaml.safe_load((ROOT / "roles/agentgateway/tasks/main.yml").read_text(encoding="utf-8"))
    assert any(
        isinstance(task, dict) and "GitHub review governance" in str(task.get("name"))
        for task in tasks
    )


def main():
    tests = [
        test_inventory_normalization_is_driven_by_declared_names,
        test_review_and_write_tool_separation_follows_inventory_only,
        test_target_config_renders_two_identities_with_separate_vault_tokens,
        test_reviewer_token_permissions_verified_read_only_and_fail_closed,
        test_policy_check_passes_compliant_and_fails_missing_or_violated_requirement,
        test_verify_aggregates_policy_and_token_live_requirement,
        test_cli_reads_ansible_inventory_and_runs_policy_and_token_verification,
        test_provisioning_templates_and_playbooks_wire_governance_targets,
    ]
    for test in tests:
        test()
    print("github_review_governance_tests=pass")


if __name__ == "__main__":
    main()
