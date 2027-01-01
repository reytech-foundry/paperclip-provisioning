#!/usr/bin/env python3
"""Host-free structure-only company export/import tests (REYA-583)."""
import contextlib
import copy
import hashlib
import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


CE = load_module("company_export_bootstrap", "roles/company_export/files/company_export_bootstrap.py")
EXPORT = load_module("company_export_export", "scripts/export_company_package.py")


def fake_secret(kind="github"):
    if kind == "github":
        return "ghp_" + "A" * 36
    if kind == "openai":
        return "sk-" + "B" * 24
    return "-----BEGIN RSA " + "PRIVATE KEY-----\nMIIB\n-----END RSA " + "PRIVATE KEY-----\n"


def build_package_files(agents=None, skills=None, company_name="Northwind Placeholder"):
    agents = agents or [
        {"slug": "zephyr-ops", "name": "Zephyr Ops"},
        {"slug": "quill-review", "name": "Quill Review"},
    ]
    skills = skills or {"sample-skill": "Sample Skill"}
    ext_agents = {}
    sidebar_agents = []
    files = {}
    for agent in agents:
        slug = agent["slug"]
        name = agent["name"]
        sidebar_agents.append(slug)
        ext_agents[slug] = {
            "role": "engineer",
            "capabilities": "Invented capabilities",
            "adapter": {
                "type": "opencode_local",
                "runner": "legacy",
                "config": {"model": "agentgateway/default", "timeoutSec": 900},
            },
            "permissions": {"canCreateAgents": False},
            "inputs": {
                "env": {
                    "EXAMPLE_TOKEN": {
                        "kind": "secret",
                        "requirement": "optional",
                        "default": "",
                        "description": "Bound from vault by convention",
                        "portability": "portable",
                    }
                }
            },
        }
        files[f"agents/{slug}/AGENTS.md"] = (
            "---\n"
            f"name: {name}\n"
            "title: Invented Agent\n"
            "kind: agent\n"
            "skills:\n"
            "  - sample-skill\n"
            "---\n"
            "Managed instructions for an invented package.\n"
        )
    if any(slug == "ember_ops" for slug in sidebar_agents):
        pass
    for key, name in skills.items():
        files[f"skills/{key}/SKILL.md"] = (
            "---\n"
            f"name: {name}\n"
            f"slug: {key.rsplit('/', 1)[-1]}\n"
            "---\n"
            "Invented skill definition.\n"
        )
    files["COMPANY.md"] = (
        "---\n"
        f"name: {company_name}\n"
        "slug: placeholder-company\n"
        "schema: agentcompanies/v1\n"
        "---\n"
    )
    files[".paperclip.yaml"] = (
        "schema: paperclip/v1\n"
        "schemaVersion: 7\n"
        "company:\n"
        "  requireBoardApprovalForNewAgents: false\n"
        "sidebar:\n"
        "  agents:\n"
        + "".join(f"    - {slug}\n" for slug in sidebar_agents)
        + "agents:\n"
        + "".join(
            f"  {slug}:\n"
            "    role: engineer\n"
            "    adapter:\n"
            "      type: opencode_local\n"
            "      runner: legacy\n"
            "      config:\n"
            "        model: agentgateway/default\n"
            "    inputs:\n"
            "      env:\n"
            "        EXAMPLE_TOKEN:\n"
            "          kind: secret\n"
            "          requirement: optional\n"
            "          default: \"\"\n"
            "          description: Bound from vault by convention\n"
            "          portability: portable\n"
            for slug in sidebar_agents
        )
    )
    return files


def validate(files):
    return CE.validate_package_files(files)


class FakeImportAPI:
    def __init__(self, companies=None, bad_company_name=None, initial_bundle_content=None,
                 conflict_once_on_put=False, reject_puts=False):
        self.companies = list(companies or [{"id": "company-boot", "name": "Bootstrap Placeholder"}])
        self.agents = {}
        self.bundles = {}
        self.calls = []
        self.bad_company_name = bad_company_name
        self.initial_bundle_content = initial_bundle_content
        self.conflict_once_on_put = conflict_once_on_put
        self.reject_puts = reject_puts
        self._company_seq = 0
        self._agent_seq = 0
        self._rev_seq = 0

    def _company(self, company_id):
        return next((c for c in self.companies if str(c["id"]) == str(company_id)), None)

    def _find_agent(self, agent_id):
        for items in self.agents.values():
            for item in items:
                if str(item["id"]) == str(agent_id):
                    return item
        return None

    def __call__(self, method, url, token=None, body=None, expect=(200, 201, 204), secret_values=None):
        self.calls.append({"method": method, "url": url, "body": copy.deepcopy(body)})
        from urllib.parse import parse_qs, urlparse
        parsed = urlparse(url)
        path = parsed.path
        if method == "GET" and path == "/api/companies":
            return 200, {"companies": copy.deepcopy(self.companies)}
        if method == "GET" and path.startswith("/api/companies/") and path.endswith("/agents"):
            cid = path.split("/")[3]
            return 200, {"agents": copy.deepcopy(self.agents.get(cid, []))}
        if method == "POST" and path.startswith("/api/companies/") and path.endswith("/imports/preview"):
            cid = path.split("/")[3]
            assert body["source"]["type"] == "inline"
            assert body["source"]["expectedFileCount"] == len(body["source"]["files"])
            assert body["include"].get("projects") is False and body["include"].get("issues") is False
            assert body["collisionStrategy"] != "replace"
            pkg = validate(body["source"]["files"])
            target = body["target"]
            if target["mode"] == "new_company":
                name = target.get("newCompanyName")
            else:
                assert target["companyId"] == cid
                company = self._company(cid)
                name = company["name"] if company else None
            return 200, {
                "include": body["include"],
                "targetCompanyId": None if target["mode"] == "new_company" else cid,
                "targetCompanyName": name,
                "collisionStrategy": body["collisionStrategy"],
                "selectedAgentSlugs": [a["slug"] for a in pkg["agents"]],
                "plan": {
                    "companyAction": "create" if target["mode"] == "new_company" else "none",
                    "agentPlans": [
                        {"slug": a["slug"], "action": "create", "plannedName": a["name"], "existingAgentId": None, "reason": None}
                        for a in pkg["agents"]
                    ],
                    "projectPlans": [],
                    "issuePlans": [],
                },
                "manifest": {"agents": [{"slug": a["slug"], "name": a["name"]} for a in pkg["agents"]]},
                "files": body["source"]["files"],
                "envInputs": [],
                "warnings": [],
                "errors": [],
            }
        if method == "POST" and path.startswith("/api/companies/") and path.endswith("/imports/apply"):
            cid = path.split("/")[3]
            target = body["target"]
            assert body["collisionStrategy"] != "replace"
            if target["mode"] == "new_company":
                self._company_seq += 1
                name = target.get("newCompanyName")
                if self.bad_company_name is not None:
                    name = self.bad_company_name
                company = {"id": f"company-{self._company_seq}", "name": name}
                self.companies.append(company)
                self.agents[company["id"]] = []
                action = "created"
            else:
                assert target["companyId"] == cid
                company = self._company(cid)
                if company is None:
                    raise AssertionError("missing existing company")
                action = "unchanged"
            pkg = validate(body["source"]["files"])
            result_agents = []
            existing = self.agents.setdefault(company["id"], [])
            for agent in pkg["agents"]:
                match = next((a for a in existing if a.get("name") == agent["name"]), None)
                if match is not None:
                    if body["collisionStrategy"] == "skip":
                        result_agents.append({
                            "slug": agent["slug"],
                            "id": match["id"],
                            "action": "skipped",
                            "name": match["name"],
                            "reason": "skip",
                        })
                        continue
                    match = None
                self._agent_seq += 1
                created = {
                    "id": f"agent-{self._agent_seq}",
                    "name": agent["name"],
                    "adapterType": "opencode_local",
                    "adapterConfig": {"model": "agentgateway/default"},
                    "defaultEnvironmentId": None,
                }
                existing.append(created)
                if self.initial_bundle_content is not None:
                    self.bundles[created["id"]] = {
                        "AGENTS.md": {"content": self.initial_bundle_content, "revision": "rev-default"}
                    }
                else:
                    self.bundles[created["id"]] = {}
                result_agents.append({
                    "slug": agent["slug"],
                    "id": created["id"],
                    "action": "created",
                    "name": created["name"],
                    "reason": None,
                })
            return 200, {
                "company": {"id": company["id"], "name": company["name"], "action": action},
                "agents": result_agents,
                "skills": [],
                "projects": [],
                "routines": [],
                "envInputs": [],
                "warnings": [],
            }
        if method == "PATCH" and path.startswith("/api/agents/"):
            agent_id = path.split("/")[3]
            agent = self._find_agent(agent_id)
            if agent is None:
                raise AssertionError("patch missing agent")
            agent.update(body)
            return 200, {"agent": copy.deepcopy(agent)}
        if path.startswith("/api/agents/") and path.endswith("/instructions-bundle/file"):
            agent_id = path.split("/")[3]
            if self._find_agent(agent_id) is None:
                raise AssertionError("missing agent for instruction bundle")
            files = self.bundles.setdefault(agent_id, {})
            if method == "GET":
                rel = parse_qs(parsed.query).get("path", [""])[0]
                entry = files.get(rel)
                if entry is None:
                    return 404, {"error": "Instructions file not found"}
                return 200, {
                    "path": rel,
                    "content": entry["content"],
                    "contentHash": hashlib.sha256(entry["content"].encode("utf-8")).hexdigest(),
                    "revision": {"id": entry["revision"]},
                }
            if method == "PUT":
                rel = body.get("path", "")
                if self.reject_puts:
                    return 403, {"error": "forbidden instruction write"}
                if self.conflict_once_on_put:
                    self.conflict_once_on_put = False
                    existing = files.get(rel)
                    files[rel] = {
                        "content": existing["content"] if existing else "",
                        "revision": f"rev-conflict-{self._rev_seq}",
                    }
                    self._rev_seq += 1
                existing = files.get(rel)
                if rel == "AGENTS.md":
                    if existing is not None and body.get("baseRevisionId") != existing["revision"]:
                        return 409, {"error": "conflict", "currentRevisionId": existing["revision"]}
                    if existing is None and body.get("baseRevisionId") is not None:
                        return 409, {"error": "conflict", "currentRevisionId": None}
                else:
                    current_hash = (
                        hashlib.sha256(existing["content"].encode("utf-8")).hexdigest()
                        if existing is not None else None
                    )
                    if body.get("baseHash") != current_hash:
                        return 409, {"error": "conflict"}
                self._rev_seq += 1
                files[rel] = {"content": body["content"], "revision": f"rev-{self._rev_seq}"}
                return 200, {
                    "path": rel,
                    "content": body["content"],
                    "contentHash": hashlib.sha256(body["content"].encode("utf-8")).hexdigest(),
                    "revision": {"id": files[rel]["revision"]},
                }
        raise AssertionError((method, url, body))


def run_import_quiet(api, package, **kwargs):
    original = CE.http
    CE.http = api
    try:
        out = io.StringIO()
        board_token = "".join(["test-", "board-token"])
        with contextlib.redirect_stdout(out):
            receipt = CE.run_import(
                base_url="http://127.0.0.1:3100",
                token=board_token,
                package=package["package"],
                resolved_commit=package.get("resolved_commit", "a" * 40),
                include=package.get("include", ["company", "agents", "skills"]),
                company_name=package.get("company_name", "Chosen Cooperative"),
                collision_policy=package.get("collision_policy", "skip"),
                secret_values=package.get("secret_values", {}),
                binding_keys=package.get("binding_keys", []),
                receipt_path=package.get("receipt_path", ""),
                repo_url="https://github.com/example/export-package",
                ref=package.get("ref", "a" * 40),
                subpath="",
                agent_bindings=package.get("agent_bindings", {}),
                bootstrap_company_name="Bootstrap Placeholder",
            )
        return receipt, out.getvalue()
    finally:
        CE.http = original


def test_structure_only_validation_accepts_minimal_package_and_rejects_content_or_secrets():
    files = build_package_files()
    package = validate(files)
    assert [a["slug"] for a in package["agents"]] == ["quill-review", "zephyr-ops"]
    assert [s["slug"] for s in package["skills"]] == ["sample-skill"]

    bad = {
        "projects": ("projects/example/PROJECT.md", "# project\n"),
        "goals": ("goals/example/GOAL.md", "# goal\n"),
        "issues": ("issues/one/ISSUE.md", "# issue\n"),
        "tasks": ("tasks/one/TASK.md", "# task\n"),
        "comments": ("comments/one.md", "# comment\n"),
        "runs": ("runs/one.json", "{}\n"),
        "activity": ("activity/one.json", "{}\n"),
        "budgets": ("budgets/one.json", "{}\n"),
        "memory": ("memory/one.md", "# memory\n"),
        "history": ("history/one.md", "# history\n"),
        "other": ("notes/other.md", "# other\n"),
    }
    for name, (path, content) in bad.items():
        mutated = dict(files)
        mutated[path] = content
        try:
            validate(mutated)
        except ValueError:
            pass
        else:
            raise AssertionError(f"disallowed package content passed: {name}")

    secret_pkg = dict(files)
    secret_pkg["skills/sample-skill/SKILL.md"] += "\ncredential: " + fake_secret("github") + "\n"
    try:
        validate(secret_pkg)
    except ValueError:
        pass
    else:
        raise AssertionError("package secret value passed validation")

    secret_default = dict(files)
    secret_default[".paperclip.yaml"] = secret_default[".paperclip.yaml"].replace(
        'default: ""', "default: not-empty-secret-value", 1
    )
    try:
        validate(secret_default)
    except ValueError:
        pass
    else:
        raise AssertionError("secret placeholder default passed validation")

    secret_ref = dict(files)
    secret_ref[".paperclip.yaml"] = secret_ref[".paperclip.yaml"].replace(
        "        model: agentgateway/default\n",
        "        model: agentgateway/default\n        env:\n          TOKEN:\n            type: secret_ref\n",
        1,
    )
    try:
        validate(secret_ref)
    except ValueError:
        pass
    else:
        raise AssertionError("unrebindable secret_ref passed validation")

    narrative = dict(files)
    narrative["COMPANY.md"] = narrative["COMPANY.md"].replace(
        "slug: placeholder-company\n", "slug: placeholder-company\ndescription: Company narrative\n"
    )
    try:
        validate(narrative)
    except ValueError:
        pass
    else:
        raise AssertionError("company narrative passed validation")

    manifest_content = dict(files)
    manifest_content[".paperclip.yaml"] += "projects:\n  example:\n    slug: example\n"
    try:
        validate(manifest_content)
    except ValueError:
        pass
    else:
        raise AssertionError("manifest project content passed validation")

    system_dependent = dict(files)
    system_dependent[".paperclip.yaml"] = system_dependent[".paperclip.yaml"].replace(
        "portability: portable", "portability: system_dependent"
    )
    try:
        validate(system_dependent)
    except ValueError:
        pass
    else:
        raise AssertionError("unrebindable system-dependent input passed validation")


def test_secret_binding_convention_override_and_fail_closed():
    files = build_package_files()
    files[".paperclip.yaml"] = files[".paperclip.yaml"].replace(
        "EXAMPLE_TOKEN", "EXAMPLE_API_KEY"
    )
    package = validate(files)
    values, keys = CE.resolve_binding_values(package, {"example_api_key": "secret-value"}, {})
    assert values == {
        "agent:zephyr-ops:EXAMPLE_API_KEY": "secret-value",
        "agent:quill-review:EXAMPLE_API_KEY": "secret-value",
    }
    assert all(k["vault_key"] == "example_api_key" for k in keys)
    values, keys = CE.resolve_binding_values(
        package,
        {"custom_key": "other-value"},
        {"agent:zephyr-ops:EXAMPLE_API_KEY": "custom_key", "quill-review.EXAMPLE_API_KEY": "custom_key"},
    )
    assert all(v == "other-value" for v in values.values())
    for vault_values in ({}, {"example_api_key": ""}, {"example_api_key": "   "}):
        try:
            CE.resolve_binding_values(package, vault_values, {})
        except ValueError:
            pass
        else:
            raise AssertionError("missing or empty vault binding must fail closed")
    try:
        CE.resolve_binding_values(package, {"example_api_key": "x"}, {"UNKNOWN_PLACEHOLDER": "x"})
    except ValueError:
        pass
    else:
        raise AssertionError("unknown override placeholder must fail closed")


def test_wrong_ref_and_pinned_checkout():
    try:
        CE.validate_repo_url("http://example.invalid/pkg")
    except ValueError:
        pass
    else:
        raise AssertionError("http repo URL must fail")

    with tempfile.TemporaryDirectory() as td:
        repo = Path(td) / "repo"
        repo.mkdir()
        subprocess.run(["git", "init", "-q"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.email", "builder@example.invalid"], cwd=repo, check=True)
        subprocess.run(["git", "config", "user.name", "Example Builder"], cwd=repo, check=True)
        pkg = repo / "package"
        pkg.mkdir()
        for rel, content in build_package_files().items():
            target = pkg / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        subprocess.run(["git", "add", "."], cwd=repo, check=True)
        subprocess.run(["git", "commit", "-q", "-m", "example package"], cwd=repo, check=True)
        sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo, check=True, capture_output=True, text=True).stdout.strip()
        subprocess.run(["git", "tag", "v9.9.9"], cwd=repo, check=True)

        work = Path(td) / "work"
        package_dir, resolved, _ = CE.checkout_pinned_package(str(repo), sha, "package", str(work), "")
        assert resolved == sha
        assert (Path(package_dir) / "COMPANY.md").is_file()
        package_dir, resolved, _ = CE.checkout_pinned_package(str(repo), "v9.9.9", "package", str(work), "")
        assert resolved == sha
        assert CE.parse_ref("v9.9.9") == ("tag", "v9.9.9")
        assert CE.parse_ref(sha) == ("sha", sha)
        for bad_ref in ("0" * 40, "missing-tag", "main", "origin/main", "refs/heads/main", "HEAD"):
            try:
                CE.checkout_pinned_package(str(repo), bad_ref, "package", str(work), "")
            except ValueError:
                pass
            else:
                raise AssertionError(f"wrong ref passed checkout: {bad_ref}")
        try:
            CE.checkout_pinned_package(str(repo), sha, "outside", str(work), "")
        except ValueError:
            pass
        else:
            raise AssertionError("missing subpath must fail")


def test_preview_apply_order_target_name_verification_and_no_secret_leak():
    files = build_package_files()
    package = validate(files)
    chosen = "Chosen Cooperative"
    secret_value = "vault-only-value-12345"
    secret_values = {
        "agent:zephyr-ops:EXAMPLE_TOKEN": secret_value,
        "agent:quill-review:EXAMPLE_TOKEN": secret_value,
    }
    binding_keys = [
        {"agent_key": "quill-review", "env_key": "EXAMPLE_TOKEN", "vault_key": "example_token"},
        {"agent_key": "zephyr-ops", "env_key": "EXAMPLE_TOKEN", "vault_key": "example_token"},
    ]
    api = FakeImportAPI()
    with tempfile.TemporaryDirectory() as td:
        receipt_path = str(Path(td) / "receipt.json")
        receipt, stdout = run_import_quiet(
            api,
            {
                "package": package,
                "company_name": chosen,
                "secret_values": secret_values,
                "binding_keys": binding_keys,
                "receipt_path": receipt_path,
            },
        )
        preview_paths = [c["url"] for c in api.calls if c["url"].endswith("/imports/preview")]
        apply_paths = [c["url"] for c in api.calls if c["url"].endswith("/imports/apply")]
        assert len(preview_paths) == len(apply_paths) == 1
        preview_idx = next(i for i, c in enumerate(api.calls) if c["url"].endswith("/imports/preview"))
        apply_idx = next(i for i, c in enumerate(api.calls) if c["url"].endswith("/imports/apply"))
        assert preview_idx < apply_idx
        assert preview_paths[0] == "http://127.0.0.1:3100/api/companies/company-boot/imports/preview"
        preview_body = next(c["body"] for c in api.calls if c["url"].endswith("/imports/preview"))
        apply_body = next(c["body"] for c in api.calls if c["url"].endswith("/imports/apply"))
        assert preview_body["target"] == {"mode": "new_company", "newCompanyName": chosen}
        assert preview_body["include"] == {
            "company": True, "agents": True, "skills": True, "projects": False, "issues": False
        }
        assert preview_body["collisionStrategy"] == "skip"
        assert "secretValues" not in preview_body
        assert apply_body["secretValues"] == secret_values
        assert any(c["name"] == chosen for c in api.companies)
        assert receipt["company_name"] == chosen
        assert receipt["company_id"] != "company-boot"
        assert receipt["secret_binding_keys"] == binding_keys
        assert receipt["package_digest"] == package["package_digest"]
        receipt_text = Path(receipt_path).read_text(encoding="utf-8")
        assert stat.S_IMODE(Path(receipt_path).stat().st_mode) == 0o600
        assert secret_value not in receipt_text
        assert secret_value not in stdout
        assert secret_value not in json.dumps(files)
        assert "company_export=ok changed=1" in stdout

    bad_api = FakeImportAPI(bad_company_name="Wrong Name")
    with tempfile.TemporaryDirectory() as td:
        bad_receipt = str(Path(td) / "bad-receipt.json")
        try:
            run_import_quiet(
                bad_api,
                {
                    "package": package,
                    "company_name": chosen,
                    "secret_values": secret_values,
                    "binding_keys": binding_keys,
                    "receipt_path": bad_receipt,
                },
            )
        except ValueError:
            pass
        else:
            raise AssertionError("mismatched created company name must fail verification")
        assert not Path(bad_receipt).exists()


def test_missing_binding_and_replace_policy_fail_before_preview_or_apply():
    files = build_package_files()
    package = validate(files)
    api = FakeImportAPI()
    try:
        run_import_quiet(api, {"package": package, "secret_values": {}, "binding_keys": []})
    except ValueError:
        pass
    else:
        raise AssertionError("missing binding must fail before apply")
    assert api.calls == []

    try:
        CE.validate_collision_policy("replace")
    except ValueError:
        pass
    else:
        raise AssertionError("replace collision policy must be rejected")

    api = FakeImportAPI()
    try:
        run_import_quiet(
            api,
            {
                "package": package,
                "collision_policy": "replace",
                "secret_values": {
                    "agent:zephyr-ops:EXAMPLE_TOKEN": "v",
                    "agent:quill-review:EXAMPLE_TOKEN": "v",
                },
            },
        )
    except ValueError:
        pass
    else:
        raise AssertionError("replace collision policy must fail closed")
    assert api.calls == []


def test_idempotent_rerun_arbitrary_shapes_and_agent_reconciliation():
    agents = [
        {"slug": "ember_ops", "name": "Ember Ops"},
        {"slug": "northstar-9", "name": "Northstar Nine"},
        {"slug": "tundra", "name": "Tundra"},
    ]
    skills = {"owner/repo/nested-skill": "Nested Skill", "plain-skill": "Plain Skill"}
    files = build_package_files(agents=agents, skills=skills, company_name="Source Placeholder")
    files["agents/ember_ops/notes.md"] = "Additional instruction bundle file.\n"
    files["skills/owner/repo/nested-skill/references/guide.md"] = "Invented reference.\n"
    package = validate(files)
    assert len(package["agents"]) == 3
    normalized_model = {
        "shared": {"client_id_prefix": "pc-agent-", "claim_namespace": "example", "gateway_audience": "gateway"},
        "agents": [{"agent_id": a["slug"], "realm": "example-realm"} for a in agents],
        "llm": {
            "enabled": True,
            "agents": [
                {"agent_id": "ember_ops", "realm": "example-realm", "client_id": "pc-agent-ember_ops", "selected_alias": "architect"},
                {"agent_id": "northstar-9", "realm": "example-realm", "client_id": "pc-agent-northstar-9", "selected_alias": "default"},
            ],
        },
    }
    bindings = CE.derive_agent_bindings(package, normalized_model, {
        "tundra": {"selected_model": "agentgateway/default", "identity": {"agent_key": "tundra"}},
    })
    assert set(bindings) == {"ember_ops", "northstar-9", "tundra"}
    api = FakeImportAPI()
    secret_value = "value-for-rerun-test"
    run_input = {
        "package": package,
        "company_name": "Chosen Cooperative",
        "secret_values": {
            "agent:ember_ops:EXAMPLE_TOKEN": secret_value,
            "agent:northstar-9:EXAMPLE_TOKEN": secret_value,
            "agent:tundra:EXAMPLE_TOKEN": secret_value,
        },
        "binding_keys": [],
        "agent_bindings": bindings,
    }
    with tempfile.TemporaryDirectory() as td:
        run_input["receipt_path"] = str(Path(td) / "receipt.json")
        receipt, first_out = run_import_quiet(api, run_input)
        assert "changed=1" in first_out
        target = next(c for c in api.companies if c["name"] == "Chosen Cooperative")
        assert len([c for c in api.companies if c["name"] == "Chosen Cooperative"]) == 1
        created_agents = api.agents[target["id"]]
        assert len(created_agents) == 3
        patches = [c for c in api.calls if c["method"] == "PATCH"]
        assert len(patches) == 3
        by_name = {a["name"]: a for a in created_agents}
        assert by_name["Ember Ops"]["adapterConfig"]["model"] == "agentgateway/architect"
        assert by_name["Ember Ops"]["adapterConfig"]["identity"]["client_id"] == "pc-agent-ember_ops"
        assert by_name["Northstar Nine"]["adapterConfig"]["model"] == "agentgateway/default"
        assert by_name["Tundra"]["adapterConfig"]["identity"] == {"agent_key": "tundra"}
        assert set(receipt["agent_bindings"]) == {"ember_ops", "northstar-9", "tundra"}

        first_receipt_text = Path(run_input["receipt_path"]).read_text(encoding="utf-8")
        api.calls.clear()
        receipt2, second_out = run_import_quiet(api, run_input)
        assert "changed=0" in second_out
        assert len([c for c in api.companies if c["name"] == "Chosen Cooperative"]) == 1
        assert len(api.agents[target["id"]]) == 3
        assert not any(c["url"].endswith("/imports/apply") for c in api.calls)
        assert not any(c["method"] == "PATCH" for c in api.calls)
        assert Path(run_input["receipt_path"]).read_text(encoding="utf-8") == first_receipt_text
        assert receipt2 == receipt


def test_instruction_bundle_reconciliation_repairs_imported_agents():
    files = build_package_files()
    package = validate(files)
    api = FakeImportAPI(initial_bundle_content="You are an agent in a Paperclip company.\n")
    run_input = {
        "package": package,
        "company_name": "Chosen Cooperative",
        "secret_values": {
            "agent:quill-review:EXAMPLE_TOKEN": "value-one",
            "agent:zephyr-ops:EXAMPLE_TOKEN": "value-one",
        },
        "binding_keys": [],
        "agent_bindings": {},
    }
    with tempfile.TemporaryDirectory() as td:
        run_input["receipt_path"] = str(Path(td) / "receipt.json")
        receipt, first_out = run_import_quiet(api, run_input)
        assert "changed=1" in first_out
        assert "instructions_checked=2" in first_out
        assert "instructions_repaired=2" in first_out
        expected_body = "Managed instructions for an invented package."
        assert len(api.bundles) == 2
        for bundle in api.bundles.values():
            assert bundle["AGENTS.md"]["content"] == expected_body
        puts = [c for c in api.calls if c["method"] == "PUT"]
        assert len(puts) == 2
        assert all(c["body"]["baseRevisionId"] == "rev-default" for c in puts)
        first_receipt_text = Path(run_input["receipt_path"]).read_text(encoding="utf-8")
        api.calls.clear()
        receipt2, second_out = run_import_quiet(api, run_input)
        assert "changed=0" in second_out
        assert "instructions_repaired=0" in second_out
        assert not any(c["method"] == "PUT" for c in api.calls)
        assert Path(run_input["receipt_path"]).read_text(encoding="utf-8") == first_receipt_text
        assert receipt2 == receipt


def test_instruction_bundle_reconciliation_retries_conflict_and_fails_closed():
    files = build_package_files(agents=[{"slug": "zephyr-ops", "name": "Zephyr Ops"}])
    package = validate(files)
    secret_values = {"agent:zephyr-ops:EXAMPLE_TOKEN": "value-one"}
    with tempfile.TemporaryDirectory() as td:
        api = FakeImportAPI(initial_bundle_content="placeholder\n", conflict_once_on_put=True)
        run_input = {
            "package": package,
            "company_name": "Chosen Cooperative",
            "secret_values": secret_values,
            "binding_keys": [],
            "agent_bindings": {},
            "receipt_path": str(Path(td) / "receipt.json"),
        }
        _, out = run_import_quiet(api, run_input)
        assert "instructions_repaired=1" in out
        assert next(iter(api.bundles.values()))["AGENTS.md"]["content"] == "Managed instructions for an invented package."
        puts = [c for c in api.calls if c["method"] == "PUT"]
        assert len(puts) == 2
        assert puts[0]["body"]["baseRevisionId"] == "rev-default"
        assert puts[1]["body"]["baseRevisionId"].startswith("rev-conflict-")

        api = FakeImportAPI(initial_bundle_content="placeholder\n", reject_puts=True)
        try:
            run_import_quiet(api, run_input)
        except ValueError as exc:
            message = str(exc)
            assert "could not reconcile instruction file 'AGENTS.md'" in message
            assert "HTTP 403" in message
        else:
            raise AssertionError("instruction reconciliation must fail closed when the write is rejected")



def test_export_script_allowlist_and_structure_only_guards():
    package_files = build_package_files(
        agents=[{"slug": "zephyr-ops", "name": "Zephyr Ops"}, {"slug": "quill-review", "name": "Quill Review"}],
    )
    api_state = {
        "calls": [],
        "companies": [{"id": "company-example", "name": "Example Export Company"}],
        "agents": [
            {"id": "agent-z", "name": "Zephyr Ops"},
            {"id": "agent-q", "name": "Quill Review"},
        ],
        "preview_files": dict(package_files),
        "export_files": dict(package_files),
        "export_agents": None,
    }

    def fake_http(method, url, token=None, body=None, expect=(200, 201, 204), secret_values=None):
        api_state["calls"].append({"method": method, "url": url, "body": copy.deepcopy(body)})
        from urllib.parse import urlparse
        path = urlparse(url).path
        if method == "GET" and path == "/api/companies":
            return 200, {"companies": copy.deepcopy(api_state["companies"])}
        if method == "GET" and path == "/api/companies/company-example/agents":
            return 200, {"agents": copy.deepcopy(api_state["agents"])}
        if method == "POST" and path == "/api/companies/company-example/exports/preview":
            return 200, {
                "files": copy.deepcopy(api_state["preview_files"]),
                "manifest": {"agents": []},
                "warnings": [],
            }
        if method == "POST" and path == "/api/companies/company-example/exports":
            api_state["export_agents"] = body.get("agents")
            return 200, {"files": copy.deepcopy(api_state["export_files"]), "warnings": []}
        raise AssertionError((method, url))

    original = CE.http
    CE.http = fake_http
    try:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            token_file = tmp / "token.json"
            token_file.write_text(json.dumps({"token": "test-board-token"}), encoding="utf-8")
            out_dir = tmp / "out"
            original_argv = sys.argv
            try:
                sys.argv = [
                    "export_company_package.py",
                    "--base-url", "http://127.0.0.1:3100",
                    "--token-file", str(token_file),
                    "--company-id", "company-example",
                    "--agents", "Zephyr Ops",
                    "--out", str(out_dir),
                ]
                out = io.StringIO()
                with contextlib.redirect_stdout(out):
                    EXPORT.main()
                assert "company_export_package=ok" in out.getvalue()
            finally:
                sys.argv = original_argv
            assert (out_dir / "COMPANY.md").is_file()
            assert (out_dir / ".paperclip.yaml").is_file()
            assert (out_dir / "agents/zephyr-ops/AGENTS.md").is_file()
            assert not (out_dir / "README.md").exists()
            export_call = next(c for c in api_state["calls"] if c["url"].endswith("/exports"))
            preview_call = next(c for c in api_state["calls"] if c["url"].endswith("/exports/preview"))
            assert api_state["calls"].index(preview_call) < api_state["calls"].index(export_call)
            assert export_call["body"]["include"] == {
                "company": True, "agents": True, "skills": True, "projects": False, "issues": False
            }
            assert export_call["body"]["agents"] == ["agent-z"]
            assert export_call["body"]["selectedFiles"] == sorted(package_files)
            assert export_call["body"]["projects"] == [] and export_call["body"]["issues"] == []

            api_state["calls"].clear()
            try:
                sys.argv = [
                    "export_company_package.py",
                    "--base-url", "http://127.0.0.1:3100",
                    "--token-file", str(token_file),
                    "--company-id", "company-example",
                    "--agents", "Unknown Agent",
                    "--out", str(tmp / "bad1"),
                ]
                with contextlib.redirect_stderr(io.StringIO()):
                    EXPORT.main()
            except SystemExit:
                pass
            else:
                raise AssertionError("unknown agent selector must fail closed")
            assert not any(c["url"].endswith("/exports/preview") for c in api_state["calls"])

            api_state["calls"].clear()
            api_state["preview_files"] = dict(package_files)
            api_state["preview_files"]["tasks/one/TASK.md"] = "# task\n"
            try:
                sys.argv = [
                    "export_company_package.py",
                    "--base-url", "http://127.0.0.1:3100",
                    "--token-file", str(token_file),
                    "--company-id", "company-example",
                    "--agents", "Zephyr Ops",
                    "--out", str(tmp / "bad2"),
                ]
                with contextlib.redirect_stderr(io.StringIO()):
                    EXPORT.main()
            except SystemExit:
                pass
            else:
                raise AssertionError("disallowed preview content must fail before export")
            assert not any(c["url"].endswith("/exports") for c in api_state["calls"] if not c["url"].endswith("/preview"))

            api_state["calls"].clear()
            api_state["preview_files"] = dict(package_files)
            api_state["preview_files"]["skills/sample-skill/SKILL.md"] += "\n" + fake_secret("openai") + "\n"
            try:
                sys.argv = [
                    "export_company_package.py",
                    "--base-url", "http://127.0.0.1:3100",
                    "--token-file", str(token_file),
                    "--company-id", "company-example",
                    "--agents", "Zephyr Ops",
                    "--out", str(tmp / "bad3"),
                ]
                with contextlib.redirect_stderr(io.StringIO()):
                    EXPORT.main()
            except SystemExit:
                pass
            else:
                raise AssertionError("secret in preview must fail before export")
            assert not any(c["url"].endswith("/exports") and not c["url"].endswith("/preview") for c in api_state["calls"])
    finally:
        CE.http = original


def test_cli_plan_accepts_default_empty_binding_options():
    with tempfile.TemporaryDirectory() as td:
        pkg = Path(td) / "package"
        for rel, content in build_package_files().items():
            target = pkg / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        plan_out = Path(td) / "plan.json"
        work = Path(td) / "work"
        original_checkout = CE.checkout_pinned_package
        original_argv = sys.argv
        stdout = io.StringIO()
        try:
            CE.checkout_pinned_package = lambda *a, **k: (str(pkg), "a" * 40, str(Path(td) / "checkout"))
            sys.argv = [
                "company_export_bootstrap.py",
                "--phase", "plan",
                "--repo-url", "https://example.invalid/example/package.git",
                "--ref", "v9.9.9",
                "--path", "",
                "--company-name", "Chosen Cooperative",
                "--work-dir", str(work),
                "--plan-out", str(plan_out),
            ]
            with contextlib.redirect_stdout(stdout):
                CE.main()
        finally:
            CE.checkout_pinned_package = original_checkout
            sys.argv = original_argv
        assert "company_export_plan=ok" in stdout.getvalue()
        plan = json.loads(plan_out.read_text(encoding="utf-8"))
        assert plan["resolved_commit"] == "a" * 40
        assert plan["company_name"] == "Chosen Cooperative"


def main():
    tests = [
        (name, fn)
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    assert tests, "no company export tests discovered"
    failed = []
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failed.append(name)
            print(f"FAIL company_export_bootstrap_test.{name}: {type(exc).__name__}: {exc}")
        else:
            print(f"PASS company_export_bootstrap_test.{name}")
    if failed:
        raise SystemExit(f"company_export_bootstrap_test: {len(failed)} failed: {', '.join(failed)}")
    print(f"company_export_bootstrap_test=pass tests={len(tests)}")


if __name__ == "__main__":
    main()
