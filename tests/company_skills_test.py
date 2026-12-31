#!/usr/bin/env python3
"""Host-free fake-API tests for inventory-driven company skill import (REYA-585)."""
import base64
import contextlib
import importlib.util
import json
import re
import subprocess
import sys
import tempfile
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "roles/podman_environment/files/provision_company_skills.py"
UUID_A = "00000000-0000-4000-8000-000000000001"
UUID_B = "00000000-0000-4000-8000-000000000002"
SOURCE = "https://github.com/example-org/example-skills"
REF = "0123456789abcdef0123456789abcdef01234567"
OTHER_REF = "89abcdef0123456789abcdef0123456789abcdef"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SKILLS = load_module("company_skills_provision", "roles/podman_environment/files/provision_company_skills.py")


def skill(slug, index, source=SOURCE, ref=REF, trust="markdown_only", compatibility="compatible"):
    if trust == "scripts_executables":
        inventory = [
            {"path": "SKILL.md", "kind": "skill"},
            {"path": "scripts/run.sh", "kind": "script"},
        ]
    elif trust == "assets":
        inventory = [
            {"path": "SKILL.md", "kind": "skill"},
            {"path": "assets/mark.svg", "kind": "asset"},
        ]
    else:
        inventory = [{"path": "SKILL.md", "kind": "skill"}]
    return {
        "id": f"10000000-0000-4000-8000-{index:012d}",
        "key": f"github/1001/{index:016x}/{slug}",
        "slug": slug,
        "name": slug.replace("-", " ").title(),
        "sourceType": "github",
        "sourceLocator": source,
        "sourceRef": ref,
        "trustLevel": trust,
        "compatibility": compatibility,
        "fileInventory": inventory,
    }


def expected_skills(source=SOURCE, ref=REF):
    return [
        skill("alpha-skill", 1, source=source, ref=ref, trust="markdown_only"),
        skill("beta-skill", 2, source=source, ref=ref, trust="assets"),
        skill("gamma-skill", 3, source=source, ref=ref, trust="scripts_executables"),
    ]


class State:
    def __init__(self, company="company-1", agents=None, library=None, import_mode="normal"):
        self.company = {"id": company}
        self.agents = agents if agents is not None else {
            UUID_A: ["legacy/one/existing-skill"],
            UUID_B: [
                "legacy/two/existing-skill",
                skill("alpha-skill", 1)["key"],
            ],
        }
        self.library = library if library is not None else [
            {
                "id": "20000000-0000-4000-8000-000000000001",
                "key": "bundled/paperclip-core/example-bundled",
                "slug": "example-bundled",
                "name": "Example Bundled",
                "sourceType": "local_path",
                "sourceLocator": "/opt/example/bundled/example-bundled",
                "sourceRef": None,
                "trustLevel": "markdown_only",
                "compatibility": "compatible",
                "fileInventory": [{"path": "SKILL.md", "kind": "skill"}],
            }
        ]
        self.import_mode = import_mode
        self.import_posts = []
        self.sync_posts = []
        self.agent_gets = []

    def apply_import(self, source):
        imported = expected_skills()
        if self.import_mode == "count_mismatch":
            imported = imported[:2]
        elif self.import_mode == "source_mismatch":
            imported = expected_skills(source="https://github.com/other-org/other-skills")
        elif self.import_mode == "ref_mismatch":
            imported = expected_skills(ref="f" * 40)
        elif self.import_mode == "trust_mismatch":
            imported = expected_skills()
            imported[0]["trustLevel"] = "assets"
        elif self.import_mode == "incompatible":
            imported = expected_skills()
            imported[1]["compatibility"] = "unsupported"
        self.library = [
            item for item in self.library
            if SKILLS.normalize_source(item.get("sourceLocator")) != SOURCE
        ]
        if self.import_mode == "library_extra":
            self.library.extend(imported + [skill("delta-skill", 4)])
        else:
            self.library.extend(imported)
        return {"imported": imported, "warnings": []}

    def handler(self):
        state = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                pass

            def _send(self, status, payload=None):
                body = b"" if payload is None else json.dumps(payload).encode()
                self.send_response(status)
                if payload is not None:
                    self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length).decode()) if length else None

            def _authenticated(self):
                if self.headers.get("Authorization") != "Bearer test-token":
                    self._send(401, {"error": "unauthorized"})
                    return False
                return True

            def do_GET(self):
                if not self._authenticated():
                    return
                path = urllib.parse.urlparse(self.path).path
                if path == "/api/companies":
                    self._send(200, [state.company])
                elif path == f"/api/companies/{state.company['id']}/skills":
                    self._send(200, json.loads(json.dumps(state.library)))
                elif path.startswith("/api/agents/") and path.endswith("/skills"):
                    agent_id = path[len("/api/agents/"):-len("/skills")]
                    state.agent_gets.append(agent_id)
                    if agent_id not in state.agents:
                        self._send(404, {"error": "agent not found"})
                        return
                    self._send(200, {
                        "adapterType": "opencode_local",
                        "supported": True,
                        "mode": "persistent",
                        "desiredSkills": list(state.agents[agent_id]),
                        "entries": [],
                        "warnings": [],
                    })
                else:
                    self._send(404, {"error": "not found"})

            def do_POST(self):
                if not self._authenticated():
                    return
                path = urllib.parse.urlparse(self.path).path
                body = self._body() or {}
                if path == f"/api/companies/{state.company['id']}/skills/import":
                    state.import_posts.append(body)
                    self._send(201, state.apply_import(body.get("source", "")))
                elif path.startswith("/api/agents/") and path.endswith("/skills/sync"):
                    agent_id = path[len("/api/agents/"):-len("/skills/sync")]
                    if agent_id not in state.agents:
                        self._send(404, {"error": "agent not found"})
                        return
                    if body.get("mode") != "add":
                        self._send(422, {"error": "mode must be add"})
                        return
                    requested = body.get("desiredSkills")
                    if not isinstance(requested, list) or not all(isinstance(x, str) for x in requested):
                        self._send(422, {"error": "desiredSkills required"})
                        return
                    state.sync_posts.append((agent_id, body))
                    merged = list(state.agents[agent_id])
                    for key in requested:
                        if key not in merged:
                            merged.append(key)
                    state.agents[agent_id] = merged
                    self._send(200, {
                        "adapterType": "opencode_local",
                        "supported": True,
                        "mode": "persistent",
                        "desiredSkills": list(merged),
                        "entries": [],
                        "warnings": [],
                    })
                else:
                    self._send(404, {"error": "not found"})

        return Handler


@contextlib.contextmanager
def fake_server(state):
    server = ThreadingHTTPServer(("127.0.0.1", 0), state.handler())
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


def skill_config(expected_count=3, attach="all", source=SOURCE, ref=REF):
    return {
        "source": source,
        "ref": ref,
        "expectedCount": expected_count,
        "attach": attach,
    }


def agent_map(agents=None):
    return {
        "schema": "paperclip-provisioning-agent-map/v1",
        "agents": agents if agents is not None else {
            "agent-one": {"agent_name": "Agent One", "paperclip_agent_id": UUID_A},
            "agent-two": {"agent_name": "Agent Two", "paperclip_agent_id": UUID_B},
        },
    }


def run_script(base_url, config, agent_map_doc=None, extra_args=None, tmp=None):
    tmp = tmp or tempfile.mkdtemp()
    token_file = Path(tmp) / "token.json"
    token_file.write_text(json.dumps({"token": "test-token"}), encoding="utf-8")
    map_file = Path(tmp) / "agent-map.json"
    map_file.write_text(json.dumps(agent_map_doc if agent_map_doc is not None else agent_map()), encoding="utf-8")
    cmd = [
        sys.executable,
        str(SCRIPT),
        "--config-b64",
        base64.b64encode(json.dumps(config).encode()).decode(),
    ]
    if extra_args:
        cmd.extend(extra_args)
    else:
        cmd.extend([
            "--base-url", base_url,
            "--token-file", str(token_file),
            "--agent-map", str(map_file),
            "--company-name", "Example Company",
        ])
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def test_validate_config_rejects_unknown_or_unpinned_inputs():
    valid = skill_config()
    for label, mutate in (
        ("short_ref", lambda c: c.update(ref="abc1234")),
        ("branch_ref", lambda c: c.update(ref="main" * 10)),
        ("uppercase_ref", lambda c: c.update(ref=REF.upper())),
        ("http_source", lambda c: c.update(source="http://github.com/example-org/example-skills")),
        ("source_query", lambda c: c.update(source=SOURCE + "?x=1")),
        ("source_fragment", lambda c: c.update(source=SOURCE + "#x")),
        ("source_credentials", lambda c: c.update(source="https://user:pass@github.com/example-org/example-skills")),
        ("source_tree_url", lambda c: c.update(source=SOURCE + "/tree/main")),
        ("source_root", lambda c: c.update(source="https://github.com/example-org")),
        ("zero_count", lambda c: c.update(expectedCount=0)),
        ("bool_count", lambda c: c.update(expectedCount=True)),
        ("string_count", lambda c: c.update(expectedCount="3")),
        ("empty_attach", lambda c: c.update(attach=[])),
        ("duplicate_attach", lambda c: c.update(attach=["agent-one", "agent-one"])),
        ("unknown_attach_shape", lambda c: c.update(attach="none")),
        ("invalid_attach_key", lambda c: c.update(attach=["not a key"])),
        ("unknown_key", lambda c: c.update(extra="x")),
        ("missing_key", lambda c: c.pop("expectedCount")),
    ):
        doc = json.loads(json.dumps(valid))
        mutate(doc)
        result = run_script("", doc, extra_args=["--validate-only"])
        assert result.returncode != 0, label
        assert "paperclip_skills:" in result.stderr, (label, result.stderr)
    ok = run_script("", valid, extra_args=["--validate-only"])
    assert ok.returncode == 0, ok.stderr
    assert ok.stdout == "company_skills_config=ok\n"
    assert SKILLS.validate_source(SOURCE + "/") == SOURCE
    assert SKILLS.validate_source("https://GitHub.com/Example-Org/Example-Skills") == SOURCE
    assert SKILLS.validate_source("https://github.com/Example-Org/Example-Skills.git") == SOURCE
    assert SKILLS.normalize_source("https://GitHub.com/Example-Org/Example-Skills/tree/" + REF) == SOURCE


def test_fake_api_import_attach_preserves_existing_and_is_idempotent():
    state = State()
    with fake_server(state) as base_url:
        config = skill_config(attach="all")
        first = run_script(base_url, config)
        assert first.returncode == 0, first.stderr
        assert "company_skills=ok changed=1 imported=3 attached=2" in first.stdout, first.stdout
        assert state.import_posts == [{"source": f"{SOURCE}/tree/{REF}"}]
        desired_a = state.agents[UUID_A]
        desired_b = state.agents[UUID_B]
        expected_keys = [s["key"] for s in expected_skills()]
        assert desired_a == ["legacy/one/existing-skill"] + expected_keys
        assert desired_b == [
            "legacy/two/existing-skill",
            expected_keys[0],
            expected_keys[1],
            expected_keys[2],
        ]
        assert len(state.sync_posts) == 2
        assert all(post[1]["mode"] == "add" for post in state.sync_posts)
        synced = {agent_id: body["desiredSkills"] for agent_id, body in state.sync_posts}
        assert synced == {UUID_A: expected_keys, UUID_B: expected_keys[1:]}
        assert len(state.library) == 4
        assert any(item["key"] == "bundled/paperclip-core/example-bundled" for item in state.library)

        imports_before = len(state.import_posts)
        syncs_before = len(state.sync_posts)
        second = run_script(base_url, config)
        assert second.returncode == 0, second.stderr
        assert "company_skills=ok changed=0 imported=3 attached=2" in second.stdout, second.stdout
        assert len(state.import_posts) == imports_before
        assert len(state.sync_posts) == syncs_before
        assert len(state.library) == 4
        assert state.agents[UUID_A] == desired_a
        assert state.agents[UUID_B] == desired_b


def test_fake_api_arbitrary_source_ref_count_and_explicit_attach_key():
    source = "https://github.com/invented-org/other-skill-library"
    ref = "fedcba9876543210fedcba9876543210fedcba98"
    state = State(agents={UUID_A: [], UUID_B: ["keep/two/skill"]})
    arbitrary = [
        skill("one-skill", 11, source=source, ref=ref),
        skill("two-skill", 12, source=source, ref=ref, trust="assets"),
    ]

    def apply_arbitrary(_source):
        state.library = [
            item for item in state.library
            if SKILLS.normalize_source(item.get("sourceLocator")) != source
        ] + list(arbitrary)
        return {"imported": list(arbitrary), "warnings": []}

    state.apply_import = apply_arbitrary
    with fake_server(state) as base_url:
        config = skill_config(expected_count=2, attach=["agent-two"], source=source, ref=ref)
        result = run_script(base_url, config)
        assert result.returncode == 0, result.stderr
        assert "company_skills=ok changed=1 imported=2 attached=1" in result.stdout, result.stdout
        assert state.import_posts == [{"source": f"{source}/tree/{ref}"}]
        keys = [s["key"] for s in arbitrary]
        assert state.agents[UUID_B] == ["keep/two/skill"] + keys
        assert state.agents[UUID_A] == []
        assert [post[0] for post in state.sync_posts] == [UUID_B]


def test_count_mismatch_fails_before_attaching():
    state = State(import_mode="count_mismatch")
    with fake_server(state) as base_url:
        result = run_script(base_url, skill_config())
        assert result.returncode != 0
        assert "count mismatch: expected 3 got 2" in result.stderr, result.stderr
        assert len(state.import_posts) == 1
        assert state.sync_posts == []
        assert state.agents[UUID_A] == ["legacy/one/existing-skill"]
        assert state.agents[UUID_B] == ["legacy/two/existing-skill", skill("alpha-skill", 1)["key"]]


def test_source_ref_trust_and_compatibility_mismatch_fail_closed():
    cases = (
        ("source_mismatch", "source mismatch"),
        ("ref_mismatch", "ref mismatch"),
        ("trust_mismatch", "trust mismatch"),
        ("incompatible", "compatibility mismatch"),
        ("library_extra", "count mismatch: expected 3 got 4"),
    )
    for mode, expected_error in cases:
        state = State(import_mode=mode)
        with fake_server(state) as base_url:
            result = run_script(base_url, skill_config())
            assert result.returncode != 0, mode
            assert expected_error in result.stderr, (mode, result.stderr)
            assert state.sync_posts == [], mode
            assert state.agents[UUID_A] == ["legacy/one/existing-skill"], mode


def test_unknown_explicit_attach_key_fails_before_any_mutation():
    state = State()
    with fake_server(state) as base_url:
        result = run_script(base_url, skill_config(attach=["agent-one", "missing-agent"]))
        assert result.returncode != 0
        assert "undeclared agent keys: missing-agent" in result.stderr, result.stderr
        assert state.import_posts == []
        assert state.sync_posts == []


def test_existing_wrong_ref_fails_closed_before_import():
    old_ref = OTHER_REF
    old_skills = expected_skills(ref=old_ref)
    state = State(library=old_skills, agents={
        UUID_A: [s["key"] for s in old_skills],
        UUID_B: ["legacy/two/existing-skill"],
    })
    with fake_server(state) as base_url:
        result = run_script(base_url, skill_config(attach=["agent-one"]))
        assert result.returncode != 0
        assert "existing company skill library" in result.stderr, result.stderr
        assert old_ref in result.stderr, result.stderr
        assert state.import_posts == []
        assert state.sync_posts == []
        assert [s["key"] for s in state.library] == [s["key"] for s in old_skills]
        assert state.agents[UUID_A] == [s["key"] for s in old_skills]
        assert state.agents[UUID_B] == ["legacy/two/existing-skill"]


def test_mixed_case_github_source_matches_lowercased_paperclip_locator():
    state = State()
    mixed_case = "https://GitHub.com/Example-Org/Example-Skills"
    with fake_server(state) as base_url:
        result = run_script(base_url, skill_config(source=mixed_case))
        assert result.returncode == 0, result.stderr
        assert state.import_posts == [{"source": f"{SOURCE}/tree/{REF}"}]
        assert state.agents[UUID_A] == [
            "legacy/one/existing-skill",
        ] + [s["key"] for s in expected_skills()]


def test_inventory_defaults_and_task_wiring():
    inventory = yaml.safe_load((ROOT / "inventory.example.yml").read_text(encoding="utf-8"))
    inv = inventory["all"]["vars"]
    assert inv["company_skills_enabled"] is False
    assert inv["company_skills_source"] == ""
    assert inv["company_skills_ref"] == ""
    assert inv["company_skills_expected_count"] == 0
    assert inv["company_skills_attach"] == "all"
    assert not any("skip" in key for key in inv if key.startswith("company_skills_"))

    tasks = yaml.safe_load((ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8"))
    names = [task.get("name") for task in tasks if isinstance(task, dict)]
    early = "Validate the declared company skill library configuration before host changes"
    early_guard = "Require valid company skill library configuration before host changes"
    execute = "Import the declared company skill library and attach it to selected agents"
    assert early in names and early_guard in names and execute in names
    staging_root = "Create the versioned root-owned staging root"
    assert names.index(early) < names.index(staging_root)
    assert names.index(execute) > names.index("Install, enable, configure, probe and bind the Podman environment in Paperclip")

    env = Environment(trim_blocks=True, lstrip_blocks=False)
    env.filters["to_json"] = lambda value: json.dumps(value)
    env.filters["b64encode"] = lambda value: base64.b64encode(value.encode()).decode()
    defaults = yaml.safe_load((ROOT / "roles/podman_environment/defaults/main.yml").read_text(encoding="utf-8"))
    rendered = env.from_string(defaults["podman_environment_company_skills_config_b64"]).render(**inv)
    decoded = json.loads(base64.b64decode(rendered).decode())
    assert decoded == {"source": "", "ref": "", "expectedCount": 0, "attach": "all"}


if __name__ == "__main__":
    for test_name, test_fn in sorted(globals().items()):
        if test_name.startswith("test_"):
            test_fn()
    print("company_skills_tests=pass")
