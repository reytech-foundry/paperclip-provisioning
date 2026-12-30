#!/usr/bin/env python3
"""Host-free schema, legacy-compatibility and grant-model tests for REYA-419."""
import base64
import copy
import importlib.util
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


REALMS = load_module(
    "reya419_normalize_realms", "roles/podman_environment/files/normalize_realms.py"
)


def shared():
    return {
        "client_id_prefix": "pc-agent-",
        "claim_namespace": "paperclip",
        "gateway_audience": "agentgateway",
    }


def documented_example():
    return {
        "agent_identity": shared(),
        "keycloak_realms": [
            {
                "name": "paperclip",
                "execution_role": "executor",
                "service_targets": [
                    {
                        "name": "echo",
                        "serviceAudience": "svc-echo",
                        "scope": "target:echo",
                        "permissions": ["echo.read", "echo.write"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base Profile-A execution role"},
                    {
                        "name": "echo_reader",
                        "description": "Read-only echo access",
                        "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
                    },
                ],
                "agents": [
                    {
                        "agent_id": "alpha1",
                        "agent_name": "Alpha One",
                        "target": "echo",
                        "roles": ["executor", "echo_reader"],
                    }
                ],
            },
            {
                "name": "research",
                "execution_role": "executor",
                "service_targets": [
                    {
                        "name": "echo",
                        "serviceAudience": "svc-echo-research",
                        "scope": "target:echo-research",
                        "permissions": ["echo.read"],
                    }
                ],
                "roles": [
                    {"name": "executor", "description": "Base Profile-A execution role"},
                    {"name": "echo_reader", "description": "Additional empty role example"},
                ],
                "agents": [],
            },
        ],
    }


def expect_fail(doc, fragment):
    try:
        REALMS.normalize_inventory(doc)
    except ValueError as exc:
        assert fragment in str(exc), (fragment, str(exc))
        return
    raise AssertionError("invalid inventory unexpectedly accepted: " + fragment)


def extract_between(text, start_marker, end_marker, prefix):
    start = text.index(start_marker) + len(start_marker)
    end = text.index(end_marker, start)
    lines = []
    for line in text[start:end].splitlines():
        if line.strip() == "":
            lines.append("")
        else:
            assert line.startswith(prefix.rstrip()), line
            content = line[len(prefix.rstrip()):]
            if content.startswith(" "):
                content = content[1:]
            lines.append(content)
    return yaml.safe_load("\n".join(lines))


def test_documented_example_in_inventory_and_configuration():
    inventory_text = (ROOT / "inventory.example.yml").read_text(encoding="utf-8")
    extracted = extract_between(
        inventory_text,
        "# BEGIN keycloak_realms example (also shown in docs/configuration.md)",
        "# END keycloak_realms example",
        "    # ",
    )
    assert extracted == {"keycloak_realms": documented_example()["keycloak_realms"]}
    inventory = yaml.safe_load(inventory_text)
    declared = {"agent_identity": shared(), **extracted}
    model = REALMS.normalize_inventory(declared)
    assert model["legacy"] is False
    assert [r["name"] for r in model["realms"]] == ["paperclip", "research"]
    assert [r["execution_role"] for r in model["realms"]] == ["executor", "executor"]
    assert [(r["name"], r["tools"]) for r in model["realms"][0]["roles"]] == [
        ("executor", []),
        ("echo_reader", [{"target": "echo", "tool": "echo", "permission": "echo.read"}]),
    ]
    assert model["realms"][1]["agents"] == []
    assert [a["agent_id"] for a in model["agents"]] == ["alpha1"]
    alpha = model["agents"][0]
    assert alpha["realm"] == "paperclip"
    assert alpha["roles"] == ["executor", "echo_reader"]
    assert alpha["tool_rules"] == [{"target": "echo", "tool": "echo", "permission": "echo.read"}]
    assert alpha["permissions"] == ["echo.read"]
    assert alpha["identity"]["executor_role"] == "executor"
    assert alpha["identity"]["service_targets"][0]["serviceAudience"] == "svc-echo"
    assert alpha["identity"]["tool_rules"] == alpha["tool_rules"]
    # The active default inventory still normalizes through the legacy path.
    default_model = REALMS.normalize_inventory(inventory["all"]["vars"])
    assert default_model["legacy"] is True
    assert [r["name"] for r in default_model["realms"]] == ["paperclip"]
    assert default_model["agents"] == []

    docs = (ROOT / "docs/configuration.md").read_text(encoding="utf-8")
    section = docs.split("### Two-realm example", 1)[1]
    yaml_blocks = re.findall(r"```yaml\n(.*?)```", section, re.DOTALL)
    assert len(yaml_blocks) >= 2
    assert yaml.safe_load(yaml_blocks[0]) == extracted
    assert yaml.safe_load(yaml_blocks[1]) == {"agent_identity": shared()}
    for phrase in (
        "Role-to-tool grants affect MCP tool permissions only",
        "do not select a",
        "Mechanical migration from legacy inputs",
    ):
        assert phrase in docs, phrase


def test_legacy_compatibility_equivalent_model():
    legacy = {
        "keycloak_realm": "paperclip",
        "initial_agents": [
            {
                "agent_id": "alpha1",
                "agent_name": "Alpha One",
                "target": "echo",
                "paperclip_agent_id": "00000000-0000-4000-8000-000000000001",
            }
        ],
        "agent_identity": {
            **shared(),
            "executor_role": "executor",
            "service_targets": [
                {
                    "name": "echo",
                    "serviceAudience": "svc-echo",
                    "scope": "target:echo",
                    "permissions": ["echo.read", "echo.write"],
                }
            ],
            "tool_rules": [],
        },
    }
    model = REALMS.normalize_inventory(legacy)
    assert model["legacy"] is True
    realm = model["realms"][0]
    assert realm["name"] == "paperclip"
    assert realm["execution_role"] == "executor"
    assert realm["service_targets"] == [
        {
            "name": "echo",
            "serviceAudience": "svc-echo",
            "scope": "target:echo",
            "executionServiceClient": "svc-echo-client",
            "permissions": ["echo.read", "echo.write"],
        }
    ]
    assert realm["roles"] == [
        {
            "name": "executor",
            "description": "Agent executor role validated by the helper and Agentgateway",
            "tools": [{"target": "echo", "tool": "echo", "permission": "echo.read"}],
        }
    ]
    agent = model["agents"][0]
    assert agent["agent_id"] == "alpha1"
    assert agent["agent_name"] == "Alpha One"
    assert agent["roles"] == ["executor"]
    assert agent["target"] == "echo"
    assert agent["permissions"] == ["echo.read", "echo.write"]
    assert agent["tool_rules"] == [{"target": "echo", "tool": "echo", "permission": "echo.read"}]
    assert agent["paperclip_agent_id"] == "00000000-0000-4000-8000-000000000001"
    assert agent["legacy_compat"] is True
    assert agent["identity"] == {
        **shared(),
        "executor_role": "executor",
        "service_targets": realm["service_targets"],
        "tool_rules": agent["tool_rules"],
    }

    multi = copy.deepcopy(legacy)
    multi["initial_agents"].append(
        {"agent_id": "beta1", "agent_name": "Beta One", "target": "build"}
    )
    multi["agent_identity"]["service_targets"].append(
        {
            "name": "build",
            "serviceAudience": "svc-build",
            "scope": "target:build",
            "permissions": ["build.read"],
        }
    )
    multi["agent_identity"]["tool_rules"] = [
        {"target": "echo", "tool": "echo", "permission": "echo.read"},
        {"target": "build", "tool": "build", "permission": "build.read"},
    ]
    multi_model = REALMS.normalize_inventory(multi)
    agents = {a["agent_id"]: a for a in multi_model["agents"]}
    assert agents["alpha1"]["roles"] == ["executor", "executor-echo"]
    assert agents["beta1"]["roles"] == ["executor", "executor-build"]
    role_names = {r["name"] for r in multi_model["realms"][0]["roles"]}
    assert role_names == {"executor", "executor-echo", "executor-build"}
    assert agents["alpha1"]["tool_rules"] == [
        {"target": "echo", "tool": "echo", "permission": "echo.read"}
    ]
    assert agents["beta1"]["tool_rules"] == [
        {"target": "build", "tool": "build", "permission": "build.read"}
    ]

    # Legacy invalid inputs still fail before any mutation.
    bad = copy.deepcopy(legacy)
    bad["initial_agents"][0]["target"] = "missing"
    expect_fail(bad, "unknown service target")
    bad = copy.deepcopy(legacy)
    bad["agent_identity"]["tool_rules"] = [
        {"target": "echo", "tool": "echo", "permission": "echo.write"}
    ]
    # echo.write is mapped to echo, so this is valid legacy input.
    REALMS.normalize_inventory(bad)
    bad["agent_identity"]["tool_rules"] = [
        {"target": "missing", "tool": "echo", "permission": "echo.read"}
    ]
    expect_fail(bad, "unknown target")


def test_role_derived_grant_union_and_revocation():
    doc = documented_example()
    realm = doc["keycloak_realms"][0]
    realm["roles"].append(
        {
            "name": "echo_writer",
            "description": "Echo write access",
            "tools": [{"target": "echo", "tool": "echo_write", "permission": "echo.write"}],
        }
    )
    realm["agents"][0]["roles"] = ["executor", "echo_reader", "echo_writer"]
    model = REALMS.normalize_inventory(doc)
    agent = model["agents"][0]
    assert agent["tool_rules"] == [
        {"target": "echo", "tool": "echo", "permission": "echo.read"},
        {"target": "echo", "tool": "echo_write", "permission": "echo.write"},
    ]
    assert agent["permissions"] == ["echo.read", "echo.write"]

    # Removing a role revokes both its rule and its permission derivation.
    doc["keycloak_realms"][0]["agents"][0]["roles"] = ["executor", "echo_reader"]
    model = REALMS.normalize_inventory(doc)
    agent = model["agents"][0]
    assert agent["tool_rules"] == [
        {"target": "echo", "tool": "echo", "permission": "echo.read"}
    ]
    assert agent["permissions"] == ["echo.read"]

    # Empty additional roles are allowed alongside a granting role, but an
    # agent left with no grant at all fails closed.
    doc["keycloak_realms"][0]["roles"].append({"name": "empty_role"})
    doc["keycloak_realms"][0]["agents"][0]["roles"] = [
        "executor",
        "empty_role",
        "echo_reader",
    ]
    assert REALMS.normalize_inventory(doc)["agents"][0]["tool_rules"] == [
        {"target": "echo", "tool": "echo", "permission": "echo.read"}
    ]
    doc["keycloak_realms"][0]["agents"][0]["roles"] = ["executor", "empty_role"]
    expect_fail(doc, "no role-derived tool grant")


def test_invalid_declarative_inputs_fail():
    base = documented_example()

    def mutate(fn):
        doc = copy.deepcopy(base)
        fn(doc)
        return doc

    cases = [
        (lambda d: d["keycloak_realms"].append(copy.deepcopy(d["keycloak_realms"][0])), "duplicate realm"),
        (lambda d: d["keycloak_realms"][1]["agents"].append({"agent_id": "alpha1", "target": "echo", "roles": ["executor"]}), "already appears"),
        (lambda d: d["keycloak_realms"][0]["roles"].append({"name": "executor"}), "duplicate role"),
        (lambda d: d["keycloak_realms"][0]["service_targets"].append({"name": "echo", "serviceAudience": "x", "scope": "target:x", "permissions": ["x"]}), "duplicate service target"),
        (lambda d: d["keycloak_realms"][0]["agents"][0]["roles"].append("missing_role"), "unknown role"),
        (lambda d: d["keycloak_realms"][0]["agents"][0]["roles"].append("echo_reader"), "duplicate role assignment"),
        (lambda d: d["keycloak_realms"][0]["agents"][0].__setitem__("roles", ["echo_reader"]), "execution role"),
        (lambda d: d["keycloak_realms"][0].__setitem__("execution_role", "boss"), "must be declared in roles"),
        (lambda d: d["keycloak_realms"][0]["agents"][0].__setitem__("target", "missing"), "unknown service target"),
        (lambda d: d["keycloak_realms"][0]["roles"][1]["tools"].append({"target": "missing", "tool": "x", "permission": "x.read"}), "unknown service target"),
        (lambda d: d["keycloak_realms"][0]["roles"][1]["tools"].append({"target": "echo", "tool": "x", "permission": "missing.read"}), "not mapped to target"),
        (lambda d: d["keycloak_realms"][0]["roles"][1]["tools"].append({"target": "echo", "tool": "echo", "permission": "echo.read"}), "duplicate tool rule"),
        (lambda d: d["keycloak_realms"][0]["agents"][0].__setitem__("roles", ["executor"]), "no role-derived tool grant"),
        (lambda d: d.__setitem__("keycloak_realms", []), "non-empty list"),
        (lambda d: d["agent_identity"].__setitem__("claim_namespace", "bad namespace"), "safe identifier"),
        (lambda d: d["keycloak_realms"][0].__setitem__("extra", True), "unknown field"),
        (lambda d: d["keycloak_realms"][0]["agents"][0].__setitem__("roles", []), "must assign at least"),
        (lambda d: d["keycloak_realms"][0].__setitem__("roles", [{"name": "only_empty"}]), "must be declared in roles"),
        (lambda d: d["keycloak_realms"].append({"name": "research", "execution_role": "executor", "service_targets": [], "roles": [{"name": "executor"}], "agents": []}), "duplicate realm"),
    ]
    for mutate_fn, fragment in cases:
        expect_fail(mutate(mutate_fn), fragment)

    # Cross-realm duplicate agent id with a colliding non-execution role name.
    cross = mutate(
        lambda d: d["keycloak_realms"][1].__setitem__(
            "agents",
            [{"agent_id": "alpha1", "target": "echo", "roles": ["executor", "echo_reader"]}],
        )
    )
    expect_fail(cross, "already appears")

    # Cross-target grant on a separately assigned role fails for an echo agent.
    cross_target = mutate(
        lambda d: (
            d["keycloak_realms"][0]["service_targets"].append(
                {
                    "name": "build",
                    "serviceAudience": "svc-build",
                    "scope": "target:build",
                    "permissions": ["build.read"],
                }
            ),
            d["keycloak_realms"][0]["roles"].append(
                {
                    "name": "builder",
                    "tools": [{"target": "build", "tool": "build", "permission": "build.read"}],
                }
            ),
            d["keycloak_realms"][0]["agents"][0]["roles"].append("builder"),
        )
    )
    expect_fail(cross_target, "outside the agent's fixed target")

    # Conflicting legacy fields must not be mixed into a declarative inventory.
    for field, value, fragment in (
        ("keycloak_realm", "paperclip", "keycloak_realm"),
        ("initial_agents", [{"agent_id": "x", "target": "echo"}], "initial_agents"),
    ):
        conflict = mutate(lambda d: d.__setitem__(field, value))
        expect_fail(conflict, "cannot be combined with legacy enrollment field(s)")
        expect_fail(conflict, fragment)
    for field, value in (
        ("executor_role", "executor"),
        ("service_targets", [{"name": "echo", "serviceAudience": "svc-echo", "scope": "target:echo", "permissions": ["echo.read"]}]),
        ("tool_rules", [{"target": "echo", "tool": "echo", "permission": "echo.read"}]),
    ):
        conflict = mutate(lambda d: d["agent_identity"].__setitem__(field, value))
        expect_fail(conflict, f"agent_identity.{field}")

    # Repeated role names and repeated target names across realms are allowed.
    repeated = REALMS.normalize_inventory(base)
    assert [r["roles"][1]["name"] for r in repeated["realms"]] == ["echo_reader", "echo_reader"]
    assert [r["service_targets"][0]["name"] for r in repeated["realms"]] == ["echo", "echo"]

    # Conflicting permissions assigned to the same tool by two roles fail.
    conflict_perm = mutate(
        lambda d: (
            d["keycloak_realms"][0]["roles"].append(
                {
                    "name": "echo_writer",
                    "tools": [{"target": "echo", "tool": "echo", "permission": "echo.write"}],
                }
            ),
            d["keycloak_realms"][0]["agents"][0]["roles"].append("echo_writer"),
        )
    )
    expect_fail(conflict_perm, "conflicting permissions")


def test_cli_fails_closed_before_output():
    script = ROOT / "roles/podman_environment/files/normalize_realms.py"
    valid = documented_example()
    encoded = base64.b64encode(json.dumps(valid).encode()).decode()
    result = subprocess.run(
        [sys.executable, str(script), "--inventory-b64", encoded],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stderr
    assert result.stderr == ""
    assert result.stdout.startswith("realms_normalization=ok ")
    parsed = json.loads(result.stdout.splitlines()[0][len("realms_normalization=ok "):])
    assert parsed["legacy"] is False

    invalid = copy.deepcopy(valid)
    invalid["keycloak_realms"][0]["agents"][0]["roles"] = ["executor"]
    bad_encoded = base64.b64encode(json.dumps(invalid).encode()).decode()
    result = subprocess.run(
        [sys.executable, str(script), "--inventory-b64", bad_encoded],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert result.stdout.strip() == ""
    assert "realms_normalization=fail" in result.stderr
    assert "no role-derived tool grant" in result.stderr


def test_single_file_script_transfer_matches_sibling_layout():
    source = ROOT / "roles/podman_environment/files/normalize_realms.py"
    declarative = documented_example()
    legacy = {
        "keycloak_realm": "paperclip",
        "initial_agents": [
            {
                "agent_id": "alpha1",
                "agent_name": "Alpha One",
                "target": "echo",
                "paperclip_agent_id": "00000000-0000-4000-8000-000000000001",
            }
        ],
        "agent_identity": {
            **shared(),
            "executor_role": "executor",
            "service_targets": [
                {
                    "name": "echo",
                    "serviceAudience": "svc-echo",
                    "scope": "target:echo",
                    "permissions": ["echo.read", "echo.write"],
                }
            ],
            "tool_rules": [],
        },
    }
    legacy_without_agents = {
        "keycloak_realm": "paperclip",
        "agent_identity": {
            **shared(),
            "executor_role": "executor",
            "service_targets": legacy["agent_identity"]["service_targets"],
        },
    }
    with tempfile.TemporaryDirectory() as transferred_dir, tempfile.TemporaryDirectory() as working_dir:
        transferred = Path(transferred_dir) / "normalize_realms.py"
        shutil.copy2(source, transferred)
        assert sorted(p.name for p in Path(transferred_dir).iterdir()) == ["normalize_realms.py"]
        for label, inventory, expected_legacy in (
            ("declarative", declarative, False),
            ("legacy-agents", legacy, True),
            ("legacy-targets", legacy_without_agents, True),
        ):
            encoded = base64.b64encode(json.dumps(inventory).encode()).decode()
            result = subprocess.run(
                [sys.executable, str(transferred), "--inventory-b64", encoded],
                cwd=working_dir,
                capture_output=True,
                text=True,
            )
            assert result.returncode == 0, (label, result.stderr)
            assert result.stderr == ""
            lines = result.stdout.splitlines()
            assert len(lines) == 1 and lines[0].startswith("realms_normalization=ok "), (label, lines)
            parsed = json.loads(lines[0][len("realms_normalization=ok "):])
            assert parsed == json.loads(json.dumps(REALMS.normalize_inventory(inventory)))
            assert parsed["legacy"] is expected_legacy

        invalid = copy.deepcopy(legacy)
        invalid["agent_identity"]["tool_rules"] = [
            {"target": "missing", "tool": "echo", "permission": "echo.read"}
        ]
        bad_encoded = base64.b64encode(json.dumps(invalid).encode()).decode()
        result = subprocess.run(
            [sys.executable, str(transferred), "--inventory-b64", bad_encoded],
            cwd=working_dir,
            capture_output=True,
            text=True,
        )
        assert result.returncode != 0
        assert result.stdout.strip() == ""
        assert "realms_normalization=fail" in result.stderr
        assert "unknown target" in result.stderr


def test_ansible_validation_precedes_mutation_and_roles_loop():
    install = yaml.safe_load((ROOT / "playbooks/install.yml").read_text(encoding="utf-8"))
    play = install[0]
    pre_names = [t.get("name") for t in play["pre_tasks"]]
    task_names = [t.get("name") for t in play["tasks"]]
    validation_index = pre_names.index(
        "Normalize and validate the Keycloak realm, role and agent schema before any host change"
    )
    assert validation_index > pre_names.index("Require a valid lock")
    assert validation_index < len(pre_names) - 1 or task_names
    assert task_names[0] == "Create service users"
    assert pre_names.index("Require a valid realm, role and agent inventory before any host change") > validation_index
    assert pre_names.index("Record the normalized Keycloak realm, role and agent model") > validation_index

    keycloak_tasks = yaml.safe_load(
        (ROOT / "roles/keycloak/tasks/main.yml").read_text(encoding="utf-8")
    )
    kc_names = [t.get("name") for t in keycloak_tasks if isinstance(t, dict)]
    norm_idx = kc_names.index(
        "Normalize and validate the Keycloak realm, role and agent schema before any Keycloak change"
    )
    assert norm_idx < kc_names.index("Create each declared Keycloak realm")
    assert norm_idx < kc_names.index("Create the Keycloak working directory")
    create_realm = next(t for t in keycloak_tasks if t.get("name") == "Create each declared Keycloak realm")
    assert create_realm["loop"] == "{{ keycloak_realms_model.realms }}"
    create_roles = next(t for t in keycloak_tasks if t.get("name") == "Create or reconcile each declared Keycloak realm role")
    assert "subelements('roles')" in create_roles["loop"]
    assert "keycloak_realms_model" in create_roles["loop"]
    lifetimes = next(t for t in keycloak_tasks if t.get("name") == "Configure token lifetimes for each declared realm")
    assert lifetimes["loop"] == "{{ keycloak_realms_model.realms }}"
    kc_text = (ROOT / "roles/keycloak/tasks/main.yml").read_text(encoding="utf-8")
    assert "realm: \"{{ keycloak_realm }}\"" not in kc_text

    podman_text = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "normalize_realms.py" in podman_text
    assert "keycloak_realms_model" in podman_text


def main():
    test_documented_example_in_inventory_and_configuration()
    test_legacy_compatibility_equivalent_model()
    test_role_derived_grant_union_and_revocation()
    test_invalid_declarative_inputs_fail()
    test_cli_fails_closed_before_output()
    test_single_file_script_transfer_matches_sibling_layout()
    test_ansible_validation_precedes_mutation_and_roles_loop()
    print("declarative_realms_schema_tests=pass")


if __name__ == "__main__":
    main()
