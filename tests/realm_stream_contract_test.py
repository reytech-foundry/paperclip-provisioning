#!/usr/bin/env python3
"""Regression checks for shadowed realm-normalization streams under Ansible become."""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "roles/podman_environment/files/normalize_realms.py"
MARKER = "realms_normalization=ok "
SSH_CLOSE = "Shared connection to 192.241.254.168 closed.\r\n"

SITES = (
    (
        "playbooks/install.yml",
        "Require a valid realm, role and agent inventory before any host change",
        "Record the normalized Keycloak realm, role and agent model",
        "install_realms_validation",
    ),
    (
        "playbooks/verify.yml",
        "Require a valid realm, role and agent inventory for verification",
        "Record the normalized Keycloak realm, role and agent model for verification",
        "verify_realms_validation",
    ),
    (
        "roles/keycloak/tasks/main.yml",
        "Require valid Keycloak realm, role and agent declarations before any Keycloak change",
        "Record the normalized Keycloak realm model in this role",
        "keycloak_role_realms_validation",
    ),
    (
        "roles/podman_environment/tasks/main.yml",
        "Require valid Keycloak realm, role and agent declarations before enrollment changes",
        "Record the normalized Keycloak realm model for enrollment",
        "podman_environment_realms_validation",
    ),
)


def jinja_env():
    env = Environment()
    env.filters["from_json"] = json.loads
    env.filters["regex_replace"] = lambda value, pattern, replacement="": re.sub(
        pattern, replacement, str(value)
    )
    env.tests["match"] = lambda value, pattern: re.match(pattern, str(value)) is not None
    return env


def evaluate(expression, variables):
    text = str(expression).strip()
    if text.startswith("{{") and text.endswith("}}"):
        text = text[2:-2].strip()
    return jinja_env().compile_expression(text)(**variables)


def find_task(path, name):
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    pending = [document]
    while pending:
        node = pending.pop()
        if isinstance(node, dict):
            if node.get("name") == name:
                return node
            pending.extend(node.values())
        elif isinstance(node, list):
            pending.extend(node)
    raise AssertionError(f"task not found in {path}: {name}")


def normalized_input():
    inventory = yaml.safe_load((ROOT / "inventory.example.yml").read_text(encoding="utf-8"))
    variables = inventory["all"]["vars"]
    return {
        "keycloak_realm": variables["keycloak_realm"],
        "agent_identity": variables["agent_identity"],
        "initial_agents": variables["initial_agents"],
    }


def run_normalizer(document):
    encoded = base64.b64encode(json.dumps(document).encode("utf-8")).decode("ascii")
    return subprocess.run(
        [sys.executable, str(SCRIPT), "--inventory-b64", encoded],
        capture_output=True,
        text=True,
    )


def assert_contract():
    success = run_normalizer(normalized_input())
    assert success.returncode == 0, success.stderr
    assert success.stderr == "", success.stderr
    lines = success.stdout.splitlines()
    assert len(lines) == 1, lines
    assert lines[0].startswith(MARKER), lines[0]
    model = json.loads(lines[0][len(MARKER):])

    invalid = normalized_input()
    invalid["keycloak_realm"] = "../bad realm"
    failure = run_normalizer(invalid)
    assert failure.returncode != 0
    assert failure.stdout == ""
    assert "realms_normalization=fail " in failure.stderr
    return success.stdout, failure.stderr, model


def merged_result(rc, output):
    return {"rc": rc, "stdout": output.replace("\n", "\r\n"), "stderr": SSH_CLOSE}


def local_result(rc, output):
    return {"rc": rc, "stdout": output, "stderr": ""}


def conditions_for(path, assert_name):
    assert_task = find_task(path, assert_name)
    conditions = assert_task["ansible.builtin.assert"]["that"]
    if isinstance(conditions, str):
        return [conditions]
    return conditions


def assert_sites_accept(result, expected_model):
    for relative, assert_name, record_name, variable in SITES:
        path = ROOT / relative
        variables = {variable: result}
        for condition in conditions_for(path, assert_name):
            assert evaluate(condition, variables) is True, (relative, condition, result)
        record = find_task(path, record_name)["ansible.builtin.set_fact"]["keycloak_realms_model"]
        assert evaluate(record, variables) == expected_model, relative


def assert_sites_reject(result):
    for relative, assert_name, _, variable in SITES:
        path = ROOT / relative
        results = [evaluate(condition, {variable: result}) for condition in conditions_for(path, assert_name)]
        assert not all(results), (relative, result)


def run_ansible(results, expected_model=None, expect_failure=False):
    ansible_playbook = shutil.which("ansible-playbook")
    assert ansible_playbook, "ansible-playbook is required for host-free checks"
    variables = {}
    tasks = []
    for relative, assert_name, record_name, variable in SITES:
        path = ROOT / relative
        variables[variable] = results[variable]
        assert_task = dict(find_task(path, assert_name))
        assert_task.pop("when", None)
        tasks.append(assert_task)
        if record_name is None:
            continue
        record_task = dict(find_task(path, record_name))
        record_task.pop("when", None)
        tasks.append(record_task)
        tasks.append(
            {
                "name": f"Expose {variable}",
                "ansible.builtin.debug": {
                    "msg": f"MODEL-{variable}="
                    + "{{ keycloak_realms_model | to_json | b64encode }}"
                },
            }
        )
    play = [{"hosts": "localhost", "connection": "local", "gather_facts": False, "vars": variables, "tasks": tasks}]
    with tempfile.TemporaryDirectory() as td:
        (Path(td) / "ansible.cfg").write_text(
            "[defaults]\ninterpreter_python = auto_silent\n", encoding="utf-8"
        )
        playbook = Path(td) / "play.yml"
        playbook.write_text(yaml.safe_dump(play, sort_keys=False), encoding="utf-8")
        env = dict(os.environ)
        env["ANSIBLE_NOCOLOR"] = "1"
        env["ANSIBLE_CONFIG"] = str(Path(td) / "ansible.cfg")
        result = subprocess.run(
            [ansible_playbook, str(playbook)],
            cwd=td,
            env=env,
            capture_output=True,
            text=True,
        )
    if expect_failure:
        assert result.returncode != 0, result.stdout
        assert "Keycloak realm inventory validation failed" in (result.stdout + result.stderr)
        return
    assert result.returncode == 0, (result.stdout, result.stderr)
    for relative, _, record_name, variable in SITES:
        if record_name is None:
            continue
        match = re.search(rf"MODEL-{re.escape(variable)}=([A-Za-z0-9+/=]+)", result.stdout)
        assert match, (variable, result.stdout)
        parsed = json.loads(base64.b64decode(match.group(1)).decode("utf-8"))
        assert parsed == expected_model, (relative, parsed)


def main():
    stdout, failure_output, model = assert_contract()

    # Documented remote-controller flow under become: PTY merges stderr into stdout,
    # leaving only SSH's close message in stderr and CRLF line endings.
    merged = merged_result(0, stdout)
    assert_sites_accept(merged, model)
    # Local/non-PTY execution keeps the same single-line marker + JSON contract.
    local = local_result(0, stdout)
    assert_sites_accept(local, model)

    merged_vars = {site[3]: merged for site in SITES}
    local_vars = {site[3]: local for site in SITES}
    run_ansible(merged_vars, expected_model=model)
    run_ansible(local_vars, expected_model=model)

    # Fail-closed behavior in the merged-stream condition.
    failure = merged_result(2, failure_output)
    assert_sites_reject(failure)
    assert_sites_reject(merged_result(0, stdout.replace(MARKER, "realms_normalization=wrong ")))
    run_ansible({site[3]: failure for site in SITES}, expect_failure=True)

    # A success marker with an invalid model still fails extraction before use.
    corrupt = merged_result(0, "realms_normalization=ok not-json\r\n")
    for relative, assert_name, record_name, variable in SITES:
        path = ROOT / relative
        variables = {variable: corrupt}
        for condition in conditions_for(path, assert_name):
            assert evaluate(condition, variables) is True, relative
        record = find_task(path, record_name)["ansible.builtin.set_fact"]["keycloak_realms_model"]
        try:
            evaluate(record, variables)
        except Exception:
            pass
        else:
            raise AssertionError(f"corrupt model unexpectedly parsed: {relative}")
    print("realm_stream_contract=pass")


if __name__ == "__main__":
    main()
