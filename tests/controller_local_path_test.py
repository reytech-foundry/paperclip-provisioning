#!/usr/bin/env python3
"""Regression checks for controller-local file paths passed to ansible.builtin.script."""
import base64
import importlib.util
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
VALIDATOR = ROOT / "roles/podman_environment/files/validate_lock.py"
LOCK = ROOT / "components.lock.yml"


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def iter_script_tasks(node):
    if isinstance(node, dict):
        for key in ("ansible.builtin.script", "script"):
            if key in node:
                yield node, node[key]
        for value in node.values():
            yield from iter_script_tasks(value)
    elif isinstance(node, list):
        for item in node:
            yield from iter_script_tasks(item)


def script_cmd(definition):
    if isinstance(definition, str):
        return definition
    if isinstance(definition, dict):
        return definition.get("cmd")
    return None


def test_no_controller_local_file_arguments_in_script_tasks():
    files = sorted(
        list((ROOT / "playbooks").glob("*.yml"))
        + list((ROOT / "roles").glob("*/tasks/*.yml"))
        + list((ROOT / "roles").glob("*/handlers/*.yml"))
    )
    assert files, "no ansible task files found"
    checked = 0
    for path in files:
        if any(part.startswith(("geerlingguy.", "nginxinc.")) for part in path.parts):
            continue
        document = yaml.safe_load(path.read_text(encoding="utf-8"))
        for task, definition in iter_script_tasks(document):
            cmd = script_cmd(definition)
            assert isinstance(cmd, str) and cmd.strip(), (path, task.get("name"), definition)
            # The script module transfers only the leading script file. Every other
            # argument must refer to target-side paths or inline/base64 content.
            match = re.match(r"^\s*(?:\{\{.*?\}\}\S*|\S+)\s*(.*)$", cmd, re.S)
            assert match, (path, task.get("name"))
            arguments = match.group(1)
            assert "playbook_dir" not in arguments and "role_path" not in arguments, (
                path,
                task.get("name"),
                arguments,
            )
            checked += 1
    assert checked >= 20, checked


def test_validate_lock_accepts_inline_content_without_controller_path():
    lock_b64 = base64.b64encode(LOCK.read_bytes()).decode("ascii")
    with tempfile.TemporaryDirectory() as td:
        assert not (Path(td) / "components.lock.yml").exists()
        result = subprocess.run(
            [sys.executable, str(VALIDATOR), "--lock-b64", lock_b64],
            cwd=td,
            capture_output=True,
            text=True,
        )
    assert result.returncode == 0, result.stderr
    assert "lock_valid=ok" in result.stdout

    tampered = yaml.safe_load(LOCK.read_text(encoding="utf-8"))
    tampered["components"]["adapter"]["archive"].pop("sha256")
    bad_b64 = base64.b64encode(yaml.safe_dump(tampered).encode("utf-8")).decode("ascii")
    with tempfile.TemporaryDirectory() as td:
        result = subprocess.run(
            [sys.executable, str(VALIDATOR), "--lock-b64", bad_b64],
            cwd=td,
            capture_output=True,
            text=True,
        )
    assert result.returncode != 0
    assert "lock_invalid" in result.stderr

    result = subprocess.run(
        [sys.executable, str(VALIDATOR), "--lock-b64", "not-base64!"],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "lock_invalid" in result.stderr

    result = subprocess.run(
        [sys.executable, str(VALIDATOR), str(LOCK), "--lock-b64", lock_b64],
        capture_output=True,
        text=True,
    )
    assert result.returncode != 0
    assert "lock_invalid" in result.stderr


def test_verifiers_accept_inline_lock_content():
    verify_state = load_module("controller_path_verify_state", "scripts/verify_state.py")
    lock_b64 = base64.b64encode(LOCK.read_bytes()).decode("ascii")
    parsed = verify_state.load_lock(lock_b64=lock_b64)
    assert parsed["schema"] == "paperclip-provisioning-components/v1"
    assert verify_state.load_lock(path=str(LOCK)) == parsed
    for kwargs in ({"lock_b64": "not-base64!"}, {"lock_b64": base64.b64encode(b"[]").decode()}):
        try:
            verify_state.load_lock(**kwargs)
        except ValueError:
            pass
        else:
            raise AssertionError(f"malformed lock unexpectedly accepted: {kwargs}")

    verify_profile = load_module("controller_path_verify_profile_a", "scripts/verify_profile_a.py")
    assert verify_profile is not None


def test_playbooks_and_role_pass_lock_content_and_target_ca_path():
    install = (ROOT / "playbooks/install.yml").read_text(encoding="utf-8")
    verify = (ROOT / "playbooks/verify.yml").read_text(encoding="utf-8")
    role_tasks = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "--lock-b64" in install
    assert verify.count("--lock-b64") == 2
    assert verify.count("--staging-ca-file /run/paperclip/config/staging-ca-roots.pem") == 2
    assert "roles/podman_environment/files/staging-ca-roots.pem" not in verify
    assert "--lock-b64" in role_tasks
    assert "dest: \"{{ podman_environment_runtime_dir }}/config/staging-ca-roots.pem\"" in role_tasks


def main():
    test_no_controller_local_file_arguments_in_script_tasks()
    test_validate_lock_accepts_inline_content_without_controller_path()
    test_verifiers_accept_inline_lock_content()
    test_playbooks_and_role_pass_lock_content_and_target_ca_path()
    print("controller_local_path=pass")


if __name__ == "__main__":
    main()
