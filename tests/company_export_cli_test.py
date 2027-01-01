#!/usr/bin/env python3
"""Tests for the company export secret-file wrapper and role wiring (REYA-578)."""
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
WRAPPER = ROOT / "roles/company_export/files/company_export_cli.py"

FAKE_BOOTSTRAP = r'''
import base64
import json
import os
import sys


def main():
    print("args=" + " ".join(sys.argv[1:]))
    print("token_set=" + str(bool(os.environ.get("COMPANY_EXPORT_GIT_TOKEN", ""))))
    print("token_len=" + str(len(os.environ.get("COMPANY_EXPORT_GIT_TOKEN", ""))))
    raw = os.environ.get("COMPANY_EXPORT_VAULT_VALUES_B64", "")
    if raw:
        parsed = json.loads(base64.b64decode(raw).decode("utf-8"))
        print("vault_keys=" + ",".join(sorted(parsed)))
    if "--fail" in sys.argv:
        sys.stderr.write(
            "company_export: pinned checkout failed: fatal: Authentication failed for "
            "'https://github.com/example/private' " + os.environ.get("COMPANY_EXPORT_GIT_TOKEN", "") + "\n"
        )
        raise SystemExit(2)
    if "--crash" in sys.argv:
        raise RuntimeError(
            "boom " + os.environ.get("COMPANY_EXPORT_GIT_TOKEN", "") + " " + raw
        )
'''


def _run(args, timeout=30):
    return subprocess.run(
        [sys.executable, str(WRAPPER)] + args,
        text=True,
        capture_output=True,
        timeout=timeout,
    )


def test_wrapper_reads_secret_files_redacts_output_and_adds_auth_hint():
    git_token = "ghp_" + "S" * 36
    board_token = "board-" + "Z" * 20
    secret_value = "vault-secret-" + "Q" * 20
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        fake = tmp / "fake_bootstrap.py"
        fake.write_text(FAKE_BOOTSTRAP, encoding="utf-8")
        git_token_file = tmp / "git-token"
        git_token_file.write_text(git_token + "\n", encoding="utf-8")
        vault_file = tmp / "vault-values.json"
        vault_file.write_text(json.dumps({"example_token": secret_value}), encoding="utf-8")
        board_file = tmp / "board-token.json"
        board_file.write_text(json.dumps({"token": board_token}), encoding="utf-8")
        base_args = [
            "--core", str(fake),
            "--git-token-file", str(git_token_file),
            "--vault-values-file", str(vault_file),
            "--phase", "plan",
            "--token-file", str(board_file),
            "--company-name", "Chosen Cooperative",
        ]
        result = _run(base_args)
        assert result.returncode == 0, result.stderr
        assert "token_set=True" in result.stdout
        assert f"token_len={len(git_token)}" in result.stdout
        assert "vault_keys=example_token" in result.stdout
        assert "--phase plan" in result.stdout
        assert "--company-name Chosen Cooperative" in result.stdout
        assert "--core" not in result.stdout
        assert "--git-token-file" not in result.stdout
        assert "--vault-values-file" not in result.stdout
        for value in (git_token, board_token, secret_value):
            assert value not in result.stdout
            assert value not in result.stderr

        failed = _run(base_args + ["--fail"])
        assert failed.returncode == 2
        assert "[redacted]" in failed.stderr
        assert "Authentication failed" in failed.stderr
        assert "company_export_github_token can read the private export repository" in failed.stderr
        for value in (git_token, board_token, secret_value):
            assert value not in failed.stderr

        crashed = _run(base_args + ["--crash"])
        assert crashed.returncode == 2
        assert "unexpected error" in crashed.stderr
        assert "[redacted]" in crashed.stderr
        for value in (git_token, board_token, secret_value):
            assert value not in crashed.stderr
        vault_b64 = result.stdout  # already checked not to leak secrets
        assert secret_value not in vault_b64

        missing = _run([
            "--core", str(fake),
            "--git-token-file", str(tmp / "absent-token"),
            "--phase", "plan",
        ])
        assert missing.returncode == 2
        assert "could not be read" in missing.stderr

        empty = tmp / "empty-token"
        empty.write_text("\n", encoding="utf-8")
        empty_result = _run([
            "--core", str(fake),
            "--git-token-file", str(empty),
            "--phase", "plan",
        ])
        assert empty_result.returncode == 2
        assert "is empty" in empty_result.stderr


def _find_named_task(node, target):
    if isinstance(node, dict):
        if node.get("name") == target:
            return node
        for value in node.values():
            found = _find_named_task(value, target)
            if found is not None:
                return found
    elif isinstance(node, list):
        for item in node:
            found = _find_named_task(item, target)
            if found is not None:
                return found
    return None


def test_role_passes_only_secret_file_paths_and_surfaces_errors():
    tasks = yaml.safe_load(
        (ROOT / "roles/company_export/tasks/main.yml").read_text(encoding="utf-8")
    )
    defaults = yaml.safe_load(
        (ROOT / "roles/company_export/defaults/main.yml").read_text(encoding="utf-8")
    )
    assert defaults["company_export_git_token_file"] == "{{ company_export_work_dir }}/git-token"
    assert defaults["company_export_vault_values_file"] == "{{ company_export_work_dir }}/vault-values.json"

    plan_task = _find_named_task(
        tasks, "Validate the pinned company export package and compute required bindings"
    )
    assert plan_task is not None
    assert not plan_task.get("no_log")
    plan_cmd = plan_task["ansible.builtin.script"]["cmd"]
    assert "company_export_cli.py" in plan_cmd
    assert "--core {{ company_export_work_dir }}/company_export_bootstrap.py" in plan_cmd
    assert "--git-token-file {{ company_export_git_token_file }}" in plan_cmd
    assert '--secret-bindings-b64 "{{ (company_export_secret_bindings | default({})) | to_json | b64encode }}"' in plan_cmd
    assert '--agent-bindings-b64 "{{ (company_export_agent_bindings | default({})) | to_json | b64encode }}"' in plan_cmd
    assert "COMPANY_EXPORT_GIT_TOKEN" not in plan_cmd
    assert "environment" not in plan_task

    apply_task = _find_named_task(tasks, "Apply the pinned structure-only company export")
    assert apply_task is not None
    assert not apply_task.get("no_log")
    apply_cmd = apply_task["ansible.builtin.script"]["cmd"]
    assert "company_export_cli.py" in apply_cmd
    assert "--core {{ company_export_work_dir }}/company_export_bootstrap.py" in apply_cmd
    assert "--git-token-file {{ company_export_git_token_file }}" in apply_cmd
    assert "--vault-values-file {{ company_export_vault_values_file }}" in apply_cmd
    assert "COMPANY_EXPORT_VAULT_VALUES_B64" not in apply_cmd
    assert "environment" not in apply_task

    stage_task = _find_named_task(tasks, "Stage the company export bootstrap script")
    assert stage_task is not None
    assert stage_task["ansible.builtin.copy"]["src"] == "{{ role_path }}/files/company_export_bootstrap.py"
    assert stage_task["ansible.builtin.copy"]["dest"] == "{{ company_export_work_dir }}/company_export_bootstrap.py"
    token_task = _find_named_task(tasks, "Write the company export git token staging file")
    assert token_task is not None and token_task.get("no_log") is True
    assert token_task["ansible.builtin.copy"]["mode"] == "0600"
    vault_task = _find_named_task(tasks, "Write the company export vault values staging file")
    assert vault_task is not None and vault_task.get("no_log") is True
    assert vault_task["ansible.builtin.copy"]["mode"] == "0600"
    assert _find_named_task(tasks, "Remove the company export secret staging files") is not None


def test_role_passes_every_required_bootstrap_argument_in_plan_and_apply():
    bootstrap = (ROOT / "roles/company_export/files/company_export_bootstrap.py").read_text(encoding="utf-8")
    required = re.findall(r'add_argument\("(--[a-z0-9-]+)"[^\n]*required=True\)', bootstrap)
    assert "--company-name" in required and "--work-dir" in required
    tasks = yaml.safe_load(
        (ROOT / "roles/company_export/tasks/main.yml").read_text(encoding="utf-8")
    )
    for task_name in (
        "Validate the pinned company export package and compute required bindings",
        "Apply the pinned structure-only company export",
    ):
        task = _find_named_task(tasks, task_name)
        assert task is not None
        cmd = task["ansible.builtin.script"]["cmd"]
        for option in required:
            assert option in cmd, f"{task_name} is missing required {option}"


def main():
    tests = [
        (name, fn)
        for name, fn in sorted(globals().items())
        if name.startswith("test_") and callable(fn)
    ]
    assert tests, "no company export CLI tests discovered"
    failed = []
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failed.append(name)
            print(f"FAIL company_export_cli_test.{name}: {type(exc).__name__}: {exc}")
        else:
            print(f"PASS company_export_cli_test.{name}")
    if failed:
        raise SystemExit(f"company_export_cli_test: {len(failed)} failed: {', '.join(failed)}")
    print(f"company_export_cli_test=pass tests={len(tests)}")


if __name__ == "__main__":
    main()
