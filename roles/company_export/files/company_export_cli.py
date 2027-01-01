#!/usr/bin/env python3
"""Run company_export_bootstrap with secret files and sanitized failure output.

The Ansible role stages the git token and resolved vault values into root-only
files and passes only their paths here, so no secret appears on the command
line or in the task environment. Output and errors are sanitized before being
printed so a failed validation can be reported safely.
"""
import base64
import contextlib
import importlib.util
import io
import json
import os
import shutil
import sys

REDACTIONS = []


def _redact(text):
    out = str(text)
    for value in REDACTIONS:
        if isinstance(value, str) and value:
            out = out.replace(value, "[redacted]")
    return out


def _fail(message):
    print("company_export: " + _redact(message), file=sys.stderr)
    raise SystemExit(2)


def _read_secret_file(path, label):
    try:
        with open(path, encoding="utf-8") as fh:
            value = fh.read().strip()
    except OSError as exc:
        _fail(f"{label} could not be read: {exc.strerror or exc}")
    if not value:
        _fail(f"{label} is empty")
    return value


def _read_json_file(path, label):
    try:
        with open(path, encoding="utf-8") as fh:
            value = json.load(fh)
    except OSError as exc:
        _fail(f"{label} could not be read: {exc.strerror or exc}")
    except ValueError:
        _fail(f"{label} must be valid JSON")
    if not isinstance(value, dict):
        _fail(f"{label} must contain a JSON object")
    return value


def _extract_option(argv, name):
    result = []
    value = ""
    index = 0
    while index < len(argv):
        arg = argv[index]
        if arg == name:
            if index + 1 >= len(argv):
                _fail(f"{name} requires a value")
            value = argv[index + 1]
            index += 2
            continue
        if arg.startswith(name + "="):
            value = arg.split("=", 1)[1]
            index += 1
            continue
        result.append(arg)
        index += 1
    return result, value


def main():
    argv = list(sys.argv[1:])
    argv, core_script = _extract_option(argv, "--core")
    argv, git_token_file = _extract_option(argv, "--git-token-file")
    argv, vault_values_file = _extract_option(argv, "--vault-values-file")
    if not core_script:
        _fail("--core is required")
    if not os.path.isfile(core_script):
        _fail("company export bootstrap script does not exist")
    if shutil.which("git") is None:
        _fail("git executable is required on the target host to fetch the pinned company export package")

    if git_token_file:
        git_token = _read_secret_file(git_token_file, "company export git token file")
        REDACTIONS.append(git_token)
        REDACTIONS.append(
            base64.b64encode(("x-access-token:" + git_token).encode("utf-8")).decode("ascii")
        )
        os.environ["COMPANY_EXPORT_GIT_TOKEN"] = git_token
    if vault_values_file:
        vault_values = _read_json_file(vault_values_file, "company export vault values file")
        for value in vault_values.values():
            if isinstance(value, str) and value:
                REDACTIONS.append(value)
        vault_b64 = base64.b64encode(json.dumps(vault_values).encode("utf-8")).decode("ascii")
        REDACTIONS.append(vault_b64)
        os.environ["COMPANY_EXPORT_VAULT_VALUES_B64"] = vault_b64

    token_file, _ = _extract_option(list(argv), "--token-file")
    if token_file:
        try:
            with open(token_file, encoding="utf-8") as fh:
                token_value = json.load(fh).get("token")
            if isinstance(token_value, str) and token_value:
                REDACTIONS.append(token_value)
        except Exception:
            pass

    spec = importlib.util.spec_from_file_location("company_export_bootstrap", core_script)
    module = importlib.util.module_from_spec(spec)
    sys.modules["company_export_bootstrap"] = module
    spec.loader.exec_module(module)
    sys.argv = ["company_export_bootstrap.py"] + argv

    out = io.StringIO()
    err = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            module.main()
    except SystemExit as exc:
        if exc.code is None:
            code = 0
        elif isinstance(exc.code, int):
            code = exc.code
        else:
            err.write(str(exc.code) + "\n")
            code = 2
    except Exception as exc:  # noqa: BLE001
        err.write(f"company_export: unexpected error: {type(exc).__name__}: {exc}\n")
        code = 2

    stdout_text = _redact(out.getvalue())
    stderr_text = _redact(err.getvalue())
    auth_hints = (
        "Authentication failed",
        "could not read Username",
        "Repository not found",
        "Permission to",
        "403",
        "401",
    )
    if (
        stderr_text
        and any(hint in stderr_text for hint in auth_hints)
        and "company_export_github_token" not in stderr_text
    ):
        stderr_text = (
            stderr_text.rstrip()
            + " (check that company_export_github_token can read the private export repository)\n"
        )
    if stdout_text:
        sys.stdout.write(stdout_text)
    if stderr_text:
        sys.stderr.write(stderr_text)
    raise SystemExit(code)


if __name__ == "__main__":
    main()
