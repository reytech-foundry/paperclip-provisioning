#!/usr/bin/env python3
"""Host-free syntax and evaluation checks for Ansible assert expressions.

Uses invented identities and fixture values only.
"""
import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))
import disabled_features_test as DISABLED  # noqa: E402


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def compile_expression(expression):
    env = DISABLED.env
    for _ in range(20):
        try:
            return env.compile_expression(str(expression))
        except Exception as exc:  # noqa: BLE001 - Jinja raises TemplateAssertionError subclasses
            message = str(exc)
            filter_match = re.match(r"No filter named '([^']+)'", message)
            test_match = re.match(r"No test named '([^']+)'", message)
            if filter_match:
                env.filters.setdefault(filter_match.group(1), lambda value, *args, **kwargs: value)
                continue
            if test_match:
                env.tests.setdefault(test_match.group(1), lambda value, *args, **kwargs: True)
                continue
            raise


def iter_asserts(node):
    if isinstance(node, dict):
        block = node.get("ansible.builtin.assert")
        if isinstance(block, dict):
            yield node
        for value in node.values():
            yield from iter_asserts(value)
    elif isinstance(node, list):
        for item in node:
            yield from iter_asserts(item)


def assert_task_expr(ctx, expression):
    DISABLED.env.filters["dict2items"] = lambda value: [{"key": k, "value": v} for k, v in value.items()]
    DISABLED.env.tests["match"] = lambda value, pattern: re.match(pattern, str(value)) is not None
    return DISABLED.env.compile_expression(expression)(**ctx)


def task_passes(ctx, task):
    return all(assert_task_expr(ctx, expression) is True for expression in task["ansible.builtin.assert"]["that"])


def test_all_assert_expressions_compile_as_jinja():
    paths = sorted(ROOT.glob("roles/*/tasks/*.yml")) + sorted(ROOT.glob("playbooks/*.yml"))
    checked = 0
    for path in paths:
        for node in iter_asserts(load_yaml(path)):
            for expression in node["ansible.builtin.assert"].get("that") or []:
                try:
                    compile_expression(expression)
                except Exception as exc:  # noqa: BLE001
                    raise AssertionError(
                        f"{path.relative_to(ROOT)} task {node.get('name')!r} has invalid Jinja: {expression!r}: {exc}"
                    ) from exc
                checked += 1
    assert checked > 0


def test_governance_identity_token_assertions_enforce_distinct_non_empty_tokens():
    governance_model = {
        "enabled": True,
        "identities": [
            {"name": "reviewer", "token_env": "EXAMPLE_REVIEW_TOKEN", "token_vault": "example_review_token"},
            {"name": "writer", "token_env": "EXAMPLE_WRITE_TOKEN", "token_vault": "example_write_token"},
        ],
        "mcp_targets": [],
    }
    main_tasks = load_yaml(ROOT / "roles/agentgateway/tasks/main.yml")
    main_task = next(
        node
        for node in iter_asserts(main_tasks)
        if node.get("name") == "Require distinct, non-empty GitHub review governance identity tokens"
    )
    verify_task = next(
        node
        for node in iter_asserts(load_yaml(ROOT / "playbooks/verify.yml"))
        if node.get("name") == "Require distinct, non-empty GitHub review governance identity tokens for verification"
    )
    assert len(main_task["ansible.builtin.assert"]["that"]) == 3
    assert len(verify_task["ansible.builtin.assert"]["that"]) == 3

    def check(env_secrets):
        ctx = DISABLED.merged_context(
            "agentgateway",
            {
                "agentgateway_github_review_governance_model": governance_model,
                "agentgateway_github_review_governance_env_secrets": env_secrets,
            },
        )
        return task_passes(ctx, main_task), task_passes(ctx, verify_task)

    assert check({"EXAMPLE_REVIEW_TOKEN": "fixture-review-token", "EXAMPLE_WRITE_TOKEN": "fixture-write-token"}) == (True, True)
    assert check({"EXAMPLE_REVIEW_TOKEN": "fixture-review-token"}) == (False, False)
    assert check({"EXAMPLE_REVIEW_TOKEN": "fixture-review-token", "EXAMPLE_WRITE_TOKEN": ""}) == (False, False)
    assert check({"EXAMPLE_REVIEW_TOKEN": "fixture-shared-token", "EXAMPLE_WRITE_TOKEN": "fixture-shared-token"}) == (False, False)


def main():
    for fn in (
        test_all_assert_expressions_compile_as_jinja,
        test_governance_identity_token_assertions_enforce_distinct_non_empty_tokens,
    ):
        fn()
        print(f"PASS ansible_assert_jinja_test.{fn.__name__}")
    print("ansible_assert_jinja_test=pass")


if __name__ == "__main__":
    main()
