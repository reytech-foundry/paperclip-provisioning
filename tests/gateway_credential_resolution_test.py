#!/usr/bin/env python3
"""Host-free convention-based gateway credential resolution tests (REYA-579).

Uses invented aliases, targets, vault variable names and fixture values only.
No host, provider, tenant or real credential is referenced.
"""
import importlib.util
import re
import sys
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


DISABLED = load_module("credential_resolution_disabled_features", "tests/disabled_features_test.py")


def load_yaml(path):
    with open(path, encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def example_model():
    return {
        "realms": [
            {
                "name": "example",
                "execution_role": "executor",
                "agents": [],
                "service_targets": [],
            }
        ],
        "shared": {
            "client_id_prefix": "pc-agent-",
            "claim_namespace": "example",
            "gateway_audience": "agentgateway",
        },
        "llm": {
            "enabled": True,
            "default_grant": {"alias": "example", "realms": [], "excluded_roles": []},
            "model_grants": [],
        },
    }


def example_models(api_key_env="EXAMPLE_API_KEY"):
    return {
        "example": {
            "provider": "custom",
            "formats": ["completions"],
            "upstream_model": "fixture-example-model",
            "base_url": "https://example.invalid/v1",
            "api_key_env": api_key_env,
        }
    }


def render(role, template_name, **overrides):
    text, _ = DISABLED.render(role, template_name, overrides)
    return text


def test_invented_alias_renders_by_convention_with_no_defaults_or_playbook_change():
    model = example_model()
    models = example_models("EXAMPLE_API_KEY")
    invented_value = "fixture-" + "example-api-key-value"
    config_text = render(
        "agentgateway",
        "config.yaml.j2",
        keycloak_realms_model=model,
        agentgateway_llm_models=models,
    )
    config = yaml.safe_load(config_text)
    rendered = {entry["name"]: entry for entry in config["llm"]["models"]}
    assert rendered["example"]["params"]["apiKey"] == "$EXAMPLE_API_KEY"
    assert invented_value not in config_text

    env_text = render(
        "agentgateway",
        "agentgateway.env.j2",
        keycloak_realms_model=model,
        agentgateway_llm_models=models,
        example_api_key=invented_value,
    )
    assert env_text.splitlines() == ["EXAMPLE_API_KEY=" + invented_value], env_text

    # The non-conforming override map resolves only names that do not follow
    # lowercase(env_name) convention.
    override_env = render(
        "agentgateway",
        "agentgateway.env.j2",
        keycloak_realms_model=model,
        agentgateway_llm_models=example_models("LEGACY_ENV_NAME"),
        agentgateway_env_secret_overrides={"LEGACY_ENV_NAME": "custom_vault_variable"},
        custom_vault_variable="fixture-override-secret",
    )
    assert override_env.splitlines() == [
        "LEGACY_ENV_NAME=fixture-override-secret"
    ], override_env

    defaults = load_yaml(ROOT / "roles/agentgateway/defaults/main.yml")
    assert "agentgateway_llm_provider_secrets_map" not in defaults
    assert defaults["agentgateway_env_secret_overrides"] == {
        "MOONSHOT_API_KEY": "opencode_moonshot_token",
        "DEEPSEEK_API_KEY": "opencode_deepseek_token",
    }


def test_mcp_target_secrets_resolve_by_convention_and_fail_closed_when_missing():
    targets = [
        {
            "name": "example",
            "url": "https://example.invalid/mcp",
            "token_env": "EXAMPLE_MCP_TOKEN",
        }
    ]
    env_text = render(
        "agentgateway",
        "agentgateway.env.j2",
        agentgateway_mcp_targets=targets,
        example_mcp_token="fixture-mcp-token",
    )
    assert env_text.splitlines() == ["EXAMPLE_MCP_TOKEN=fixture-mcp-token"], env_text

    empty_targets = [{"name": "example", "url": "https://example.invalid/mcp", "token_env": "MISSING_MCP_TOKEN"}]
    missing_env = render(
        "agentgateway",
        "agentgateway.env.j2",
        agentgateway_mcp_targets=empty_targets,
    )
    assert missing_env.splitlines() == ["MISSING_MCP_TOKEN="], missing_env

    override_env = render(
        "agentgateway",
        "agentgateway.env.j2",
        agentgateway_mcp_targets=empty_targets,
        agentgateway_env_secret_overrides={"MISSING_MCP_TOKEN": "nonconforming_mcp_vault"},
        nonconforming_mcp_vault="fixture-mcp-override",
    )
    assert override_env.splitlines() == [
        "MISSING_MCP_TOKEN=fixture-mcp-override"
    ], override_env


def assert_task_expr(ctx, expression):
    DISABLED.env.filters.setdefault(
        "dict2items", lambda value: [{"key": k, "value": v} for k, v in value.items()]
    )
    DISABLED.env.tests.setdefault(
        "match", lambda value, pattern: re.match(pattern, str(value)) is not None
    )
    return DISABLED.env.compile_expression(expression)(**ctx)


def all_task_exprs_pass(ctx, expressions):
    return all(assert_task_expr(ctx, expression) is True for expression in expressions)


def test_missing_or_empty_vault_values_fail_before_host_change():
    playbook = load_yaml(ROOT / "playbooks/install.yml")
    play = playbook[0]
    pre_names = [task.get("name") for task in play["pre_tasks"] if isinstance(task, dict)]
    pre_task_name = "Validate Agentgateway credential resolution before any host change"
    assert pre_task_name in pre_names
    pre_task = next(
        task for task in play["pre_tasks"] if isinstance(task, dict) and task.get("name") == pre_task_name
    )
    assert pre_task["ansible.builtin.include_role"] == {
        "name": "agentgateway",
        "tasks_from": "validate",
    }
    first_role = play["tasks"][0]
    assert first_role["ansible.builtin.include_role"]["name"] == "system_users"

    tasks = load_yaml(ROOT / "roles/agentgateway/tasks/main.yml")
    names = [task.get("name") for task in tasks if isinstance(task, dict)]
    secret_task_name = "Require resolved gateway secrets for every declared model and MCP target"
    assert secret_task_name in names
    first_host_task = "Ensure the Agentgateway config directory exists"
    assert names.index(secret_task_name) < names.index(first_host_task)
    include_task = next(task for task in tasks if isinstance(task, dict) and task.get("name") == secret_task_name)
    assert include_task["ansible.builtin.include_tasks"] == "validate.yml"

    validation_tasks = load_yaml(ROOT / "roles/agentgateway/tasks/validate.yml")
    secret_task = next(
        task for task in validation_tasks if isinstance(task, dict) and task.get("name") == secret_task_name
    )
    assert secret_task["no_log"] is True
    expressions = secret_task["ansible.builtin.assert"]["that"]
    assert len(expressions) == 2

    for vault_value in (None, ""):
        overrides = {
            "keycloak_realms_model": example_model(),
            "agentgateway_llm_models": example_models("EXAMPLE_API_KEY"),
        }
        if vault_value is not None:
            overrides["example_api_key"] = vault_value
        ctx = DISABLED.merged_context("agentgateway", overrides)
        assert ctx["agentgateway_effective_env_secrets_map"]["EXAMPLE_API_KEY"] == ""
        assert all_task_exprs_pass(ctx, expressions) is False

    present_ctx = DISABLED.merged_context(
        "agentgateway",
        {
            "keycloak_realms_model": example_model(),
            "agentgateway_llm_models": example_models("EXAMPLE_API_KEY"),
            "example_api_key": "fixture-present-secret",
        },
    )
    assert present_ctx["agentgateway_effective_env_secrets_map"] == {
        "EXAMPLE_API_KEY": "fixture-present-secret"
    }
    assert all_task_exprs_pass(present_ctx, expressions) is True

    override_ctx = DISABLED.merged_context(
        "agentgateway",
        {
            "keycloak_realms_model": example_model(),
            "agentgateway_llm_models": example_models("LEGACY_ENV_NAME"),
            "agentgateway_env_secret_overrides": {"LEGACY_ENV_NAME": "custom_vault_variable"},
            "custom_vault_variable": "fixture-override-secret",
        },
    )
    assert override_ctx["agentgateway_effective_env_secrets_map"] == {
        "LEGACY_ENV_NAME": "fixture-override-secret"
    }
    assert all_task_exprs_pass(override_ctx, expressions) is True

    missing_mcp_ctx = DISABLED.merged_context(
        "agentgateway",
        {
            "agentgateway_mcp_targets": [
                {"name": "example", "url": "https://example.invalid/mcp", "token_env": "MISSING_MCP_TOKEN"}
            ]
        },
    )
    assert missing_mcp_ctx["agentgateway_effective_env_secrets_map"] == {"MISSING_MCP_TOKEN": ""}
    assert all_task_exprs_pass(missing_mcp_ctx, expressions) is False

    present_mcp_ctx = DISABLED.merged_context(
        "agentgateway",
        {
            "agentgateway_mcp_targets": [
                {"name": "example", "url": "https://example.invalid/mcp", "token_env": "EXAMPLE_MCP_TOKEN"}
            ],
            "example_mcp_token": "fixture-mcp-token",
        },
    )
    assert all_task_exprs_pass(present_mcp_ctx, expressions) is True


def test_governance_tokens_satisfy_gateway_validation():
    validation_tasks = load_yaml(ROOT / "roles/agentgateway/tasks/validate.yml")
    expressions = validation_tasks[0]["ansible.builtin.assert"]["that"]
    governance_model = {
        "enabled": True,
        "identities": [
            {"name": "reviewer", "token_env": "EXAMPLE_REVIEW_TOKEN", "token_vault": "example_review_token"},
            {"name": "writer", "token_env": "EXAMPLE_WRITE_TOKEN", "token_vault": "example_write_token"},
        ],
        "mcp_targets": [],
    }
    env_secrets = {
        "EXAMPLE_REVIEW_TOKEN": "fixture-review-token",
        "EXAMPLE_WRITE_TOKEN": "fixture-write-token",
    }
    common = {
        "keycloak_realms_model": example_model(),
        "agentgateway_llm_models": example_models("EXAMPLE_API_KEY"),
        "agentgateway_github_review_governance_model": governance_model,
        "agentgateway_github_review_governance_env_secrets": env_secrets,
        "example_api_key": "fixture-present-secret",
        "example_review_token": "fixture-review-token",
        "example_write_token": "fixture-write-token",
    }
    ctx = DISABLED.merged_context("agentgateway", common)
    assert ctx["agentgateway_effective_env_secrets_map"] == {
        "EXAMPLE_API_KEY": "fixture-present-secret",
        "EXAMPLE_REVIEW_TOKEN": "fixture-review-token",
        "EXAMPLE_WRITE_TOKEN": "fixture-write-token",
    }
    assert all_task_exprs_pass(ctx, expressions) is True

    missing = dict(common)
    missing["agentgateway_github_review_governance_env_secrets"] = {"EXAMPLE_REVIEW_TOKEN": "fixture-review-token"}
    missing["example_write_token"] = ""
    missing_ctx = DISABLED.merged_context("agentgateway", missing)
    assert all_task_exprs_pass(missing_ctx, expressions) is False

    play = load_yaml(ROOT / "playbooks/install.yml")[0]
    pre_names = [task.get("name") for task in play["pre_tasks"] if isinstance(task, dict)]
    governance_name = "Resolve GitHub review governance vault tokens by naming convention"
    gateway_name = "Validate Agentgateway credential resolution before any host change"
    assert pre_names.index(governance_name) < pre_names.index(gateway_name)


def test_secret_values_only_go_to_root_owned_gateway_env_file():
    defaults = (ROOT / "roles/agentgateway/defaults/main.yml").read_text(encoding="utf-8")
    tasks = load_yaml(ROOT / "roles/agentgateway/tasks/main.yml")
    by_name = {task.get("name"): task for task in tasks if isinstance(task, dict)}
    env_task = by_name["Write the optional Agentgateway environment secrets file"]
    assert env_task["no_log"] is True
    assert env_task["ansible.builtin.template"]["mode"] == "0640"
    assert env_task["ansible.builtin.template"]["dest"] == "{{ agentgateway_conf_dir }}/agentgateway.env"
    config_task = by_name["Write the strict-JWT Agentgateway configuration"]
    assert config_task["ansible.builtin.template"]["mode"] == "0640"
    validate_task = by_name["Validate the rendered configuration with the pinned Agentgateway binary"]
    assert validate_task["no_log"] is True
    assert "agentgateway_llm_provider_secrets_map" not in defaults
    assert "agentgateway_env_secrets_map" not in defaults
    template = (ROOT / "roles/agentgateway/templates/config.yaml.j2").read_text(encoding="utf-8")
    assert "agentgateway_llm_provider_secrets_map" not in template
    env_template = (ROOT / "roles/agentgateway/templates/agentgateway.env.j2").read_text(encoding="utf-8")
    assert "agentgateway_effective_env_secrets_map" in env_template


def main():
    tests = [
        test_invented_alias_renders_by_convention_with_no_defaults_or_playbook_change,
        test_mcp_target_secrets_resolve_by_convention_and_fail_closed_when_missing,
        test_missing_or_empty_vault_values_fail_before_host_change,
        test_governance_tokens_satisfy_gateway_validation,
        test_secret_values_only_go_to_root_owned_gateway_env_file,
    ]
    for fn in tests:
        fn()
        print(f"PASS gateway_credential_resolution_test.{fn.__name__}")
    print("gateway_credential_resolution_test=pass")


if __name__ == "__main__":
    main()
