#!/usr/bin/env python3
"""Host-free regression tests for the F4 integrated MCP bridge wiring."""
import importlib.util
import json
import os
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml
from jinja2 import Environment

ROOT = Path(__file__).resolve().parent.parent


def load_module(name, relative):
    path = ROOT / relative
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


def write_executable(path, content):
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def test_identity_normalization_reconciles_legacy_echo_target():
    normalize = load_module(
        "r45_normalize_identity", "roles/podman_environment/files/normalize_identity.py"
    )
    legacy = {
        "client_id_prefix": "pc-agent-",
        "claim_namespace": "paperclip",
        "gateway_audience": "agentgateway",
        "executor_role": "executor",
        "service_targets": [
            {
                "name": "echo",
                "serviceAudience": "svc-echo",
                "scope": "target:echo",
                "permissions": ["echo.read"],
            }
        ],
        "tool_rules": [],
    }
    normalized = normalize.normalize_agent_identity(legacy)
    assert normalized["service_targets"] == [
        {
            "name": "echo",
            "serviceAudience": "svc-echo",
            "scope": "target:echo",
            "executionServiceClient": "svc-echo-client",
            "permissions": ["echo.read"],
        }
    ], normalized
    assert normalized["tool_rules"] == [
        {"target": "echo", "tool": "echo", "permission": "echo.read"}
    ], normalized
    # Explicit operator values are preserved and validated.
    explicit = json.loads(json.dumps(legacy))
    explicit["service_targets"][0]["executionServiceClient"] = "echo-runner"
    explicit["tool_rules"] = [
        {"target": "echo", "tool": "echo", "permission": "echo.read"}
    ]
    kept = normalize.normalize_agent_identity(explicit)
    assert kept["service_targets"][0]["executionServiceClient"] == "echo-runner"
    assert kept["tool_rules"] == explicit["tool_rules"]
    # Malformed rules or missing permissions fail closed.
    for mutate in (
        lambda doc: doc["service_targets"][0].pop("permissions"),
        lambda doc: doc["tool_rules"].append({"target": "missing", "tool": "x", "permission": "x.read"}),
        lambda doc: doc["tool_rules"].append({"target": "echo", "tool": "echo", "permission": "echo.write"}),
    ):
        bad = json.loads(json.dumps(legacy))
        mutate(bad)
        try:
            normalize.normalize_agent_identity(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed identity unexpectedly accepted")


def test_rendered_bridge_and_opencode_match_helper_schema():
    normalize = load_module(
        "r45_normalize_identity_render", "roles/podman_environment/files/normalize_identity.py"
    )
    verify = load_module("r45_verify_profile_a", "scripts/verify_profile_a.py")
    legacy = {
        "client_id_prefix": "pc-agent-",
        "claim_namespace": "paperclip",
        "gateway_audience": "agentgateway",
        "executor_role": "executor",
        "service_targets": [
            {
                "name": "echo",
                "serviceAudience": "svc-echo",
                "scope": "target:echo",
                "permissions": ["echo.read"],
            }
        ],
        "tool_rules": [],
    }
    normalized = normalize.normalize_agent_identity(legacy)
    env = Environment(trim_blocks=True, lstrip_blocks=False)
    env.filters["to_json"] = lambda value: json.dumps(value)
    item = {
        "agent_id": "alpha1",
        "kid": "pc-test-kid",
        "target": "echo",
    }
    bridge = json.loads(
        env.from_string(
            (ROOT / "roles/podman_environment/templates/bridge.json.j2").read_text(encoding="utf-8")
        ).render(
            podman_environment_agent_identity=normalized,
            agentgateway_issuer="https://keycloak.example/realms/paperclip",
            agentgateway_domain="gateway.example",
            item=item,
        )
    )
    opencode = json.loads(
        env.from_string(
            (ROOT / "roles/podman_environment/templates/opencode.json.j2").read_text(encoding="utf-8")
        ).render(letsencrypt_environment="production")
    )
    ctx = {
        "expected_target": "echo",
        "expected_agent_id": "alpha1",
        "expected_client_id": "pc-agent-alpha1",
    }
    errors = verify.validate_integration_config(bridge, opencode, **ctx)
    assert errors == [], errors
    assert bridge["identity"]["serviceTargets"][0]["executionServiceClient"] == "svc-echo-client"
    assert bridge["identity"]["toolRules"] == [
        {"target": "echo", "tool": "echo", "permission": "echo.read"}
    ]

    # The unnormalized legacy identity renders an invalid helper config, which
    # the verifier now rejects instead of accepting a silently broken bridge.
    legacy_bridge = json.loads(
        env.from_string(
            (ROOT / "roles/podman_environment/templates/bridge.json.j2").read_text(encoding="utf-8")
        ).render(
            podman_environment_agent_identity=legacy,
            agentgateway_issuer="https://keycloak.example/realms/paperclip",
            agentgateway_domain="gateway.example",
            item=item,
        )
    )
    legacy_errors = verify.validate_integration_config(legacy_bridge, opencode, **ctx)
    assert "bridge_target_echo_missing_executionServiceClient" in legacy_errors
    assert "bridge_tool_rules_empty" in legacy_errors

    tasks = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
    assert "normalize_identity.py" in tasks
    assert "podman_environment_agent_identity" in tasks
    template = (ROOT / "roles/podman_environment/templates/bridge.json.j2").read_text(encoding="utf-8")
    assert "podman_environment_agent_identity" in template
    assert "bridge_identity.tool_rules" in template


def test_attempt_bridge_podman_passthrough_exports_service_user_identity():
    helper = ROOT / "roles/restricted_egress/files/attempt-bridge.sh"
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bindir = tmp / "bin"
        netns = tmp / "netns"
        bindir.mkdir()
        netns.mkdir()
        (netns / "pc-eg-abcdef12").write_text("", encoding="utf-8")
        write_executable(
            bindir / "id",
            """#!/bin/sh
if [ "$1" = "-u" ] && [ "$2" = "paperclip" ]; then echo 999; exit 0; fi
if [ "$1" = "-g" ] && [ "$2" = "paperclip" ]; then echo 988; exit 0; fi
if [ "$1" = "-u" ]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
""",
        )
        write_executable(
            bindir / "nsenter",
            """#!/bin/sh
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
exec "$@"
""",
        )
        write_executable(
            bindir / "setpriv",
            """#!/bin/sh
while [ "$#" -gt 0 ] && [ "$1" != "--" ]; do shift; done
shift
exec "$@"
""",
        )
        write_executable(
            bindir / "podman",
            """#!/bin/sh
printf 'USER=%s\\nLOGNAME=%s\\nHOME=%s\\nXDG_RUNTIME_DIR=%s\\nARGS=%s\\n' \
  "$USER" "$LOGNAME" "$HOME" "$XDG_RUNTIME_DIR" "$*"
""",
        )
        env = dict(os.environ)
        env.update(
            {
                "PATH": f"{bindir}:{os.environ.get('PATH', '')}",
                "ATTEMPT_BRIDGE_NSENTER": str(bindir / "nsenter"),
                "ATTEMPT_BRIDGE_SETPRIV": str(bindir / "setpriv"),
                "ATTEMPT_BRIDGE_PODMAN": str(bindir / "podman"),
                "ATTEMPT_BRIDGE_NETNS_DIR": str(netns),
                "ATTEMPT_BRIDGE_SERVICE_USER": "paperclip",
                "USER": "root",
                "LOGNAME": "root",
            }
        )
        result = subprocess.run(
            [
                "bash",
                str(helper),
                "podman",
                "--netns",
                "pc-eg-abcdef12",
                "--",
                "create",
                "--name",
                "pc-test",
            ],
            env=env,
            capture_output=True,
            text=True,
        )
        assert result.returncode == 0, (result.returncode, result.stdout, result.stderr)
        assert "USER=paperclip" in result.stdout, result.stdout
        assert "LOGNAME=paperclip" in result.stdout, result.stdout
        assert "HOME=/home/paperclip" in result.stdout
        assert "XDG_RUNTIME_DIR=/run/paperclip" in result.stdout
        assert "ARGS=create --name pc-test" in result.stdout


def main():
    test_identity_normalization_reconciles_legacy_echo_target()
    test_rendered_bridge_and_opencode_match_helper_schema()
    test_attempt_bridge_podman_passthrough_exports_service_user_identity()
    print("integrated_mcp_bridge_tests=pass")


if __name__ == "__main__":
    main()
