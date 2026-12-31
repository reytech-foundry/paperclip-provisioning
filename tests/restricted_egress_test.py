#!/usr/bin/env python3
"""Host-free regression tests for restricted egress cleanup and port policy."""
import importlib.util
import json
import os
import stat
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


def write_executable(path, content):
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


def test_attempt_bridge_destroy():
    helper = ROOT / "roles/restricted_egress/files/attempt-bridge.sh"
    fake_id = """#!/bin/sh
if [ "${1:-}" = "-u" ]; then echo 0; exit 0; fi
exec /usr/bin/id "$@"
"""
    fake_ip = """#!/bin/sh
STATE="$FAKE_STATE"
NETNS="$FAKE_NETNS"
cmd="$1"; shift || true
fail_n() {
  key="$1"
  if [ -e "$key" ]; then
    n=$(cat "$key")
    n=$((n - 1))
    echo "$n" > "$key"
    if [ "$n" -gt 0 ]; then return 0; fi
    rm -f "$key"
  fi
  return 1
}
case "$cmd" in
  link)
    sub="$1"; shift || true
    if [ "$sub" = "show" ]; then
      if [ $# -eq 0 ]; then exit 0; fi
      [ -e "$STATE/$1" ] && exit 0 || exit 1
    elif [ "$sub" = "del" ]; then
      name="$1"
      if fail_n "$STATE/${name}.linkfail"; then exit 1; fi
      rm -f "$STATE/$name"
      exit 0
    fi
    ;;
  netns)
    sub="$1"; shift || true
    if [ "$sub" = "del" ]; then
      name="$1"
      if fail_n "$STATE/${name}.nsfail"; then exit 1; fi
      rm -f "$NETNS/$name"
      rm -f "$STATE/vh${name#pc-eg-}"
      exit 0
    fi
    ;;
esac
exit 0
"""
    fake_systemctl = """#!/bin/sh
printf '%s\\n' "$*" >> "$FAKE_SYSTEMCTL_LOG"
exit 0
"""
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        bindir = tmp / "bin"
        state = tmp / "state"
        netns = tmp / "netns"
        for directory in (bindir, state, netns):
            directory.mkdir()
        write_executable(bindir / "id", fake_id)
        write_executable(bindir / "fakeip", fake_ip)
        write_executable(bindir / "fakesystemctl", fake_systemctl)
        systemctl_log = tmp / "systemctl.log"
        env_base = dict(os.environ)
        env_base.update(
            {
                "PATH": f"{bindir}:{os.environ.get('PATH', '')}",
                "ATTEMPT_BRIDGE_IP_BIN": str(bindir / "fakeip"),
                "ATTEMPT_BRIDGE_SYSTEMCTL": str(bindir / "fakesystemctl"),
                "ATTEMPT_BRIDGE_NETNS_DIR": str(netns),
                "FAKE_STATE": str(state),
                "FAKE_NETNS": str(netns),
                "FAKE_SYSTEMCTL_LOG": str(systemctl_log),
            }
        )

        def run_destroy(bridge):
            return subprocess.run(
                [
                    "bash",
                    str(helper),
                    "destroy",
                    "--bridge",
                    bridge,
                    "--subnet",
                    "10.88.0.0/29",
                    "--gateway",
                    "10.88.0.1",
                    "--mode",
                    "netns",
                ],
                env=env_base,
                capture_output=True,
                text=True,
            )

        # Residual UP/NO-CARRIER bridge after the namespace/veth already vanished.
        (state / "pc-eg-f9e26a6e").write_text("", encoding="utf-8")
        result = run_destroy("pc-eg-f9e26a6e")
        assert result.returncode == 0, result
        assert "bridge_destroy=pass" in result.stdout, result
        assert not (state / "pc-eg-f9e26a6e").exists()
        assert "stop allowlist-proxy.service" in systemctl_log.read_text(encoding="utf-8")

        # Transient namespace-delete failure is retried, and the bridge/veth are
        # still removed deterministically instead of stranding the link.
        bridge = "pc-eg-12345678"
        (state / bridge).write_text("", encoding="utf-8")
        (state / "vh12345678").write_text("", encoding="utf-8")
        (state / "vp12345678").write_text("", encoding="utf-8")
        (netns / bridge).write_text("", encoding="utf-8")
        (state / f"{bridge}.nsfail").write_text("2", encoding="utf-8")
        result = run_destroy(bridge)
        assert result.returncode == 0, result
        assert "bridge_destroy=pass" in result.stdout, result
        for path in (state / bridge, state / "vh12345678", state / "vp12345678", netns / bridge):
            assert not path.exists(), path

        # A permanent bridge removal failure is still reported as residual.
        bridge = "pc-eg-87654321"
        (state / bridge).write_text("", encoding="utf-8")
        (state / f"{bridge}.linkfail").write_text("99", encoding="utf-8")
        result = run_destroy(bridge)
        assert result.returncode != 0, result
        assert "destroy_bridge_failed" in result.stdout + result.stderr, result


def test_prepare_config_external_ports():
    prepare = load_module("r10_prepare_config", "roles/restricted_egress/files/prepare_config.py")
    ok = prepare.parse_service_spec(
        json.dumps({"host": "fixture.example.test", "ports": [443]}), "registry", True
    )
    assert ok.ports == [443]
    for ports in ([8443], [443, 8443], [80]):
        try:
            prepare.parse_service_spec(
                json.dumps({"host": "fixture.example.test", "ports": ports}), "registry", True
            )
        except prepare.PrepError as exc:
            assert exc.reason == "invalid_port", (ports, exc.reason)
            assert exc.exit_code == prepare.EXIT["invalid_port"]
        else:
            raise AssertionError(f"external ports {ports} unexpectedly accepted")


def test_allowlist_proxy_external_ports():
    proxy = load_module("r10_allowlist_proxy", "roles/restricted_egress/files/allowlist_proxy.py")
    base = {
        "version": "paperclip-egress-v1",
        "listen": ["10.88.0.1"],
        "port": 3128,
        "require_auth": True,
        "require_sni": True,
        "allow_plain_http": False,
        "allow_wildcards": False,
        "log_targets": False,
        "auth_token_file": "/etc/paperclip-egress/proxy-tokens.json",
        "resolver": ["1.1.1.1"],
        "hard_deny_cidrs": [],
        "deny_cidrs": [],
        "allowlist": {
            "package_sources": {
                "hosts": ["fixture.example.test"],
                "ports": [8443],
                "tls": True,
                "allow_plain_http": False,
            }
        },
    }
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
        json.dump(base, fh)
        path = fh.name
    try:
        try:
            proxy.load_config(path)
        except proxy.ConfigError as exc:
            assert "exactly [443]" in str(exc), exc
        else:
            raise AssertionError("external port 8443 unexpectedly accepted by proxy config")
        base["allowlist"]["package_sources"]["ports"] = [443]
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(base, fh)
        loaded = proxy.load_config(path)
        assert [(entry.purpose, entry.ports) for entry in loaded.entries] == [
            ("package_sources", frozenset({443}))
        ]
    finally:
        os.unlink(path)


def test_provision_recovery():
    provision = load_module(
        "r10_provision_paperclip", "roles/podman_environment/files/provision_paperclip.py"
    )
    restricted = {
        "policyGatePath": "/usr/local/lib/paperclip-egress/policy-gate.sh",
        "varsPath": "/etc/paperclip-egress/vars.env",
        "proxyUser": "paperclip-egress",
        "proxyPort": 3128,
        "bridgeSubnet": "10.88.0.0/29",
        "bridgeGateway": "10.88.0.1",
        "bridgeOwner": "helper",
        "bridgeHelperPath": "/usr/local/lib/paperclip-egress/attempt-bridge.sh",
        "attachMode": "netns",
    }
    env_cfg = {"networkMode": "restricted_egress", "restrictedEgress": restricted}

    class Result:
        def __init__(self, rc=0):
            self.returncode = rc
            self.stdout = ""
            self.stderr = ""

    def run_recovery(leases, other_leases=None, stale_bridges=()):
        with tempfile.TemporaryDirectory() as td:
            sysfs = Path(td) / "net"
            sysfs.mkdir()
            for bridge in stale_bridges:
                (sysfs / bridge).mkdir()
            provision.SYSFS_NET_DIR = sysfs
            state = {"restarted": False}
            calls = []

            def fake_http(method, url, token=None, body=None, expect=(200, 201)):
                if method == "GET" and url.endswith("/api/companies"):
                    return 200, [{"id": "company-1"}]
                if method == "GET" and url.endswith("/api/companies/company-1/environments"):
                    envs = [{"id": "env-1"}]
                    if other_leases is not None:
                        envs.append({"id": "env-2"})
                    return 200, envs
                if method == "GET" and url.endswith("/api/environments/env-1/leases"):
                    return 200, ([] if state["restarted"] else leases)
                if method == "GET" and url.endswith("/api/environments/env-2/leases"):
                    return 200, other_leases
                raise AssertionError((method, url))

            original_http = provision.http
            original_run = provision._run
            original_wait = provision._wait_for_api
            provision.http = fake_http

            def fake_run(argv, timeout=30):
                calls.append(list(argv))
                if argv[:2] == ["systemctl", "restart"]:
                    state["restarted"] = True
                return Result(0)

            provision._run = fake_run
            provision._wait_for_api = lambda api, token, timeout: True
            try:
                changed = provision.recover_restricted_egress(
                    "http://127.0.0.1:3100", "board-token", {"id": "env-1"}, env_cfg, "paperclip", recovery_timeout=2
                )
            finally:
                provision.http = original_http
                provision._run = original_run
                provision._wait_for_api = original_wait
            return changed, calls

    pending_lease = {
        "id": "lease-pending",
        "status": "pending_cleanup",
        "cleanupStatus": "failed",
        "failureReason": "release_cleanup_failed",
        "metadata": {"attemptId": "pc-eg-f9e26a6e", "restrictedEgress": restricted},
    }
    changed, calls = run_recovery(
        [pending_lease], stale_bridges=["pc-eg-f9e26a6e"]
    )
    assert changed is True
    helper = restricted["bridgeHelperPath"]
    assert [
        helper,
        "token",
        "--bridge",
        "pc-eg-f9e26a6e",
        "--subnet",
        "10.88.0.0/29",
        "--gateway",
        "10.88.0.1",
        "--revoke",
    ] in calls
    assert [
        helper,
        "destroy",
        "--bridge",
        "pc-eg-f9e26a6e",
        "--subnet",
        "10.88.0.0/29",
        "--gateway",
        "10.88.0.1",
        "--mode",
        "netns",
    ] in calls
    assert ["systemctl", "restart", "paperclip"] in calls

    # A stale host bridge with no lease is cleaned when the host is idle.
    changed, calls = run_recovery([], stale_bridges=["pc-eg-abcdef12"])
    assert changed is True
    assert any(
        call[0] == helper and "destroy" in call and "pc-eg-abcdef12" in call
        for call in calls
    )
    assert not any(call[:2] == ["systemctl", "restart"] for call in calls)

    # A live lease elsewhere prevents unreferenced stale-bridge deletion.
    changed, calls = run_recovery(
        [],
        other_leases=[{"id": "other", "status": "active", "cleanupStatus": None}],
        stale_bridges=["pc-eg-abcdef12"],
    )
    assert changed is False
    assert calls == []

    # A pending cleanup lease with a live lease is refused before any mutation.
    original_http = provision.http
    original_run = provision._run
    calls = []
    provision.http = lambda method, url, token=None, body=None, expect=(200, 201): (
        (200, [{"id": "company-1"}]) if url.endswith("/api/companies")
        else (200, [{"id": "env-1"}]) if url.endswith("/api/companies/company-1/environments")
        else (200, [
            pending_lease,
            {"id": "lease-live", "status": "active", "cleanupStatus": None, "metadata": {}},
        ]) if url.endswith("/api/environments/env-1/leases")
        else (_ for _ in ()).throw(AssertionError(url))
    )
    provision._run = lambda argv, timeout=30: calls.append(list(argv)) or Result(0)
    try:
        try:
            provision.recover_restricted_egress(
                "http://127.0.0.1:3100", "board-token", {"id": "env-1"}, env_cfg, "paperclip", recovery_timeout=2
            )
        except SystemExit as exc:
            assert "live leases exist" in str(exc), exc
        else:
            raise AssertionError("pending cleanup with live lease unexpectedly allowed")
        assert calls == []
    finally:
        provision.http = original_http
        provision._run = original_run


def render_fixture_vars(port=3128):
    return "\n".join(
        [
            "PC_EGRESS_RENDER_SENTINEL=RENDERED",
            "PROXY_UID=61000",
            "SANDBOX_V4_ELEMENTS=10.88.0.0/29",
            "SANDBOX_V6_ELEMENTS=none",
            "RESOLVER_V4_ELEMENTS=192.0.2.53/32",
            "RESOLVER_V6_ELEMENTS=none",
            "MGMT_V4_ELEMENTS=198.51.100.0/24",
            "MGMT_V6_ELEMENTS=none",
            "CROSSENV_V4_ELEMENTS=172.17.0.0/16,172.18.0.0/16,172.19.0.0/16,172.20.0.0/16",
            "CROSSENV_V6_ELEMENTS=none",
            "CP_V4_ELEMENTS=198.51.100.10/32",
            "CP_V6_ELEMENTS=none",
            "IDP_V4_ELEMENTS=198.51.100.11/32",
            "IDP_V6_ELEMENTS=none",
            "AGW_V4_ELEMENTS=198.51.100.12/32",
            "AGW_V6_ELEMENTS=none",
            f"PROXY_PORT={port}",
            "CP_PORTS=443",
            "IDP_PORTS=443",
            "AGW_PORTS=443",
            "SANDBOX_IFACES=none",
            "OTHER_BRIDGE_IFACES=none",
            "SANDBOX_IFACE_GLOB=pc-eg-*",
            "CO_LOCATED_PROXY=0",
            "",
        ]
    )


def test_render_install_idempotent_changed_semantics():
    renderer = ROOT / "roles/restricted_egress/files/render_nft.py"
    template = ROOT / "roles/restricted_egress/files/paperclip-sandbox.nft.in"
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        vars_path = tmp / "vars.env"
        vars_path.write_text(render_fixture_vars(3128), encoding="utf-8")
        conf = tmp / "conf"
        conf.mkdir()
        rendered = conf / "paperclip-sandbox.nft"
        cmd = [
            sys.executable,
            str(renderer),
            "--template",
            str(template),
            "--vars",
            str(vars_path),
            "--output",
            str(rendered),
        ]

        first = subprocess.run(cmd, capture_output=True, text=True)
        assert first.returncode == 0, first.stderr
        assert "render_nft=ok" in first.stdout
        assert "render_changed=1" in first.stdout
        assert rendered.is_file()
        content = rendered.read_text(encoding="utf-8")
        assert "table inet paperclip_restricted_egress {" in content
        assert "@PROXY_PORT@" not in content
        assert (rendered.stat().st_mode & 0o777) == 0o640
        first_mtime = rendered.stat().st_mtime_ns
        first_inode = rendered.stat().st_ino

        second = subprocess.run(cmd, capture_output=True, text=True)
        assert second.returncode == 0, second.stderr
        assert "render_nft=ok" in second.stdout
        assert "render_changed=0" in second.stdout
        assert rendered.stat().st_mtime_ns == first_mtime
        assert rendered.stat().st_ino == first_inode
        assert rendered.read_text(encoding="utf-8") == content
        assert sorted(path.name for path in conf.iterdir()) == ["paperclip-sandbox.nft"]

        vars_path.write_text(render_fixture_vars(3129), encoding="utf-8")
        third = subprocess.run(cmd, capture_output=True, text=True)
        assert third.returncode == 0, third.stderr
        assert "render_changed=1" in third.stdout
        updated = rendered.read_text(encoding="utf-8")
        assert updated != content
        assert "3129" in updated

        fourth = subprocess.run(cmd, capture_output=True, text=True)
        assert fourth.returncode == 0, fourth.stderr
        assert "render_changed=0" in fourth.stdout
        assert rendered.read_text(encoding="utf-8") == updated

    raw_tasks = yaml.safe_load(
        (ROOT / "roles/restricted_egress/tasks/main.yml").read_text(encoding="utf-8")
    )

    def flatten(items, inherited_when=""):
        out = []
        for item in items:
            if not isinstance(item, dict):
                continue
            own = item.get("when")
            if isinstance(own, list):
                own = " && ".join(str(x) for x in own)
            combined = " && ".join(part for part in (inherited_when, str(own or "")) if part)
            if "block" in item:
                out.extend(flatten(item["block"], combined))
            else:
                item["_effective_when"] = combined
                out.append(item)
        return out

    tasks = flatten(raw_tasks)
    by_name = {task["name"]: task for task in tasks if isinstance(task, dict)}
    assert "Remove the temporary rendered ruleset" not in by_name
    for task in tasks:
        assert task.get("ansible.builtin.meta", task.get("meta")) != "end_role"
        assert "restricted_egress_enabled" in task["_effective_when"], task.get("name")
        assert "podman_network_mode" in task["_effective_when"], task.get("name")
    render_task = next(
        task
        for task in tasks
        if isinstance(task, dict)
        and task.get("ansible.builtin.command", {}).get("argv", [""])[-2:]
        == ["--output", "{{ restricted_egress_conf_dir }}/paperclip-sandbox.nft"]
    )
    assert render_task["name"] == "Render and install the plan-owned nftables ruleset"
    assert render_task["register"] == "restricted_egress_render"
    assert render_task["changed_when"] == "'render_changed=1' in restricted_egress_render.stdout"
    assert "Restart restricted egress policy" in render_task["notify"]
    assert ".paperclip-sandbox.nft.new" not in str(render_task)
    validate_task = by_name["Validate the rendered nftables ruleset"]
    assert validate_task["changed_when"] is False
    task_names = [task["name"] for task in tasks if isinstance(task, dict)]
    assert task_names.index(render_task["name"]) < task_names.index(validate_task["name"])


def main():
    test_attempt_bridge_destroy()
    test_prepare_config_external_ports()
    test_allowlist_proxy_external_ports()
    test_provision_recovery()
    test_render_install_idempotent_changed_semantics()
    print("restricted_egress_tests=pass")


if __name__ == "__main__":
    main()
