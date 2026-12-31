#!/usr/bin/env python3
"""Host-free regression tests for idempotent restricted_egress ruleset install."""
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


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
    print("restricted_egress_render_tests=pass")


if __name__ == "__main__":
    test_render_install_idempotent_changed_semantics()
