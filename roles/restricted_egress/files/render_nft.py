#!/usr/bin/env python3
"""Render the restricted egress nftables template from a root-only KEY=VALUE file.

Design goals:
  * no shell evaluation of the vars file;
  * strict validation of every substituted token;
  * constrain interface names to the declared sandbox/other-bridge prefixes and
    refuse any management/control-plane NIC (M5);
  * reconcile PROXY_UID with the real proxy user when `--proxy-user` is given
    (M4; the apply path always passes it);
  * refuse to render unless the operator removed the sentinel;
  * fail if any @TOKEN@ remains.

Usage:
  render_nft.py --template FILE --vars FILE [--proxy-user NAME] [--stdout | --output FILE]

This script never touches netfilter. It only reads and writes files.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import pwd
import re
import sys
from pathlib import Path

TOKEN_RE = re.compile(r"@([A-Z0-9_]+)@")
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")
SANDBOX_PREFIX = "pc-eg-"
SANDBOX_GLOB = "pc-eg-*"
OTHER_PREFIX = "pc-"
VERSION = "paperclip-egress-v1"
# The template carries the other-bridge set and its forward drop as omission
# tokens. A non-empty list renders both; the explicit `none` empty case renders
# neither, so no empty nft set or empty `iifname @set` rule reaches the kernel.
MGMT_NAME_RE = re.compile(r"(mgmt|management|control|uplink|wan|admin)", re.I)
MGMT_IFACE_RE = re.compile(
    r"^(?:lo|eth\d.*|ens\d.*|enp\d.*|eno\d.*|enx[0-9a-f]+|bond\d.*|team\d.*|"
    r"br\d.*|docker\d.*|podman\d.*|veth.*|virbr\d.*|wlan\d.*|wl[a-z0-9]+|"
    r"tun\d.*|tap\d.*|wg\d.*|tailscale\d.*|zt[a-z0-9]+|wwan\d.*|usb\d.*|"
    r"macvtap\d.*|ip6tnl\d.*|sit\d.*|gre\d.*)$"
)
IFNAME_LIST_KEYS = {"SANDBOX_IFACES", "OTHER_BRIDGE_IFACES"}
GLOB_LIST_KEYS = {"SANDBOX_IFACE_GLOB"}
PORT_LIST_KEYS = {"PROXY_PORT", "CP_PORTS", "IDP_PORTS", "AGW_PORTS"}
CIDR_LIST_KEYS = {
    "SANDBOX_V4_ELEMENTS",
    "SANDBOX_V6_ELEMENTS",
    "RESOLVER_V4_ELEMENTS",
    "RESOLVER_V6_ELEMENTS",
    "MGMT_V4_ELEMENTS",
    "MGMT_V6_ELEMENTS",
    "CROSSENV_V4_ELEMENTS",
    "CROSSENV_V6_ELEMENTS",
    "CP_V4_ELEMENTS",
    "CP_V6_ELEMENTS",
    "IDP_V4_ELEMENTS",
    "IDP_V6_ELEMENTS",
    "AGW_V4_ELEMENTS",
    "AGW_V6_ELEMENTS",
}
INT_KEYS = {"PROXY_UID"}
# A proxy UID in systemd's DynamicUser range can be handed to an unrelated
# transient service, and a UID in the rootless podman subuid range collides
# with container mappings. Either would be treated as the allowlisting proxy
# by the nftables `meta skuid` rule, so refuse both (security review B2).
DYNAMIC_UID_RANGE = (61184, 65519)
SUBUID_RANGE = (100000, 165535)
V6_SENTINEL = "2001:db8:0:ffff::/64"
COLOCATED_MARKER = "CO_LOCATED_PROXY"
COLOCATED_KEYS = (
    "CO_LOCATED_V4_ELEMENTS",
    "CO_LOCATED_V6_ELEMENTS",
    "MGMT_PROXY_V4_ELEMENTS",
    "MGMT_PROXY_V6_ELEMENTS",
)
COLOCATED_SERVICE_KEYS = (
    "CP_V4_ELEMENTS",
    "CP_V6_ELEMENTS",
    "IDP_V4_ELEMENTS",
    "IDP_V6_ELEMENTS",
    "AGW_V4_ELEMENTS",
    "AGW_V6_ELEMENTS",
)

# Map every rendered set to the vars key that owns its elements. The pre-create
# gate uses this to compare the live set contents against the same root-owned
# vars file that produced the rendered policy (M1 residual).
SET_KEY_MAP = {
    "sandbox_ifaces": "SANDBOX_IFACES",
    "other_bridge_ifaces": "OTHER_BRIDGE_IFACES",
    "sandbox_v4": "SANDBOX_V4_ELEMENTS",
    "sandbox_v6": "SANDBOX_V6_ELEMENTS",
    "proxy_port": "PROXY_PORT",
    "resolver_v4": "RESOLVER_V4_ELEMENTS",
    "resolver_v6": "RESOLVER_V6_ELEMENTS",
    "mgmt_v4": "MGMT_V4_ELEMENTS",
    "mgmt_v6": "MGMT_V6_ELEMENTS",
    "crossenv_v4": "CROSSENV_V4_ELEMENTS",
    "crossenv_v6": "CROSSENV_V6_ELEMENTS",
    "cp_v4": "CP_V4_ELEMENTS",
    "cp_v6": "CP_V6_ELEMENTS",
    "cp_ports": "CP_PORTS",
    "idp_v4": "IDP_V4_ELEMENTS",
    "idp_v6": "IDP_V6_ELEMENTS",
    "idp_ports": "IDP_PORTS",
    "agw_v4": "AGW_V4_ELEMENTS",
    "agw_v6": "AGW_V6_ELEMENTS",
    "agw_ports": "AGW_PORTS",
}
# Static, non-overlapping cover of the IANA special-purpose registry. The
# proxy built-in list carries the redundant entries too; nft interval sets may
# not overlap, so this set omits 255.255.255.255/32 (inside 240.0.0.0/4) and
# 2001:db8::/32 (inside 2001::/23).
NON_GLOBAL_V4 = (
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.31.196.0/24",
    "192.52.193.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "192.175.48.0/24",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
)
NON_GLOBAL_V6 = (
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2002::/16",
    "2620:4f:8000::/48",
    "3fff::/20",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
)
FIXED_SET_ELEMENTS = {
    "loopback_v4": ("127.0.0.0/8",),
    "loopback_v6": ("::1/128",),
    "linklocal_v4": ("169.254.0.0/16",),
    "linklocal_v6": ("fe80::/10",),
    "metadata_v4": ("169.254.169.254/32",),
    "metadata_v6": ("fd00:ec2::254/128",),
    "non_global_v4": NON_GLOBAL_V4,
    "non_global_v6": NON_GLOBAL_V6,
}


class RenderError(RuntimeError):
    pass


def parse_vars(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for lineno, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" not in line:
            raise RenderError(f"{path}:{lineno}: expected KEY=VALUE")
        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()
        if not re.fullmatch(r"[A-Z0-9_]+", key):
            raise RenderError(f"{path}:{lineno}: invalid key {key!r}")
        if key in values:
            raise RenderError(f"{path}:{lineno}: duplicate key {key}")
        values[key] = value
    return values


def split_list(value: str) -> list[str]:
    items = [item.strip() for item in value.split(",")]
    if not items or any(not item for item in items):
        raise RenderError(f"empty element in list {value!r}")
    return items


def validate_cidrs(key: str, value: str) -> str:
    if value.strip().lower() == "none":
        if not key.endswith("_V6_ELEMENTS"):
            raise RenderError(f"{key}: 'none' is only allowed for IPv6 sets")
        value = V6_SENTINEL
    items = split_list(value)
    for item in items:
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise RenderError(f"{key}: invalid CIDR {item!r}: {exc}") from exc
        if net.prefixlen == 0:
            raise RenderError(f"{key}: a default route is forbidden: {item}")
    return ", ".join(items)


def parse_net_list(key: str, value: str) -> list[ipaddress._BaseNetwork]:
    """Parse an already-validated CIDR list; ``none`` is the empty v6 case.

    The co-located exception may legitimately be empty for one family, so this
    helper also accepts ``none`` for the two CO_LOCATED keys. It is used only
    for semantic checks, never to render a token directly.
    """
    if value.strip().lower() == "none":
        if not key.endswith("_V6_ELEMENTS") and key != "CO_LOCATED_V4_ELEMENTS":
            raise RenderError(f"{key}: 'none' is only allowed for IPv6 sets")
        return []
    return [
        ipaddress.ip_network(item.strip(), strict=True)
        for item in split_list(value)
    ]


def subtract_nets(
    base: list[ipaddress._BaseNetwork],
    excludes: list[ipaddress._BaseNetwork],
) -> list[ipaddress._BaseNetwork]:
    """Smallest CIDR cover of ``base`` minus every ``excludes`` network."""
    result: list[ipaddress._BaseNetwork] = []
    for net in base:
        pieces = [net]
        for exclude in excludes:
            if exclude.version != net.version:
                continue
            updated: list[ipaddress._BaseNetwork] = []
            for piece in pieces:
                if exclude == piece:
                    continue
                if exclude.subnet_of(piece):
                    updated.extend(piece.address_exclude(exclude))
                else:
                    updated.append(piece)
            pieces = updated
        result.extend(pieces)
    return result


def _sort_nets(nets: list[ipaddress._BaseNetwork]) -> list[ipaddress._BaseNetwork]:
    return sorted(nets, key=lambda net: (net.version, int(net.network_address), net.prefixlen))


def validate_ports(key: str, value: str) -> str:
    items = split_list(value)
    for item in items:
        try:
            port = int(item, 10)
        except ValueError as exc:
            raise RenderError(f"{key}: invalid port {item!r}") from exc
        if not 1 <= port <= 65535:
            raise RenderError(f"{key}: port out of range: {port}")
    return ", ".join(str(int(item, 10)) for item in items)


def validate_ifnames(key: str, value: str) -> str:
    if key in ("SANDBOX_IFACES", "OTHER_BRIDGE_IFACES") and value.strip().lower() == "none":
        return ""
    items = split_list(value)
    for item in items:
        if not IFNAME_RE.fullmatch(item):
            raise RenderError(f"{key}: invalid interface name {item!r}")
        if MGMT_IFACE_RE.fullmatch(item) or MGMT_NAME_RE.search(item):
            raise RenderError(f"{key}: management/control-plane interface {item!r} is forbidden")
        if key == "SANDBOX_IFACES":
            if not item.startswith(SANDBOX_PREFIX):
                raise RenderError(f"{key}: {item!r} must start with {SANDBOX_PREFIX!r}")
        elif key == "OTHER_BRIDGE_IFACES":
            if not item.startswith(OTHER_PREFIX):
                raise RenderError(f"{key}: {item!r} must start with {OTHER_PREFIX!r}")
            if item.startswith(SANDBOX_PREFIX):
                raise RenderError(f"{key}: {item!r} must not use the sandbox prefix")
    return ", ".join(f'"{item}"' for item in items)


def validate_glob(key: str, value: str) -> str:
    if value.strip() != SANDBOX_GLOB:
        raise RenderError(
            f"{key}: must be exactly {SANDBOX_GLOB!r} so per-attempt pc-eg-<id> "
            "bridges match and no management interface can match"
        )
    return SANDBOX_GLOB


def validate_proxy_uid_range(uid: int) -> None:
    """Reject UIDs that a dynamic-user or subuid mapping could impersonate."""
    dynamic_start, dynamic_end = DYNAMIC_UID_RANGE
    subuid_start, subuid_end = SUBUID_RANGE
    if dynamic_start <= uid <= dynamic_end:
        raise RenderError(
            f"PROXY_UID {uid} is inside systemd's DynamicUser range "
            f"({dynamic_start}-{dynamic_end}); choose a static UID outside it"
        )
    if subuid_start <= uid <= subuid_end:
        raise RenderError(
            f"PROXY_UID {uid} is inside the rootless podman subuid range "
            f"({subuid_start}-{subuid_end}); choose a static UID outside it"
        )


def validate_proxy_uid(values: dict[str, str], proxy_user: str) -> None:
    try:
        actual = pwd.getpwnam(proxy_user).pw_uid
    except KeyError as exc:
        raise RenderError(f"--proxy-user: user {proxy_user!r} does not exist") from exc
    rendered = int(values["PROXY_UID"], 10)
    if actual != rendered:
        raise RenderError(
            f"PROXY_UID mismatch: vars has {rendered}, {proxy_user} is {actual}"
        )


def _validate_co_located(rendered: dict[str, str], values: dict[str, str]) -> dict[str, str]:
    """Validate the explicit co-located-service exception and set its tokens.

    Exactness rules: every control-plane/identity/agentgateway pin must be an
    exact host pin inside management, the exception set must equal exactly
    those pins, and the ``mgmt_proxy`` set must equal management minus those
    pins. Registry and package sources are name-based in this version and have
    no nft sets. The sandbox chains keep ``mgmt_*``; only ``proxy_output`` uses
    ``mgmt_proxy_*``.
    """
    marker = values.get(COLOCATED_MARKER, "0").strip()
    if marker not in ("0", "1"):
        raise RenderError(f"{COLOCATED_MARKER} must be 0 or 1")
    rendered[COLOCATED_MARKER] = marker

    if marker == "0":
        present = [key for key in COLOCATED_KEYS if key in values]
        if present:
            raise RenderError(
                "co-located keys present without CO_LOCATED_PROXY=1: "
                + ", ".join(present)
            )
        rendered["MGMT_PROXY_SET_BLOCK"] = (
            "\t# mgmt_proxy sets omitted: no co-located-service exception"
        )
        rendered["PROXY_MGMT_DROP_V4"] = (
            '\t\tip daddr @mgmt_v4 counter name pc_eg_proxy_deny drop '
            f'comment "{VERSION} proxy-mgmt-v4"'
        )
        rendered["PROXY_MGMT_DROP_V6"] = (
            '\t\tip6 daddr @mgmt_v6 counter name pc_eg_proxy_deny drop '
            f'comment "{VERSION} proxy-mgmt-v6"'
        )
        return rendered

    for key in COLOCATED_KEYS:
        if key not in values:
            raise RenderError(f"missing required key {key}")
    for key in ("CO_LOCATED_V4_ELEMENTS", "CO_LOCATED_V6_ELEMENTS"):
        rendered[key] = (
            "none" if values[key].strip().lower() == "none" else validate_cidrs(key, values[key])
        )
    for key in ("MGMT_PROXY_V4_ELEMENTS", "MGMT_PROXY_V6_ELEMENTS"):
        rendered[key] = validate_cidrs(key, values[key])

    management = parse_net_list("MGMT_V4_ELEMENTS", values["MGMT_V4_ELEMENTS"])
    management += parse_net_list("MGMT_V6_ELEMENTS", values["MGMT_V6_ELEMENTS"])
    colocated = parse_net_list("CO_LOCATED_V4_ELEMENTS", values["CO_LOCATED_V4_ELEMENTS"])
    colocated += parse_net_list("CO_LOCATED_V6_ELEMENTS", values["CO_LOCATED_V6_ELEMENTS"])
    service_pins: list[ipaddress._BaseNetwork] = []
    for key in COLOCATED_SERVICE_KEYS:
        service_pins += parse_net_list(key, values[key])

    if not colocated:
        raise RenderError("co-located exception is empty")
    hard_denies = [
        ipaddress.ip_network(item)
        for name in ("loopback_v4", "loopback_v6", "linklocal_v4", "linklocal_v6", "metadata_v4", "metadata_v6")
        for item in FIXED_SET_ELEMENTS[name]
    ]
    for net in colocated:
        if net.prefixlen != net.max_prefixlen:
            raise RenderError(f"co-located pin {net} must be an exact /32 or /128")
        if not any(net.version == mgmt.version and net.subnet_of(mgmt) for mgmt in management):
            raise RenderError(f"co-located pin {net} is not inside management")
        for blocked in hard_denies:
            if net.version == blocked.version and net.overlaps(blocked):
                raise RenderError(f"co-located pin {net} is inside built-in hard-deny {blocked}")
    for net in service_pins:
        if net.prefixlen != net.max_prefixlen:
            raise RenderError(f"service pin {net} must be an exact /32 or /128")
        if not any(net.version == mgmt.version and net.subnet_of(mgmt) for mgmt in management):
            raise RenderError(f"service pin {net} is not inside management")
    if set(service_pins) != set(colocated):
        raise RenderError(
            "co-located exception must equal exactly the control-plane/"
            "identity/agentgateway pins inside management"
        )

    expected_proxy = _sort_nets(subtract_nets(management, colocated))
    provided_proxy = parse_net_list(
        "MGMT_PROXY_V4_ELEMENTS", values["MGMT_PROXY_V4_ELEMENTS"]
    ) + parse_net_list("MGMT_PROXY_V6_ELEMENTS", values["MGMT_PROXY_V6_ELEMENTS"])
    if set(expected_proxy) != set(provided_proxy):
        raise RenderError(
            "MGMT_PROXY elements must equal management minus exactly the "
            "co-located pins"
        )
    if not expected_proxy:
        raise RenderError("co-located exception removes the whole management deny")
    for net in management:
        if not subtract_nets([net], colocated):
            raise RenderError(
                f"management range {net} is entirely covered by co-located pins"
            )

    rendered["MGMT_PROXY_SET_BLOCK"] = (
        "\tset mgmt_proxy_v4 {\n"
        "\t\ttype ipv4_addr\n"
        "\t\tflags interval\n"
        "\t\telements = { " + rendered["MGMT_PROXY_V4_ELEMENTS"] + " }\n"
        "\t}\n\n"
        "\tset mgmt_proxy_v6 {\n"
        "\t\ttype ipv6_addr\n"
        "\t\tflags interval\n"
        "\t\telements = { " + rendered["MGMT_PROXY_V6_ELEMENTS"] + " }\n"
        "\t}"
    )
    rendered["PROXY_MGMT_DROP_V4"] = (
        '\t\tip daddr @mgmt_proxy_v4 counter name pc_eg_proxy_deny drop '
        f'comment "{VERSION} proxy-mgmt-v4"'
    )
    rendered["PROXY_MGMT_DROP_V6"] = (
        '\t\tip6 daddr @mgmt_proxy_v6 counter name pc_eg_proxy_deny drop '
        f'comment "{VERSION} proxy-mgmt-v6"'
    )
    return rendered


def validate(values: dict[str, str], proxy_user: str | None = None) -> dict[str, str]:
    if values.get("PC_EGRESS_RENDER_SENTINEL") != "RENDERED":
        raise RenderError(
            "refusing to render: set PC_EGRESS_RENDER_SENTINEL=RENDERED after "
            "replacing every documentation placeholder with host facts"
        )
    rendered = dict(values)
    for key in INT_KEYS:
        if key not in values:
            raise RenderError(f"missing required key {key}")
        try:
            rendered[key] = str(int(values[key], 10))
        except ValueError as exc:
            raise RenderError(f"{key}: not an integer") from exc
        if key == "PROXY_UID" and int(rendered[key]) == 0:
            raise RenderError("PROXY_UID must not be 0 (root)")
        if key == "PROXY_UID":
            validate_proxy_uid_range(int(rendered[key]))
    if proxy_user is not None:
        validate_proxy_uid(rendered, proxy_user)
    for key in CIDR_LIST_KEYS:
        if key not in values:
            raise RenderError(f"missing required key {key}")
        rendered[key] = validate_cidrs(key, values[key])
    rendered = _validate_co_located(rendered, values)
    for key in PORT_LIST_KEYS:
        if key not in values:
            raise RenderError(f"missing required key {key}")
        rendered[key] = validate_ports(key, values[key])
    for key in IFNAME_LIST_KEYS:
        if key not in values:
            raise RenderError(f"missing required key {key}")
        rendered[key] = validate_ifnames(key, values[key])
    if rendered["SANDBOX_IFACES"]:
        rendered["SANDBOX_IFACES_ELEMENTS"] = (
            "elements = { " + rendered["SANDBOX_IFACES"] + " }"
        )
    else:
        rendered["SANDBOX_IFACES_ELEMENTS"] = "# no declared interfaces (dynamic pc-eg-* glob only)"
    if rendered["OTHER_BRIDGE_IFACES"]:
        rendered["OTHER_BRIDGE_SET_BLOCK"] = (
            "\tset other_bridge_ifaces {\n"
            "\t\ttype ifname\n"
            "\t\telements = { " + rendered["OTHER_BRIDGE_IFACES"] + " }\n"
            "\t}"
        )
        rendered["OTHER_BRIDGE_FORWARD_DROP"] = (
            "\t\tiifname @other_bridge_ifaces counter name pc_eg_crossenv_drop "
            'drop comment "' + VERSION + ' crossenv-forward"'
        )
    else:
        # Explicit --no-other-bridge case: omit the set and its drop rule
        # together so nft never sees an empty set or an empty iifname match.
        rendered["OTHER_BRIDGE_SET_BLOCK"] = (
            "\t# other_bridge_ifaces set omitted: explicit empty-other-bridge case"
        )
        rendered["OTHER_BRIDGE_FORWARD_DROP"] = (
            "\t\t# forward cross-environment drop rule omitted with the "
            "other_bridge_ifaces set"
        )
    for key in GLOB_LIST_KEYS:
        if key not in values:
            raise RenderError(f"missing required key {key}")
        rendered[key] = validate_glob(key, values[key])
    return rendered


def expected_set_elements(values: dict[str, str]) -> dict[str, list[str]]:
    """Return the exact set elements a render of ``values`` must produce.

    This mirrors the @TOKEN@ substitution for set bodies and is the value the
    pre-create gate compares against the live table. It runs the same strict
    validation as the renderer, so a malformed or placeholder vars file fails
    closed instead of silently producing an empty expectation.
    """
    rendered = validate(values)
    key_map = dict(SET_KEY_MAP)
    if rendered.get(COLOCATED_MARKER) == "1":
        key_map["mgmt_proxy_v4"] = "MGMT_PROXY_V4_ELEMENTS"
        key_map["mgmt_proxy_v6"] = "MGMT_PROXY_V6_ELEMENTS"
    elements: dict[str, list[str]] = {}
    for name, key in key_map.items():
        raw = rendered[key]
        if name == "sandbox_ifaces" and raw == "":
            items: list[str] = []
        else:
            items = [item.strip().strip('"') for item in raw.split(",") if item.strip()]
        elements[name] = items
    for name, fixed in FIXED_SET_ELEMENTS.items():
        elements[name] = list(fixed)
    missing = set(key_map) | set(FIXED_SET_ELEMENTS)
    if set(elements) != missing:
        raise RenderError("expected element map is incomplete")
    return elements


def render(template: str, values: dict[str, str], proxy_user: str | None = None) -> str:
    rendered = validate(values, proxy_user)

    def replace(match: re.Match[str]) -> str:
        key = match.group(1)
        if key not in rendered:
            raise RenderError(f"template token @{key}@ has no value")
        return rendered[key]

    out = TOKEN_RE.sub(replace, template)
    remaining = TOKEN_RE.findall(out)
    if remaining:
        raise RenderError(f"unrendered tokens remain: {sorted(set(remaining))}")
    return out


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--template", required=True, type=Path)
    parser.add_argument("--vars", required=True, type=Path)
    parser.add_argument("--proxy-user")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--stdout", action="store_true")
    group.add_argument("--output", type=Path)
    args = parser.parse_args(argv)

    try:
        template = args.template.read_text(encoding="utf-8")
        values = parse_vars(args.vars)
        out = render(template, values, args.proxy_user)
    except (OSError, RenderError) as exc:
        print(f"render_nft=failed reason={exc}", file=sys.stderr)
        return 2

    if args.stdout:
        sys.stdout.write(out)
        return 0

    target = args.output
    assert target is not None
    out_bytes = out.encode("utf-8")
    unchanged = False
    try:
        if target.is_file() and not target.is_symlink():
            unchanged = target.read_bytes() == out_bytes
    except OSError:
        unchanged = False
    changed = not unchanged
    if changed:
        target.parent.mkdir(parents=True, exist_ok=True)
        tmp = target.with_name(target.name + ".tmp")
        tmp.write_text(out, encoding="utf-8")
        os.chmod(tmp, 0o640)
        os.replace(tmp, target)
    print(
        f"render_nft=ok output={target} bytes={len(out)} "
        f"render_changed={1 if changed else 0}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
