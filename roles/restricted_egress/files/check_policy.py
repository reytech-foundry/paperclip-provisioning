#!/usr/bin/env python3
"""Validate the loaded restricted egress policy table (text or nft JSON).

Exit 0 only when the plan-owned table is present and its normalized content is
*exactly* the reviewed policy: the same sets *and their element contents*, the
same counters, chains, base-chain type/hook/priority/policy, the pinned proxy
UID, and the same ordered rule list in every chain. Unknown/extra chains,
counters, sets, or rules are rejected, so appending an `accept`,
comment-spoofing a drop, widening a proxy allow set, or dropping a base-chain
hook fails closed.

Exit 78 on any mismatch. The adapter maps 78 to `restricted_egress_policy_missing` and
must not start a `restricted_egress` workload.

Input:
  --format text  (default)  output of `nft list table inet paperclip_restricted_egress`
  --format json             output of `nft -j list table inet paperclip_restricted_egress`
  stdin or --file FILE

Host-fact pins (required; a missing/unreadable value exits 78):
  --vars FILE               root-owned vars.env used for the render
  --expected-proxy-uid UID  exact proxy UID, or
  --proxy-user NAME         account resolved to the expected proxy UID

The live set element contents are compared exactly against --vars, and the
`meta skuid != <uid> return` rule must carry the pinned UID, so adding a range
to a proxy allow set, neutering a deny set, or swapping in another non-root
UID fails closed.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import re
import sys
from pathlib import Path

TABLE = "paperclip_restricted_egress"
VERSION = "paperclip-egress-v1"
SANDBOX_GLOB = "pc-eg-*"
SANDBOX_PREFIX = "pc-eg-"

BASE_CHAINS = {
    "sandbox_input": {"hook": "input", "priority": "filter", "policy": "accept"},
    "sandbox_forward": {"hook": "forward", "priority": "filter", "policy": "accept"},
    "proxy_output": {"hook": "output", "priority": "filter", "policy": "accept"},
}
HELPER_CHAINS = {"sandbox_input_guard", "sandbox_forward_guard"}

EXPECTED_COUNTERS = {
    "pc_eg_metadata_drop",
    "pc_eg_input_drop",
    "pc_eg_proxy_accept",
    "pc_eg_proxy_return",
    "pc_eg_crossenv_drop",
    "pc_eg_egress_drop",
    "pc_eg_ingress_drop",
    "pc_eg_proxy_deny",
    "pc_eg_proxy_default_drop",
    "pc_eg_allow_controlplane",
    "pc_eg_allow_identity",
    "pc_eg_allow_agentgateway",
    "pc_eg_allow_external",
}

# kind: iface-sandbox | iface-other | cidr-v4 | cidr-v6 | port
EXPECTED_SETS = {
    "sandbox_ifaces": ("ifname", "iface-sandbox"),
    "other_bridge_ifaces": ("ifname", "iface-other"),
    "sandbox_v4": ("ipv4_addr", "cidr-v4"),
    "sandbox_v6": ("ipv6_addr", "cidr-v6"),
    "proxy_port": ("inet_service", "port"),
    "resolver_v4": ("ipv4_addr", "cidr-v4"),
    "resolver_v6": ("ipv6_addr", "cidr-v6"),
    "loopback_v4": ("ipv4_addr", "cidr-v4"),
    "loopback_v6": ("ipv6_addr", "cidr-v6"),
    "linklocal_v4": ("ipv4_addr", "cidr-v4"),
    "linklocal_v6": ("ipv6_addr", "cidr-v6"),
    "metadata_v4": ("ipv4_addr", "cidr-v4"),
    "metadata_v6": ("ipv6_addr", "cidr-v6"),
    "mgmt_v4": ("ipv4_addr", "cidr-v4"),
    "mgmt_v6": ("ipv6_addr", "cidr-v6"),
    # The co-located-service exception set is present only for that explicit
    # shape; it equals management minus exactly the resolved service /32s and is
    # referenced only by proxy_output. The sandbox chains keep mgmt_v4/v6.
    "mgmt_proxy_v4": ("ipv4_addr", "cidr-v4"),
    "mgmt_proxy_v6": ("ipv6_addr", "cidr-v6"),
    "crossenv_v4": ("ipv4_addr", "cidr-v4"),
    "crossenv_v6": ("ipv6_addr", "cidr-v6"),
    # Static non-global deny sets for name-based external egress. The elements
    # are pinned by render_nft.FIXED_SET_ELEMENTS, so removing or weakening
    # either set fails closed.
    "non_global_v4": ("ipv4_addr", "cidr-v4"),
    "non_global_v6": ("ipv6_addr", "cidr-v6"),
    "cp_v4": ("ipv4_addr", "cidr-v4"),
    "cp_v6": ("ipv6_addr", "cidr-v6"),
    "cp_ports": ("inet_service", "port"),
    "idp_v4": ("ipv4_addr", "cidr-v4"),
    "idp_v6": ("ipv6_addr", "cidr-v6"),
    "idp_ports": ("inet_service", "port"),
    "agw_v4": ("ipv4_addr", "cidr-v4"),
    "agw_v6": ("ipv6_addr", "cidr-v6"),
    "agw_ports": ("inet_service", "port"),
}

MGMT_NAME_RE = re.compile(r"(mgmt|management|control|uplink|wan|admin)", re.I)
MGMT_IFACE_RE = re.compile(
    r"^(?:lo|eth\d.*|ens\d.*|enp\d.*|eno\d.*|enx[0-9a-f]+|bond\d.*|team\d.*|"
    r"br\d.*|docker\d.*|podman\d.*|veth.*|virbr\d.*|wlan\d.*|wl[a-z0-9]+|"
    r"tun\d.*|tap\d.*|wg\d.*|tailscale\d.*|zt[a-z0-9]+|wwan\d.*|usb\d.*|"
    r"macvtap\d.*|ip6tnl\d.*|sit\d.*|gre\d.*)$"
)
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


class Invalid(Exception):
    pass


def _iface_kind(name: str, kind: str) -> None:
    if not IFNAME_RE.fullmatch(name):
        raise Invalid(f"invalid interface name {name!r}")
    if kind == "iface-sandbox":
        if not name.startswith(SANDBOX_PREFIX):
            raise Invalid(f"sandbox interface {name!r} lacks {SANDBOX_PREFIX!r} prefix")
    elif kind == "iface-other":
        if not name.startswith("pc-"):
            raise Invalid(f"other-bridge interface {name!r} lacks 'pc-' prefix")
        if name.startswith(SANDBOX_PREFIX):
            raise Invalid(f"other-bridge interface {name!r} uses the sandbox prefix")
    if MGMT_IFACE_RE.fullmatch(name) or MGMT_NAME_RE.search(name):
        raise Invalid(f"management/control-plane interface {name!r} is forbidden")


def _set_elements(kind: str, values: list[str]) -> None:
    if not values:
        if kind == "iface-sandbox":
            return
        raise Invalid("set has no elements")
    for value in values:
        if kind in ("iface-sandbox", "iface-other"):
            _iface_kind(value, kind)
        elif kind.startswith("cidr-"):
            try:
                net = ipaddress.ip_network(value, strict=True)
            except ValueError as exc:
                raise Invalid(f"invalid CIDR {value!r}") from exc
            if net.prefixlen == 0:
                raise Invalid(f"default route {value!r} is forbidden")
            if kind == "cidr-v4" and net.version != 4:
                raise Invalid(f"v4 set contains {value!r}")
            if kind == "cidr-v6" and net.version != 6:
                raise Invalid(f"v6 set contains {value!r}")
        elif kind == "port":
            try:
                port = int(value, 10)
            except ValueError as exc:
                raise Invalid(f"invalid port {value!r}") from exc
            if not 1 <= port <= 65535:
                raise Invalid(f"port out of range {port}")


def _load_render_nft():
    """Import the renderer that owns the vars-file contract (M1 residual).

    In the repository the module lives in ``../nftables``; the apply step
    installs a copy next to ``check_policy.py``. If neither is readable the
    gate fails closed rather than skipping host-fact comparison.
    """
    here = Path(__file__).resolve().parent
    for directory in (here, here.parent / "nftables"):
        module = directory / "render_nft.py"
        if module.is_file():
            if str(directory) not in sys.path:
                sys.path.insert(0, str(directory))
            import render_nft  # noqa: PLC0415 - resolved at check time

            return render_nft
    raise Invalid("render_nft.py unavailable for expected host facts")


def load_expected(
    vars_path: Path,
    proxy_user: str | None,
    expected_uid: int | None,
) -> tuple[dict[str, list[str]], int]:
    """Load the root-owned vars and pin the exact set contents and proxy UID.

    Any unreadable, malformed, placeholder, or root-UID vars file is a gate
    failure, never an empty expectation.
    """
    render_nft = _load_render_nft()
    try:
        values = render_nft.parse_vars(Path(vars_path))
    except (OSError, render_nft.RenderError) as exc:
        raise Invalid(f"expected vars unreadable: {exc}") from exc
    try:
        elements = render_nft.expected_set_elements(values)
    except render_nft.RenderError as exc:
        raise Invalid(f"expected vars invalid: {exc}") from exc

    try:
        vars_uid = int(values["PROXY_UID"], 10)
    except (KeyError, ValueError) as exc:
        raise Invalid("expected vars PROXY_UID is missing or non-numeric") from exc
    if vars_uid == 0:
        raise Invalid("expected proxy UID must not be root")

    user_uid: int | None = None
    if proxy_user:
        try:
            import pwd  # noqa: PLC0415 - stdlib, Linux-only

            user_uid = pwd.getpwnam(proxy_user).pw_uid
        except KeyError as exc:
            raise Invalid(f"expected proxy user {proxy_user!r} does not exist") from exc
        except ImportError as exc:  # pragma: no cover - non-POSIX host
            raise Invalid("cannot resolve --proxy-user on this host") from exc

    if expected_uid is not None:
        uid = expected_uid
    elif user_uid is not None:
        uid = user_uid
    else:
        uid = vars_uid
    if uid == 0:
        raise Invalid("expected proxy UID must not be root")
    if user_uid is not None and user_uid != uid:
        raise Invalid(f"proxy user resolves to {user_uid}, expected {uid}")
    if uid != vars_uid:
        raise Invalid(f"expected proxy UID {uid} does not match vars PROXY_UID {vars_uid}")

    return elements, uid


def _strip_handle(line: str) -> str:
    return re.sub(r"\s*#\s*handle\s+\d+.*$", "", line).strip()


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def _split_comment(line: str) -> tuple[str, str]:
    match = re.search(r'\s+comment\s+"((?:[^"\\]|\\.)*)"\s*$', line)
    if match:
        return line[: match.start()].strip(), match.group(1)
    return line, ""


def _split_values(value: str) -> list[str]:
    return [_unquote(item) for item in value.split(",") if item.strip()]


def parse_rule_text(line: str) -> dict:
    line = _strip_handle(line)
    if not line:
        raise Invalid("empty rule")
    body, comment = _split_comment(line)
    tokens = body.split()
    spec = {
        "selectors": [],
        "counter": None,
        "verdict": None,
        "target": None,
        "comment": comment,
    }
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token in ("iifname", "oifname"):
            if index + 1 >= len(tokens):
                raise Invalid(f"truncated {token}")
            spec["selectors"].append((f"meta.{token}", "==", _unquote(tokens[index + 1])))
            index += 2
        elif token in ("ip", "ip6"):
            if index + 2 >= len(tokens):
                raise Invalid(f"truncated {token}")
            direction = tokens[index + 1]
            if direction not in ("saddr", "daddr"):
                raise Invalid(f"unsupported address selector {token} {direction}")
            spec["selectors"].append((f"{token}.{direction}", "==", _unquote(tokens[index + 2])))
            index += 3
        elif token == "ct":
            if index + 2 >= len(tokens) or tokens[index + 1] != "state":
                raise Invalid("unsupported ct selector")
            values = tuple(_split_values(tokens[index + 2]))
            spec["selectors"].append(("ct.state", "in", values))
            index += 3
        elif token in ("tcp", "udp"):
            if index + 2 >= len(tokens) or tokens[index + 1] != "dport":
                raise Invalid(f"unsupported {token} selector")
            spec["selectors"].append((f"{token}.dport", "==", _unquote(tokens[index + 2])))
            index += 3
        elif token == "meta":
            if index + 3 >= len(tokens) or tokens[index + 1] != "skuid":
                raise Invalid("unsupported meta selector")
            op = tokens[index + 2]
            if op not in ("==", "!="):
                raise Invalid(f"unsupported meta operator {op}")
            spec["selectors"].append(("meta.skuid", op, tokens[index + 3]))
            index += 4
        elif token == "counter":
            index += 1
            name = None
            while index < len(tokens):
                if tokens[index] == "name" and index + 1 < len(tokens):
                    name = _unquote(tokens[index + 1])
                    index += 2
                elif tokens[index] in ("packets", "bytes") and index + 1 < len(tokens):
                    index += 2
                else:
                    break
            spec["counter"] = name or "anonymous"
        elif token in ("accept", "drop", "return"):
            if spec["verdict"] is not None:
                raise Invalid("multiple verdicts in one rule")
            spec["verdict"] = token
            index += 1
        elif token in ("jump", "goto"):
            if index + 1 >= len(tokens):
                raise Invalid(f"truncated {token}")
            spec["verdict"] = token
            spec["target"] = _unquote(tokens[index + 1])
            index += 2
        else:
            raise Invalid(f"unknown rule token {token!r}")
    if spec["verdict"] is None:
        raise Invalid("rule has no verdict")
    return spec


_META_LEFT = {"iifname", "oifname", "skuid"}
_PAYLOAD_LEFT = {"ip": {"saddr", "daddr"}, "ip6": {"saddr", "daddr"}, "tcp": {"dport"}, "udp": {"dport"}}


def _json_left(left) -> tuple[str, str]:
    if not isinstance(left, dict) or len(left) != 1:
        raise Invalid("unsupported JSON match left side")
    kind, payload = next(iter(left.items()))
    if kind == "meta":
        key = payload.get("key") if isinstance(payload, dict) else None
        if key not in _META_LEFT:
            raise Invalid(f"unsupported meta key {key!r}")
        return "meta", str(key)
    if kind == "payload":
        if not isinstance(payload, dict):
            raise Invalid("unsupported payload")
        protocol = payload.get("protocol")
        field = payload.get("field")
        if protocol not in _PAYLOAD_LEFT or field not in _PAYLOAD_LEFT[protocol]:
            raise Invalid(f"unsupported payload {protocol}.{field}")
        return str(protocol), str(field)
    if kind == "ct":
        key = payload.get("key") if isinstance(payload, dict) else None
        if key != "state":
            raise Invalid(f"unsupported ct key {key!r}")
        return "ct", "state"
    raise Invalid(f"unsupported JSON left kind {kind!r}")


def parse_rule_json(rule: dict) -> dict:
    expr = rule.get("expr")
    if not isinstance(expr, list):
        raise Invalid("rule expr is not a list")
    spec = {
        "selectors": [],
        "counter": None,
        "verdict": None,
        "target": None,
        "comment": str(rule.get("comment", "")),
    }
    for item in expr:
        if not isinstance(item, dict) or len(item) != 1:
            raise Invalid("unsupported JSON expression")
        kind, payload = next(iter(item.items()))
        if kind == "match":
            if not isinstance(payload, dict):
                raise Invalid("unsupported match")
            op = payload.get("op")
            if op not in ("==", "!=", "in"):
                raise Invalid(f"unsupported match operator {op!r}")
            left_kind, left_field = _json_left(payload.get("left"))
            right = payload.get("right")
            if left_kind == "ct":
                values = right if isinstance(right, list) else [right]
                spec["selectors"].append(("ct.state", "in", tuple(str(v) for v in values)))
            else:
                if isinstance(right, (list, dict)):
                    raise Invalid("unsupported match right side")
                spec["selectors"].append((f"{left_kind}.{left_field}", op, str(right)))
        elif kind == "counter":
            if isinstance(payload, dict) and payload.get("name"):
                spec["counter"] = str(payload["name"])
            else:
                spec["counter"] = "anonymous"
        elif kind in ("accept", "drop", "return"):
            if spec["verdict"] is not None:
                raise Invalid("multiple verdicts in one rule")
            spec["verdict"] = kind
        elif kind in ("jump", "goto"):
            if not isinstance(payload, str):
                raise Invalid("unsupported jump target")
            spec["verdict"] = kind
            spec["target"] = payload
        else:
            raise Invalid(f"unsupported JSON expression {kind!r}")
    if spec["verdict"] is None:
        raise Invalid("rule has no verdict")
    return spec


def R(*selectors, counter=None, verdict="drop", target=None, comment=""):
    return {
        "selectors": list(selectors),
        "counter": counter,
        "verdict": verdict,
        "target": target,
        "comment": comment,
    }


def expected_rules(empty_other_bridge: bool = False, co_located: bool = False) -> dict[str, list[dict]]:
    s = SANDBOX_GLOB
    proxy_mgmt_v4 = "@mgmt_proxy_v4" if co_located else "@mgmt_v4"
    proxy_mgmt_v6 = "@mgmt_proxy_v6" if co_located else "@mgmt_v6"
    forward_guard = []
    if not empty_other_bridge:
        forward_guard.append(
            R(("meta.iifname", "==", "@other_bridge_ifaces"), counter="pc_eg_crossenv_drop",
              comment=f"{VERSION} crossenv-forward")
        )
    forward_guard.append(R(counter="pc_eg_egress_drop", comment=f"{VERSION} no-egress-forward"))
    return {
        "sandbox_input": [
            R(("meta.iifname", "==", s), verdict="jump", target="sandbox_input_guard",
              comment=f"{VERSION} sandbox-ifname"),
            R(("ip.saddr", "==", "@sandbox_v4"), verdict="jump", target="sandbox_input_guard",
              comment=f"{VERSION} sandbox-v4-source"),
            R(("ip6.saddr", "==", "@sandbox_v6"), verdict="jump", target="sandbox_input_guard",
              comment=f"{VERSION} sandbox-v6-source"),
        ],
        "sandbox_input_guard": [
            R(("ip.daddr", "==", "@metadata_v4"), counter="pc_eg_metadata_drop", comment=f"{VERSION} metadata-v4"),
            R(("ip6.daddr", "==", "@metadata_v6"), counter="pc_eg_metadata_drop", comment=f"{VERSION} metadata-v6"),
            R(("ip.daddr", "==", "@loopback_v4"), counter="pc_eg_input_drop", comment=f"{VERSION} loopback-v4"),
            R(("ip6.daddr", "==", "@loopback_v6"), counter="pc_eg_input_drop", comment=f"{VERSION} loopback-v6"),
            R(("ip.daddr", "==", "@linklocal_v4"), counter="pc_eg_input_drop", comment=f"{VERSION} linklocal-v4"),
            R(("ip6.daddr", "==", "@linklocal_v6"), counter="pc_eg_input_drop", comment=f"{VERSION} linklocal-v6"),
            R(("ip.daddr", "==", "@mgmt_v4"), counter="pc_eg_input_drop", comment=f"{VERSION} mgmt-v4"),
            R(("ip6.daddr", "==", "@mgmt_v6"), counter="pc_eg_input_drop", comment=f"{VERSION} mgmt-v6"),
            R(("ip.daddr", "==", "@crossenv_v4"), counter="pc_eg_input_drop", comment=f"{VERSION} crossenv-v4"),
            R(("ip6.daddr", "==", "@crossenv_v6"), counter="pc_eg_input_drop", comment=f"{VERSION} crossenv-v6"),
            R(("ct.state", "in", ("established", "related")), verdict="accept", comment=f"{VERSION} proxy-return"),
            R(("tcp.dport", "==", "@proxy_port"), ("ct.state", "in", ("new",)),
              counter="pc_eg_proxy_accept", verdict="accept", comment=f"{VERSION} proxy-new"),
            R(counter="pc_eg_input_drop", comment=f"{VERSION} default-deny"),
        ],
        "sandbox_forward": [
            R(("meta.iifname", "==", s), verdict="jump", target="sandbox_forward_guard",
              comment=f"{VERSION} sandbox-ifname"),
            R(("ip.saddr", "==", "@sandbox_v4"), verdict="jump", target="sandbox_forward_guard",
              comment=f"{VERSION} sandbox-v4-source"),
            R(("ip6.saddr", "==", "@sandbox_v6"), verdict="jump", target="sandbox_forward_guard",
              comment=f"{VERSION} sandbox-v6-source"),
            R(("meta.oifname", "==", s), ("ct.state", "in", ("established", "related")),
              verdict="accept", comment=f"{VERSION} return-to-sandbox-ifname"),
            R(("ip.daddr", "==", "@sandbox_v4"), ("ct.state", "in", ("established", "related")),
              verdict="accept", comment=f"{VERSION} return-to-sandbox-v4"),
            R(("ip6.daddr", "==", "@sandbox_v6"), ("ct.state", "in", ("established", "related")),
              verdict="accept", comment=f"{VERSION} return-to-sandbox-v6"),
            R(("meta.oifname", "==", s), counter="pc_eg_ingress_drop", comment=f"{VERSION} no-ingress-ifname"),
            R(("ip.daddr", "==", "@sandbox_v4"), counter="pc_eg_ingress_drop", comment=f"{VERSION} no-ingress-v4"),
            R(("ip6.daddr", "==", "@sandbox_v6"), counter="pc_eg_ingress_drop", comment=f"{VERSION} no-ingress-v6"),
        ],
        "sandbox_forward_guard": forward_guard,
        "proxy_output": [
            R(("meta.skuid", "!=", "@PROXY_UID@"), verdict="return", comment=f"{VERSION} not-proxy"),
            R(("ip.daddr", "==", "@resolver_v4"), ("udp.dport", "==", "53"), verdict="accept",
              comment=f"{VERSION} resolver-v4-udp"),
            R(("ip.daddr", "==", "@resolver_v4"), ("tcp.dport", "==", "53"), verdict="accept",
              comment=f"{VERSION} resolver-v4-tcp"),
            R(("ip6.daddr", "==", "@resolver_v6"), ("udp.dport", "==", "53"), verdict="accept",
              comment=f"{VERSION} resolver-v6-udp"),
            R(("ip6.daddr", "==", "@resolver_v6"), ("tcp.dport", "==", "53"), verdict="accept",
              comment=f"{VERSION} resolver-v6-tcp"),
            R(("ip.daddr", "==", "@loopback_v4"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-loopback-v4"),
            R(("ip6.daddr", "==", "@loopback_v6"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-loopback-v6"),
            R(("ip.daddr", "==", "@linklocal_v4"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-linklocal-v4"),
            R(("ip6.daddr", "==", "@linklocal_v6"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-linklocal-v6"),
            R(("ip.daddr", "==", "@metadata_v4"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-metadata-v4"),
            R(("ip6.daddr", "==", "@metadata_v6"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-metadata-v6"),
            R(("ip.daddr", "==", proxy_mgmt_v4), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-mgmt-v4"),
            R(("ip6.daddr", "==", proxy_mgmt_v6), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-mgmt-v6"),
            R(("ip.daddr", "==", "@crossenv_v4"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-crossenv-v4"),
            R(("ip6.daddr", "==", "@crossenv_v6"), counter="pc_eg_proxy_deny", comment=f"{VERSION} proxy-crossenv-v6"),
            R(("ip.daddr", "==", "@cp_v4"), ("tcp.dport", "==", "@cp_ports"), counter="pc_eg_allow_controlplane",
              verdict="accept", comment=f"{VERSION} allow-controlplane-v4"),
            R(("ip6.daddr", "==", "@cp_v6"), ("tcp.dport", "==", "@cp_ports"), counter="pc_eg_allow_controlplane",
              verdict="accept", comment=f"{VERSION} allow-controlplane-v6"),
            R(("ip.daddr", "==", "@idp_v4"), ("tcp.dport", "==", "@idp_ports"), counter="pc_eg_allow_identity",
              verdict="accept", comment=f"{VERSION} allow-identity-v4"),
            R(("ip6.daddr", "==", "@idp_v6"), ("tcp.dport", "==", "@idp_ports"), counter="pc_eg_allow_identity",
              verdict="accept", comment=f"{VERSION} allow-identity-v6"),
            R(("ip.daddr", "==", "@agw_v4"), ("tcp.dport", "==", "@agw_ports"), counter="pc_eg_allow_agentgateway",
              verdict="accept", comment=f"{VERSION} allow-agentgateway-v4"),
            R(("ip6.daddr", "==", "@agw_v6"), ("tcp.dport", "==", "@agw_ports"), counter="pc_eg_allow_agentgateway",
              verdict="accept", comment=f"{VERSION} allow-agentgateway-v6"),
            # Return-only exemption for sandbox clients: the proxy's SYN-ACK to
            # a sandbox connection is a locally generated packet owned by the
            # proxy UID, so it reaches this chain. Only established/related
            # return traffic is accepted; a proxy-originated new connection into
            # a sandbox still falls through to the non-global drop below.
            R(("ip.daddr", "==", "@sandbox_v4"), ("ct.state", "in", ("established", "related")),
              counter="pc_eg_proxy_return", verdict="accept",
              comment=f"{VERSION} proxy-return-sandbox-v4"),
            R(("ip6.daddr", "==", "@sandbox_v6"), ("ct.state", "in", ("established", "related")),
              counter="pc_eg_proxy_return", verdict="accept",
              comment=f"{VERSION} proxy-return-sandbox-v6"),
            # The exact co-located pins and the sandbox return accepts above are
            # the only non-global destinations the proxy may reach; everything
            # else non-global is dropped before the reviewed external accept.
            R(("ip.daddr", "==", "@non_global_v4"), counter="pc_eg_proxy_deny",
              comment=f"{VERSION} proxy-non-global-v4"),
            R(("ip6.daddr", "==", "@non_global_v6"), counter="pc_eg_proxy_deny",
              comment=f"{VERSION} proxy-non-global-v6"),
            # One external accept for the proxy UID. The chain's first rule
            # returns for every other uid. There is no port-80 rule.
            R(("tcp.dport", "==", "443"), counter="pc_eg_allow_external",
              verdict="accept", comment=f"{VERSION} allow-external"),
            R(counter="pc_eg_proxy_default_drop", comment=f"{VERSION} proxy-default-deny"),
        ],
    }


def _parse_set_body(name: str, body: str) -> dict:
    if name not in EXPECTED_SETS:
        raise Invalid(f"unknown set {name}")
    expected_type, kind = EXPECTED_SETS[name]
    type_match = re.search(r"\btype\s+(\w+)", body)
    if not type_match or type_match.group(1) != expected_type:
        raise Invalid(f"set {name} has the wrong type")
    flags_match = re.search(r"\bflags\s+([a-z, ]+)", body)
    flags = {item.strip() for item in flags_match.group(1).split(",")} if flags_match else set()
    if kind.startswith("cidr") and "interval" not in flags:
        raise Invalid(f"set {name} is missing flags interval")
    elements_match = re.search(r"elements\s*=\s*\{(.*?)\}", body, re.S)
    if not elements_match:
        if kind == "iface-sandbox":
            values: list[str] = []
        else:
            raise Invalid(f"set {name} has no elements")
    else:
        values = [_unquote(item.strip()) for item in elements_match.group(1).split(",") if item.strip()]
    _set_elements(kind, values)
    return {"type": expected_type, "kind": kind, "elements": values}


# nft accepts unquoted object names containing `-` and `.`. A narrower grammar
# silently skipped such a name, so an extra `chain evil-chain { ... }` stayed
# invisible to the inventory checks and the gate still passed (security review
# B1). Parse the full legal name set and reject any leftover top-level content.
_TOP_BLOCK_RE = re.compile(
    r"(?m)^[ \t]*(set|chain|counter)[ \t]+([A-Za-z0-9_.-]+)[ \t]*\{"
)
_TOP_COMMENT_RE = re.compile(r'comment[ \t]+"(?:[^"\\]|\\.)*"$')


def _reject_unparsed(chunk: str) -> None:
    """Fail closed on top-level content that is not a parsed block."""
    for line in chunk.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if _TOP_COMMENT_RE.fullmatch(stripped):
            continue
        raise Invalid(f"unparsed nftables content: {stripped[:80]!r}")


def _blocks(body: str) -> list[tuple[str, str, str]]:
    """Return (kind, name, inner) for each top-level block in table bodies.

    Any non-blank top-level content that is not a parsed set/chain/counter
    (or the table-level comment) fails closed, so an extra object with a
    legal-but-unmatched name cannot hide from the inventory checks.
    """
    blocks = []
    spans: list[tuple[int, int]] = []
    index = 0
    while True:
        match = _TOP_BLOCK_RE.search(body, index)
        if not match:
            break
        depth = 0
        start = body.find("{", match.start())
        for pos in range(start, len(body)):
            if body[pos] == "{":
                depth += 1
            elif body[pos] == "}":
                depth -= 1
                if depth == 0:
                    blocks.append((match.group(1), match.group(2), body[start + 1 : pos]))
                    spans.append((match.start(), pos + 1))
                    index = pos + 1
                    break
        else:
            raise Invalid(f"unbalanced block {match.group(2)}")
    cursor = 0
    for start, end in spans:
        _reject_unparsed(body[cursor:start])
        cursor = end
    _reject_unparsed(body[cursor:])
    return blocks


def _normalize_element(kind: str, value: str) -> str:
    if kind.startswith("cidr-"):
        try:
            return str(ipaddress.ip_network(value, strict=False))
        except ValueError:
            return value
    if kind == "port":
        try:
            return str(int(value, 10))
        except ValueError:
            return value
    return value


def _check_sets(sets: dict[str, dict], expected: dict[str, list[str]]) -> None:
    co_located = "mgmt_proxy_v4" in expected or "mgmt_proxy_v6" in expected
    empty_other = expected.get("other_bridge_ifaces") == []
    expected_keys = set(EXPECTED_SETS)
    if not co_located:
        expected_keys.discard("mgmt_proxy_v4")
        expected_keys.discard("mgmt_proxy_v6")
    if set(expected) != expected_keys:
        raise Invalid("expected set inventory is incomplete")
    required = set(expected_keys)
    if empty_other:
        # The reviewed empty-other-bridge shape omits this set entirely.
        required.discard("other_bridge_ifaces")
    extra = set(sets) - set(EXPECTED_SETS)
    if not co_located and ({"mgmt_proxy_v4", "mgmt_proxy_v6"} & set(sets)):
        raise Invalid("mgmt_proxy sets present without a co-located-service exception")
    if co_located and not {"mgmt_proxy_v4", "mgmt_proxy_v6"} <= set(sets):
        raise Invalid("co-located-service exception is missing its mgmt_proxy sets")
    missing = required - set(sets)
    if missing:
        raise Invalid(f"missing sets: {sorted(missing)}")
    if extra:
        raise Invalid(f"unknown sets: {sorted(extra)}")
    for name, expected_values in expected.items():
        if name == "other_bridge_ifaces" and empty_other:
            # Exact empty shape: the set must be absent, not present-and-empty.
            if name in sets:
                raise Invalid(
                    "other_bridge_ifaces set present but the expected "
                    "empty-other-bridge shape omits it"
                )
            continue
        kind = EXPECTED_SETS[name][1]
        got = sets[name]["elements"]
        want_norm = sorted(_normalize_element(kind, value) for value in expected_values)
        got_norm = sorted(_normalize_element(kind, value) for value in got)
        if want_norm != got_norm:
            raise Invalid(
                f"set {name} elements differ: expected {want_norm} got {got_norm}"
            )


def _check_counters(counters: set[str]) -> None:
    missing = EXPECTED_COUNTERS - counters
    extra = counters - EXPECTED_COUNTERS
    if missing:
        raise Invalid(f"missing counters: {sorted(missing)}")
    if extra:
        raise Invalid(f"unknown counters: {sorted(extra)}")


def _check_chains(chains: dict[str, dict]) -> None:
    expected = set(BASE_CHAINS) | HELPER_CHAINS
    missing = expected - set(chains)
    extra = set(chains) - expected
    if missing:
        raise Invalid(f"missing chains: {sorted(missing)}")
    if extra:
        raise Invalid(f"unknown chains: {sorted(extra)}")


def _rules_equal(want: dict, got: dict, expected_uid: int) -> bool:
    if {k: v for k, v in want.items() if k != "selectors"} != {
        k: v for k, v in got.items() if k != "selectors"
    }:
        return False
    if len(want["selectors"]) != len(got["selectors"]):
        return False
    for (wk, wop, wv), (gk, gop, gv) in zip(want["selectors"], got["selectors"]):
        if wk != gk or wop != gop:
            return False
        if wk == "meta.skuid" and wv == "@PROXY_UID@":
            # Pin the exact proxy UID; any other non-root UID is drift.
            if str(gv) != str(expected_uid):
                return False
        elif wv != gv:
            return False
    return True


def _compare_rules(
    chains: dict[str, dict],
    expected_uid: int,
    expected_sets: dict[str, list[str]],
) -> None:
    empty_other = expected_sets.get("other_bridge_ifaces") == []
    co_located = "mgmt_proxy_v4" in expected_sets or "mgmt_proxy_v6" in expected_sets
    expected = expected_rules(empty_other, co_located)
    for name, rules in expected.items():
        actual = chains[name]["rules"]
        if len(actual) != len(rules):
            raise Invalid(f"chain {name} has {len(actual)} rules, expected {len(rules)}")
        for index, (want, got) in enumerate(zip(rules, actual)):
            if not _rules_equal(want, got, expected_uid):
                raise Invalid(
                    f"chain {name} rule {index} differs: "
                    f"expected {want['selectors']}/{want['counter']}/{want['verdict']}/{want['comment']!r} "
                    f"got {got['selectors']}/{got['counter']}/{got['verdict']}/{got['comment']!r}"
                )


def _require_expected(expected_sets, expected_uid) -> None:
    if expected_sets is None or expected_uid is None:
        raise Invalid("expected host facts (set elements and proxy UID) are required")


def check_text(text: str, expected_sets: dict[str, list[str]] | None = None,
               expected_uid: int | None = None) -> list[str]:
    _require_expected(expected_sets, expected_uid)
    if "flush ruleset" in text:
        raise Invalid("flush ruleset present")
    if f"table inet {TABLE}" not in text:
        raise Invalid(f"exact table inet {TABLE} not present")
    if text.count("table inet") != 1:
        raise Invalid("more than one table present")
    start = text.find(f"table inet {TABLE}")
    brace = text.find("{", start)
    if brace < 0:
        raise Invalid("table block missing")
    depth = 0
    end = -1
    for pos in range(brace, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                end = pos
                break
    if end < 0:
        raise Invalid("unbalanced table block")
    body = text[brace + 1 : end]
    if not re.search(r'comment\s+"' + re.escape(VERSION) + r'"', body):
        raise Invalid("version comment missing")

    sets: dict[str, dict] = {}
    counters: set[str] = set()
    chains: dict[str, dict] = {}
    for kind, name, inner in _blocks(body):
        if kind == "set":
            sets[name] = _parse_set_body(name, inner)
        elif kind == "counter":
            counters.add(name)
        elif kind == "chain":
            lines = [_strip_handle(line) for line in inner.splitlines()]
            lines = [line for line in lines if line]
            base = None
            pending_policy = False
            rules: list[dict] = []
            for line in lines:
                if line.startswith("type "):
                    if base is not None or rules:
                        raise Invalid(f"chain {name} has a misplaced type line")
                    match = re.fullmatch(
                        r"type\s+filter\s+hook\s+(input|forward|output)\s+priority\s+(\S+);"
                        r"(?:\s*policy\s+(accept|drop);)?",
                        line,
                    )
                    if not match:
                        raise Invalid(f"chain {name} has an invalid base-chain line: {line!r}")
                    priority = "filter" if match.group(2) in ("filter", "0") else match.group(2)
                    base = {"hook": match.group(1), "priority": priority, "policy": match.group(3)}
                    pending_policy = match.group(3) is None
                elif pending_policy and line.startswith("policy "):
                    match = re.fullmatch(r"policy\s+(accept|drop);", line)
                    if not match:
                        raise Invalid(f"chain {name} has an invalid policy line")
                    base["policy"] = match.group(1)
                    pending_policy = False
                elif line.startswith("policy "):
                    raise Invalid(f"chain {name} has a policy line without type")
                else:
                    rules.append(parse_rule_text(line))
            if base is not None and base.get("policy") is None:
                raise Invalid(f"chain {name} has no policy")
            if name in BASE_CHAINS:
                if base != BASE_CHAINS[name]:
                    raise Invalid(f"chain {name} is not the expected base chain")
            elif name in HELPER_CHAINS:
                if base is not None:
                    raise Invalid(f"helper chain {name} must not be a base chain")
            chains[name] = {"base": base, "rules": rules}

    _check_sets(sets, expected_sets)
    _check_counters(counters)
    _check_chains(chains)
    _compare_rules(chains, expected_uid, expected_sets)
    return [
        "chains=5",
        "base_chains=3",
        f"dynamic_bridge_glob={SANDBOX_GLOB}",
        "rules=exhaustive",
        "sets_exact=yes",
        f"proxy_uid={expected_uid}",
        "metadata_first=yes",
        "forward_denies=yes",
        "proxy_default_deny=yes",
        "external_allow=443",
        "non_global_deny=yes",
        f"co_located_exception={'yes' if ('mgmt_proxy_v4' in expected_sets or 'mgmt_proxy_v6' in expected_sets) else 'no'}",
        f"other_bridge_shape={'empty' if expected_sets.get('other_bridge_ifaces') == [] else 'declared'}",
    ]


def check_json(document, expected_sets: dict[str, list[str]] | None = None,
               expected_uid: int | None = None) -> list[str]:
    _require_expected(expected_sets, expected_uid)
    if not isinstance(document, dict):
        raise Invalid("top-level JSON is not an object")
    items = document.get("nftables", [])
    if not isinstance(items, list):
        raise Invalid("nftables is not a list")
    tables = [
        item["table"] for item in items
        if isinstance(item, dict) and "table" in item
        and item["table"].get("name") == TABLE
    ]
    if len(tables) != 1:
        raise Invalid(f"exact table inet {TABLE} not present exactly once")
    table = tables[0]
    if table.get("family") != "inet":
        raise Invalid("table family is not inet")
    if VERSION not in (table.get("comment") or ""):
        raise Invalid("version comment missing")

    sets: dict[str, dict] = {}
    counters: set[str] = set()
    chains: dict[str, dict] = {}
    for item in items:
        if not isinstance(item, dict):
            raise Invalid("nftables item is not an object")
        if "table" in item or "metainfo" in item:
            continue
        if "set" in item:
            entry = item["set"]
            name = entry.get("name")
            if name not in EXPECTED_SETS:
                raise Invalid(f"unknown set {name!r}")
            expected_type, kind = EXPECTED_SETS[name]
            if entry.get("type") != expected_type:
                raise Invalid(f"set {name} has the wrong type")
            flags = {str(flag) for flag in entry.get("flags", [])}
            if kind.startswith("cidr") and "interval" not in flags:
                raise Invalid(f"set {name} is missing flags interval")
            raw = entry.get("elem", [])
            values = [str(value) for value in raw] if isinstance(raw, list) else [str(raw)]
            _set_elements(kind, values)
            sets[name] = {"type": expected_type, "kind": kind, "elements": values}
        elif "counter" in item:
            entry = item["counter"]
            name = entry.get("name")
            if not name:
                raise Invalid("anonymous top-level counter")
            counters.add(str(name))
        elif "chain" in item:
            entry = item["chain"]
            name = entry.get("name")
            if name not in BASE_CHAINS and name not in HELPER_CHAINS:
                raise Invalid(f"unknown chain {name!r}")
            if name in BASE_CHAINS:
                expected = BASE_CHAINS[name]
                if (
                    entry.get("type") != "filter"
                    or entry.get("hook") != expected["hook"]
                    or entry.get("prio") not in (0, "filter")
                    or entry.get("policy") != expected["policy"]
                ):
                    raise Invalid(f"chain {name} is not the expected base chain")
                base = expected
            else:
                if entry.get("type") is not None:
                    raise Invalid(f"helper chain {name} must not be a base chain")
                base = None
            chains[name] = {"base": base, "rules": []}
        elif "rule" in item:
            entry = item["rule"]
            name = entry.get("chain")
            if name not in chains:
                raise Invalid(f"rule for unknown chain {name!r}")
            chains[name]["rules"].append(parse_rule_json(entry))
        else:
            raise Invalid("unsupported nftables item")

    _check_sets(sets, expected_sets)
    _check_counters(counters)
    _check_chains(chains)
    _compare_rules(chains, expected_uid, expected_sets)
    return [
        "chains=5",
        "base_chains=3",
        f"dynamic_bridge_glob={SANDBOX_GLOB}",
        "rules=exhaustive",
        "sets_exact=yes",
        f"proxy_uid={expected_uid}",
        "metadata_first=yes",
        "forward_denies=yes",
        "proxy_default_deny=yes",
        "external_allow=443",
        "non_global_deny=yes",
        f"co_located_exception={'yes' if ('mgmt_proxy_v4' in expected_sets or 'mgmt_proxy_v6' in expected_sets) else 'no'}",
        f"other_bridge_shape={'empty' if expected_sets.get('other_bridge_ifaces') == [] else 'declared'}",
    ]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--format", choices=("text", "json"), default="text")
    parser.add_argument("--file", type=Path)
    parser.add_argument("--vars", type=Path, help="root-owned rendered vars file")
    parser.add_argument("--proxy-user", help="proxy account whose UID must match")
    parser.add_argument("--expected-proxy-uid", type=int, help="exact proxy UID")
    args = parser.parse_args(argv)

    try:
        if args.vars is None:
            raise Invalid("--vars with the root-owned vars file is required")
        expected_sets, expected_uid = load_expected(
            args.vars, args.proxy_user, args.expected_proxy_uid
        )
        raw = args.file.read_text(encoding="utf-8") if args.file else sys.stdin.read()
        if args.format == "json":
            checks = check_json(json.loads(raw), expected_sets, expected_uid)
        else:
            checks = check_text(raw, expected_sets, expected_uid)
    except (OSError, json.JSONDecodeError, Invalid) as exc:
        print(f"restricted_egress_policy=failed reason={exc}")
        print("gate=fail")
        return 78

    print("restricted_egress_policy=present")
    print(f"table=inet {TABLE}")
    print(f"version={VERSION}")
    for check in checks:
        print(check)
    print("gate=pass")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
