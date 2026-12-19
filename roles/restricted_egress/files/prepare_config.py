#!/usr/bin/env python3
"""Prepare the restricted egress config files from explicit inputs.

This tool derives `/etc/paperclip-egress/vars.env` and
`/etc/paperclip-egress/proxy.json` from a small set of explicit operator inputs and
read-only host facts. It never loads netfilter, creates a bridge, starts a
service, writes `/etc` in `--check` mode, or guesses a security-relevant range.

The generated ownership matches the reviewed units: the directory and
`proxy.json` are group-readable by `paperclip-egress` so the proxy (which runs
as that user) can read them, while `vars.env` stays root-only because the
renderer runs as root.

Usage (on the host, inside the approved window):

  sudo python3 roles/restricted_egress/files/prepare_config.py \
    --check \
    --sandbox-cidr <CIDR> \
    --management-cidr <CIDR> --crossenv-cidr <CIDR> \
    --control-plane-host <FQDN> --control-plane-port <PORT> \
    --identity-host <FQDN> --identity-port <PORT> \
    --agentgateway-host <FQDN> --agentgateway-port <PORT> \
    --registry '{"host":"<FQDN>","ports":[443]}' \
    --package-source '{"host":"<FQDN>","ports":[443]}' \
    --proxy-uid <UID> --proxy-port <PORT>

  External registry/package entries are name+port only in this version: they
  are never resolved here and carry no CIDR pin in vars.env or proxy.json. A
  legacy `cidrs` field is still accepted for its deny-range check only.

  sudo ... --apply [--replace --confirm-replace 'replace restricted egress config']

  Add --no-other-bridge only when the host genuinely has no non-sandbox
  `pc-*` bridge; the tool refuses it if one exists or if it is combined with
  --other-bridge-iface. The empty case omits the set and its forward rule from
  the rendered policy instead of emitting an empty nft set.

  Add --co-located-service only for a single-host install where the control
  plane, identity, and Agentgateway are served by the host itself on an address
  inside the management CIDR. It is explicit and fail-closed: every
  control-plane/identity/agentgateway pin must be an exact /32 or /128 inside
  management, registry/package pins may not be inside management, and the
  sandbox chains keep the full management deny. The tool derives a
  `mgmt_proxy` deny set equal to management minus exactly those pins; only the
  proxy output chain uses it. Without the flag, an allow pin inside management
  still fails `deny_contains_allow` exactly as before.

Every value is validated before anything is written. `--apply` writes the pair
atomically as `/etc/paperclip-egress` 0750 root:paperclip-egress, `vars.env` 0600
root:root, and `proxy.json` 0640 root:paperclip-egress. It then runs the
reviewed renderer in check mode, self-loads the reviewed proxy as root, and
self-loads it again as the proxy service identity (setpriv) so root cannot mask
an EACCES for the reviewed unit. The service-identity self-load executes the
installed unit binary `/usr/local/lib/paperclip-egress/allowlist_proxy.py` (which
must be byte-identical to `<checkout>/proxy/allowlist_proxy.py`) rather than the
checkout copy, because the checkout may sit under a parent the service identity
cannot traverse. A missing or unreadable installed copy fails with
`proxy_bin_unreachable`; a digest mismatch fails with `proxy_bin_digest`. Any
failure after the first replace restores both files and exits non-zero.

Host facts (resolver addresses, existing `pc-eg-*`/`pc-*` bridges, and the
`paperclip-egress` UID) are read from the host. The explicit `--proxy-uid` must
reconcile with the host user; the tool never trusts the flag alone.

Offline tests may set `PC_EGRESS_OFFLINE_TESTS=1` and use `--offline-fixture` with
`--sysroot` and documentation ranges. That mode is refused for a real apply.
"""

from __future__ import annotations

import argparse
import grp
import hashlib
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path

LIB_DIR = Path(__file__).resolve().parent
RENDERER = LIB_DIR / "render-nft.sh"
PROXY = LIB_DIR / "allowlist_proxy.py"
INSTALLED_PROXY = Path("/usr/local/lib/paperclip-egress/allowlist_proxy.py")

DEFAULT_PROXY_USER = "paperclip-egress"
DEFAULT_CONF_DIR = Path("/etc/paperclip-egress")
CONFIRM_REPLACE = "replace restricted egress config"
TOKEN_FILE = "/etc/paperclip-egress/proxy-tokens.json"
VERSION = "paperclip-egress-v1"
SANDBOX_GLOB = "pc-eg-*"
SANDBOX_BRIDGE_PREFIX = "pc-eg-"
OTHER_BRIDGE_PREFIX = "pc-"
BRIDGE_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")

# Stable exit codes: one distinct reason per fail-closed class.
EXIT = {
    "placeholder": 20,
    "invalid_cidr": 21,
    "overlap": 22,
    "deny_contains_allow": 23,
    "allow_covers_deny": 24,
    "too_broad": 25,
    "missing_pin": 26,
    "proxy_uid": 27,
    "unresolved": 28,
    "host_fact": 29,
    "exists": 30,
    "replace_confirm": 31,
    "render": 32,
    "proxy_config": 33,
    "invalid_port": 34,
    "invalid_host": 35,
    "pin_mismatch": 36,
    "port_cross_product": 37,
    "missing_other_bridge": 39,
    "io": 38,
    "usage": 2,
    "proxy_group": 40,
    "proxy_service_read": 41,
    "proxy_bin_digest": 47,
    "proxy_bin_unreachable": 48,
    "not_root": 42,
    "other_bridge_present": 43,
    "invalid_other_bridge": 44,
    "colocated_service": 45,
    "colocated_registry": 46,
}

DOC_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("2001:db8::/32"),
)
BUILTIN_HARD_DENY = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("169.254.169.254/32"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)
PLACEHOLDER_WORDS = (
    "REPLACE_ME",
    "CHANGEME",
    "CHANGE_ME",
    "SENTINEL",
    "TODO",
    "FIXME",
)
PLACEHOLDER_NAMES = {
    "example.com",
    "example.net",
    "example.org",
    "control-plane.invalid",
    "keycloak.invalid",
    "agentgateway.invalid",
    "registry.invalid",
    "packages.invalid",
}
NAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)
TOKEN_RE = re.compile(r"@[A-Z0-9_]+@")


class PrepError(RuntimeError):
    def __init__(self, reason: str, exit_code: int, message: str):
        super().__init__(message)
        self.reason = reason
        self.exit_code = exit_code
        self.message = message


def fail(reason: str, message: str) -> None:
    raise PrepError(reason, EXIT[reason], message)


def check_offline(args: argparse.Namespace) -> None:
    if Path(args.installed_proxy) != INSTALLED_PROXY and not args.offline_fixture:
        fail(
            "usage",
            "--installed-proxy is only overridable in offline fixtures; "
            "production always proves the binary at "
            f"{INSTALLED_PROXY}",
        )
    if args.offline_fixture:
        if os.environ.get("PC_EGRESS_OFFLINE_TESTS") != "1":
            fail(
                "usage",
                "--offline-fixture requires PC_EGRESS_OFFLINE_TESTS=1; it is for the "
                "offline suite only",
            )
        return
    if Path(args.sysroot).resolve() != Path("/"):
        fail("usage", "--sysroot is only allowed with --offline-fixture")
    if args.apply and Path(args.conf_dir).resolve() != DEFAULT_CONF_DIR:
        fail(
            "usage",
            "--apply without --offline-fixture only writes /etc/paperclip-egress",
        )


def check_placeholder(value: str, label: str, offline: bool) -> None:
    text = str(value).strip()
    if not text:
        fail("placeholder", f"{label}: empty value")
    upper = text.upper()
    for word in PLACEHOLDER_WORDS:
        if word in upper:
            fail("placeholder", f"{label}: placeholder/sentinel {word!r} present")
    if TOKEN_RE.search(text):
        fail("placeholder", f"{label}: unreplaced @TOKEN@ present")
    if "<" in text or ">" in text:
        fail("placeholder", f"{label}: angle-bracket placeholder present")
    if offline:
        return
    low = text.lower().rstrip(".")
    if low.endswith(".invalid") or low in PLACEHOLDER_NAMES or ".invalid." in low:
        fail("placeholder", f"{label}: documentation/placeholder name {text!r}")
    if low.startswith("example.") or low.endswith(".example"):
        fail("placeholder", f"{label}: documentation/placeholder name {text!r}")


def parse_cidr(value: str, label: str, offline: bool) -> ipaddress._BaseNetwork:
    check_placeholder(value, label, offline)
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=True)
    except ValueError as exc:
        fail("invalid_cidr", f"{label}: invalid CIDR {value!r}: {exc}")
    if net.prefixlen == 0:
        fail("too_broad", f"{label}: a default route is forbidden: {value}")
    if not offline:
        for doc in DOC_NETS:
            if net.version == doc.version and net.overlaps(doc):
                fail(
                    "placeholder",
                    f"{label}: documentation range {value!r} is not a host fact",
                )
    return net


def parse_port(value: object, label: str) -> int:
    try:
        port = int(str(value), 10)
    except (TypeError, ValueError):
        fail("invalid_port", f"{label}: invalid port {value!r}")
    if not 1 <= port <= 65535:
        fail("invalid_port", f"{label}: port out of range: {port}")
    return port


def parse_ports(values: object, label: str) -> list[int]:
    if not isinstance(values, list) or not values:
        fail("missing_pin", f"{label}: at least one port is required")
    ports = sorted({parse_port(item, label) for item in values})
    return ports


def parse_host(value: str, label: str, offline: bool) -> str:
    check_placeholder(value, label, offline)
    host = str(value).strip().lower().rstrip(".")
    if "*" in host:
        fail("invalid_host", f"{label}: wildcards are not accepted")
    if len(host) > 253 or not NAME_RE.fullmatch(host):
        fail("invalid_host", f"{label}: not a valid fully-qualified name: {value!r}")
    return host


def nets_of(nets: list[ipaddress._BaseNetwork], version: int) -> list[str]:
    return [str(net) for net in nets if net.version == version]


def join_nets(nets: list[ipaddress._BaseNetwork], version: int) -> str:
    items = nets_of(nets, version)
    return ", ".join(items) if items else "none"


def host_prefix(address: ipaddress._BaseAddress) -> ipaddress._BaseNetwork:
    return ipaddress.ip_network(f"{address}/{address.max_prefixlen}", strict=True)


def is_host_pin(net: ipaddress._BaseNetwork) -> bool:
    return net.prefixlen == net.max_prefixlen


def sort_nets(nets: list[ipaddress._BaseNetwork]) -> list[ipaddress._BaseNetwork]:
    return sorted(
        nets, key=lambda net: (net.version, int(net.network_address), net.prefixlen)
    )


def subtract_nets(
    base: list[ipaddress._BaseNetwork],
    excludes: list[ipaddress._BaseNetwork],
) -> list[ipaddress._BaseNetwork]:
    """Return exact CIDR pieces covering ``base`` minus every ``excludes`` net.

    Both inputs are exact networks; a never-matching exclusion is ignored. The
    result is the smallest CIDR cover of the difference, so it can be rendered
    as an ordinary nftables interval set without ranges or shell expansion.
    """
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
    return sort_nets(result)


def add_unique(target: list, items: list) -> None:
    for item in items:
        if item not in target:
            target.append(item)


def read_resolvers(sysroot: Path) -> list[str]:
    for relative in ("run/systemd/resolve/stub-resolv.conf", "etc/resolv.conf"):
        path = sysroot / relative
        if not path.is_file():
            continue
        resolvers: list[str] = []
        for raw in path.read_text(encoding="utf-8", errors="replace").splitlines():
            line = raw.split("#", 1)[0].strip()
            parts = line.split()
            if not parts or parts[0] != "nameserver" or len(parts) < 2:
                continue
            try:
                address = ipaddress.ip_address(parts[1])
            except ValueError:
                fail("host_fact", f"{path}: invalid nameserver {parts[1]!r}")
            if address.is_unspecified:
                fail("host_fact", f"{path}: unspecified nameserver is refused")
            if str(address) not in resolvers:
                resolvers.append(str(address))
        if resolvers:
            return resolvers
    fail(
        "host_fact",
        f"no nameserver found in {sysroot}/run/systemd/resolve/stub-resolv.conf "
        f"or {sysroot}/etc/resolv.conf",
    )
    return []


def read_bridges(sysroot: Path) -> list[str]:
    netdir = sysroot / "sys" / "class" / "net"
    if not netdir.is_dir():
        fail("host_fact", f"{netdir} is not readable; cannot enumerate bridges")
    bridges = []
    for entry in sorted(netdir.iterdir(), key=lambda item: item.name):
        if (entry / "bridge").is_dir():
            bridges.append(entry.name)
    return bridges


def lookup_host_uid(sysroot: Path, user: str, offline: bool) -> int:
    if not offline:
        try:
            return pwd.getpwnam(user).pw_uid
        except KeyError:
            fail("proxy_uid", f"proxy user {user!r} does not exist on the host")
    passwd = sysroot / "etc" / "passwd"
    if not passwd.is_file():
        fail("host_fact", f"{passwd} is not readable")
    for raw in passwd.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = raw.split(":")
        if len(fields) >= 3 and fields[0] == user:
            try:
                return int(fields[2], 10)
            except ValueError:
                fail("host_fact", f"{passwd}: non-numeric uid for {user!r}")
    fail("proxy_uid", f"proxy user {user!r} does not exist in {passwd}")
    return -1


def lookup_host_gid(sysroot: Path, group: str, offline: bool) -> int:
    """Resolve the reviewed service group, distinct from the proxy UID check.

    The reviewed unit pins ``Group=paperclip-egress``; without that group the
    proxy cannot be granted read access, so this is a hard stop with its own
    reason rather than a silent fallback to the user's primary group.
    """
    if not offline:
        try:
            return grp.getgrnam(group).gr_gid
        except KeyError:
            fail("proxy_group", f"proxy group {group!r} does not exist on the host")
    group_file = sysroot / "etc" / "group"
    if not group_file.is_file():
        fail("host_fact", f"{group_file} is not readable")
    for raw in group_file.read_text(encoding="utf-8", errors="replace").splitlines():
        fields = raw.split(":")
        if len(fields) >= 3 and fields[0] == group:
            try:
                return int(fields[2], 10)
            except ValueError:
                fail("host_fact", f"{group_file}: non-numeric gid for {group!r}")
    fail("proxy_group", f"proxy group {group!r} does not exist in {group_file}")
    return -1


def resolve_name(host: str, port: int) -> list[str]:
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        fail("unresolved", f"{host!r} does not resolve: {exc}")
    addresses: list[str] = []
    for info in infos:
        raw = info[4][0]
        try:
            address = ipaddress.ip_address(raw)
        except ValueError:
            continue
        value = str(address)
        if value not in addresses:
            addresses.append(value)
    if not addresses:
        fail("unresolved", f"{host!r} resolves to no usable address")
    return addresses


@dataclass
class Service:
    purpose: str
    hosts: list[str]
    ports: list[int]
    cidrs: list[ipaddress._BaseNetwork]
    resolved: list[ipaddress._BaseAddress]


@dataclass
class Spec:
    host: str
    cidrs: list[ipaddress._BaseNetwork]
    ports: list[int]


def parse_service_spec(raw: str, label: str, offline: bool) -> Spec:
    """Parse an external registry/package-source entry.

    External entries are name+port only in this version: ``cidrs`` is optional
    and is never resolved or emitted. A supplied CIDR is still validated so an
    old-style spec cannot smuggle a management/cross-environment range past
    ``deny_contains_allow``; the generated proxy entry remains name-based.
    """
    try:
        obj = json.loads(raw)
    except json.JSONDecodeError as exc:
        fail("usage", f"{label}: invalid JSON: {exc}")
    if not isinstance(obj, dict):
        fail("usage", f"{label}: expected a JSON object")
    unknown = set(obj) - {"host", "cidrs", "ports"}
    if unknown:
        fail("usage", f"{label}: unknown fields {sorted(unknown)}")
    if "host" not in obj or "ports" not in obj:
        fail("usage", f"{label}: host and ports are required")
    host = parse_host(str(obj["host"]), f"{label}.host", offline)
    raw_cidrs = obj.get("cidrs", [])
    if raw_cidrs is None:
        raw_cidrs = []
    if not isinstance(raw_cidrs, list):
        fail("usage", f"{label}.cidrs must be a list when present")
    cidrs: list[ipaddress._BaseNetwork] = []
    for item in raw_cidrs:
        net = parse_cidr(str(item), f"{label}.cidrs", offline)
        if not is_host_pin(net):
            fail(
                "too_broad",
                f"{label}.cidrs: pin {net} must be an exact /32 or /128",
            )
        if net not in cidrs:
            cidrs.append(net)
    ports = parse_ports(obj["ports"], f"{label}.ports")
    if ports != [443]:
        fail(
            "invalid_port",
            f"{label}.ports: external allowlist ports must be exactly [443]; "
            "the nftables proxy_output backstop only permits TCP 443",
        )
    return Spec(host=host, cidrs=cidrs, ports=ports)


def service_from_fqdn(
    purpose: str,
    host: str,
    port: int,
    raw_cidrs: list[str] | None,
    offline: bool,
) -> Service:
    host = parse_host(host, f"{purpose}.host", offline)
    ports = [parse_port(port, f"{purpose}.port")]
    pins: list[ipaddress._BaseNetwork] = []
    if raw_cidrs:
        for item in raw_cidrs:
            net = parse_cidr(item, f"{purpose}.cidr", offline)
            if not is_host_pin(net):
                fail(
                    "too_broad",
                    f"{purpose}.cidr: pin {net} must be an exact /32 or /128",
                )
            if net not in pins:
                pins.append(net)
    if offline:
        if not pins:
            fail(
                "missing_pin",
                f"{purpose}: offline fixtures must provide an explicit /32 or /128 pin",
            )
        return Service(purpose, [host], ports, pins, [])
    addresses = [ipaddress.ip_address(item) for item in resolve_name(host, ports[0])]
    if pins:
        for address in addresses:
            if not any(address.version == pin.version and address in pin for pin in pins):
                fail(
                    "pin_mismatch",
                    f"{purpose}: resolved address {address} is outside the supplied pin(s)",
                )
    else:
        for address in addresses:
            pin = host_prefix(address)
            if pin not in pins:
                pins.append(pin)
    return Service(purpose, [host], ports, pins, addresses)


def service_from_specs(purpose: str, specs: list[Spec], offline: bool) -> Service:
    """Build a name-based external service without resolving any name.

    ``cidrs`` supplied by an old-style spec are kept on the Service only so
    ``check_allow`` can still refuse an overlap with management or the
    cross-environment range. They are never written to vars.env, never render
    an nft set, and never appear in the proxy allowlist.
    """
    if not specs:
        return Service(purpose, [], [], [], [])
    port_sets = {tuple(spec.ports) for spec in specs}
    if len(port_sets) != 1:
        fail(
            "port_cross_product",
            f"{purpose}: every entry must share one port set so the nftables "
            "set/port rule cannot cross-allow entries",
        )
    hosts: list[str] = []
    cidrs: list[ipaddress._BaseNetwork] = []
    for spec in specs:
        add_unique(hosts, [spec.host])
        add_unique(cidrs, spec.cidrs)
    return Service(purpose, hosts, sorted(specs[0].ports), cidrs, [])


def source_ranges(
    values: list[str], label: str, offline: bool
) -> list[ipaddress._BaseNetwork]:
    expanded: list[str] = []
    for value in values:
        expanded.extend(part.strip() for part in str(value).split(",") if part.strip())
    if not expanded:
        fail("missing_pin", f"{label}: at least one CIDR is required")
    nets: list[ipaddress._BaseNetwork] = []
    for item in expanded:
        net = parse_cidr(item, label, offline)
        if net not in nets:
            nets.append(net)
    return nets


def check_source_ranges(
    sandbox: list[ipaddress._BaseNetwork],
    management: list[ipaddress._BaseNetwork],
    crossenv: list[ipaddress._BaseNetwork],
) -> None:
    groups = [
        ("sandbox", sandbox),
        ("management", management),
        ("crossenv", crossenv),
    ]
    seen: list[tuple[str, ipaddress._BaseNetwork]] = []
    for name, nets in groups:
        for net in nets:
            for other_name, other in seen:
                if net.version == other.version and net.overlaps(other):
                    fail(
                        "overlap",
                        f"{name} {net} overlaps {other_name} {other}",
                    )
            seen.append((name, net))
    for net in sandbox:
        for blocked in BUILTIN_HARD_DENY:
            if net.version == blocked.version and net.overlaps(blocked):
                fail(
                    "overlap",
                    f"sandbox {net} overlaps built-in hard-deny {blocked}",
                )


def check_allow(
    service: Service,
    management: list[ipaddress._BaseNetwork],
    crossenv: list[ipaddress._BaseNetwork],
    offline: bool,
    colocated_pins: frozenset[ipaddress._BaseNetwork] = frozenset(),
) -> None:
    """Fail when an allow pin overlaps a deny range.

    ``colocated_pins`` is the exact, already-validated co-located-service
    exception. Only those pins are exempted from the management deny; they are
    still checked against the built-in hard denies and cross-environment, so a
    crossenv or metadata pin cannot ride the exception.
    """

    def denies_for(pin: ipaddress._BaseNetwork) -> list[ipaddress._BaseNetwork]:
        blocked = list(BUILTIN_HARD_DENY) + list(crossenv)
        if pin not in colocated_pins:
            blocked += list(management)
        return blocked

    for pin in service.cidrs:
        if not offline:
            for doc in DOC_NETS:
                if pin.version == doc.version and pin.overlaps(doc):
                    fail(
                        "placeholder",
                        f"{service.purpose}: documentation pin {pin} is not a host fact",
                    )
        for blocked in denies_for(pin):
            if pin.version != blocked.version or not pin.overlaps(blocked):
                continue
            if blocked == pin or blocked.supernet_of(pin):
                fail(
                    "deny_contains_allow",
                    f"{service.purpose}: allow pin {pin} is inside deny range {blocked}",
                )
            if pin.supernet_of(blocked):
                fail(
                    "allow_covers_deny",
                    f"{service.purpose}: allow pin {pin} covers deny range {blocked}",
                )
            fail(
                "overlap",
                f"{service.purpose}: allow pin {pin} overlaps deny range {blocked}",
            )
    for address in service.resolved:
        pin = host_prefix(address)
        for blocked in denies_for(pin):
            if address.version == blocked.version and address in blocked:
                fail(
                    "deny_contains_allow",
                    f"{service.purpose}: resolved address {address} is in deny range {blocked}",
                )


def gateways(sandbox: list[ipaddress._BaseNetwork]) -> list[str]:
    addresses: list[str] = []
    for net in sandbox:
        if net.version == 4 and net.prefixlen > 30:
            fail("invalid_cidr", f"sandbox {net} is too small for a bridge gateway")
        if net.version == 6 and net.prefixlen > 126:
            fail("invalid_cidr", f"sandbox {net} is too small for a bridge gateway")
        address = net.network_address + 1
        value = str(address)
        if value not in addresses:
            addresses.append(value)
    return addresses


def bridge_lists(
    facts_bridges: list[str],
    declared_other: list[str],
    no_other_bridge: bool,
) -> tuple[list[str], list[str]]:
    """Resolve sandbox and non-sandbox bridge names.

    The empty case is never implicit: ``--no-other-bridge`` must be passed, and
    it is refused when the host actually has a non-sandbox ``pc-*`` bridge or
    when the operator also declared one. Every declared name must be a real
    ``pc-*`` (non-sandbox) bridge name; non-``pc`` names are refused here rather
    than at render time.
    """
    sandbox = [
        item for item in facts_bridges if item.startswith(SANDBOX_BRIDGE_PREFIX)
    ]
    other = [
        item
        for item in facts_bridges
        if item.startswith(OTHER_BRIDGE_PREFIX)
        and not item.startswith(SANDBOX_BRIDGE_PREFIX)
    ]
    if no_other_bridge:
        if declared_other:
            fail(
                "usage",
                "--no-other-bridge cannot be combined with --other-bridge-iface",
            )
        if other:
            fail(
                "other_bridge_present",
                "the host has non-sandbox pc-* bridge(s) "
                + ", ".join(sorted(other))
                + "; declare them with --other-bridge-iface or drop "
                "--no-other-bridge. The empty policy is only allowed when no "
                "such bridge exists.",
            )
        return sorted(sandbox), []
    for item in declared_other:
        check_placeholder(item, "--other-bridge-iface", offline=False)
        if (
            not BRIDGE_NAME_RE.fullmatch(item)
            or not item.startswith(OTHER_BRIDGE_PREFIX)
            or item.startswith(SANDBOX_BRIDGE_PREFIX)
        ):
            fail(
                "invalid_other_bridge",
                f"--other-bridge-iface {item!r} must be a non-sandbox pc-* "
                "bridge name",
            )
        if item not in other:
            other.append(item)
    if not other:
        fail(
            "missing_other_bridge",
            "no non-sandbox pc-* bridge was found on the host; add the "
            "cross-environment bridge before preparation or declare it with "
            "--other-bridge-iface after confirming it exists. Pass "
            "--no-other-bridge only when the host has no such bridge.",
        )
    return sorted(sandbox), sorted(other)


def make_vars(
    proxy_uid: int,
    proxy_port: int,
    sandbox: list[ipaddress._BaseNetwork],
    management: list[ipaddress._BaseNetwork],
    crossenv: list[ipaddress._BaseNetwork],
    resolvers: list[str],
    sandbox_ifaces: list[str],
    other_ifaces: list[str],
    services: dict[str, Service],
    co_located: bool,
    colocated: list[ipaddress._BaseNetwork],
    mgmt_proxy: list[ipaddress._BaseNetwork],
) -> str:
    resolver_nets = [host_prefix(ipaddress.ip_address(item)) for item in resolvers]
    cp = services["control_plane"]
    idp = services["identity"]
    agw = services["agentgateway"]
    lines = [
        "# Generated by the provisioning restricted egress prepare_config.py helper.",
        "# Root-only host facts. Never commit this file or a rendered copy.",
        "PC_EGRESS_RENDER_SENTINEL=RENDERED",
        "",
        f"PROXY_UID={proxy_uid}",
        f"SANDBOX_IFACE_GLOB={SANDBOX_GLOB}",
        "SANDBOX_IFACES=" + (", ".join(sandbox_ifaces) if sandbox_ifaces else "none"),
        "OTHER_BRIDGE_IFACES=" + (", ".join(other_ifaces) if other_ifaces else "none"),
        "",
        f"SANDBOX_V4_ELEMENTS={join_nets(sandbox, 4)}",
        f"SANDBOX_V6_ELEMENTS={join_nets(sandbox, 6)}",
        "",
        f"RESOLVER_V4_ELEMENTS={join_nets(resolver_nets, 4)}",
        f"RESOLVER_V6_ELEMENTS={join_nets(resolver_nets, 6)}",
        "",
        f"MGMT_V4_ELEMENTS={join_nets(management, 4)}",
        f"MGMT_V6_ELEMENTS={join_nets(management, 6)}",
        f"CROSSENV_V4_ELEMENTS={join_nets(crossenv, 4)}",
        f"CROSSENV_V6_ELEMENTS={join_nets(crossenv, 6)}",
        "",
        f"CO_LOCATED_PROXY={'1' if co_located else '0'}",
    ]
    if co_located:
        lines.extend(
            [
                f"CO_LOCATED_V4_ELEMENTS={join_nets(colocated, 4)}",
                f"CO_LOCATED_V6_ELEMENTS={join_nets(colocated, 6)}",
                f"MGMT_PROXY_V4_ELEMENTS={join_nets(mgmt_proxy, 4)}",
                f"MGMT_PROXY_V6_ELEMENTS={join_nets(mgmt_proxy, 6)}",
            ]
        )
    # Registry and package sources are name-based in this version: they have no
    # nft set, no port set, and no CIDR pin in vars.env. The proxy allowlist
    # carries their names and ports only.
    for prefix, service in (
        ("CP", cp),
        ("IDP", idp),
        ("AGW", agw),
    ):
        lines.append("")
        lines.append(f"{prefix}_V4_ELEMENTS={join_nets(service.cidrs, 4)}")
        lines.append(f"{prefix}_V6_ELEMENTS={join_nets(service.cidrs, 6)}")
        lines.append(f"{prefix}_PORTS={', '.join(str(port) for port in service.ports)}")
    lines.extend(["", f"PROXY_PORT={proxy_port}", ""])
    return "\n".join(lines)


def allow_group(service: Service, *, name_based: bool = False) -> dict:
    group = {
        "hosts": service.hosts,
        "ports": service.ports,
        "tls": True,
        "allow_plain_http": False,
    }
    if not name_based:
        group["cidrs"] = [str(net) for net in service.cidrs]
    return group


def make_proxy(
    proxy_port: int,
    listen: list[str],
    resolvers: list[str],
    hard_deny_nets: list[ipaddress._BaseNetwork],
    services: dict[str, Service],
) -> dict:
    return {
        "version": VERSION,
        "listen": listen,
        "port": proxy_port,
        "require_auth": True,
        "require_sni": True,
        "allow_plain_http": False,
        "allow_wildcards": False,
        "log_targets": False,
        "auth_token_file": TOKEN_FILE,
        "resolver": resolvers,
        "hard_deny_cidrs": [str(net) for net in hard_deny_nets],
        "deny_cidrs": [],
        "allowlist": {
            key: value
            for key, value in {
                "control_plane": allow_group(services["control_plane"]),
                "identity": allow_group(services["identity"]),
                "agentgateway": allow_group(services["agentgateway"]),
                "registry": (
                    allow_group(services["registry"], name_based=True)
                    if services["registry"].hosts
                    else None
                ),
                "package_sources": (
                    allow_group(services["package_sources"], name_based=True)
                    if services["package_sources"].hosts
                    else None
                ),
            }.items()
            if value is not None
        },
    }


def derive(args: argparse.Namespace) -> tuple[str, str, dict]:
    offline = args.offline_fixture
    if not offline and args.proxy_user != DEFAULT_PROXY_USER:
        fail(
            "proxy_uid",
            f"production proxy user must be {DEFAULT_PROXY_USER!r}; "
            "--proxy-user is only overridable in offline fixtures",
        )
    sandbox = source_ranges(args.sandbox_cidr, "sandbox", offline)
    management = source_ranges(args.management_cidr, "management", offline)
    crossenv = source_ranges(args.crossenv_cidr, "crossenv", offline)
    check_source_ranges(sandbox, management, crossenv)

    if getattr(args, "other_bridge_ifaces_json", None):
        try:
            extra_ifaces = json.loads(args.other_bridge_ifaces_json)
        except json.JSONDecodeError as exc:
            fail("usage", f"--other-bridge-ifaces-json: invalid JSON: {exc}")
        if not isinstance(extra_ifaces, list) or not all(isinstance(x, str) for x in extra_ifaces):
            fail("usage", "--other-bridge-ifaces-json must be a JSON list of strings")
        args.other_bridge_iface.extend(extra_ifaces)

    if getattr(args, "egress_allowlist_json", None):
        try:
            extra = json.loads(args.egress_allowlist_json)
        except json.JSONDecodeError as exc:
            fail("usage", f"--egress-allowlist-json: invalid JSON: {exc}")
        if not isinstance(extra, list):
            fail("usage", "--egress-allowlist-json must be a JSON list")
        for idx, entry in enumerate(extra):
            if isinstance(entry, str):
                entry = {"host": entry, "ports": [443], "purpose": "package_sources"}
            if not isinstance(entry, dict):
                fail("usage", f"egress_allowlist[{idx}] must be an object or host string")
            purpose = entry.get("purpose", "package_sources")
            if purpose not in ("registry", "package_sources"):
                fail("usage", f"egress_allowlist[{idx}].purpose must be registry or package_sources")
            ports = entry.get("ports", [443])
            hosts = entry.get("hosts", [entry.get("host")] if "host" in entry else [])
            if not isinstance(hosts, list) or not hosts:
                fail("usage", f"egress_allowlist[{idx}] requires host or hosts")
            for host in hosts:
                spec = json.dumps({"host": str(host), "ports": ports})
                if purpose == "registry":
                    args.registry.append(spec)
                else:
                    args.package_source.append(spec)

    try:
        proxy_uid = int(str(args.proxy_uid), 10)
    except (TypeError, ValueError):
        fail("proxy_uid", f"--proxy-uid must be numeric, not {args.proxy_uid!r}")
    if proxy_uid <= 0:
        fail("proxy_uid", "PROXY_UID must be a positive non-root UID")
    host_uid = lookup_host_uid(Path(args.sysroot), args.proxy_user, offline)
    if host_uid != proxy_uid:
        fail(
            "proxy_uid",
            f"PROXY_UID {proxy_uid} does not match host user {args.proxy_user!r} "
            f"uid {host_uid}",
        )
    proxy_gid = lookup_host_gid(Path(args.sysroot), args.proxy_user, offline)

    proxy_port = parse_port(args.proxy_port, "--proxy-port")
    services = {
        "control_plane": service_from_fqdn(
            "control_plane",
            args.control_plane_host,
            args.control_plane_port,
            args.control_plane_cidr,
            offline,
        ),
        "identity": service_from_fqdn(
            "identity",
            args.identity_host,
            args.identity_port,
            args.identity_cidr,
            offline,
        ),
        "agentgateway": service_from_fqdn(
            "agentgateway",
            args.agentgateway_host,
            args.agentgateway_port,
            args.agentgateway_cidr,
            offline,
        ),
        "registry": service_from_specs(
            "registry",
            [
                parse_service_spec(raw, "registry", offline)
                for raw in args.registry
            ],
            offline,
        ),
        "package_sources": service_from_specs(
            "package_sources",
            [
                parse_service_spec(raw, "package-source", offline)
                for raw in args.package_source
            ],
            offline,
        ),
    }

    co_located = bool(args.co_located_service)
    colocated: list[ipaddress._BaseNetwork] = []
    mgmt_proxy: list[ipaddress._BaseNetwork] = list(management)
    if co_located:
        for purpose in ("control_plane", "identity", "agentgateway"):
            service = services[purpose]
            for pin in service.cidrs:
                if not is_host_pin(pin):
                    fail(
                        "colocated_service",
                        f"{purpose}: co-located pin {pin} must be an exact /32 or /128",
                    )
                if not any(
                    pin.version == net.version and pin.subnet_of(net)
                    for net in management
                ):
                    fail(
                        "colocated_service",
                        f"{purpose}: co-located pin {pin} is not inside the "
                        "management CIDR(s)",
                    )
                if pin not in colocated:
                    colocated.append(pin)
        if not colocated:
            fail(
                "colocated_service",
                "no control-plane/identity/agentgateway pin is inside management; "
                "--co-located-service is not applicable to this host",
            )
        for purpose in ("registry", "package_sources"):
            for pin in services[purpose].cidrs:
                if any(
                    pin.version == net.version and pin.subnet_of(net)
                    for net in management
                ):
                    fail(
                        "colocated_registry",
                        f"{purpose}: pin {pin} is inside management; registry and "
                        "package pins are not part of the co-located-service "
                        "exception",
                    )
        for net in management:
            if not subtract_nets([net], colocated):
                fail(
                    "colocated_service",
                    f"management range {net} is entirely covered by co-located "
                    "pins; refusing a blanket management exception",
                )
        mgmt_proxy = subtract_nets(management, colocated)
        if not mgmt_proxy:
            fail(
                "colocated_service",
                "the co-located exception removes the whole management deny set",
            )

    colocated_set = frozenset(colocated)
    for service in services.values():
        check_allow(service, management, crossenv, offline, colocated_set)

    # Evidence only: external entries are reported as name-based and are never
    # resolved in this version. Co-located services report their exact pins so
    # the operator can confirm the exception without a name lookup.
    allow_report: list[str] = []
    for purpose in ("control_plane", "identity", "agentgateway"):
        service = services[purpose]
        pins = ",".join(str(pin) for pin in service.cidrs) or "none"
        for host in service.hosts:
            allow_report.append(
                f"{purpose} host={host} "
                f"ports={','.join(str(port) for port in service.ports)} "
                f"mode=pinned pins={pins}"
            )
    for purpose in ("registry", "package_sources"):
        service = services[purpose]
        for host in service.hosts:
            allow_report.append(
                f"{purpose} host={host} "
                f"ports={','.join(str(port) for port in service.ports)} "
                "mode=name-based resolved=no"
            )

    resolvers = read_resolvers(Path(args.sysroot))
    listen = gateways(sandbox)
    facts_bridges = read_bridges(Path(args.sysroot))
    sandbox_ifaces, other_ifaces = bridge_lists(
        facts_bridges, args.other_bridge_iface, args.no_other_bridge
    )
    vars_text = make_vars(
        proxy_uid,
        proxy_port,
        sandbox,
        management,
        crossenv,
        resolvers,
        sandbox_ifaces,
        other_ifaces,
        services,
        co_located,
        sort_nets(colocated),
        mgmt_proxy,
    )
    hard_deny_nets = (mgmt_proxy + crossenv) if co_located else (management + crossenv)
    proxy_obj = make_proxy(
        proxy_port,
        listen,
        resolvers,
        hard_deny_nets,
        services,
    )
    proxy_text = json.dumps(proxy_obj, indent=2, sort_keys=True) + "\n"
    proxy_bin, proxy_bin_sha256 = select_service_proxy(
        PROXY, Path(args.installed_proxy)
    )
    return vars_text, proxy_text, {
        "proxy_bin": str(proxy_bin),
        "proxy_bin_sha256": proxy_bin_sha256,
        "resolver": resolvers,
        "bridges": facts_bridges,
        "sandbox_ifaces": sandbox_ifaces,
        "other_ifaces": other_ifaces,
        "other_bridge_mode": "empty" if not other_ifaces else "declared",
        "proxy_uid": proxy_uid,
        "proxy_gid": proxy_gid,
        "proxy_group": args.proxy_user,
        "listen": listen,
        "co_located": co_located,
        "colocated": [str(net) for net in sort_nets(colocated)],
        "mgmt_proxy": [str(net) for net in mgmt_proxy],
        "allow_report": allow_report,
    }


def run_renderer(vars_path: Path, proxy_user: str) -> str:
    result = subprocess.run(
        [
            "bash",
            str(RENDERER),
            "--check",
            "--vars",
            str(vars_path),
            "--proxy-user",
            proxy_user,
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        fail(
            "render",
            f"renderer check failed (exit {result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}",
        )
    return result.stdout


def run_proxy_check(proxy_path: Path) -> str:
    result = subprocess.run(
        [
            sys.executable,
            str(PROXY),
            "--config",
            str(proxy_path),
            "--check-config",
        ],
        capture_output=True,
        text=True,
    )
    if result.returncode != 0:
        fail(
            "proxy_config",
            f"proxy config self-load failed (exit {result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}",
        )
    return result.stdout.strip()


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def select_service_proxy(checkout: Path, installed: Path) -> tuple[Path, str]:
    """Return the proxy binary the unit will run, bound to the reviewed source.

    The unit's ``ExecStart`` runs the installed copy, and it is root-owned and
    world-readable, so that is the only binary the service identity can read
    from the checkout path. When the installed copy exists its SHA-256 must
    equal the reviewed checkout copy; a mismatch means the unit would run
    different bytes than were reviewed, so it fails closed. Without an
    installed copy the reviewed checkout is the only candidate; the caller
    still proves the service identity can read it.
    """
    try:
        reviewed_digest = sha256_file(checkout)
    except OSError as exc:
        fail("io", f"cannot read reviewed proxy {checkout}: {exc}")
    if installed.exists():
        try:
            installed_digest = sha256_file(installed)
        except OSError as exc:
            fail(
                "proxy_bin_unreachable",
                f"cannot read installed proxy {installed}: {exc}; run `--step "
                "install` to install a readable reviewed copy",
            )
        if installed_digest != reviewed_digest:
            fail(
                "proxy_bin_digest",
                f"installed proxy {installed} sha256 {installed_digest} does not "
                f"match reviewed {checkout} sha256 {reviewed_digest}; the unit "
                "would run different bytes than reviewed",
            )
        return installed, installed_digest
    return checkout, reviewed_digest


def service_can_read(path: Path, proxy_uid: int, proxy_gid: int) -> tuple[bool, str]:
    """Probe whether the unit identity can resolve and read ``path``.

    ``os.access`` includes parent traversal, so this covers the non-traversable
    checkout path that broke the first attempt. As root the probe must run under
    the exact ``setpriv`` identity the unit uses; in the offline fixture the
    test process already is that identity.
    """
    euid = os.geteuid()
    if euid == proxy_uid:
        return os.access(str(path), os.R_OK), ""
    setpriv = shutil.which("setpriv")
    if not setpriv:
        return False, "setpriv is not installed"
    probe = [
        setpriv,
        f"--reuid={proxy_uid}",
        f"--regid={proxy_gid}",
        "--clear-groups",
        "--",
        sys.executable,
        "-c",
        "import os,sys; raise SystemExit(0 if os.access(sys.argv[1], os.R_OK) else 1)",
        str(path),
    ]
    result = subprocess.run(probe, capture_output=True, text=True)
    if result.returncode == 0:
        return True, ""
    detail = result.stderr.strip() or result.stdout.strip()
    return False, detail or f"access probe exited {result.returncode}"


def run_proxy_check_as_service(
    proxy_path: Path,
    proxy_bin: Path,
    proxy_user: str,
    proxy_uid: int,
    proxy_gid: int,
) -> str:
    """Self-load the proxy binary the unit runs as the service identity.

    Root can read a root-only 0600 file, so a root-only check cannot prove the
    reviewed ``User=paperclip-egress`` unit can read it. Run the same installed
    binary the unit runs (``proxy_bin``) under setpriv when root; in the offline
    fixture the test process already is the chosen service identity, so run it
    directly. The binary must first be readable by that identity; otherwise the
    failure is an actionable install/permission error, not a config error.
    """
    euid = os.geteuid()
    if euid == 0:
        setpriv = shutil.which("setpriv")
        if not setpriv:
            fail(
                "proxy_service_read",
                "setpriv is required to prove the proxy service identity can "
                "read proxy.json",
            )
    elif euid == proxy_uid:
        setpriv = ""
    else:
        fail(
            "proxy_service_read",
            f"cannot assume service identity {proxy_user!r} (uid {proxy_uid}) "
            f"from euid {euid}; production apply must run as root",
        )
    readable, detail = service_can_read(proxy_bin, proxy_uid, proxy_gid)
    if not readable:
        fail(
            "proxy_bin_unreachable",
            f"service identity {proxy_user!r} (uid {proxy_uid}) cannot read the "
            f"proxy binary {proxy_bin}"
            + (f": {detail}" if detail else "")
            + "; run the restricted egress installer to install the "
            "reviewed copy, or repair its ownership/mode",
        )
    if euid == 0:
        cmd = [
            setpriv,
            f"--reuid={proxy_uid}",
            f"--regid={proxy_gid}",
            "--clear-groups",
            "--",
            sys.executable,
            str(proxy_bin),
            "--config",
            str(proxy_path),
            "--check-config",
        ]
    else:
        cmd = [
            sys.executable,
            str(proxy_bin),
            "--config",
            str(proxy_path),
            "--check-config",
        ]
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        fail(
            "proxy_service_read",
            f"service identity {proxy_user!r} cannot self-load {proxy_path} "
            f"with {proxy_bin} (exit {result.returncode}): "
            f"{result.stderr.strip() or result.stdout.strip()}",
        )
    return result.stdout.strip()


def owner_group_readable(conf_dir: Path, proxy_path: Path, proxy_gid: int) -> bool:
    """True when the group/mode actually grants the reviewed unit read+traverse."""
    dstat = conf_dir.stat()
    pstat = proxy_path.stat()
    group_ok = dstat.st_gid == proxy_gid and pstat.st_gid == proxy_gid
    bits_ok = bool(dstat.st_mode & 0o010) and bool(pstat.st_mode & 0o040)
    if os.geteuid() == 0:
        group_ok = group_ok and dstat.st_uid == 0 and pstat.st_uid == 0
    return group_ok and bits_ok


def write_file(path: Path, content: str, mode: int) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        os.fchmod(fd, mode)
        os.write(fd, content.encode("utf-8"))
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)


def set_owner(path: Path, uid: int, gid: int) -> None:
    if os.geteuid() == 0:
        os.chown(path, uid, gid)


def write_config(path: Path, content: str, mode: int, uid: int, gid: int) -> None:
    write_file(path, content, mode)
    set_owner(path, uid, gid)


def ensure_conf_dir(conf_dir: Path, proxy_gid: int) -> bool:
    created = False
    if not conf_dir.exists():
        conf_dir.mkdir(parents=True, mode=0o750)
        created = True
    if not conf_dir.is_dir():
        fail("io", f"{conf_dir} is not a directory")
    os.chmod(conf_dir, 0o750)
    set_owner(conf_dir, 0, proxy_gid)
    return created


def read_optional(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        fail("io", f"cannot read {path}: {exc}")
    return None


def check_existing(
    vars_path: Path,
    proxy_path: Path,
    vars_text: str,
    proxy_text: str,
    replace: bool,
    confirm_replace: str | None,
) -> tuple[bytes | None, bytes | None]:
    old_vars = read_optional(vars_path)
    old_proxy = read_optional(proxy_path)
    new_vars = vars_text.encode("utf-8")
    new_proxy = proxy_text.encode("utf-8")
    conflict = (old_vars is not None and old_vars != new_vars) or (
        old_proxy is not None and old_proxy != new_proxy
    )
    if not conflict:
        return old_vars, old_proxy
    if not replace:
        fail(
            "exists",
            f"{vars_path} or {proxy_path} already exists with different content; "
            "--replace is required",
        )
    if confirm_replace != CONFIRM_REPLACE:
        fail(
            "replace_confirm",
            f"--replace requires --confirm-replace {CONFIRM_REPLACE!r}",
        )
    return old_vars, old_proxy


def restore(path: Path, content: bytes | None, mode: int, uid: int, gid: int) -> None:
    if content is None:
        try:
            path.unlink()
        except FileNotFoundError:
            pass
        return
    tmp = path.with_name("." + path.name + ".restore")
    write_config(tmp, content.decode("utf-8"), mode, uid, gid)
    os.replace(tmp, path)


def _best_effort(action) -> None:
    try:
        action()
    except OSError:
        pass


def apply_config(
    args: argparse.Namespace,
    vars_text: str,
    proxy_text: str,
    facts: dict,
) -> dict:
    conf_dir = Path(args.conf_dir)
    vars_path = conf_dir / "vars.env"
    proxy_path = conf_dir / "proxy.json"
    proxy_uid = facts["proxy_uid"]
    proxy_gid = facts["proxy_gid"]
    old_vars, old_proxy = check_existing(
        vars_path, proxy_path, vars_text, proxy_text, args.replace, args.confirm_replace
    )
    created_dir = ensure_conf_dir(conf_dir, proxy_gid)
    config_changed = (
        created_dir
        or old_vars != vars_text.encode("utf-8")
        or old_proxy != proxy_text.encode("utf-8")
    )

    tmp_vars = conf_dir / f".vars.env.{os.getpid()}.tmp"
    tmp_proxy = conf_dir / f".proxy.json.{os.getpid()}.tmp"
    pair_touched = False
    service_check = ""
    try:
        write_config(tmp_vars, vars_text, 0o600, 0, 0)
        write_config(tmp_proxy, proxy_text, 0o640, 0, proxy_gid)
        run_renderer(tmp_vars, args.proxy_user)
        run_proxy_check(tmp_proxy)

        # The pair becomes visible from the first replace. Any failure from
        # here on (including the second replace) must restore both files.
        os.replace(tmp_vars, vars_path)
        pair_touched = True
        os.replace(tmp_proxy, proxy_path)
        set_owner(vars_path, 0, 0)
        set_owner(proxy_path, 0, proxy_gid)
        os.chmod(vars_path, 0o600)
        os.chmod(proxy_path, 0o640)
        for suffix in ("vars.env", "proxy.json", ""):
            fd = os.open(conf_dir / suffix if suffix else conf_dir, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)

        run_renderer(vars_path, args.proxy_user)
        if not owner_group_readable(conf_dir, proxy_path, proxy_gid):
            fail(
                "proxy_service_read",
                "ownership/mode do not grant the proxy group read access to "
                "proxy.json (expected dir 0750 root:<group>, file 0640 "
                "root:<group>)",
            )
        service_check = run_proxy_check_as_service(
            proxy_path,
            Path(facts["proxy_bin"]),
            args.proxy_user,
            proxy_uid,
            proxy_gid,
        )
    except BaseException:
        # Drop the staged temp files before restoring, so a dir created by this
        # run can be removed once both restored/absent targets are in place.
        for temp in (tmp_vars, tmp_proxy):
            try:
                temp.unlink()
            except FileNotFoundError:
                pass
        if pair_touched:
            _best_effort(lambda: restore(vars_path, old_vars, 0o600, 0, 0))
            _best_effort(
                lambda: restore(proxy_path, old_proxy, 0o640, 0, proxy_gid)
            )
        if created_dir:
            try:
                conf_dir.rmdir()
            except OSError:
                pass
        raise
    finally:
        for temp in (tmp_vars, tmp_proxy):
            try:
                temp.unlink()
            except FileNotFoundError:
                pass

    return {
        "config_changed": config_changed,
        "vars_path": str(vars_path),
        "proxy_path": str(proxy_path),
        "vars_mode": "0600",
        "proxy_mode": "0640",
        "conf_dir_mode": "0750",
        "proxy_owner": f"root:{args.proxy_user}",
        "proxy_gid": proxy_gid,
        "proxy_owner_group_readable": "yes",
        "proxy_config_service_readable": "yes",
        "service_proxy_bin": facts["proxy_bin"],
        "service_proxy_sha256": facts["proxy_bin_sha256"],
        "service_proxy_check": service_check,
        "vars_sha256": hashlib.sha256(vars_text.encode("utf-8")).hexdigest(),
        "proxy_sha256": hashlib.sha256(proxy_text.encode("utf-8")).hexdigest(),
    }


def check_config(
    args: argparse.Namespace,
    vars_text: str,
    proxy_text: str,
    facts: dict,
) -> str:
    proxy_uid = facts["proxy_uid"]
    proxy_gid = facts["proxy_gid"]
    with tempfile.TemporaryDirectory(prefix="restricted-egress-prepare-check-") as tmp:
        tmpdir = Path(tmp)
        os.chmod(tmpdir, 0o750)
        set_owner(tmpdir, 0, proxy_gid)
        vars_path = tmpdir / "vars.env"
        proxy_path = tmpdir / "proxy.json"
        write_config(vars_path, vars_text, 0o600, 0, 0)
        write_config(proxy_path, proxy_text, 0o640, 0, proxy_gid)
        renderer = run_renderer(vars_path, args.proxy_user)
        proxy = run_proxy_check(proxy_path)
        if not owner_group_readable(tmpdir, proxy_path, proxy_gid):
            fail(
                "proxy_service_read",
                "the derived config would not be readable by the proxy group",
            )
        service_proxy = run_proxy_check_as_service(
            proxy_path,
            Path(facts["proxy_bin"]),
            args.proxy_user,
            proxy_uid,
            proxy_gid,
        )
    render_hash = ""
    for line in renderer.splitlines():
        if line.startswith("rendered_sha256="):
            render_hash = line.split("=", 1)[1]
    return (
        "restricted_egress_prepare_mode=check\n"
        f"host_facts_source={Path(args.sysroot)}\n"
        f"resolver={','.join(facts['resolver'])}\n"
        f"existing_bridges={','.join(facts['bridges']) or 'none'}\n"
        f"sandbox_ifaces={','.join(facts['sandbox_ifaces']) or 'none'}\n"
        f"other_bridge_ifaces={','.join(facts['other_ifaces']) or 'none'}\n"
        f"other_bridge_mode={facts['other_bridge_mode']}\n"
        f"co_located_service={'yes' if facts['co_located'] else 'no'}\n"
        f"co_located_pins={','.join(facts['colocated']) or 'none'}\n"
        f"mgmt_proxy_deny={','.join(facts['mgmt_proxy']) or 'none'}\n"
        f"proxy_user={args.proxy_user}\n"
        f"proxy_uid={facts['proxy_uid']}\n"
        f"proxy_group={facts['proxy_group']} proxy_gid={proxy_gid}\n"
        f"proxy_listen={','.join(facts['listen'])}\n"
        "--- vars.env ---\n"
        f"{vars_text}"
        "--- proxy.json ---\n"
        f"{proxy_text}"
        f"render_check=ok rendered_sha256={render_hash}\n"
        f"proxy_config_check=ok {proxy}\n"
        "proxy_owner_group_readable=yes\n"
        "proxy_config_service_readable=yes\n"
        f"service_proxy_bin={facts['proxy_bin']}\n"
        f"service_proxy_sha256={facts['proxy_bin_sha256']}\n"
        f"service_proxy_check=ok {service_proxy}\n"
        + "".join(f"allow_entry {line}\n" for line in facts["allow_report"])
        + "writes=no\n"
        + "restricted_egress_prepare_check=pass\n"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--sandbox-cidr", action="append", default=[], required=True)
    parser.add_argument("--management-cidr", action="append", default=[], required=True)
    parser.add_argument("--crossenv-cidr", action="append", default=[], required=True)
    parser.add_argument("--control-plane-host", required=True)
    parser.add_argument("--control-plane-port", required=True)
    parser.add_argument("--control-plane-cidr", action="append", default=[])
    parser.add_argument("--identity-host", required=True)
    parser.add_argument("--identity-port", required=True)
    parser.add_argument("--identity-cidr", action="append", default=[])
    parser.add_argument("--agentgateway-host", required=True)
    parser.add_argument("--agentgateway-port", required=True)
    parser.add_argument("--agentgateway-cidr", action="append", default=[])
    parser.add_argument("--registry", action="append", default=[])
    parser.add_argument("--package-source", action="append", default=[])
    parser.add_argument("--egress-allowlist-json", default=None)
    parser.add_argument("--proxy-uid", required=True)
    parser.add_argument("--proxy-user", default=DEFAULT_PROXY_USER)
    parser.add_argument("--proxy-port", required=True)
    parser.add_argument("--conf-dir", default=str(DEFAULT_CONF_DIR))
    parser.add_argument("--other-bridge-iface", action="append", default=[])
    parser.add_argument("--other-bridge-ifaces-json", default=None)
    parser.add_argument(
        "--no-other-bridge",
        action="store_true",
        help=(
            "explicitly assert the host has no non-sandbox pc-* bridge; "
            "refused if one exists or if --other-bridge-iface is also given"
        ),
    )
    parser.add_argument(
        "--co-located-service",
        action="store_true",
        help=(
            "explicitly allow control-plane/identity/agentgateway as exact "
            "/32 or /128 pins inside the management CIDR on a single-host "
            "install; registry/package pins inside management stay refused and "
            "the sandbox chains keep the full management deny"
        ),
    )
    parser.add_argument("--sysroot", default="/")
    parser.add_argument(
        "--installed-proxy",
        default=str(INSTALLED_PROXY),
        help=(
            "offline-fixture only: override the installed proxy binary path "
            "used for the service-identity self-load proof"
        ),
    )
    parser.add_argument("--offline-fixture", action="store_true")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--apply", action="store_true")
    parser.add_argument("--replace", action="store_true")
    parser.add_argument("--confirm-replace", default=None)
    return parser


def require_apply_root(apply_mode: bool, offline: bool) -> None:
    """F6: production ``--apply`` must run as euid 0; fixtures may bypass."""
    if apply_mode and not offline and os.geteuid() != 0:
        fail(
            "not_root",
            "--apply requires euid 0 in production; --offline-fixture is the "
            "only bypass and is refused outside the offline suite",
        )


def main(argv: list[str]) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        require_apply_root(args.apply, args.offline_fixture)
        check_offline(args)
        if args.replace and not args.apply:
            fail("usage", "--replace is only valid with --apply")
        if args.confirm_replace is not None and not args.replace:
            fail("usage", "--confirm-replace requires --replace")
        vars_text, proxy_text, facts = derive(args)
        if args.check:
            sys.stdout.write(check_config(args, vars_text, proxy_text, facts))
            return 0
        result = apply_config(args, vars_text, proxy_text, facts)
        sys.stdout.write(
            "restricted_egress_prepare_mode=apply\n"
            f"conf_dir={Path(args.conf_dir)} conf_dir_mode=0750 "
            f"conf_dir_group={args.proxy_user}\n"
            f"other_bridge_mode={facts['other_bridge_mode']}\n"
            f"co_located_service={'yes' if facts['co_located'] else 'no'}\n"
            f"co_located_pins={','.join(facts['colocated']) or 'none'}\n"
            f"mgmt_proxy_deny={','.join(facts['mgmt_proxy']) or 'none'}\n"
            f"vars_path={result['vars_path']} vars_mode={result['vars_mode']} "
            f"vars_owner=root:root vars_sha256={result['vars_sha256']}\n"
            f"proxy_path={result['proxy_path']} proxy_mode={result['proxy_mode']} "
            f"proxy_owner={result['proxy_owner']} proxy_sha256={result['proxy_sha256']}\n"
            f"proxy_config_service_readable={result['proxy_config_service_readable']}\n"
            f"proxy_owner_group_readable={result['proxy_owner_group_readable']}\n"
            "render_check=ok\n"
            "proxy_config_check=ok\n"
            f"service_proxy_bin={result['service_proxy_bin']}\n"
            f"service_proxy_sha256={result['service_proxy_sha256']}\n"
            f"service_proxy_check=ok {result['service_proxy_check']}\n"
            f"config_changed={1 if result['config_changed'] else 0}\n"
            "writes=config-only\n"
            "restricted_egress_prepare_apply=complete\n"
        )
        return 0
    except PrepError as exc:
        print(
            f"restricted_egress_prepare=failed reason={exc.reason} detail={exc.message}",
            file=sys.stderr,
        )
        return exc.exit_code
    except OSError as exc:
        print(f"restricted_egress_prepare=failed reason=io detail={exc}", file=sys.stderr)
        return EXIT["io"]


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
