#!/usr/bin/env python3
"""Allowlisting egress proxy for the restricted egress (`restricted_egress`) profile.

This is a reference implementation of the contract in `design.md`. It is
deliberately small and stdlib-only so its deny/pin behavior is auditable. A
deployment may replace it with a reviewed proxy that preserves the same
invariants.

Invariants implemented here:
  * exact host and port allowlist, grouped by purpose;
  * DNS is resolved by the proxy, never by the workload; this version is
    IPv4-only and resolves A records only, so an AAAA-only name denies with
    `no_ipv4_address`;
  * a pinned entry requires every resolved address to be inside its CIDR pins;
    a name-based entry requires every address to be globally routable and
    outside the built-in non-global set and every hard deny; one bad answer
    denies the whole target;
  * control_plane, identity, and agentgateway stay pinned; registry and
    package_sources are name-based and may not carry CIDRs;
  * the socket is dialed to the vetted IP literal, not to the name, so a
    rebinding answer cannot be used after validation;
  * CONNECT requires TLS SNI to match the authority;
  * plain HTTP is denied by default; when enabled, redirects to a
    non-allowlisted origin are denied before the response is relayed;
  * every new destination is re-authorized, so there is no per-attempt bypass.

Usage:
  allowlist_proxy.py --config /etc/paperclip-egress/proxy.json
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import socket
import struct
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Iterable, Optional

LOG = logging.getLogger("pc_eg_proxy")

MAX_HEADER_BYTES = 32 * 1024
MAX_CLIENT_HELLO = 16 * 1024
READ_CHUNK = 64 * 1024
CONNECT_TIMEOUT = 10.0
IO_TIMEOUT = 120.0

BUILTIN_HARD_DENY = [
    "127.0.0.0/8",
    "::1/128",
    "169.254.0.0/16",
    "fe80::/10",
    "fc00::/7",
    "169.254.169.254/32",
    "fd00:ec2::254/128",
]

# IANA special-purpose space that a *name-based* entry may never reach. Pinned
# entries are deliberately exempt: the co-located-service exception is an exact
# pin inside a private management range. Redundant entries are harmless here
# (255.255.255.255/32 is inside 240.0.0.0/4 and 2001:db8::/32 is inside
# 2001::/23); the nftables template uses a non-overlapping cover of the same
# space because interval sets may not overlap.
BUILTIN_NON_GLOBAL_DENY = [
    # IPv4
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
    "255.255.255.255/32",
    # IPv6
    "::/128",
    "::1/128",
    "::ffff:0:0/96",
    "64:ff9b::/96",
    "64:ff9b:1::/48",
    "100::/64",
    "2001::/23",
    "2001:db8::/32",
    "2002::/16",
    "2620:4f:8000::/48",
    "3fff::/20",
    "5f00::/16",
    "fc00::/7",
    "fe80::/10",
    "ff00::/8",
]

# The co-located-service exception is limited to these three purposes; they
# keep exact pins. Registry and package sources are name-based only.
EXACT_PIN_PURPOSES = frozenset({"control_plane", "identity", "agentgateway"})
NAME_BASED_PURPOSES = frozenset({"registry", "package_sources"})

HOST_RE = re.compile(r"^[A-Za-z0-9._-]{1,253}$")


class ConfigError(RuntimeError):
    pass


class Denied(RuntimeError):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


class Abort(RuntimeError):
    """Tunnel already established; close without writing an HTTP error."""


@dataclass(frozen=True)
class AllowEntry:
    purpose: str
    hosts: tuple[str, ...]
    ports: frozenset[int]
    cidrs: tuple[ipaddress._BaseNetwork, ...] = ()
    tls: bool = True
    allow_plain_http: bool = False

    @property
    def name_based(self) -> bool:
        return not self.cidrs

    def matches_host(self, host: str) -> bool:
        for pattern in self.hosts:
            if pattern.startswith("*."):
                suffix = pattern[1:]
                if host.endswith(suffix) and host != suffix[1:]:
                    return True
            elif host == pattern:
                return True
        return False


@dataclass
class Config:
    listen: tuple[str, ...]
    port: int
    allow_plain_http: bool = False
    require_sni: bool = True
    require_auth: bool = True
    allow_wildcards: bool = False
    log_targets: bool = False
    auth_token_file: str = "/etc/paperclip-egress/proxy-tokens.json"
    resolver: tuple[str, ...] = ()
    hard_deny: tuple[ipaddress._BaseNetwork, ...] = ()
    deny: tuple[ipaddress._BaseNetwork, ...] = ()
    entries: tuple[AllowEntry, ...] = field(default_factory=tuple)


def _net(value: str) -> ipaddress._BaseNetwork:
    try:
        return ipaddress.ip_network(value, strict=True)
    except ValueError as exc:
        raise ConfigError(f"invalid CIDR {value!r}: {exc}") from exc


def _cidr_list(values: Iterable[str], what: str) -> tuple[ipaddress._BaseNetwork, ...]:
    nets = []
    for value in values:
        net = _net(value)
        if net.prefixlen == 0:
            raise ConfigError(f"{what}: {value} is a default route and is forbidden")
        nets.append(net)
    return tuple(nets)


def load_config(path: str) -> Config:
    with open(path, "r", encoding="utf-8") as handle:
        raw = json.load(handle)

    listen = tuple(str(item) for item in raw.get("listen", ()))
    if not listen:
        raise ConfigError("listen must contain at least one bridge gateway address")
    for item in listen:
        try:
            addr = ipaddress.ip_address(item)
        except ValueError as exc:
            raise ConfigError(f"listen {item!r} is not an IP address") from exc
        if addr.is_unspecified:
            raise ConfigError("listen must not be 0.0.0.0/::")

    port = raw.get("port")
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ConfigError("port must be 1..65535")

    allow = raw.get("allowlist")
    if not isinstance(allow, dict) or not allow:
        raise ConfigError("allowlist must be a non-empty object of purpose groups")

    entries: list[AllowEntry] = []
    for purpose, spec in allow.items():
        if not isinstance(spec, dict):
            raise ConfigError(f"allowlist.{purpose} must be an object")
        hosts = tuple(str(h).lower().rstrip(".") for h in spec.get("hosts", ()))
        if not hosts:
            raise ConfigError(f"allowlist.{purpose}.hosts must be non-empty")
        for host in hosts:
            if host.startswith("*."):
                if not raw.get("allow_wildcards", False):
                    raise ConfigError(f"wildcard host {host!r} requires allow_wildcards=true")
                if purpose not in {"registry", "package_sources"}:
                    raise ConfigError(
                        f"wildcard host {host!r} is only allowed for registry/package_sources"
                    )
                if not HOST_RE.fullmatch(host[2:]):
                    raise ConfigError(f"invalid wildcard host {host!r}")
            elif not HOST_RE.fullmatch(host):
                raise ConfigError(f"invalid host {host!r}")
        ports = spec.get("ports", ())
        if not ports or not all(isinstance(p, int) and 1 <= p <= 65535 for p in ports):
            raise ConfigError(f"allowlist.{purpose}.ports must be non-empty and valid")
        if purpose in NAME_BASED_PURPOSES and any(port != 443 for port in ports):
            raise ConfigError(
                f"allowlist.{purpose}.ports must be exactly [443]; external "
                "allowlist groups may only use TCP 443, matching the nftables "
                "proxy_output backstop"
            )
        raw_cidrs = spec.get("cidrs", None)
        if raw_cidrs is None:
            raw_cidrs = ()
        elif not isinstance(raw_cidrs, list):
            raise ConfigError(f"allowlist.{purpose}.cidrs must be a list when present")
        cidrs = _cidr_list(raw_cidrs, f"allowlist.{purpose}.cidrs")
        if purpose in EXACT_PIN_PURPOSES:
            if not cidrs:
                raise ConfigError(
                    f"allowlist.{purpose}.cidrs must pin every resolved address; "
                    f"this purpose keeps exact pins"
                )
            for net in cidrs:
                if net.prefixlen != net.max_prefixlen:
                    raise ConfigError(
                        f"allowlist.{purpose}.cidrs: {net} must be an exact /32 or /128"
                    )
        elif purpose in NAME_BASED_PURPOSES:
            if cidrs:
                raise ConfigError(
                    f"allowlist.{purpose} is name-based in this version and must "
                    f"not carry cidrs"
                )
        tls = spec.get("tls", True)
        if not isinstance(tls, bool):
            raise ConfigError(f"allowlist.{purpose}.tls must be a boolean")
        entry_plain = spec.get("allow_plain_http", False)
        if not isinstance(entry_plain, bool):
            raise ConfigError(f"allowlist.{purpose}.allow_plain_http must be a boolean")
        entries.append(
            AllowEntry(
                purpose=purpose,
                hosts=hosts,
                ports=frozenset(ports),
                cidrs=cidrs,
                tls=tls,
                allow_plain_http=entry_plain,
            )
        )

    token_file = str(raw.get("auth_token_file", "/etc/paperclip-egress/proxy-tokens.json"))
    if not token_file.startswith("/"):
        raise ConfigError("auth_token_file must be an absolute path")

    resolver = tuple(str(item) for item in raw.get("resolver", ()))
    if not resolver:
        # L2: never fall back to the host resolver. The proxy must use an
        # explicitly pinned resolver so /etc/resolv.conf changes cannot widen
        # egress. Config load fails closed.
        raise ConfigError("resolver must be a non-empty list of pinned resolver IPs")
    for item in resolver:
        ipaddress.ip_address(item)  # validate

    hard_deny = _cidr_list(
        list(BUILTIN_HARD_DENY) + list(raw.get("hard_deny_cidrs", ())),
        "hard_deny_cidrs",
    )
    deny = _cidr_list(raw.get("deny_cidrs", ()), "deny_cidrs")

    if not bool(raw.get("require_sni", True)):
        raise ConfigError("require_sni must remain true; TLS entries always require SNI")

    return Config(
        listen=listen,
        port=port,
        allow_plain_http=bool(raw.get("allow_plain_http", False)),
        require_sni=True,
        require_auth=bool(raw.get("require_auth", True)),
        allow_wildcards=bool(raw.get("allow_wildcards", False)),
        log_targets=bool(raw.get("log_targets", False)),
        auth_token_file=token_file,
        resolver=resolver,
        hard_deny=hard_deny,
        deny=deny,
        entries=tuple(entries),
    )


Resolver = Callable[[str, int], list[str]]


def system_resolver(host: str, port: int) -> list[str]:
    infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = []
    for info in infos:
        addr = info[4][0]
        if addr not in addresses:
            addresses.append(addr)
    return addresses


# ---- pinned DNS resolver (L2) --------------------------------------------
# The design requires the proxy to use the configured resolver, not whatever
# /etc/resolv.conf happens to say. This is a deliberately small A-only client
# (stdlib only): this version does not enable IPv6 egress, so an AAAA-only name
# yields no addresses and the Policy denies it with `no_ipv4_address`. A
# malformed, truncated, or failing answer also yields no addresses, which the
# Policy treats as a denial.

DNS_TYPE_A = 1
DNS_TYPE_CNAME = 5
DNS_TYPE_AAAA = 28
DNS_CLASS_IN = 1
DNS_TIMEOUT = 3.0


def _encode_dns_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna")
        if not 1 <= len(raw) <= 63:
            raise OSError("invalid DNS label")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def build_dns_query(name: str, qtype: int, txid: int) -> bytes:
    if not 0 <= txid <= 0xFFFF:
        raise OSError("invalid DNS transaction id")
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = _encode_dns_name(name) + struct.pack("!HH", qtype, DNS_CLASS_IN)
    return header + question


def _decode_dns_name(data: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    visited = 0
    next_offset = offset
    jumped = False
    while True:
        if offset >= len(data):
            raise OSError("truncated DNS name")
        length = data[offset]
        if length == 0:
            offset += 1
            if not jumped:
                next_offset = offset
            break
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(data):
                raise OSError("truncated DNS pointer")
            pointer = ((length & 0x3F) << 8) | data[offset + 1]
            if not jumped:
                next_offset = offset + 2
                jumped = True
            offset = pointer
            visited += 1
            if visited > 32:
                raise OSError("DNS compression loop")
            continue
        offset += 1
        label = data[offset : offset + length]
        if len(label) != length:
            raise OSError("truncated DNS label")
        labels.append(label.decode("idna", errors="strict"))
        offset += length
    return ".".join(labels), next_offset


def parse_dns_response(data: bytes, txid: int) -> tuple[int, list[str], list[str]]:
    if len(data) < 12:
        raise OSError("short DNS response")
    rid, flags, qdcount, ancount, _ns, _ar = struct.unpack("!HHHHHH", data[:12])
    if rid != txid:
        raise OSError("DNS transaction mismatch")
    rcode = flags & 0x000F
    if rcode != 0:
        return rcode, [], []
    offset = 12
    for _ in range(qdcount):
        _, offset = _decode_dns_name(data, offset)
        offset += 4
        if offset > len(data):
            raise OSError("truncated DNS question")
    addresses: list[str] = []
    cnames: list[str] = []
    for _ in range(ancount):
        _, offset = _decode_dns_name(data, offset)
        if offset + 10 > len(data):
            raise OSError("truncated DNS answer")
        rtype, rclass, _ttl, rdlen = struct.unpack("!HHIH", data[offset : offset + 10])
        offset += 10
        rdata = data[offset : offset + rdlen]
        if len(rdata) != rdlen:
            raise OSError("truncated DNS rdata")
        offset += rdlen
        if rclass != DNS_CLASS_IN:
            continue
        if rtype == DNS_TYPE_A and rdlen == 4:
            addresses.append(str(ipaddress.ip_address(rdata)))
        elif rtype == DNS_TYPE_AAAA and rdlen == 16:
            addresses.append(str(ipaddress.ip_address(rdata)))
        elif rtype == DNS_TYPE_CNAME:
            cname, _ = _decode_dns_name(data, offset - rdlen)
            cnames.append(cname)
    return 0, addresses, cnames


def _dns_query(server: str, name: str, qtype: int) -> tuple[list[str], list[str]]:
    address = ipaddress.ip_address(server)
    family = socket.AF_INET6 if address.version == 6 else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_DGRAM)
    try:
        sock.settimeout(DNS_TIMEOUT)
        for _attempt in range(2):
            txid = struct.unpack("!H", os.urandom(2))[0]
            sock.sendto(build_dns_query(name, qtype, txid), (server, 53))
            try:
                data, _peer = sock.recvfrom(4096)
            except socket.timeout:
                continue
            _rcode, addresses, cnames = parse_dns_response(data, txid)
            return addresses, cnames
        return [], []
    except (OSError, UnicodeError, ValueError):
        return [], []
    finally:
        sock.close()


def make_dns_resolver(servers: Iterable[str]) -> Resolver:
    pinned = tuple(servers)

    def resolve(host: str, port: int) -> list[str]:
        del port
        name = host.strip().lower().rstrip(".")
        found: list[str] = []
        current = name
        for _hop in range(5):
            answers: list[str] = []
            cnames: list[str] = []
            for server in pinned:
                # IPv4-only egress: never query AAAA, so a name with only AAAA
                # records cannot be reached even if a pin would have matched.
                a, c = _dns_query(server, current, DNS_TYPE_A)
                answers = a
                cnames = c
                if answers:
                    break
            for answer in answers:
                if answer not in found:
                    found.append(answer)
            if found or not cnames:
                break
            current = cnames[0]
        return found

    return resolve




class Policy:
    def __init__(self, config: Config, resolver: Optional[Resolver] = None):
        self.config = config
        self.non_global = tuple(
            ipaddress.ip_network(value) for value in BUILTIN_NON_GLOBAL_DENY
        )
        if resolver is not None:
            self.resolver = resolver
        elif config.resolver:
            self.resolver = make_dns_resolver(config.resolver)
        else:
            # No host-resolver fallback: a missing pin is a config error.
            raise ConfigError("resolver must be pinned; refusing host-resolver fallback")

    def _in(self, address: ipaddress._BaseAddress, nets: Iterable[ipaddress._BaseNetwork]) -> bool:
        return any(address in net for net in nets)

    def _globally_routable(self, address: ipaddress._BaseAddress) -> bool:
        if address.version != 4:
            return False
        if address.is_global is False:
            return False
        if self._in(address, self.non_global):
            return False
        return True

    def entry_for(self, host: str, port: int) -> Optional[AllowEntry]:
        return next(
            (e for e in self.config.entries if e.matches_host(host) and port in e.ports),
            None,
        )

    def authorize(self, host: str, port: int) -> list[str]:
        host = host.strip().lower().rstrip(".")
        if not host:
            raise Denied("empty-host")
        if any(ch.isspace() or ord(ch) < 0x20 for ch in host):
            raise Denied("invalid-host")

        literal: Optional[ipaddress._BaseAddress]
        try:
            literal = ipaddress.ip_address(host.strip("[]"))
        except ValueError:
            literal = None

        if literal is not None:
            if self._in(literal, self.config.hard_deny):
                raise Denied("ip-literal-hard-deny")
            raise Denied("ip-literal-not-allowed")

        if not HOST_RE.fullmatch(host):
            raise Denied("invalid-host")

        entry = self.entry_for(host, port)
        if entry is None:
            if not any(e.matches_host(host) for e in self.config.entries):
                raise Denied("host-not-allowlisted")
            raise Denied("port-not-allowlisted")

        try:
            answers = self.resolver(host, port)
        except OSError as exc:
            raise Denied(f"resolve-failed:{exc.__class__.__name__}") from exc
        if not answers:
            # The resolver is A-only, so an empty answer means the name has no
            # IPv4 address in this version. Keep this distinct from a resolver
            # transport failure (resolve-failed) for operator evidence.
            raise Denied("no_ipv4_address")

        vetted: list[str] = []
        for raw in answers:
            try:
                address = ipaddress.ip_address(raw)
            except ValueError as exc:
                raise Denied("resolve-invalid") from exc
            if self._in(address, self.config.hard_deny):
                raise Denied("resolve-hard-deny")
            if self._in(address, self.config.deny):
                raise Denied("resolve-deny")
            if entry.name_based:
                if not self._globally_routable(address):
                    raise Denied("resolve-non-global")
            elif not self._in(address, entry.cidrs):
                raise Denied("resolve-outside-pin")
            if str(address) not in vetted:
                vetted.append(str(address))

        if not vetted:
            raise Denied("no_ipv4_address")
        return vetted


def parse_client_hello_sni(data: bytes) -> Optional[str]:
    """Return the SNI host_name from a TLS ClientHello, or None.

    Incomplete or malformed input returns None; callers must fail closed.
    """
    try:
        if len(data) < 5 or data[0] != 0x16:
            return None
        record_len = struct.unpack("!H", data[3:5])[0]
        if not 0 < record_len <= len(data) - 5:
            return None
        body = data[5 : 5 + record_len]
        if len(body) < 4 or body[0] != 0x01:
            return None
        hs_len = int.from_bytes(body[1:4], "big")
        hs = body[4 : 4 + hs_len]
        if len(hs) < 34:
            return None
        pos = 34  # version(2) + random(32)
        session_len = hs[pos]
        pos += 1 + session_len
        if pos + 2 > len(hs):
            return None
        suites_len = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2 + suites_len
        if pos + 1 > len(hs):
            return None
        comp_len = hs[pos]
        pos += 1 + comp_len
        if pos + 2 > len(hs):
            return None
        ext_len = struct.unpack("!H", hs[pos : pos + 2])[0]
        pos += 2
        end = min(len(hs), pos + ext_len)
        while pos + 4 <= end:
            ext_type, ext_size = struct.unpack("!HH", hs[pos : pos + 4])
            pos += 4
            ext = hs[pos : pos + ext_size]
            pos += ext_size
            if len(ext) != ext_size:
                return None
            if ext_type != 0x0000:
                continue
            if len(ext) < 5:
                return None
            list_len = struct.unpack("!H", ext[0:2])[0]
            if list_len + 2 > len(ext):
                return None
            name_type = ext[2]
            name_len = struct.unpack("!H", ext[3:5])[0]
            if name_type != 0 or 5 + name_len > len(ext):
                return None
            return ext[5 : 5 + name_len].decode("idna", errors="strict").lower()
        return None
    except (UnicodeDecodeError, struct.error, IndexError):
        return None


def _parse_authority(authority: str) -> tuple[str, int]:
    if authority.startswith("["):
        end = authority.find("]")
        if end < 0:
            raise Denied("bad-authority")
        host = authority[1:end]
        rest = authority[end + 1 :]
        if not rest.startswith(":"):
            raise Denied("missing-port")
        port_s = rest[1:]
    else:
        if authority.count(":") != 1:
            raise Denied("missing-port")
        host, port_s = authority.rsplit(":", 1)
    if not port_s.isdigit():
        raise Denied("bad-port")
    port = int(port_s)
    if not 1 <= port <= 65535:
        raise Denied("bad-port")
    return host, port


def _parse_proxy_auth(header_value: str) -> tuple[str, str]:
    scheme, _, payload = header_value.partition(" ")
    if scheme.lower() != "basic":
        raise Denied("bad-auth-scheme")
    try:
        decoded = base64.b64decode(payload, validate=True).decode("utf-8")
    except Exception as exc:  # noqa: BLE001 - any decode failure is a denial
        raise Denied("bad-auth") from exc
    attempt, sep, token = decoded.partition(":")
    if not sep or not attempt or not token:
        raise Denied("bad-auth")
    return attempt, token


class TokenStore:
    """Reloadable per-attempt token digests with expiry (M2)."""

    def __init__(self, path: str):
        self.path = path
        self._mtime_ns: Optional[int] = None
        self._tokens: dict[str, tuple[str, int]] = {}

    def _reload(self) -> None:
        try:
            stat = os.stat(self.path)
        except OSError:
            self._mtime_ns = None
            self._tokens = {}
            return
        if self._mtime_ns == stat.st_mtime_ns:
            return
        try:
            raw = json.loads(Path(self.path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            self._tokens = {}
            self._mtime_ns = stat.st_mtime_ns
            return
        tokens: dict[str, tuple[str, int]] = {}
        if isinstance(raw, dict) and raw.get("version") == 1 and isinstance(raw.get("tokens"), dict):
            for attempt, entry in raw["tokens"].items():
                if (
                    isinstance(attempt, str)
                    and isinstance(entry, dict)
                    and re.fullmatch(r"[0-9a-f]{64}", str(entry.get("sha256", "")))
                    and isinstance(entry.get("expires_at"), int)
                ):
                    tokens[attempt] = (str(entry["sha256"]), int(entry["expires_at"]))
        self._tokens = tokens
        self._mtime_ns = stat.st_mtime_ns

    def verify(
        self,
        token: str,
        now: Optional[float] = None,
        attempt: Optional[str] = None,
    ) -> Optional[str]:
        """Return the matching registered attempt, or None.

        When ``attempt`` is supplied (the Proxy-Authorization username) the
        token must belong to *that* attempt; a token registered for another
        active attempt is rejected even though it is still valid. The digest
        loop is not short-circuited so every stored digest is compared in
        constant time.
        """
        if not token:
            return None
        self._reload()
        actual = hashlib.sha256(token.encode("utf-8")).hexdigest()
        now = time.time() if now is None else now
        matched: Optional[str] = None
        for registered, (digest, expires_at) in self._tokens.items():
            is_match = hmac.compare_digest(actual, digest) and expires_at > now
            if not is_match:
                continue
            if attempt is None or registered == attempt:
                matched = registered
        return matched


class ProxyServer:
    def __init__(self, config: Config, policy: Policy, tokens: Optional[TokenStore] = None):
        self.config = config
        self.policy = policy
        self.tokens = tokens or TokenStore(config.auth_token_file)

    def _log(self, decision: str, reason: str = "", purpose: str = "", host: str = "", port: int = 0) -> None:
        fields = [f"decision={decision}", f"reason={reason or 'ok'}"]
        if purpose:
            fields.append(f"purpose={purpose}")
        if port:
            fields.append(f"port={port}")
        if self.config.log_targets and host:
            fields.append(f"host={host}")
        LOG.info(" ".join(fields))

    async def _read_head(self, reader: asyncio.StreamReader) -> tuple[bytes, dict[str, str]]:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = await asyncio.wait_for(reader.read(4096), timeout=30)
            if not chunk:
                raise Denied("eof-in-head")
            data += chunk
            if len(data) > MAX_HEADER_BYTES:
                raise Denied("head-too-large")
        head, _, rest = data.partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        try:
            first = lines[0].decode("latin-1")
        except UnicodeDecodeError as exc:
            raise Denied("bad-request-line") from exc
        headers: dict[str, str] = {}
        for line in lines[1:]:
            name, sep, value = line.partition(b":")
            if not sep:
                raise Denied("bad-header")
            headers[name.decode("latin-1").strip().lower()] = value.decode("latin-1").strip()
        return first.encode("latin-1"), headers

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        try:
            request_line, headers = await self._read_head(reader)
            if self.config.require_auth:
                supplied = headers.get("proxy-authorization", "")
                attempt, token = _parse_proxy_auth(supplied)
                # Bind the presented token to the named attempt: a valid token
                # for another attempt is still rejected (M2 / N16b).
                if self.tokens.verify(token, attempt=attempt) != attempt:
                    raise Denied("auth-failed")

            method, target, version = request_line.decode("latin-1").split(" ", 2)
            if method.upper() == "CONNECT":
                await self._handle_connect(target, reader, writer)
            elif target.lower().startswith("http://"):
                await self._handle_plain_http(method, target, version, headers, reader, writer)
            else:
                raise Denied("unsupported-request")
        except Abort as exc:
            self._log("deny", str(exc))
        except Denied as exc:
            self._log("deny", exc.reason)
            await self._send_error(writer, exc.reason)
        except asyncio.TimeoutError:
            self._log("deny", "timeout")
            await self._send_error(writer, "timeout")
        except Exception as exc:  # noqa: BLE001 - fail closed on any handler error
            self._log("deny", f"internal:{exc.__class__.__name__}")
            await self._send_error(writer, "proxy-error")
        finally:
            await _close_writer(writer)
            LOG.debug("client closed peer=%s", peer)

    def _connect_mode(self, entry: Optional[AllowEntry]) -> str:
        """Return "tls" or "plain", or deny. M3."""
        if entry is None:
            raise Denied("host-not-allowlisted")
        if entry.tls:
            return "tls"
        if not (entry.allow_plain_http and self.config.allow_plain_http):
            raise Denied("plain-http-disabled")
        return "plain"

    async def _handle_connect(self, authority: str, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        host, port = _parse_authority(authority)
        entry = self.policy.entry_for(host.lower().rstrip("."), port)
        purpose = entry.purpose if entry else ""
        mode = self._connect_mode(entry)
        vetted = self.policy.authorize(host, port)
        upstream_reader, upstream_writer = await self._dial(vetted, port)

        writer.write(b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: pc-eg/1\r\n\r\n")
        await writer.drain()

        if mode == "tls":
            hello = b""
            while len(hello) < MAX_CLIENT_HELLO:
                chunk = await asyncio.wait_for(reader.read(READ_CHUNK), timeout=15)
                if not chunk:
                    break
                hello += chunk
                sni = parse_client_hello_sni(hello)
                if sni is not None:
                    break
            sni = parse_client_hello_sni(hello)
            expected = host.lower().rstrip(".")
            if not sni or sni != expected:
                self._log("deny", "sni-mismatch", purpose, host, port)
                await _close_writer(upstream_writer)
                raise Abort("sni-mismatch")
            upstream_writer.write(hello)
            await upstream_writer.drain()

        self._log("allow", "", purpose, host, port)
        await _relay(reader, writer, upstream_reader, upstream_writer)

    async def _handle_plain_http(
        self,
        method: str,
        url: str,
        version: str,
        headers: dict[str, str],
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if method.upper() not in {"GET", "HEAD"}:
            raise Denied("method-denied")
        match = re.match(r"^http://([^/]+)(/.*)?$", url, re.IGNORECASE)
        if not match:
            raise Denied("bad-url")
        host, port = _parse_authority(match.group(1) if ":" in match.group(1) else f"{match.group(1)}:80")
        path = match.group(2) or "/"
        entry = self.policy.entry_for(host.lower().rstrip("."), port)
        purpose = entry.purpose if entry else ""
        if not (self.config.allow_plain_http and entry is not None and entry.allow_plain_http):
            raise Denied("plain-http-disabled")
        vetted = self.policy.authorize(host, port)
        upstream_reader, upstream_writer = await self._dial(vetted, port)

        drop = {
            "proxy-authorization",
            "proxy-connection",
            "connection",
            "keep-alive",
            "te",
            "trailer",
            "upgrade",
            "host",
            "content-length",
        }
        lines = [f"{method} {path} {version}", f"Host: {match.group(1)}"]
        for name, value in headers.items():
            if name not in drop:
                lines.append(f"{name}: {value}")
        lines.append("Connection: close")
        upstream_writer.write(("\r\n".join(lines) + "\r\n\r\n").encode("latin-1"))
        await upstream_writer.drain()

        status_headers = b""
        while b"\r\n\r\n" not in status_headers:
            chunk = await asyncio.wait_for(upstream_reader.read(4096), timeout=IO_TIMEOUT)
            if not chunk:
                raise Denied("upstream-eof")
            status_headers += chunk
            if len(status_headers) > MAX_HEADER_BYTES:
                raise Denied("upstream-head-too-large")

        status_line, _, rest = status_headers.partition(b"\r\n")
        code = int(status_line.split(b" ", 2)[1]) if status_line.startswith(b"HTTP/") else 0
        if 300 <= code < 400:
            location = ""
            for line in status_headers.split(b"\r\n")[1:]:
                name, _, value = line.partition(b":")
                if name.strip().lower() == b"location":
                    location = value.strip().decode("latin-1")
                    break
            if location:
                redirect_host = None
                m = re.match(r"^https?://([^/]+)", location, re.IGNORECASE)
                if m:
                    redirect_host = m.group(1).split(":")[0]
                if redirect_host:
                    try:
                        self.policy.authorize(redirect_host, 443)
                    except Denied:
                        self._log("deny", "redirect-origin-denied", purpose, host, port)
                        await _close_writer(upstream_writer)
                        raise Denied("redirect-origin-denied")

        self._log("allow", "", purpose, host, port)
        writer.write(status_headers)
        if rest:
            writer.write(rest)
        await writer.drain()
        upstream_writer.close()
        await _relay(reader, writer, upstream_reader, upstream_writer, client_to_upstream=False)

    async def _dial(self, vetted: list[str], port: int):
        last: Optional[Exception] = None
        for address in vetted:
            try:
                return await asyncio.wait_for(
                    asyncio.open_connection(address, port),
                    timeout=CONNECT_TIMEOUT,
                )
            except (OSError, asyncio.TimeoutError) as exc:
                last = exc
        raise Denied(f"connect-failed:{last.__class__.__name__ if last else 'none'}")

    async def _send_error(self, writer: asyncio.StreamWriter, reason: str) -> None:
        if writer.is_closing():
            return
        body = f"denied: {reason}\n".encode("ascii", errors="replace")
        writer.write(
            b"HTTP/1.1 403 Forbidden\r\n"
            b"Content-Type: text/plain\r\n"
            + f"Content-Length: {len(body)}\r\n".encode()
            + b"Connection: close\r\n\r\n"
            + body
        )
        try:
            await writer.drain()
        except (ConnectionError, OSError):
            pass


async def _relay(reader_a, writer_a, reader_b, writer_b, *, client_to_upstream: bool = True) -> None:
    async def pipe(reader, writer):
        try:
            while True:
                data = await reader.read(READ_CHUNK)
                if not data:
                    break
                writer.write(data)
                await writer.drain()
        except (ConnectionError, OSError, asyncio.TimeoutError):
            pass
        finally:
            try:
                writer.write_eof()
            except (AttributeError, OSError):
                pass

    tasks = [pipe(reader_b, writer_a)]
    if client_to_upstream:
        tasks.append(pipe(reader_a, writer_b))
    try:
        await asyncio.gather(*tasks)
    finally:
        await _close_writer(writer_b)


async def _close_writer(writer: asyncio.StreamWriter) -> None:
    if writer is None:
        return
    try:
        writer.close()
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


async def serve(config: Config, policy: Policy) -> None:
    server = ProxyServer(config, policy)
    listeners = []
    for address in config.listen:
        listeners.append(
            await asyncio.start_server(server.handle, host=address, port=config.port, limit=MAX_HEADER_BYTES)
        )
    LOG.info("listening on %s port %s", ",".join(config.listen), config.port)
    async with asyncio.TaskGroup() as group:
        for listener in listeners:
            group.create_task(listener.serve_forever())


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/etc/paperclip-egress/proxy.json")
    parser.add_argument("--log-level", default="INFO")
    parser.add_argument(
        "--check-config",
        action="store_true",
        help="load and validate the config, then exit without listening",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=getattr(logging, args.log_level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(message)s",
        stream=sys.stderr,
    )
    try:
        config = load_config(args.config)
        policy = Policy(config)
    except (OSError, ConfigError, json.JSONDecodeError) as exc:
        if args.check_config:
            print(f"proxy_config=failed reason={exc}", file=sys.stderr)
        else:
            LOG.error("config=invalid reason=%s", exc)
        return 78
    if args.check_config:
        print(
            "proxy_config=ok "
            f"entries={len(config.entries)} "
            f"listen={','.join(config.listen)} "
            f"port={config.port} "
            f"require_auth={config.require_auth} "
            f"require_sni={config.require_sni} "
            f"allow_plain_http={config.allow_plain_http}"
        )
        return 0
    try:
        asyncio.run(serve(config, policy))
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
