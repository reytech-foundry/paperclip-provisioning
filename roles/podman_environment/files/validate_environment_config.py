#!/usr/bin/env python3
"""Fail-closed validation for a rendered Paperclip Podman environment config.

Mirrors the adapter's provider schema so provisioning rejects an incomplete or
widened restricted_egress configuration before the plugin sees it.
"""
import argparse
import json
import re
import sys

ALLOWED_KEYS = {
    "provider",
    "image",
    "runtimeDir",
    "cgroupRoot",
    "podmanBinary",
    "rootless",
    "networkMode",
    "restrictedEgress",
    "cpuLimit",
    "memoryLimitMb",
    "pidsLimit",
    "remoteCwd",
    "workspaceSizeMb",
    "subuidUser",
}
RESTRICTED_KEYS = {
    "policyGatePath",
    "varsPath",
    "proxyUser",
    "proxyPort",
    "bridgeSubnet",
    "bridgeGateway",
    "bridgeOwner",
    "bridgeHelperPath",
    "attachMode",
    "netnsDir",
    "tokenPython",
    "tokenHelperPath",
    "tokenTtlSeconds",
    "noProxy",
    "elevation",
}
NETWORK_MODES = {"none", "restricted_egress"}
ABSOLUTE_PATH_RE = re.compile(r"^/[^\x00\s]+$")
SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:@/=+,-]{0,127}$")
SAFE_ARG_RE = re.compile(r"^-{0,2}[A-Za-z0-9][A-Za-z0-9_.:@/=+,-]{0,63}$")
IPV4_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
CIDR_RE = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})/(\d{1,2})$")


def parse_ipv4(value):
    if not isinstance(value, str):
        return None
    match = IPV4_RE.fullmatch(value)
    if match is None:
        return None
    octets = [int(x) for x in match.groups()]
    if any(o > 255 for o in octets):
        return None
    return (octets[0] << 24) | (octets[1] << 16) | (octets[2] << 8) | octets[3]


def validate_config(doc):
    errors = []
    if not isinstance(doc, dict):
        return ["config must be a JSON object"]
    for key in doc:
        if key not in ALLOWED_KEYS:
            errors.append(f"config.{key} is not a recognized provider option")
    if doc.get("provider") != "paperclip-podman":
        errors.append("config.provider must be paperclip-podman")
    if not isinstance(doc.get("image"), str) or not re.match(r"^[^@\s]+@sha256:[a-f0-9]{64}$", doc["image"]):
        errors.append("config.image must be a digest-pinned image")
    if not isinstance(doc.get("runtimeDir"), str) or not ABSOLUTE_PATH_RE.fullmatch(doc["runtimeDir"]):
        errors.append("config.runtimeDir must be an absolute path")
    if not isinstance(doc.get("cgroupRoot"), str) or not ABSOLUTE_PATH_RE.fullmatch(doc["cgroupRoot"]):
        errors.append("config.cgroupRoot must be an absolute path")
    if doc.get("rootless") is not True:
        errors.append("config.rootless must remain true")
    mode = doc.get("networkMode")
    if mode not in NETWORK_MODES:
        errors.append("config.networkMode must be none or restricted_egress")
    restricted = doc.get("restrictedEgress")
    if mode == "none" and restricted is not None:
        errors.append("config.restrictedEgress is only emitted for restricted_egress")
    if mode == "restricted_egress":
        restricted = validate_restricted(restricted, errors)
    if doc.get("restrictedEgress") is not None and mode == "restricted_egress" and restricted is None:
        errors.append("config.restrictedEgress is invalid")
    return errors


def validate_restricted(raw, errors):
    if raw is None:
        errors.append("config.restrictedEgress is required when networkMode is restricted_egress")
        return None
    if not isinstance(raw, dict) or isinstance(raw, list):
        errors.append("config.restrictedEgress must be an object")
        return None
    for key in raw:
        if key not in RESTRICTED_KEYS:
            errors.append(f"config.restrictedEgress.{key} is not a recognized option")

    def absolute(key):
        value = raw.get(key)
        if value is None:
            return None
        if not isinstance(value, str) or not ABSOLUTE_PATH_RE.fullmatch(value) or value == "/":
            errors.append(f"config.restrictedEgress.{key} must be an absolute path with no whitespace")
            return None
        return value

    def required_path(key):
        value = absolute(key)
        if raw.get(key) is None:
            errors.append(f"config.restrictedEgress.{key} is required")
        return value

    required_path("policyGatePath")
    required_path("varsPath")
    required_path("tokenHelperPath")
    if raw.get("tokenPython") is not None:
        absolute("tokenPython")

    if not isinstance(raw.get("proxyUser"), str) or not SAFE_TOKEN_RE.fullmatch(raw["proxyUser"]):
        errors.append("config.restrictedEgress.proxyUser must be a safe account name")
    port = raw.get("proxyPort")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        errors.append("config.restrictedEgress.proxyPort must be an integer 1..65535")

    subnet = None
    raw_subnet = raw.get("bridgeSubnet")
    match = CIDR_RE.fullmatch(raw_subnet) if isinstance(raw_subnet, str) else None
    if match is None:
        errors.append("config.restrictedEgress.bridgeSubnet must be an IPv4 CIDR")
    else:
        bits = int(match.group(5))
        if bits < 16 or bits > 29:
            errors.append("config.restrictedEgress.bridgeSubnet must be an IPv4 CIDR between /16 and /29")
        else:
            base = ".".join(match.groups()[:4])
            if parse_ipv4(base) is None:
                errors.append("config.restrictedEgress.bridgeSubnet must be an IPv4 CIDR")
            else:
                subnet = (parse_ipv4(base), bits)
    gateway = parse_ipv4(raw.get("bridgeGateway"))
    if gateway is None:
        errors.append("config.restrictedEgress.bridgeGateway must be an IPv4 address")
    elif subnet is not None:
        bits = subnet[1]
        mask = 0 if bits == 0 else (0xFFFFFFFF << (32 - bits)) & 0xFFFFFFFF
        if (gateway & mask) != (subnet[0] & mask):
            errors.append("config.restrictedEgress.bridgeGateway must be inside bridgeSubnet")

    owner = raw.get("bridgeOwner", "helper")
    if owner not in {"helper", "adapter", "external"}:
        errors.append('config.restrictedEgress.bridgeOwner must be "helper", "adapter" or "external"')
    elif owner == "helper":
        required_path("bridgeHelperPath")
    elif raw.get("bridgeHelperPath") is not None:
        absolute("bridgeHelperPath")

    attach = raw.get("attachMode", "bridge_name")
    if attach not in {"bridge_name", "netns"}:
        errors.append('config.restrictedEgress.attachMode must be "bridge_name" or "netns"')
    elif attach == "netns" and owner != "helper":
        errors.append('config.restrictedEgress.attachMode "netns" requires bridgeOwner "helper"')

    if raw.get("netnsDir") is not None:
        netns = raw["netnsDir"]
        if not isinstance(netns, str) or not ABSOLUTE_PATH_RE.fullmatch(netns) or netns == "/":
            errors.append("config.restrictedEgress.netnsDir must be an absolute path with no whitespace")

    ttl = raw.get("tokenTtlSeconds")
    if not isinstance(ttl, int) or isinstance(ttl, bool) or not 30 <= ttl <= 86400:
        errors.append("config.restrictedEgress.tokenTtlSeconds must be an integer 30..86400")

    if raw.get("noProxy") is not None:
        no_proxy = raw["noProxy"]
        if not isinstance(no_proxy, str) or not no_proxy or re.search(r"[\s\x00]", no_proxy):
            errors.append("config.restrictedEgress.noProxy must be a non-empty host list with no whitespace")

    if raw.get("elevation") is not None:
        elevation = raw["elevation"]
        if not isinstance(elevation, list) or len(elevation) > 4:
            errors.append("config.restrictedEgress.elevation must be an array of at most 4 safe tokens")
        elif any(not isinstance(tok, str) or not SAFE_ARG_RE.fullmatch(tok) for tok in elevation):
            errors.append("config.restrictedEgress.elevation entries must be safe tokens")
    return raw


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--config", required=True)
    args = parser.parse_args()
    try:
        with open(args.config, encoding="utf-8") as fh:
            doc = json.load(fh)
    except Exception as exc:
        print(f"environment_config=fail reason=parse detail={exc}", file=sys.stderr)
        return 2
    errors = validate_config(doc)
    if errors:
        print("environment_config=fail", file=sys.stderr)
        for error in errors:
            print(f"  - {error}", file=sys.stderr)
        return 2
    print("environment_config_valid=ok")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
