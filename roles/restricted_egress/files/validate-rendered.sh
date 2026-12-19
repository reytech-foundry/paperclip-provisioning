#!/usr/bin/env bash
# Pre-load validation for the rendered restricted egress ruleset. Read-only.
# Installed at /usr/local/lib/paperclip-egress/validate-rendered.sh.
set -euo pipefail

RENDERED="${PC_EGRESS_RENDERED:-/etc/paperclip-egress/paperclip-sandbox.nft}"
SYSFS_NET="${PC_EGRESS_SYSFS_NET:-/sys/class/net}"
MODE="${1:---enforce}"

fail() { echo "restricted_egress_rendered_validation=failed reason=$*" >&2; exit 1; }

[[ -f "$RENDERED" ]] || fail "missing rendered ruleset"
[[ "$(stat -c '%U:%G' "$RENDERED")" == "root:root" ]] || fail "owner is not root:root"
mode=$(stat -c '%a' "$RENDERED")
(( (8#$mode & 8#022) == 0 )) || fail "group/world writable mode $mode"
grep -q '@[A-Z0-9_]*@' "$RENDERED" && fail "unrendered tokens present"
grep -q '^table inet paperclip_restricted_egress {' "$RENDERED" || fail "exact table name missing"
grep -q 'comment "paperclip-egress-v1"' "$RENDERED" || fail "version marker missing"
grep -qi 'flush ruleset' "$RENDERED" && fail "flush ruleset is forbidden"

# H1/M5: the sandbox match must be the constrained dynamic prefix, never a
# broad wildcard, and declared interface names must be safe bridges.
python3 - "$RENDERED" "$SYSFS_NET" "$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)" <<'PY' || exit 1
import ipaddress
import re
import sys
from pathlib import Path

rendered = Path(sys.argv[1]).read_text(encoding="utf-8")
sysfs = Path(sys.argv[2])
# The exhaustive top-level object inventory lives in check_policy.py, installed
# beside this script. Reuse it so a legal-but-unexpected name (including `-`/`.`)
# fails closed before load instead of hiding from the pre-load scan.
sys.path.insert(0, sys.argv[3])
try:
    import check_policy
except Exception as exc:  # pragma: no cover - installation guard
    raise SystemExit(f"cannot load exhaustive name inventory: {exc}")
ALLOWED = {
    "set": set(check_policy.EXPECTED_SETS),
    "chain": set(check_policy.BASE_CHAINS) | set(check_policy.HELPER_CHAINS),
    "counter": set(check_policy.EXPECTED_COUNTERS),
}
SANDBOX_PREFIX = "pc-eg-"
GLOB = "pc-eg-*"
MGMT_NAME = re.compile(r"(mgmt|management|control|uplink|wan|admin)", re.I)
MGMT = re.compile(
    r"^(?:lo|eth\d.*|ens\d.*|enp\d.*|eno\d.*|enx[0-9a-f]+|bond\d.*|team\d.*|"
    r"br\d.*|docker\d.*|podman\d.*|veth.*|virbr\d.*|wlan\d.*|wl[a-z0-9]+|"
    r"tun\d.*|tap\d.*|wg\d.*|tailscale\d.*|zt[a-z0-9]+|wwan\d.*|usb\d.*|"
    r"macvtap\d.*|ip6tnl\d.*|sit\d.*|gre\d.*)$"
)
IFNAME = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")

TOP_BLOCK = re.compile(
    r"(?m)^[ \t]*(set|chain|counter)[ \t]+([A-Za-z0-9_.-]+)[ \t]*\{"
)
TOP_COMMENT = re.compile(r'comment[ \t]+"(?:[^"\\]|\\.)*"$')

def check_leftover(chunk):
    for line in chunk.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if TOP_COMMENT.fullmatch(stripped):
            continue
        raise SystemExit(f"unparsed nftables content: {stripped[:80]!r}")

def blocks(body, kind):
    out = {}
    spans = []
    index = 0
    while True:
        match = TOP_BLOCK.search(body, index)
        if not match:
            break
        name = match.group(2)
        block_kind = match.group(1)
        if name not in ALLOWED[block_kind]:
            raise SystemExit(f"unknown {block_kind} {name}")
        start = body.find("{", match.start())
        depth = 0
        for pos in range(start, len(body)):
            if body[pos] == "{":
                depth += 1
            elif body[pos] == "}":
                depth -= 1
                if depth == 0:
                    if match.group(1) == kind:
                        out[name] = body[start + 1 : pos]
                    spans.append((match.start(), pos + 1))
                    index = pos + 1
                    break
        else:
            raise SystemExit(f"unbalanced {match.group(1)} {name}")
    cursor = 0
    for begin, end in spans:
        check_leftover(body[cursor:begin])
        cursor = end
    check_leftover(body[cursor:])
    return out

table_start = rendered.find("table inet paperclip_restricted_egress")
if table_start < 0:
    raise SystemExit("exact table name missing")
open_brace = rendered.find("{", table_start)
if open_brace < 0:
    raise SystemExit("table block missing")
depth = 0
close_brace = -1
for pos in range(open_brace, len(rendered)):
    if rendered[pos] == "{":
        depth += 1
    elif rendered[pos] == "}":
        depth -= 1
        if depth == 0:
            close_brace = pos
            break
if close_brace < 0:
    raise SystemExit("unbalanced table block")
body = rendered[open_brace + 1 : close_brace]

# Every sandbox interface rule must use exactly the pc-eg-* glob.
if f'iifname "{GLOB}"' not in body or f'oifname "{GLOB}"' not in body:
    raise SystemExit("dynamic sandbox interface glob missing")
for glob in re.findall(r'(?:iifname|oifname)\s+"([^"]*[*?][^"]*)"', body):
    if glob != GLOB:
        raise SystemExit(f"forbidden interface wildcard {glob!r}")
for ref in re.findall(r"(?:iifname|oifname)\s+@([A-Za-z0-9_]+)", body):
    if ref != "other_bridge_ifaces":
        raise SystemExit(f"forbidden static interface-set reference @{ref}")

sets = blocks(body, "set")

def elements(name):
    inner = sets.get(name)
    if inner is None:
        if name == "sandbox_ifaces":
            return []
        # The reviewed empty-other-bridge shape omits the set together with
        # its drop rule. Only tolerate the absence when nothing references it.
        if name == "other_bridge_ifaces" and not re.search(r"@other_bridge_ifaces\b", body):
            return []
        raise SystemExit(f"set {name} missing")
    match = re.search(r"elements\s*=\s*\{(.*?)\}", inner, re.S)
    if not match:
        if name in ("sandbox_ifaces",):
            return []
        raise SystemExit(f"set {name} has no elements")
    return [item.strip().strip('"') for item in match.group(1).split(",") if item.strip()]

sandbox_ifaces = elements("sandbox_ifaces")
for name in sandbox_ifaces:
    if not IFNAME.fullmatch(name) or not name.startswith(SANDBOX_PREFIX):
        raise SystemExit(f"sandbox interface {name!r} is not a {SANDBOX_PREFIX} name")
    if MGMT.fullmatch(name) or MGMT_NAME.search(name):
        raise SystemExit(f"management interface {name!r} is forbidden")
    if not (sysfs / name / "bridge").is_dir():
        raise SystemExit(f"sandbox interface {name!r} is not an existing bridge")
for name in elements("other_bridge_ifaces"):
    if not IFNAME.fullmatch(name) or not name.startswith("pc-") or name.startswith(SANDBOX_PREFIX):
        raise SystemExit(f"other-bridge interface {name!r} is invalid")
    if MGMT.fullmatch(name) or MGMT_NAME.search(name):
        raise SystemExit(f"management interface {name!r} is forbidden")

for name in ("sandbox_v4", "sandbox_v6"):
    for item in elements(name):
        try:
            net = ipaddress.ip_network(item, strict=True)
        except ValueError as exc:
            raise SystemExit(f"{name} has invalid CIDR {item!r}: {exc}")
        if net.prefixlen == 0:
            raise SystemExit(f"{name} contains a default route")
PY

# `--offline` is for the offline test suite only: it keeps every file/interface
# check but skips the host `nft -c`. The systemd unit calls this with no args.
if [[ "$MODE" != "--offline" ]] && command -v nft >/dev/null 2>&1; then
  if ! nft -c -f "$RENDERED" >/dev/null 2>&1; then
    fail "nft check rejected the rendered ruleset"
  fi
fi

echo "restricted_egress_rendered_validation=ok"
echo "rendered_owner=root:root"
echo "rendered_mode=$mode"
echo "rendered_sha256=$(sha256sum "$RENDERED" | awk '{print $1}')"
echo "table=inet paperclip_restricted_egress"
echo "version=paperclip-egress-v1"
echo "dynamic_bridge_glob=pc-eg-*"
