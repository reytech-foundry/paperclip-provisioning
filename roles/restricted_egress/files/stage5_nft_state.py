#!/usr/bin/env python3
"""Host-free helpers shared by the Stage 5 check/verify/rollback scripts.

The helpers here exist so the shell scripts never pipe ``nft list table`` into
``grep -q`` under ``pipefail`` and never parse a neighbouring set by accident.
Everything is read-only and takes an explicit file or directory; no netlink,
systemd, or container call is made.

CLI:
  stage5_nft_state.py sandbox-ifaces --rendered FILE
  stage5_nft_state.py sandbox-bridges [--sysfs DIR] [--vars FILE] [--count]
  stage5_nft_state.py table-version --listing FILE --version MARKER

``sandbox-ifaces`` returns the declared names from the ``sandbox_ifaces`` set
only. A set with no ``elements = { ... }`` line (the reviewed empty rendering)
is valid and yields no names; it must never fall through to the next set.

``table-version`` accepts a listing only when the exact table-level comment
(the first ``comment`` inside ``table inet paperclip_restricted_egress``, outside any
set/chain/counter block) equals the marker. A rule comment elsewhere in a large
listing cannot spoof ownership.

``sandbox-bridges`` returns every expected sandbox bridge: actual
``/sys/class/net/pc-eg-*/bridge`` entries plus every non-``none`` name declared
in ``SANDBOX_IFACES``. A declared name is expected even when its bridge is
absent. The caller must validate each name and fail closed when it is not a
live ``pc-eg-*`` bridge; this helper only decides whether a sandbox bridge is
expected at all, so a stale render or a hand-edited ``vars.env`` cannot turn a
required strict start into a deferral.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

TABLE = "paperclip_restricted_egress"
SANDBOX_PREFIX = "pc-eg-"
IFNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,15}$")


def _block_body(text: str, keyword: str, name: str) -> str | None:
    """Return the body of ``keyword name { ... }``, matching only its braces."""
    pattern = re.compile(
        rf"(?m)^[ \t]*{re.escape(keyword)}[ \t]+{re.escape(name)}[ \t]*\{{"
    )
    match = pattern.search(text)
    if not match:
        return None
    start = text.find("{", match.start())
    depth = 0
    in_quote = False
    escaped = False
    for pos in range(start, len(text)):
        char = text[pos]
        if in_quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quote = False
            continue
        if char == '"':
            in_quote = True
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : pos]
    raise ValueError(f"unbalanced {keyword} {name}")


def _unquote(value: str) -> str:
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    return value


def sandbox_ifaces_from_rendered(text: str) -> list[str]:
    """Declared sandbox interfaces, block-aware and empty-set safe."""
    body = _block_body(text, "set", "sandbox_ifaces")
    if body is None:
        # A rendered policy always carries the set. Treat an absent set as an
        # empty declaration so the caller's bridge checks still run; the
        # renderer/validator own rejecting a missing set before load.
        return []
    elements = re.search(r"\belements\s*=\s*\{(.*?)\}", body, re.S)
    if elements is None:
        return []
    return [
        _unquote(item)
        for item in elements.group(1).split(",")
        if item.strip()
    ]


def _table_body(text: str) -> str:
    pattern = re.compile(
        rf"(?m)^[ \t]*table[ \t]+inet[ \t]+{re.escape(TABLE)}[ \t]*\{{"
    )
    match = pattern.search(text)
    if not match:
        raise ValueError(f"table inet {TABLE} is absent")
    start = text.find("{", match.start())
    depth = 0
    for pos in range(start, len(text)):
        if text[pos] == "{":
            depth += 1
        elif text[pos] == "}":
            depth -= 1
            if depth == 0:
                return text[start + 1 : pos]
    raise ValueError(f"unbalanced table inet {TABLE}")


def _top_level_lines(body: str) -> list[str]:
    """Lines at table depth 0, ignoring set/chain/counter block contents."""
    depth = 0
    in_quote = False
    escaped = False
    current: list[str] = []
    lines: list[str] = []
    for char in body:
        if in_quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_quote = False
            if depth == 0:
                current.append(char)
            continue
        if char == '"':
            in_quote = True
            if depth == 0:
                current.append(char)
            continue
        if char == "{":
            depth += 1
            if depth == 1:
                current = []
            continue
        if char == "}":
            depth = max(0, depth - 1)
            if depth == 0:
                current = []
            continue
        if depth == 0:
            if char == "\n":
                lines.append("".join(current).strip())
                current = []
            else:
                current.append(char)
    if current:
        lines.append("".join(current).strip())
    return lines


def table_version_from_listing(text: str, version: str) -> bool:
    """True only for the exact table-level version comment."""
    try:
        body = _table_body(text)
    except ValueError:
        return False
    for line in _top_level_lines(body):
        match = re.fullmatch(r'comment\s+"((?:[^"\\]|\\.)*)"', line)
        if match and match.group(1) == version:
            return True
    return False


def sandbox_bridges(sysfs: Path, vars_path: Path | None) -> list[str]:
    """Expected sandbox bridges: live pc-eg-* bridges and declared names.

    Every non-``none`` ``SANDBOX_IFACES`` entry is expected even when its
    bridge is absent, and a malformed entry is returned as-is so the caller's
    validation can reject it. This keeps the caller strict: a declared name
    that is not a live ``pc-eg-*`` bridge must fail closed, not defer.
    """
    names: set[str] = set()
    if sysfs.is_dir():
        for entry in sysfs.glob(f"{SANDBOX_PREFIX}*/bridge"):
            name = entry.parent.name
            if IFNAME_RE.fullmatch(name) and name.startswith(SANDBOX_PREFIX):
                names.add(name)
    if vars_path is not None and vars_path.is_file():
        for raw in vars_path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            key, value = line.split("=", 1)
            if key.strip() != "SANDBOX_IFACES":
                continue
            for item in value.split(","):
                name = _unquote(item.strip())
                if not name or name.lower() == "none":
                    continue
                names.add(name)
    return sorted(names)


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    ifaces = sub.add_parser("sandbox-ifaces")
    ifaces.add_argument("--rendered", required=True, type=Path)

    bridges = sub.add_parser("sandbox-bridges")
    bridges.add_argument("--sysfs", type=Path, default=Path("/sys/class/net"))
    bridges.add_argument("--vars", type=Path)
    bridges.add_argument("--count", action="store_true")

    version = sub.add_parser("table-version")
    version.add_argument("--listing", required=True, type=Path)
    version.add_argument("--version", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "sandbox-ifaces":
            for name in sandbox_ifaces_from_rendered(
                args.rendered.read_text(encoding="utf-8")
            ):
                print(name)
            return 0
        if args.command == "sandbox-bridges":
            names = sandbox_bridges(args.sysfs, args.vars)
            if args.count:
                print(len(names))
            else:
                for name in names:
                    print(name)
            return 0
        owned = table_version_from_listing(
            args.listing.read_text(encoding="utf-8"), args.version
        )
        return 0 if owned else 1
    except OSError as exc:
        print(f"stage5_nft_state=failed reason={exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
