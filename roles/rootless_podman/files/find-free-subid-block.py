#!/usr/bin/env python3
"""Return the subordinate-ID start to use for a managed account.

Mirrors the reviewed H1 design: the exact start is computed on the host at
apply time instead of being hardcoded, so the range never collides with an
existing account (for example the `agent-runner` range the podman role writes).
If NAME already owns a correctly sized, aligned block, its start is reused so a
second apply is a no-op.

Emits the start on stdout. Exit codes: 0 ok, 2 stop condition (reason on
stderr), 3 usage error.
"""

import argparse
import sys

# uid_t/gid_t (-1) is reserved, so the last usable id is 2**32 - 2.
MAX_ID = (1 << 32) - 2
ALIGN = 65536


def fail(reason, line=None):
    where = f" line={line}" if line is not None else ""
    print(f"check=failed reason={reason}{where}", file=sys.stderr)
    return 2


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--file", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--count", type=int, required=True)
    # Never allocate below the conventional subordinate-ID floor, which keeps
    # the range clear of real system UIDs/GIDs (root is 0).
    p.add_argument("--floor", type=int, default=100000)
    args = p.parse_args()

    if args.count <= 0 or args.count % ALIGN != 0:
        return fail("size_not_65536_aligned")

    try:
        with open(args.file, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        lines = []

    entries = []
    managed = None
    seen = set()
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(":")
        if len(parts) != 3 or not parts[1].isdigit() or not parts[2].isdigit():
            return fail("bad_line_format", lineno)
        name, start, count = parts[0], int(parts[1]), int(parts[2])
        if not name:
            return fail("bad_line_format", lineno)
        if count <= 0:
            return fail("bad_range_count", lineno)
        if start + count - 1 > MAX_ID:
            return fail("range_out_of_bounds", lineno)
        if name in seen:
            return fail("duplicate_name", lineno)
        seen.add(name)
        entries.append((name, start, start + count - 1))
        if name == args.name:
            managed = (start, start + count - 1, count)

    # Idempotence: reuse a correctly sized, aligned block already owned by NAME
    # when it does not collide with another account. A managed block that does
    # overlap a different account is a stale allocation (for example the podman
    # role's old hardcoded 100000 range, which collides with the block useradd
    # gives the regular service user); reallocate it instead of reusing or
    # blindly failing, so a rerun repairs the host and stays idempotent.
    if managed is not None:
        start, end, count = managed
        if count != args.count:
            return fail("managed_range_drift")
        overlaps_other = any(
            other != args.name and s <= end and start <= e
            for (other, s, e) in entries
        )
        if start % args.count == 0 and not overlaps_other:
            print(start)
            return 0
        # Repair: treat NAME's own stale range as free and avoid every other
        # account, so the computed start never overlaps a distinct account.
        foreign = [(s, e) for (other, s, e) in entries if other != args.name]
    else:
        foreign = [(s, e) for (_name, s, e) in entries]

    # First aligned, free block at or above the floor that does not intersect
    # any range owned by a different account.
    candidate = ((args.floor + args.count - 1) // args.count) * args.count
    for start, end in sorted(foreign):
        if candidate + args.count - 1 < start:
            break
        if candidate <= end and start <= candidate + args.count - 1:
            candidate = ((end // args.count) + 1) * args.count
        if candidate + args.count - 1 > MAX_ID:
            return fail("no_free_block")

    if candidate + args.count - 1 > MAX_ID:
        return fail("no_free_block")

    print(candidate)
    return 0


if __name__ == "__main__":
    sys.exit(main())
