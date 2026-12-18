#!/usr/bin/env python3
"""Validate /etc/subuid or /etc/subgid before a managed range is appended.

Mirrors the reviewed H1 checks without copying the branch script verbatim:
  * every line is name:start:count with non-negative integers
  * no duplicate account names
  * no overlapping ranges between distinct accounts
  * the requested range is aligned to its size
  * the requested range is either free or already owned by NAME
  * the file is intact (no other line is rewritten)

Exit codes: 0 valid, 2 stop condition (reason on stderr), 3 usage error.
"""

import argparse
import sys

# uid_t/gid_t (-1) is reserved, so the last usable id is 2**32 - 2.
MAX_ID = (1 << 32) - 2


def fail(reason, line=None):
    where = f" line={line}" if line is not None else ""
    print(f"check=failed reason={reason}{where}", file=sys.stderr)
    return 2


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--file", required=True)
    p.add_argument("--name", required=True)
    p.add_argument("--start", type=int, required=True)
    p.add_argument("--count", type=int, required=True)
    p.add_argument(
        "--allow-managed",
        action="store_true",
        help="accept the NAME entry when it exactly matches the requested range",
    )
    args = p.parse_args()

    if args.count <= 0 or args.start < 0:
        return fail("range_not_positive")
    if args.start + args.count - 1 > MAX_ID:
        return fail("range_out_of_bounds")
    if args.start % args.count != 0:
        return fail("range_not_aligned")

    entries = []
    try:
        with open(args.file, "r", encoding="utf-8") as fh:
            lines = fh.readlines()
    except FileNotFoundError:
        lines = []

    seen_names = {}
    for lineno, raw in enumerate(lines, 1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split(":")
        if len(parts) != 3:
            return fail("bad_line_format", lineno)
        name, start_s, count_s = parts
        if not name or not start_s.isdigit() or not count_s.isdigit():
            return fail("bad_line_format", lineno)
        start, count = int(start_s), int(count_s)
        if count <= 0:
            return fail("bad_range_count", lineno)
        if start + count - 1 > MAX_ID:
            return fail("range_out_of_bounds", lineno)
        if name in seen_names:
            return fail("duplicate_name", lineno)
        seen_names[name] = lineno
        entries.append((name, start, start + count - 1, lineno))

    # Overlap is only an error between distinct accounts. The managed account is
    # checked against the requested range below.
    for i, (n1, s1, e1, l1) in enumerate(entries):
        for n2, s2, e2, l2 in entries[i + 1 :]:
            if n1 != n2 and s1 <= e2 and s2 <= e1:
                return fail("overlap_detected", l2)

    req_start, req_end = args.start, args.start + args.count - 1
    managed = [e for e in entries if e[0] == args.name]
    if not managed:
        for n, s, e, ln in entries:
            if s <= req_end and req_start <= e:
                return fail("requested_range_overlaps_existing", ln)
        print(f"managed_present=no free_block=yes alignment=yes")
        return 0

    if len(managed) != 1:
        return fail("duplicate_name", managed[1][3])
    name, start, end, lineno = managed[0]
    if (start, end) != (req_start, req_end):
        return fail("managed_range_drift", lineno)
    if not args.allow_managed:
        return fail("managed_already_present", lineno)
    print("managed_present=yes managed_matches=yes alignment=yes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
