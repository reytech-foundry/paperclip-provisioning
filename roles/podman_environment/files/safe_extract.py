#!/usr/bin/env python3
import argparse, os, shutil, stat, sys, tarfile

MAX_FILES = 5000
MAX_BYTES = 512 * 1024 * 1024

def fail(msg):
    print("archive_rejected: " + msg, file=sys.stderr)
    sys.exit(2)

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--archive", required=True)
    p.add_argument("--dest", required=True)
    p.add_argument("--top", required=True)
    p.add_argument("--no-chown", action="store_true")
    a = p.parse_args()
    top = a.top.rstrip("/")
    if "/" in top or top in ("", ".", ".."):
        fail("invalid expected top-level directory")
    if os.path.exists(a.dest):
        shutil.rmtree(a.dest)
    os.makedirs(a.dest, mode=0o755)
    count = 0
    total = 0
    with tarfile.open(a.archive, mode="r:*") as tf:
        members = tf.getmembers()
        if not members:
            fail("empty archive")
        for m in members:
            name = m.name
            if name.startswith("/") or "\\" in name:
                fail(f"absolute or non-POSIX path: {name!r}")
            parts = [x for x in name.split("/") if x not in ("", ".")]
            if any(x == ".." for x in parts):
                fail(f"path traversal member: {name!r}")
            if not parts or parts[0] != top:
                fail(f"unexpected top-level member: {name!r}")
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo():
                fail(f"forbidden member type: {name!r}")
            if not (m.isfile() or m.isdir()):
                fail(f"unsupported member type: {name!r}")
            if m.issparse() or m.mode & (stat.S_ISUID | stat.S_ISGID):
                fail(f"forbidden mode on member: {name!r}")
            count += 1
            total += m.size
            if count > MAX_FILES or total > MAX_BYTES:
                fail("archive exceeds size or file-count limit")
            dst = os.path.join(a.dest, *parts)
            os.makedirs(os.path.dirname(dst), mode=0o755, exist_ok=True)
            if m.isdir():
                os.makedirs(dst, mode=0o755, exist_ok=True)
            else:
                src = tf.extractfile(m)
                if src is None:
                    fail(f"unreadable member: {name!r}")
                with open(dst, "wb") as out:
                    shutil.copyfileobj(src, out, length=1024 * 1024)
                os.chmod(dst, 0o755 if (m.mode & 0o111) else 0o644)
    if not a.no_chown:
        if os.geteuid() != 0:
            fail("root ownership requires running as root")
        for root, dirs, files in os.walk(a.dest):
            os.chown(root, 0, 0)
            os.chmod(root, 0o755)
            for f in files:
                fp = os.path.join(root, f)
                os.chown(fp, 0, 0)
    print(f"extract_ok=1 files={count} bytes={total}")
if __name__ == "__main__":
    main()
