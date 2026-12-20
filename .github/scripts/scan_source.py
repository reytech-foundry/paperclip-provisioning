#!/usr/bin/env python3
"""Fail-closed source and secret scan for tracked provisioning sources."""
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
FORBIDDEN = [
    ("private-key", re.compile("BEGIN " + r"(?:RSA |EC |OPENSSH )?PRIVATE " + "KEY")),
    ("github-token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("github-pat", re.compile("github" + r"_pat_[A-Za-z0-9_]{20,}")),
    ("aws-access-key", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("slack-token", re.compile("xox[baprs]" + r"-[A-Za-z0-9-]{10,}")),
    ("internal-controller-workspace", re.compile(r"/home/" + r"paperclip/\.paperclip/")),
    ("paperclip-api-key", re.compile(r"PAPERCLIP_" + r"API_KEY\s*=")),
]
SKIP_NAMES = {".git", ".venv", "__pycache__"}
SKIP_FILES = {"scan_source.py"}


def tracked_files():
    result = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True)
    if result.returncode == 0 and result.stdout.strip():
        return [ROOT / line for line in result.stdout.splitlines() if line]
    return [p for p in ROOT.rglob("*") if p.is_file()]


def main():
    failures = []
    checked = 0
    for path in tracked_files():
        rel = path.relative_to(ROOT)
        if any(part in SKIP_NAMES for part in rel.parts) or path.name in SKIP_FILES:
            continue
        if not path.is_file() or path.stat().st_size > 2_000_000:
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        checked += 1
        for label, pattern in FORBIDDEN:
            for match in pattern.finditer(text):
                line = text[: match.start()].count("\n") + 1
                failures.append(f"{rel}:{line}: forbidden {label} pattern")
    if failures:
        for failure in failures:
            print("::error::" + failure)
        sys.exit(1)
    print(f"source_scan=pass files={checked}")


if __name__ == "__main__":
    main()
