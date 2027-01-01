#!/usr/bin/env python3
"""Fail-closed current-tree secret and tenant-reference scan.

Evaluates the current tracked working tree only (never git history) for secret
values and for tenant references supplied out-of-band through the operator
environment or a denylist file. The denylist is never committed and matched
values are never echoed.
"""
from __future__ import annotations

import argparse
import hashlib
import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_gate():
    path = ROOT / "scripts" / "publication_gate.py"
    spec = importlib.util.spec_from_file_location("publication_gate_for_tree", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


GATE = _load_gate()
SECRET_RULES = GATE.SECRET_RULES
PLACEHOLDER_MARKERS = ("fixture", "placeholder", "example", "dummy", "test", "invented")
SKIP_DIRS = {".git", ".paperclip-repositories", "__pycache__", "node_modules"}
DENYLIST_ENV = "PUBLICATION_TENANT_DENYLIST"
DENYLIST_FILE_ENV = "PUBLICATION_TENANT_DENYLIST_FILE"


class ScanConfigError(Exception):
    pass


def _parse_denylist(raw):
    tokens = []
    for item in re.split(r"[\r\n,]+", raw or ""):
        token = item.strip()
        if token and token not in tokens:
            tokens.append(token)
    return tokens


def load_denylist(environ, denylist_file=""):
    tokens = _parse_denylist(environ.get(DENYLIST_ENV, ""))
    files = []
    if denylist_file:
        files.append(denylist_file)
    env_file = environ.get(DENYLIST_FILE_ENV, "")
    if env_file:
        files.append(env_file)
    for name in files:
        try:
            text = Path(name).read_text(encoding="utf-8")
        except OSError as exc:
            raise ScanConfigError(f"cannot read tenant denylist file: {exc}") from exc
        for token in _parse_denylist(text):
            if token not in tokens:
                tokens.append(token)
    return tokens


def _is_generic_secret_placeholder(value):
    lowered = value.casefold()
    return any(marker in lowered for marker in PLACEHOLDER_MARKERS)


def _secret_findings(location, text):
    findings = []
    for rule_id, pattern in SECRET_RULES:
        if rule_id != "generic-secret-assignment":
            if pattern.search(text):
                findings.append((location, rule_id))
            continue
        for match in re.finditer(pattern, text):
            value = match.group(0).rsplit("=", 1)[-1].rsplit(":", 1)[-1].strip().strip("'\"")
            if not _is_generic_secret_placeholder(value):
                findings.append((location, rule_id))
                break
    return findings


def _tenant_findings(location, text, denylist):
    lowered = text.casefold()
    for token in denylist:
        if token.casefold() in lowered:
            return [(location, "tenant-denylist")]
    return []


def _safe_location(path, denylist):
    sensitive = _secret_findings("", path) or _tenant_findings("", path, denylist)
    if sensitive:
        digest = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:16]
        return f"path-sha256:{digest}"
    return path


def _tracked_files(root):
    if (Path(root) / ".git").exists():
        try:
            result = subprocess.run(
                ["git", "-C", str(root), "-c", "core.quotePath=false", "ls-files", "-z"],
                capture_output=True,
                check=False,
            )
        except OSError as exc:
            raise ScanConfigError("git executable unavailable") from exc
        if result.returncode != 0:
            raise ScanConfigError("git ls-files failed for the current tree")
        return sorted(item for item in result.stdout.decode("utf-8", errors="replace").split("\0") if item)
    # Release archive / exported tree without git metadata: walk the tree itself.
    files = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(name for name in dirnames if name not in SKIP_DIRS)
        for filename in sorted(filenames):
            rel = Path(dirpath, filename).relative_to(root).as_posix()
            files.append(rel)
    return sorted(files)


def scan_tree(root, denylist):
    root = Path(root)
    findings = []
    scanned = 0
    for rel in _tracked_files(root):
        parts = Path(rel).parts
        if any(part in SKIP_DIRS for part in parts):
            continue
        path = root / rel
        if path.is_symlink() or not path.is_file():
            continue
        try:
            size = path.stat().st_size
        except OSError:
            continue
        if size > GATE.MAX_FILE_BYTES:
            continue
        try:
            raw = path.read_bytes()
        except OSError:
            continue
        if b"\0" in raw[:4096]:
            continue
        scanned += 1
        location = _safe_location(rel, denylist)
        findings.extend(_secret_findings(location, rel))
        findings.extend(_tenant_findings(location, rel, denylist))
        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.split("\n"), 1):
            line_location = f"{location}:{lineno}"
            findings.extend(_secret_findings(line_location, line))
            findings.extend(_tenant_findings(line_location, line, denylist))
    unique = sorted({(location, rule) for location, rule in findings})
    return {"files": scanned, "denylist_entries": len(denylist), "findings": unique}


def main(argv=None):
    parser = argparse.ArgumentParser(description="Current-tree secret and tenant-reference scan.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--denylist-file", default="")
    args = parser.parse_args(argv)
    try:
        denylist = load_denylist(os.environ, args.denylist_file)
        result = scan_tree(Path(args.root), denylist)
    except ScanConfigError as exc:
        print(f"publication_tree_scan=fail configuration: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("publication_tree_scan=fail internal error", file=sys.stderr)
        return 2
    if result["findings"]:
        print("publication_tree_scan=fail", file=sys.stderr)
        for location, rule in result["findings"]:
            # codeql[py/clear-text-logging-sensitive-data] - locations are redacted and matched values are never logged
            print(f"::error::publication tree scan finding {location} ({rule})", file=sys.stderr)
        print(f"publication_tree_scan=fail findings={len(result['findings'])}", file=sys.stderr)
        return 1
    print(
        "publication_tree_scan=pass "
        f"files={result['files']} denylist_entries={result['denylist_entries']}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
