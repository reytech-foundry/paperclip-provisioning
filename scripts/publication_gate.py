#!/usr/bin/env python3
"""Fail-closed publication gate for proposed changes to a public repository.

Only the proposed change (new commits and the files they touch) is evaluated.
Existing history and already-merged content are never scanned, rewritten or
touched by this tool.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

MAX_FILE_BYTES = 2_000_000
PUBLIC_REPOSITORIES = frozenset(
    {
        "paperclip-provisioning",
        "keycloak-mcp-helper",
        "paperclip-podman-adapter",
    }
)
PLACEHOLDER_EMAIL_DOMAINS = ("example.com", "example.org", "example.net")
PLACEHOLDER_EMAIL_SUFFIXES = (".example", ".test", ".invalid", ".localhost")

SECRET_RULES = (
    ("private-key-block", re.compile("-----BEGIN " + r"(?:[A-Z0-9 ]+ )?PRIVATE " + "KEY-----")),
    (
        "github-token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github" + r"_pat_[A-Za-z0-9_]{30,})\b"),
    ),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("stripe-secret-key", re.compile(r"\bsk_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    (
        "generic-secret-assignment",
        re.compile(
            r"(?i)\b(?:api[_-]?key|secret|password|passwd|token|private[_-]?key)\b"
            r"\s*[:=]\s*['\"][^'\"\s]{12,}['\"]"
        ),
    ),
)

PATH_RULES = (
    ("vault-file", re.compile(r"(^|/)vault(\.example)?\.ya?ml$", re.IGNORECASE)),
    ("password-file", re.compile(r"(^|/)password(\.txt|\.md)?$", re.IGNORECASE)),
    ("ssh-directory", re.compile(r"(^|/)\.ssh(/|$)")),
    ("private-key-file", re.compile(r"(^|/)id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$")),
    ("env-file", re.compile(r"(^|/)\.env(\.|$)", re.IGNORECASE)),
    ("key-container", re.compile(r"\.(pem|key|p12|pfx)$", re.IGNORECASE)),
    ("credentials-file", re.compile(r"(^|/)(credentials|secrets)(\.|$)", re.IGNORECASE)),
    (
        "inventory-file",
        re.compile(r"(^|/)inventory(?![^/]*\.example\.)[^/]*\.ya?ml$", re.IGNORECASE),
    ),
    (
        "export-file",
        re.compile(
            r"(^|/)(?:export|exports|tenant-export|inventory-export)[^/]*\.(?:json|ya?ml|csv)$",
            re.IGNORECASE,
        ),
    ),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)\b")
GITHUB_REPO_RE = re.compile(
    r"(?:https?://github\.com/|git@github\.com:|(?<![\w.-])github\.com/)"
    r"([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)"
)
INTERNAL_HOST_RE = re.compile(
    r"\b[a-z][a-z0-9+.-]*://(?:[^/\s@\"'<>]+@)?(?:[a-z0-9-]+\.)+"
    r"(?:internal|home\.arpa|lan|corp|intranet)\b",
    re.IGNORECASE,
)

HUNK_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


class GateConfigError(Exception):
    pass


def repository_scope(environ):
    raw = environ.get("GITHUB_REPOSITORY")
    if not isinstance(raw, str):
        raise GateConfigError("GITHUB_REPOSITORY is not set or malformed; failing closed")
    parts = raw.strip().split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        raise GateConfigError("GITHUB_REPOSITORY is not set or malformed; failing closed")
    owner = parts[0].strip().casefold()
    repo = parts[1].strip().casefold()
    if not owner or not repo:
        raise GateConfigError("GITHUB_REPOSITORY is not set or malformed; failing closed")
    allowed = set(PUBLIC_REPOSITORIES)
    allowed.add(repo)
    return owner, allowed


def is_placeholder_email_domain(domain):
    lowered = domain.casefold().rstrip(".")
    if lowered in ("github.com", "users.noreply.github.com"):
        return True
    for base in PLACEHOLDER_EMAIL_DOMAINS:
        if lowered == base or lowered.endswith("." + base):
            return True
    return lowered.endswith(PLACEHOLDER_EMAIL_SUFFIXES)


def tenant_findings(location, line, scope):
    owner, allowed = scope
    findings = []
    for match in EMAIL_RE.finditer(line):
        if not is_placeholder_email_domain(match.group(1)):
            findings.append((location, "tenant-email"))
            break
    for match in GITHUB_REPO_RE.finditer(line):
        repo_owner = match.group(1).casefold()
        repo_name = match.group(2).casefold()
        if repo_name.endswith(".git"):
            repo_name = repo_name[:-4]
        if repo_owner == owner and repo_name not in allowed:
            findings.append((location, "private-repo-url"))
            break
    if INTERNAL_HOST_RE.search(line):
        findings.append((location, "internal-hostname"))
    return findings


def line_has_tenant_reference(line, scope):
    return bool(tenant_findings("", line, scope))


class Git:
    def __init__(self, root):
        self.root = str(root)
        self.env = dict(os.environ)

    def run(self, *args, binary=False):
        try:
            result = subprocess.run(
                ["git", "-C", self.root, "-c", "core.quotePath=false", *args],
                capture_output=True,
                env=self.env,
                check=False,
            )
        except OSError as exc:
            raise GateConfigError("git executable unavailable") from exc
        if result.returncode != 0:
            raise GateConfigError(f"git {args[0]} failed with exit code {result.returncode}")
        if binary:
            return result.stdout
        return result.stdout.decode("utf-8", errors="replace")

    def rev_parse(self, ref):
        value = self.run("rev-parse", "--verify", f"{ref}^{{commit}}").strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", value):
            raise GateConfigError("cannot resolve proposed change ref")
        return value

    def merge_base(self, base, head):
        value = self.run("merge-base", base, head).strip()
        if not re.fullmatch(r"[0-9a-f]{40,64}", value):
            raise GateConfigError("cannot determine proposed change base")
        return value


def scan_line(location, line, scope):
    findings = []
    for rule_id, pattern in SECRET_RULES:
        if pattern.search(line):
            findings.append((location, rule_id))
    findings.extend(tenant_findings(location, line, scope))
    return findings


def scan_text(location, text, scope):
    findings = []
    for lineno, line in enumerate(text.split("\n"), 1):
        findings.extend(scan_line(f"{location}:{lineno}", line, scope))
    return findings


def safe_location(path, scope):
    sensitive = any(pattern.search(path) for _, pattern in SECRET_RULES)
    if sensitive or line_has_tenant_reference(path, scope):
        digest = hashlib.sha256(path.encode("utf-8", errors="replace")).hexdigest()[:16]
        return f"path-sha256:{digest}"
    return path


def scan_path(path, scope):
    location = safe_location(path, scope)
    findings = [(location, rule_id) for rule_id, pattern in SECRET_RULES if pattern.search(path)]
    findings.extend((location, rule_id) for rule_id, pattern in PATH_RULES if pattern.search(path))
    findings.extend(tenant_findings(location, path, scope))
    return findings


def parse_added_lines(diff_text):
    added = []
    current_path = None
    in_hunk = False
    new_line = 0
    for raw in diff_text.split("\n"):
        if raw.startswith("diff --git ") or raw.startswith("diff --cc "):
            current_path = None
            in_hunk = False
            continue
        if not in_hunk:
            if raw.startswith("+++ "):
                target = raw[4:].strip()
                if target == "/dev/null":
                    current_path = None
                else:
                    current_path = target[2:] if target.startswith("b/") else target
            elif raw.startswith("--- "):
                continue
            else:
                match = HUNK_RE.match(raw)
                if match:
                    in_hunk = True
                    new_line = int(match.group(1))
            continue
        if raw.startswith("@@"):
            match = HUNK_RE.match(raw)
            if match:
                new_line = int(match.group(1))
            continue
        if raw.startswith("+"):
            added.append((current_path, new_line, raw[1:]))
            new_line += 1
        elif raw.startswith(" "):
            new_line += 1
    return added


def parse_name_status(text):
    tokens = text.split("\0")
    entries = []
    index = 0
    while index < len(tokens):
        status = tokens[index]
        index += 1
        if not status:
            continue
        code = status[0]
        if code in ("R", "C"):
            if index + 1 >= len(tokens):
                raise GateConfigError("malformed git name-status output")
            index += 1  # old path
            new_path = tokens[index]
            index += 1
            entries.append((code, new_path))
        else:
            if index >= len(tokens):
                raise GateConfigError("malformed git name-status output")
            path = tokens[index]
            index += 1
            entries.append((code, path))
    return entries


def scan_touched_file(git, head_sha, path, scope, findings):
    location = safe_location(path, scope)
    findings.extend(scan_path(path, scope))
    listing = git.run("ls-tree", "-z", head_sha, "--", path)
    entries = [entry for entry in listing.split("\0") if entry]
    if len(entries) != 1:
        raise GateConfigError("cannot resolve touched file in proposed head")
    meta = entries[0].split("\t", 1)[0]
    parts = meta.split()
    if len(parts) != 3:
        raise GateConfigError("cannot parse touched file metadata")
    mode, obj_type, obj_hash = parts
    if mode == "120000":
        findings.append((location, "symlink"))
        return
    if obj_type == "commit":
        findings.append((location, "submodule"))
        return
    if obj_type != "blob":
        findings.append((location, "unexpected-file-type"))
        return
    blob = git.run("cat-file", "blob", obj_hash, binary=True)
    if len(blob) > MAX_FILE_BYTES:
        findings.append((location, "oversized-file"))
        return
    findings.extend(scan_text(location, blob.decode("utf-8", errors="replace"), scope))


def run_gate(root, base, head, environ):
    scope = repository_scope(environ)
    git = Git(root)
    base_sha = git.rev_parse(base)
    head_sha = git.rev_parse(head)
    merge_base = git.merge_base(base_sha, head_sha)

    findings = []
    commits = [c for c in git.run("rev-list", "--reverse", "--no-merges", f"{merge_base}..{head_sha}").split() if c]
    for sha in commits:
        message = git.run("show", "-s", "--format=%B", sha)
        findings.extend(scan_text(f"commit {sha[:12]}", message, scope))
        diff = git.run(
            "diff-tree",
            "--root",
            "-r",
            "-p",
            "-U0",
            "--no-color",
            "--no-ext-diff",
            "--no-textconv",
            "-m",
            "--no-commit-id",
            sha,
        )
        for path, lineno, line in parse_added_lines(diff):
            if path:
                location = safe_location(path, scope)
                findings.extend(scan_line(f"{location}:{lineno}", line, scope))

    net_diff = git.run(
        "diff",
        "-U0",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        merge_base,
        head_sha,
    )
    for path, lineno, line in parse_added_lines(net_diff):
        if path:
            location = safe_location(path, scope)
            findings.extend(scan_line(f"{location}:{lineno}", line, scope))

    name_status = git.run(
        "diff",
        "--name-status",
        "-z",
        "--find-renames=50%",
        "--no-ext-diff",
        "--no-textconv",
        merge_base,
        head_sha,
    )
    touched = [(code, path) for code, path in parse_name_status(name_status) if code != "D"]
    for _code, path in touched:
        scan_touched_file(git, head_sha, path, scope, findings)

    unique = {}
    for location, rule in findings:
        unique[(location, rule)] = True
    ordered = sorted(unique)
    return {
        "commits": len(commits),
        "files": len(touched),
        "findings": ordered,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="Fail-closed proposed-change publication gate.")
    parser.add_argument("--root", default=".")
    parser.add_argument("--base", required=True)
    parser.add_argument("--head", required=True)
    args = parser.parse_args(argv)
    try:
        result = run_gate(Path(args.root), args.base, args.head, os.environ)
    except GateConfigError as exc:
        print(f"publication_gate=fail configuration: {exc}", file=sys.stderr)
        return 2
    except Exception:
        print("publication_gate=fail internal error", file=sys.stderr)
        return 2
    if result["findings"]:
        print("publication_gate=fail", file=sys.stderr)
        for location, rule in result["findings"]:
            print(f"::error::publication gate finding {location} ({rule})", file=sys.stderr)
        print(f"publication_gate=fail findings={len(result['findings'])}", file=sys.stderr)
        return 1
    print(f"publication_gate=pass commits={result['commits']} files={result['files']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
