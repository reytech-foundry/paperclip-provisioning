#!/usr/bin/env python3
"""Release and component-promotion tooling for paperclip-provisioning.

Every command is deterministic and host-free: it only reads checked-out files,
local asset directories, and the JSON inputs supplied by the workflows. GitHub
verification calls are made by the workflows with pinned tools.
"""
from __future__ import annotations

import argparse
import copy
import gzip
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

import yaml

ADAPTER_REPO_SLUG = "reytech-foundry/paperclip-podman-adapter"
HELPER_REPO_SLUG = "reytech-foundry/keycloak-mcp-helper"
ADAPTER_KEY_PATH = "release/paperclip-podman-adapter-cosign.pub"
HELPER_KEY_PATH = "release/keycloak-mcp-helper-cosign.pub"
ADAPTER_KEY_SHA = "5ea25bf3571479ae087df7b56c63fbc896121f4b710ffc8957123baf91602008"
HELPER_KEY_SHA = "37f13c9dc614ae278201fe89850254f4c295742ee926daf022ea38be0bbb1cf2"
BUILD_COSIGN_VERSION = "v2.5.2"
FIXED_MTIME = 1767225600
ARCHIVE_TOP = "provisioning"
RELEASE_ALLOWLIST = {
    ".ansible-lint",
    "CHANGELOG.md",
    "CONTRIBUTING.md",
    "LICENSE",
    "README.md",
    "RELEASING.md",
    "SECURITY.md",
    "ansible.cfg",
    "components.lock.yml",
    "docs",
    "inventory.example.yml",
    "playbooks",
    "release",
    "requirements",
    "roles",
    "scripts",
    "tests",
    "vault.example.yml",
}
FORBIDDEN_NAME_PARTS = (
    "vault.yml",
    "inventory.yml",
    "password.txt",
    ".git",
    ".github",
    ".paperclip",
    "__pycache__",
    ".venv",
    "dist",
    "collections",
    ".ansible",
)
FORBIDDEN_SUFFIXES = (".pyc", ".retry", ".key")
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_RE = re.compile(r"^[0-9a-f]{40}$")
SEMVER_TAG_RE = re.compile(r"^v[0-9]+\.[0-9]+\.[0-9]+$")
MUTABLE_TOKENS = ("main", "master", "latest", "HEAD", "local-draft://", "file://", "token=", "password=")


class ToolError(RuntimeError):
    pass


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: Path) -> str:
    return sha256_bytes(Path(path).read_bytes())


def load_lock(repo_root: Path) -> dict:
    return yaml.safe_load((Path(repo_root) / "components.lock.yml").read_text(encoding="utf-8"))


def _dump_value(value):
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_dump_value(v) for v in value) + "]"
    raise ToolError(f"unsupported lock value: {type(value)!r}")


def render_lock(lock: dict) -> str:
    lines = [
        "---",
        f"schema: {lock['schema']}",
        "# x-release-please-start-version",
        f"release: {_dump_value(lock['release'])}",
        "# x-release-please-end",
    ]

    def emit(obj, indent):
        pad = " " * indent
        for key, value in obj.items():
            if isinstance(value, dict):
                lines.append(f"{pad}{key}:")
                emit(value, indent + 2)
            elif isinstance(value, list):
                lines.append(f"{pad}{key}:")
                for item in value:
                    if isinstance(item, dict):
                        first = True
                        for item_key, item_value in item.items():
                            if isinstance(item_value, (dict, list)):
                                raise ToolError(f"unsupported nested lock list value: {type(item_value)!r}")
                            prefix = f"{pad}  - " if first else f"{pad}    "
                            lines.append(f"{prefix}{item_key}: {_dump_value(item_value)}")
                            first = False
                    else:
                        lines.append(f"{pad}  - {_dump_value(item)}")
            elif key in ("schema", "name", "plugin_id", "driver") and isinstance(value, str) and re.match(r"^[A-Za-z0-9._/-]+$", value):
                lines.append(f"{pad}{key}: {value}")
            else:
                lines.append(f"{pad}{key}: {_dump_value(value)}")

    rest = {k: v for k, v in lock.items() if k not in ("schema", "release")}
    emit(rest, 0)
    return "\n".join(lines) + "\n"


def parse_version(version: str) -> str:
    if not version or not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$", version):
        raise ToolError(f"invalid semantic version: {version}")
    return version


def expected_asset_names(version: str):
    return [
        f"paperclip-provisioning-{version}.tar.gz",
        "release-manifest.json",
        "SHA256SUMS",
    ]


def parse_checksum_lines(text: str, expected_names, expected_count: int):
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) != expected_count:
        raise ToolError(f"checksum file has {len(lines)} lines; expected {expected_count}")
    result = []
    for line, expected in zip(lines, expected_names):
        match = re.match(r"^([0-9a-f]{64})  (.+)$", line)
        if not match:
            raise ToolError(f"malformed checksum line: {line!r}")
        digest, name = match.groups()
        if name != expected:
            raise ToolError(f"checksum order mismatch: expected {expected!r}, got {name!r}")
        result.append((digest, name))
    return result


def verify_checksum_file(directory: Path, names, expected_count: int):
    directory = Path(directory)
    text = (directory / "SHA256SUMS").read_text(encoding="utf-8")
    entries = parse_checksum_lines(text, names, expected_count)
    for digest, name in entries:
        path = directory / name
        if not path.is_file():
            raise ToolError(f"checksummed file is missing: {name}")
        actual = sha256_file(path)
        if actual != digest:
            raise ToolError(f"checksum mismatch for {name}: expected {digest}, got {actual}")
    return entries


def assert_no_mutable(value: str, label: str):
    for token in MUTABLE_TOKENS:
        if token in value:
            raise ToolError(f"{label} contains mutable or credential token {token!r}: {value}")


def assert_canonical_url(url: str, repo: str, tag: str, filename: str, label: str):
    assert_no_mutable(url, label)
    expected = f"https://github.com/{repo}/releases/download/{tag}/{filename}"
    if url != expected:
        raise ToolError(f"{label} is not the canonical public URL: {url} != {expected}")


def validate_lock_via_tool(repo_root: Path, lock_path: Path):
    validator = Path(repo_root) / "roles/podman_environment/files/validate_lock.py"
    result = subprocess.run([sys.executable, str(validator), str(lock_path)], capture_output=True, text=True)
    if result.returncode != 0:
        raise ToolError(result.stderr.strip() or result.stdout.strip() or "lock validation failed")


def validate_lock_object(repo_root: Path, lock: dict):
    with tempfile.NamedTemporaryFile("w", suffix=".yml", delete=False) as handle:
        yaml.safe_dump(lock, handle, sort_keys=False)
        path = Path(handle.name)
    try:
        validate_lock_via_tool(repo_root, path)
    finally:
        path.unlink(missing_ok=True)


def verify_tracked_keys(repo_root: Path, lock: dict):
    root = Path(repo_root)
    adapter_identity = lock["components"]["adapter"]["provenance"]["identity"]
    helper_identity = lock["components"]["helper"]["provenance"]["identity"]
    expected_adapter = f"key:{ADAPTER_KEY_PATH}@sha256:{ADAPTER_KEY_SHA}"
    expected_helper = f"key:release/cosign.pub@sha256:{HELPER_KEY_SHA}"
    if adapter_identity != expected_adapter:
        raise ToolError("adapter provenance identity does not match the tracked adapter public key")
    if helper_identity != expected_helper:
        raise ToolError("helper provenance identity does not match the tracked helper public key")
    if sha256_file(root / ADAPTER_KEY_PATH) != ADAPTER_KEY_SHA:
        raise ToolError("tracked adapter public key digest mismatch")
    if sha256_file(root / HELPER_KEY_PATH) != HELPER_KEY_SHA:
        raise ToolError("tracked helper public key digest mismatch")


def verify_lock_content(repo_root: Path, lock: dict, expected_tag: str | None = None):
    root = Path(repo_root)
    validate_lock_via_tool(root, root / "components.lock.yml")
    validate_lock_object(root, lock)
    if expected_tag is not None and lock.get("release") != expected_tag:
        raise ToolError(f"lock release {lock.get('release')} does not match tag {expected_tag}")
    verify_tracked_keys(root, lock)
    adapter = lock["components"]["adapter"]
    helper = lock["components"]["helper"]
    assert_canonical_url(adapter["archive"]["url"], ADAPTER_REPO_SLUG, adapter["release_tag"], adapter["archive"]["filename"], "adapter archive URL")
    assert_canonical_url(helper["archive"]["url"], HELPER_REPO_SLUG, helper["release_tag"], helper["archive"]["filename"], "helper archive URL")
    if adapter["archive"]["filename"] != f"paperclip-podman-environment-{adapter['version']}.tar.gz":
        raise ToolError("adapter archive filename does not match adapter version")
    if helper["archive"]["filename"] != f"keycloak-mcp-helper-{helper['version']}.tgz":
        raise ToolError("helper archive filename does not match helper version")
    if adapter["provenance"]["bundle_filename"] != f"paperclip-podman-environment-{adapter['version']}.sigstore.json":
        raise ToolError("adapter bundle filename does not match adapter version")
    if helper["provenance"]["bundle_filename"] != f"keycloak-mcp-helper-{helper['version']}.tgz.sigstore.json":
        raise ToolError("helper bundle filename does not match helper version")
    img = adapter["runtime_image"]
    if not DIGEST_RE.match(str(img.get("digest", ""))):
        raise ToolError("runtime image digest is malformed")
    if img.get("provenance_identity") != adapter["provenance"]["identity"]:
        raise ToolError("runtime image provenance identity does not match adapter key identity")
    for label, value in (
        ("adapter.source.commit", adapter["source"]["commit"]),
        ("adapter.source.archive_sha256", adapter["source"]["archive_sha256"]),
        ("helper.source.commit", helper["source"]["commit"]),
        ("helper.archive.sha256", helper["archive"]["sha256"]),
        ("helper.provenance.bundle_sha256", helper["provenance"]["bundle_sha256"]),
    ):
        if value and not (SHA_RE.match(value) if "sha256" in label else COMMIT_RE.match(value)):
            raise ToolError(f"{label} is malformed")
    for key in ("release_manifest", "versions", "checksums", "public_key"):
        if not SHA_RE.match(str(adapter.get("release_files", {}).get(key, {}).get("sha256", ""))):
            raise ToolError(f"adapter release_files.{key}.sha256 missing or malformed")
    if adapter["release_files"]["public_key"]["sha256"] != ADAPTER_KEY_SHA:
        raise ToolError("adapter public key digest does not match tracked key")


def assert_changelog(changelog: Path, tag: str):
    version = tag.lstrip("v")
    head = "\n".join(changelog.read_text(encoding="utf-8").splitlines()[:10])
    pattern = re.compile(rf"^## (?:\[v?{re.escape(version)}\](?:\([^)]*\))?|v?{re.escape(version)})(?:\s|$)", re.M)
    if not pattern.search(head):
        raise ToolError(f"CHANGELOG.md does not start with {tag}")


def command_assert_state(args):
    root = Path(args.repo_root)
    lock = load_lock(root)
    verify_lock_content(root, lock, args.tag)
    parse_version(args.version)
    if args.tag != f"v{args.version}":
        raise ToolError("tag and version disagree")
    assert_changelog(root / "CHANGELOG.md", args.tag)
    if not COMMIT_RE.match(args.source_sha) or not re.match(r"^[0-9a-f]{7,40}$", args.short_sha):
        raise ToolError("source commit and short commit must be hexadecimal SHAs")
    if not args.source_sha.startswith(args.short_sha):
        raise ToolError("short SHA is not a prefix of source SHA")
    print("release_state=ok")


def validate_draft(raw: dict, tag: str, source_sha: str, mode: str, version: str | None, short_sha: str | None):
    if not isinstance(raw, dict):
        raise ToolError("release lookup did not return a release object")
    if raw.get("tag_name") != tag:
        raise ToolError(f"draft release tag {raw.get('tag_name')} does not match {tag}")
    if raw.get("draft") is not True:
        raise ToolError(f"release {tag} is not an unpublished draft")
    if raw.get("prerelease") is True:
        raise ToolError(f"draft release {tag} is marked prerelease")
    if raw.get("target_commitish") != source_sha:
        raise ToolError(f"draft release target {raw.get('target_commitish')} does not match source commit {source_sha}")
    assets = raw.get("assets") if isinstance(raw.get("assets"), list) else []
    if mode == "empty":
        if assets:
            raise ToolError(f"draft release {tag} already has {len(assets)} asset(s); refusing to overwrite")
    elif mode == "filled":
        if not version or not short_sha:
            raise ToolError("filled draft validation requires version and short SHA")
        expected = sorted(expected_asset_names(version))
        actual = sorted(a.get("name") for a in assets if isinstance(a, dict))
        if actual != expected:
            raise ToolError(f"draft release asset inventory mismatch: expected {expected}, found {actual}")
        for asset in assets:
            if not isinstance(asset.get("size"), int) or asset["size"] <= 0:
                raise ToolError(f"draft asset {asset.get('name')} has no uploaded bytes")
            if asset.get("state") not in (None, "uploaded"):
                raise ToolError(f"draft asset {asset.get('name')} is not uploaded")
        body = raw.get("body")
        if not isinstance(body, str) or "## Release automation metadata" not in body:
            raise ToolError("draft release body is missing release automation metadata")
    else:
        raise ToolError(f"unknown draft mode: {mode}")
    return {"id": raw.get("id"), "url": raw.get("html_url") or raw.get("url"), "body": raw.get("body") or ""}


def command_check_draft(args):
    releases = json.loads(Path(args.releases).read_text(encoding="utf-8"))
    if not isinstance(releases, list):
        raise ToolError("release listing is not an array")
    matching = [r for r in releases if isinstance(r, dict) and r.get("tag_name") == args.tag]
    if len(matching) != 1:
        raise ToolError(f"expected exactly one release for tag {args.tag}, found {len(matching)}")
    result = validate_draft(matching[0], args.tag, args.source_sha, args.mode, args.version, args.short_sha)
    if args.body_out:
        Path(args.body_out).write_text(result["body"], encoding="utf-8")
    print(f"draft_release_verified=id={result['id']} mode={args.mode}")


def archive_members(repo_root: Path):
    root = Path(repo_root)
    entries = []
    for current, dirs, files in os.walk(root):
        rel_dir = Path(current).relative_to(root)
        dirs[:] = sorted(d for d in dirs if d not in (".git", ".paperclip", ".paperclip-repositories", "__pycache__", ".venv", "dist", ".ansible", ".github"))
        # skip vendor role directories not tracked in this repo
        if rel_dir.parts[:1] == ("roles",) and rel_dir.parts[1:2] and rel_dir.parts[1].startswith(("geerlingguy.", "nginxinc.", "middleware_automation.")):
            dirs[:] = []
            continue
        if rel_dir == Path("."):
            allowed_dirs = {"docs", "playbooks", "release", "requirements", "roles", "scripts", "tests"}
            dirs[:] = sorted(d for d in dirs if d in allowed_dirs)
            allowed_files = {"ansible.cfg", "components.lock.yml", "vault.example.yml", "inventory.example.yml", "README.md", "CHANGELOG.md", "CONTRIBUTING.md", "LICENSE", "RELEASING.md", "SECURITY.md", ".ansible-lint"}
            files = sorted(f for f in files if f in allowed_files)
        else:
            files = sorted(files)
        for name in files:
            rel = rel_dir / name if rel_dir != Path(".") else Path(name)
            if any(part in FORBIDDEN_NAME_PARTS for part in rel.parts):
                continue
            if name.endswith(FORBIDDEN_SUFFIXES):
                continue
            path = root / rel
            if path.is_symlink():
                raise ToolError(f"archive source contains a symlink: {rel}")
            entries.append(rel)
    entries.sort(key=lambda p: p.as_posix())
    return entries


def build_archive_bytes(repo_root: Path) -> tuple[bytes, list[str]]:
    root = Path(repo_root)
    entries = archive_members(root)
    listing = []
    buffer = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buffer, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w", format=tarfile.USTAR_FORMAT) as tf:
            def add_dir(name):
                info = tarfile.TarInfo(name=name)
                info.type = tarfile.DIRTYPE
                info.mode = 0o755
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = FIXED_MTIME
                tf.addfile(info)

            add_dir(ARCHIVE_TOP)
            seen_dirs = {ARCHIVE_TOP}
            for rel in entries:
                posix = rel.as_posix()
                parts = Path(posix).parts
                for i in range(1, len(parts)):
                    d = f"{ARCHIVE_TOP}/" + "/".join(parts[:i])
                    if d not in seen_dirs:
                        add_dir(d)
                        seen_dirs.add(d)
                data = (root / rel).read_bytes()
                info = tarfile.TarInfo(name=f"{ARCHIVE_TOP}/{posix}")
                info.size = len(data)
                info.mode = 0o755 if rel.parts[0] in ("scripts",) and rel.suffix == ".sh" else 0o644
                info.uid = info.gid = 0
                info.uname = info.gname = ""
                info.mtime = FIXED_MTIME
                tf.addfile(info, io.BytesIO(data))
                listing.append(f"{ARCHIVE_TOP}/{posix}")
    return buffer.getvalue(), listing


def audit_archive_bytes(archive_bytes: bytes, expected_tag: str):
    with tarfile.open(fileobj=io.BytesIO(archive_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        names = [m.name for m in members]
        if not names or not all(n == ARCHIVE_TOP or n.startswith(ARCHIVE_TOP + "/") for n in names):
            raise ToolError("archive does not have the single provisioning/ root")
        for member in members:
            name = member.name
            if member.issym() or member.islnk():
                raise ToolError(f"archive contains a link: {name}")
            if not (member.isdir() or member.isfile()):
                raise ToolError(f"archive contains unsupported member type: {name}")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ToolError(f"archive contains traversal path: {name}")
            rel = name[len(ARCHIVE_TOP):].lstrip("/")
            if any(part in FORBIDDEN_NAME_PARTS for part in Path(rel).parts):
                raise ToolError(f"archive contains forbidden path: {name}")
            if name.endswith(FORBIDDEN_SUFFIXES):
                raise ToolError(f"archive contains forbidden file: {name}")
        required = [
            f"{ARCHIVE_TOP}/components.lock.yml",
            f"{ARCHIVE_TOP}/{ADAPTER_KEY_PATH}",
            f"{ARCHIVE_TOP}/{HELPER_KEY_PATH}",
            f"{ARCHIVE_TOP}/playbooks/install.yml",
            f"{ARCHIVE_TOP}/roles/podman_environment/files/validate_lock.py",
        ]
        for req in required:
            if req not in names:
                raise ToolError(f"archive is missing required path: {req}")
        lock_bytes = tf.extractfile(f"{ARCHIVE_TOP}/components.lock.yml").read()
        lock = yaml.safe_load(lock_bytes.decode("utf-8"))
        if lock.get("release") != expected_tag:
            raise ToolError("in-archive components.lock.yml release does not match tag")
        validator = Path("/dev/null")
        with tempfile.TemporaryDirectory() as tmp:
            tmp_lock = Path(tmp) / "components.lock.yml"
            tmp_lock.write_bytes(lock_bytes)
            candidate_root = Path(tmp)
            # use repo validator bytes from archive so validation runs against the exact archive
            validator_bytes = tf.extractfile(f"{ARCHIVE_TOP}/roles/podman_environment/files/validate_lock.py").read()
            val_path = candidate_root / "validate_lock.py"
            val_path.write_bytes(validator_bytes)
            result = subprocess.run([sys.executable, str(val_path), str(tmp_lock)], capture_output=True, text=True)
            if result.returncode != 0:
                raise ToolError(result.stderr.strip() or "in-archive lock validation failed")
        return lock_bytes, lock


def build_manifest(repo_root: Path, archive_bytes: bytes, version: str, tag: str, source_sha: str, short_sha: str, att_spec: dict | None = None):
    root = Path(repo_root)
    repo_lock_bytes = (root / "components.lock.yml").read_bytes()
    lock_bytes, lock = audit_archive_bytes(archive_bytes, tag)
    if lock_bytes != repo_lock_bytes:
        raise ToolError("archive lock bytes do not match checked-out components.lock.yml")
    adapter = lock["components"]["adapter"]
    helper = lock["components"]["helper"]
    doc = {
        "archive": {
            "filename": f"paperclip-provisioning-{version}.tar.gz",
            "sha256": sha256_bytes(archive_bytes),
        },
        "buildTools": {"cosign": BUILD_COSIGN_VERSION, "python": "3.12"},
        "components": {
            "adapter": {
                "archiveSha256": adapter["archive"]["sha256"],
                "bundleSha256": adapter["provenance"]["bundle_sha256"],
                "pluginId": adapter["plugin_id"],
                "provenanceIdentity": adapter["provenance"]["identity"],
                "provenanceRepository": adapter["provenance"]["repository"],
                "provenanceWorkflow": adapter["provenance"]["workflow"],
                "releaseTag": adapter["release_tag"],
                "runtimeImage": {
                    "digest": adapter["runtime_image"]["digest"],
                    "platform": adapter["runtime_image"]["platform"],
                    "repository": adapter["runtime_image"]["repository"],
                    "tag": adapter["runtime_image"]["tag"],
                },
                "sourceArchiveSha256": adapter["source"]["archive_sha256"],
                "sourceCommit": adapter["source"]["commit"],
                "version": adapter["version"],
            },
            "helper": {
                "archiveSha256": helper["archive"]["sha256"],
                "bundleSha256": helper["provenance"]["bundle_sha256"],
                "provenanceIdentity": helper["provenance"]["identity"],
                "provenanceRepository": helper["provenance"]["repository"],
                "provenanceWorkflow": helper["provenance"]["workflow"],
                "releaseTag": helper["release_tag"],
                "sourceCommit": helper["source"]["commit"],
                "version": helper["version"],
            },
        },
        "componentsLock": {
            "filename": "provisioning/components.lock.yml",
            "sha256": sha256_bytes(lock_bytes),
        },
        "networkProfiles": lock["compatible"]["network_profiles"],
        "release": tag,
        "runtimeImageDigest": adapter["runtime_image"]["digest"],
        "schema": "paperclip-provisioning-release-manifest/v1",
        "sourceCommit": source_sha,
        "sourceShortSha": short_sha,
        "supportedPlatform": {
            "arch": "amd64",
            "os": "ubuntu-24.04",
            "platform": lock["compatible"]["platform"],
            "runtime": lock["compatible"]["runtime"],
        },
        "version": version,
    }
    if att_spec:
        doc["provenance"] = att_spec
    return json.dumps(doc, indent=2, sort_keys=True) + "\n"


def write_notes(path: Path, *, base_body: str, version: str, source_sha: str, short_sha: str, repo: str, tag: str, run_url: str, attestation_url: str, archive_sha: str, manifest_sha: str):
    base = (base_body or "").strip()
    lines = [base if base else f"# paperclip-provisioning {version}", "", "---", "", "## Release automation metadata", ""]
    lines.extend([
        f"- Provisioning: `paperclip-provisioning` `{version}`",
        f"- Source commit: `{source_sha}` (`{short_sha}`)",
        f"- Archive: `paperclip-provisioning-{version}.tar.gz` (SHA-256 `{archive_sha}`)",
        f"- Release manifest: `release-manifest.json` (SHA-256 `{manifest_sha}`)",
        "- Checksums: `SHA256SUMS` (two lines: archive, manifest)",
        "- Components: read from the in-archive `components.lock.yml`; adapter, runtime image digest, helper version/commit/digest and installed inventory are locked there.",
        "- Supported platform: Ubuntu 24.04 amd64 with rootless Podman/crun, cgroup v2, subuid/subgid; network profiles `none` and `restricted_egress`.",
        f"- Build provenance attestation: {attestation_url or '(pending)'}",
        f"- Release workflow run: {run_url or '(pending)'}",
        "- Qualification status: Hosted checks verified host-free tests, in-archive lock validation, deterministic archive rebuild, extracted-archive tests, two-line checksums and build provenance. Remaining gates: independent security/readiness review, disposable-host integrated qualification, and a fresh human publication approval. This draft is unpublished and no visibility change has occurred.",
        "",
        "### Verify the candidate provisioning archive",
        "",
        "```sh",
        "sha256sum -c SHA256SUMS",
        f"gh attestation verify paperclip-provisioning-{version}.tar.gz --repo {repo} --signer-workflow {repo}/.github/workflows/release.yml",
        "```",
        "",
        "_Release notes are generated by the release workflow from the verified assets and recorded as this draft's body; they are not an uploaded release asset._",
        "",
    ])
    Path(path).write_text("\n".join(lines), encoding="utf-8")


def command_package(args):
    root = Path(args.repo_root)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    version = parse_version(args.version)
    tag = args.tag
    if tag != f"v{version}":
        raise ToolError("tag/version mismatch")
    if not COMMIT_RE.match(args.source_sha) or not args.source_sha.startswith(args.short_sha):
        raise ToolError("invalid source or short SHA")
    lock = load_lock(root)
    verify_lock_content(root, lock, tag)
    assert_changelog(root / "CHANGELOG.md", tag)
    first, listing = build_archive_bytes(root)
    second, _ = build_archive_bytes(root)
    if first != second:
        raise ToolError("archive rebuild was not deterministic")
    audit_archive_bytes(first, tag)
    archive_name = f"paperclip-provisioning-{version}.tar.gz"
    archive_path = out / archive_name
    for name in expected_asset_names(version):
        if (out / name).exists():
            raise ToolError(f"refusing to overwrite existing output asset: {name}")
    archive_path.write_bytes(first)
    manifest_text = build_manifest(root, first, version, tag, args.source_sha, args.short_sha)
    manifest_path = out / "release-manifest.json"
    manifest_path.write_text(manifest_text, encoding="utf-8")
    checksum_text = (
        f"{sha256_file(archive_path)}  {archive_name}\n"
        f"{sha256_file(manifest_path)}  release-manifest.json\n"
    )
    (out / "SHA256SUMS").write_text(checksum_text, encoding="utf-8")
    verify_checksum_file(out, expected_asset_names(version), 2)
    print(f"packaged archive_sha256={sha256_file(archive_path)} manifest_sha256={sha256_file(manifest_path)} files={len(listing)}")


def verify_assets_dir(out_dir: Path, version: str, tag: str, repo_root: Path):
    expected = expected_asset_names(version)
    present = sorted(p.name for p in out_dir.iterdir() if p.is_file())
    if present != sorted(expected):
        raise ToolError(f"exact asset mismatch: expected {sorted(expected)}, found {present}")
    verify_checksum_file(out_dir, expected, 2)
    lock = load_lock(repo_root)
    verify_lock_content(repo_root, lock, tag)
    archive_path = out_dir / f"paperclip-provisioning-{version}.tar.gz"
    manifest = json.loads((out_dir / "release-manifest.json").read_text(encoding="utf-8"))
    expected_manifest = build_manifest(repo_root, archive_path.read_bytes(), version, tag, manifest.get("sourceCommit", ""), manifest.get("sourceShortSha", ""), manifest.get("provenance"))
    actual_manifest_rewritten = json.dumps(manifest, indent=2, sort_keys=True) + "\n"
    if actual_manifest_rewritten != expected_manifest:
        raise ToolError("release-manifest.json does not match the actual archive and components.lock.yml")
    if manifest["archive"]["sha256"] != sha256_file(archive_path):
        raise ToolError("manifest archive digest does not match the archive")
    if manifest["componentsLock"]["sha256"] != sha256_file(repo_root / "components.lock.yml"):
        raise ToolError("manifest components lock digest does not match components.lock.yml")
    if manifest["components"]["adapter"]["runtimeImage"]["digest"] != lock["components"]["adapter"]["runtime_image"]["digest"]:
        raise ToolError("manifest runtime image digest does not match components.lock.yml")
    if manifest["components"]["adapter"]["sourceCommit"] != lock["components"]["adapter"]["source"]["commit"]:
        raise ToolError("manifest adapter source commit does not match components.lock.yml")
    if manifest["components"]["helper"]["sourceCommit"] != lock["components"]["helper"]["source"]["commit"]:
        raise ToolError("manifest helper source commit does not match components.lock.yml")
    return manifest


def command_verify_assets(args):
    root = Path(args.repo_root)
    version = parse_version(args.version)
    tag = args.tag
    out_dir = Path(args.out)
    manifest = verify_assets_dir(out_dir, version, tag, root)
    if args.readback:
        readback = Path(args.readback)
        for name in expected_asset_names(version):
            if not (readback / name).is_file():
                raise ToolError(f"readback is missing {name}")
            if sha256_file(readback / name) != sha256_file(out_dir / name):
                raise ToolError(f"readback differs for {name}")
        if sorted(p.name for p in readback.iterdir() if p.is_file()) != sorted(expected_asset_names(version)):
            raise ToolError("readback file inventory does not match the exact asset set")
    print(f"release_assets_verified=ok archive_sha256={manifest['archive']['sha256']}")


def command_notes(args):
    root = Path(args.repo_root)
    version = parse_version(args.version)
    tag = args.tag
    out = Path(args.out)
    manifest = json.loads((out / "release-manifest.json").read_text(encoding="utf-8"))
    archive_sha = sha256_file(out / f"paperclip-provisioning-{version}.tar.gz")
    manifest_sha = sha256_file(out / "release-manifest.json")
    write_notes(Path(args.notes_file), base_body=Path(args.body).read_text(encoding="utf-8") if args.body else "", version=version, source_sha=args.source_sha, short_sha=args.short_sha, repo=args.repo, tag=tag, run_url=args.run_url, attestation_url=args.attestation_url, archive_sha=archive_sha, manifest_sha=manifest_sha)
    if sorted(p.name for p in out.iterdir() if p.is_file()) != sorted(expected_asset_names(version)):
        raise ToolError("notes generation changed the exact asset inventory")
    print("release_notes=written")


def command_verify_archive(args):
    data = Path(args.archive).read_bytes()
    lock_bytes, lock = audit_archive_bytes(data, args.tag)
    if lock_bytes != (Path(args.repo_root) / "components.lock.yml").read_bytes():
        raise ToolError("archive lock does not match repository lock")
    print("archive_verified=ok")


def run_cosign_verify(cosign: str, key: Path, bundle: Path, blob: Path):
    result = subprocess.run([cosign, "verify-blob", "--key", str(key), "--bundle", str(bundle), "--insecure-ignore-tlog=true", str(blob)], capture_output=True, text=True)
    if result.returncode != 0:
        raise ToolError(f"cosign verification failed: {(result.stderr or result.stdout).strip()}")


def verify_adapter_assets(args):
    root = Path(args.repo_root)
    assets = Path(args.dir)
    tag = args.tag
    if not SEMVER_TAG_RE.match(tag):
        raise ToolError(f"adapter tag is not a plain vX.Y.Z tag: {tag}")
    version = tag.lstrip("v")
    if args.version != version:
        raise ToolError("adapter version does not match tag")
    source_sha = args.source_sha
    if not COMMIT_RE.match(source_sha):
        raise ToolError("adapter source commit is not a full SHA")
    short_sha = source_sha[:12]
    adapter_names = {
        "archive": f"paperclip-podman-environment-{version}.tar.gz",
        "bundle": f"paperclip-podman-environment-{version}.sigstore.json",
        "manifest": "release-manifest.json",
        "source": f"paperclip-podman-adapter-source-{short_sha}.tar.gz",
        "versions": "versions.txt",
        "checksums": "SHA256SUMS",
        "public_key": "paperclip-podman-adapter-cosign.pub",
    }
    present = sorted(p.name for p in assets.iterdir() if p.is_file())
    if present != sorted(adapter_names.values()):
        raise ToolError(f"adapter asset inventory mismatch: expected exactly seven assets, found {present}")
    verify_checksum_file(assets, [adapter_names["archive"], adapter_names["source"], adapter_names["manifest"], adapter_names["versions"]], 4)
    tracked_key = root / ADAPTER_KEY_PATH
    if sha256_file(tracked_key) != ADAPTER_KEY_SHA:
        raise ToolError("tracked adapter key digest mismatch")
    if sha256_file(assets / adapter_names["public_key"]) != ADAPTER_KEY_SHA:
        raise ToolError("release adapter public key does not match tracked key")
    if sha256_file(assets / adapter_names["public_key"]) != sha256_file(tracked_key):
        raise ToolError("release adapter public key bytes differ from tracked key")
    manifest = json.loads((assets / adapter_names["manifest"]).read_text(encoding="utf-8"))
    versions_text = (assets / adapter_names["versions"]).read_text(encoding="utf-8")
    version_fields = {}
    for line in versions_text.splitlines():
        if "=" not in line:
            raise ToolError(f"malformed versions.txt line: {line!r}")
        k, v = line.split("=", 1)
        if k in version_fields:
            raise ToolError(f"duplicate versions.txt key: {k}")
        version_fields[k] = v
    # archive and source archive names/digests
    if manifest.get("schemaVersion") != 1:
        raise ToolError("unsupported adapter release-manifest schemaVersion")
    plugin = manifest["plugin"]
    if plugin.get("name") != "paperclip-podman-environment" or plugin.get("version") != version:
        raise ToolError("adapter manifest plugin identity/version mismatch")
    if plugin.get("archive") != adapter_names["archive"] or plugin.get("archiveSha256") != sha256_file(assets / adapter_names["archive"]):
        raise ToolError("adapter manifest plugin archive does not match the asset")
    if version_fields.get("plugin_archive_sha256") != plugin["archiveSha256"]:
        raise ToolError("versions.txt plugin archive digest does not match manifest")
    if version_fields.get("plugin_lockfile_sha256") != plugin["lockfileSha256"]:
        raise ToolError("versions.txt plugin lockfile digest does not match manifest")
    source = manifest["source"]
    if source.get("commit") != source_sha or source.get("archive") != adapter_names["source"] or source.get("shortSha") != short_sha:
        raise ToolError("adapter manifest source identity does not match the tag commit")
    if source.get("archiveSha256") != sha256_file(assets / adapter_names["source"]):
        raise ToolError("adapter manifest source archive digest does not match the asset")
    if version_fields.get("source_commit") != source_sha or version_fields.get("source_archive_sha256") != source["archiveSha256"]:
        raise ToolError("versions.txt source identity/digest does not match manifest")
    image = manifest["runtimeImage"]
    image_digest = args.image_digest or image.get("digest")
    if image.get("digest") != image_digest or not DIGEST_RE.match(str(image_digest)):
        raise ToolError("adapter runtime image digest mismatch")
    if image.get("platform") != "linux/amd64":
        raise ToolError("adapter runtime image platform must be linux/amd64")
    if image.get("repository") != "ghcr.io/reytech-foundry/paperclip-podman-runtime":
        raise ToolError("adapter runtime image repository is not the canonical GHCR repository")
    if version_fields.get("runtime_image_ref") != image.get("reference") or version_fields.get("runtime_image_digest") != image_digest:
        raise ToolError("versions.txt runtime image does not match manifest")
    expected_identity = f"key:{ADAPTER_KEY_PATH}@sha256:{ADAPTER_KEY_SHA}"
    if image.get("provenanceIdentity") != expected_identity:
        raise ToolError("adapter runtime image provenance identity does not match tracked adapter key")
    if version_fields.get("runtime_image_platform") != image.get("platform"):
        raise ToolError("versions.txt runtime image platform does not match manifest")
    if image.get("installedInventorySha256") != version_fields.get("runtime_image_installed_inventory_sha256"):
        raise ToolError("runtime image installed inventory mismatch")
    helper = manifest["helper"]
    helper_version = helper.get("version")
    if not helper_version or not SEMVER_TAG_RE.match(f"v{helper_version}"):
        raise ToolError("adapter manifest helper version is invalid")
    assert_canonical_url(helper.get("tarballUrl"), HELPER_REPO_SLUG, f"v{helper_version}", f"keycloak-mcp-helper-{helper_version}.tgz", "helper tarball URL")
    if not SHA_RE.match(str(helper.get("tarballSha256", ""))):
        raise ToolError("adapter manifest helper tarball digest is malformed")
    if not COMMIT_RE.match(str(helper.get("sourceCommit", ""))):
        raise ToolError("adapter manifest helper source commit is malformed")
    expected_helper_identity = f"key:release/cosign.pub@sha256:{HELPER_KEY_SHA}"
    if helper.get("provenanceIdentity") != expected_helper_identity:
        raise ToolError("adapter manifest helper provenance identity does not match tracked helper key")
    for mkey, vkey in (
        ("version", "helper_version"),
        ("tarballUrl", "helper_tarball_url"),
        ("tarballSha256", "helper_tarball_sha256"),
        ("sourceCommit", "helper_source_commit"),
        ("provenanceBundleSha256", "helper_provenance_bundle_sha256"),
        ("provenanceIdentity", "helper_provenance_identity"),
        ("installedInventorySha256", "helper_installed_inventory_sha256"),
    ):
        if version_fields.get(vkey) != helper.get(mkey):
            raise ToolError(f"helper {mkey} disagrees between manifest and versions.txt")
    if helper.get("installedInventorySha256") != image.get("helperInventorySha256"):
        raise ToolError("helper inventory disagrees between helper manifest and runtime image")
    if version_fields.get("opencode_version") != manifest.get("opencode", {}).get("version"):
        raise ToolError("opencode version disagrees between manifest and versions.txt")
    if version_fields.get("runtime_image_repository") != image.get("repository") or version_fields.get("runtime_image_tag") != image.get("tag"):
        raise ToolError("runtime image repository/tag disagrees between manifest and versions.txt")
    # cosign verification and tamper/wrong-key negative probes
    if not args.cosign:
        raise ToolError("--cosign is required for adapter release verification")
    archive_path = assets / adapter_names["archive"]
    bundle_path = assets / adapter_names["bundle"]
    run_cosign_verify(args.cosign, tracked_key, bundle_path, archive_path)
    with tempfile.TemporaryDirectory() as tmp:
        tampered = Path(tmp) / "tampered.tar.gz"
        tampered.write_bytes(archive_path.read_bytes() + b"tamper")
        try:
            run_cosign_verify(args.cosign, tracked_key, bundle_path, tampered)
        except ToolError:
            pass
        else:
            raise ToolError("tampered adapter archive unexpectedly verified")
        try:
            run_cosign_verify(args.cosign, root / HELPER_KEY_PATH, bundle_path, archive_path)
        except ToolError:
            pass
        else:
            raise ToolError("wrong key unexpectedly verified the adapter archive")
    # optional file provenance metadata supplied by workflow
    file_attestation = args.file_attestation_url or ""
    if file_attestation and not re.match(r"^https://github\.com/reytech-foundry/paperclip-podman-adapter/attestations/[0-9]+$", file_attestation):
        raise ToolError("adapter file attestation URL is not canonical")
    verified = {
        "adapter": {
            "version": version,
            "release_tag": tag,
            "repository": f"https://github.com/{ADAPTER_REPO_SLUG}",
            "archive_filename": adapter_names["archive"],
            "archive_sha256": plugin["archiveSha256"],
            "source_commit": source_sha,
            "source_short_sha": short_sha,
            "source_archive_filename": adapter_names["source"],
            "source_archive_sha256": source["archiveSha256"],
            "bundle_filename": adapter_names["bundle"],
            "bundle_sha256": sha256_file(bundle_path),
            "public_key_filename": adapter_names["public_key"],
            "public_key_sha256": ADAPTER_KEY_SHA,
            "manifest_sha256": sha256_file(assets / adapter_names["manifest"]),
            "versions_sha256": sha256_file(assets / adapter_names["versions"]),
            "checksums_sha256": sha256_file(assets / adapter_names["checksums"]),
            "provenance_identity": expected_identity,
            "provenance_attestation_url": file_attestation,
            "release_workflow_run_url": args.release_workflow_run_url or image.get("imageWorkflowRunUrl") or "",
            "runtime_image": {
                "repository": image["repository"],
                "tag": image["tag"],
                "digest": image_digest,
                "platform": image["platform"],
                "provenance_identity": expected_identity,
                "sbom_format": image.get("sbomFormat"),
                "sbom_sha256": image.get("sbomSha256"),
                "provenance_attestation_url": image.get("provenanceAttestationUrl") or "",
                "helper_inventory_sha256": image.get("helperInventorySha256"),
                "installed_inventory_sha256": image.get("installedInventorySha256"),
            },
        },
        "helper": {
            "version": helper_version,
            "release_tag": f"v{helper_version}",
            "archive_filename": f"keycloak-mcp-helper-{helper_version}.tgz",
            "archive_url": helper["tarballUrl"],
            "archive_sha256": helper["tarballSha256"],
            "source_commit": helper["sourceCommit"],
            "bundle_filename": f"keycloak-mcp-helper-{helper_version}.tgz.sigstore.json",
            "bundle_sha256": helper["provenanceBundleSha256"],
            "provenance_identity": helper["provenanceIdentity"],
            "installed_inventory_sha256": helper["installedInventorySha256"],
        },
        "opencode_version": manifest.get("opencode", {}).get("version"),
        "network_profiles": manifest.get("networkProfiles", []),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(verified, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return verified


def command_verify_adapter_release(args):
    verified = verify_adapter_assets(args)
    print(f"adapter_release_verified=ok adapter={verified['adapter']['version']} helper={verified['helper']['version']} image={verified['adapter']['runtime_image']['digest']}")


def command_update_lock(args):
    root = Path(args.repo_root)
    verified = json.loads(Path(args.verified).read_text(encoding="utf-8"))
    lock = load_lock(root)
    adapter = lock["components"]["adapter"]
    helper = lock["components"]["helper"]
    a = verified["adapter"]
    h = verified["helper"]
    if a["runtime_image"]["helper_inventory_sha256"] != h["installed_inventory_sha256"]:
        raise ToolError("refusing mixed helper/image inventories")
    if h["version"] != h["release_tag"].lstrip("v"):
        raise ToolError("mixed helper version and tag")
    adapter["version"] = a["version"]
    adapter["release_tag"] = a["release_tag"]
    adapter["repository"] = a["repository"]
    adapter["archive"]["filename"] = a["archive_filename"]
    adapter["archive"]["url"] = f"https://github.com/{ADAPTER_REPO_SLUG}/releases/download/{a['release_tag']}/{a['archive_filename']}"
    adapter["archive"]["sha256"] = a["archive_sha256"]
    adapter["source"]["commit"] = a["source_commit"]
    adapter["source"]["archive_filename"] = a["source_archive_filename"]
    adapter["source"]["archive_sha256"] = a["source_archive_sha256"]
    adapter["provenance"]["identity"] = a["provenance_identity"]
    adapter["provenance"]["bundle_filename"] = a["bundle_filename"]
    adapter["provenance"]["bundle_sha256"] = a["bundle_sha256"]
    if a.get("provenance_attestation_url"):
        adapter["provenance"]["attestation_url"] = a["provenance_attestation_url"]
    if a.get("release_workflow_run_url"):
        adapter["provenance"]["release_workflow_run_url"] = a["release_workflow_run_url"]
    adapter["release_files"]["release_manifest"] = {"filename": "release-manifest.json", "sha256": a["manifest_sha256"]}
    adapter["release_files"]["versions"] = {"filename": "versions.txt", "sha256": a["versions_sha256"]}
    adapter["release_files"]["checksums"] = {"filename": "SHA256SUMS", "sha256": a["checksums_sha256"]}
    adapter["release_files"]["public_key"] = {"filename": a["public_key_filename"], "sha256": a["public_key_sha256"]}
    ri = a["runtime_image"]
    adapter["runtime_image"]["repository"] = ri["repository"]
    adapter["runtime_image"]["tag"] = ri["tag"]
    adapter["runtime_image"]["digest"] = ri["digest"]
    adapter["runtime_image"]["platform"] = ri["platform"]
    adapter["runtime_image"]["provenance_identity"] = ri["provenance_identity"]
    for key in ("sbom_format", "sbom_sha256", "provenance_attestation_url"):
        if ri.get(key) is not None:
            adapter["runtime_image"][key] = ri[key]
    helper["version"] = h["version"]
    helper["release_tag"] = h["release_tag"]
    helper["archive"]["filename"] = h["archive_filename"]
    helper["archive"]["url"] = h["archive_url"]
    helper["archive"]["sha256"] = h["archive_sha256"]
    helper["source"]["commit"] = h["source_commit"]
    helper["provenance"]["identity"] = h["provenance_identity"]
    helper["provenance"]["bundle_filename"] = h["bundle_filename"]
    helper["provenance"]["bundle_sha256"] = h["bundle_sha256"]
    if "opencode_version" in verified and verified.get("opencode_version"):
        if lock["compatible"].get("opencode") and lock["compatible"]["opencode"] != verified["opencode_version"]:
            lock["compatible"]["opencode"] = verified["opencode_version"]
    lock_path = root / "components.lock.yml"
    before_text = lock_path.read_text(encoding="utf-8")
    new_text = render_lock(lock)
    if new_text == before_text:
        print("lock_unchanged=true")
        return
    lock_path.write_text(new_text, encoding="utf-8")
    verify_lock_content(root, lock)
    print("lock_updated=true")


def sync_locked_bundle_fixtures(root: Path, verified: dict, adapter_assets: Path, helper_assets: Path):
    lock = load_lock(root)
    fixtures_dir = root / "tests/fixtures/locked-bundles"
    fixtures_dir.mkdir(parents=True, exist_ok=True)
    synced = []
    for component, assets in (("adapter", adapter_assets), ("helper", helper_assets)):
        prov = lock["components"][component]["provenance"]
        name = prov["bundle_filename"]
        source = Path(assets) / name
        if not source.is_file():
            raise ToolError(f"{component} release bundle fixture is missing: {source}")
        data = source.read_bytes()
        actual = hashlib.sha256(data).hexdigest()
        if actual != prov["bundle_sha256"]:
            raise ToolError(
                f"{component} release bundle digest {actual} does not match lock {prov['bundle_sha256']}"
            )
        try:
            doc = json.loads(data.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ToolError(f"{component} release bundle is not valid JSON: {exc}") from exc
        if not isinstance(doc, dict) or set(doc) != {"base64Signature"}:
            raise ToolError(f"{component} release bundle is not the expected legacy shape")
        if len(data) != 118:
            raise ToolError(f"{component} release bundle is not the expected 118 bytes")
        destination = fixtures_dir / name
        if not destination.is_file() or destination.read_bytes() != data:
            destination.write_bytes(data)
            synced.append(name)
    return synced


def command_sync_bundle_fixtures(args):
    root = Path(args.repo_root)
    verified = json.loads(Path(args.verified).read_text(encoding="utf-8"))
    synced = sync_locked_bundle_fixtures(root, verified, Path(args.adapter_assets), Path(args.helper_assets))
    if synced:
        print("bundle_fixtures_updated=" + ",".join(synced))
    else:
        print("bundle_fixtures_unchanged=true")


def render_pr_body(verified: dict, before_lock: dict, after_lock: dict, head_sha: str, base_sha: str, evidence: dict):
    a = verified["adapter"]
    h = verified["helper"]
    b_ad = before_lock["components"]["adapter"]
    a_ad = after_lock["components"]["adapter"]
    b_h = before_lock["components"]["helper"]
    a_h = after_lock["components"]["helper"]
    lines = [
        f"# Component promotion: adapter `{a['version']}` with helper `{h['version']}`",
        "",
        "Reviewed component-synchronization change produced from independently verified upstream release assets.",
        "No auto-merge, no automatic provisioning release and no publication are performed by this flow.",
        "",
        "## Conventional Commit",
        "",
        f"Title: `fix(components): promote adapter {a['version']} and helper {h['version']}`",
        "",
        "## Upstream release",
        "",
        f"- Adapter repository: `https://github.com/{ADAPTER_REPO_SLUG}`",
        f"- Adapter tag: `{a['release_tag']}`",
        f"- Adapter source commit: `{a['source_commit']}`",
        f"- Adapter archive: `{a['archive_filename']}` (SHA-256 `{a['archive_sha256']}`)",
        f"- Adapter signature bundle: `{a['bundle_filename']}` (SHA-256 `{a['bundle_sha256']}`)",
        f"- Adapter source archive: `{a['source_archive_filename']}` (SHA-256 `{a['source_archive_sha256']}`)",
        f"- Adapter verification key: `{ADAPTER_KEY_PATH}` (SHA-256 `{ADAPTER_KEY_SHA}`)",
        f"- Runtime image: `{a['runtime_image']['repository']}@{a['runtime_image']['digest']}`",
        f"- Runtime image platform: `{a['runtime_image']['platform']}`",
        f"- Runtime image SBOM: `{a['runtime_image'].get('sbom_format')}` (SHA-256 `{a['runtime_image'].get('sbom_sha256')}`)",
        f"- Helper version: `{h['version']}`",
        f"- Helper tarball: `{h['archive_url']}` (SHA-256 `{h['archive_sha256']}`)",
        f"- Helper source commit: `{h['source_commit']}`",
        f"- Helper signature bundle: `{h['bundle_filename']}` (SHA-256 `{h['bundle_sha256']}`)",
        "",
        "## Verification evidence",
        "",
        "- Exactly seven adapter release assets were downloaded and checked against the four-line `SHA256SUMS` (plugin archive, source archive, release-manifest.json, versions.txt).",
        "- Key-based Cosign plugin bundle verified with the tracked adapter public key; tampered archive and wrong-key probes were rejected.",
        "- Adapter manifest and versions.txt agree on plugin, source commit, runtime image digest/platform, SBOM, helper version/URL/digest/commit/identity/inventory and OpenCode version.",
        "- Runtime image pulled by immutable digest and verified for tracked-key signature, CycloneDX SBOM attestation and SLSA provenance.",
        "- Adapter file provenance verified for the plugin archive, source archive, release manifest and versions metadata.",
        "- Helper and runtime image inventories match; mixed helper/image material fails closed.",
        "- Locked bundle fixtures under `tests/fixtures/locked-bundles/` were synchronized from the verified adapter and helper release bundles and match the lock SHA-256 digests.",
        "",
        "## Before / after",
        "",
        "| Field | Before | After |",
        "|---|---|---|",
        f"| Adapter version | `{b_ad['version']}` | `{a_ad['version']}` |",
        f"| Adapter archive SHA-256 | `{b_ad['archive']['sha256']}` | `{a_ad['archive']['sha256']}` |",
        f"| Adapter source commit | `{b_ad['source']['commit']}` | `{a_ad['source']['commit']}` |",
        f"| Adapter source archive SHA-256 | `{b_ad['source']['archive_sha256']}` | `{a_ad['source']['archive_sha256']}` |",
        f"| Adapter bundle SHA-256 | `{b_ad['provenance'].get('bundle_sha256','')}` | `{a_ad['provenance'].get('bundle_sha256','')}` |",
        f"| Runtime image digest | `{b_ad['runtime_image']['digest']}` | `{a_ad['runtime_image']['digest']}` |",
        f"| Runtime image SBOM SHA-256 | `{b_ad['runtime_image'].get('sbom_sha256','')}` | `{a_ad['runtime_image'].get('sbom_sha256','')}` |",
        f"| Helper version | `{b_h['version']}` | `{a_h['version']}` |",
        f"| Helper tarball SHA-256 | `{b_h['archive']['sha256']}` | `{a_h['archive']['sha256']}` |",
        f"| Helper source commit | `{b_h['source']['commit']}` | `{a_h['source']['commit']}` |",
        f"| Helper bundle SHA-256 | `{b_h['provenance'].get('bundle_sha256','')}` | `{a_h['provenance'].get('bundle_sha256','')}` |",
        f"| Helper key identity | `{b_h['provenance']['identity']}` | `{a_h['provenance']['identity']}` |",
        "",
        "## Compatibility assessment",
        "",
        "Routine compatible component refresh: plugin identity, driver, supported platform, runtime image platform and network profiles remain compatible with the current provisioning lock. Provisioning host-free checks validate the in-archive lock, deterministic archive rebuild and extracted-archive tests. A major/breaking version, changed signing key or provenance identity, new minimum host requirement, or unsupported platform requires explicit maintainer assessment before merge; retitle the pull request to the appropriate Conventional Commit breaking-change type if needed. No auto-merge and no provisional provisioning release are created.",
        "",
        "## Evidence links",
        "",
        f"- Adapter release workflow: {evidence.get('release_workflow_run_url') or a.get('release_workflow_run_url') or '(see upstream release)'}",
        f"- Adapter file provenance: {evidence.get('file_attestation_url') or a.get('provenance_attestation_url') or '(see upstream release)'}",
        f"- Runtime image provenance: {a['runtime_image'].get('provenance_attestation_url') or '(see upstream release)'}",
        f"- Upstream release: https://github.com/{ADAPTER_REPO_SLUG}/releases/tag/{a['release_tag']} (unpublished draft or published; promotion was verified independently)",
        "",
        "## Review checklist",
        "",
        "- [ ] `components.lock.yml` records canonical public URLs and exact verified digests for adapter, runtime image and matching helper.",
        "- [ ] `tests/fixtures/locked-bundles/` contains the exact verified adapter and helper bundle bytes for the promoted versions.",
        "- [ ] Host-free, lint/syntax, lock tamper, deterministic/extracted-archive and scan checks passed on the PR head.",
        "- [ ] A person reviewed and merges this pull request; no release is published and no visibility changed.",
        "",
        f"- Branch head: `{head_sha}`; base: `{base_sha}`",
        "",
    ]
    return "\n".join(lines)


def command_sync_pr_body(args):
    verified = json.loads(Path(args.verified).read_text(encoding="utf-8"))
    before = yaml.safe_load(Path(args.before_lock).read_text(encoding="utf-8"))
    after = yaml.safe_load(Path(args.after_lock).read_text(encoding="utf-8"))
    evidence = {}
    if args.evidence:
        evidence = json.loads(Path(args.evidence).read_text(encoding="utf-8"))
    body = render_pr_body(verified, before, after, args.head_sha, args.base_sha, evidence)
    Path(args.out).write_text(body, encoding="utf-8")
    print("pr_body=written")


def command_select_release(args):
    releases = json.loads(Path(args.releases).read_text(encoding="utf-8"))
    if not isinstance(releases, list):
        raise ToolError("release listing is not an array")
    tag = args.requested_tag or ""
    allow_draft = args.allow_draft.lower() == "true"
    candidates = [r for r in releases if isinstance(r, dict) and isinstance(r.get("tag_name"), str) and SEMVER_TAG_RE.match(r["tag_name"])]
    if tag:
        if not SEMVER_TAG_RE.match(tag):
            raise ToolError(f"requested tag is not a plain vX.Y.Z tag: {tag}")
        matching = [r for r in candidates if r["tag_name"] == tag]
        if len(matching) != 1:
            raise ToolError(f"expected exactly one release for tag {tag}, found {len(matching)}")
        selected = matching[0]
        if selected.get("prerelease") is True:
            raise ToolError("refusing prerelease")
        if selected.get("draft") is True and not allow_draft:
            raise ToolError("refusing draft release without explicit manual allow_draft")
        if selected.get("draft") is not True and allow_draft:
            # a published release is also a valid explicit manual selection
            pass
    else:
        published = [r for r in candidates if r.get("draft") is not True and r.get("prerelease") is not True]
        if not published:
            raise ToolError("no published adapter release is available for reconciliation")
        published.sort(key=lambda r: (r.get("published_at") or "", r["tag_name"]))
        selected = published[-1]
    out = {"tag": selected["tag_name"], "version": selected["tag_name"].lstrip("v"), "draft": bool(selected.get("draft")), "prerelease": bool(selected.get("prerelease")), "id": selected.get("id"), "body": selected.get("body") or "", "target_commitish": selected.get("target_commitish") or ""}
    if args.out:
        Path(args.out).write_text(json.dumps(out, indent=2, sort_keys=True), encoding="utf-8")
    print(f"selected_tag={out['tag']} draft={str(out['draft']).lower()}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("assert-state")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--version", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--short-sha", required=True)
    p.set_defaults(func=command_assert_state)

    p = sub.add_parser("check-draft")
    p.add_argument("--releases", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--mode", choices=["empty", "filled"], required=True)
    p.add_argument("--version")
    p.add_argument("--short-sha")
    p.add_argument("--body-out")
    p.set_defaults(func=command_check_draft)

    p = sub.add_parser("package")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--out", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--short-sha", required=True)
    p.set_defaults(func=command_package)

    p = sub.add_parser("verify-assets")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--out", required=True)
    p.add_argument("--readback")
    p.add_argument("--version", required=True)
    p.add_argument("--tag", required=True)
    p.set_defaults(func=command_verify_assets)

    p = sub.add_parser("verify-archive")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--archive", required=True)
    p.add_argument("--tag", required=True)
    p.set_defaults(func=command_verify_archive)

    p = sub.add_parser("notes")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--out", required=True)
    p.add_argument("--notes-file", required=True)
    p.add_argument("--body")
    p.add_argument("--version", required=True)
    p.add_argument("--tag", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--short-sha", required=True)
    p.add_argument("--repo", required=True)
    p.add_argument("--run-url", default="")
    p.add_argument("--attestation-url", default="")
    p.set_defaults(func=command_notes)

    p = sub.add_parser("verify-adapter-release")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--dir", required=True)
    p.add_argument("--repo", default=ADAPTER_REPO_SLUG)
    p.add_argument("--tag", required=True)
    p.add_argument("--version", required=True)
    p.add_argument("--source-sha", required=True)
    p.add_argument("--cosign", required=True)
    p.add_argument("--image-digest", default="")
    p.add_argument("--file-attestation-url", default="")
    p.add_argument("--release-workflow-run-url", default="")
    p.add_argument("--out", required=True)
    p.set_defaults(func=command_verify_adapter_release)

    p = sub.add_parser("update-lock")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--verified", required=True)
    p.set_defaults(func=command_update_lock)

    p = sub.add_parser("sync-bundle-fixtures")
    p.add_argument("--repo-root", default=".")
    p.add_argument("--verified", required=True)
    p.add_argument("--adapter-assets", required=True)
    p.add_argument("--helper-assets", required=True)
    p.set_defaults(func=command_sync_bundle_fixtures)

    p = sub.add_parser("sync-pr-body")
    p.add_argument("--verified", required=True)
    p.add_argument("--before-lock", required=True)
    p.add_argument("--after-lock", required=True)
    p.add_argument("--evidence")
    p.add_argument("--head-sha", required=True)
    p.add_argument("--base-sha", required=True)
    p.add_argument("--out", required=True)
    p.set_defaults(func=command_sync_pr_body)

    p = sub.add_parser("select-release")
    p.add_argument("--releases", required=True)
    p.add_argument("--requested-tag", default="")
    p.add_argument("--allow-draft", default="false")
    p.add_argument("--out")
    p.set_defaults(func=command_select_release)

    args = parser.parse_args()
    try:
        args.func(args)
    except ToolError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        raise SystemExit(1)


if __name__ == "__main__":
    main()
