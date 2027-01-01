#!/usr/bin/env python3
import base64
import copy
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import provisioning_release as pr


def sha(hex_seed="0"):
    return hashlib.sha256(hex_seed.encode()).hexdigest()


def make_mini_repo(tmp: Path) -> Path:
    repo = tmp / "repo"
    (repo / "release").mkdir(parents=True)
    for name in ("paperclip-podman-adapter-cosign.pub", "keycloak-mcp-helper-cosign.pub"):
        shutil.copy2(ROOT / "release" / name, repo / "release" / name)
    shutil.copy2(ROOT / "components.lock.yml", repo / "components.lock.yml")
    shutil.copy2(ROOT / "CHANGELOG.md", repo / "CHANGELOG.md")
    (repo / "playbooks").mkdir()
    (repo / "playbooks/install.yml").write_text("---\n", encoding="utf-8")
    (repo / "roles/podman_environment/files").mkdir(parents=True)
    shutil.copy2(ROOT / "roles/podman_environment/files/validate_lock.py", repo / "roles/podman_environment/files/validate_lock.py")
    for rel in ("docs/components.md", "scripts/release-checks.sh", "tests/run-host-free.sh", "README.md", "ansible.cfg", "vault.example.yml", "inventory.example.yml"):
        src = ROOT / rel
        if src.exists():
            dst = repo / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
    (repo / "release-please-config.json").write_text("{}\n", encoding="utf-8")
    (repo / "vault.yml").write_text("secret: do-not-ship\n", encoding="utf-8")
    return repo


def make_verified(node_repo: Path):
    lock = pr.load_lock(node_repo)
    a = lock["components"]["adapter"]
    h = lock["components"]["helper"]
    return {
        "adapter": {
            "version": "1.1.0",
            "release_tag": "v1.1.0",
            "repository": "https://github.com/reytech-foundry/paperclip-podman-adapter",
            "archive_filename": "paperclip-podman-environment-1.1.0.tar.gz",
            "archive_sha256": sha("adapter-archive"),
            "source_commit": "a" * 40,
            "source_short_sha": "a" * 12,
            "source_archive_filename": "paperclip-podman-adapter-source-aaaaaaaaaaaa.tar.gz",
            "source_archive_sha256": sha("adapter-source"),
            "bundle_filename": "paperclip-podman-environment-1.1.0.sigstore.json",
            "bundle_sha256": sha("adapter-bundle"),
            "public_key_filename": "paperclip-podman-adapter-cosign.pub",
            "public_key_sha256": pr.ADAPTER_KEY_SHA,
            "manifest_sha256": sha("manifest"),
            "versions_sha256": sha("versions"),
            "checksums_sha256": sha("checksums"),
            "provenance_identity": f"key:{pr.ADAPTER_KEY_PATH}@sha256:{pr.ADAPTER_KEY_SHA}",
            "provenance_attestation_url": "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/123",
            "release_workflow_run_url": "https://github.com/reytech-foundry/paperclip-podman-adapter/actions/runs/456",
            "runtime_image": {
                "repository": "ghcr.io/reytech-foundry/paperclip-podman-runtime",
                "tag": "v1.1.0",
                "digest": "sha256:" + ("b" * 64),
                "platform": "linux/amd64",
                "provenance_identity": f"key:{pr.ADAPTER_KEY_PATH}@sha256:{pr.ADAPTER_KEY_SHA}",
                "sbom_format": "cyclonedx-json",
                "sbom_sha256": sha("sbom"),
                "provenance_attestation_url": "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/124",
                "helper_inventory_sha256": sha("helper-inventory"),
                "installed_inventory_sha256": sha("image-inventory"),
            },
        },
        "helper": {
            "version": "1.1.0",
            "release_tag": "v1.1.0",
            "archive_filename": "keycloak-mcp-helper-1.1.0.tgz",
            "archive_url": "https://github.com/reytech-foundry/keycloak-mcp-helper/releases/download/v1.1.0/keycloak-mcp-helper-1.1.0.tgz",
            "archive_sha256": sha("helper-archive"),
            "source_commit": "c" * 40,
            "bundle_filename": "keycloak-mcp-helper-1.1.0.tgz.sigstore.json",
            "bundle_sha256": sha("helper-bundle"),
            "provenance_identity": f"key:release/cosign.pub@sha256:{pr.HELPER_KEY_SHA}",
            "installed_inventory_sha256": sha("helper-inventory"),
        },
        "opencode_version": "1.18.34",
        "network_profiles": ["none", "restricted_egress"],
    }


class LockTests(unittest.TestCase):
    def test_lock_roundtrip_and_valid(self):
        lock = pr.load_lock(ROOT)
        self.assertEqual(pr.render_lock(lock), (ROOT / "components.lock.yml").read_text(encoding="utf-8"))
        pr.verify_lock_content(ROOT, lock, lock["release"])

    def test_lock_tamper_cases(self):
        base = pr.load_lock(ROOT)
        cases = [
            lambda d: d["components"]["adapter"]["runtime_image"].update(digest="sha256:bad"),
            lambda d: d["components"]["adapter"]["archive"].update(url="https://example.com/local-draft://x"),
            lambda d: d["components"]["adapter"]["release_files"].pop("versions"),
            lambda d: d["components"]["helper"]["provenance"].update(identity="key:release/cosign.pub@sha256:" + "0" * 64),
            lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(version="not-semver"),
            lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(version_check="helper --version"),
            lambda d: d["components"]["adapter"]["runtime_image"].update(tools=[]),
        ]
        for mutate in cases:
            doc = copy.deepcopy(base)
            mutate(doc)
            with self.assertRaises(pr.ToolError):
                pr.verify_lock_content(ROOT, doc, base["release"])


class ChangelogTests(unittest.TestCase):
    def test_accepts_linked_and_plain_headings(self):
        with tempfile.TemporaryDirectory() as td:
            changelog = Path(td) / "CHANGELOG.md"
            for heading in (
                "## [1.0.1](https://example.com/compare/v1.0.0...v1.0.1)",
                "## [v1.0.1](https://example.com/compare/v1.0.0...v1.0.1)",
                "## 1.0.1 (2026-12-20)",
            ):
                changelog.write_text(f"# Changelog\n\n{heading}\n\n### Fixes\n", encoding="utf-8")
                pr.assert_changelog(changelog, "v1.0.1")
            changelog.write_text("## 1.0.0 (2026-12-20)\n", encoding="utf-8")
            with self.assertRaises(pr.ToolError):
                pr.assert_changelog(changelog, "v1.0.1")


class ArchiveTests(unittest.TestCase):
    def test_package_deterministic_manifest_and_tamper(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = make_mini_repo(tmp)
            lock = pr.load_lock(repo)
            tag = lock["release"]
            version = tag.lstrip("v")
            out = tmp / "out"
            archive1, listing = pr.build_archive_bytes(repo)
            archive2, _ = pr.build_archive_bytes(repo)
            self.assertEqual(archive1, archive2)
            self.assertNotIn("provisioning/vault.yml", listing)
            self.assertIn("provisioning/components.lock.yml", listing)
            self.assertIn("provisioning/release/paperclip-podman-adapter-cosign.pub", listing)
            source = "d" * 40
            pr.command_package(type("A", (), {"repo_root": str(repo), "out": str(out), "version": version, "tag": tag, "source_sha": source, "short_sha": source[:12]})())
            self.assertEqual(sorted(p.name for p in out.iterdir()), sorted(pr.expected_asset_names(version)))
            checks = (out / "SHA256SUMS").read_text().splitlines()
            self.assertEqual(len(checks), 2)
            self.assertTrue(checks[0].endswith(f"  paperclip-provisioning-{version}.tar.gz"))
            self.assertTrue(checks[1].endswith("  release-manifest.json"))
            archive = out / f"paperclip-provisioning-{version}.tar.gz"
            manifest = json.loads((out / "release-manifest.json").read_text())
            self.assertEqual(manifest["componentsLock"]["sha256"], hashlib.sha256((repo / "components.lock.yml").read_bytes()).hexdigest())
            self.assertEqual(manifest["components"]["adapter"]["runtimeImage"]["digest"], lock["components"]["adapter"]["runtime_image"]["digest"])
            self.assertEqual(manifest["components"]["adapter"]["sourceCommit"], lock["components"]["adapter"]["source"]["commit"])
            pr.verify_assets_dir(out, version, tag, repo)
            # tamper archive
            original = archive.read_bytes()
            archive.write_bytes(original + b"x")
            with self.assertRaises(pr.ToolError):
                pr.verify_assets_dir(out, version, tag, repo)
            archive.write_bytes(original)
            # extra file fails exact inventory
            (out / "extra.txt").write_text("x")
            with self.assertRaises(pr.ToolError):
                pr.verify_assets_dir(out, version, tag, repo)
            (out / "extra.txt").unlink()
            # swapped checksum order fails
            lines = (out / "SHA256SUMS").read_text().splitlines()
            (out / "SHA256SUMS").write_text("\n".join(reversed(lines)) + "\n")
            with self.assertRaises(pr.ToolError):
                pr.verify_assets_dir(out, version, tag, repo)

    def test_archive_audit_rejects_forbidden_links_and_traversal(self):
        def make_tar(entries):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                for name, kind in entries:
                    info = tarfile.TarInfo(name)
                    info.mtime = 0
                    if kind == "file":
                        data = b"x"
                        info.size = len(data)
                        tf.addfile(info, io.BytesIO(data))
                    elif kind == "dir":
                        info.type = tarfile.DIRTYPE
                        tf.addfile(info)
                    elif kind == "sym":
                        info.type = tarfile.SYMTYPE
                        info.linkname = "components.lock.yml"
                        tf.addfile(info)
                    elif kind == "traverse":
                        info.name = "provisioning/../escape"
                        tf.addfile(info, io.BytesIO(b"x"))
            return buf.getvalue()

        base = [("provisioning", "dir"), ("provisioning/components.lock.yml", "file")]
        with self.assertRaises(pr.ToolError):
            pr.audit_archive_bytes(make_tar(base + [("provisioning/vault.yml", "file")]), "v1.0.0")
        with self.assertRaises(pr.ToolError):
            pr.audit_archive_bytes(make_tar(base + [("provisioning/link", "sym")]), "v1.0.0")
        with self.assertRaises(pr.ToolError):
            pr.audit_archive_bytes(make_tar(base + [("other/file", "file")]), "v1.0.0")


class DraftAndSelectionTests(unittest.TestCase):
    def draft(self, **over):
        doc = {"id": 7, "tag_name": "v1.0.0", "draft": True, "prerelease": False, "target_commitish": "a" * 40, "assets": [], "body": "## Release automation metadata\n"}
        doc.update(over)
        return doc

    def test_draft_modes(self):
        d = self.draft()
        pr.validate_draft(d, "v1.0.0", "a" * 40, "empty", None, None)
        with self.assertRaises(pr.ToolError):
            pr.validate_draft(self.draft(draft=False), "v1.0.0", "a" * 40, "empty", None, None)
        with self.assertRaises(pr.ToolError):
            pr.validate_draft(self.draft(target_commitish="b" * 40), "v1.0.0", "a" * 40, "empty", None, None)
        with self.assertRaises(pr.ToolError):
            pr.validate_draft(self.draft(assets=[{"name": "x", "size": 1, "state": "uploaded"}]), "v1.0.0", "a" * 40, "empty", None, None)
        full = self.draft(assets=[{"name": n, "size": 1, "state": "uploaded"} for n in pr.expected_asset_names("1.0.0")])
        pr.validate_draft(full, "v1.0.0", "a" * 40, "filled", "1.0.0", "a" * 12)
        with self.assertRaises(pr.ToolError):
            pr.validate_draft(self.draft(assets=full["assets"][:1]), "v1.0.0", "a" * 40, "filled", "1.0.0", "a" * 12)

    def test_select_release(self):
        def run(releases, requested="", allow="false"):
            with tempfile.TemporaryDirectory() as td:
                p = Path(td) / "r.json"
                p.write_text(json.dumps(releases))
                out = Path(td) / "out.json"
                pr.command_select_release(type("A", (), {"releases": str(p), "requested_tag": requested, "allow_draft": allow, "out": str(out)})())
                return json.loads(out.read_text())

        published = {"id": 1, "tag_name": "v1.0.0", "draft": False, "prerelease": False, "published_at": "2026-01-01T00:00:00Z", "body": "x"}
        draft = {"id": 2, "tag_name": "v1.1.0", "draft": True, "prerelease": False, "body": "y"}
        pre = {"id": 3, "tag_name": "v1.2.0", "draft": False, "prerelease": True, "published_at": "2026-02-01T00:00:00Z"}
        self.assertEqual(run([published, draft])["tag"], "v1.0.0")
        with self.assertRaises(pr.ToolError):
            run([published, draft], requested="v1.1.0")
        self.assertEqual(run([published, draft], requested="v1.1.0", allow="true")["tag"], "v1.1.0")
        with self.assertRaises(pr.ToolError):
            run([published, pre], requested="v1.2.0", allow="true")


class AdapterPromotionTests(unittest.TestCase):
    def make_adapter_assets(self, tmp: Path):
        short = "a" * 12
        version = "1.1.0"
        names = {
            "archive": f"paperclip-podman-environment-{version}.tar.gz",
            "bundle": f"paperclip-podman-environment-{version}.sigstore.json",
            "manifest": "release-manifest.json",
            "source": f"paperclip-podman-adapter-source-{short}.tar.gz",
            "versions": "versions.txt",
            "checksums": "SHA256SUMS",
            "public_key": "paperclip-podman-adapter-cosign.pub",
        }
        assets = tmp / "assets"
        assets.mkdir()
        archive = assets / names["archive"]
        archive.write_bytes(b"plugin-archive")
        source = assets / names["source"]
        source.write_bytes(b"source-archive")
        shutil.copy2(ROOT / "release/paperclip-podman-adapter-cosign.pub", assets / names["public_key"])
        bundle = assets / names["bundle"]
        bundle.write_bytes(b"bundle")
        image_digest = "sha256:" + "e" * 64
        manifest = {
            "schemaVersion": 1,
            "plugin": {"name": "paperclip-podman-environment", "version": version, "pluginId": "paperclip.podman-environment", "driverKey": "paperclip-podman", "archive": names["archive"], "archiveSha256": pr.sha256_file(archive), "lockfileSha256": sha("lockfile")},
            "source": {"commit": "a" * 40, "shortSha": short, "archive": names["source"], "archiveSha256": pr.sha256_file(source)},
            "runtimeImage": {"repository": "ghcr.io/reytech-foundry/paperclip-podman-runtime", "tag": f"v{version}", "reference": f"ghcr.io/reytech-foundry/paperclip-podman-runtime@{image_digest}", "digest": image_digest, "platform": "linux/amd64", "installedInventorySha256": sha("image-inv"), "helperInventorySha256": sha("helper-inv"), "sbomFormat": "cyclonedx-json", "sbomSha256": sha("sbom"), "provenanceIdentity": f"key:{pr.ADAPTER_KEY_PATH}@sha256:{pr.ADAPTER_KEY_SHA}", "provenanceAttestationUrl": "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/1", "imageWorkflowRunUrl": "https://github.com/reytech-foundry/paperclip-podman-adapter/actions/runs/2"},
            "helper": {"version": version, "tarballUrl": f"https://github.com/reytech-foundry/keycloak-mcp-helper/releases/download/v{version}/keycloak-mcp-helper-{version}.tgz", "tarballSha256": sha("helper-tgz"), "sourceCommit": "b" * 40, "provenanceBundleSha256": sha("helper-bundle"), "provenanceIdentity": f"key:release/cosign.pub@sha256:{pr.HELPER_KEY_SHA}", "installedInventorySha256": sha("helper-inv")},
            "opencode": {"version": "1.18.34"},
        }
        (assets / names["manifest"]).write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        versions_lines = [
            "source_commit=" + "a" * 40,
            "source_short_sha=" + short,
            "plugin_name=paperclip-podman-environment",
            "plugin_id=paperclip.podman-environment",
            "driver_key=paperclip-podman",
            f"plugin_version={version}",
            f"plugin_archive={names['archive']}",
            f"plugin_archive_sha256={pr.sha256_file(archive)}",
            f"plugin_lockfile_sha256={sha('lockfile')}",
            f"source_archive_sha256={pr.sha256_file(source)}",
            "runtime_image_repository=ghcr.io/reytech-foundry/paperclip-podman-runtime",
            f"runtime_image_tag=v{version}",
            f"runtime_image_ref=ghcr.io/reytech-foundry/paperclip-podman-runtime@{image_digest}",
            f"runtime_image_digest={image_digest}",
            "runtime_image_platform=linux/amd64",
            f"runtime_image_installed_inventory_sha256={sha('image-inv')}",
            f"helper_version={version}",
            f"helper_tarball_url=https://github.com/reytech-foundry/keycloak-mcp-helper/releases/download/v{version}/keycloak-mcp-helper-{version}.tgz",
            f"helper_tarball_sha256={sha('helper-tgz')}",
            "helper_source_commit=" + "b" * 40,
            f"helper_provenance_bundle_sha256={sha('helper-bundle')}",
            f"helper_provenance_identity=key:release/cosign.pub@sha256:{pr.HELPER_KEY_SHA}",
            f"helper_installed_inventory_sha256={sha('helper-inv')}",
            "opencode_version=1.18.34",
            "minimum_host_version=2026.1214.0",
            "plugin_sdk=2026.1214.0",
            "network_profiles=none,restricted_egress",
            "supported_platform=ubuntu-24.04-amd64",
            "source_date_epoch=1767225600",
            "build_node_version=v24.22.3",
            "build_cosign_version=v2.5.2",
            "build_syft_version=v1.57.2",
        ]
        (assets / names["versions"]).write_text("\n".join(versions_lines) + "\n", encoding="utf-8")
        checksum_lines = [
            f"{pr.sha256_file(archive)}  {names['archive']}",
            f"{pr.sha256_file(source)}  {names['source']}",
            f"{pr.sha256_file(assets / names['manifest'])}  {names['manifest']}",
            f"{pr.sha256_file(assets / names['versions'])}  {names['versions']}",
        ]
        (assets / names["checksums"]).write_text("\n".join(checksum_lines) + "\n", encoding="utf-8")
        return assets, image_digest

    def fake_cosign(self, tmp: Path):
        script = tmp / "cosign-fake"
        script.write_text(
            "#!/bin/sh\n"
            "key=''; blob=''\n"
            "while [ $# -gt 0 ]; do\n"
            "  case \"$1\" in --key) shift; key=\"$1\";; --bundle) shift;; --insecure-ignore-tlog=true) ;; *) blob=\"$1\";; esac\n"
            "  shift\n"
            "done\n"
            "case \"$key\" in *keycloak-mcp-helper-cosign.pub) exit 1;; esac\n"
            "case \"$blob\" in *tamper*) exit 1;; esac\n"
            "exit 0\n",
            encoding="utf-8",
        )
        script.chmod(0o755)
        return script

    def test_verify_adapter_release_and_update_lock(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            assets, image_digest = self.make_adapter_assets(tmp)
            cosign = self.fake_cosign(tmp)
            out_json = tmp / "verified.json"
            args = type("A", (), {"repo_root": str(ROOT), "dir": str(assets), "repo": pr.ADAPTER_REPO_SLUG, "tag": "v1.1.0", "version": "1.1.0", "source_sha": "a" * 40, "cosign": str(cosign), "image_digest": image_digest, "file_attestation_url": "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/5", "release_workflow_run_url": "https://github.com/reytech-foundry/paperclip-podman-adapter/actions/runs/6", "out": str(out_json)})
            verified = pr.verify_adapter_assets(args)
            self.assertEqual(verified["helper"]["version"], "1.1.0")
            # mirror URL rejected
            manifest = json.loads((assets / "release-manifest.json").read_text())
            bad = copy.deepcopy(manifest)
            bad["helper"]["tarballUrl"] = "https://mirror.example.invalid/keycloak-mcp-helper-1.1.0.tgz"
            (assets / "release-manifest.json").write_text(json.dumps(bad, indent=2) + "\n")
            with self.assertRaises(pr.ToolError):
                pr.verify_adapter_assets(args)
            # restore and test mixed helper/image inventory
            (assets / "release-manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
            pr.verify_adapter_assets(args)
            mixed = copy.deepcopy(verified)
            mixed["helper"]["installed_inventory_sha256"] = sha("mixed")
            (tmp / "mixed.json").write_text(json.dumps(mixed))
            with self.assertRaises(pr.ToolError):
                pr.command_update_lock(type("A", (), {"repo_root": str(ROOT), "verified": str(tmp / "mixed.json")})())
            # update lock on a temp repo copy
            repo = make_mini_repo(tmp)
            before = pr.load_lock(repo)
            (tmp / "verified.json").write_text(json.dumps(verified))
            pr.command_update_lock(type("A", (), {"repo_root": str(repo), "verified": str(tmp / "verified.json")})())
            after = pr.load_lock(repo)
            self.assertEqual(after["components"]["adapter"]["version"], "1.1.0")
            self.assertEqual(after["components"]["adapter"]["archive"]["url"], "https://github.com/reytech-foundry/paperclip-podman-adapter/releases/download/v1.1.0/paperclip-podman-environment-1.1.0.tar.gz")
            self.assertEqual(after["components"]["helper"]["version"], "1.1.0")
            self.assertEqual(after["components"]["helper"]["provenance"]["bundle_filename"], "keycloak-mcp-helper-1.1.0.tgz.sigstore.json")
            body = pr.render_pr_body(verified, before, after, "f" * 40, "0" * 40, {"file_attestation_url": "https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/5"})
            self.assertIn("## Before / after", body)
            self.assertIn("No auto-merge", body)
            self.assertIn("fix(components): promote adapter 1.1.0 and helper 1.1.0", body)
            self.assertIn("tests/fixtures/locked-bundles/", body)

    def test_sync_locked_bundle_fixtures(self):
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            repo = make_mini_repo(tmp)
            lock = pr.load_lock(repo)
            def bundle_bytes(seed: bytes) -> bytes:
                payload = base64.b64encode((seed * 72)[:72]).decode()
                data = json.dumps({"base64Signature": payload}, separators=(",", ":")).encode()
                self.assertEqual(len(data), 118)
                return data

            verified = make_verified(repo)
            adapter_bundle = bundle_bytes(b"A")
            helper_bundle = bundle_bytes(b"B")
            verified["adapter"]["bundle_sha256"] = hashlib.sha256(adapter_bundle).hexdigest()
            verified["helper"]["bundle_sha256"] = hashlib.sha256(helper_bundle).hexdigest()
            adapter_assets = tmp / "adapter-assets"
            helper_assets = tmp / "helper-assets"
            adapter_assets.mkdir()
            helper_assets.mkdir()
            (adapter_assets / verified["adapter"]["bundle_filename"]).write_bytes(adapter_bundle)
            (helper_assets / verified["helper"]["bundle_filename"]).write_bytes(helper_bundle)
            lock["components"]["adapter"]["provenance"]["bundle_filename"] = verified["adapter"]["bundle_filename"]
            lock["components"]["adapter"]["provenance"]["bundle_sha256"] = verified["adapter"]["bundle_sha256"]
            lock["components"]["helper"]["provenance"]["bundle_filename"] = verified["helper"]["bundle_filename"]
            lock["components"]["helper"]["provenance"]["bundle_sha256"] = verified["helper"]["bundle_sha256"]
            (repo / "components.lock.yml").write_text(pr.render_lock(lock), encoding="utf-8")

            synced = pr.sync_locked_bundle_fixtures(repo, verified, adapter_assets, helper_assets)
            self.assertEqual(sorted(synced), sorted([verified["adapter"]["bundle_filename"], verified["helper"]["bundle_filename"]]))
            fixtures = repo / "tests/fixtures/locked-bundles"
            self.assertEqual((fixtures / verified["adapter"]["bundle_filename"]).read_bytes(), adapter_bundle)
            self.assertEqual((fixtures / verified["helper"]["bundle_filename"]).read_bytes(), helper_bundle)
            self.assertEqual(pr.sync_locked_bundle_fixtures(repo, verified, adapter_assets, helper_assets), [])

            (adapter_assets / verified["adapter"]["bundle_filename"]).write_bytes(b"tampered")
            with self.assertRaises(pr.ToolError):
                pr.sync_locked_bundle_fixtures(repo, verified, adapter_assets, helper_assets)


class CosignPinConsistencyTests(unittest.TestCase):
    def test_installer_manifest_and_promotion_cosign_pin_agree(self):
        defaults = yaml.safe_load((ROOT / "roles/system_packages/defaults/main.yml").read_text(encoding="utf-8"))
        version = defaults["system_packages_cosign_version"]
        sha = defaults["system_packages_cosign_sha256"]
        self.assertEqual(pr.BUILD_COSIGN_VERSION, f"v{version}")
        workflow = (ROOT / ".github/workflows/promote-adapter-release.yml").read_text(encoding="utf-8")
        self.assertIn(f"cosign/releases/download/v{version}/", workflow)
        self.assertIn(sha, workflow)
        self.assertIn("Verify the runtime image signature and provenance with cosign", (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
