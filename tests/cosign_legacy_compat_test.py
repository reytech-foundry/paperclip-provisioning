#!/usr/bin/env python3
"""Host-free regression: pinned installer cosign verifies a legacy image fixture."""
import hashlib
import http.server
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import urllib.request
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
FIXTURE = ROOT / "tests/fixtures/cosign-legacy-registry"
IMAGE_TASK = "Verify the runtime image signature and provenance with cosign"
sys.path.insert(0, str(ROOT / "tests"))

from tamper_fixtures import tamper_registry  # noqa: E402


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def obtain_pinned_cosign(tmp: Path, version: str, asset: str, expected_sha: str) -> Path:
    override = os.environ.get("PAPERCLIP_COSIGN_BIN")
    if override:
        path = Path(override)
    else:
        path = tmp / "cosign"
        url = f"https://github.com/sigstore/cosign/releases/download/v{version}/{asset}"
        request = urllib.request.Request(url, headers={"User-Agent": "paperclip-provisioning-test"})
        with urllib.request.urlopen(request, timeout=180) as response, path.open("wb") as fh:
            while True:
                chunk = response.read(1024 * 1024)
                if not chunk:
                    break
                fh.write(chunk)
    if not path.is_file():
        raise AssertionError(f"pinned cosign binary is missing: {path}")
    actual = sha256_file(path)
    if actual != expected_sha:
        raise AssertionError(f"pinned cosign SHA-256 mismatch: expected {expected_sha}, got {actual}")
    path.chmod(0o755)
    return path


def serve_fixture(metadata: dict, root: Path = FIXTURE):
    repo = metadata["repository"]
    manifests = metadata["manifests"]
    referrers = metadata.get("referrers", {})

    def blob_path(digest: str) -> Path:
        return root / "blobs" / digest.split(":", 1)[1]

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *_args):
            pass

        def send_bytes(self, status, data, content_type=None, headers=None, head=False):
            self.send_response(status)
            if content_type:
                self.send_header("Content-Type", content_type)
            for key, value in (headers or {}).items():
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            if not head:
                self.wfile.write(data)

        def do_GET(self):
            self.handle_request(head=False)

        def do_HEAD(self):
            self.handle_request(head=True)

        def handle_request(self, head):
            path = self.path.split("?", 1)[0]
            if path == "/v2/":
                self.send_bytes(200, b"{}", "application/json", {"Docker-Distribution-API-Version": "registry/2.0"}, head)
                return
            prefix = f"/v2/{repo}/"
            if path == f"/v2/{repo}/tags/list":
                data = json.dumps({"name": repo, "tags": sorted(manifests)}).encode()
                self.send_bytes(200, data, "application/json", head=head)
                return
            if path.startswith(prefix + "manifests/"):
                ref = path[len(prefix + "manifests/"):]
                if ref in manifests:
                    entry = manifests[ref]
                    digest = entry["digest"]
                    media_type = entry["mediaType"]
                else:
                    digest = ref
                    media_type = None
                target = blob_path(digest) if digest.startswith("sha256:") else None
                if not target or not target.is_file():
                    self.send_bytes(404, b"{}", "application/json", head=head)
                    return
                data = target.read_bytes()
                if media_type is None:
                    try:
                        media_type = json.loads(data).get("mediaType") or "application/vnd.oci.image.manifest.v1+json"
                    except Exception:
                        media_type = "application/vnd.oci.image.manifest.v1+json"
                self.send_bytes(200, data, media_type, {"Docker-Content-Digest": digest}, head)
                return
            if path.startswith(prefix + "blobs/"):
                digest = path[len(prefix + "blobs/"):]
                target = blob_path(digest) if digest.startswith("sha256:") else None
                if not target or not target.is_file():
                    self.send_bytes(404, b"{}", "application/json", head=head)
                    return
                self.send_bytes(200, target.read_bytes(), "application/octet-stream", {"Docker-Content-Digest": digest}, head)
                return
            if path.startswith(prefix + "referrers/"):
                digest = path[len(prefix + "referrers/"):]
                entry = referrers.get(digest)
                if not entry:
                    self.send_bytes(404, b"{}", "application/json", head=head)
                    return
                data = blob_path(entry["digest"]).read_bytes()
                self.send_bytes(200, data, entry["mediaType"], {"Docker-Content-Digest": entry["digest"]}, head)
                return
            self.send_bytes(404, b"{}", "application/json", head=head)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, server.server_address[1]


def materialize_registry(root: Path, metadata: dict) -> None:
    blobs = root / "blobs"
    blobs.mkdir(parents=True)
    for path in (FIXTURE / "blobs").iterdir():
        shutil.copyfile(path, blobs / path.name)
    manifest_dir = root / "manifests" / metadata["repository"].replace("/", "_")
    manifest_dir.mkdir(parents=True)
    for ref, entry in metadata["manifests"].items():
        digest = entry["digest"].split(":", 1)[1]
        shutil.copyfile(blobs / digest, manifest_dir / f"{ref}.json")
    for entry in metadata.get("referrers", {}).values():
        index_hex = entry["digest"].split(":", 1)[1]
        index = json.loads((blobs / index_hex).read_text(encoding="utf-8"))
        for desc in index.get("manifests", []):
            desc_hex = desc["digest"].split(":", 1)[1]
            shutil.copyfile(blobs / desc_hex, manifest_dir / f"{desc_hex}.bundle.json")


def verify_command(cosign: Path, public_key: Path, ref: str, argv) -> subprocess.CompletedProcess:
    replacements = {
        "{{ podman_environment_cosign_bin }}": str(cosign),
        "{{ podman_environment_cosign_public_key_path }}": str(public_key),
        "{{ podman_environment_image_verify_ref }}": ref,
    }
    resolved = [replacements.get(arg, arg) for arg in argv]
    if any("{{" in arg or "{%" in arg for arg in resolved):
        raise AssertionError(f"unrendered installer argv: {resolved!r}")
    env = dict(os.environ)
    for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        env.pop(key, None)
    env["NO_PROXY"] = "127.0.0.1,localhost"
    env["DOCKER_CONFIG"] = str(cosign.parent / "docker-config")
    env["COSIGN_PASSWORD"] = ""
    return subprocess.run(resolved, capture_output=True, text=True, env=env, timeout=120)


def main():
    defaults = yaml.safe_load((ROOT / "roles/system_packages/defaults/main.yml").read_text(encoding="utf-8"))
    version = defaults["system_packages_cosign_version"]
    asset = defaults["system_packages_cosign_asset"]
    expected_sha = defaults["system_packages_cosign_sha256"]
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    components_doc = (ROOT / "docs/components.md").read_text(encoding="utf-8")
    if version not in readme or version not in components_doc:
        raise AssertionError("installer cosign pin is not documented consistently in README.md and docs/components.md")

    tasks = yaml.safe_load((ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8"))
    task = next((t for t in tasks if isinstance(t, dict) and t.get("name") == IMAGE_TASK), None)
    if task is None:
        raise AssertionError(f"installer task not found: {IMAGE_TASK}")
    argv = list(task["ansible.builtin.command"]["argv"])
    if argv[1] != "verify" or "--key" not in argv:
        raise AssertionError(f"unexpected installer cosign invocation: {argv!r}")

    metadata = json.loads((FIXTURE / "metadata.json").read_text(encoding="utf-8"))
    digest = metadata["image_digest"]
    hex_digest = digest.split(":", 1)[1]
    required_tags = {f"sha256-{hex_digest}.sig", f"sha256-{hex_digest}.att"}
    if not required_tags.issubset(metadata["manifests"]):
        raise AssertionError("legacy signature fixture is missing .sig/.att tags")
    if not metadata.get("referrers"):
        raise AssertionError("legacy signature fixture is missing the OCI referrer bundle")
    public_key = FIXTURE / "cosign.pub"

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        cosign = obtain_pinned_cosign(tmp, version, asset, expected_sha)
        server, port = serve_fixture(metadata)
        try:
            ref = f"127.0.0.1:{port}/{metadata['repository']}@{digest}"
            result = verify_command(cosign, public_key, ref, argv)
            output = result.stdout + result.stderr
            if result.returncode != 0:
                raise AssertionError(f"pinned installer cosign invocation failed ({result.returncode}): {output.strip()}")
            if digest not in output or "verified against the specified public key" not in output:
                raise AssertionError(f"pinned cosign did not report a key-verified legacy signature: {output.strip()}")
        finally:
            server.shutdown()
            server.server_close()

        tampered_root = tmp / "tampered-registry"
        materialize_registry(tampered_root, metadata)
        if not tamper_registry(tampered_root, metadata["repository"]):
            raise AssertionError("tampered registry mutated no signature blobs")
        tampered_server, tampered_port = serve_fixture(metadata, tampered_root)
        try:
            tampered_ref = f"127.0.0.1:{tampered_port}/{metadata['repository']}@{digest}"
            tampered = verify_command(cosign, public_key, tampered_ref, argv)
            tampered_output = tampered.stdout + tampered.stderr
            if tampered.returncode == 0:
                raise AssertionError("pinned cosign accepted the tampered legacy .sig/.att fixture")
            if "verified against the specified public key" in tampered_output:
                raise AssertionError(f"tampered fixture reported verified signature: {tampered_output.strip()}")
        finally:
            tampered_server.shutdown()
            tampered_server.server_close()
    print(f"cosign_legacy_compat=pass version={version} fixture_digest={digest} tampered_fixture=fail_closed")


if __name__ == "__main__":
    try:
        main()
    except AssertionError as exc:
        print("cosign_legacy_compat=fail: " + str(exc), file=sys.stderr)
        raise
