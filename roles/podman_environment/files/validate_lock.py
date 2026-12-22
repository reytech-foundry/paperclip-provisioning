#!/usr/bin/env python3
import argparse, base64, re, sys, yaml

SHA = re.compile(r"^[0-9a-f]{64}$")
DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
SEMVER = re.compile(r"^v?[0-9]+\.[0-9]+\.[0-9]+(?:[-+][0-9A-Za-z.-]+)?$")
MUTABLE = ("main", "master", "latest", "HEAD", "refs/heads/", "/archive/refs/", "local-draft://", "draft-local", "file://", "mutable")

def fail(msg):
    print("lock_invalid: " + msg, file=sys.stderr)
    sys.exit(2)

def check_url(u, label):
    if not isinstance(u, str) or not u.startswith("https://"):
        fail(f"{label} must be an https URL")
    if any(tok in u for tok in MUTABLE):
        fail(f"{label} contains a mutable or local reference")
    if "@" in u.split("/")[2] or any(tok in u for tok in ("token=", "key=", "secret=")):
        fail(f"{label} contains credential material")

def load_lock(path, lock_b64):
    if (path is None) == (lock_b64 is None):
        fail("provide exactly one lock path or --lock-b64")
    if lock_b64 is not None:
        try:
            raw = base64.b64decode(lock_b64, validate=True).decode("utf-8")
        except Exception:
            fail("lock base64 is malformed")
    else:
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
        except OSError:
            fail("lock file is unreadable")
    try:
        return yaml.safe_load(raw)
    except yaml.YAMLError:
        fail("lock is not valid YAML")

def main():
    p = argparse.ArgumentParser()
    p.add_argument("lock", nargs="?")
    p.add_argument("--lock-b64")
    a = p.parse_args()
    lock = load_lock(a.lock, a.lock_b64)
    if not isinstance(lock, dict) or lock.get("schema") != "paperclip-provisioning-components/v1":
        fail("unexpected schema")
    if not isinstance(lock.get("release"), str) or not lock["release"]:
        fail("missing release")
    comps = lock.get("components")
    if not isinstance(comps, dict) or set(comps) != {"adapter", "helper"}:
        fail("components must contain exactly adapter and helper")
    adapter, helper = comps["adapter"], comps["helper"]
    if adapter.get("name") != "paperclip-podman-environment" or adapter.get("plugin_id") != "paperclip.podman-environment":
        fail("adapter identity mismatch")
    if adapter.get("driver") != "paperclip-podman":
        fail("adapter driver mismatch")
    if not SEMVER.match(str(adapter.get("version", ""))):
        fail("adapter version must be semantic")
    check_url(adapter.get("repository"), "adapter.repository")
    arch = adapter.get("archive", {})
    check_url(arch.get("url"), "adapter.archive.url")
    if not SHA.match(str(arch.get("sha256", ""))):
        fail("adapter archive sha256 missing or malformed")
    if not COMMIT.match(str(adapter.get("source", {}).get("commit", ""))):
        fail("adapter source commit must be a full SHA")
    if not SEMVER.match(str(adapter.get("release_tag", ""))):
        fail("adapter release_tag must be a version tag")
    prov = adapter.get("provenance", {})
    for k in ("repository", "workflow", "identity", "bundle_filename"):
        if not isinstance(prov.get(k), str) or not prov[k]:
            fail(f"adapter provenance.{k} missing")
    if any(t in (prov["identity"] + prov["bundle_filename"]).lower() for t in ("draft", "local-draft", "local_key")):
        fail("adapter provenance records a draft-local identity")
    if not SHA.match(str(prov.get("bundle_sha256", ""))):
        fail("adapter provenance.bundle_sha256 missing or malformed")
    for key in ("release_manifest", "versions", "checksums", "public_key"):
        item = adapter.get("release_files", {}).get(key, {})
        if not item.get("filename") or not SHA.match(str(item.get("sha256", ""))):
            fail(f"adapter release_files.{key} is missing or malformed")
    if adapter["release_files"]["public_key"]["sha256"] != prov["identity"].rsplit("sha256:", 1)[-1]:
        fail("adapter public key digest does not match provenance identity")
    img = adapter.get("runtime_image", {})
    check_url("https://" + str(img.get("repository", "")), "adapter.runtime_image.repository")
    if not DIGEST.match(str(img.get("digest", ""))):
        fail("runtime image digest missing or malformed")
    if img.get("platform") != "linux/amd64":
        fail("runtime image platform must be linux/amd64")
    if not SHA.match(str(img.get("helper_inventory_sha256", ""))):
        fail("runtime image helper_inventory_sha256 missing")
    if not SHA.match(str(img.get("installed_inventory_sha256", ""))):
        fail("runtime image installed_inventory_sha256 missing")
    if not SHA.match(str(img.get("sbom_sha256", ""))):
        fail("runtime image sbom_sha256 missing")
    if img.get("sbom_format") != "cyclonedx-json":
        fail("runtime image sbom_format must be cyclonedx-json")
    if not str(img.get("provenance_attestation_url", "")).startswith("https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/"):
        fail("runtime image provenance_attestation_url is missing or not canonical")
    if not isinstance(img.get("provenance_identity"), str) or not img["provenance_identity"]:
        fail("runtime image provenance_identity missing")
    if any(t in img["provenance_identity"].lower() for t in ("draft", "local-draft", "local_key")):
        fail("runtime image provenance_identity records a draft-local identity")
    if helper.get("name") != "keycloak-mcp-helper" or not SEMVER.match(str(helper.get("version", ""))):
        fail("helper identity/version mismatch")
    check_url(helper.get("repository"), "helper.repository")
    harch = helper.get("archive", {})
    check_url(harch.get("url"), "helper.archive.url")
    if not SHA.match(str(harch.get("sha256", ""))):
        fail("helper archive sha256 missing or malformed")
    if not COMMIT.match(str(helper.get("source", {}).get("commit", ""))):
        fail("helper source commit must be a full SHA")
    hprov = helper.get("provenance", {})
    for k in ("repository", "workflow", "identity", "bundle_filename"):
        if not isinstance(hprov.get(k), str) or not hprov[k]:
            fail(f"helper provenance.{k} missing")
    if any(t in (hprov["identity"] + hprov["bundle_filename"]).lower() for t in ("draft", "local-draft", "local_key")):
        fail("helper provenance records a draft-local identity")
    if not SHA.match(str(hprov.get("bundle_sha256", ""))):
        fail("helper provenance.bundle_sha256 missing or malformed")
    if not SHA.match(str(helper.get("installed_inventory_sha256", ""))):
        fail("helper installed_inventory_sha256 missing")
    if helper["installed_inventory_sha256"] != img.get("helper_inventory_sha256"):
        fail("helper installed inventory does not match runtime image helper inventory")
    compat = lock.get("compatible")
    if not isinstance(compat, dict):
        fail("compatible block missing")
    for k in ("paperclip", "keycloak", "agentgateway", "node", "opencode", "platform"):
        if not isinstance(compat.get(k), str) or not compat[k]:
            fail(f"compatible.{k} missing")
    if compat["platform"] != "ubuntu-24.04-amd64":
        fail("compatible.platform must be ubuntu-24.04-amd64")
    print("lock_valid=ok")
if __name__ == "__main__":
    main()
