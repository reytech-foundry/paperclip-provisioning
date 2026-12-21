#!/usr/bin/env python3
"""Mutation helpers for the tampered-mirror qualification fixtures.

The qualification suite consumes two fixture trees:

* MIRROR_DIR is a flat directory containing the exact locked component archive
  and provenance bundle filenames from components.lock.yml.
* REGISTRY_SRC is a local OCI registry fixture tree:
    blobs/<sha256-hex>                       raw blobs without the "sha256:" prefix
    manifests/<safe-repo>/<name>.json        manifest JSON; safe-repo replaces
                                            "/" with "_" and keeps tag/digest
                                            style names such as
                                            sha256-<hex>.sig.json and .att.json
    subjects.json                            optional referrers index used by the
                                            local fixture server

The locked provenance bundles are legacy Cosign JSON documents shaped like
{"base64Signature":"..."}; newer Sigstore bundles (messageSignature), DSSE
envelopes and legacy signature lists are also supported. Any unsupported or
empty bundle shape fails closed instead of leaving the fixture unchanged.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

BUNDLE_MEDIA_TYPE = "application/vnd.dev.sigstore.bundle.v0.3+json"
COSIGN_SIGNING_MEDIA_TYPE = "application/vnd.dev.cosign.simplesigning.v1+json"
DSSE_MEDIA_TYPE = "application/vnd.dsse.envelope.v1+json"
COSIGN_SIGNATURE_ANNOTATION = "dev.cosignproject.cosign/signature"


class FixtureError(RuntimeError):
    pass


def _flip_base64(value, label):
    if not isinstance(value, str) or not value:
        raise FixtureError(f"{label} is missing or empty")
    try:
        raw = bytearray(base64.b64decode(value, validate=True))
    except Exception as exc:
        raise FixtureError(f"{label} is not valid base64: {exc}") from exc
    if not raw:
        raise FixtureError(f"{label} decodes to an empty signature")
    raw[0] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


def mutate_bundle(path):
    """Flip one bit in a provenance bundle signature in place.

    Returns the detected shape name. Supports the locked legacy
    {"base64Signature": ...} shape plus Sigstore bundle v0.3 messageSignature,
    DSSE envelope signatures and legacy {"signatures": [{"sig": ...}]} lists.
    """
    path = Path(path)
    doc = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(doc, dict):
        raise FixtureError("bundle root is not a JSON object")

    shape = None
    mutated = 0

    if "base64Signature" in doc:
        doc["base64Signature"] = _flip_base64(doc["base64Signature"], "base64Signature")
        shape = "legacy-base64Signature"
        mutated += 1

    message_signature = doc.get("messageSignature")
    if isinstance(message_signature, dict) and "signature" in message_signature:
        message_signature["signature"] = _flip_base64(
            message_signature["signature"], "messageSignature.signature"
        )
        shape = shape or "sigstore-bundle-messageSignature"
        mutated += 1

    dsse = doc.get("dsseEnvelope")
    if isinstance(dsse, dict) and isinstance(dsse.get("signatures"), list):
        for index, entry in enumerate(dsse["signatures"]):
            if isinstance(entry, dict) and "sig" in entry:
                entry["sig"] = _flip_base64(
                    entry["sig"], f"dsseEnvelope.signatures[{index}].sig"
                )
                shape = shape or "sigstore-bundle-dsseEnvelope"
                mutated += 1

    signatures = doc.get("signatures")
    if isinstance(signatures, list):
        for index, entry in enumerate(signatures):
            if not isinstance(entry, dict):
                continue
            for key in ("sig", "signature", "base64Signature"):
                if key in entry:
                    entry[key] = _flip_base64(
                        entry[key], f"signatures[{index}].{key}"
                    )
                    shape = shape or "legacy-signatures-list"
                    mutated += 1

    if mutated == 0:
        raise FixtureError(
            "unsupported provenance bundle shape: no supported signature field found"
        )

    path.write_text(json.dumps(doc, separators=(",", ":")), encoding="utf-8")
    return shape


def _normalize_repository(repo):
    parts = repo.split("/", 1)
    if len(parts) == 2 and ("." in parts[0] or ":" in parts[0]):
        return parts[1]
    return repo


def _blob_path(root, digest):
    if not isinstance(digest, str) or ":" not in digest:
        return None
    algorithm, value = digest.split(":", 1)
    if algorithm != "sha256" or not value:
        return None
    return Path(root) / "blobs" / value


def _is_signature_manifest(path, doc):
    name = path.name.lower()
    if ".sig" in name or ".att" in name:
        return True
    if doc.get("artifactType") == BUNDLE_MEDIA_TYPE:
        return True
    for layer in doc.get("layers", []) or []:
        if not isinstance(layer, dict):
            continue
        media_type = layer.get("mediaType")
        if media_type in (
            BUNDLE_MEDIA_TYPE,
            COSIGN_SIGNING_MEDIA_TYPE,
            DSSE_MEDIA_TYPE,
        ):
            return True
        annotations = layer.get("annotations") or {}
        if COSIGN_SIGNATURE_ANNOTATION in annotations:
            return True
    return False


def tamper_registry(root, repo):
    """Mutate every signature/attestation/referrer bundle blob for a fixture.

    Legacy Cosign .sig/.att OCI tag manifests carry their payload in layer blobs
    (the signing payload for .sig and DSSE envelopes for .att), which are what
    Cosign v2.5.2 fetches and verifies. Newer referrer bundle manifests carry
    the bundle in a layer blob as well. Fails if no signature blob was mutated.
    """
    root = Path(root)
    manifests_root = root / "manifests"
    if not manifests_root.is_dir():
        raise FixtureError(f"registry fixture is missing manifests directory: {manifests_root}")

    safe_repo = _normalize_repository(repo).replace("/", "_")
    repo_manifests = manifests_root / safe_repo
    if repo_manifests.is_dir():
        manifest_files = sorted(repo_manifests.rglob("*.json"))
    else:
        manifest_files = sorted(manifests_root.rglob("*.json"))

    mutated_blobs = {}
    for path in manifest_files:
        try:
            doc = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(doc, dict) or not _is_signature_manifest(path, doc):
            continue
        for layer in doc.get("layers", []) or []:
            if not isinstance(layer, dict):
                continue
            blob = _blob_path(root, layer.get("digest"))
            if blob is None or not blob.is_file():
                continue
            key = str(blob)
            if key in mutated_blobs:
                continue
            data = bytearray(blob.read_bytes())
            if not data:
                raise FixtureError(f"signature blob is empty: {blob}")
            data[0] ^= 0x01
            blob.write_bytes(bytes(data))
            mutated_blobs[key] = layer.get("digest")

    if not mutated_blobs:
        raise FixtureError(
            f"no signature blob was mutated under {root} for repository {repo!r}"
        )
    return sorted(mutated_blobs.values())


def main(argv):
    if len(argv) == 3 and argv[1] == "mutate-bundle":
        shape = mutate_bundle(argv[2])
        print(f"mutated_bundle=ok shape={shape}")
        return 0
    if len(argv) == 4 and argv[1] == "tamper-registry":
        digests = tamper_registry(argv[2], argv[3])
        print(f"tampered_registry=ok blobs={len(digests)}")
        return 0
    print(
        "usage: tamper_fixtures.py mutate-bundle <bundle.json> | "
        "tamper-registry <registry-root> <repository>",
        file=sys.stderr,
    )
    return 2


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv))
    except FixtureError as exc:
        print(f"fixture_error: {exc}", file=sys.stderr)
        raise SystemExit(1)
