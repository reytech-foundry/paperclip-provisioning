#!/usr/bin/env python3
"""Host-free regression for tampered-mirror fixture mutation helpers."""
import hashlib
import json
import shutil
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tests"))

from tamper_fixtures import FixtureError, mutate_bundle, tamper_registry  # noqa: E402

LOCKED_BUNDLES = ROOT / "tests/fixtures/locked-bundles"
LEGACY_REGISTRY = ROOT / "tests/fixtures/cosign-legacy-registry"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_locked_legacy_bundles():
    lock = yaml.safe_load((ROOT / "components.lock.yml").read_text(encoding="utf-8"))
    for component in ("adapter", "helper"):
        prov = lock["components"][component]["provenance"]
        fixture = LOCKED_BUNDLES / prov["bundle_filename"]
        if not fixture.is_file():
            raise AssertionError(f"locked bundle fixture is missing: {fixture}")
        actual = sha256_file(fixture)
        if actual != prov["bundle_sha256"]:
            raise AssertionError(
                f"{component} bundle fixture digest {actual} does not match lock "
                f"{prov['bundle_sha256']}"
            )
        original = json.loads(fixture.read_text(encoding="utf-8"))
        if set(original) != {"base64Signature"}:
            raise AssertionError(f"{component} locked bundle is not legacy shape: {original!r}")
        if len(fixture.read_bytes()) != 118:
            raise AssertionError(f"{component} locked bundle is not the expected 118 bytes")
        with tempfile.TemporaryDirectory() as td:
            copy = Path(td) / fixture.name
            shutil.copyfile(fixture, copy)
            shape = mutate_bundle(copy)
            if shape != "legacy-base64Signature":
                raise AssertionError(f"unexpected legacy shape: {shape}")
            mutated = json.loads(copy.read_text(encoding="utf-8"))
            if set(mutated) != {"base64Signature"}:
                raise AssertionError(f"mutate_bundle changed legacy keys: {mutated!r}")
            if mutated["base64Signature"] == original["base64Signature"]:
                raise AssertionError(f"{component} legacy signature was not mutated")
            if copy.read_bytes() == fixture.read_bytes():
                raise AssertionError(f"{component} legacy bundle bytes were not written")


def test_other_bundle_shapes():
    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        sigstore = tmp / "sigstore.json"
        shutil.copyfile(
            LEGACY_REGISTRY / "blobs/8305b2f462380eea4be1995a506b950a4a33a6ead128edf3426a0abb274c1fb9",
            sigstore,
        )
        before = json.loads(sigstore.read_text(encoding="utf-8"))
        shape = mutate_bundle(sigstore)
        after = json.loads(sigstore.read_text(encoding="utf-8"))
        if shape != "sigstore-bundle-messageSignature":
            raise AssertionError(f"unexpected Sigstore bundle shape: {shape}")
        if after["messageSignature"]["signature"] == before["messageSignature"]["signature"]:
            raise AssertionError("Sigstore bundle messageSignature was not mutated")
        if after.get("verificationMaterial") != before.get("verificationMaterial"):
            raise AssertionError("Sigstore bundle verificationMaterial changed unexpectedly")

        dsse = tmp / "dsse.json"
        shutil.copyfile(
            LEGACY_REGISTRY / "blobs/894b08b7165069241443cc712b560824007cfc6973c032aa701c81b75b95ba26",
            dsse,
        )
        before = json.loads(dsse.read_text(encoding="utf-8"))
        shape = mutate_bundle(dsse)
        after = json.loads(dsse.read_text(encoding="utf-8"))
        if shape != "legacy-signatures-list":
            raise AssertionError(f"unexpected DSSE envelope shape: {shape}")
        if after["signatures"][0]["sig"] == before["signatures"][0]["sig"]:
            raise AssertionError("DSSE envelope signature was not mutated")

        sigstore_dsse = tmp / "sigstore-dsse.json"
        sigstore_dsse.write_text(
            json.dumps(
                {
                    "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
                    "dsseEnvelope": {
                        "payloadType": "application/vnd.in-toto+json",
                        "payload": "e30=",
                        "signatures": [{"sig": "MEUCIQ=="}],
                    },
                }
            ),
            encoding="utf-8",
        )
        before = json.loads(sigstore_dsse.read_text(encoding="utf-8"))
        shape = mutate_bundle(sigstore_dsse)
        after = json.loads(sigstore_dsse.read_text(encoding="utf-8"))
        if shape != "sigstore-bundle-dsseEnvelope":
            raise AssertionError(f"unexpected Sigstore DSSE shape: {shape}")
        if after["dsseEnvelope"]["signatures"][0]["sig"] == before["dsseEnvelope"]["signatures"][0]["sig"]:
            raise AssertionError("Sigstore DSSE signature was not mutated")

        unsupported = tmp / "unsupported.json"
        unsupported.write_text('{"hello":"world"}', encoding="utf-8")
        try:
            mutate_bundle(unsupported)
        except FixtureError:
            pass
        else:
            raise AssertionError("unsupported bundle shape unexpectedly succeeded")


def materialize_registry(root: Path, metadata: dict):
    blobs = root / "blobs"
    blobs.mkdir(parents=True)
    for path in (LEGACY_REGISTRY / "blobs").iterdir():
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
    return manifest_dir


def test_registry_tamper():
    metadata = json.loads((LEGACY_REGISTRY / "metadata.json").read_text(encoding="utf-8"))
    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "registry"
        manifest_dir = materialize_registry(root, metadata)
        image_digest = metadata["image_digest"].split(":", 1)[1]
        sig_manifest = json.loads(
            (manifest_dir / f"sha256-{image_digest}.sig.json").read_text(encoding="utf-8")
        )
        att_manifest = json.loads(
            (manifest_dir / f"sha256-{image_digest}.att.json").read_text(encoding="utf-8")
        )
        expected = {
            layer["digest"].split(":", 1)[1]
            for manifest in (sig_manifest, att_manifest)
            for layer in manifest["layers"]
        }
        expected.add("8305b2f462380eea4be1995a506b950a4a33a6ead128edf3426a0abb274c1fb9")
        untouched = {
            "bd7b2ffebb1cde9d4e9a86d128bf27d67c897745d7c4fd0c6f74a1fbc5eb3ac5",
            "c29be030eb989a22baf21369a32060271a87cc77bf6904e2c3119ef574a0863c",
            "da476f03d157715fa7e61d230aaa7bfe2399a09bb3d2be91d4a29441b7bb1ab5",
        }
        before = {name: (root / "blobs" / name).read_bytes() for name in expected | untouched}
        mutated = tamper_registry(root, "ghcr.io/example/fixture")
        mutated_hex = {digest.split(":", 1)[1] for digest in mutated}
        if not expected.issubset(mutated_hex):
            raise AssertionError(f"legacy .sig/.att blobs not all mutated: {mutated_hex}")
        for name in expected:
            if (root / "blobs" / name).read_bytes() == before[name]:
                raise AssertionError(f"expected signature blob unchanged: {name}")
        for name in untouched:
            if (root / "blobs" / name).read_bytes() != before[name]:
                raise AssertionError(f"non-signature image blob changed: {name}")

    with tempfile.TemporaryDirectory() as td:
        root = Path(td) / "registry"
        manifest_dir = root / "manifests" / "fixture"
        manifest_dir.mkdir(parents=True)
        (root / "blobs").mkdir()
        shutil.copyfile(
            LEGACY_REGISTRY / "blobs/bd7b2ffebb1cde9d4e9a86d128bf27d67c897745d7c4fd0c6f74a1fbc5eb3ac5",
            manifest_dir / "latest.json",
        )
        try:
            tamper_registry(root, "fixture")
        except FixtureError:
            pass
        else:
            raise AssertionError("registry without signature blobs did not fail closed")


def main():
    test_locked_legacy_bundles()
    test_other_bundle_shapes()
    test_registry_tamper()
    print("tampered_mirror_fixture_tests=pass")


if __name__ == "__main__":
    try:
        main()
    except (AssertionError, FixtureError) as exc:
        print("tampered_mirror_fixture_tests=fail: " + str(exc), file=sys.stderr)
        raise
