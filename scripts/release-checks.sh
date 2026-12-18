#!/bin/bash
# Host-independent release checks. Runs on a clean extracted archive in CI and
# on the approved remote host. Usage: RELEASE_TAG=v1.0.0 bash scripts/release-checks.sh
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
TAG=${RELEASE_TAG:-}
if [ -z "$TAG" ]; then
  echo "release_checks=fail missing RELEASE_TAG" >&2
  exit 2
fi
if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'; then
  echo "release_checks=fail invalid tag $TAG" >&2
  exit 2
fi
VERSION=${TAG#v}
LOCK_RELEASE=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open("components.lock.yml"))["release"])' 2>/dev/null || true)
if [ "$LOCK_RELEASE" != "$TAG" ]; then
  echo "release_checks=fail tag/version mismatch: tag=$TAG lock=$LOCK_RELEASE" >&2
  exit 2
fi
if ! head -n 5 CHANGELOG.md | grep -Eq "^## (\\[)?${TAG//./\\.}(\\])?([ :]|$)"; then
  echo "release_checks=fail CHANGELOG does not start with $TAG" >&2
  exit 2
fi
if [ -n "${GITHUB_SHA:-}" ] && [ -n "${SOURCE_COMMIT:-}" ] && [ "$GITHUB_SHA" != "$SOURCE_COMMIT" ]; then
  echo "release_checks=fail source mismatch: github=$GITHUB_SHA expected=$SOURCE_COMMIT" >&2
  exit 2
fi
python3 roles/podman_environment/files/validate_lock.py components.lock.yml
out=$(mktemp -d)
cleanup() { rm -rf "$out"; }
trap cleanup EXIT
build_archive() {
  local dest=$1
  mkdir -p "$dest/build/provisioning"
  tar -C "$ROOT" --exclude=.git --exclude=vault.yml --exclude=inventory.yml \
    --exclude=collections --exclude=release-check-build --exclude=.ansible --exclude='roles/geerlingguy.*' \
    --exclude='roles/nginxinc.*' --exclude='roles/middleware_automation.*' --exclude=__pycache__ --exclude='*.pyc' -cf - . \
    | tar -C "$dest/build/provisioning" -xf -
  tar --sort=name --mtime='UTC 2026-01-01' --owner=0 --group=0 --numeric-owner \
    -czf "$dest/provisioning-$VERSION.tar.gz" -C "$dest/build" provisioning
}
mkdir -p "$out/a" "$out/b"
build_archive "$out/a"
build_archive "$out/b"
if ! cmp -s "$out/a/provisioning-$VERSION.tar.gz" "$out/b/provisioning-$VERSION.tar.gz"; then
  echo "release_checks=fail archive not deterministic" >&2
  exit 2
fi
ARCHIVE="$out/a/provisioning-$VERSION.tar.gz"
mkdir -p "$out/extract"
python3 roles/podman_environment/files/safe_extract.py --archive "$ARCHIVE" --dest "$out/extract" --top provisioning --no-chown
test -f "$out/extract/provisioning/components.lock.yml"
if find "$out/extract" \( -name vault.yml -o -name inventory.yml -o -name '*.retry' -o -name '*.key' \) | grep -q .; then
  echo "release_checks=fail forbidden operator file in archive" >&2
  exit 2
fi
(cd "$out/extract/provisioning" && sh tests/run-host-free.sh)
SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
LOCK_SHA=$(sha256sum components.lock.yml | awk '{print $1}')
printf '%s  provisioning-%s.tar.gz\n' "$SHA" "$VERSION" > "$out/SHA256SUMS"
python3 - "$out" "$TAG" "$VERSION" "$SHA" "$LOCK_SHA" <<'PY'
import json, sys
out, tag, version, archive_sha, lock_sha = sys.argv[1:]
doc = {
  "schema": "paperclip-provisioning-release-manifest/v1",
  "release": tag,
  "version": version,
  "archive": {"filename": f"provisioning-{version}.tar.gz", "sha256": archive_sha},
  "components_lock_sha256": lock_sha,
  "source_commit": __import__("os").environ.get("SOURCE_COMMIT", ""),
}
open(out + "/release-manifest.json", "w", encoding="utf-8").write(json.dumps(doc, indent=2, sort_keys=True) + "\n")
PY
echo "release_archive_sha256=$SHA"
echo "release_checks=pass tag=$TAG"
