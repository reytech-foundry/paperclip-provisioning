#!/bin/bash
# Host-independent release checks. Builds and verifies the deterministic
# provisioning archive, its in-archive lock and extracted archive. Usage:
#   RELEASE_TAG=v1.0.0 bash scripts/release-checks.sh
set -euo pipefail
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT"
TAG=${RELEASE_TAG:-}
if [ -z "$TAG" ]; then
  echo "release_checks=fail missing RELEASE_TAG" >&2
  exit 2
fi
if ! printf '%s' "$TAG" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "release_checks=fail invalid tag $TAG" >&2
  exit 2
fi
VERSION=${TAG#v}
SRC=${SOURCE_COMMIT:-$(git rev-parse HEAD 2>/dev/null || true)}
if ! printf '%s' "$SRC" | grep -Eq '^[0-9a-f]{40}$'; then
  echo "release_checks=fail missing full SOURCE_COMMIT" >&2
  exit 2
fi
SHORT=${SRC:0:12}
python3 .github/scripts/provisioning_release.py assert-state \
  --repo-root "$ROOT" --version "$VERSION" --tag "$TAG" \
  --source-sha "$SRC" --short-sha "$SHORT"
out=$(mktemp -d)
extract=$(mktemp -d)
cleanup() { rm -rf "$out" "$extract"; }
trap cleanup EXIT
python3 .github/scripts/provisioning_release.py package \
  --repo-root "$ROOT" --out "$out" --version "$VERSION" --tag "$TAG" \
  --source-sha "$SRC" --short-sha "$SHORT"
python3 .github/scripts/provisioning_release.py verify-assets \
  --repo-root "$ROOT" --out "$out" --version "$VERSION" --tag "$TAG"
ARCHIVE="$out/paperclip-provisioning-${VERSION}.tar.gz"
python3 roles/podman_environment/files/safe_extract.py \
  --archive "$ARCHIVE" --dest "$extract" --top provisioning --no-chown
test -f "$extract/provisioning/components.lock.yml"
test -f "$extract/provisioning/release/paperclip-podman-adapter-cosign.pub"
test -f "$extract/provisioning/release/keycloak-mcp-helper-cosign.pub"
if find "$extract" \( -name vault.yml -o -name inventory.yml -o -name password.txt -o -name '*.retry' -o -name '*.key' -o -name '.git' \) | grep -q .; then
  echo "release_checks=fail forbidden operator file in archive" >&2
  exit 2
fi
(cd "$extract/provisioning" && python3 scripts/publication_tree_scan.py --root .)
(cd "$extract/provisioning" && RELEASE_CHECK_EXTRACTED=1 sh tests/run-host-free.sh)
SHA=$(sha256sum "$ARCHIVE" | awk '{print $1}')
printf 'release_archive_sha256=%s\n' "$SHA"
echo "release_checks=pass tag=$TAG"
