#!/bin/bash
# Qualification-only negative tests for tampered component/provenance inputs.
# Run only on the approved remote Ubuntu 24.04 amd64 target with the ignored
# test inventory and a local verified mirror/registry fixture. It never runs
# as part of host-free CI.
#
# Fixture layout contract:
#   MIRROR_DIR: flat directory containing the exact locked archive and
#     provenance bundle filenames from components.lock.yml (adapter/helper
#     <archive filename> and <provenance.bundle_filename>).
#   REGISTRY_SRC:
#     blobs/<sha256-hex>                 raw OCI blobs keyed by digest hex
#     manifests/<safe-repo>/<name>.json  manifest JSON, where safe-repo replaces
#                                        "/" with "_" and keeps tag/digest names
#                                        such as sha256-<hex>.sig.json and
#                                        sha256-<hex>.att.json
#     subjects.json                      optional referrers index for the local
#                                        fixture server (case 5 overwrites it)
#   Locked .sigstore.json bundles are legacy {"base64Signature":"..."} JSON;
#   newer messageSignature, DSSE envelope and legacy signatures-list bundles
#   are also accepted by tests/tamper_fixtures.py.
set -euo pipefail

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
WORK=${WORK:-$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd)}
INVENTORY=${INVENTORY:-$WORK/inventory.yml}
VAULT_PASSWORD_FILE=${VAULT_PASSWORD_FILE:-}
MIRROR_DIR=${MIRROR_DIR:?set MIRROR_DIR to the verified test mirror directory}
REGISTRY_SRC=${REGISTRY_SRC:?set REGISTRY_SRC to the local OCI registry fixture root}
REGISTRY_SERVER=${REGISTRY_SERVER:?set REGISTRY_SERVER to the local OCI registry fixture server script}
EVIDENCE_DIR=${EVIDENCE_DIR:-$WORK/../evidence/tamper}
GOOD_REGISTRY_PORT=${GOOD_REGISTRY_PORT:-5005}
BAD_REGISTRY_PORT=${BAD_REGISTRY_PORT:-5006}
STAGE_BASE=${STAGE_BASE:-/tmp/paperclip-tamper-test}
ANSIBLE_PLAYBOOK=${ANSIBLE_PLAYBOOK:-ansible-playbook}
INSTALLED_STATE=${INSTALLED_STATE:-/opt/paperclip-provisioning/1.0.0/installed-state.json}
INSTALLED_ROOT=${INSTALLED_ROOT:-/opt/paperclip-provisioning/1.0.0}
LOCK_FILE=${LOCK_FILE:-$WORK/components.lock.yml}
TAMPER_HELPER=${TAMPER_HELPER:-$SCRIPT_DIR/tamper_fixtures.py}
ADAPTER_NAME=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["components"]["adapter"]["archive"]["filename"])' "$LOCK_FILE")
ADAPTER_BUNDLE=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["components"]["adapter"]["provenance"]["bundle_filename"])' "$LOCK_FILE")
HELPER_NAME=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["components"]["helper"]["archive"]["filename"])' "$LOCK_FILE")
HELPER_BUNDLE=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["components"]["helper"]["provenance"]["bundle_filename"])' "$LOCK_FILE")
IMAGE_REPO=$(python3 -c 'import sys,yaml; print(yaml.safe_load(open(sys.argv[1]))["components"]["adapter"]["runtime_image"]["repository"])' "$LOCK_FILE")

mkdir -p "$EVIDENCE_DIR"
BASE=$(mktemp -d "${STAGE_BASE}.XXXXXX")
regpid=""
cleanup_reg() {
  if [ -n "$regpid" ]; then
    kill "$regpid" 2>/dev/null || true
    wait "$regpid" 2>/dev/null || true
    regpid=""
  fi
}
cleanup() {
  cleanup_reg
  rm -rf "$BASE" 2>/dev/null || sudo -n rm -rf "$BASE" 2>/dev/null || true
}
trap cleanup EXIT

if [ ! -f /usr/bin/cosign ] && ! command -v cosign >/dev/null 2>&1; then
  echo "cosign is required on the qualification target" >&2
  exit 1
fi

PRE_STATE=$(sha256sum "$INSTALLED_STATE")
PRE_TREE=$(find "$INSTALLED_ROOT" -maxdepth 2 -type f -printf "%p %s %T@\n" | sort | sha256sum)

mutate_bundle() {
  python3 "$TAMPER_HELPER" mutate-bundle "$1"
}

flip_byte() {
  python3 - "$1" <<'PY'
import sys
path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[100] ^= 0x01
open(path, "wb").write(data)
PY
}

start_registry() {
  local dir="$1" port="$2"
  cleanup_reg
  nohup python3 "$REGISTRY_SERVER" "$dir" "$port" >"$BASE/registry-$port.log" 2>&1 &
  regpid=$!
  for _ in $(seq 1 50); do
    if curl -fsS "http://127.0.0.1:$port/v2/" >/dev/null 2>&1; then
      return 0
    fi
    sleep 0.1
  done
  echo "registry fixture on port $port did not start" >&2
  exit 1
}

run_case() {
  local name="$1" mirror="$2" registry_port="$3" expected_task="$4"
  local log="$EVIDENCE_DIR/$name.log"
  local stage="$BASE/stage-$name"
  local args=(-i "$INVENTORY" "$SCRIPT_DIR/tampered-mirror-play.yml")
  if [ -n "$VAULT_PASSWORD_FILE" ]; then
    args+=(--vault-password-file "$VAULT_PASSWORD_FILE")
  fi
  args+=(
    -e "component_mirror_base_url=file://$mirror"
    -e "runtime_image_registry_mirror=127.0.0.1:$registry_port"
    -e "podman_environment_stage_root=$stage"
    -e "podman_environment_service_user=tamper-probe-no-such-user"
  )
  set +e
  (cd "$WORK" && "$ANSIBLE_PLAYBOOK" "${args[@]}") >"$log" 2>&1
  local rc=$?
  set -e
  if [ "$rc" -eq 0 ]; then
    echo "FAIL $name: tampered mirror unexpectedly succeeded" >&2
    exit 1
  fi
  if ! grep -Eq "^TASK \[[^]]*${expected_task// /[ ]}" "$log"; then
    echo "FAIL $name: expected failing task not reached: $expected_task" >&2
    tail -30 "$log" >&2
    exit 1
  fi
  local forbidden
  for forbidden in \
    "Safely extract the adapter plugin archive" \
    "Run the packaged worker-load verifier" \
    "Configure a controlled registry mirror" \
    "Pull the runtime image by digest" \
    "Verify the helper inventory inside the runtime image" \
    "Install, enable, configure, probe and bind the Podman environment in Paperclip"; do
    if grep -Fq "$forbidden" "$log"; then
      echo "FAIL $name: reached forbidden task: $forbidden" >&2
      exit 1
    fi
  done
  echo "PASS $name rc=$rc task=[$expected_task]"
}

# 1. Adapter release archive checksum mismatch.
cp -a "$MIRROR_DIR" "$BASE/m-adapter-archive"
flip_byte "$BASE/m-adapter-archive/$ADAPTER_NAME"
run_case adapter_archive_tamper "$BASE/m-adapter-archive" "$GOOD_REGISTRY_PORT" "Stage the adapter release archive with checksum verification"

# 2. Adapter provenance bundle signature tamper.
cp -a "$MIRROR_DIR" "$BASE/m-adapter-bundle"
mutate_bundle "$BASE/m-adapter-bundle/$ADAPTER_BUNDLE"
run_case adapter_provenance_tamper "$BASE/m-adapter-bundle" "$GOOD_REGISTRY_PORT" "Verify adapter archive provenance with cosign before extraction"

# 3. Helper release archive checksum mismatch.
cp -a "$MIRROR_DIR" "$BASE/m-helper-archive"
flip_byte "$BASE/m-helper-archive/$HELPER_NAME"
run_case helper_archive_tamper "$BASE/m-helper-archive" "$GOOD_REGISTRY_PORT" "Stage the helper release archive with checksum verification"

# 4. Helper provenance bundle signature tamper.
cp -a "$MIRROR_DIR" "$BASE/m-helper-bundle"
mutate_bundle "$BASE/m-helper-bundle/$HELPER_BUNDLE"
run_case helper_provenance_tamper "$BASE/m-helper-bundle" "$GOOD_REGISTRY_PORT" "Verify helper provenance bundle with cosign before image use"

# 5. Runtime image registry has no signature/provenance referrers.
cp -a "$REGISTRY_SRC" "$BASE/reg-nosig"
printf '{}\n' >"$BASE/reg-nosig/subjects.json"
start_registry "$BASE/reg-nosig" "$BAD_REGISTRY_PORT"
run_case runtime_image_missing_signature "$MIRROR_DIR" "$BAD_REGISTRY_PORT" "Verify the runtime image signature and provenance with cosign"

# 6. Runtime image legacy .sig/.att tag signature/attestation blobs tampered
#    (plus any artifactType bundle v0.3 referrer blob). Fails if none mutated.
cp -a "$REGISTRY_SRC" "$BASE/reg-badsig"
python3 "$TAMPER_HELPER" tamper-registry "$BASE/reg-badsig" "$IMAGE_REPO"
start_registry "$BASE/reg-badsig" "$BAD_REGISTRY_PORT"
run_case runtime_image_tampered_signature "$MIRROR_DIR" "$BAD_REGISTRY_PORT" "Verify the runtime image signature and provenance with cosign"
cleanup_reg

POST_STATE=$(sha256sum "$INSTALLED_STATE")
POST_TREE=$(find "$INSTALLED_ROOT" -maxdepth 2 -type f -printf "%p %s %T@\n" | sort | sha256sum)
if [ "$PRE_STATE" != "$POST_STATE" ] || [ "$PRE_TREE" != "$POST_TREE" ]; then
  echo "FAIL: installed state changed during tampered-mirror tests" >&2
  exit 1
fi
echo "installed_state_unchanged=pass"
echo "tampered_mirror_tests=pass"
