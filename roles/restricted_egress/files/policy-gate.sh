#!/usr/bin/env bash
# Fail-closed pre-start gate for the restricted_egress profile.
#
#   policy-gate.sh --profile restricted_egress
#   policy-gate.sh --profile none
#   policy-gate.sh --profile restricted_egress --offline-fixture   # tests only
#
# Exit 0 only when the plan-owned table is present and every invariant holds,
# or when the profile is `none` (no network, no policy required).
# Exit 78 for missing/tampered policy. The adapter must abort workload creation
# on 78 and return `restricted_egress_policy_missing`.
#
# The gate also pins host facts: live set elements must equal the root-owned
# vars file and the `meta skuid` rule must equal the expected proxy UID. A
# missing/unreadable vars file or unresolvable UID exits 78 (M1 residual).
#   --vars PATH                 default /etc/paperclip-egress/vars.env
#   --proxy-user NAME           default paperclip-egress
#   --expected-proxy-uid UID    exact numeric UID (preferred; skips pwd)
#
# Offline fixture hooks are disabled unless BOTH the explicit --offline-fixture
# flag and PC_EGRESS_OFFLINE_TESTS=1 are present (L1). The production invocation in
# adapter/INTEGRATION.md never passes either, so an injected
# PC_EGRESS_NFT_TEXT_FILE/PC_EGRESS_NFT_JSON_FILE is refused, not honored.
#
# The live read needs CAP_NET_ADMIN. An unprivileged caller gets exit 78; use a
# root-owned verifier/helper for the live gate (L6).
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TABLE="paperclip_restricted_egress"
PROFILE="restricted_egress"
OFFLINE=0
VARS="${PC_EGRESS_VARS_FILE:-/etc/paperclip-egress/vars.env}"
PROXY_USER="paperclip-egress"
EXPECTED_UID=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --profile) PROFILE="${2:?}"; shift ;;
    --offline-fixture) OFFLINE=1 ;;
    --vars) VARS="${2:?}"; shift ;;
    --proxy-user) PROXY_USER="${2:?}"; shift ;;
    --expected-proxy-uid) EXPECTED_UID="${2:?}"; shift ;;
    -h|--help) sed -n '2,28p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

fail() {
  echo "restricted_egress_policy=missing"
  echo "reason=$1"
  echo "gate=fail"
  exit 78
}

case "$PROFILE" in
  none)
    echo "restricted_egress_policy=not_required"
    echo "profile=none"
    echo "gate=pass"
    exit 0
    ;;
  restricted_egress) ;;
  *) fail "unknown-profile" ;;
esac

run_check() {
  local format="$1" file="$2"
  local args=(--format "$format" --file "$file" --vars "$VARS")
  if [[ -n "$EXPECTED_UID" ]]; then
    args+=(--expected-proxy-uid "$EXPECTED_UID")
  else
    args+=(--proxy-user "$PROXY_USER")
  fi
  python3 "$SCRIPT_DIR/check_policy.py" "${args[@]}"
}

if [[ "$OFFLINE" -eq 1 ]]; then
  if [[ "${PC_EGRESS_OFFLINE_TESTS:-}" != "1" ]]; then
    echo "offline fixture requested without PC_EGRESS_OFFLINE_TESTS=1" >&2
    exit 2
  fi
  if [[ -n "${PC_EGRESS_NFT_TEXT_FILE:-}" ]]; then
    run_check text "$PC_EGRESS_NFT_TEXT_FILE"
    exit $?
  fi
  if [[ -n "${PC_EGRESS_NFT_JSON_FILE:-}" ]]; then
    run_check json "$PC_EGRESS_NFT_JSON_FILE"
    exit $?
  fi
  echo "offline fixture requested but no fixture path is set" >&2
  exit 2
fi

# A fixture path in the environment without the explicit offline flag is a
# substitution attempt; fail closed instead of validating a static file.
if [[ -n "${PC_EGRESS_NFT_TEXT_FILE:-}" || -n "${PC_EGRESS_NFT_JSON_FILE:-}" ]]; then
  fail "fixture-env-without-offline-flag"
fi

[[ "$(id -u)" -eq 0 ]] || fail "insufficient-privilege"

command -v nft >/dev/null 2>&1 || fail "nft-unavailable"

tmp_text=$(mktemp)
trap 'rm -f "$tmp_text"' EXIT

# The production gate uses the text listing, which is what check_policy.py
# validates exhaustively. A JSON-only fallback would need the same exact rule
# comparison and risks a weaker check, so an unreadable text listing fails
# closed instead.
if nft list table inet "$TABLE" >"$tmp_text" 2>/dev/null; then
  run_check text "$tmp_text"
  exit $?
fi

echo "restricted_egress_policy=missing"
echo "table=inet $TABLE"
echo "gate=fail"
exit 78
