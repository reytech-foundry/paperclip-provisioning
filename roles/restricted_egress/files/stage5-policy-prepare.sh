#!/usr/bin/env bash
# ExecStartPre reload helper for paperclip-h4-policy.service (security review B3).
#
# `nft -f` fails with "File exists" when the plan-owned table is already loaded,
# and a normal restart leaves it in place (ExecStopPost cleanup is skipped for
# SERVICE_RESULT=success). Delete ONLY the plan-owned table when its exact
# table-level version comment matches, so the following `nft -f` can recreate
# it. Never flushes the ruleset and never touches another table; a table whose
# comment does not match fails closed.
set -euo pipefail

TABLE="paperclip_restricted_egress"
VERSION="paperclip-egress-v1"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
STATE_HELPER="$SCRIPT_DIR/stage5_nft_state.py"

command -v nft >/dev/null 2>&1 || {
  echo "policy_table_prepare=failed reason=nft-unavailable" >&2
  exit 1
}

listing=$(mktemp)
trap 'rm -f "$listing"' EXIT

if ! nft list table inet "$TABLE" >"$listing" 2>/dev/null; then
  echo "policy_table_prepare=absent"
  exit 0
fi

if python3 "$STATE_HELPER" table-version --listing "$listing" --version "$VERSION" >/dev/null 2>&1; then
  nft delete table inet "$TABLE"
  echo "policy_table_prepare=deleted"
else
  echo "policy_table_prepare=failed reason=table-is-not-plan-owned" >&2
  exit 1
fi
