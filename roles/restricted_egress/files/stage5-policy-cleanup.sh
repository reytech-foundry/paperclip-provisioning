#!/usr/bin/env bash
# ExecStopPost cleanup for paperclip-h4-policy.service (L4).
# Deletes only the exact plan-owned table when its version comment matches, so a
# semantic gate failure after load does not leave a partially-enforced table.
# Never flushes the ruleset and never touches another table.
set -uo pipefail

TABLE="paperclip_restricted_egress"
VERSION="paperclip-egress-v1"
SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
STATE_HELPER="$SCRIPT_DIR/stage5_nft_state.py"

# A normal `systemctl stop` during rollback is handled by stage5-rollback.sh;
# only clean up after a failed start/verify so the table does not linger in a
# partially-enforced state (L4).
if [[ "${SERVICE_RESULT:-success}" == "success" ]]; then
  echo "policy_table_cleanup=skipped reason=normal-stop"
  exit 0
fi
[[ "$(id -u)" -eq 0 ]] || { echo "policy_table_cleanup=skipped reason=not-root"; exit 0; }
command -v nft >/dev/null 2>&1 || { echo "policy_table_cleanup=skipped reason=nft-unavailable"; exit 0; }

listing=$(mktemp)
trap 'rm -f "$listing"' EXIT
if nft list table inet "$TABLE" >"$listing" 2>/dev/null; then
  if python3 "$STATE_HELPER" table-version --listing "$listing" --version "$VERSION" >/dev/null 2>&1; then
    nft delete table inet "$TABLE"
    echo "policy_table_cleanup=deleted"
  else
    echo "policy_table_cleanup=deferred reason=table-is-not-plan-owned"
  fi
else
  echo "policy_table_cleanup=absent"
fi
exit 0
