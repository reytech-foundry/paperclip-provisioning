#!/usr/bin/env bash
# Render the restricted egress nftables template. No netfilter access.
#
#   render-nft.sh --check [--vars FILE] [--template FILE]
#   sudo render-nft.sh --apply [--vars FILE] [--template FILE]
#
# --check prints the rendered ruleset to stdout and its sha256.
# --apply writes /etc/paperclip-egress/paperclip-sandbox.nft as root:root 0640.
# PC_EGRESS_CONF_DIR overrides /etc/paperclip-egress (offline test tree only).
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
TEMPLATE="$SCRIPT_DIR/paperclip-sandbox.nft.in"
CONF="${PC_EGRESS_CONF_DIR:-/etc/paperclip-egress}"
VARS_FILE="$CONF/vars.env"
OUTPUT="$CONF/paperclip-sandbox.nft"
MODE=""
PROXY_USER=""

usage() {
  sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) MODE="check" ;;
    --apply) MODE="apply" ;;
    --vars) VARS_FILE="${2:?}"; shift ;;
    --template) TEMPLATE="${2:?}"; shift ;;
    --proxy-user) PROXY_USER="${2:?}"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[[ -n "$MODE" ]] || { usage >&2; exit 2; }
[[ -r "$TEMPLATE" ]] || { echo "template not readable: $TEMPLATE" >&2; exit 2; }
[[ -r "$VARS_FILE" ]] || { echo "vars file not readable: $VARS_FILE" >&2; exit 2; }

if [[ "$MODE" == "check" ]]; then
  rendered=$(mktemp)
  trap 'rm -f "$rendered"' EXIT
  extra=()
  [[ -n "$PROXY_USER" ]] && extra=(--proxy-user "$PROXY_USER")
  python3 "$SCRIPT_DIR/render_nft.py" \
    --template "$TEMPLATE" --vars "$VARS_FILE" --output "$rendered" "${extra[@]}" >/dev/null
  sha=$(sha256sum "$rendered" | awk '{print $1}')
  cat "$rendered"
  echo "---"
  echo "render_mode=check"
  echo "rendered_bytes=$(wc -c < "$rendered")"
  echo "rendered_sha256=$sha"
  echo "netfilter_touched=no"
  exit 0
fi

[[ "$(id -u)" -eq 0 ]] || { echo "render --apply must run as root" >&2; exit 1; }

tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
python3 "$SCRIPT_DIR/render_nft.py" \
  --template "$TEMPLATE" --vars "$VARS_FILE" --output "$tmp" \
  --proxy-user "${PROXY_USER:-paperclip-egress}"

if grep -q '@[A-Z0-9_]*@' "$tmp"; then
  echo "render refused: unrendered tokens remain" >&2
  exit 2
fi

outdir=$(dirname "$OUTPUT")
[[ -d "$outdir" ]] || install -d -o root -g root -m 0755 "$outdir"
install -o root -g root -m 0640 "$tmp" "$OUTPUT"
sha=$(sha256sum "$OUTPUT" | awk '{print $1}')
echo "render_mode=apply"
echo "rendered_path=$OUTPUT"
echo "rendered_owner=root:root"
echo "rendered_mode=0640"
echo "rendered_sha256=$sha"
echo "netfilter_touched=no"
