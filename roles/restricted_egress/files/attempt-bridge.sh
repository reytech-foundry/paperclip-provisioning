#!/usr/bin/env bash
# SPDX-License-Identifier: MIT-0
#
# Per-attempt host-netns bridge helper for the restricted egress
# `restricted_egress` profile.
#
# The unprivileged Paperclip adapter invokes this exact command through its
# configured `elevation` prefix (for example `sudo -n`):
#
#   attempt-bridge.sh create  --bridge pc-eg-<id> --subnet <CIDR> --gateway <IP> [--mode netns]
#   attempt-bridge.sh check   --bridge pc-eg-<id> --subnet <CIDR> --gateway <IP> [--mode netns]
#   attempt-bridge.sh destroy --bridge pc-eg-<id> --subnet <CIDR> --gateway <IP> [--mode netns]
#   attempt-bridge.sh podman  --netns pc-eg-<id> -- <podman args...>
#   attempt-bridge.sh token   --bridge pc-eg-<id> --subnet <CIDR> --gateway <IP> \
#                             --ttl <seconds> | --revoke
#
# `token` is the only path the adapter uses to touch the per-attempt proxy
# token store. It pins the store path (`TOKEN_FILE`) and the reviewed
# `register_token.py` helper so the adapter never runs the Python helper with
# workload-controlled paths. Exit/stdio is exactly the helper's, so
# `proxy_token=<opaque>` on stdout is preserved for the caller.
#
# `--mode netns` (the default, and the only mode that works with rootless
# Podman on this host) additionally creates one disposable network namespace
# named after the bridge, a veth pair with the host end on the bridge and the
# peer in that namespace, and assigns the workload address (gateway + 1) inside
# the namespace. The container must then be created and started with
# `--network=host` through the `podman` subcommand, which runs
# `nsenter --net=/run/netns/<bridge> setpriv --reuid <service-user> podman ...`.
# That is the netns attach mechanism: the workload shares the disposable namespace,
# not the real host network namespace.
#
# `--mode bridge_name` keeps the pre-amendment behavior (bridge only, container
# attached with `--network pc-eg-<id>`); it is retained for tests only, because
# rootless Podman cannot see a host-netns bridge by name.
#
# It is the only new root surface for controlled egress. It:
#   - creates exactly one bridge named --bridge, adds the reviewed --gateway
#     address to it, and brings it up;
#   - in netns mode, creates exactly one netns and veth pair for that bridge;
#   - starts `allowlist-proxy.service` after the bridge is up and requires it
#     active (the singleton proxy binds the fixed gateway);
#   - on destroy stops the proxy first and removes only that exact bridge,
#     veth, and namespace;
#   - never touches nftables, other interfaces, other systemd units,
#     systemd enablement, packages, or routing policy;
#   - installs no default route and no NAT; refuses to reuse an existing
#     pc-eg-* bridge so attempts serialize on the single fixed gateway.
#
# `plan` and `check` are read-only and need no root; they print the exact
# effect or verify an existing bridge. Exit codes: 0 success; 1 failed;
# 2 usage; 3 refusal.

set -uo pipefail

IP_BIN="${ATTEMPT_BRIDGE_IP_BIN:-/sbin/ip}"
[ -x "$IP_BIN" ] || IP_BIN="$(command -v ip || printf '%s' "$IP_BIN")"
SYSTEMCTL_BIN="${ATTEMPT_BRIDGE_SYSTEMCTL:-/usr/bin/systemctl}"
[ -x "$SYSTEMCTL_BIN" ] || SYSTEMCTL_BIN="$(command -v systemctl || printf '%s' "$SYSTEMCTL_BIN")"
PYTHON_BIN="${ATTEMPT_BRIDGE_PYTHON:-/usr/bin/python3}"
[ -x "$PYTHON_BIN" ] || PYTHON_BIN="$(command -v python3 || printf '%s' "$PYTHON_BIN")"
NSENTER_BIN="${ATTEMPT_BRIDGE_NSENTER:-nsenter}"
SETPRIV_BIN="${ATTEMPT_BRIDGE_SETPRIV:-setpriv}"
PODMAN_BIN="${ATTEMPT_BRIDGE_PODMAN:-/usr/bin/podman}"
SERVICE_USER="${ATTEMPT_BRIDGE_SERVICE_USER:-paperclip}"
NETNS_DIR="${ATTEMPT_BRIDGE_NETNS_DIR:-/run/netns}"
TOKEN_HELPER="${ATTEMPT_BRIDGE_TOKEN_HELPER:-/usr/local/lib/paperclip-egress/register_token.py}"
TOKEN_FILE="${ATTEMPT_BRIDGE_TOKEN_FILE:-/etc/paperclip-egress/proxy-tokens.json}"
PROXY_UNIT="allowlist-proxy.service"
BRIDGE_RE='^pc-eg-[a-f0-9]{8}$'
NETNS_RE='^pc-eg-[A-Fa-f0-9]{8}$'

SUBCMD=""
BRIDGE=""
SUBNET=""
GATEWAY=""
MODE="netns"
NETNS=""
TTL=""
REVOKE=0
PODMAN_PATH="$PODMAN_BIN"
REST=()

usage() {
	sed -n '2,50p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
}

refuse() { printf 'bridge_helper_refusal=%s\n' "$1"; exit 3; }
fail() { printf 'bridge_helper=%s\n' "$1"; exit 1; }

while [ "$#" -gt 0 ]; do
	case "$1" in
		plan | check | create | destroy | podman | token) SUBCMD="$1"; shift ;;
		--bridge) BRIDGE="${2:?}"; shift 2 ;;
		--bridge=*) BRIDGE="${1#*=}"; shift ;;
		--subnet) SUBNET="${2:?}"; shift 2 ;;
		--subnet=*) SUBNET="${1#*=}"; shift ;;
		--gateway) GATEWAY="${2:?}"; shift 2 ;;
		--gateway=*) GATEWAY="${1#*=}"; shift ;;
		--mode) MODE="${2:?}"; shift 2 ;;
		--mode=*) MODE="${1#*=}"; shift ;;
		--netns) NETNS="${2:?}"; shift 2 ;;
		--netns=*) NETNS="${1#*=}"; shift ;;
		--podman) PODMAN_PATH="${2:?}"; shift 2 ;;
		--podman=*) PODMAN_PATH="${1#*=}"; shift ;;
		--ttl) TTL="${2:?}"; shift 2 ;;
		--ttl=*) TTL="${1#*=}"; shift ;;
		--revoke) REVOKE=1; shift ;;
		--) shift; REST=("$@"); break ;;
		-h | --help) usage; exit 0 ;;
		*) refuse "unknown_argument:$1" ;;
	esac
done

[ -n "$SUBCMD" ] || { usage >&2; exit 2; }

case "$MODE" in
	netns | bridge_name) : ;;
	*) refuse "mode_invalid" ;;
esac

# The `podman` passthrough is a separate, narrower command: it only enters one
# existing per-attempt namespace and executes the reviewed podman binary as the
# service user. It never accepts an arbitrary binary.
if [ "$SUBCMD" = "podman" ]; then
	[ -n "$NETNS" ] || refuse "netns_required"
	[[ "$NETNS" =~ $NETNS_RE ]] || refuse "netns_name_invalid"
	[ -e "$NETNS_DIR/$NETNS" ] || refuse "netns_absent"
	[ -n "$PODMAN_PATH" ] || refuse "podman_required"
	case "$PODMAN_PATH" in
		/*) : ;;
		*) refuse "podman_path_must_be_absolute" ;;
	esac
	[ -x "$PODMAN_PATH" ] || refuse "podman_not_executable"
	[ "${#REST[@]}" -gt 0 ] || refuse "podman_args_required"
	[ "$(id -u)" -eq 0 ] || refuse "root_required"
	command -v "$NSENTER_BIN" >/dev/null 2>&1 || refuse "nsenter_missing"
	command -v "$SETPRIV_BIN" >/dev/null 2>&1 || refuse "setpriv_missing"
	SVC_UID="$(id -u "$SERVICE_USER" 2>/dev/null)" || refuse "service_user_unknown"
	SVC_GID="$(id -g "$SERVICE_USER" 2>/dev/null)" || refuse "service_user_unknown"
	[ -n "$SVC_UID" ] && [ -n "$SVC_GID" ] || refuse "service_user_unknown"
	exec "$NSENTER_BIN" --net="$NETNS_DIR/$NETNS" -- \
		"$SETPRIV_BIN" --reuid "$SVC_UID" --regid "$SVC_GID" --init-groups -- \
		env USER="$SERVICE_USER" LOGNAME="$SERVICE_USER" \
		HOME="/home/$SERVICE_USER" \
		XDG_RUNTIME_DIR="/run/$SERVICE_USER" \
		TMPDIR=/tmp \
		PATH="$PATH" \
		"$PODMAN_PATH" "${REST[@]}"
fi

[ -n "$BRIDGE" ] || refuse "bridge_required"
[ -n "$SUBNET" ] || refuse "subnet_required"
[ -n "$GATEWAY" ] || refuse "gateway_required"

# The name is the adapter's derived `pc-eg-<8 hex>`; the Linux interface cap is
# 15 bytes. Anything else, especially management interface names, is refused.
validate() {
	if [[ ! "$BRIDGE" =~ $BRIDGE_RE ]]; then
		refuse "bridge_name_invalid"
	fi
	[ "${#BRIDGE}" -le 15 ] || refuse "bridge_name_too_long"
	[ "$BRIDGE" != "pc-eg-" ] || refuse "bridge_name_invalid"

	WORKLOAD="$(
		ATTEMPT_V_BRIDGE="$BRIDGE" ATTEMPT_V_SUBNET="$SUBNET" ATTEMPT_V_GATEWAY="$GATEWAY" \
		"$PYTHON_BIN" - <<'PY'
import ipaddress, os
bridge = os.environ["ATTEMPT_V_BRIDGE"]
if not bridge.startswith("pc-eg-"):
    raise SystemExit(1)
subnet = ipaddress.ip_network(os.environ["ATTEMPT_V_SUBNET"], strict=True)
if subnet.version != 4 or not (16 <= subnet.prefixlen <= 29):
    raise SystemExit(1)
gateway = ipaddress.ip_address(os.environ["ATTEMPT_V_GATEWAY"])
if gateway.version != 4 or gateway not in subnet:
    raise SystemExit(1)
if gateway in (subnet.network_address, subnet.broadcast_address):
    raise SystemExit(1)
workload = gateway + 1
if workload not in subnet or workload in (subnet.network_address, subnet.broadcast_address):
    raise SystemExit(1)
print(workload)
PY
	)" || refuse "address_shape_invalid"
	[ -n "$WORKLOAD" ] || refuse "address_shape_invalid"

	HEX="${BRIDGE#pc-eg-}"
	VETH_HOST="vh$HEX"
	VETH_PEER="vp$HEX"
	[ "${#VETH_HOST}" -le 15 ] || refuse "bridge_name_too_long"
	[ "${#VETH_PEER}" -le 15 ] || refuse "bridge_name_too_long"
}

validate

prefix_len() { printf '%s' "${SUBNET#*/}"; }

bridge_exists() { "$IP_BIN" link show "$1" >/dev/null 2>&1; }
veth_exists() { "$IP_BIN" link show "$1" >/dev/null 2>&1; }
netns_exists() { [ -e "$NETNS_DIR/$1" ]; }

# Remove one exact link tolerantly and verify it is gone. A namespace deletion
# also removes its veth pair, so a delete can race with our existence check:
# ENODEV after the device vanished is success, not a cleanup failure. Retry a
# bounded number of times for a transient busy/ENODEV state.
remove_link() {
	local name=$1 attempt
	for attempt in 1 2 3 4 5 6 7 8 9 10; do
		"$IP_BIN" link show "$name" >/dev/null 2>&1 || return 0
		"$IP_BIN" link del "$name" >/dev/null 2>&1 || true
		"$IP_BIN" link show "$name" >/dev/null 2>&1 || return 0
		sleep 0.1
	done
	return 1
}

# Remove one exact named namespace tolerantly. The namespace can briefly stay
# reference-busy while a killed workload exits; retry instead of aborting and
# stranding the bridge.
remove_netns() {
	local attempt
	for attempt in 1 2 3 4 5 6 7 8 9 10; do
		[ -e "$NETNS_DIR/$BRIDGE" ] || return 0
		"$IP_BIN" netns del "$BRIDGE" >/dev/null 2>&1 || true
		[ -e "$NETNS_DIR/$BRIDGE" ] || return 0
		sleep 0.1
	done
	return 1
}

gateway_in_use_elsewhere() {
	# Refuse if the fixed gateway address is already assigned to any interface
	# other than the target bridge. Prevents a second concurrent attempt.
	"$IP_BIN" -o -4 addr show 2>/dev/null |
		awk -v gw="$GATEWAY" -v want="$BRIDGE" '
			$2 == want { next }
			{
				for (i = 1; i <= NF; i++) {
					if ($i == "inet") {
						split($(i + 1), a, "/");
						if (a[1] == gw) { found = 1 }
					}
				}
			}
			END { exit(found ? 0 : 1) }
		'
}

any_other_attempt_bridge() {
	# Serialize: at most one pc-eg-* bridge exists at a time.
	"$IP_BIN" -o link show 2>/dev/null |
		awk -v want="$BRIDGE" '
			$2 ~ /^pc-eg-/ && $2 != want { print $2; found = 1 }
			END { exit(found ? 0 : 1) }
		'
}

bridge_has_no_default() {
	# A bridge must not carry a default route (internal, no egress).
	local v4 v6
	v4=$("$IP_BIN" route show default dev "$BRIDGE" 2>/dev/null)
	v6=$("$IP_BIN" -6 route show default dev "$BRIDGE" 2>/dev/null)
	[ -z "${v4//[$'\t\r\n ']/}" ] && [ -z "${v6//[$'\t\r\n ']/}" ]
}

workload_path_ok() {
	"$IP_BIN" netns exec "$BRIDGE" "$IP_BIN" -o -4 addr show dev "$VETH_PEER" 2>/dev/null |
		grep -q "inet $WORKLOAD/"
}

check_bridge_only() {
	bridge_exists "$BRIDGE" || fail "bridge_absent"
	[ -d "/sys/class/net/$BRIDGE/bridge" ] || fail "bridge_not_a_bridge"
	"$IP_BIN" -o -4 addr show dev "$BRIDGE" 2>/dev/null |
		grep -q "inet $GATEWAY/" || fail "bridge_gateway_mismatch"
	bridge_has_no_default || fail "bridge_has_default_route"
	return 0
}

check_state() {
	check_bridge_only || return 1
	if [ "$MODE" = "netns" ]; then
		netns_exists "$BRIDGE" || fail "netns_absent"
		workload_path_ok || fail "workload_address_missing"
		"$IP_BIN" netns exec "$BRIDGE" "$IP_BIN" route show default 2>/dev/null |
			grep -q '^default' && fail "netns_has_default_route"
	fi
	return 0
}

do_plan() {
	printf 'bridge_plan_mechanism=host_netns_bridge_plus_namespace_plus_singleton_proxy\n'
	printf 'bridge_plan_mode=%s\n' "$MODE"
	printf 'bridge_plan=%s subnet=%s gateway=%s workload=%s\n' "$BRIDGE" "$SUBNET" "$GATEWAY" "$WORKLOAD"
	printf 'plan_step=%s link add %s type bridge\n' "$IP_BIN" "$BRIDGE"
	printf 'plan_step=%s addr add %s/%s dev %s\n' "$IP_BIN" "$GATEWAY" "$(prefix_len)" "$BRIDGE"
	printf 'plan_step=%s link set %s up\n' "$IP_BIN" "$BRIDGE"
	if [ "$MODE" = "netns" ]; then
		printf 'plan_step=%s netns add %s\n' "$IP_BIN" "$BRIDGE"
		printf 'plan_step=%s link add %s type veth peer name %s\n' "$IP_BIN" "$VETH_HOST" "$VETH_PEER"
		printf 'plan_step=%s link set %s netns %s\n' "$IP_BIN" "$VETH_PEER" "$BRIDGE"
		printf 'plan_step=%s link set %s master %s up\n' "$IP_BIN" "$VETH_HOST" "$BRIDGE"
		printf 'plan_step=%s netns exec %s addr add %s/%s dev %s\n' "$IP_BIN" "$BRIDGE" "$WORKLOAD" "$(prefix_len)" "$VETH_PEER"
		printf 'plan_step=container uses --network=host via podman --netns %s\n' "$BRIDGE"
	fi
	printf 'plan_step=%s start %s (require active)\n' "$SYSTEMCTL_BIN" "$PROXY_UNIT"
	printf 'plan_step=on_destroy: %s stop %s then exact netns/veth/bridge removal\n' "$SYSTEMCTL_BIN" "$PROXY_UNIT"
	printf 'plan_note=no_default_route_no_nat_no_firewall_no_package_no_systemd_enable\n'
	printf 'bridge_plan=ok\n'
}

do_check() {
	check_state || exit 1
	printf 'bridge_check=pass\n'
}

do_token() {
	[ "$(id -u)" -eq 0 ] || refuse "root_required"
	if [ "$REVOKE" -eq 1 ]; then
		exec "$PYTHON_BIN" "$TOKEN_HELPER" --file "$TOKEN_FILE" \
			--attempt-id "$BRIDGE" --revoke
	fi
	[ -n "$TTL" ] || refuse "ttl_required"
	[[ "$TTL" =~ ^[0-9]+$ ]] || refuse "ttl_invalid"
	[ "$TTL" -ge 30 ] && [ "$TTL" -le 86400 ] || refuse "ttl_out_of_range"
	exec "$PYTHON_BIN" "$TOKEN_HELPER" --file "$TOKEN_FILE" \
		--attempt-id "$BRIDGE" --ttl "$TTL"
}

cleanup_created() {
	if [ "$MODE" = "netns" ]; then
		remove_netns || true
		remove_link "$VETH_HOST" || true
		remove_link "$VETH_PEER" || true
	fi
	remove_link "$BRIDGE" || true
}

do_create() {
	[ "$(id -u)" -eq 0 ] || refuse "root_required"
	"$IP_BIN" link show >/dev/null 2>&1 || fail "ip_unavailable"
	bridge_exists "$BRIDGE" && refuse "bridge_name_already_exists"
	any_other_attempt_bridge && refuse "another_attempt_bridge_exists"
	gateway_in_use_elsewhere && refuse "gateway_address_in_use"
	if [ "$MODE" = "netns" ]; then
		netns_exists "$BRIDGE" && refuse "netns_name_already_exists"
		veth_exists "$VETH_HOST" && refuse "veth_name_already_exists"
		veth_exists "$VETH_PEER" && refuse "veth_name_already_exists"
	fi

	started_proxy=0
	rollback() {
		if [ "$started_proxy" -eq 1 ]; then
			"$SYSTEMCTL_BIN" stop "$PROXY_UNIT" >/dev/null 2>&1 || true
		fi
		cleanup_created
	}

	"$IP_BIN" link add "$BRIDGE" type bridge || { rollback; fail "create_bridge_failed"; }
	"$IP_BIN" addr add "$GATEWAY/$(prefix_len)" dev "$BRIDGE" || { rollback; fail "add_gateway_failed"; }
	"$IP_BIN" link set "$BRIDGE" up || { rollback; fail "bring_up_failed"; }

	if [ "$MODE" = "netns" ]; then
		"$IP_BIN" netns add "$BRIDGE" || { rollback; fail "create_netns_failed"; }
		"$IP_BIN" link add "$VETH_HOST" type veth peer name "$VETH_PEER" || { rollback; fail "create_veth_failed"; }
		"$IP_BIN" link set "$VETH_PEER" netns "$BRIDGE" || { rollback; fail "move_veth_failed"; }
		"$IP_BIN" link set "$VETH_HOST" master "$BRIDGE" up || { rollback; fail "attach_veth_failed"; }
		"$IP_BIN" netns exec "$BRIDGE" "$IP_BIN" addr add "$WORKLOAD/$(prefix_len)" dev "$VETH_PEER" || { rollback; fail "add_workload_failed"; }
		"$IP_BIN" netns exec "$BRIDGE" "$IP_BIN" link set "$VETH_PEER" up || { rollback; fail "bring_up_workload_failed"; }
		"$IP_BIN" netns exec "$BRIDGE" "$IP_BIN" link set lo up || { rollback; fail "bring_up_lo_failed"; }
	fi

	if ! check_state; then
		rollback
		fail "post_create_check_failed"
	fi

	# Starting an already-active unit is a no-op; require it active either way.
	"$SYSTEMCTL_BIN" start "$PROXY_UNIT" || { rollback; fail "proxy_start_failed"; }
	started_proxy=1
	"$SYSTEMCTL_BIN" is-active --quiet "$PROXY_UNIT" || { rollback; fail "proxy_not_active"; }

	printf 'bridge_create=pass\n'
}

do_destroy() {
	[ "$(id -u)" -eq 0 ] || refuse "root_required"
	"$IP_BIN" link show >/dev/null 2>&1 || fail "ip_unavailable"
	# Stop the singleton proxy first, then remove only this exact netns/veth/bridge.
	# Every resource is attempted even if an earlier one is already gone, so a
	# release/failure cleanup is deterministic and idempotent. A transient
	# delete/existence race or reference-busy state is retried before failing.
	"$SYSTEMCTL_BIN" stop "$PROXY_UNIT" >/dev/null 2>&1 || true
	netns_ok=1
	veth_host_ok=1
	veth_peer_ok=1
	bridge_ok=1
	if [ "$MODE" = "netns" ]; then
		remove_netns || netns_ok=0
		remove_link "$VETH_HOST" || veth_host_ok=0
		remove_link "$VETH_PEER" || veth_peer_ok=0
	fi
	remove_link "$BRIDGE" || bridge_ok=0
	if [ "$MODE" = "netns" ]; then
		[ "$netns_ok" -eq 1 ] || fail "destroy_netns_failed"
		[ "$veth_host_ok" -eq 1 ] || fail "destroy_veth_failed"
		[ "$veth_peer_ok" -eq 1 ] || fail "destroy_veth_failed"
	fi
	[ "$bridge_ok" -eq 1 ] || fail "destroy_bridge_failed"
	bridge_exists "$BRIDGE" && fail "destroy_residue"
	[ "$MODE" = "netns" ] && netns_exists "$BRIDGE" && fail "destroy_netns_residue"
	[ "$MODE" = "netns" ] && veth_exists "$VETH_HOST" && fail "destroy_veth_residue"
	printf 'bridge_destroy=pass\n'
}

case "$SUBCMD" in
	plan) do_plan ;;
	check) do_check ;;
	create) do_create ;;
	destroy) do_destroy ;;
	token) do_token ;;
	*) refuse "unknown_subcommand" ;;
esac
