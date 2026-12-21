# Configuration reference

Create `inventory.yml` and `vault.yml` from the tracked examples. Both are
ignored by Git. `components.lock.yml` stays tracked and is not an operator
configuration file. SSH private-key contents never enter either file.

## Inventory

| Variable | Required | Meaning |
|---|---|---|
| `ansible_host`, `ansible_user`, `ansible_ssh_private_key_file` | yes | Host address and SSH key option/path |
| `paperclip_domain`, `keycloak_domain`, `agentgateway_domain` | yes | Public hostnames |
| `letsencrypt_email` | yes | ACME account email |
| `keycloak_realm`, `keycloak_admin_user`, `paperclip_admin_email`, `paperclip_company_name` | yes | Neutral realm/admin/company names |
| `letsencrypt_environment` | no | `staging` (default) or explicit `production` |
| `letsencrypt_challenge` | no | `webroot` (default) |
| `paperclip_port`, `keycloak_port`, `agentgateway_port` | no | Loopback ports |
| `podman_network_mode` | no | `none` (default) or opt-in `restricted_egress`; must match `restricted_egress_enabled` |
| `egress_allowlist` | no | Empty by default; optional name-based external allowlist entries for restricted egress (`"host"` or `{"purpose":"registry"|"package_sources","hosts":[...],"ports":[443]}`); external ports must be exactly `443` to match the nftables backstop |
| `restricted_egress_enabled` | no | `false` (default); set `true` together with `podman_network_mode: restricted_egress` |
| `restricted_egress_*` | restricted_egress only | Provider paths/subnet/gateway/proxy/token settings and operator helper options; see below |
| `initial_agents` | yes for verification | Entries: `agent_id` (inventory/Keycloak slug), `agent_name`, `target`, optional `paperclip_agent_id` (saved Paperclip UUID; otherwise resolved or created unbound before staging). Per-agent credential trees are staged under the resolved Paperclip UUID. The installer accepts an empty list, but `verify.yml` requires at least one declared agent so binding/readiness checks are non-vacuous |
| `agent_identity` | no | Single source for client prefix, claim namespace, gateway audience, executor role, service targets/permissions, tool rules. Provisioning validates the installed helper bridge schema: each service target requires `name`, `serviceAudience`, `scope` and non-empty `permissions`; `executionServiceClient` defaults to `<serviceAudience>-client`; empty or missing per-target `tool_rules` default to `{target: <name>, tool: <name>, permission: <first permission>}` |
| `agentgateway_mcp_targets`, `agentgateway_env_secrets_map` | no | Empty by default |
| `agentgateway_ui_enabled`, `company_import_enabled`, `dns_acme_enabled`, `restricted_egress_enabled` | no | Disabled by default |
| `component_mirror_base_url`, `runtime_image_registry_mirror` | test only | Approved controlled mirror and local registry fixture; leave empty for canonical release assets |
| `component_cosign_public_key_path`, `component_helper_cosign_public_key_path` | no | Public cosign verification keys; default to the tracked `release/` keys. Relative filenames are staged from `release/`; absolute target paths are accepted for an approved mirror |

## Restricted egress (opt-in)

The default profile is `none` and renders no `restrictedEgress` block. To opt in,
set **both**:

```yaml
podman_network_mode: "restricted_egress"
restricted_egress_enabled: true
```

An asymmetric setting fails closed before any render or host change. The
installer then configures the adapter environment config with the complete
`restrictedEgress` object (`policyGatePath`, `varsPath`, `proxyUser`,
`proxyPort`, `bridgeSubnet`, `bridgeGateway`, `bridgeOwner`,
`bridgeHelperPath`, `attachMode`, `netnsDir`, `tokenPython`,
`tokenHelperPath`, `tokenTtlSeconds`, `noProxy`, `elevation`) and installs the
reviewed operator-owned helpers under `/usr/local/lib/paperclip-egress/`:

- `policy-gate.sh`, `check_policy.py`, `render_nft.py`, `render-nft.sh`,
  `validate-rendered.sh`, `nft_state.py` — fail-closed pre-start policy
  gate and plan-owned `inet paperclip_restricted_egress` table
  (`paperclip-egress-v1` marker, `pc-eg-*` per-attempt bridges);
- `attempt-bridge.sh` — root-owned per-attempt `pc-eg-<8hex>` bridge/netns
  helper (`create`, `check`, `destroy`, `podman`, `token`), started/stopped via
  the narrow sudoers grant at `/etc/sudoers.d/paperclip-egress`;
- `allowlist_proxy.py` + `register_token.py` + the
  `allowlist-proxy.service` unit — allowlisting proxy and per-attempt token
  store at `/etc/paperclip-egress/proxy-tokens.json`;
- `prepare_config.py` — derives root-only `/etc/paperclip-egress/vars.env` (0600)
  and `/etc/paperclip-egress/proxy.json` (0640 root:paperclip-egress) from the
  declared domains, `egress_allowlist`, host management/DNS facts and the
  single-host co-located exception; it self-checks the renderer and proxy as the
  service identity before publishing the pair;
- `allowlist.example.json` — local allowlist fixture for validation and
  operator examples.

Inventory defaults for the provider config are
`restricted_egress_policy_gate_path`, `restricted_egress_vars_path`,
`restricted_egress_proxy_user`, `restricted_egress_proxy_uid` (static `61000`,
outside DynamicUser/subuid ranges), `restricted_egress_proxy_port`,
`restricted_egress_bridge_subnet` (`10.88.0.0/29`),
`restricted_egress_bridge_gateway` (`10.88.0.1`),
`restricted_egress_bridge_owner` (`helper`),
`restricted_egress_bridge_helper_path`, `restricted_egress_attach_mode`
(`netns`), `restricted_egress_netns_dir`, `restricted_egress_token_python`,
`restricted_egress_token_helper_path`, `restricted_egress_token_ttl_seconds`
(`900`), `restricted_egress_no_proxy` (`127.0.0.1,localhost`) and
`restricted_egress_elevation` (`["sudo", "-n"]`). Host facts default
`restricted_egress_management_cidrs` to the default IPv4 network/prefix and
`restricted_egress_resolver_addresses` to the host DNS nameservers when left
empty; `restricted_egress_crossenv_cidrs` lists the rootless/container bridge
ranges to deny. `restricted_egress_co_located_service` (default `true`) permits
the exact resolved Paperclip/Keycloak/Agentgateway `/32` pins inside the
management deny range on a single-host install; the sandbox chains still deny
all management addresses. `restricted_egress_allow_replace` defaults to
`false`; changing the derived `vars.env`/`proxy.json` fails closed until an
operator reviews and explicitly enables replacement.

Required operator commands/checks (run as root on the target after install):

```sh
sudo /usr/local/lib/paperclip-egress/policy-gate.sh \
  --profile restricted_egress --vars /etc/paperclip-egress/vars.env \
  --proxy-user paperclip-egress
sudo /usr/local/lib/paperclip-egress/attempt-bridge.sh plan \
  --bridge pc-eg-12345678 --subnet 10.88.0.0/29 --gateway 10.88.0.1 --mode netns
sudo systemctl status paperclip-egress-policy allowlist-proxy
```

The policy unit is enabled at boot and loads the reviewed table before Podman.
`allowlist-proxy` remains installed/disabled until the bridge helper creates an
attempt namespace and starts it; destroy stops it and removes only that
attempt's namespace, veth, bridge and token. The static proxy UID and token
store digest/expiry format are root-owned; per-attempt tokens are printed only
to the calling helper and are never logged or persisted in clear text.

No extra vault secret is required for restricted egress; the repository/vault
boundary is unchanged, and the generated proxy token store lives only on the
target host.

### Upgrade note

The v1.0.0 layout is the first public layout for restricted egress: helpers live
under `/usr/local/lib/paperclip-egress/`, configuration under
`/etc/paperclip-egress/`, the sudoers grant at
`/etc/sudoers.d/paperclip-egress`, and the policy unit is
`paperclip-egress-policy.service`. There is no supported in-place migration from
unreleased pre-1.0.0 candidate layouts. On a host reused from an earlier
candidate, stop and remove the earlier helper/config directory, sudoers entry,
and policy unit before running `playbooks/install.yml` on a clean target.

## Vault

Required placeholders in `vault.example.yml`:

- `service_user_password` (32-byte hex) and `service_user_password_salt`
  (exactly 16 hex characters)
- `paperclip_db_password`
- `keycloak_admin_password`
- `keycloak_db_password`
- `agentgateway_client_api_key`

Optional empty values: `agentgateway_ui_basic_auth_password`,
`opencode_deepseek_token`, `opencode_moonshot_token`,
`agentgateway_cloudflare_api_token`, `agentgateway_digitalocean_token`,
`agentgateway_github_token`, `agentgateway_context7_api_key`,
`certbot_cloudflare_api_token`, `company_import_github_token`. Optional values
are required only when their feature is enabled.

Encrypt and edit the vault interactively:

```sh
ansible-vault encrypt vault.yml
ansible-vault edit vault.yml
```

For automation, use an ignored mode-`0600` password file:

```sh
ansible-playbook -i inventory.yml --vault-password-file password.txt playbooks/install.yml
```

Secret-rendering tasks use `no_log: true`. No staging CA is ever added to system
trust; verification uses test-only client trust material in staging and the
normal public chain in production. `verify.yml` additionally proves the real
Agentgateway rejects an otherwise valid Profile-A token at `exp+1s` (no
expired-token leeway) and checks the configured network mode plus restricted
egress provider paths when `podman_network_mode: restricted_egress`.
