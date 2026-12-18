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
| `podman_network_mode` | no | `none` (default) or opt-in `restricted_egress` |
| `egress_allowlist` | no | Empty by default |
| `initial_agents` | yes for verification | Entries: `agent_id`, `agent_name`, `target`. The installer accepts an empty list, but `verify.yml` requires at least one declared agent so binding/readiness checks are non-vacuous |
| `agent_identity` | no | Single source for client prefix, claim namespace, gateway audience, executor role, service targets/permissions, tool rules |
| `agentgateway_mcp_targets`, `agentgateway_env_secrets_map` | no | Empty by default |
| `agentgateway_ui_enabled`, `company_import_enabled`, `dns_acme_enabled`, `restricted_egress_enabled` | no | Disabled by default |
| `component_mirror_base_url`, `runtime_image_registry_mirror` | test only | Approved controlled mirror and local registry fixture; leave empty for canonical release assets |
| `component_cosign_public_key_path`, `component_helper_cosign_public_key_path` | no | Public cosign verification keys; default to the tracked `release/` keys. Relative filenames are staged from `release/`; absolute target paths are accepted for an approved mirror |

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
normal public chain in production.
