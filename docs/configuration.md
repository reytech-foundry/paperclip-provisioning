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
| `keycloak_realm`, `keycloak_admin_user`, `paperclip_admin_email`, `paperclip_company_name` | yes (legacy realm mode) | Neutral realm/admin/company names. `keycloak_realm` is the legacy single-realm name and must be omitted when `keycloak_realms` is present |
| `keycloak_realms` | no | Declarative authoritative inventory of realms, roles, role-to-tool grants and per-realm agents. When absent, legacy `keycloak_realm`, `agent_identity` and `initial_agents` are normalized into one equivalent realm; when present, legacy enrollment fields must not be mixed in. See "Declarative realms, roles and agents" below |
| `letsencrypt_environment` | no | `staging` (default) or explicit `production` |
| `letsencrypt_challenge` | no | `webroot` (default) |
| `paperclip_port`, `keycloak_port`, `agentgateway_port` | no | Loopback ports |
| `podman_network_mode` | no | `none` (default) or opt-in `restricted_egress`; must match `restricted_egress_enabled` |
| `egress_allowlist` | no | Empty by default; optional name-based external allowlist entries for restricted egress (`"host"` or `{"purpose":"registry"|"package_sources","hosts":[...],"ports":[443]}`); external ports must be exactly `443` to match the nftables backstop |
| `restricted_egress_enabled` | no | `false` (default); set `true` together with `podman_network_mode: restricted_egress` |
| `restricted_egress_*` | restricted_egress only | Provider paths/subnet/gateway/proxy/token settings and operator helper options; see below |
| `initial_agents` | yes for verification (legacy mode) | Legacy single-realm entries: `agent_id` (inventory/Keycloak slug), `agent_name`, `target`, optional `paperclip_agent_id` (saved Paperclip UUID; otherwise resolved or created unbound before staging). Per-agent credential trees are staged under the resolved Paperclip UUID. Must be omitted when `keycloak_realms` is present. The installer accepts an empty list, but `verify.yml` requires at least one declared agent so binding/readiness checks are non-vacuous |
| `agent_identity` | no | Shared non-secret defaults (`client_id_prefix`, `claim_namespace`, `gateway_audience`) for both modes, plus the legacy single-realm `executor_role`, `service_targets` and `tool_rules`. In legacy mode provisioning validates the installed helper bridge schema: each service target requires `name`, `serviceAudience`, `scope` and non-empty `permissions`; `executionServiceClient` defaults to `<serviceAudience>-client`; empty or missing per-target `tool_rules` default to `{target: <name>, tool: <name>, permission: <first permission>}`. The legacy execution/service-target/tool-rule fields must be omitted when `keycloak_realms` is present |
| `llm` | no | Opt-in model-access identity contract, disabled by default (`enabled: false`, no `model_grants`). When enabled, adds the optional `llm.infer` scope to each declared per-agent client and generates the `default` grant/exclusion contract from the deny-by-default `model_grants` matrix. See "Model access identity contract" below |
| `agentgateway_mcp_targets`, `agentgateway_env_secret_overrides` | no | Targets default to empty. Gateway credential env names resolve by convention to the vault variable `lowercase(env_name)` for every MCP target `token_env` and enabled model `api_key_env`; non-conforming names use `agentgateway_env_secret_overrides` (env name to vault variable name). Missing or empty resolved values fail before any host change. The default overrides cover the existing non-conforming aliases only; adding a conforming model/provider needs no edit to defaults, playbooks, templates or `vault.example.yml`. See [model-routing-requirements.md](model-routing-requirements.md) |
| `github_review_governance` | no | Optional declarative GitHub review/write identity separation: MCP targets, service targets, roles with capability tags, per-identity target bindings and repository approval requirements. Token env names resolve to vault variables by lowercased env-name convention. Absent by default; fails closed on role/target separation violations. See [github-review-governance.md](github-review-governance.md) |
| `agentgateway_llm_models`, `agentgateway_llm_allowed_paths`, `agentgateway_llm_base_url_overrides` | no | Role defaults for the exact model/provider/path/policy registry (initially only `architect` and `default`). `agentgateway_llm_base_url_overrides` is for hermetic fake renders only; leave empty in real renders. Extend only through [model-routing-extension-guide.md](model-routing-extension-guide.md) |
| `agentgateway_ui_enabled`, `company_export_enabled`, `company_skills_enabled`, `dns_acme_enabled`, `restricted_egress_enabled` | no | Disabled by default |
| `company_export_*` | no | Structure-only portable company package import (disabled by default): `company_export_enabled`, `company_export_repo_url`, `company_export_ref` (full SHA or tag), `company_export_path` (optional subpath), `company_export_include` (subset of `company`, `agents`, `skills`), `company_export_company_name` (operator-chosen target name), `company_export_collision_policy` (`skip` or `rename`, never `replace`), `company_export_token` (defaults to vault `company_export_github_token`), optional `company_export_secret_bindings` and `company_export_agent_bindings`. See [company-export.md](company-export.md) |
| `company_skills_source`, `company_skills_ref`, `company_skills_expected_count`, `company_skills_attach` | company_skills_enabled only | Company skill library source: HTTPS repository URL, pinned full 40-character lowercase commit ref, exact expected skill count, and `"all"` or explicit inventory agent keys. See "Company skill library import and attachment" below |
| `agent_instruction_assertions` | no | Empty list by default (skips verification). Declarative required/forbidden marker assertions checked against imported agent instruction bundles, scoped to all agents, roles, or explicit package agent keys. See "Instruction-bundle verification" below |
| `component_mirror_base_url`, `runtime_image_registry_mirror` | test only | Approved controlled mirror and local registry fixture; leave empty for canonical release assets |
| `component_cosign_public_key_path`, `component_helper_cosign_public_key_path` | no | Public cosign verification keys; default to the tracked `release/` keys. Relative filenames are staged from `release/`; absolute target paths are accepted for an approved mirror |

## Declarative realms, roles and agents

`keycloak_realms` is the human-maintained identity inventory: an operator can add
realms, realm roles, tool grants and agent assignments in YAML without editing
Ansible tasks or generated JSON. Validation and normalization run before any
host or Keycloak change, so an invalid inventory fails closed with an actionable
error and no partial mutation.

Each realm declares:

- `name`: unique Keycloak realm name.
- `execution_role`: the realm role every agent in that realm must hold; it must
  be declared in `roles`.
- `service_targets`: unique targets with `name`, `serviceAudience`, `scope`,
  non-empty `permissions`, and optional `executionServiceClient` (defaults to
  `<serviceAudience>-client`). Each target has one fixed scope and audience.
- `roles`: unique roles with optional `description` and `tools`, where every
  tool grant has `{target, tool, permission}` mapped to a declared target
  permission.
- `agents`: unique-in-inventory agents with `agent_id`, optional `agent_name`,
  the realm's fixed `target`, and `roles` (must include `execution_role`).
  Optional `paperclip_agent_id`, `role` and `adapter_type` are passed through
  to Paperclip enrollment as before.

Rules enforced before mutation:

1. An agent appears once across all realms and receives exactly one realm and
   one fixed target; role names and target names may repeat between realms
   because issuer validation separates them.
2. Every agent includes its realm's `execution_role`; other roles are optional
   and may be empty. The union of the assigned roles' grants determines the
   agent's allowed tools and signed target permissions.
3. A role grant must reference a declared target and mapped permission, and an
   agent's assigned role may not grant a target outside that agent's fixed
   target.
4. An enrolled agent must have at least one valid role-derived tool grant in
   this MCP-only phase.
5. Unknown roles, targets or permissions, duplicate realms/roles/targets/agents
   or duplicate role assignments, missing execution roles, cross-realm agent
   duplicates and tool-less agents fail closed.
6. `keycloak_realms` cannot be mixed with legacy enrollment fields
   (`keycloak_realm`, `initial_agents`, or `agent_identity.executor_role`,
   `service_targets`, `tool_rules`). When `keycloak_realms` is absent, the legacy
   inputs normalize into one equivalent realm and keep existing behavior.
7. Managed role assignments are reconciled idempotently, including removing a
   role from an agent. Removing an inventory item never deletes a realm or
   unrelated Keycloak data; destructive cleanup remains a separate explicit
   operation.

Role-to-tool grants affect MCP tool permissions only. They do not select a
model, model route or model provider, and no Paperclip role or job title grants
authority implicitly.

Provisioning renders one strict Agentgateway JWT provider per declared realm
with that realm's exact issuer, gateway audience and JWKS URL. Authorization
requires the assigned client ID, that same realm issuer, the realm execution
role, a valid expiry and (for `tools/call`) a granted tool plus its mapped
permission from the signed namespace claim. Each agent's bridge receives its
own realm issuer/token endpoint and its own realm JWKS file; no shared JWKS
from another realm is reused. Existing hosts running in legacy mode keep the
single-realm normalized behavior. See [verification.md](verification.md) and
[troubleshooting.md](troubleshooting.md) for checks and failure examples.

### Model routing gateway configuration (REYA-445)

When `llm.enabled` is true, `roles/agentgateway/templates/config.yaml.j2`
renders an opt-in top-level `llm` section alongside MCP on the shared `default`
listener. It declares every exact alias in the managed registry — initially
`architect` (Moonshot custom completions) and `default` (native DeepSeek),
including any documented extension aliases — with independent strict per-realm
JWT policies, authorization-aware model listing and an exact
`GET /v1/models` + `POST /v1/chat/completions` path allowlist. The MCP
authorization rule additionally requires each agent's exact target scope, so
MCP-only and LLM-only tokens cannot cross paths. Feature-off rendering has no
`llm` section and no provider environment mapping. The exact registry is
[model-routing-registry.yml](model-routing-registry.yml); requirements,
operation, extension and acceptance live in
[model-routing-requirements.md](model-routing-requirements.md),
[model-routing-operator-guide.md](model-routing-operator-guide.md),
[model-routing-extension-guide.md](model-routing-extension-guide.md) and
[model-routing-acceptance.md](model-routing-acceptance.md).

### Model enrollment, new-agent defaults and migration (REYA-446)

Feature-off installs keep v1.1.4 OpenCode configuration and the
`openai/gpt-5.2-codex` new-agent fallback. With `llm.enabled: true`:

- `roles/podman_environment/templates/opencode.json.j2` renders the staged
  MCP block plus only the managed `agentgateway` facade, only that identity's
  authorized aliases, the bundled helper plugin, the agent's selected alias,
  `timeout`/`headerTimeout`/`chunkTimeout: false`, and auxiliary-call disable
  flags (`agent.title/summary/compaction.disable: true`, `compaction.auto:
  false`). `bridge.json.j2` adds the matching `llm` block with exact
  `allowedPaths` and the per-alias authorization map
  `llm.aliases.<alias>.requiredRoles` / `forbiddenRoles`.
- `initial-agents.json.j2` adds `opencode_model` per agent.
  `ensure_paperclip_agents.py` and `provision_paperclip.py` use it for new
  agents; a null/unknown selection fails closed.
- Optional `model_migration_map` / `model_migration_apply` inventory inputs
  drive `roles/podman_environment/files/migrate_agent_models.py`. The map
  (`paperclip-provisioning-model-migration/v1`) is explicit and denied by
  default; plan mode records a mode-0600 prior-selection backup; `--apply` is
  required to update listed saved agents, and `--rollback --backup-in` restores
  the recorded prior adapter configuration. The example map is
  `roles/podman_environment/files/model-migration-map.example.json`.
  Repeated plan/apply never overwrites an existing prior-selection backup, and
  the supported extension sequence (including role assignment ordering and
  provider-secret/path wiring) is in
  [model-routing-extension-guide.md](model-routing-extension-guide.md).
- Adapter-side validation/reconciliation of `OPENCODE_CONFIG` and
  `OPENCODE_CONFIG_CONTENT` is documented in
  `paperclip-podman-adapter/docs/opencode-model-enrollment.md`. Feature-on
  sessions always emit reconciled `OPENCODE_CONFIG_CONTENT` and set
  `OPENCODE_DISABLE_PROJECT_CONFIG=1` so project `.opencode` config/plugin
  auto-discovery cannot bypass sanitization on pinned OpenCode 1.18.34.

### Role changes, renewal and revocation

Assigning or removing a role and re-running `playbooks/install.yml` reconciles
that agent's Keycloak role assignments/client scope, signed permissions, bridge
rules and gateway policy. Removing a role revokes its tools and permissions for
tokens issued after reconciliation; short-lived tokens renew automatically in
memory and expire within 120 seconds. Removing an inventory item never deletes
a realm, role, unrelated client, user or Keycloak data. Revocation of a
compromised key still requires a reviewed re-enrollment change (see
[operations.md](operations.md)).

### Model access identity contract (opt-in)

Model access is disabled by default and is inert when disabled: no
`llm.infer` client scope is created or attached, no LLM token profile is
accepted, and MCP Profile-A tokens keep their existing claims. Enable it only
on the reviewed disposable installation. The input is:

```yaml
llm:
  enabled: false            # opt-in; false preserves prior behavior
  model_grants: []          # deny-by-default specialized alias grants
```

When enabled, every declared per-agent client receives the optional
`llm.infer` client scope (`include.in.token.scope: "true"`, no MCP
service-audience, namespace, target or permission mapper). The existing MCP
service-audience and namespace mappers move from the per-agent client into its
optional target client scope; the gateway-audience and realm-role mappers stay
on the client. A token requested with only the target scope is the unchanged
MCP Profile-A profile; a token requested with only `llm.infer` is the
single-purpose LLM token profile; a token with both scopes is rejected by both
paths.

`llm.model_grants` is the deny-by-default **model grant matrix**. Each entry
maps one realm, one exact non-`default` managed model alias, one specialized
realm role, an optional `default_access` (`retain` or `revoke`; default
`revoke`), and explicitly listed per-agent Keycloak client IDs. A client may
appear in any number of grants and a specialized role may authorize any number
of aliases:

```yaml
llm:
  enabled: true
  model_grants:
    - realm: paperclip
      alias: architect
      specialized_role: architect
      default_access: retain
      clients: ["pc-agent-cto"]
```

The target-scope namespace mapper reads the per-agent signed namespace from
the service-account user attribute `paperclip_mcp_namespace`; provisioning
reconciles that attribute for each declared agent and preserves unrelated
attributes. Because Keycloak 26 ignores unmanaged user attributes by default,
provisioning declares `paperclip_mcp_namespace` as a managed attribute in the
realm's declarative user profile (admin view/edit only) while preserving the
existing profile attributes and groups.

The realm must declare `specialized_role` in `roles`, the role must differ
from the realm `execution_role` and must grant no MCP tools, and every listed
client must exist in that realm and hold that role. The `default` alias is
reserved and is never accepted as an input grant alias: provisioning generates
the default authorization map for each enrolled identity. An identity without
any grant receives `default` only when it holds the execution role and no
registered specialized model role; a granted identity keeps `default` only
when its grants select `default_access: retain`, and conflicting `retain` /
`revoke` values across one identity's grants fail closed. Normalization emits
`authorized_aliases`, a fail-closed `selected_alias` (`default` when
authorized, otherwise the single authorized alias; multiple specialized
aliases without default are rejected as ambiguous) and the per-alias
authorization map rendered into Agentgateway, `bridge.json`, `opencode.json`
(staging only the identity's authorized aliases) and `initial-agents.json`.
Assigning a registered specialized role without listing the client in its
grant denies both that alias and `default`.

Initial CTO-only disposable-test membership example (add the role and agent to
the `paperclip` realm from the declarative example above; no other agent gets
`architect`):

```yaml
keycloak_realms:
  - name: paperclip
    execution_role: executor
    service_targets:
      - name: echo
        serviceAudience: svc-echo
        scope: target:echo
        permissions: [echo.read, echo.write]
    roles:
      - name: executor
        description: Base Profile-A execution role
      - name: architect
        description: CTO-only architect model role; grants no MCP tools
      - name: echo_reader
        description: Read-only echo access
        tools:
          - target: echo
            tool: echo
            permission: echo.read
    agents:
      - agent_id: cto
        agent_name: Disposable Test CTO
        target: echo
        roles: [executor, architect, echo_reader]
      - agent_id: worker
        agent_name: Disposable Test Worker
        target: echo
        roles: [executor, echo_reader]

llm:
  enabled: true
  model_grants:
    - realm: paperclip
      alias: architect
      specialized_role: architect
      clients: [pc-agent-cto]
```

In this example `pc-agent-cto` is the only architect and receives the
specialized alias `architect`; `pc-agent-worker` receives only the generated
`default` alias. Adding `default_access: retain` keeps `default` alongside the
specialized aliases. The exact `llm.infer` scope, mapper placement,
feature-off invariance, combined-scope rejection and default-exclusion contract
are verified by `tests/model_access_contract_test.py` and
`scripts/verify_profile_a.py`. See
[ADR 0002](adr/0002-model-access-identity-contract.md) for the decision.

### Two-realm example

The same commented example is published in `inventory.example.yml`:

```yaml
keycloak_realms:
  - name: paperclip
    execution_role: executor
    service_targets:
      - name: echo
        serviceAudience: svc-echo
        scope: target:echo
        permissions: [echo.read, echo.write]
    roles:
      - name: executor
        description: Base Profile-A execution role
      - name: echo_reader
        description: Read-only echo access
        tools:
          - target: echo
            tool: echo
            permission: echo.read
    agents:
      - agent_id: alpha1
        agent_name: Alpha One
        target: echo
        roles: [executor, echo_reader]

  - name: research
    execution_role: executor
    service_targets:
      - name: echo
        serviceAudience: svc-echo-research
        scope: target:echo-research
        permissions: [echo.read]
    roles:
      - name: executor
        description: Base Profile-A execution role
      - name: echo_reader
        description: Additional empty role example
    agents: []
```

Use it together with only the shared defaults in `agent_identity`:

```yaml
agent_identity:
  client_id_prefix: "pc-agent-"
  claim_namespace: "paperclip"
  gateway_audience: "agentgateway"
```

### Mechanical migration from legacy inputs

Replace the legacy single-realm fields with one equivalent realm declaration.
Before (legacy):

```yaml
keycloak_realm: "paperclip"
initial_agents:
  - agent_id: "alpha1"
    agent_name: "Alpha One"
    target: "echo"
agent_identity:
  client_id_prefix: "pc-agent-"
  claim_namespace: "paperclip"
  gateway_audience: "agentgateway"
  executor_role: "executor"
  service_targets:
    - name: "echo"
      serviceAudience: "svc-echo"
      scope: "target:echo"
      permissions: ["echo.read"]
  tool_rules: []
```

After (declarative), removing the legacy fields and expressing the same
tool rule as a role grant:

```yaml
agent_identity:
  client_id_prefix: "pc-agent-"
  claim_namespace: "paperclip"
  gateway_audience: "agentgateway"
keycloak_realms:
  - name: paperclip
    execution_role: executor
    service_targets:
      - name: echo
        serviceAudience: svc-echo
        scope: target:echo
        permissions: [echo.read]
    roles:
      - name: executor
        description: Base Profile-A execution role
      - name: echo_reader
        description: Read-only echo access
        tools:
          - target: echo
            tool: echo
            permission: echo.read
    agents:
      - agent_id: alpha1
        agent_name: Alpha One
        target: echo
        roles: [executor, echo_reader]
```

## Instruction-bundle verification

Managed agent instructions come from the imported company export package; no
rule text or agent names live in provisioning code. `agent_instruction_assertions`
declares literal marker assertions that are verified against each imported
agent's managed instruction bundle through the Paperclip instructions API
during company import and during `playbooks/verify.yml`.

Each assertion entry declares a unique `name`, a `scope`, and at least one of
`required_markers` or `forbidden_markers` (non-empty literal strings):

- `scope.all_agents: true` (or an omitted `scope`) is an every-agent assertion:
  the required marker must be present, and a forbidden marker absent, in every
  agent's bundle in the target company.
- `scope.roles: [...]` applies the assertion to agents holding any listed role,
  matching either the Paperclip agent role or a role assigned to the agent in
  the normalized inventory. An unknown role fails verification.
- `scope.agent_keys: [...]` applies the assertion to explicit package agent keys
  from the import receipt. An unknown agent key fails verification.

Markers are checked across all text files in the managed instruction bundle
(entry file and referenced files), so a shared rules file included in each
bundle is covered. Missing required markers, present forbidden markers, unknown
scopes, missing bundles or unreadable files fail closed with the assertion name,
agent key and marker in the error. Changing markers or scopes is an inventory or
package change only. An empty or absent `agent_instruction_assertions` list
skips verification.

Example with invented markers only:

```yaml
agent_instruction_assertions:
  - name: "example-shared-marker"
    scope:
      all_agents: true
    required_markers:
      - "EXAMPLE-REQUIRED-MARKER"
    forbidden_markers:
      - "EXAMPLE-FORBIDDEN-MARKER"
```

## Company skill library import and attachment (opt-in)

When `company_skills_enabled: true`, `roles/podman_environment` validates the
skill configuration before any host change, imports the declared library into
the existing company through the Paperclip `POST
/api/companies/:companyId/skills/import` API, verifies the exact result, and
attaches the skills to the selected saved agents.

| Field | Meaning |
|---|---|
| `company_skills_source` | HTTPS repository URL with exactly two path segments (for example `https://github.com/example-org/example-skills`); credentials, query strings, fragments and `/tree/` URLs are rejected |
| `company_skills_ref` | Pinned full 40-character lowercase commit SHA; branches, tags and short refs fail closed |
| `company_skills_expected_count` | Positive integer; the exact number of skills in the pinned source |
| `company_skills_attach` | `"all"` for every declared agent in the verified agent map, or a non-empty list of declared inventory agent keys |

The pinned ref is passed through the Paperclip import API as the repository
source with `/tree/<ref>` appended; provisioning never tracks a moving branch.
GitHub owner and repository path segments are normalized to lowercase to match
the Paperclip `sourceLocator`. The import is accepted only if the import
response and the resulting company skill library contain exactly the configured
count of skills, every skill's `sourceLocator` matches the exact configured
source, `sourceRef` equals the pinned ref, `sourceType` is `github`,
`compatibility` is `compatible`, and the declared `trustLevel` is a known level
that matches the file inventory (`markdown_only`, `assets` or
`scripts_executables`). Any count, source, ref, trust or compatibility mismatch
fails closed before any agent assignment changes.

Paperclip keys GitHub sources by repository URL and pinned ref, so importing a
different ref would create a second source with new skill keys and leave the
old-ref skills in the company library. If any skills for the same repository
already exist and do not exactly match the configured ref and inventory,
provisioning therefore fails closed before calling import. Remove or reconcile
the existing source from the company library before provisioning a different
ref; there is no automatic migration or cleanup path.

For each selected agent, provisioning reads the existing `desiredSkills` and
posts only missing canonical skill keys to `POST
/api/agents/:agentId/skills/sync` with `mode: "add"`, so pre-existing desired
skills (including skills from other sources) are preserved. The sync response
is checked to contain every previous desired skill plus every imported skill.
A rerun with the same inventory verifies the exact library and desired sets and
reports `changed=0` without importing or syncing again; there is no unverified
skip path.

## GitHub review governance (opt-in)

The optional `github_review_governance` section declares distinct review and
write GitHub identities, their MCP targets and service targets, capability-
tagged roles, per-identity target bindings and repository approval policy
requirements. Provisioning normalizes and validates it before host changes,
resolves identity tokens from vault variables by lowercased env-name
convention, and renders separate gateway targets. The verification CLI checks
review/write tool separation, branch-protection or ruleset policy documents and
live token permission evidence where available. Operator identity creation,
policy checks and residual GitHub plan limits are documented in
[github-review-governance.md](github-review-governance.md).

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
`certbot_cloudflare_api_token`, `company_export_github_token`. Optional values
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
