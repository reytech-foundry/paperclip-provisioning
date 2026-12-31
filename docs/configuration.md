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
| `llm` | no | Opt-in model-access contract, disabled by default (`enabled: false`, no `model_grants`). When enabled, adds the optional `llm.infer` scope to each declared per-agent client and generates the generic per-alias authorization map, `authorized_aliases`, `selected_alias` and `default` exclusion/retention contract from the deny-by-default `model_grants` matrix. Each grant binds realm + exact non-`default` alias + specialized role + explicit client IDs, with optional `default_access: retain\|revoke`. See "Model access identity contract" below |
| `agentgateway_mcp_targets`, `agentgateway_env_secrets_map` | no | Empty by default. Gateway credentials resolve by convention: every alias `api_key_env` and MCP target `token_env` maps to vault variable `lowercase(env_name)` (`EXAMPLE_API_KEY` → `example_api_key`); an explicit override map exists only for non-conforming exceptions. Missing or empty resolved values fail closed before any host change. See [model-routing-requirements.md](model-routing-requirements.md) |
| `agentgateway_llm_models`, `agentgateway_llm_allowed_paths`, `agentgateway_llm_base_url_overrides` | no | Inventory-driven generic model registry (`alias` → provider, formats, `upstream_model`, `base_url`, `api_key_env`), exact allowed paths and fake-render-only base URL overrides. No provider/alias is hardcoded in role defaults; adding a model/provider edits only inventory and vault. See [model-routing-extension-guide.md](model-routing-extension-guide.md) |
| `company_export_*` | no | Structure-only portable company export/import inputs: repo URL, pinned commit/tag ref, optional subpath, include set limited to `company,agents,skills`, operator-chosen target company name, collision policy `skip\|rename`, token. See "Structure-only company export/import" below |
| `company_skills_*` | no | Inventory-driven skill library source URL, pinned ref, expected count and attachment selection (`all` or explicit agent keys). See "Skill-library import and attachment" below |
| `instruction_assertions` | no | Inventory-declared required/forbidden instruction markers scoped to all agents, roles or explicit agent keys, including every-agent assertions such as the shared ripwire usage directive. See "Instruction-bundle verification" below |
| `runtime_tools` | no | Expected pinned runtime tool versions verified against the deployed image digest/lock; the image build consumes the declarative tool manifest. See "Runtime tools and promotion pipeline" below |
| `review_governance` | no | Inventory-declared review/write identity roles, target bindings and GitHub branch-protection/ruleset policy requirements. See "Review governance" below |
| `llm` | no | Opt-in model-access contract, disabled by default (`enabled: false`, no `model_grants`). When enabled, adds the optional `llm.infer` scope to each declared per-agent client and generates the generic per-alias authorization map, `authorized_aliases`, `selected_alias` and `default` exclusion/retention contract from the deny-by-default `model_grants` matrix. Each grant binds realm + exact non-`default` alias + specialized role + explicit client IDs, with optional `default_access: retain\|revoke`. See "Model access identity contract" below |
| `agentgateway_mcp_targets`, `agentgateway_env_secrets_map` | no | Empty by default. Gateway credentials resolve by convention: every alias `api_key_env` and MCP target `token_env` maps to vault variable `lowercase(env_name)` (`EXAMPLE_API_KEY` → `example_api_key`); an explicit override map exists only for non-conforming exceptions. Missing or empty resolved values fail closed before any host change. See [model-routing-requirements.md](model-routing-requirements.md) |
| `agentgateway_llm_models`, `agentgateway_llm_allowed_paths`, `agentgateway_llm_base_url_overrides` | no | Inventory-driven generic model registry (`alias` → provider, formats, `upstream_model`, `base_url`, `api_key_env`), exact allowed paths and fake-render-only base URL overrides. No provider/alias is hardcoded in role defaults; adding a model/provider edits only inventory and vault. See [model-routing-extension-guide.md](model-routing-extension-guide.md) |
| `company_export_*` | no | Structure-only portable company export/import inputs: repo URL, pinned commit/tag ref, optional subpath, include set limited to `company,agents,skills`, operator-chosen target company name, collision policy `skip\|rename`, token. See "Structure-only company export/import" below |
| `company_skills_*` | no | Inventory-driven skill library source URL, pinned ref, expected count and attachment selection (`all` or explicit agent keys). See "Skill-library import and attachment" below |
| `instruction_assertions` | no | Inventory-declared required/forbidden instruction markers scoped to all agents, roles or explicit agent keys, including every-agent assertions such as the shared ripwire usage directive. See "Instruction-bundle verification" below |
| `runtime_tools` | no | Expected pinned runtime tool versions verified against the deployed image digest/lock; the image build consumes the declarative tool manifest. See "Runtime tools and promotion pipeline" below |
| `review_governance` | no | Inventory-declared review/write identity roles, target bindings and GitHub branch-protection/ruleset policy requirements. See "Review governance" below |
| `llm` | no | Opt-in model-access contract, disabled by default (`enabled: false`, no `model_grants`). When enabled, adds the optional `llm.infer` scope to each declared per-agent client and generates the generic per-alias authorization map, `authorized_aliases`, `selected_alias` and `default` exclusion/retention contract from the deny-by-default `model_grants` matrix. Each grant binds realm + exact non-`default` alias + specialized role + explicit client IDs, with optional `default_access: retain\|revoke`. See "Model access identity contract" below |
| `agentgateway_mcp_targets`, `agentgateway_env_secrets_map` | no | Empty by default. Gateway credentials resolve by convention: every alias `api_key_env` and MCP target `token_env` maps to vault variable `lowercase(env_name)` (`EXAMPLE_API_KEY` → `example_api_key`); an explicit override map exists only for non-conforming exceptions. Missing or empty resolved values fail closed before any host change. See [model-routing-requirements.md](model-routing-requirements.md) |
| `agentgateway_llm_models`, `agentgateway_llm_allowed_paths`, `agentgateway_llm_base_url_overrides` | no | Inventory-driven generic model registry (`alias` → provider, formats, `upstream_model`, `base_url`, `api_key_env`), exact allowed paths and fake-render-only base URL overrides. No provider/alias is hardcoded in role defaults; adding a model/provider edits only inventory and vault. See [model-routing-extension-guide.md](model-routing-extension-guide.md) |
| `company_export_*` | no | Structure-only portable company export/import inputs: repo URL, pinned commit/tag ref, optional subpath, include set limited to `company,agents,skills`, operator-chosen target company name, collision policy `skip\|rename`, token. See "Structure-only company export/import" below |
| `company_skills_*` | no | Inventory-driven skill library source URL, pinned ref, expected count and attachment selection (`all` or explicit agent keys). See "Skill-library import and attachment" below |
| `instruction_assertions` | no | Inventory-declared required/forbidden instruction markers scoped to all agents, roles or explicit agent keys, including every-agent assertions such as the shared ripwire usage directive. See "Instruction-bundle verification" below |
| `runtime_tools` | no | Expected pinned runtime tool versions verified against the deployed image digest/lock; the image build consumes the declarative tool manifest. See "Runtime tools and promotion pipeline" below |
| `review_governance` | no | Inventory-declared review/write identity roles, target bindings and GitHub branch-protection/ruleset policy requirements. See "Review governance" below |
| `agentgateway_ui_enabled`, `company_import_enabled`, `dns_acme_enabled`, `restricted_egress_enabled` | no | Disabled by default |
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

### Model routing gateway configuration

When `llm.enabled` is true, the gateway renders an opt-in top-level `llm`
section alongside MCP on the shared listener. The aliases, providers, upstream
model IDs, base URLs, credential env names and allowed paths are all derived
from `inventory.yml` (`agentgateway_llm_models`,
`agentgateway_llm_allowed_paths`, normalized grants); no provider or alias is
hardcoded in role defaults, playbooks or templates. Each realm gets an
independent strict JWT policy, authorization-aware model listing and the exact
path allowlist. The MCP rule additionally requires each agent's exact target
scope, so MCP-only and LLM-only tokens cannot cross paths. Feature-off rendering
has no `llm` section and no provider environment mapping.

Provider credential env names resolve to vault variables by convention
(`api_key_env` → `lowercase(api_key_env)`, MCP `token_env` →
`lowercase(token_env)`), with an explicit override map only for non-conforming
exceptions. Missing or empty resolved values fail closed before any host
change. The gateway service environment file stays root-owned mode `0640` with
`no_log` rendering; rendered config contains only variable names. The generic
registry contract is [model-routing-registry.yml](model-routing-registry.yml);
requirements, operation, extension and acceptance live in
[model-routing-requirements.md](model-routing-requirements.md),
[model-routing-operator-guide.md](model-routing-operator-guide.md),
[model-routing-extension-guide.md](model-routing-extension-guide.md) and
[model-routing-acceptance.md](model-routing-acceptance.md).

### Generic multi-alias grants and model enrollment

With `llm.enabled: true`:

- `llm.model_grants` entries may authorize a client for any number of aliases
  and a specialized role for any number of aliases. `default_access:
  retain | revoke` (default `revoke`) controls whether a granted identity keeps
  the generated `default` alias.
- Normalization produces per-identity `authorized_aliases`, a per-alias
  authorization map (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`) and a
  fail-closed `selected_alias` (`default` when authorized, otherwise the single
  authorized alias; multiple specialized aliases without `default` is
  rejected).
- The staged OpenCode config exposes only the identity's `authorized_aliases`
  on the managed `agentgateway` facade and selects its `selected_alias`.
  `bridge.json` carries the per-alias authorization map; the helper validates
  the requested alias against it before any provider request. The adapter
  accepts `OPENCODE_CONFIG_CONTENT` and per-task/per-agent overrides only among
  the identity's authorized aliases while keeping its default selection, and
  rejects direct providers, credentials, wildcards, unregistered aliases and
  plugin overrides.
- `initial-agents.json` adds each agent's normalized `opencode_model`. New
  agent creation accepts only that exact authorized selection and fails closed
  when none exists.
- Optional `model_migration_map` / `model_migration_apply` inventory inputs
  drive the reviewed migration script. The map
  (`paperclip-provisioning-model-migration/v1`) is explicit and denied by
  default; plan mode records a mode-0600 prior-selection backup; apply is
  required to update listed saved agents, and rollback restores the recorded
  prior adapter configuration. Repeated plan/apply never overwrites an existing
  prior-selection backup.
- Adapter-side validation/reconciliation of `OPENCODE_CONFIG` and
  `OPENCODE_CONFIG_CONTENT` lives in the adapter repository's
  model-enrollment documentation. Feature-on sessions always emit reconciled
  `OPENCODE_CONFIG_CONTENT` and set `OPENCODE_DISABLE_PROJECT_CONFIG=1`.

### Model access identity contract (opt-in)

Model access is disabled by default and is inert when disabled: no
`llm.infer` client scope is created or attached, no LLM token profile is
accepted, and MCP Profile-A tokens keep their existing claims. Enable it only
on the reviewed disposable installation. The input shape is:

```yaml
llm:
  enabled: false            # opt-in
  model_grants: []          # deny-by-default generic alias grants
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

`llm.model_grants` is the deny-by-default generic model grant matrix:

```yaml
llm:
  enabled: true
  model_grants:
    - realm: example
      alias: specialist
      specialized_role: specialist
      clients: ["pc-agent-operator1"]
      default_access: retain
```

Each entry binds one realm, one exact non-`default` managed model alias, a
specialized realm role declared in that realm (different from the execution
role and granting no MCP tools), and explicitly listed per-agent Keycloak
client IDs holding that role. A specialized role may authorize multiple
aliases, and a client may appear in any number of grants. The target-scope
namespace mapper reads the per-agent signed namespace from the service-account
user attribute `paperclip_mcp_namespace`; provisioning reconciles that
attribute for each declared agent and preserves unrelated attributes. Because
Keycloak 26 ignores unmanaged user attributes by default, provisioning declares
`paperclip_mcp_namespace` as a managed attribute in the realm's declarative
user profile (admin view/edit only) while preserving existing profile
attributes and groups.

The `default` alias is reserved and is never accepted as an input grant alias.
Provisioning generates the default authorization contract for each realm from
the execution role and the exclusion of all registered specialized model roles
in that realm, except identities whose grant sets `default_access: retain`. An
enrolled agent receives `default` when it holds the execution role and no
excluded specialized model role, or when retained by its grant. Assigning a
registered specialized role without listing the client in its grant denies
both that alias and `default`. See
[ADR 0002](adr/0002-model-access-identity-contract.md).

### Structure-only company export/import

Agent content is packaged as structure only from a pinned private package. The
generic `company_export_*` inputs declare:

- repo URL, a pinned commit SHA or tag, and optional subpath;
- include set limited to `company,agents,skills`;
- `company_export_company_name` (operator-chosen target company name);
- collision policy `skip` or `rename` (never `replace`) and token (resolved by
  convention or explicit override).

The package must contain only a minimal company skeleton, agent definitions
with managed instruction bundles, and skill definitions. Provisioning rejects
before apply any package or preview containing projects, goals, issues, tasks,
comments, runs, activity, budgets, memory, other history/content or
unrebindable secret values. It verifies the resolved checkout equals the pinned
ref, previews then applies through the native safe company import API with
`target: { mode: "new_company", newCompanyName: <operator-chosen name> }`,
verifies the created company carries the chosen name, rebinds env secret
placeholders by convention (`ENV_NAME` → vault `env_name`) or explicit
override failing closed when unresolved, reconciles imported agents to the
normalized model/identity bindings by stable package key, and records an
idempotent import receipt. Generic structure-only export tooling accepts any
company and explicit agent/file allowlist without exporting issues, tasks,
history or other content.

### Skill-library import and attachment

Inventory `company_skills_*` declares the skills source URL, pinned ref,
expected count and attachment selection (`all` or explicit agent keys). Import
uses the Paperclip skills import API, requires the exact source/ref and
expected count, attaches skills to selected agents while preserving each
agent's existing desired skills, and fails closed on count, source or trust
mismatch. Reruns are idempotent.

### Instruction-bundle verification

Managed agent instructions come from the imported package. Verification is
driven entirely by inventory-declared assertions (required/forbidden marker
strings, optionally scoped to all agents, roles or explicit agent keys), with
no rule text or agent names in provisioning code. An every-agent assertion
requires a marker in every agent's instruction bundle and is used for the
shared rules, including the complete upstream ripwire usage directive. Missing
or forbidden markers fail with actionable output; absent inventory assertions
skip verification.

### Runtime tools and promotion pipeline

The runtime image build consumes a declarative pinned tool manifest (name,
version, source URL, SHA-256, install path and version-check command), verifies
checksums and reports versions during build/CI, and adds a tool by manifest
entry plus image release only. Provisioning pins the image digest in
`components.lock.yml` and verifies declaratively that the deployed image digest
matches the lock and that declared tool versions match expectations; a future
tool addition is a lock bump plus verify data update with no playbook change.

The tool-release promotion pipeline is manifest-driven and triggered by
upstream release dispatch (`repository_dispatch`), a scheduled check and manual
dispatch with an optional pinned tag. It validates the source repository and
plain version tag, verifies the published release assets, checksum and version
against the manifest, updates the pinned tool entry, and opens or updates
exactly one reviewed `fix(tool): sync <tool> <version>` PR per tool. There is
no auto-merge and no automatic image release; the existing runtime image
publish workflow builds after merge.

### Review governance

Inventory declares distinct review and write identities as separate MCP
targets, service targets, roles and per-agent target bindings; token env names
resolve by the same vault convention. Verification fails closed unless declared
review role(s) hold no commit/push/review-approval-free write tools and write
roles hold no approval tool, plus a live GitHub token-permission check where
available. A generic branch-protection/ruleset policy check compares
inventory-declared repository/organization requirements (required approving
review from the review identity, dismiss stale approvals on new commits, require
pull requests and block direct pushes) and fails closed on mismatch. Where a
GitHub plan cannot require a specific reviewer, the documented operator
workaround and residual risk apply.

### Residual limits

- Each agent has one fixed MCP service target per realm assignment.
- Only exact declared aliases, exact allowlisted paths and supported provider
  formats are accepted; no wildcard, arbitrary upstream model ID, automatic
  fallback or runtime plugin download.
- Multiple specialized aliases without `default` authorization are ambiguous and
  rejected.
- The replaced single-alias and per-provider contracts are deleted with no
  compatibility layer or migration tooling.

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

Optional empty values are added only as needed for their feature and follow
the env-name convention (`EXAMPLE_API_KEY` → `example_api_key`, MCP target
`token_env` → `lowercase(token_env)`); an explicit override map exists only for
non-conforming names. Never add a provider-specific entry to role defaults or
templates to make a new credential work. Optional values are required only when
the feature or alias referencing them is enabled.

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
