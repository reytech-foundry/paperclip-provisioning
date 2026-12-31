# Model, path and role extension guide

This is the reviewed procedure for adding an exact model alias, provider,
base URL, public gateway path, provider credential or specialized realm role
used for model access. Adding a model or provider requires editing only
`inventory.yml` and `vault.yml` (plus the reviewed installation). It does not
require editing role defaults, playbooks, templates or example vault files,
and it does not require a helper or adapter code change.

All examples use invented placeholders. Read these before changing anything:

- [model-routing-requirements.md](model-routing-requirements.md) — prerequisites, boundaries and approvals.
- [model-routing-operator-guide.md](model-routing-operator-guide.md) — feature flag, generic contract, rollback and troubleshooting.
- [model-routing-acceptance.md](model-routing-acceptance.md) — exact acceptance checks and failure categories.
- [model-routing-registry.yml](model-routing-registry.yml) — the generic registry contract and invented placeholder examples.
- [ADR 0002](adr/0002-model-access-identity-contract.md) and [ADR 0003](adr/0003-agentgateway-exact-model-routing.md) — grant and routing decisions.

## 1. Open an extension record before any configuration change

Record every field in one reviewed change proposal; a missing field makes the
extension incomplete.

```yaml
schema: paperclip-provisioning-model-routing-extension/v1
public_selection:
  opencode_selection: agentgateway/<alias>
  gateway_alias: <alias>
  wildcard_allowed: false
upstream:
  provider_type: <custom|pinned-native-type>
  upstream_model_id: <exact-id>
  request_format: <completions>
  base_url: <https://exact-origin/base or pinned-native-preset>
public_paths:
  - method: GET
    path: /v1/models
  - method: POST
    path: /v1/chat/completions
authorization:
  realm: <realm>
  specialized_role: <new-or-existing-role>
  required_execution_role: <realm-execution-role>
  clients: ["pc-agent-<id>"]
  default_access: retain | revoke
  scope: llm.infer
entitlement_effect:
  identities_gaining_alias: ["pc-agent-<id>"]
  identities_retaining_default: ["pc-agent-<id>"]
  selected_alias_per_identity: {"pc-agent-<id>": "<alias-or-default>"}
credentials_and_data:
  api_key_env: <PROVIDER_API_KEY>
  vault_variable: <lowercase(PROVIDER_API_KEY) or explicit override>
  quota: <disposable-test-quota-if-any>
  data_classification: fixed-synthetic-only
  keycloak_jwt_sent_upstream: false
  sandbox_provider_key: false
verification:
  fake_upstream_fixtures: <paths>
  negative_cases: <list>
  streaming_tool_calls: <required?>
  migration_checks: <list>
  independent_reviews: [security, operability]
  real_canary_manifest: <separate-approval-required>
rollback:
  prior_role_assignments: <backup>
  prior_model_selections: <backup>
  prior_configuration_refs: <refs>
  steps: <remove-grant-preserve-mcp>
```

Confirm the pinned Agentgateway v1.6.0, helper, adapter and OpenCode 1.18.34
versions support the provider type, format and exact path. If they do not, stop
and request a new plan. This procedure never authorizes an upgrade, fork, binary
patch, new protocol, wildcard path, arbitrary upstream model ID or automatic
provider fallback.

## 2. Declare role, entitlement matrix and selected alias in inventory

Edit the reviewed `inventory.yml` in one pass:

1. Add the specialized realm role to the intended realm's declarative `roles`
   inventory under `keycloak_realms[].roles` with **no** MCP `tools` and a name
   different from the realm execution role. Tool roles stay separate.
2. Assign the role to each intended agent under `keycloak_realms[].agents[]`
   (while keeping the realm execution role).
3. Add one `llm.model_grants` entry per realm + exact alias + specialized role
   + explicit client IDs. A specialized role may authorize multiple aliases and
   a client may appear in any number of grants. Set `default_access: retain`
   when a granted identity should keep the generated `default` alias in addition
   to its specialized alias(es); the default is `revoke`.
4. Normalization produces `authorized_aliases`, a per-alias authorization map
   (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`) and a fail-closed
   `selected_alias`. `selected_alias` is `default` when authorized, otherwise
   the identity's single authorized alias. Multiple specialized aliases without
   `default` is ambiguous and rejected.
5. The generator excludes all registered specialized model roles of a realm
   from that realm's generated `default` grant unless a grant sets
   `default_access: retain`. Role assignment alone grants nothing; the client
   must hold the specialized role and be listed explicitly in the grant.
   Role names colliding in another realm have no effect there.

### Role-assignment order (no contradiction)

The declarative inventory is the single source of truth, so a grant cannot
reference a client that does not hold the specialized role in that same
inventory. To review and render a grant **before** any host change, use an
offline disposable fixture: normalize and render the candidate inventory with
the test client already holding the role, run all fake-upstream and negative
checks, and record sanitized output. Then apply the reviewed inventory once.
Do **not** deploy a grant whose clients have no role and do not try to render a
single declarative inventory with the role missing. If a phased live rollout is
required, phase A deploys only the inert role declaration (no `model_grants`
entry, no agent holding it); phase B applies the reviewed grant and role
assignment together for the explicitly enrolled test identity, followed by the
bounded canary and then migration of only the listed identities.

## 3. Add the exact gateway model/provider and path (inventory only)

### 3.1 Model registry (edit `inventory.yml` only)

Add the exact alias entry to `agentgateway_llm_models` in `inventory.yml`.
Do not edit `roles/agentgateway/defaults/main.yml`; role defaults contain no
tenant provider or alias list:

```yaml
agentgateway_llm_models:
  <alias>:
    provider: custom
    formats: [completions]
    upstream_model: <exact-upstream-model-id>
    base_url: "https://<exact-provider-origin>/v1"
    api_key_env: <PROVIDER_API_KEY>
```

```yaml
# Example exact native-provider alias (only pinned supported native types).
  <alias>:
    provider: <pinned-native-type>
    formats: [completions]
    upstream_model: <exact-native-model-id>
    base_url: ""            # keep the pinned native preset
    api_key_env: <PROVIDER_API_KEY>
```

Keep real native providers on their pinned preset base URL. For custom
providers pin the exact HTTPS origin/base path; never accept a base URL,
provider key or upstream model ID from agent input. No wildcard alias/model ID,
virtual/weighted/conditional route, failover or direct provider route.

The gateway config template iterates `agentgateway_llm_models` and the
normalized grants, so no template edit is needed. It renders the model list,
the per-alias authorization rules and the generated `default` exclusions from
inventory.

### 3.2 Provider credential wiring (edit `vault.yml` only)

The gateway keeps provider credentials only in its root-owned mode-`0640`
service environment file (`/etc/agentgateway/agentgateway.env`, `no_log`).
The generic convention resolves every alias `api_key_env` (and MCP target
`token_env`) to vault variable `lowercase(env_name)`:

- `PROVIDER_API_KEY` → vault variable `provider_api_key`.
- `EXAMPLE_API_KEY` → vault variable `example_api_key`.

1. **Vault value (edit `vault.yml`):** add the value under the
   convention-derived vault variable name. An explicit override map exists only
   for a non-conforming exception; do not per-provider edit role defaults or the
   example vault. Never put values in `inventory.yml`, OpenCode config, sandbox
   mounts, argv, docs or evidence. Reusing an existing approved provider secret
   means reusing its existing env/vault name.
2. **No secrets map edit:** provisioning derives the gateway env map from all
   alias `api_key_env` values (and MCP target `token_env` values). Missing or
   empty resolved values fail closed before any host change.
3. **Template (no edit):** the gateway env template emits the effective map.
4. **Role assertion (no per-provider edit):** provisioning checks that every
   declared alias has exactly one model entry, that every referenced env name
   resolves to a non-empty vault value, and that the pinned `--validate-only`
   environment uses the same map.
5. **No sandbox secret:** OpenCode config, adapter env and per-agent mounts
   receive only the alias/config and the non-secret auth placeholder; never the
   provider key or Keycloak JWT.

### 3.3 Path allowlist (edit only if an approved path is added)

The exact path allowlist is consumed from `agentgateway_llm_allowed_paths`:

```yaml
agentgateway_llm_allowed_paths:
  - method: GET
    path: /v1/models
  - method: POST
    path: /v1/chat/completions
```

To add an approved exact path, set the complete list in `inventory.yml`.
Both rendered consumers read that variable:

- Gateway config renders the `llm.policies.authorization.rules` path clauses
  from it.
- Per-agent bridge config renders `llm.allowedPaths` from it.

Also update `docs/model-routing-registry.yml` (`public_paths`) and coordinate
the helper-side default/documentation in the same reviewed change so the helper
primary allowlist and rendered bridge config agree. Never enable arbitrary
prefix forwarding. Unknown models and paths must fail before any provider call.

## 4. Reconcile OpenCode and adapter (no edits)

1. **Staged OpenCode config:** derives the exact facade model keys from the
   identity's normalized `authorized_aliases` and emits its `selected_alias`. It
   stages `enabled_providers: ["agentgateway"]`, the single provider facade at
   `https://<gateway>/v1`, the bundled absolute-path plugin, timeout options
   `false`, and auxiliary-call disable flags while keeping `small_model` equal
   to the selected alias.
2. **Bridge config:** emits exact `allowedPaths` and the generic per-alias
   authorization map (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`) from
   the normalized grant matrix. The helper validates the exact requested alias
   against that map; there is no hardcoded alias or role name.
3. **Initial agents and new-agent creation:** accept any exact
   `agentgateway/<alias>` selection present in the identity's normalized
   authorized alias set and fail closed on null/unknown/unauthorized/wildcard
   selections. Feature-off keeps the existing fallback.
4. **Migration map:** validates `to` as an exact `agentgateway/<alias>`
   authorized for that identity. Copy the reviewed migration-map example to a
   reviewed map, run plan mode first, then apply; backups never overwrite an
   existing pre-migration backup on repeated plan/apply.
5. **Adapter:** accepts the exact authorized alias set staged in `opencode.json`
   and allows `OPENCODE_CONFIG_CONTENT` and per-task/per-agent overrides only
   among those aliases while keeping the identity's default selection. It
   always emits a reconciled `OPENCODE_CONFIG_CONTENT`, sets
   `OPENCODE_DISABLE_PROJECT_CONFIG=1` for feature-on sessions, and rejects
   direct providers, credentials, arbitrary models, wildcards, unregistered
   aliases and plugin overrides. Extend the bundled plugin allowlist only when
   a new exact path is approved; retain exact gateway-origin pinning, CA trust,
   redirect refusal, offline loading and in-memory single-purpose token
   renewal.
6. **Retry/no-replay:** OpenCode 1.18.34 has no global retry config; primary
   calls use zero retries, and title plus summary/compaction are disabled by the
   staged flags above. No fallback or alternate-model selection is configured.

## 5. Verify, review and request a new real-provider decision

1. Run the host-free extension proof on a clean fake-only fixture (an invented
   `reviewer`/`specialist` style alias/role fixture) using invented placeholder
   aliases, providers and credentials. It proves the exact alias renders through
   the normalized model, OpenCode facade, per-alias bridge authorization,
   initial-agent selection, gateway config, convention-derived env wiring,
   new-agent resolution and migration map, and that unregistered roles,
   grant-without-role, tampered aliases, wildcard models and unlisted paths
   remain denied.
2. Also run feature-off regression, clean feature-on rendering, exact
   model-list filtering, allowed-role success, role-less/unenrolled/other-role
   denial, default exclusivity and `default_access: retain`, cross-realm
   collision, unknown model/path denial, no-upstream-call-on-denial, exact
   upstream model/base-URL checks, request/stream/tool-call shapes, renewal,
   no-replay/no-fallback, config precedence, offline startup and secret scans.
3. Use fake OpenAI-compatible upstreams for all extension development and
   ordinary review. Regenerate evidence for changed bytes and obtain independent
   security and operability reviews of the role matrix, fake/real renders,
   migration map, path allowlist and docs before any live call.
4. Any new real provider or model requires a separate user decision with its own
   fixed synthetic manifest, quota check, input/output limits and hard attempt
   cap. Unsupported paths/formats or missing quota stop the extension.

## 6. Migrate, document and roll back

1. Apply the reviewed inventory/configuration as described in section 2's
   role-assignment order: offline fixture render first, then apply the single
   reviewed role+grant set (or the inert role declaration followed by the
   reviewed grant+assignment), run the approved canary with one explicitly
   enrolled test identity where separately authorized, then migrate only the
   listed identities and verify each role/alias/selection tuple.
2. Update requirements, registry, operator, extension, acceptance docs,
   glossary and ADR when the authorization or routing policy changes. A
   role-assignment-only or route-only change is incomplete.
3. **Rollback:** stop callers; restore recorded prior OpenCode selections and
   component/config refs; remove the new role assignments and exact alias/path
   grant; regenerate default exclusions; verify prior model access and all MCP
   checks without real-provider calls. Remove the role definition, provider
   model entry and vault variable only after no caller or configuration
   references them. Denying a specialized alias takes effect immediately for
   new requests and within the 120-second token lifetime bound for existing
   tokens; role removal alone never rewrites saved OpenCode configuration.

## 7. Residual limits

- Each agent keeps one fixed MCP service target per realm assignment; adding a
  second target for the same agent is not supported by this contract.
- Only exact declared aliases, exact allowlisted paths and supported provider
  formats are accepted; there is no wildcard, arbitrary upstream model ID,
  automatic fallback or runtime plugin download.
- An identity whose grants leave multiple specialized aliases without
  `default` has no valid selected alias and fails closed.
- The replaced single-alias contract is deleted with no compatibility layer or
  migration tooling.
