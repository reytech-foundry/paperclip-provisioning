# Model, path and role extension guide

This is the required deny-by-default procedure for adding an exact model alias,
provider/base URL, public gateway path, provider credential or realm role used
for model access. It is documentation for future reviewed changes; it does
**not** authorize a third real provider/model or additional real-provider calls
in the current program.

Read these before changing anything:

- [model-routing-requirements.md](model-routing-requirements.md) — prerequisites, boundaries and approvals.
- [model-routing-operator-guide.md](model-routing-operator-guide.md) — feature flag, initial matrix, rollback and troubleshooting.
- [model-routing-acceptance.md](model-routing-acceptance.md) — exact acceptance checks and failure categories.
- [model-routing-registry.yml](model-routing-registry.yml) — the exact alias, path, credential and entitlement registry.
- [ADR 0003](adr/0003-agentgateway-exact-model-routing.md) — design decision and invariants.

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
  provider_type: <custom|deepseek|other-pinned-supported>
  upstream_model_id: <exact-id>
  request_format: <completions>
  base_url: <https://exact-origin/base or native-preset>
public_paths:
  - method: GET
    path: /v1/models
  - method: POST
    path: /v1/chat/completions
authorization:
  realm: <realm>
  specialized_role: <new-or-existing-role>
  required_execution_role: <realm-execution-role>
  default_access: <retain|revoke>
  clients: ["pc-agent-<id>"]
  scope: llm.infer
entitlement_effect:
  identities_gaining_alias: ["pc-agent-<id>"]
  identities_losing_default: ["pc-agent-<id>"]
  selected_alias_per_identity: {"pc-agent-<id>": "<alias>"}
credentials_and_data:
  gateway_env_var: <PROVIDER_API_KEY>
  vault_alias: <lowercase(gateway_env_var); override map only if non-conforming>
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

## 2. Declare role, entitlement matrix and generated default exclusion

Edit the reviewed inventory (`inventory.yml`) in one pass:

1. Add the specialized realm role to the intended realm's declarative `roles`
   inventory under `keycloak_realms[].roles` with **no** MCP `tools` and a name
   different from the realm execution role. It must not be granted any tool
   permissions; tool roles stay separate (for example `echo_reader`).
2. Add the same role name to each intended agent's `roles` list under
   `keycloak_realms[].agents[]` (while keeping the realm execution role) and
   add one `llm.model_grants` entry mapping that realm + exact alias +
   specialized role + optional `default_access` (`retain` or `revoke`; default
   `revoke`) + explicit client IDs. Role assignment alone grants nothing; the
   client must hold the specialized role and be listed explicitly.
3. Any identity may authorize any number of aliases and any specialized role
   may authorize multiple aliases. A grant's `default_access` is `revoke` by
   default; set `retain` when the granted identity should keep the generated
   `default` alias alongside its specialized aliases. A realm's registered
   specialized roles are excluded from `default` for identities that do not
   retain it; role names colliding in another realm have no effect there.
4. `roles/podman_environment/files/normalize_realms.py` validates and generates
   the entitlement contract (`authorized_aliases`, fail-closed `selected_alias`,
   `aliases` per-alias authorization map, `specialized_roles`,
   `managed_aliases`). It rejects a grant whose client does not hold the
   specialized role, conflicting `default_access` values and ambiguous
   multi-alias selections without `default`.

### Role-assignment order (no contradiction)

Because the declarative inventory is the single source of truth, a grant cannot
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

## 3. Add the exact gateway model/provider and path

Every file that can change for a new alias, role or path is listed here. After
the parameterization in this rework, adding an exact alias/role does not
require editing templates or hardcoded allowlists; only the files listed as
"edit" need changes.

### 3.1 Model registry (edit)

Edit `roles/agentgateway/defaults/main.yml` (`agentgateway_llm_models`) or set a
reviewed complete mapping in `inventory.yml`:

```yaml
agentgateway_llm_models:
  architect: <unchanged existing entry>
  default: <unchanged existing entry>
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
    provider: deepseek
    formats: [completions]
    upstream_model: <exact-native-model-id>
    base_url: ""            # keep the pinned native preset
    api_key_env: <PROVIDER_API_KEY>
```

Keep real native providers on their pinned preset base URL. For custom
providers pin the exact HTTPS origin/base path; never accept a base URL,
provider key or upstream model ID from agent input. No wildcard alias/model ID,
virtual/weighted/conditional route, failover or direct provider route.

`roles/agentgateway/templates/config.yaml.j2` already iterates
`agentgateway_llm_models` and the normalized grants, so no template edit is
needed for an exact alias. It renders `llm.models[].name` from the alias key,
the authorization rule from the identity's per-alias authorization map
(`keycloak_realms_model.llm.agents[].aliases`), including exact client,
required roles and forbidden registered specialized roles.

### 3.2 Provider credential wiring (convention, no mapping edit)

The gateway keeps provider credentials only in its root-owned mode-`0640`
service environment file (`/etc/agentgateway/agentgateway.env`, `no_log`). A
credential env name maps by convention to the top-level vault variable
`lowercase(env_name)`:

- MODEL `api_key_env: EXAMPLE_API_KEY` resolves vault variable `example_api_key`.
- MCP target `token_env: EXAMPLE_TOKEN` resolves vault variable `example_token`.
- Existing non-conforming exceptions live only in
  `agentgateway_env_secret_overrides` in
  `roles/agentgateway/defaults/main.yml` (or inventory override); an entry maps
  the env name to its explicit vault variable name. Do not add conforming names
  there. An inventory override replaces the role-default map, so repeat the
  existing non-conforming entries when overriding it.

Adding a model or provider therefore needs no role defaults, playbook, template,
assertion or `vault.example.yml` edit. In `vault.yml` (encrypted, local only),
supply the real value for the derived vault variable name. Never put values in
`inventory.yml`, OpenCode config, sandbox mounts, argv, docs or evidence.
Reusing an existing approved provider secret means reusing its existing vault
variable and env name. The wiring is:

1. **Derivation (no edit):**
   `roles/agentgateway/defaults/main.yml` builds
   `agentgateway_effective_env_secrets_map` from every MCP target `token_env`
   and, when `llm.enabled` is true, every `agentgateway_llm_models` alias
   `api_key_env`, applying `agentgateway_env_secret_overrides` only for
   non-conforming names.
2. **Template (no edit):** `roles/agentgateway/templates/agentgateway.env.j2`
   emits `agentgateway_effective_env_secrets_map`.
3. **Pre-host and role assertions (no per-provider edit):**
   `playbooks/install.yml` pre_tasks include
   `roles/agentgateway/tasks/validate.yml` task "Require resolved gateway secrets
   for every declared model and MCP target" before the first host-changing role,
   failing closed when any resolved value is missing or empty or the resolved
   key set does not match the declared env names. The Agentgateway role includes
   the same validation as defense in depth. Task "Require gateway-only provider
   credentials and exact aliases when model access is enabled" checks exact
   registered aliases and uppercase env-style `api_key_env` values without any
   hardcoded provider allowlist.
4. **Validate-only (no edit):** the pinned Agentgateway `--validate-only`
   command receives the same `agentgateway_effective_env_secrets_map`.
5. **No sandbox secret:** OpenCode config, adapter env and per-agent mounts
   receive only the alias/config and the non-secret auth placeholder; never the
   provider key or Keycloak JWT.

### 3.3 Path allowlist (edit only if an approved path is added)

The exact path allowlist is consumed from `agentgateway_llm_allowed_paths`.
Its baseline values are declared in `roles/agentgateway/defaults/main.yml`:

```yaml
agentgateway_llm_allowed_paths:
  - method: GET
    path: /v1/models
  - method: POST
    path: /v1/chat/completions
```

To add an approved exact path, set the complete list in `inventory.yml`
(`agentgateway_llm_allowed_paths`, exact method+path pairs). Both rendered
consumers read that variable:

- Gateway config: `roles/agentgateway/templates/config.yaml.j2` renders the
  `llm.policies.authorization.rules` path clauses from it.
- Per-agent bridge config: `roles/podman_environment/templates/bridge.json.j2`
  renders `llm.allowedPaths` from it (falling back to the same two exact paths
  when the variable is unset). This template is the actual rendered allowlist
  for the helper; editing only the helper defaults has no effect on the host.

Also update `docs/model-routing-registry.yml` (`public_paths`) and coordinate
the helper-side default/documentation (`keycloak-mcp-helper/src/llmProfile.ts`
`DEFAULT_ALLOWED_GATEWAY_PATHS` and helper docs) in the same reviewed change so
the helper primary allowlist and rendered bridge config agree. Never enable
arbitrary prefix forwarding. Unknown models and paths must fail before any
provider call.

## 4. Reconcile OpenCode and adapter

1. **Staged OpenCode config (no edit for an alias/role):**
   `roles/podman_environment/templates/opencode.json.j2` stages only the exact
   facade model keys from that identity's `authorized_aliases`, and emits the
   selected alias for that agent. It
   stages `enabled_providers: ["agentgateway"]`, the single
   `@ai-sdk/openai-compatible` provider at `https://<gateway>/v1`, the bundled
   absolute-path plugin, `timeout`/`headerTimeout`/`chunkTimeout: false`, and
   disables automatic auxiliary calls
   (`agent.title.disable: true`, `agent.summary.disable: true`,
   `agent.compaction.disable: true`, `compaction.auto: false`) while keeping
   `small_model` equal to the selected alias.
2. **Bridge config (no edit for an alias/role):**
   `roles/podman_environment/templates/bridge.json.j2` emits exact
   `allowedPaths` and the per-alias authorization map
   `llm.aliases.<alias>.requiredRoles` / `forbiddenRoles` for that identity's
   authorized aliases. The helper validates the requested exact alias against
   that map; it no longer relies on a hardcoded alias or role name.
3. **Initial agents and new-agent creation (no edit):**
   `roles/podman_environment/templates/initial-agents.json.j2`,
   `roles/podman_environment/files/ensure_paperclip_agents.py` and
   `roles/podman_environment/files/provision_paperclip.py` accept any exact
   `agentgateway/<alias>` selection present in the normalized model (regex
   `^agentgateway/[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`), and fail closed on
   null/unknown/wildcard selections. Feature-off keeps the legacy
   `openai/gpt-5.2-codex` fallback.
4. **Migration map (edit only to add identities):**
   `roles/podman_environment/files/migrate_agent_models.py` validates `to` as
   an exact `agentgateway/<alias>` (no wildcard/other provider). Copy
   `roles/podman_environment/files/model-migration-map.example.json` to a
   reviewed map with the exact alias, run plan mode first, then apply; the
   backup records only changed entries and never overwrites an existing
   pre-migration backup on repeated plan/apply.
5. **Adapter (no edit for an alias/role):**
   `paperclip-podman-adapter/environment-plugin/src/opencodeConfig.js` accepts the exact alias
   set staged in `opencode.json` (every key matching the exact alias pattern,
   each model entry only `{name}`) instead of hardcoding `architect`/`default`;
   the selected `model`/`small_model` and all `agent`/`mode` overrides must be
   `agentgateway/<one of those staged aliases>`. It always emits a reconciled
   `OPENCODE_CONFIG_CONTENT` even when Paperclip supplied none, forcing
   `enabled_providers`, the staged provider facade/options, exact models,
   bundled plugin, staged MCP entry, the selected alias and the auxiliary-call
   disable flags. It sets `OPENCODE_DISABLE_PROJECT_CONFIG=1` and
   `OPENCODE_CONFIG` for feature-on sessions so project `.opencode`
   config/plugin auto-discovery cannot override or bypass provider/model/plugin
   sanitization on pinned OpenCode 1.18.34. Extend the bundled plugin allowlist
   only when a new exact path is approved; retain exact gateway-origin pinning,
   CA trust, redirect refusal, offline loading and in-memory single-purpose
   token renewal.
6. **Retry/no-replay:** OpenCode 1.18.34 has no global retry config; primary
   calls use `maxRetries: input.retries ?? 0` (zero), and the only `retries: 2`
   path (title generation) plus summary/compaction are disabled by the staged
   flags above. No fallback or alternate-model selection is configured.

## 5. Verify, review and request a new real-provider decision

1. Run the host-free extension proof on a clean fake-only fixture (the
   repository includes a `reviewer` alias/role fixture):
   `python3 tests/model_routing_extension_test.py`. It proves the exact alias
   renders through the normalized model, OpenCode facade, bridge per-alias
   authorization map, initial-agent selection, gateway config,
   env wiring, new-agent resolution and migration map, and that unregistered
   roles, grant-without-role, tampered aliases, wildcard models and unlisted
   paths remain denied.
2. Also run feature-off regression, clean feature-on rendering, exact
   model-list filtering, allowed-role success, role-less/unenrolled/other-role
   denial, default exclusion/retention (`default_access`), ambiguous
   multi-alias selection, cross-realm collision, unknown model/path
   denial, no-upstream-call-on-denial, exact upstream model/base-URL checks,
   request/stream/tool-call shapes, renewal, no-replay/no-fallback, config
   precedence, offline startup and secret scans.
3. Use fake OpenAI-compatible upstreams for all extension development and
   ordinary review. Regenerate evidence for changed bytes and obtain independent
   security and operability reviews of the role matrix, fake/real renders,
   migration map, path allowlist and docs before any live call.
4. Any new real provider or model requires a separate user decision with its own
   fixed synthetic manifest, quota check, input/output limits and hard attempt
   cap. The initial 24-attempt budget cannot be reused or increased. Unsupported
   paths/formats or missing quota stop the extension.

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
   grant; regenerate default exclusions/retention; verify prior model access and all MCP
   checks without real-provider calls. Remove the role definition, provider
   secret mapping and vault variable only after no caller or configuration
   references them. Denying the specialized alias takes effect immediately for
   new requests and within the 120-second token lifetime bound for existing
   tokens; role removal alone never rewrites saved OpenCode configuration.
