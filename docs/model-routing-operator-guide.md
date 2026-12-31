# Model-routing operator guide

Prerequisites and boundaries are in [model-routing-requirements.md](model-routing-requirements.md).
The generic contract shape and invented placeholder registry are in
[model-routing-registry.yml](model-routing-registry.yml). All values here are
invented placeholders; use disposable values only and never paste credentials,
tokens or real company data into docs, inventories committed to public repos or
evidence.

## 1. Feature flag and inventory

The feature is disabled by default. A feature-off install renders no `llm`
section, creates no `llm.infer` scope, maps no provider credentials and keeps
the MCP-only behavior.

Model routing is configured entirely through `inventory.yml` and `vault.yml`:

- `agentgateway_llm_models` declares each exact alias, provider type, formats,
  upstream model ID, base URL and `api_key_env`.
- `agentgateway_llm_allowed_paths` declares the exact gateway paths.
- `llm.model_grants` declares the deny-by-default realm/alias/specialized-role/
  clients grants and optional `default_access: retain | revoke`.
- `keycloak_realms` declares roles, agents and MCP targets.
- `vault.yml` holds credential values under variables named by convention:
  `lowercase(api_key_env)` and `lowercase(token_env)`.

Disposable placeholder inventory fragment:

```yaml
keycloak_realms:
  - name: example
    execution_role: executor
    service_targets:
      - name: echo
        serviceAudience: svc-echo
        scope: target:echo
        permissions: [echo.read]
    roles:
      - name: executor
        description: Base Profile-A execution role
      - name: specialist
        description: Specialist model role; grants no MCP tools
      - name: echo_reader
        description: Read-only echo access
        tools:
          - target: echo
            tool: echo
            permission: echo.read
    agents:
      - agent_id: operator1
        agent_name: Operator One
        target: echo
        roles: [executor, specialist, echo_reader]
      - agent_id: worker1
        agent_name: Worker One
        target: echo
        roles: [executor, echo_reader]

agentgateway_llm_models:
  specialist:
    provider: custom
    formats: [completions]
    upstream_model: example-large-model
    base_url: "https://api.example.invalid/v1"
    api_key_env: EXAMPLE_API_KEY
  default:
    provider: custom
    formats: [completions]
    upstream_model: example-default-model
    base_url: "https://api.example.invalid/v1"
    api_key_env: EXAMPLE_DEFAULT_API_KEY

llm:
  enabled: true
  model_grants:
    - realm: example
      alias: specialist
      specialized_role: specialist
      clients: [pc-agent-operator1]
      default_access: retain
```

The vault file for this invented example needs `example_api_key` and
`example_default_api_key`. Missing or empty resolved values stop the role
before any host change. Leave `llm.enabled: false` and `model_grants: []` in
any inventory that is not the approved disposable installation.

## 2. Generic role/alias/member contract

There is no fixed alias list. The managed aliases are the reserved `default`
plus every alias declared in `agentgateway_llm_models` and referenced by a
grant. Membership is always the per-agent Keycloak client identity, never a job
title.

Exact generated rules:

- An identity is authorized for every alias whose grant lists its client and
  whose specialized role it holds, plus `default` when it holds the realm
  execution role and no registered specialized role (or when a grant sets
  `default_access: retain`).
- `selected_alias` is `default` when authorized, otherwise the identity's
  single authorized alias. Multiple specialized aliases without `default` is
  ambiguous and rejected.
- Only the identity's `authorized_aliases` are staged into its OpenCode config.
- The helper and adapter accept only exact authorized aliases; no wildcard,
  arbitrary provider or upstream model ID is accepted.

## 3. Per-agent enrollment and gateway-only credentials

1. Declare each role in `keycloak_realms[].roles` (no MCP tools) and assign it
   to the intended agents. List the exact client IDs in `llm.model_grants`.
2. Add the model entry to `agentgateway_llm_models` with `api_key_env`. The
   vault variable is `lowercase(api_key_env)` unless an explicit override map
   maps a non-conforming name. Add placeholder names to `vault.example.yml`
   only when extending the public example; do not edit role defaults, playbook
   or templates.
3. In `vault.yml`, set the values for the convention-derived vault variables.
   They map only to the corresponding gateway env names in
   `/etc/agentgateway/agentgateway.env` (root-owned, mode `0640`, `no_log`)
   when `llm.enabled` is true. Missing values stop the role before any host
   change. Never place values in `inventory.yml`, OpenCode config, sandbox
   mounts, process arguments or evidence.
4. Run the normal reviewed installation:
   `ansible-playbook -i inventory.yml --ask-vault-pass playbooks/install.yml`.
   The role validates the rendered combined MCP/LLM config with pinned
   Agentgateway v1.6.0 `--validate-only` with the same environment map before
   starting/restarting the unit.

## 4. Feature-off and feature-on rendering review

Before applying:

- **Feature off:** render `roles/agentgateway/templates/config.yaml.j2` with
  the disabled model; confirm no `llm:` key, no `apiKey`/secret names, and MCP
  target-scope rules still present. Confirm `agentgateway.env.j2` renders no
  provider env names. Expected: unchanged MCP behavior.
- **Real render:** with LLM enabled, render the config with placeholder vault
  values; confirm the derived alias list matches inventory, each alias has the
  declared exact provider/model/base URL, strict multi-realm JWT providers,
  the exact path allowlist, and no wildcard/fallback/virtual/direct OpenAI
  route.
- **Fake render:** apply explicit test-only base URL overrides for declared
  aliases; confirm the only semantic difference from the real render is those
  overrides and that no fake endpoint or test credential appears in the real
  render.

Retain sanitized render hashes and the semantic diff, never secret values.

## 5. OpenCode configuration layers (owned with the adapter)

The adapter validates and reconciles both configuration layers; detail and the
exact adapter contract live in the adapter repository's model-enrollment
documentation.

- Staged `OPENCODE_CONFIG`: when `llm.enabled` is true, the staged config keeps
  the MCP `agentgateway` block and adds the bundled absolute-path plugin, the
  `agentgateway` OpenAI-compatible provider facade at
  `https://<agentgateway_domain>/v1` with only the identity's
  `authorized_aliases`, `timeout`/`headerTimeout`/`chunkTimeout: false`,
  auxiliary-call disable flags, and global `model`/`small_model` set to the
  identity's `selected_alias`. `bridge.json` adds the `llm` block
  (`scope: llm.infer`, exact gateway origin, exact allowed paths from
  `agentgateway_llm_allowed_paths`, and the generic per-alias authorization
  map `llm.aliases.<alias>.requiredRoles/forbiddenRoles`).
- Later-merged `OPENCODE_CONFIG_CONTENT`: at each managed execute the adapter
  always emits a reconciled document even when Paperclip supplied none, sets
  `OPENCODE_DISABLE_PROJECT_CONFIG=1` so project `.opencode` config/plugin
  auto-discovery cannot override sanitization on pinned OpenCode 1.18.34,
  replaces direct provider definitions, credentials, arbitrary model IDs,
  plugin overrides and agent/mode provider overrides; forces
  `enabled_providers`, the facade/options, the plugin entry, the staged MCP
  entry, the auxiliary-call disable flags, the identity's default selection,
  and allows per-task/per-agent overrides only among its authorized aliases;
  preserves unrelated settings and other MCP servers; sets the non-secret
  `OPENCODE_AUTH_CONTENT` placeholder; and strips known direct provider key
  environment variables.
- Feature-off staged `opencode.json` remains the MCP-only document and the
  adapter passes `OPENCODE_CONFIG_CONTENT` through unchanged.
- Image promotion: the helper release tarball installed under
  `/opt/keycloak-mcp-helper/` contains both the compiled bridge and
  `dist/plugin/opencode-agentgateway-auth.js`; image build imports the plugin
  offline and fails closed if absent. Update pins only through the reviewed
  helper-sync flow after the helper candidate is published; never vendor helper
  source or download plugins at runtime.
- Verify offline startup has no network/package-manager activity, requests are
  injected only for the exact gateway origin and allowed paths, and redirects
  or substituted endpoints fail before token disclosure.

## 6. Discovery, inference, renewal and denial checks

Use disposable placeholders and sanitized output. Expected results for the
invented example above:

```sh
# Model discovery — no provider call, only the caller's authorized aliases.
curl -sS -H "Authorization: Bearer $DISPOSABLE_OPERATOR_JWT" \
  http://127.0.0.1:3000/v1/models
# expected data ids include the identity's authorized aliases

curl -sS -H "Authorization: Bearer $DISPOSABLE_WORKER_JWT" \
  http://127.0.0.1:3000/v1/models
# expected data ids: ["default"]

# Inference — use fixed synthetic text only.
curl -sS -H "Authorization: Bearer $DISPOSABLE_OPERATOR_JWT" \
  -H "Content-Type: application/json" \
  -d '{"model":"specialist","messages":[{"role":"user","content":"synthetic health check"}]}' \
  http://127.0.0.1:3000/v1/chat/completions
```

Denial checks must return forbidden/unauthorized with no provider call:

- An identity not authorized for an alias requesting that alias (for example
  `worker1` requesting `specialist`), and a default-only identity requesting a
  specialized alias.
- MCP Profile-A token requesting `/v1/models` or `/v1/chat/completions`.
- LLM-only token calling MCP discovery/tools.
- Combined-scope token on both paths.
- Missing/malformed/expired claims, wrong issuer/audience/azp/key/kid/scope,
  missing execution role, unknown client, cross-realm colliding role/kid/client.
- Unknown model (not found), malformed model field (client error), unlisted
  paths (forbidden) — all before any upstream request.

Renewal: after the 60-second proactive renewal point, the next request uses a
fresh valid token; concurrent requests coalesce renewal; the old token is never
replayed after a 401. Check gateway metrics/logs for sanitized entries only.

## 7. Upgrade, migration, rollback, troubleshooting and closeout

- **Upgrade:** component versions are pinned; this contract does not upgrade
  Agentgateway or OpenCode. Roll out only through the reviewed candidate flow
  on the disposable host.
- **New-agent defaults:** feature-off creation keeps the existing fallback in
  both provisioning creation paths. When `llm.enabled` is true,
  `initial-agents.json` adds each agent's normalized `selected_alias` and both
  paths create new managed agents with `agentgateway/<selected_alias>`. An
  agent with no authorized alias fails closed instead of receiving a
  direct-provider fallback. Existing saved agents are never rewritten
  implicitly.
- **Migration:** after any bounded canary passes, copy the reviewed and
  parameterized migration map example to a reviewed disposable-host map with
  each listed agent UUID and run it in plan mode first
  (`model_migration_apply` defaults to false). The map schema is
  `paperclip-provisioning-model-migration/v1`; each entry lists `agent_id`
  (Paperclip UUID), `agent_slug`, `from` prior model and `to` one of the
  identity's authorized `agentgateway/<alias>` selections. Plan mode verifies
  the current saved model matches `from` and writes the prior-selection backup
  under the staged version's `model-migration/` directory (mode 0600, schema
  `paperclip-provisioning-model-migration-backup/v1`). Set
  `model_migration_apply: true` only for the reviewed disposable host. The
  script preserves unrelated `adapterConfig` fields, is idempotent, refuses
  agents not in the map or with unexpected current models, and never rewrites
  an existing production host. Repeated plan/apply never overwrites the
  original pre-migration backup. Restore prior selections after stopping
  callers by running the candidate migration script with the required
  `--rollback --backup-in` flags. Rollback refuses if a saved model is no
  longer the migrated value.
- **Adapter deployment:** the runtime image carries the bundled helper plugin;
  the adapter reconciles both OpenCode layers at runtime. Deploy only exact
  reviewed helper → adapter/runtime-image → provisioning candidates through
  the verified private release flow.
- **Rollback (config-only):** stop callers, set `llm.enabled: false` (or remove
  the approved migration/grant), re-run installation to render feature-off
  configuration and remove `llm.infer` attachment and provider env mapping,
  restore recorded prior OpenCode selections and reviewed component refs, then
  verify MCP discovery/tool behavior and expired-token rejection without real
  provider calls. Do not use the destructive environment rollback playbook for
  routine config-only reversal.
- **Troubleshooting categories:** claims/scope/audience/role/route/provider/TLS/
  renewal/retry/precedence — see [model-routing-acceptance.md](model-routing-acceptance.md).
  Use admin config dump/metrics and sanitized logs; never print tokens, keys,
  assertions or sensitive prompts.
- **Closeout:** disable live provider access or stop callers unless the user
  explicitly chooses to leave the disposable installation active; record final
  host disposition and reconcile provider attempt counts with the manifest.

Residual limits: each agent keeps one fixed MCP target per realm assignment;
interfaces only support exact allowlisted paths/formats; ambiguous multi-alias
selections without `default` fail closed; there is no compatibility layer or
migration tooling for the replaced single-alias contract.
