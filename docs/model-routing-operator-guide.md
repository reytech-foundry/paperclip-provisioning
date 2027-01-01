# Model-routing operator guide

Prerequisites and boundaries are in [model-routing-requirements.md](model-routing-requirements.md).
The exact aliases, paths and initial membership are in
[model-routing-registry.yml](model-routing-registry.yml). Use placeholders or
disposable values only; never paste credentials, tokens or real company data.

## 1. Feature flag and inventory

The feature is disabled by default. A feature-off install renders no `llm`
section, creates no `llm.infer` scope, maps no provider credentials and keeps
v1.1.4 MCP and OpenCode behavior.

Disposable-test enablement inventory fragment (replace names with disposable
values):

```yaml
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

Leave `llm.enabled: false` and `model_grants: []` in any inventory that is not
the approved disposable installation.

## 2. Initial role/alias/member matrix

| Managed alias | Selection | Upstream | Authorized identities |
|---|---|---|---|
| `architect` | `agentgateway/architect` | Moonshot `kimi-k3.1-pro`, custom completions, `https://api.moonshot.ai/v1` | Only service-account clients explicitly listed in a grant naming the `architect` specialized role and holding that role (a role may authorize multiple aliases) |
| `default` | `agentgateway/default` | DeepSeek `deepseek-flash`, native preset base URL | Enrolled agents holding the realm execution role and no registered specialized model role in that realm, plus granted identities whose grants set `default_access: retain` |

Initial disposable membership: CTO (`pc-agent-cto`) is the only `architect`;
all other enrolled execution-role agents receive `default`. A client may be
listed in any number of grants and a specialized role may authorize multiple
aliases; `authorized_aliases`, fail-closed `selected_alias` and `default`
retention/revocation follow the normalized contract in
[configuration.md](configuration.md). Membership is always the per-agent
Keycloak identity, never a Paperclip title.

## 3. Per-agent enrollment and gateway-only credentials

1. Declare the role (no tools) and assign it only to intended agents in the
   reviewed migration map; list the exact client IDs in `llm.model_grants`.
2. In `vault.yml`, set the approved disposable-test values for the provider
   credential vault variables. By convention each enabled model alias
   `api_key_env` resolves the vault variable `lowercase(api_key_env)` (for
   example `EXAMPLE_API_KEY` -> `example_api_key`), and MCP target `token_env`
   resolves the same way; non-conforming exceptions use
   `agentgateway_env_secret_overrides`. The current initial aliases use the
   existing non-conforming vault names `opencode_moonshot_token` and
   `opencode_deepseek_token` to map only to `MOONSHOT_API_KEY` and
   `DEEPSEEK_API_KEY` in `/etc/agentgateway/agentgateway.env` (root-owned, mode
   `0640`, `no_log`) when `llm.enabled` is true. Any missing or empty resolved
   value stops `playbooks/install.yml` pre_tasks before any host change, and the
   role repeats the assertion as defense in depth. Never place values in
   `inventory.yml`, OpenCode config, sandbox mounts, process arguments or
   evidence.
3. Run the normal reviewed installation from the candidate checkout:
   `ansible-playbook -i inventory.yml --ask-vault-pass playbooks/install.yml`.
   The role validates the rendered combined MCP/LLM config with pinned
   Agentgateway v1.6.0 `--validate-only` with the same environment map before
   starting/restarting the unit.

## 4. Feature-off and feature-on rendering review

Before applying:

- **Feature off:** render `roles/agentgateway/templates/config.yaml.j2` with
  the disabled model; confirm no `llm:` key, no `apiKey`/secret names, and MCP
  target-scope rules still present. Confirm `agentgateway.env.j2` renders no
  `MOONSHOT_API_KEY`/`DEEPSEEK_API_KEY`. Expected: v1.1.4-compatible MCP.
- **Real render:** with LLM enabled, render the config with placeholder vault
  values; confirm exact `architect`/`default` models, exact providers, strict
  multi-realm JWT providers, path allowlist, no wildcard/fallback/virtual/direct
  OpenAI route, and `architect` base URL `https://api.moonshot.ai/v1` while
  `default` has no `params.baseUrl`.
- **Fake render:** apply explicit test-only `agentgateway_llm_base_url_overrides`
  for both aliases; confirm the only semantic difference from the real render is
  those `params.baseUrl` overrides and that no fake endpoint or test credential
  appears in the real render.

Retain sanitized render hashes and the semantic diff, never secret values.

## 5. OpenCode configuration layers (owned with the adapter)

The adapter validates and reconciles both configuration layers; detail and the
exact adapter contract are in
`paperclip-podman-adapter/docs/opencode-model-enrollment.md`.

- Staged `OPENCODE_CONFIG`: when `llm.enabled` is true,
  `roles/podman_environment/templates/opencode.json.j2` keeps the existing
  `mcp.agentgateway` block and adds the bundled absolute-path plugin
  `/opt/keycloak-mcp-helper/dist/plugin/opencode-agentgateway-auth.js` with
  `configPath: /run/paperclip/config/bridge.json`, `enabled_providers:
  ["agentgateway"]`, only the `agentgateway` OpenAI-compatible provider facade
  (`https://<agentgateway_domain>/v1`) with only the identity's authorized
  exact aliases (extensions per
  [model-routing-extension-guide.md](model-routing-extension-guide.md)),
  `timeout`/`headerTimeout`/`chunkTimeout: false`, auxiliary-call disable flags
  (`agent.title/summary/compaction.disable: true`, `compaction.auto: false`),
  and global `model`/`small_model` set to the agent's selected alias.
  `bridge.json.j2` adds the `llm` block (`scope: llm.infer`, exact gateway
  origin, exact allowed paths from `agentgateway_llm_allowed_paths` (default
  `/v1/models` and `/v1/chat/completions`), and the per-alias authorization map
  `aliases.<alias>.requiredRoles`/`forbiddenRoles` for that identity's
  authorized aliases).
- Later-merged `OPENCODE_CONFIG_CONTENT`: at each managed execute the adapter
  always emits a reconciled document even when Paperclip supplied none, sets
  `OPENCODE_DISABLE_PROJECT_CONFIG=1` so project `.opencode` config/plugin
  auto-discovery cannot override or bypass sanitization on OpenCode 1.18.34,
  replaces any direct provider definitions, credentials, arbitrary model IDs,
  plugin overrides and agent/mode `provider` overrides; forces
  `enabled_providers`, the facade/options, the plugin entry, the staged MCP
  `agentgateway` entry, the auxiliary-call disable flags, and global
  `small_model`, every `agent` model, every legacy `mode` model and saved
  `adapterConfig.model` selections to the identity's selected alias; preserves
  unrelated settings and other MCP servers; sets the non-secret
  `OPENCODE_AUTH_CONTENT` placeholder; and strips known direct provider key
  environment variables.
- Feature-off staged `opencode.json` remains the v1.1.4 MCP-only document and
  the adapter passes `OPENCODE_CONFIG_CONTENT` through unchanged.
- Image promotion: the helper release tarball installed only at
  `/opt/keycloak-mcp-helper/` must contain both the compiled bridge and
  `dist/plugin/opencode-agentgateway-auth.js`; `image/build.sh` and the
  Containerfile import the plugin offline and fail closed if it is absent.
  Update pins only through the reviewed private helper-sync flow after the
  helper candidate is published; never vendor helper source or download plugins
  at runtime.
- Verify offline startup has no network/package-manager activity, requests are
  injected only for the exact gateway origin and allowed paths, and redirects
  or substituted endpoints fail before token disclosure.

## 6. Discovery, inference, renewal and denial checks

Use disposable placeholders and sanitized output. Expected results:

```sh
# Model discovery — no provider call, only the caller's authorized aliases.
curl -sS -H "Authorization: Bearer $DISPOSABLE_ARCHITECT_JWT" \
  http://127.0.0.1:3000/v1/models
# expected data ids: ["architect"] (CTO architect token)

curl -sS -H "Authorization: Bearer $DISPOSABLE_WORKER_JWT" \
  http://127.0.0.1:3000/v1/models
# expected data ids: ["default"] (ordinary executor token)

# Inference — use fixed synthetic text only.
curl -sS -H "Authorization: Bearer $DISPOSABLE_ARCHITECT_JWT" \
  -H "Content-Type: application/json" \
  -d '{"model":"architect","messages":[{"role":"user","content":"synthetic health check"}]}' \
  http://127.0.0.1:3000/v1/chat/completions
```

Denial checks must return forbidden/unauthorized with no provider call:

- Token requesting any alias outside its identity's `authorized_aliases` (in
  the initial example, architect token requesting `default`; executor token
  requesting `architect`).
- MCP Profile-A token requesting `/v1/models` or `/v1/chat/completions`.
- LLM-only token calling `/mcp` discovery/tools.
- Combined-scope token on both paths.
- Missing/malformed/expired claims, wrong issuer/audience/azp/key/kid/scope,
  missing executor role, unknown client, cross-realm colliding role/kid/client.
- Unknown model (not found), malformed model field (client error), unlisted
  paths (forbidden) — all before any upstream request.

Renewal: after the 60-second proactive renewal point, the next request uses a
fresh valid token; concurrent requests coalesce renewal; the old token is never
replayed after a 401. Check gateway metrics/logs for sanitized entries only.

## 7. Upgrade, migration, rollback, troubleshooting and closeout

- **Upgrade:** component versions are pinned; this change does not upgrade
  Agentgateway or OpenCode. Roll out only through the reviewed candidate flow
  on the disposable host.
- **New-agent defaults:** feature-off creation keeps the v1.1.4
  `openai/gpt-5.2-codex` fallback in both provisioning creation paths
  (`ensure_paperclip_agents.py` and `provision_paperclip.py`). When
  `llm.enabled` is true, `initial-agents.json.j2` adds each agent's selected
  `opencode_model` from the normalized contract (`default` when authorized,
  otherwise the single authorized alias; multi-alias without default fails
  closed) and both paths create new managed agents with
  `agentgateway/<selected_alias>` (initial membership: CTO selects
  `agentgateway/architect`, other enrolled agents select
  `agentgateway/default`). An agent with no authorized alias fails closed
  instead of receiving a direct-provider fallback. Existing saved agents are
  never rewritten implicitly.
- **Migration:** after the bounded canary passes, copy
  `roles/podman_environment/files/model-migration-map.example.json` to a
  reviewed disposable-host map with each listed Paperclip agent UUID (or pass
  `model_migration_map: /path/to/map.json` to the install) and run it in plan
  mode first (`model_migration_apply` defaults to false). The map schema is
  `paperclip-provisioning-model-migration/v1`; each entry lists `agent_id`
  (Paperclip UUID), `agent_slug`, `from` prior model and `to` a managed
  selection `agentgateway/<alias>` for any alias in the normalized registry
  (initially `agentgateway/architect` or `agentgateway/default`, plus documented
  extension aliases). Plan mode verifies the current saved model matches
  `from` and writes the prior-selection backup under the staged version's
  `model-migration/` directory (mode 0600, schema
  `paperclip-provisioning-model-migration-backup/v1`). Set
  `model_migration_apply: true` only for the reviewed disposable host. The
  script preserves unrelated `adapterConfig` fields, is idempotent, refuses
  agents not in the map or with unexpected current models, and never
  batch-updates the current Reytech server. Repeated plan/apply never
  overwrites the original pre-migration backup. Restore prior selections after
  stopping callers by running the candidate script (from the candidate
  checkout `roles/podman_environment/files/migrate_agent_models.py`, for example
  via `ansible -i inventory.yml -b -m script -a "<args>" <host>`) with the
  required flags: `--base-url http://127.0.0.1:3100`
  `--token-file /etc/paperclip-provisioning/board-token.json`
  `--rollback --backup-in /opt/paperclip-provisioning/<adapter-version>/model-migration/prior-models-<UTC>.json`.
  Rollback refuses if a saved model is no longer the migrated value.
- **Adapter deployment:** the runtime image carries the bundled helper plugin;
  the adapter reconciles both OpenCode layers at runtime. Deploy only exact
  reviewed helper → adapter/runtime-image → provisioning candidates through
  the verified private release flow; do not publish releases or touch the
  current server from this task.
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
