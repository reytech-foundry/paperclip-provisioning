# Model, path and role extension guide

This is the required deny-by-default procedure for adding an exact model alias,
provider/base URL, public gateway path or realm role used for model access.
It is documentation for future reviewed changes; it does **not** authorize a
third real provider/model or additional real-provider calls in the current
program. Read [model-routing-requirements.md](model-routing-requirements.md)
and [ADR 0003](adr/0003-agentgateway-exact-model-routing.md) first.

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
  clients: ["pc-agent-<id>"]
  scope: llm.infer
entitlement_effect:
  identities_gaining_alias: ["pc-agent-<id>"]
  identities_losing_default: ["pc-agent-<id>"]
  selected_alias_per_identity: {"pc-agent-<id>": "<alias>"}
credentials_and_data:
  gateway_env_var: <PROVIDER_API_KEY>
  vault_alias: <vault-key>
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

Confirm the pinned Agentgateway v1.6.0, helper, adapter and OpenCode versions
support the provider type, format and exact path. If they do not, stop and
request a new plan. This procedure never authorizes an upgrade, fork, binary
patch, new protocol, wildcard path, arbitrary upstream model ID or automatic
provider fallback.

## 2. Declare role, entitlement matrix and generated default exclusion

1. Add the specialized realm role to the intended realm's declarative `roles`
   inventory with no MCP `tools` and a name different from the execution role.
2. Add one `llm.model_grants` entry mapping that realm + exact alias +
   specialized role + explicit client IDs. Role assignment alone grants
   nothing and does not bypass per-agent client enrollment.
3. Keep one selected alias per managed identity unless a later approved change
   requests multi-model access. The generator excludes **all** registered
   specialized model roles of a realm from that realm's `default` grant; a new
   specialized role therefore removes its holders from `default` only after the
   reviewed grant exists, and role names colliding in another realm have no
   effect there.
4. Render and test the new role, alias and default-exclusion policies before
   assigning the role to any service account. A role without an alias grant is
   inert; an alias without the exact role/client is inaccessible.

## 3. Add the exact gateway model/provider and path

1. Add the exact alias entry to `agentgateway_llm_models` in
   `roles/agentgateway/defaults/main.yml` (or a reviewed inventory override
   that includes the complete mapping):

```yaml
# Example exact custom-provider alias (placeholder values only).
# Replace with a reviewed provider supported by pinned v1.6.0.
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

2. Keep real native providers on their pinned preset base URL. For custom
   providers pin the exact HTTPS origin/base path; never accept a base URL,
   provider key or upstream model ID from agent input. No wildcard alias/model
   ID, virtual/weighted/conditional route, failover or direct provider route.
3. Update the exact allowed path registry in
   `agentgateway_llm_allowed_paths` and
   [model-routing-registry.yml](model-routing-registry.yml) only if an approved
   path is required. Add the same exact path to the helper's outbound allowlist.
   Never enable arbitrary prefix forwarding. Unknown models and paths must fail
   before any provider call.
4. Map the new provider credential only into the gateway's protected environment
   (`agentgateway_llm_provider_secrets_map` and the role assertion) from a vault
   alias. Verify missing values prevent enablement, the provider receives only
   its own key (never the Keycloak JWT), and no new secret appears in OpenCode
   config, sandbox mounts, process arguments, logs, docs or evidence.
5. Update the role assertion requiring exact known aliases and required provider
   env vars; preserve the no-wildcard and exact-role checks for the new alias.

## 4. Reconcile OpenCode and adapter

1. Register the exact alias in the `agentgateway` provider facade and reconcile
   both staged `OPENCODE_CONFIG` and later-merged `OPENCODE_CONFIG_CONTENT`,
   including global `model`, `small_model`, every agent/legacy-mode override and
   saved `adapterConfig.model`; preserve MCP and unrelated settings.
2. Keep `enabled_providers: ["agentgateway"]` and provider credentials out of
   OpenCode. Extend the bundled plugin allowlist only when a new exact path is
   approved; retain exact gateway-origin pinning, CA trust, redirect refusal,
   offline loading and in-memory single-purpose token renewal.
3. Update feature-on new-agent selection and the explicit saved-agent migration
   map, recording prior selections for rollback. Feature-off behavior and the
   old new-agent fallback remain unchanged.
4. Re-run failure injection through the actual OpenCode path for the new alias
   and path. Both retry layers must produce at most one attempt to the selected
   provider, zero to any other, no alternate-model selection, no replay after
   authentication/rate-limit/server/timeout/connection/mid-stream failure and a
   sanitized terminal failure.

## 5. Verify, review and request a new real-provider decision

1. Run feature-off regression, clean feature-on rendering, exact model-list
   filtering, allowed-role success, role-less/unenrolled/other-role denial,
   default-exclusivity, cross-realm collision, unknown model/path denial,
   no-upstream-call-on-denial, exact upstream model/base-URL checks,
   request/stream/tool-call shapes, renewal, no-replay/no-fallback, config
   precedence, offline startup and secret scans.
2. Use fake OpenAI-compatible upstreams for all extension development and
   ordinary review. Regenerate evidence for changed bytes and obtain independent
   security and operability reviews of the role matrix, fake/real renders,
   migration map, path allowlist and docs before any live call.
3. Any new real provider or model requires a separate user decision with its own
   fixed synthetic manifest, quota check, input/output limits and hard attempt
   cap. The initial 24-attempt budget cannot be reused or increased. Unsupported
   paths/formats or missing quota stop the extension.

## 6. Migrate, document and roll back

1. Deploy the reviewed fake-validated configuration with no target role
   members, run the approved canary with one explicitly enrolled test identity
   where separately authorized, then migrate only the listed identities and
   verify each role/alias/selection tuple.
2. Update requirements, registry, operator, extension, acceptance docs,
   glossary and ADR when the authorization or routing policy changes. A
   role-assignment-only or route-only change is incomplete.
3. **Rollback:** stop callers; restore recorded prior OpenCode selections and
   component/config refs; remove the new role assignments and exact alias/path
   grant; regenerate default exclusions; verify prior model access and all MCP
   checks without real-provider calls. Remove the role definition and provider
   secret mapping only after no caller or configuration references them.
   Denying the specialized alias takes effect immediately for new requests and
   within the 120-second token lifetime bound for existing tokens; role removal
   alone never rewrites saved OpenCode configuration.
