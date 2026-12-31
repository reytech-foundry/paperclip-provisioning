# Model-routing acceptance and troubleshooting guide

Expected checks and how to classify failures. Prerequisites are in
[model-routing-requirements.md](model-routing-requirements.md); the generic
contract shape and invented placeholder examples are in
[model-routing-registry.yml](model-routing-registry.yml).

The documentation and examples updated by this contract use invented aliases,
providers, roles, agents, hosts, domains, companies and credential names. No
real tenant host, domain, agent, company or secret appears in the documentation
changed here.

## Acceptance checks

1. **Feature-off regression:** no rendered `llm` section, no `llm.infer`
   attachment, no provider env mapping; MCP token validation, tool calls,
   target permissions, role-derived grants, realm isolation, expiry and
   new-agent/enrollment behavior are unchanged.
2. **Feature-on rendering from inventory only:** changing `inventory.yml`
   (alias, provider, upstream model, base URL, `api_key_env`, role, grant)
   and `vault.yml` (convention-derived value) renders the updated gateway,
   OpenCode, bridge and initial-agent config with no role-default, playbook or
   template edit. Validate on pinned Agentgateway v1.6.0 with multi-realm
   colliding role names and the combined MCP/LLM listener. No
   wildcard/fallback/virtual/direct OpenAI route.
3. **Convention-based credentials:** each alias `api_key_env` resolves to vault
   `lowercase(api_key_env)` and each MCP target `token_env` to
   `lowercase(token_env)` unless an explicit override maps a non-conforming
   name. A missing or empty resolved value fails closed before any host change.
   Rendered config contains only variable names.
4. **Token profiles:** valid MCP Profile-A tokens retain audience, scope,
   namespace, role and permission claims and pass MCP discovery/tools; LLM-only
   tokens have exact `llm.infer`, gateway-only audience (scalar string or
   one-element array), runtime claim guard, required roles and no MCP
   target/tool claims; combined-scope tokens are denied by both paths.
5. **Multi-alias authorization and model listing:** an identity authorized for
   two aliases lists and can call both; an identity authorized for one alias is
   denied the other before any upstream call; model listing is filtered per
   caller and calls no provider. `default` is present only when authorized
   (generated default or `default_access: retain`); an identity with multiple
   specialized aliases and no `default` fails closed as ambiguous. Unknown
   client, cross-realm colliding role/kid/client and unlisted path all return
   denial with **zero upstream calls**. Unknown model returns not found;
   missing/malformed model field returns a client error; no provider call.
6. **Negative claims:** missing, empty or malformed subject/`jti`/`iat`/`exp`,
   lifetime >120s, expired, wrong issuer, wrong audience, MCP service audience
   on LLM token, wrong `azp`, wrong scope, missing execution role, specialized
   alias without its required role, wrong key and missing `kid` fail closed
   with no provider call.
7. **Exact upstream routing:** fake upstreams see exactly the declared upstream
   model IDs and exactly their resolved provider keys; neither sees the Keycloak
   JWT. Real render contains only the declared exact provider URLs/presets with
   no fake endpoint or test credential; fake render differs only by explicit
   test-only base URL overrides.
8. **Shapes:** non-streaming and streaming Chat Completions, including
   OpenAI-style tool-call message/delta shapes, work through the gateway.
   Unsupported provider formats and unlisted paths fail before an upstream call.
9. **Renewal:** after the 60-second renewal point a fresh valid token is used;
   concurrent requests coalesce renewal; no non-idempotent 401 replay; JWKS
   rotation/refresh does not weaken strict validation.
10. **Failure injection (through actual OpenCode path):** 401, 408, 429, 500,
    timeout, connection failure and mid-stream failure each produce at most one
    attempt to the selected provider, zero attempts to the other, no alternate
    model selection and a sanitized surfaced failure. Outage never triggers
    fallback. Gateway-level fake-upstream tests cover the same terminal behavior
    and no-fallback invariant.
11. **OpenCode precedence/offline:** only `agentgateway` enabled; global,
    small, per-agent, legacy-mode and saved `adapterConfig.model` selections
    resolve to authorized aliases in both configuration layers; per-task/per-
    agent overrides accept only authorized aliases; direct provider/model/plugin
    overrides cannot bypass; bundled plugin starts offline without downloads;
    injection only to exact gateway origin/paths; redirects/origins fail before
    token disclosure.
12. **Secret boundary:** provider credentials, private keys, assertions and
    bearer tokens are absent from sandbox configuration, process arguments,
    agent-visible environment files, logs, errors, archives, docs and evidence.
    Gateway environment file is root-owned mode `0640`; config has only
    variable names.
13. **Attempt accounting:** only fixed synthetic prompts/tool schemas of
    ≤1,024 input and ≤256 output tokens per request; tool execution and
    external retrieval disabled. Count every upstream attempt including errors,
    retries, failed streams and auxiliary calls; reconcile with the fixed
    manifest: ≤12 per provider and ≤24 total. Any unmanifested call stops the
    canary.
14. **Clean install and rollback:** fresh disposable host install passes MCP
    plus authenticated LLM path before any real canary. Config-only rollback
    disables the LLM feature, restores prior model selections/component refs,
    removes grants, and re-verifies MCP without real-provider calls. Closeout
    records final host/provider-access disposition; no live canary credential or
    background caller remains.
15. **Documentation homes:** requirements, operator, extension and acceptance
    guides plus registry/ADR exist, agree and contain no per-provider edit
    steps, no single-alias configuration instructions and no tenant-specific
    references.

### Generic contract acceptance checks

| Contract | Expected |
|---|---|
| Inventory-only model/provider addition | Adding an invented alias, provider, model and `api_key_env` in inventory plus the convention vault variable renders gateway config/env, OpenCode facade, per-alias bridge authorization and initial-agent selection with no code/playbook/template default edit |
| Scoped instruction markers | Required and forbidden inventory markers fail per scope; an every-agent marker (shared ripwire usage directive) fails when missing from one agent and passes only when present for all |
| Skills import | Inventory source URL, pinned ref and expected count are enforced; count/source/trust mismatch fails closed; attachment selection (`all` or explicit agent keys) preserves existing desired skills; rerun is idempotent |
| Structure-only export/import | Wrong pinned ref fails; preview precedes apply; packages with projects/goals/issues/tasks/comments/runs/activity/budgets/history or unrebindable secrets are rejected before apply; operator-chosen company name is applied and verified; collision policy is never `replace`; rerun creates no duplicate company or agents |
| Review governance | Review and write identities have separate convention-named vault tokens and target bindings; review role has no write tool and write role has no approval tool; policy check fails closed on missing/violated inventory-declared branch protection/ruleset requirements |
| Runtime tool manifest and promotion | Build fails on checksum/version mismatch; adding a manifest entry adds a tool without code/Dockerfile change; manifest-driven promotion opens or updates exactly one reviewed sync PR per tool with no auto-merge or automatic image release |
| Security fixture scan | Publication scan passes with invented fixtures and fails on an injected secret or tenant-reference fixture in the proposed change |

### Adapter and provisioning enrollment checks

| Check | Expected |
|---|---|
| Feature-off templates | Staged `opencode.json` has no model/provider additions; `bridge.json` has no `llm`; `initial-agents.json` has no `opencode_model`; new-agent creation keeps the existing fallback |
| Feature-on staged config | Only `enabled_providers: ["agentgateway"]`, only the `agentgateway` OpenAI-compatible facade at the exact gateway `/v1` origin, only the identity's authorized aliases, bundled absolute plugin path, selected alias for `model`, `small_model` and each agent, `timeout/headerTimeout/chunkTimeout: false`, and auxiliary-call disable flags |
| Config precedence | `OPENCODE_CONFIG_CONTENT` is always emitted reconciled; `OPENCODE_DISABLE_PROJECT_CONFIG=1` prevents project `.opencode` config/plugin bypass; direct providers, provider credentials, arbitrary models, wildcards, unregistered aliases, plugin overrides and agent/mode provider overrides are stripped/forced; global/small/agent/legacy-mode/saved selections resolve to authorized aliases; unrelated settings and other MCP servers preserved; staged `mcp.agentgateway` cannot be replaced; `OPENCODE_AUTH_CONTENT` is the non-secret placeholder; provider key env vars removed |
| Image/helper bundle | Helper tarball contains the compiled bridge and bundled offline plugin; Containerfile imports plugin offline; build refuses a tarball missing the plugin; no vendored helper source or runtime downloads |
| New-agent defaults | Feature-off keeps old fallback; feature-on creates only an exact authorized `agentgateway/<alias>`; missing/null/wildcard/unauthorized alias fails closed |
| Migration/backup | Plan verifies `from`, writes mode-0600 prior backup; apply updates only listed agents, preserves other `adapterConfig` fields, is idempotent, refuses mismatched/missing agents; repeated plan/apply preserves the original pre-migration backup; rollback restores prior selections |
| Restricted egress/CA | Sandbox has only the agent's own read-only config/secrets bind; no provider keys in config/mounts/env; gateway path uses existing egress allowlist; redirects/other origins refused before bearer disclosure; `networkMode: none` fails closed |

## Evidence contents

Sanitized only: exact component versions/commits/digests, fake and real render
hashes and semantic diff, migration map with prior-selection backup format,
fixed real-request manifest and fixture hashes, allow/deny matrix results,
model-list results, failure-injection outcomes, upstream attempt counts,
gateway/provider attempt reconciliation, review verdicts, rollback drill
result and final host disposition. Never include provider keys, Keycloak JWTs,
private keys, assertions, real prompts or company data.

## Failure categories and safe diagnostics

| Category | Symptom | Safe diagnostic |
|---|---|---|
| Claims | 401/403 before model route | Check issuer/audience/expiry/temporal guard and non-empty `sub`/`jti`; compare against synthetic fixture, never print token |
| Scope | MCP token on LLM or LLM token on MCP denied | Confirm exact single scope `llm.infer` vs exact target scope; combined scope must be denied on both |
| Audience | 401 at jwtAuth or 403 model guard | Check LLM token `aud` is the scalar string or one-element array with exactly the gateway audience and no MCP service audience |
| Role | Allowed identity denied or default unexpectedly denied | Check realm execution role, registered specialized roles, model grant client lists, `default_access` and per-realm default exclusions |
| Alias selection | Ambiguous or missing selected alias | Check normalized authorized aliases; multiple specialized aliases without `default` is rejected; an identity with no grant is denied |
| Route | 404 unknown model or 403 unlisted path | Compare requested alias/path to inventory registry; no wildcard/fallback exists |
| Provider | Sanitized 401/408/429/5xx without fallback | Inspect sanitized gateway logs/metrics and fake/canary attempt counts; check convention-derived vault variable and exact model ID |
| TLS | JWKS/provider connection failure | Check DNS, host clock, staging CA trust on gateway and explicit JWKS URL; never disable verification |
| Renewal | 401 after ~60s or duplicate token requests | Check helper plugin refresh/coalescing, 120s token lifetime and system clock |
| Retry | Unexpected duplicate upstream attempt | Check staged auxiliary-call disable flags, `timeout/headerTimeout/chunkTimeout: false`, OpenCode primary `maxRetries=0` and outer session retry normalization |
| Precedence | Direct provider/model still used | Check both `OPENCODE_CONFIG` and later-merged `OPENCODE_CONFIG_CONTENT`, saved `adapterConfig.model`, enabled providers and plugin allowlist |

Never use commands that print bearer tokens, assertions, private keys or
provider secret values into terminals, logs, comments or evidence.
