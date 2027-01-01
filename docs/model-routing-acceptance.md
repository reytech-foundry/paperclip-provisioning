# Model-routing acceptance and troubleshooting guide

Expected checks and how to classify failures. Prerequisites are in
[model-routing-requirements.md](model-routing-requirements.md); the exact
inventory is [model-routing-registry.yml](model-routing-registry.yml).

## Acceptance checks

1. **Feature-off regression:** no rendered `llm` section, no `llm.infer`
   attachment, no provider env mapping; MCP token validation, tool calls,
   target permissions, role-derived grants, realm isolation, expiry and
   new-agent/enrollment behavior match v1.1.4 (including the old fallback).
2. **Feature-on rendering:** validates on pinned Agentgateway v1.6.0 with
   multi-realm colliding role names and the combined MCP/LLM listener. Exact
   initial registry aliases `architect` and `default` (extension aliases render
   from the same registry); exact `kimi-k3.1-pro` custom completions at
   `https://api.moonshot.ai/v1`; exact `deepseek-flash` native provider with no
   real-render `baseUrl`; no wildcard/fallback/virtual/direct OpenAI route.
3. **Token profiles:** valid MCP Profile-A tokens retain audience, scope,
   namespace, role and permission claims and pass MCP discovery/tools; LLM-only
   tokens have exact `llm.infer`, gateway-only audience (scalar string or
   one-element array), runtime claim guard, required roles and no MCP
   target/tool claims; combined-scope tokens are denied by both paths.
4. **Authorization and model listing:** with the initial `default_access: revoke`
   grants, a CTO architect token lists/calls only `architect` and an ordinary
   executor lists/calls only `default`; under the generic contract any granted
   identity lists/calls its authorized aliases (`default_access: retain` keeps
   `default` alongside additional aliases, and multi-alias identities can
   select and call each authorized alias). Model listing is filtered per caller
   and calls no provider. Requests for an alias outside the caller's authorized
   set (for example architect+`default` or non-architect+`architect` under the
   initial revoke configuration), LLM-only on MCP, MCP-only on LLM, combined
   scope, unknown client, cross-realm colliding role/kid/client and unlisted
   path all return denial with **zero upstream calls**. Unknown model returns
   not found; missing/malformed model field returns a client error; no provider
   call.
5. **Negative claims:** missing, empty or malformed subject/`jti`/`iat`/`exp`,
   lifetime >120s, expired, wrong issuer, wrong audience, MCP service audience
   on LLM token, wrong `azp`, wrong scope, missing executor role, an unauthorized
   alias (for the initial revoke configuration: executor-only asking `architect`
   or architect asking `default`), wrong key and missing `kid` fail closed with
   no provider call.
6. **Exact upstream routing:** fake Moonshot sees exactly `kimi-k3.1-pro` and
   exactly its provider key; fake DeepSeek sees exactly `deepseek-flash` and
   exactly its provider key; neither sees the Keycloak JWT. Real render contains
   the exact Moonshot URL and native DeepSeek default with no fake endpoint or
   test credential; fake render differs only by explicit test-only base URLs.
7. **Shapes:** non-streaming and streaming Chat Completions, including
   OpenAI-style tool-call message/delta shapes, work through the gateway.
   Unsupported provider formats and unlisted paths fail before an upstream call.
8. **Renewal:** after the 60-second renewal point a fresh valid token is used;
   concurrent requests coalesce renewal; no non-idempotent 401 replay; JWKS
   rotation/refresh does not weaken strict validation.
9. **Failure injection (through actual OpenCode path):** 401, 408, 429, 500,
   timeout, connection failure and mid-stream failure each produce at most one
   attempt to the selected provider, zero attempts to the other, no alternate
   model selection and a sanitized surfaced failure. Outage never triggers
   fallback. Gateway-level fake-upstream tests cover the same terminal behavior
   and no-fallback invariant.
10. **OpenCode precedence/offline:** only `agentgateway` enabled; global,
    small, per-agent, legacy-mode and saved `adapterConfig.model` selections
    resolve to the authorized alias in both configuration layers; direct
    provider/model/plugin overrides cannot bypass; bundled plugin starts
    offline without downloads; injection only to exact gateway origin/paths;
    redirects/origins fail before token disclosure.
11. **Secret boundary:** provider credentials, private keys, assertions and
    bearer tokens are absent from sandbox configuration, process arguments,
    agent-visible environment files, logs, errors, archives, docs and evidence.
    Gateway environment file is root-owned mode `0640`; config has only
    variable names.
12. **Attempt accounting:** only fixed synthetic prompts/tool schemas of
    ≤1,024 input and ≤256 output tokens per request; tool execution and
    external retrieval disabled. Count every upstream attempt including errors,
    retries, failed streams and auxiliary OpenCode calls; reconcile with the
    fixed manifest: ≤12 per provider and ≤24 total. Any unmanifested call stops
    the canary.
13. **Clean install and rollback:** fresh disposable host install with exact
    candidate and clean baseline passes MCP plus authenticated LLM path before
    any real canary. Config-only rollback disables the LLM feature, restores
    prior model selections/component refs, removes grants, and re-verifies MCP
    without real-provider calls. Closeout records final host/provider-access
    disposition; no live canary credential or background caller remains.
14. **Documentation homes:** requirements, operator, extension and acceptance
    guides plus registry/ADR exist and agree; Task 7 follows the extension
    guide on a fake-only fixture and confirms an unregistered role/alias/path
    stays denied without adding a third real provider or model.

### Adapter and provisioning enrollment checks (Task 4)

| Check | Expected |
|---|---|
| Feature-off templates | Staged `opencode.json` has only `$schema`/`mcp`; `bridge.json` has no `llm`; `initial-agents.json` has no `opencode_model`; new-agent creation stays `openai/gpt-5.2-codex` |
| Feature-on staged config | Only `enabled_providers: ["agentgateway"]`, only the `agentgateway` OpenAI-compatible facade at the exact gateway `/v1` origin, exact aliases from the normalized model (initially `architect` and `default`; extension aliases accepted), bundled absolute plugin path, selected alias for `model`, `small_model` and each agent, `timeout/headerTimeout/chunkTimeout: false`, and `agent.title/summary/compaction.disable: true` + `compaction.auto: false` |
| Config precedence | `OPENCODE_CONFIG_CONTENT` is always emitted reconciled even when Paperclip supplied none; `OPENCODE_DISABLE_PROJECT_CONFIG=1` prevents project `.opencode` config/plugin bypass; direct providers, provider credentials, arbitrary models, plugin overrides and agent/mode provider overrides are stripped/forced; global/small/agent/legacy-mode/saved selections resolve to the selected alias; auxiliary agents cannot be re-enabled in saved content; unrelated settings and other MCP servers preserved; staged `mcp.agentgateway` cannot be replaced; `OPENCODE_AUTH_CONTENT` is the non-secret placeholder; provider key env vars removed |
| Image/helper bundle | Helper tarball contains `dist/bin/keycloak-mcp-bridge.js` and `dist/plugin/opencode-agentgateway-auth.js`; Containerfile imports plugin offline; build refuses a tarball missing the plugin; no vendored helper source or runtime downloads |
| New-agent defaults | Feature-off keeps old fallback; feature-on creates only an exact staged `agentgateway/<alias>` (`default`, `architect`, or a documented extension alias); missing/null/wildcard alias fails closed |
| Migration/backup | Plan verifies `from`, writes mode-0600 prior backup; apply updates only listed agents, preserves other `adapterConfig` fields, is idempotent, refuses mismatched/missing agents; repeated plan/apply preserves the original pre-migration backup; rollback restores prior selections; feature-off performs no migration |
| Extension proof | Clean fake-only `reviewer` alias/role fixture renders exact OpenCode/bridge/gateway/new-agent/migration config; unregistered role, grant-without-role, tampered alias, wildcard model and unlisted path remain denied |
| Restricted egress/CA | Sandbox has only the agent's own read-only config/secrets bind; no provider keys in config/mounts/env; gateway path uses existing egress allowlist; redirects/other origins refused before bearer disclosure; `networkMode: none` fails closed |

## Evidence contents

Sanitized only: exact component versions/commits/digests, fake and real render
hashes and semantic diff, migration map with prior-selection backup format,
fixed real-request manifest and fixture hashes (`tests/fixtures/model_routing/canary/manifest.json`), allow/deny matrix results,
model-list results, failure-injection outcomes, upstream attempt counts,
gateway/provider attempt reconciliation, review verdicts, rollback drill
result and final host disposition. Never include provider keys, Keycloak JWTs,
private keys, assertions, real prompts or company data.

## Failure categories and safe diagnostics

| Category | Typical symptom | Safe diagnostic |
|---|---|---|
| Claims | 401/403 before model route | Check issuer/audience/expiry/temporal guard and non-empty `sub`/`jti`; compare against synthetic fixture, never print token |
| Scope | MCP token on LLM or LLM token on MCP denied | Confirm exact single scope `llm.infer` vs exact target scope; combined scope must be denied on both |
| Audience | 401 at jwtAuth or 403 model guard | Check LLM token `aud` is the scalar string or one-element array with exactly the gateway audience and no MCP service audience |
| Role | Authorized identity denied or unauthorized alias allowed | Check realm execution role, registered specialized role, model grant client list, `default_access` retain/revoke (conflicting values fail closed), unknown alias/grant-without-role failures and fail-closed `selected_alias` selection |
| Route | 404 unknown model or 403 unlisted path | Compare requested alias/path to exact registry; no wildcard/fallback exists |
| Provider | Sanitized 401/408/429/5xx without fallback | Inspect sanitized gateway logs/metrics and fake/canary attempt counts; check provider key mapping and exact model ID |
| TLS | JWKS/provider connection failure | Check DNS, host clock, staging CA trust on gateway and explicit JWKS URL; never disable verification |
| Renewal | 401 after ~60s or duplicate token requests | Check helper plugin refresh/coalescing, 120s token lifetime and system clock |
| Retry | Unexpected duplicate upstream attempt | Check staged auxiliary-call disable flags, `timeout/headerTimeout/chunkTimeout: false`, OpenCode primary `maxRetries=0` and outer session retry normalization; actual-path no-replay evidence is owned with the helper rework |
| Precedence | Direct provider/model still used | Check both `OPENCODE_CONFIG` and later-merged `OPENCODE_CONFIG_CONTENT`, saved `adapterConfig.model`, enabled providers and plugin allowlist |

Never use commands that print bearer tokens, assertions, private keys or
provider secret values into terminals, logs, comments or evidence.
