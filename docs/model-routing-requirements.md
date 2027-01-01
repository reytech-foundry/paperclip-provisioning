# Model-routing technical requirements

This is the single home for prerequisites and boundaries of centralized model
routing. Operations are in [model-routing-operator-guide.md](model-routing-operator-guide.md),
extension is in [model-routing-extension-guide.md](model-routing-extension-guide.md),
verification is in [model-routing-acceptance.md](model-routing-acceptance.md),
the exact current registry is [model-routing-registry.yml](model-routing-registry.yml),
and the decision record is [ADR 0003](adr/0003-agentgateway-exact-model-routing.md).

## Pinned components and supported formats

| Component | Pinned version | Verified commit |
|---|---|---|
| `paperclip-provisioning` | v1.1.4 | `8ccf00a78dcb8f1563ec1ede71490cb9d780fe58` |
| `keycloak-mcp-helper` | v1.0.1 | `51e94ef0d2f0f1c1ef545b2e8e08f04f73190c49` |
| `paperclip-podman-adapter` | v1.0.5 | `2a899204e0ef175cd06b04da3551e44f861e6612` |
| Agentgateway | v1.6.0 | `ea5608642b9d5c94c5baf5fd9f2f9849b808e963` |
| OpenCode | 1.18.34 | `aec0b9a6d8898f68f923aaf08b7306d931fd9d76` |

Supported provider declarations on Agentgateway v1.6.0:

- **Custom OpenAI-compatible provider** (`provider.custom`) with exactly the
  declared formats (initially only `type: completions`), an exact HTTPS
  `params.baseUrl` origin/base path and an exact `params.model`.
- **Native DeepSeek provider** (`provider: deepseek`) with the pinned preset
  base URL `https://api.deepseek.com/v1` and exact `params.model:
  deepseek-flash`. The real render omits `params.baseUrl`; the native preset
  remains authoritative.

Supported public request paths are exactly `GET /v1/models` and
`POST /v1/chat/completions` under the configured `/v1` API, including
non-streaming, streaming SSE and tool-call shapes.

Unsupported without a new reviewed plan: other protocols or provider formats
(`messages`, `responses`, embeddings, realtime, rerank, generateContent, etc.),
arbitrary upstream model IDs, wildcard aliases/model IDs, virtual/weighted/
conditional/failover routes, automatic provider fallback, direct OpenAI or
direct-provider routes, unlisted paths or prefix forwarding, gateway or
OpenCode upgrades/forks/patches, and runtime plugin or package downloads.

## Keycloak prerequisites

- One or more managed realms declared in `keycloak_realms` (or the equivalent
  normalized legacy single realm) with strict per-realm issuer and JWKS
  discovery.
- Each agent has one confidential service-account-only client, an RS256 public
  key and `kid`, `private_key_jwt` authentication, no client-secret fallback,
  no refresh-token flow, `full_scope_allowed: false`, empty default client
  scopes and a 120-second access-token lifetime.
- The per-agent client retains the gateway-audience and realm-role mappers.
  The MCP service-audience and namespace mappers live only in the optional
  target client scope.
- LLM access is opt-in through `llm.enabled: true`. The optional `llm.infer`
  client scope has `include.in.token.scope: "true"` and no MCP audience,
  namespace, target or tool-permission mapper; it is attached only to each
  declared per-agent client when enabled.
- `llm.model_grants` (the deny-by-default model grant matrix) binds one realm,
  one exact non-`default` alias, one specialized realm role (granting no MCP
  tools and different from the execution role), an optional `default_access:
  retain | revoke` (default `revoke`) and explicit per-agent client IDs. A
  client may appear in any number of grants and a specialized role may
  authorize any number of aliases. The `default` alias is reserved and
  generated: ungranted enrolled clients holding the realm execution role and
  no registered specialized model role receive it, while granted clients keep
  it only when their grants set `default_access: retain` (conflicting values
  fail closed). Normalization emits `authorized_aliases`, a fail-closed
  `selected_alias` (`default` when authorized, otherwise the single authorized
  alias; multiple specialized aliases without `default` are rejected as
  ambiguous) and the per-alias authorization map.
- Exact single-purpose profiles:
  - **MCP Profile-A:** exact target scope, gateway plus fixed service audience,
    namespace target/permission claims, execution role, lifetime ≤120s.
  - **LLM token profile:** exact scope `llm.infer`, audience exactly the
    gateway audience, exact per-agent `azp`, issuer, subject, `jti`, `iat`,
    `exp`, lifetime ≤120s, execution role and specialized role claims matching
    the identity's per-alias authorization map; no MCP target/tool claims.
    Keycloak serializes a single audience as a scalar `aud` string, so both
    that scalar and a one-element array are accepted; any extra, duplicate or
    MCP service audience is rejected. A combined-scope token is denied by both
    paths.
- Proactive renewal at 60 seconds is performed in memory; assertions and bearer
  tokens are never persisted.
- New realm roles have no authority until an exact alias grant is rendered by
  a reviewed change. A Paperclip job title, role name alone or convention
  grants nothing.

## Gateway and provider prerequisites

- Agentgateway v1.6.0 from `components.lock.yml` (SHA-256 pinned), with
  admin/readiness/metrics bound only to loopback restricted addresses.
- Each realm's exact HTTPS issuer, gateway audience and explicit JWKS URL; OIDC
  discovery may be used during provisioning checks but does not replace the
  explicit JWKS configuration. DNS and host clock must be accurate for TLS,
  JWKS refreshes and expiry rules.
- Staging CA trust is staged only for the staging environment; no staging CA is
  installed into system trust.
- Gateway-only provider credentials: every MCP target `token_env` and enabled
  model alias `api_key_env` resolves the top-level vault variable
  `lowercase(env_name)` by convention (`EXAMPLE_API_KEY` -> `example_api_key`),
  with `agentgateway_env_secret_overrides` only for non-conforming exceptions
  (the initial aliases map `MOONSHOT_API_KEY`/`DEEPSEEK_API_KEY` to
  `opencode_moonshot_token`/`opencode_deepseek_token`). Resolved values go only
  to the root-owned mode-`0640` gateway environment file; missing or empty
  values fail before any host change. Rendered config contains only `$VARIABLE`
  names.
- Strict JWT authentication removes inbound tokens; token preservation and
  backend bearer passthrough are not enabled. Providers receive only their own
  key and never the Keycloak JWT.
- No wildcard, fallback, virtual model, direct OpenAI route or arbitrary
  upstream model ID. The real render contains no fake endpoint or test
  credential; only the separate fake render may set explicit test-only
  `params.baseUrl` overrides.
- Structured logs must exclude Authorization headers, tokens, private keys,
  provider credentials and sensitive prompts.

## OpenCode prerequisites (consumed by Task 4)

- Bundled offline authentication plugin loaded by absolute packaged path; no
  runtime npm or plugin download. Reuses the per-agent client ID, mode-`0600`
  private key, CA and sanitized secret handling; mints only single-purpose
  `llm.infer` tokens with `private_key_jwt`, caches only in memory, coalesces
  refreshes and renews at 60 seconds.
- `auth.loader` provider facade named `agentgateway` with only the exact
  registered managed aliases (initially `architect` and `default`; additions
  follow [model-routing-extension-guide.md](model-routing-extension-guide.md));
  `enabled_providers: ["agentgateway"]`; no direct provider credentials in
  OpenCode.
- Request injection only to the exact configured Agentgateway origin and
  allowlisted `/v1/models` and `/v1/chat/completions` paths; redirects and
  every other origin fail before token disclosure.
- Both `OPENCODE_CONFIG` and the later-merged `OPENCODE_CONFIG_CONTENT` are
  reconciled for global `model`, `small_model`, every `agent` and legacy
  `mode` override, and saved Paperclip `adapterConfig.model`, preserving MCP
  and unrelated settings. Direct-provider definitions, credentials, arbitrary
  model IDs and plugin overrides are rejected or removed.
- Both retry layers (AI-SDK setting and outer session retry loop) must not
  replay non-idempotent chat requests after 401, 408, 429, 500/other 5xx,
  timeout, connection failure or mid-stream failure. Primary OpenCode 1.18.34
  calls use `maxRetries: 0`; the only auxiliary retry path (title) and
  summary/compaction are disabled by staged config (`agent.title/summary/
  compaction.disable: true`, `compaction.auto: false`) and provider timeout
  options are staged `false`. Existing read-only MCP retry behavior stays
  separate. Feature-off preserves v1.1.4 behavior and the old new-agent
  fallback.

## Host and qualification prerequisites

- A user-supplied disposable remote host with a separate disposable
  Keycloak/environment; the current Reytech Paperclip server, realms, agents,
  credentials, provider settings and data are strictly off-limits.
- Fake OpenAI-compatible upstreams for all development and ordinary review;
  clean-install capability; fixed synthetic prompts/tool schemas only; no real
  Paperclip jobs, repositories, tasks, users, conversations, memory, vault or
  secret data in provider canaries.
- Any real-provider canary requires a separate user decision, approved
  disposable-test credentials and existing quota, a fixed synthetic request
  manifest, per-request limits (≤1,024 input and ≤256 output tokens), tool
  execution/external retrieval disabled, and hard attempt caps (≤12 per
  provider, ≤24 total, counting every retry/error/stream/auxiliary call).
- Sanitized evidence (refs, digests, render hashes, attempt counts, allow/deny
  results, no secrets or sensitive prompts), independent security and
  operability reviews, and a tested config-only rollback path that disables
  the LLM feature and restores prior per-agent model selections while
  re-verifying MCP without real-provider calls.
