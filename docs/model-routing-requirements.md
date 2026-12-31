# Model-routing technical requirements

This is the single home for prerequisites and boundaries of centralized model
routing. Operations are in [model-routing-operator-guide.md](model-routing-operator-guide.md),
extension is in [model-routing-extension-guide.md](model-routing-extension-guide.md),
verification is in [model-routing-acceptance.md](model-routing-acceptance.md),
the contract registry is [model-routing-registry.yml](model-routing-registry.yml),
and the decision records are [ADR 0002](adr/0002-model-access-identity-contract.md)
and [ADR 0003](adr/0003-agentgateway-exact-model-routing.md).

All examples use invented placeholders. The real aliases, providers, roles,
clients, grants and credential names belong only in the operator's private
`inventory.yml` and `vault.yml`.

## Pinned components and supported formats

| Component | Pinned version | Verified commit |
|---|---|---|
| `paperclip-provisioning` | v1.1.4 | `8ccf00a78dcb8f1563ec1ede71490cb9d780fe58` |
| `keycloak-mcp-helper` | v1.0.1 | `51e94ef0d2f0f1c1ef545b2e8e08f04f73190c49` |
| `paperclip-podman-adapter` | v1.0.5 | `2a899204e0ef175cd06b04da3551e44f861e6612` |
| Agentgateway | v1.6.0 | `ea5608642b9d5c94c5baf5fd9f2f9849b808e963` |
| OpenCode | 1.18.34 | `aec0b9a6d8898f68f923aaf08b7306d931fd9d76` |

The lock pins the current components; future component releases are promoted
through their own reviewed lock update, not by editing docs.

Supported provider declarations on Agentgateway v1.6.0:

- **Custom OpenAI-compatible provider** (`provider.custom`) with exactly the
  declared formats (initially only `type: completions`), an exact HTTPS
  `params.baseUrl` origin/base path and an exact `params.model`.
- **Supported native provider presets** with the pinned native preset base URL
  and exact upstream `params.model`. The real render omits `params.baseUrl`;
  the native preset remains authoritative.

Supported public request paths are declared by
`agentgateway_llm_allowed_paths` in inventory and default to exactly
`GET /v1/models` and `POST /v1/chat/completions` under the configured `/v1`
API, including non-streaming, streaming SSE and tool-call shapes.

Unsupported without a new reviewed plan: other protocols or provider formats
(`messages`, `responses`, embeddings, realtime, rerank, generateContent, etc.),
arbitrary upstream model IDs, wildcard aliases/model IDs, virtual/weighted/
conditional/failover routes, automatic provider fallback, direct OpenAI or
direct-provider routes, unlisted paths or prefix forwarding, gateway or
OpenCode upgrades/forks/patches, runtime plugin or package downloads, and
per-provider edits to role defaults, playbooks, templates or vault examples.

## Keycloak prerequisites

- One or more managed realms declared in `keycloak_realms` with strict
  per-realm issuer and JWKS discovery.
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
- `llm.model_grants` (the deny-by-default model grant matrix) binds realm +
  exact non-`default` alias + specialized realm role (granting no MCP tools and
  different from the execution role) + explicit per-agent client IDs, with
  optional `default_access: retain | revoke` (default `revoke`). A client may
  appear in any number of grants and a specialized role may authorize multiple
  aliases.
- Normalization produces `authorized_aliases`, a per-alias authorization map
  (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`) and a fail-closed
  `selected_alias`: `default` when authorized, otherwise the identity's single
  authorized alias. Multiple specialized aliases without `default` is ambiguous
  and rejected.
- The `default` alias is reserved and generated for enrolled clients that hold
  the realm execution role and none of that realm's registered specialized
  model roles, unless a grant sets `default_access: retain`.
- Exact single-purpose profiles:
  - **MCP Profile-A:** exact target scope, gateway plus fixed service audience,
    namespace target/permission claims, execution role, lifetime ≤120s.
  - **LLM token profile:** exact scope `llm.infer`, audience exactly the
    gateway audience, exact per-agent `azp`, issuer, subject, `jti`, `iat`,
    `exp`, lifetime ≤120s, execution role and only explicitly granted
    specialized roles; no MCP target/tool claims. Keycloak serializes a single
    audience as a scalar `aud` string, so both that scalar and a one-element
    array are accepted; any extra, duplicate or MCP service audience is
    rejected. A combined-scope token is denied by both paths.
- Proactive renewal at 60 seconds is performed in memory; assertions and bearer
  tokens are never persisted.
- New realm roles have no authority until an exact alias grant is rendered by
  a reviewed change. A job title, role name alone or convention grants
  nothing.

## Gateway and provider prerequisites

- Agentgateway v1.6.0 from `components.lock.yml` (SHA-256 pinned), with
  admin/readiness/metrics bound only to loopback restricted addresses.
- `agentgateway_llm_models` in `inventory.yml` declares each exact alias,
  provider type, formats, upstream model ID, base URL (or pinned native preset)
  and `api_key_env`. No provider or alias is hardcoded in role defaults.
- Convention-based credential resolution: every alias `api_key_env` and MCP
  target `token_env` resolves to vault variable `lowercase(env_name)`
  (`EXAMPLE_API_KEY` → `example_api_key`). An explicit override map exists only
  for non-conforming exceptions. Missing or empty resolved values fail closed
  before any host change.
- Gateway-only provider credentials map only into the root-owned mode-`0640`
  gateway environment file (`/etc/agentgateway/agentgateway.env`, `no_log`).
  Rendered config contains only `$VARIABLE` names.
- Each realm's exact HTTPS issuer, gateway audience and explicit JWKS URL; OIDC
  discovery may be used during provisioning checks but does not replace the
  explicit JWKS configuration. DNS and host clock must be accurate for TLS,
  JWKS refreshes and expiry rules.
- Staging CA trust is staged only for the staging environment; no staging CA is
  installed into system trust.
- Strict JWT authentication removes inbound tokens; token preservation and
  backend bearer passthrough are not enabled. Providers receive only their own
  key and never the Keycloak JWT.
- No wildcard, fallback, virtual model, direct OpenAI route or arbitrary
  upstream model ID. The real render contains no fake endpoint or test
  credential; only the separate fake render may set explicit test-only base
  URL overrides and test-only environment values supplied outside the repo.
- Structured logs must exclude Authorization headers, tokens, private keys,
  provider credentials and sensitive prompts.

## OpenCode prerequisites

- Bundled offline authentication plugin loaded by absolute packaged path; no
  runtime npm or plugin download. Reuses the per-agent client ID, mode-`0600`
  private key, CA and sanitized secret handling; mints only single-purpose
  `llm.infer` tokens with `private_key_jwt`, caches only in memory, coalesces
  refreshes and renews at 60 seconds.
- `auth.loader` provider facade named `agentgateway` with only the identity's
  `authorized_aliases` (the reserved `default` alias plus every granted exact
  alias). `enabled_providers: ["agentgateway"]`; no direct provider credentials
  in OpenCode.
- Request injection only to the exact configured Agentgateway origin and
  allowlisted `/v1/models` and `/v1/chat/completions` paths; redirects and
  every other origin fail before token disclosure.
- Both `OPENCODE_CONFIG` and the later-merged `OPENCODE_CONFIG_CONTENT` are
  reconciled for global `model`, `small_model`, every `agent` and legacy
  `mode` override, and saved `adapterConfig.model`, preserving MCP and
  unrelated settings. Per-task/per-agent overrides may switch only among the
  identity's authorized aliases while keeping its default selection. Direct
  provider definitions, credentials, arbitrary model IDs, wildcards,
  unregistered aliases and plugin overrides are rejected or removed.
- The helper validates the requested alias against the configured per-alias
  authorization map (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`) before
  any provider request; unknown or unconfigured aliases fail closed.
- Both retry layers (AI-SDK setting and outer session retry loop) must not
  replay non-idempotent chat requests after 401, 408, 429, 500/other 5xx,
  timeout, connection failure or mid-stream failure. Primary OpenCode 1.18.34
  calls use `maxRetries: 0`; the only auxiliary retry path (title) and
  summary/compaction are disabled by staged config and provider timeout
  options are staged `false`. Existing read-only MCP retry behavior stays
  separate.

## Host and qualification prerequisites

- A user-supplied disposable remote host with a separate disposable
  Keycloak/environment; any existing production server, realms, agents,
  credentials, provider settings and data are strictly off-limits.
- Fake OpenAI-compatible upstreams for all development and ordinary review;
  clean-install capability; fixed synthetic prompts/tool schemas only; no real
  jobs, repositories, tasks, users, conversations, memory, vault or secret data
  in provider canaries.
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
