# ADR 0003: Exact authorized model aliases through Agentgateway

## Status

Accepted for the model-routing implementation (REYA-445). It builds on
[ADR 0001](0001-declarative-realms-and-role-derived-grants.md) and
[ADR 0002](0002-model-access-identity-contract.md) without weakening MCP
authorization.

## Context

The platform must centralize agent model access on the pinned Agentgateway
v1.6.0 binary while preserving OpenCode 1.18.34 and the existing declarative
realm/MCP contract. Agents must not receive provider credentials, select
arbitrary upstream model IDs, or fall back to a different provider when an
alias is denied or unavailable. The existing per-agent Keycloak clients issue
short-lived signed JWTs and already separate MCP tool authority by realm and
role.

## Decision

### Exact public aliases, never wildcard or fallback

The shared `default` gateway serves MCP and the opt-in `llm` listener on the
same bound port. The initial exact public aliases are:

- `architect` (OpenCode selection `agentgateway/architect`) -> custom
  OpenAI-compatible provider, format `completions` only, exact upstream model
  `kimi-k3.1-pro`, exact base URL `https://api.moonshot.ai/v1`, gateway-only
  `$MOONSHOT_API_KEY`.
- `default` (OpenCode selection `agentgateway/default`) -> Agentgateway native
  `deepseek` provider, exact upstream model `deepseek-flash`, pinned native
  preset base URL (no `params.baseUrl` in the real render), gateway-only
  `$DEEPSEEK_API_KEY`.

The gateway declares no wildcard alias, virtual model, weighted or conditional
route, failover target, direct OpenAI route, or client-selected arbitrary
upstream model. An unknown model returns not found; a declared model whose
authorization fails returns forbidden before any provider call. A provider
failure is terminal for that selected alias and never selects another alias,
model, or provider.

The real render and the hermetic fake render are produced from the same
template. The fake render differs only by explicit test-only `params.baseUrl`
overrides for both aliases and test-only environment values supplied outside
the repository. The real render contains no fake endpoint or test credential.

### Independent strict multi-realm MCP and LLM policies

Both paths use `mode: strict` JWT authentication with one provider per declared
realm (exact issuer, gateway audience, explicit JWKS URL). Token preservation
and backend bearer passthrough are disabled; Agentgateway removes the inbound
JWT and applies only the provider's own credential upstream.

The MCP policy keeps its per-agent authorized party, execution role, expiry and
role-derived tool rules and now also requires the exact agent target scope
(`jwt.scope == "<target scope>"`). Valid Profile-A tokens carry exactly that
scope, while LLM-only and combined-scope tokens fail closed. This closes the
MCP path to a token that shares the per-agent client, audience or execution
role but was minted for LLM inference.

The LLM policy requires an approved enrolled identity before model discovery or
inference: exact realm issuer, exact per-agent `azp`, exact `llm.infer` scope,
the realm execution role, the identity/temporal claim guard (non-empty `sub`
and `jti`, positive `iat`, `aud` exactly the gateway audience (scalar string or
one-element array), lifetime at most
120 seconds, unexpired at request start), and only an exact allowed path
(`GET /v1/models` or `POST /v1/chat/completions`). Per-model rules additionally
bind realm-specific roles and exact clients from the identity's normalized
per-alias authorization map: a specialized alias requires its granting
specialized role and exact client in that realm; `default` is authorized for
an ungranted identity with the realm execution role and no registered
specialized model role, or for a granted identity whose grants set
`default_access: retain`, while grants that revoke it or ungranted
specialized-role holders exclude it (conflicting values fail closed). It fails
closed when the model endpoint has no matching rule.

### Gateway-only provider credentials

Provider tokens resolve by convention: each enabled model `api_key_env` and MCP
target `token_env` maps to the top-level vault variable
`lowercase(env_name)` (`EXAMPLE_API_KEY` -> `example_api_key`), with
`agentgateway_env_secret_overrides` only for non-conforming names (the initial
aliases map `MOONSHOT_API_KEY`/`DEEPSEEK_API_KEY` to
`opencode_moonshot_token`/`opencode_deepseek_token`). Resolved values go only
to the gateway service environment file, which stays root-owned with mode
`0640` and `no_log` rendering; missing or empty values fail before any host
change. Rendered configuration contains only variable names. Credentials never
enter OpenCode configuration, sandbox mounts, process arguments, logs, crash
output, documents or evidence, and providers never receive the Keycloak JWT.

### Complete OpenCode and adapter reconciliation

Task 4 consumes the contract defined here: a bundled offline authentication
plugin mints the separate single-purpose `llm.infer` token with
`private_key_jwt`, renews in memory at 60 seconds, injects the bearer only to
the exact gateway origin and allowlisted paths, and refuses redirects. OpenCode
enables only the `agentgateway` provider facade and reconciles global `model`,
`small_model`, every agent/legacy-mode override and saved
`adapterConfig.model` in both the staged `OPENCODE_CONFIG` and the later-merged
`OPENCODE_CONFIG_CONTENT`, preserving MCP and unrelated settings. Feature-off
creation and migration remain v1.1.4 behavior.

### Deny-by-default extension

Additional exact aliases, providers, base URLs, paths or specialized model
roles require the reviewed extension procedure in
[model-routing-extension-guide.md](../model-routing-extension-guide.md):
record the entitlement effect, declare the role and exact model grant matrix,
add the registry/route path, update generated default exclusions, reconcile
OpenCode and migration, test with fake upstreams, obtain independent reviews,
and obtain a separate user decision and bounded manifest before any new real
provider or model call.

## Consequences

- Authorization, model listing and inference share one deny-by-default policy;
  denial never consumes provider attempts and model listing never calls a
  provider.
- MCP Profile-A tokens retain their audience, scope, namespace, role,
  permission and expiry claims; valid MCP behavior is unchanged.
- A realm role or alias name alone grants nothing across realms; issuer,
  exact client, scope, execution role and specialized role/exclusion bind it.
- Unsupported paths, formats, wildcard routes, automatic fallback, gateway
  upgrades and OpenCode changes require a new plan and approval.
