# ADR 0003: Exact authorized model aliases through Agentgateway

## Status

Accepted for the model-routing implementation and updated for the generic
configuration contracts. It builds on
[ADR 0001](0001-declarative-realms-and-role-derived-grants.md) and
[ADR 0002](0002-model-access-identity-contract.md) without weakening MCP
authorization.

## Context

The platform centralizes agent model access on the pinned Agentgateway v1.6.0
binary while preserving OpenCode 1.18.34 and the declarative realm/MCP
contract. Agents must not receive provider credentials, select arbitrary
upstream model IDs, or fall back to a different provider when an alias is
denied or unavailable.

The initial model-routing revision hardcoded two aliases and per-provider
credential wiring in role defaults and docs. The generic contract replaces
that: all provider, model, alias, credential and grant data lives in
`inventory.yml`, and credentials resolve by convention from their env names.

## Decision

### Inventory-declared exact aliases, never wildcard or fallback

`agentgateway_llm_models` in `inventory.yml` is the model registry. Each alias
entry declares:

```yaml
agentgateway_llm_models:
  <alias>:
    provider: <pinned-supported-provider-type>
    formats: [completions]
    upstream_model: <exact-upstream-model-id>
    base_url: "https://<exact-provider-origin>/v1"  # omitted/empty for a pinned native preset
    api_key_env: <PROVIDER_API_KEY>
```

The list of public aliases is derived from inventory: the reserved `default`
alias plus every exact grant alias. There is no fixed alias list in code.
The shared gateway serves MCP and the opt-in `llm` listener on the same bound
port.

The gateway declares no wildcard alias, virtual model, weighted or conditional
route, failover target, direct OpenAI route, or client-selected arbitrary
upstream model. An unknown model returns not found; a declared model whose
authorization fails returns forbidden before any provider call. A provider
failure is terminal for that selected alias and never selects another alias,
model, or provider.

The real render and the hermetic fake render are produced from the same
templates. The fake render differs only by explicit test-only base URL
overrides and test-only environment values supplied outside the repository.
The real render contains no fake endpoint or test credential.

### Independent strict multi-realm MCP and LLM policies

Both paths use `mode: strict` JWT authentication with one provider per declared
realm (exact issuer, gateway audience, explicit JWKS URL). Token preservation
and backend bearer passthrough are disabled; Agentgateway removes the inbound
JWT and applies only the provider's own credential upstream.

The MCP policy keeps its per-agent authorized party, execution role, expiry and
role-derived tool rules and requires the exact agent target scope
(`jwt.scope == "<target scope>"`). Valid Profile-A tokens carry exactly that
scope, while LLM-only and combined-scope tokens fail closed.

The LLM policy requires an approved enrolled identity before model discovery or
inference: exact realm issuer, exact per-agent `azp`, exact `llm.infer` scope,
the realm execution role, the identity/temporal claim guard (non-empty `sub`
and `jti`, positive `iat`, `aud` exactly the gateway audience (scalar string or
one-element array), lifetime at most 120 seconds, unexpired at request start),
and only an exact allowed path (`GET /v1/models` or `POST /v1/chat/completions`
unless `agentgateway_llm_allowed_paths` explicitly adds an approved exact path).

Per-model rules are generated from the normalized grant matrix. Each alias
binds its realm-specific required specialized roles and exact authorized
clients. `default` is allowed only for clients that retain `default` (generated
default or `default_access: retain`) and hold none of that realm's registered
specialized roles unless retained. An alias with no matching rule fails closed.

### Gateway-only provider credentials by convention

Each alias `api_key_env` resolves to the vault variable
`lowercase(api_key_env)` (for example `EXAMPLE_API_KEY` resolves to
`example_api_key`). The same convention applies to MCP target `token_env`
values; an explicit override map exists only for non-conforming names.
Resolved values map only into the gateway service environment file, which stays
root-owned with mode `0640` and `no_log` rendering. A missing or empty resolved
value fails closed before any host change. Enabling the feature requires every
referenced value. Rendered configuration contains only variable names.

Credentials never enter OpenCode configuration, sandbox mounts, process
arguments, logs, crash output, documents or evidence, and providers never
receive the Keycloak JWT.

### Complete OpenCode and adapter reconciliation

A bundled offline authentication plugin mints the separate single-purpose
`llm.infer` token with `private_key_jwt`, renews in memory at 60 seconds,
injects the bearer only to the exact gateway origin and allowlisted paths, and
refuses redirects. OpenCode enables only the `agentgateway` provider facade and
reconciles global `model`, `small_model`, every agent/legacy-mode override and
saved `adapterConfig.model` in both the staged `OPENCODE_CONFIG` and the
later-merged `OPENCODE_CONFIG_CONTENT`, preserving MCP and unrelated settings.

Staging exposes only the identity's `authorized_aliases`. The staged alias set
is passed to the adapter through the generic contract; the adapter accepts
`OPENCODE_CONFIG_CONTENT` and per-agent/mode overrides only among those
authorized aliases while keeping the identity's default `selected_alias`. It
rejects arbitrary providers, credentials, wildcards, unregistered aliases and
plugin overrides. The helper validates the requested alias against the
per-alias authorization map (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`)
before any provider request.

### Deny-by-default extension

Additional exact aliases, providers, base URLs, paths or specialized model
roles are configured by editing `inventory.yml` (model entry, role, grant) and
`vault.yml` (convention-derived credential) only. The reviewed procedure is in
[model-routing-extension-guide.md](../model-routing-extension-guide.md):
declare the role and exact grant, add the inventory model entry and credential,
render and review with fake upstreams, then apply. No helper, adapter,
playbook or template edit is required for a future alias. Independent reviews
and a separate user decision and bounded manifest are still required before
any new real provider or model call.

## Consequences

- Authorization, model listing and inference share one deny-by-default policy;
  denial never consumes provider attempts and model listing never calls a
  provider.
- MCP Profile-A tokens retain their audience, scope, namespace, role,
  permission and expiry claims; valid MCP behavior is unchanged.
- A realm role or alias name alone grants nothing across realms; issuer,
  exact client, scope, execution role and per-alias roles/clients bind it.
- Adding a model/provider edits only inventory and vault; no per-provider code
  or documentation edit steps are needed.
- Residual limits: one fixed MCP target per agent realm assignment, exact
  allowlisted paths and formats only, no automatic fallback, and no
  compatibility layer for the replaced single-alias contract.
- Unsupported paths, formats, wildcard routes, automatic fallback, gateway
  upgrades and OpenCode changes require a new plan and approval.
