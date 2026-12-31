# ADR 0002: Single-purpose model-access tokens and generic deny-by-default model grants

## Status

Accepted for the model-access identity phase and updated for the generic
configuration contracts. It extends
[ADR 0001](0001-declarative-realms-and-role-derived-grants.md) without changing
MCP tool authorization. The gateway model declarations, path allowlist and
provider-secret boundary that consume this contract are recorded in
[ADR 0003](0003-agentgateway-exact-model-routing.md).

## Context

The first model-access revision encoded one specialized grant per client, one
authorized alias per specialized role and a per-provider credential map in
role defaults. That made a second authorized alias for an existing identity
impossible without a code change and required editing role defaults, templates
and example files to add a provider. The generic contract replaces those
single-alias and per-provider instructions. There is no compatibility layer or
migration tooling: the replaced contract is deleted.

## Decision

### Inventory and package ownership

All tenant-specific model configuration lives in `inventory.yml`:

- `keycloak_realms` owns realms, execution roles, specialized roles, service
  targets and per-agent assignments.
- `llm.model_grants` owns the deny-by-default alias grants, including optional
  `default_access: retain | revoke`.
- `agentgateway_llm_models` owns the exact provider, format, upstream model,
  base URL and `api_key_env` for each managed alias.
- `agentgateway_llm_allowed_paths` owns the exact gateway paths.
- Gateway credential names are derived from the alias `api_key_env` values and
  MCP target `token_env` values by vault convention; vault values stay in
  `vault.yml` only.

No real or tenant provider, alias, role, agent or credential names are
hardcoded in role defaults, playbooks or templates; examples intentionally use
invented placeholders. Adding a model or provider edits only `inventory.yml`
and `vault.yml`.

### Convention-based credential resolution

Every gateway environment variable maps to the vault variable named
`lowercase(env_name)`: `EXAMPLE_API_KEY` resolves to `example_api_key`, and
`OPENCODE_API_KEY` resolves to `opencode_api_key`. The same convention applies
to every LLM alias `api_key_env` and every MCP target `token_env`. An explicit
override map exists only for non-conforming names. A missing or empty resolved
value fails closed before any host change, and rendered configuration contains
only variable names. Credentials remain gateway-only.

### Separate single-purpose token profiles

The existing per-agent confidential clients keep `private_key_jwt`,
service-account-only enrollment, `full_scope_allowed: false`, empty default
client scopes and a 120-second access-token lifetime. The gateway-audience and
realm-role mappers stay on each per-agent client.

The MCP service-audience and namespace mappers move from the per-agent client
into the optional MCP target client scope. Because the namespace claim is
per-agent (agent id, fixed target and derived permission union), the target
scope uses a user-attribute mapper reading the declared agent's service-account
attribute (`paperclip_mcp_namespace`); provisioning reconciles that attribute
explicitly and declares it as a managed, admin-only user-profile attribute
(preserving the existing profile configuration) so Keycloak does not silently
drop it. This preserves the MCP Profile-A token claims for every agent,
including agents that share a target scope in one realm, without leaking them
into an LLM token.

The opt-in `llm.infer` optional client scope is created only when
`llm.enabled` is true. It has `include.in.token.scope: "true"` and no
service-audience, namespace, target or tool-permission mapper. It is added to
each enrolled agent's `optional_client_scopes` only when the feature is
enabled.

The two accepted profiles are exact:

- **MCP Profile-A:** `scope` is exactly the agent target scope; `aud` is the
  existing gateway plus fixed service audiences; the namespace agent/target/
  permission claims and execution role are present; tool rules are unchanged.
- **LLM token profile:** `scope` is exactly `llm.infer`; `aud` is the gateway
  audience only (Keycloak emits it as a scalar string for one audience, accepted
  alongside the one-element array form) and no MCP service audience; issuer,
  subject, `azp`, `jti`, `iat`, `exp` and lifetime are valid; the execution
  role is present; specialized roles appear only for identities explicitly
  granted them; no MCP target or tool permission claims are present.

A token carrying both the MCP target scope and `llm.infer` is outside both
profiles and is rejected by both validators and both gateway paths. The helper
never requests combined scopes. Combined-scope and cross-profile cases are
covered by the profile fixtures.

### Generic multi-alias grant matrix

Model access is opt-in through the top-level `llm` input, disabled by default.
When enabled, `llm.model_grants` is the deny-by-default model grant matrix.

Each entry binds:

- one realm;
- one exact non-`default` managed model alias;
- one specialized realm role declared in that realm (not the execution role and
  granting no MCP tools);
- explicitly listed per-agent Keycloak client IDs in that realm that hold the
  specialized role;
- optional `default_access: retain | revoke` (default `revoke`).

A specialized role may authorize multiple aliases, and one client may appear in
any number of grants. Normalization produces:

- `authorized_aliases` per identity: every granted alias plus `default` when
  retained;
- a per-alias authorization map
  (`llm.aliases.<alias>.requiredRoles/forbiddenRoles`) consumed by Agentgateway,
  `bridge.json`, `opencode.json` and `initial-agents.json`;
- a fail-closed `selected_alias`: `default` when the identity is authorized for
  `default`, otherwise its single authorized alias. An identity authorized for
  multiple specialized aliases with `default` revoked is ambiguous and is
  rejected.

The `default` alias is reserved and generated, never accepted as an input
grant alias. Provisioning generates the default authorization contract for
each realm from the realm execution role and the exclusion of all registered
specialized model roles in that realm, except identities whose grant sets
`default_access: retain`. A registered specialized role assigned to a client
not explicitly listed in its grant is denied both that alias and `default`;
role assignment never bypasses per-client enrollment. Role names colliding in
another realm are bound to their own realm issuer, and only roles registered in
that realm's matrix entries affect its default exclusion.

### Rationale and consequences

- MCP-only tokens cannot list or invoke a model, and LLM-only tokens cannot
  perform MCP discovery or tool calls; combined-scope tokens cannot satisfy
  either path.
- Valid feature-on MCP Profile-A tokens retain their audience, scope,
  namespace, role, permission and expiry claims, so existing helper behavior
  is non-breaking.
- A new realm role is inert until an exact model grant and alias authorization
  are rendered; an exact alias without its specialized role is inaccessible.
- Any identity may hold any number of authorized aliases. Adding an alias,
  provider, model or grant requires only `inventory.yml` and `vault.yml`
  changes plus reprovisioning; no helper, adapter or role-default change is
  required for a future alias.
- Provider credentials remain gateway-only secrets and are resolved by
  convention from inventory env names.
- Residual limits: each agent keeps one fixed MCP target per realm assignment,
  and an identity whose grants leave more than one specialized alias without
  `default` has no valid selected alias and fails closed.
- Service-account namespace attributes and model grants contain only identity
  and permission metadata; provider credentials remain gateway-only secrets.
