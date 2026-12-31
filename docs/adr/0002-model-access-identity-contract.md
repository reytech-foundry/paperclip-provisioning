# ADR 0002: Single-purpose model-access tokens and deny-by-default model grants

## Status

Accepted for the model-access identity phase (REYA-443). It extends
[ADR 0001](0001-declarative-realms-and-role-derived-grants.md) without
changing MCP tool authorization. The gateway model declarations, path
allowlist and provider-secret boundary that consume this contract are recorded
in [ADR 0003](0003-agentgateway-exact-model-routing.md).

## Decision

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
drop it. This preserves
the existing MCP Profile-A token claims for every agent, including agents that
share a target scope in one realm, without leaking them into an LLM token.

The opt-in `llm.infer` optional client scope is created only when
`llm.enabled` is true. It has `include.in.token.scope: "true"` and no
service-audience, namespace, target or tool-permission mapper. It is added to
each enrolled agent's `optional_client_scopes` only when the feature is
enabled, so feature-off rendering and enrollment match the previous release.

The two accepted profiles are exact:

- **MCP Profile-A:** `scope` is exactly the agent target scope; `aud` is the
  existing gateway plus fixed service audiences; the namespace agent/target/
  permission claims and execution role are present; tool rules are unchanged.
- **LLM token profile:** `scope` is exactly `llm.infer`; `aud` is the gateway
  audience only (Keycloak emits it as a scalar string for one audience, accepted
  alongside the one-element array form) and no MCP service audience; issuer, subject, `azp`, `jti`,
  `iat`, `exp` and lifetime are valid; the execution role is present and
  specialized role claims match the identity's per-alias authorization map;
  no MCP target or tool permission claims are present.

A token carrying both the MCP target scope and `llm.infer` is outside both
profiles and is rejected by both validators and both gateway paths. The helper
never requests combined scopes. Profile-A verification and the LLM validation
fixtures explicitly test valid MCP, valid LLM, cross-profile and combined-scope
cases.

### Deny-by-default model grant matrix and generated default exclusion

Model access is opt-in through the top-level `llm` input, disabled by default.
When enabled, `llm.model_grants` is the deny-by-default model grant matrix. An
entry binds exactly one realm, one exact non-`default` managed model alias
(such as `architect`), one specialized realm role, an optional
`default_access` (`retain` or `revoke`; default `revoke`), and explicitly
listed per-agent Keycloak client IDs. A grant is rejected unless the role is
declared in that realm, is not the execution role, grants no MCP tools, and
every listed client belongs to that realm and holds the role. A client may
appear in any number of grants and a specialized role may authorize any
number of aliases.

The `default` alias is reserved and generated, never accepted as an input
grant alias. Normalization emits `authorized_aliases`, a fail-closed
`selected_alias` (`default` when authorized, otherwise the single authorized
alias; multiple specialized aliases without `default` are rejected as
ambiguous) and a per-alias authorization map rendered into Agentgateway
config, `bridge.json` (`llm.aliases.<alias>.requiredRoles`/`forbiddenRoles`),
`opencode.json` (staging only the identity's authorized aliases) and
`initial-agents.json`. An enrolled agent without grants receives `default`
only when it holds the execution role and no registered specialized model
role; a granted identity retains `default` only when its grants select
`default_access: retain`, and conflicting values fail closed. A registered
specialized role assigned to a client that is not explicitly listed in its
grant is denied both that alias and `default`; role assignment never bypasses
per-client enrollment. Role names colliding in another realm are bound to
their own realm issuer, and only roles registered in that realm's matrix
entries affect its default exclusion.

### Rationale and consequences

- MCP-only tokens cannot list or invoke a model, and LLM-only tokens cannot
  perform MCP discovery or tool calls; combined-scope tokens cannot satisfy
  either path.
- Valid feature-on MCP Profile-A tokens retain their audience, scope,
  namespace, role, permission and expiry claims, so existing helper behavior
  is non-breaking.
- A new realm role is inert until an exact model grant and alias authorization
  are rendered; an exact alias without its specialized role is inaccessible.
- Adding another model alias, provider route or specialized role requires the
  reviewed extension procedure: inventory matrix entry, gateway rule,
  generated default-exclusion update, fake-render review, migration and
  rollback. The initial default inventory remains disabled and no third real
  provider or model is introduced here.
- Service-account namespace attributes and model grants contain only identity
  and permission metadata; provider credentials remain gateway-only secrets.
