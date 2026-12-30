# Glossary

- **Execution role** — the realm role named by a realm's `execution_role`.
  Every agent assigned to that realm must include it. Keycloak issues it in
  `realm_access.roles`, the helper requires it in Profile-A tokens, and
  Agentgateway requires it together with the realm issuer and agent client ID.
- **Executor role** — the realm execution role used by ordinary enrolled
  agents (the default name is `executor`). It authorizes the MCP Profile-A path
  and the generated `default` model grant only when the identity holds no
  registered specialized model role.
- **Architect role** — the explicit `architect` realm role intended for the CTO
  and registered as a specialized model role. It authorizes only the
  `architect` managed model alias and grants no MCP tools; it is inert until the
  LLM feature is enabled and an exact model grant matrix entry enrolls the
  per-agent client.
- **Specialized model role** — a realm role registered in one model grant
  matrix entry to authorize exactly one managed model alias. It grants no MCP
  tools, is subject to the one-selected-alias rule, and its presence excludes
  the identity from the generated `default` grant in that realm.
- **Realm assignment** — an agent's single Keycloak realm, its one fixed MCP
  service target in that realm, and the realm roles assigned to it. An agent
  appears once across the whole inventory; role and target names may repeat in
  another realm because the issuer binds them apart.
- **Role-derived tool grant** — the union of `{target, tool, permission}` rules
  attached to the realm roles assigned to an agent. Adding or removing an
  assigned role adds or revokes its rules and permissions after reprovisioning.
  Role grants affect MCP tool permissions only; they never select a model,
  model route or provider.
- **Model grant matrix** — the deny-by-default `llm.model_grants` inventory
  entries. Each entry binds one realm, one exact non-`default` managed model
  alias, one specialized model role and explicitly listed per-agent Keycloak
  client IDs. A role name, Paperclip job title or convention alone grants
  nothing; the generated `default` grant lists enrolled clients that hold the
  realm execution role and none of that realm's registered specialized model
  roles.
- **Managed model alias** — an exact public model name such as `architect` or
  `default` selected as `agentgateway/<alias>`. It maps to one exact gateway
  provider route and upstream model with no wildcard, arbitrary upstream model
  ID, virtual model or automatic provider fallback.
- **Allowed gateway path** — an exact request path the client and gateway may
  use for an approved model path (initially model discovery and Chat
  Completions under the configured `/v1` API). Prefix forwarding, redirects
  and any unlisted path fail closed before a provider call.
- **LLM scope** — the optional Keycloak `llm.infer` client scope with
  `include.in.token.scope: "true"` and no MCP service-audience, namespace,
  target or tool-permission mapper. It is attached to each per-agent client
  only when the LLM feature is enabled.
- **MCP Profile-A** — the existing MCP token profile: `scope` is exactly the
  agent's target scope, `aud` contains the gateway and fixed service
  audiences, the signed namespace carries agent/target/permission claims, the
  realm execution role is present and lifetime is at most 120 seconds. Its
  service-audience and namespace mappers live in the optional MCP target
  client scope, while the gateway-audience and realm-role mappers stay on the
  per-agent client.
- **LLM token profile** — the separate single-purpose LLM token: `scope` is
  exactly `llm.infer`, `aud` contains only the gateway audience (as a scalar
  string or one-element array, matching Keycloak's single-audience encoding)
  with no MCP service audience, the per-agent `azp`, issuer, subject, `jti` and temporal
  claims are valid, the execution role is present, and `architect` appears
  only for enrolled architects with no MCP namespace/target/permission claim.
  A combined-scope token matches neither profile and is rejected by both
  paths.
- **Gateway provider credential** — an upstream provider secret mapped only
  into Agentgateway's protected environment by vault alias (for example
  `MOONSHOT_API_KEY` or `DEEPSEEK_API_KEY`). It never enters OpenCode
  configuration, sandbox mounts, process arguments, logs, documents or
  evidence, and the upstream provider never receives the Keycloak JWT.
