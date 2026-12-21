# Glossary

- **Execution role** — the realm role named by a realm's `execution_role`.
  Every agent assigned to that realm must include it. Keycloak issues it in
  `realm_access.roles`, the helper requires it in Profile-A tokens, and
  Agentgateway requires it together with the realm issuer and agent client ID.
- **Realm assignment** — an agent's single Keycloak realm, its one fixed MCP
  service target in that realm, and the realm roles assigned to it. An agent
  appears once across the whole inventory; role and target names may repeat in
  another realm because the issuer binds them apart.
- **Role-derived tool grant** — the union of `{target, tool, permission}` rules
  attached to the realm roles assigned to an agent. Adding or removing an
  assigned role adds or revokes its rules and permissions after reprovisioning.
  Role grants affect MCP tool permissions only; they never select a model,
  model route or provider.
