# ADR 0001: Declarative realms and role-derived MCP grants

## Status

Accepted for the declarative Keycloak identity phase.

## Decision

One reviewed YAML inventory (`keycloak_realms`, plus the shared non-secret
`agent_identity` defaults) is the authoritative input for Keycloak realms,
realm roles, service targets, tool grants and agent assignments. Legacy
single-realm fields normalize into one equivalent realm when `keycloak_realms`
is absent; the two forms are never mixed.

Each enrolled agent belongs to exactly one realm with one fixed MCP target and
one or more realm roles, including its realm's execution role. Role-to-tool
grants use `{target, tool, permission}` rules; an agent receives only the union
of grants from its assigned roles. Provisioning renders that union into the
agent's bridge rules, signed namespace permissions, Keycloak role assignments
and Agentgateway authorization. Managed role assignments are reconciled on
reprovisioning, including removal.

Agentgateway trusts each declared realm as a separate strict JWT provider and
binds an approved client ID to its realm issuer, execution role, expiry and
tool permissions, so colliding role, key or client names in another realm are
not substitutes.

## Rationale and consequences

- A human can review and change realm membership and MCP permissions without
  editing Ansible tasks or generated JSON.
- The inventory remains provider- and model-neutral. Role names are realm
  claims and MCP grants; they do not select models or model routes.
- Model access is governed by
  [ADR 0002](0002-model-access-identity-contract.md), which consumes the same
  realm and role claims through separate single-purpose token scopes and a
  deny-by-default model grant matrix without changing MCP tool authorization.
- One agent still has one bridge and one fixed target, matching the locked
  helper v1.0.1 contract; no helper change is required.
