# Troubleshooting realm, role and token failures

Use synthetic tokens and fake targets when diagnosing; never paste private
keys, assertions, access tokens or backend credentials into logs or issue
comments.

## Wrong-realm token

- **Symptom:** Agentgateway returns `401` or `403` for an otherwise valid
  token, or `playbooks/verify.yml` reports a bridge issuer/JWKS mismatch.
- **Cause:** The token issuer does not match the provider selected for the
  agent's realm, or the agent's bridge/JWKS came from another realm.
- **Check:** Confirm the agent has exactly one `realm` in the normalized model;
  its `bridge.json` `issuer`/`tokenEndpoint` use that realm; its staged
  `config/realm-jwks.json` equals the per-realm source; Agentgateway has one
  `jwtAuth.providers` entry per declared realm with the exact issuer, gateway
  audience and JWKS URL.
- **Fix:** Correct the realm assignment in inventory and rerun `install.yml`.
  Rolling back or editing only the agent config is not a substitute for fixing
  the issuer binding.

## Missing execution role or revoked role

- **Symptom:** Keycloak issues a token without the realm execution role, the
  helper rejects it, or Agentgateway denies an approved client.
- **Cause:** The agent's role list omits the realm's `execution_role`, or a
  role was removed from inventory and provisioning has not reconciled the
  managed assignments yet.
- **Check:** Confirm `execution_role` is declared in the realm and included in
  the agent's `roles`; check the rendered bridge `identity.executorRole` and
  the service-account/client-scope role mappings in that realm.
- **Fix:** Add the execution role (and rerun `install.yml` for an existing
  host). Removing a non-execution role requires the same reprovisioning; the
  next token loses that role and its tool grants.

## Unknown tool or missing tool permission

- **Symptom:** Agentgateway returns `403 authorization failed` before any MCP
  backend request; the bridge still obtains a valid token.
- **Cause:** The requested tool is not in the union of the agent's assigned
  role grants, or the token's signed namespace `permissions` does not include
  the permission mapped to that tool.
- **Check:** Compare the tool with the agent's normalized `tool_rules` and
  `permissions`; confirm the role carrying the grant is still assigned and the
  permission is mapped to the agent's fixed target.
- **Fix:** Add the role or grant to inventory, reprovision, and restart only
  the affected sandbox if a cached token is still within its 120-second
  lifetime. Unknown tools and unassigned permissions fail closed.

## Token renewal loop or repeated 401

- **Cause:** Expired or revoked credentials, clock skew, or a stale staged
  JWKS/private key after a rotation.
- **Check:** Confirm the sandbox uses only its own `secrets/private-key.pem`
  (mode `0600`) and its own realm `config/realm-jwks.json`; verify the private
  key is mounted read-only only into that agent; inspect helper errors for
  sanitized codes such as `TOKEN_VALIDATION_FAILED` or `KEY_MATERIAL_*`.
- **Fix:** Re-enroll the exact agent in its assigned realm through a reviewed
  change, or reprovision after correcting the realm/JWKS. The bridge renews
  short-lived tokens, rejects refresh tokens, and retries at most one replay-safe
  read on `401`; a repeated denial is an authorization failure, not a retry
  opportunity.

## Stale role still visible after inventory change

- **Symptom:** An agent still carries a role name after it was removed from
  inventory.
- **Cause:** Inventory changed but `install.yml` has not reconciled Keycloak and
  staged config, or the role was added manually outside provisioning.
- **Check:** Run the installer and inspect the managed role state under the
  versioned stage directory plus the service-account and client scope mappings.
- **Fix:** Reprovision. Managed stale role assignments are removed without
  deleting realms, roles, other users or other clients. Destructive cleanup of
  unlisted objects remains a separate explicit operation.
