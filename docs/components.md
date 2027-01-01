# Components, lock, enrollment and lifecycle

## Release lock

`components.lock.yml` records the final v1.0.0 reviewed versions, canonical
public repository and asset URLs, exact SHA-256 values, release
repository/workflow provenance identities, the pinned public verification key
fingerprints (tracked under `release/`), the adapter OCI repository/digest and
signature identity, the helper version/digest inside the runtime image, the
declared runtime tools (name, version, source metadata, install path and
version-check command) and compatible stock Paperclip, Keycloak, Agentgateway,
Node, OpenCode and platform versions. Dated card or draft-local identities are rejected by the lock
validator. It rejects
mutable refs (`main`, `latest`, branch archives, short commits), private URLs,
controller-local paths, source checkouts and manual bundles.

## Verified consumption

The installer provisions a pinned `cosign` v2.5.2 binary at
`/usr/local/bin/cosign` with SHA-256 verification
(`bcfeae05557a9f313ee4392d2f335d0ff69ebbfd232019e3736fb04999fe1734`). The pin
and invocation match the legacy `.sig`/`.att` OCI image signature format used
by the locked adapter release pipeline and the component promotion workflow.
Assets are downloaded over HTTPS (or the approved controlled test mirror),
checksum-verified, and provenance-verified with cosign before extraction or
execution. Archives reject traversal, symlinks, hardlinks and unexpected files
and are staged in versioned root-owned directories not writable by the service
user. The OCI image is signature/provenance-verified with cosign, pulled only
by digest into the service user's rootless store, and inspected to match the
locked digest and platform. Every declared runtime tool is then executed inside
the deployed image with network `none` using its version-check command, and the
reported version must match the lock; a wrong digest or tool version fails
closed. The packaged worker-load verifier runs before Paperclip's
local-path plugin installation API is called. The plugin is enabled, configured
and health-checked; the default environment is created, probed and bound as the
instance default and explicit default for every declared agent.

## Runtime image and OpenCode

The runtime image is digest-pinned and contains OpenCode 1.18.34, the
released `keycloak-mcp-helper` at `/opt/keycloak-mcp-helper/` and the declared
pinned runtime tools in `components.lock.yml` (first entry: ripwire 0.7.3 at
`/usr/local/bin/ripwire`). Adding a runtime tool is a lock bump and verification
data update only; the installer and verify playbooks stay unchanged. There is no host
OpenCode executable/package/configuration and no OpenDesign service or
configuration. The `opencode_local` adapter remains available only for its
supported remote-sandbox path.

## Signed-JWT and Profile-A enrollment

Each declared agent gets a distinct RSA keypair and stable `kid`. Only the
public key is registered with a confidential, service-account-only Keycloak
client using the pinned collection's `client-jwt` authenticator and key
attributes. Authorization-code, implicit and direct-access grants are disabled
and `full_scope_allowed: false`. Access-token lifetime is 120 seconds.

Token requests use `grant_type=client_credentials`, fixed target scope,
JWT-bearer client assertion type, and RS256 `client_assertion` with matching
`kid`; no `client_secret` is supported. Assertions use `iss = sub = clientId`,
`aud` equal to the exact HTTPS token endpoint, `iat = nbf`, fresh 16-128 char
`jti`, and a lifetime of at most 60 seconds.

Profile-A access tokens carry standard `iss`, nonempty `sub`, 16-128 char
`jti`, `iat`, `exp` (optional `nbf`, strictly validated when present),
`azp = <clientIdPrefix><agent_id>`, the configured namespace object with
`agent_id`, nonempty `targets`, optional target-limited `permissions`,
the exact two-element set `aud = {gatewayAudience, serviceAudience}` (array order not significant), exact target scope, and
`realm_access.roles` containing the executor role. Forbidden claims (including
nested occurrences) and `<namespace>.service` are rejected fail closed.

Enrollment, helper configuration and Agentgateway authorization all consume
the same normalized realm/role/agent model and shared non-secret
`agent_identity` defaults. Each agent is assigned to exactly one realm and one
fixed target; its role-derived tool grant union is rendered into the bridge
rules, signed namespace permissions, Keycloak role assignments and Agentgateway
authorization. Agentgateway uses one strict JWT provider per realm and binds the
issuer, client ID, execution role, expiry and tool permissions. The helper
config contains canonical
`issuer`, `tokenEndpoint`, `clientId`, `agentId`, `kid`, `privateKeyPath`,
`jwksFile`, `gatewayUrl` and fixed `target`. Private keys are host-local mode `0600`
inside the per-agent tree; each agent receives the non-secret JWKS of its own
realm at mode `0644` from a per-realm runtime copy (never another realm's file).
Staged per-agent config trees live at `/run/paperclip/agents/<agentUuid>/{config,secrets}`,
where `<agentUuid>` is the saved Paperclip agent UUID recorded in the verified
`agent-map.json` for the inventory `agent_id` slug used by Keycloak and bridge
configuration. Paperclip passes that UUID as the lease `agentId`, so the adapter
resolves and binds only the calling agent's own trees read-only; an unstaged or
foreign UUID binds nothing (fail closed). The
`/run/paperclip/agents` and `/run/paperclip/config` runtime paths are backed by
persistent bind mounts from `/var/lib/paperclip/runtime/{agents,config}`; a
tmpfiles rule recreates the rootless runtime root at boot and the mount units
run before `paperclip.service`, so keypairs, JWKS/CA files and helper configs
survive service restarts and a full reboot without rerunning the installer.

## Helper compatibility note

The locked `keycloak-mcp-helper` v1.0.1 needs no change for multiple realms or
multiple roles. One agent process has one bridge, one realm issuer/token
endpoint/JWKS and one fixed target; realm-specific values are selected by
provisioning when staging that agent's bridge. The helper already accepts
additional realm roles alongside its configured execution role, while
provisioning resolves the assigned roles' grants into the signed target and
permission claims and rendered tool rules. A future requirement for one bridge
to select dynamically among realms or multiple targets would be a new helper
proposal, not part of this phase.

## Agentgateway token expiry

`jwtAuth` in pinned Agentgateway v1.6.0 validates the `exp` claim through the
underlying JWT library with its default 60-second leeway and exposes no
configuration knob to disable that grace. The managed config therefore adds a
strict authorization requirement alongside the client allowlist:
`request.startTime < timestamp(jwt.exp)`. The authorization policy runs after
signature/issuer/audience validation and rejects an expired token at the `exp`
boundary (including `exp+1s`) without changing the component pin. Host-free
coverage renders and asserts this expression; `playbooks/verify.yml` mints a
fresh Profile-A token, crafts an otherwise valid expired token for `exp+1s`,
and asserts the real gateway rejects it.

## Network modes, upgrades and rollback

`podman_network_mode: none` is the default and emits no `restrictedEgress`
block. `restricted_egress` is an optional explicit opt-in
(`restricted_egress_enabled: true` plus mode `restricted_egress`): the role
renders the complete nested provider config, installs the root-owned policy
gate, nftables table, allowlisting proxy, per-attempt bridge/netns helper and
token helper under `/usr/local/lib/paperclip-egress/`, and derives
`/etc/paperclip-egress/{vars.env,proxy.json}` from inventory and host facts. The
narrow sudoers grant, `allowlist-proxy.service` and the plan-owned
`inet paperclip_restricted_egress` policy unit are installed only for that
opt-in; `none` remains unchanged and idempotent. Restricted egress uses
`pc-eg-<8hex>` per-attempt internal bridges with `attachMode: netns` and
serializes attempts on the fixed reviewed subnet/gateway. External allowlist
groups are validated as TLS port `443` only, matching the rendered nftables
`proxy_output` rule, so the proxy config and packet filter cannot disagree.
Release and failed-create cleanup use an idempotent, retrying exact-resource
destroy; when the environment is idle, installer reconciliation recovers a
durable `pending_cleanup` lease and stale `pc-eg-*` attempt bridge by exact
attempt id before re-probing. Upgrades stage a
new versioned directory side by side and rebind the environment configuration
to the new locked image/archive; no in-place overwrite is performed. Rollback
validates the retained prior version directory and Keycloak access before
mutating the host, activates that directory's extracted adapter plugin through
the Paperclip plugin API so a differing prior runtime image digest is validated
by the matching adapter version, restores the prior environment config/default/
bound agents with compensation back to the original plugin and environment on
failure, and only then removes enrolled clients, private keys, public
JWKS/configuration and helper files without restoring any client secret or
client-secret fallback.
