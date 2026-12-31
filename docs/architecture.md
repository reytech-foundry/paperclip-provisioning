# Architecture and security model

This document explains why the provisioning repository exists and how the
installed system isolates agent execution and agent identity. It accompanies the
component-specific references in [components.md](components.md),
[configuration.md](configuration.md) and [operations.md](operations.md).

## Purpose of the installation

Paperclip Provisioning installs and configures one complete local agent
execution platform on a single Ubuntu 24.04 amd64 host from one entry point:
`playbooks/install.yml`.

It installs and connects:

- Paperclip, with the rootless Podman environment plugin
  (`paperclip-podman-environment`, driver `paperclip-podman`).
- The digest-pinned runtime image
  runtime image pinned in `components.lock.yml`, which contains OpenCode, the
  `keycloak-mcp-helper` bridge and the declared pinned offline tools. There is
  no host OpenCode installation.
- Keycloak as the agent identity provider, with one or more declared realms,
  realm roles and a signed-JWT service-account client per enrolled agent in its
  assigned realm with Profile-A access-token mappers.
- Agentgateway as the single MCP gateway with one strict JWT provider per
  declared realm that validates issuer, audience, execution role, expiry and
  role-derived tool permissions before forwarding to backend services. When the
  opt-in `llm` feature is enabled it also serves the inventory-declared exact
  model aliases on the shared listener with independent strict per-realm LLM
  JWT policies, generic multi-alias per-identity authorization, exact path
  allowlisting, authorization-aware model listing and convention-resolved
  gateway-only provider credentials (see
  [ADR 0002](adr/0002-model-access-identity-contract.md),
  [ADR 0003](adr/0003-agentgateway-exact-model-routing.md) and
  [model-routing-registry.yml](model-routing-registry.yml)).
- Optional initial agent enrollment, including per-agent RSA keypairs, per-realm
  JWKS, staged bridge configuration, Paperclip agent binding and environment selection.

Everything is consumed from pinned releases: archive checksums and cosign
provenance are verified, the runtime image is pulled only by digest, and the
declared versions live in `components.lock.yml`. The runtime image build
consumes a declarative pinned tool manifest (for example the shared ripwire
context tool) and provisioning verifies the deployed digest and declared tool
versions; future tool releases are promoted by a manifest-driven reviewed sync
PR. The default network profile is `none`; restricted egress and other optional
features are explicit opt-ins.
`playbooks/verify.yml` is read-only and checks the installed state, TLS,
Podman defaults, Profile-A enforcement and the absence of host OpenCode or
OpenDesign.

## Sandbox isolation on the Ubuntu 24.04 host

Each Paperclip run/attempt acquires a lease for the agent's bound environment.
The adapter owns the entire rootless-Podman argv and never pulls an image at
acquire time. Credentials are staged per Paperclip agent UUID, and one sandbox
can read only its own agent's config and secrets tree.

```mermaid
flowchart TB
  subgraph HOST["Ubuntu 24.04 amd64 host — cgroup v2, rootless Podman 4.9.3 + crun 1.14.1, subuid/subgid"]
    subgraph SVC["paperclip.service — delegated cgroup subtree, paperclip service user"]
      PC["Paperclip host + plugin SDK (Node 24)"]
      PROV["paperclip-podman provider worker"]
      PC --> PROV
      subgraph LEASE["Per run / attempt lease (runId + agentId)"]
        VAL["1. validate config fail-closed<br/>verify rootless engine<br/>staged image digest == pinned digest<br/>never pulls"]
        BIND["2. resolve activation binds<br/>/run/paperclip/agents/&lt;agentUuid&gt;/config<br/>/run/paperclip/agents/&lt;agentUuid&gt;/secrets<br/>reject symlink, foreign UUID, unstaged tree"]
        ARGV["3. adapter builds the full podman create argv<br/>config cannot add mounts, volumes, privileges, caps, devices, host namespaces"]
        VAL --> BIND --> ARGV
      end
      PROV --> VAL
      ARGV --> CREATE["podman create + start"]
      CLEAN["release / destroy / cancel event cleanup<br/>inspect managed label before rm<br/>compensating cleanup + egress teardown"]
      PROV -.-> CLEAN
    end

    subgraph SRV["Host services outside every sandbox"]
      KC["Keycloak 26.8.2<br/>realm JWKS + token endpoint"]
      AGW["Agentgateway v1.6.0<br/>validates Profile-A JWT + strict exp rule"]
    end

    subgraph STORE["Persistent runtime trees — survive service restart and reboot"]
      TREE["/var/lib/paperclip/runtime/agents/&lt;agentUuid&gt;/{config,secrets}<br/>private-key.pem 0600 owned by service user<br/>bridge.json, opencode.json, realm-jwks.json, CA 0644"]
    end

    subgraph NS["Rootless user namespace — service user mapped to container uid 1000 via keep-id:uid=1000,gid=1000"]
      subgraph CTR["Sandbox container — digest-pinned runtime image, read-only rootfs"]
        OC["OpenCode 1.18.34"]
        BR["keycloak-mcp-bridge 1.0.0 (stdio MCP)"]
        FS["--tmpfs /tmp rw,nosuid,nodev,size=64m<br/>--tmpfs /workspace rw,nosuid,nodev,mode=1777<br/>--cap-drop ALL, no-new-privileges, --read-only<br/>--cpus / --memory / --pids-limit"]
        OCR["Only this agent's config + secrets<br/>mounted read-only at bridge flat paths"]
        OC --> BR
      end
    end

    CREATE --> CTR
    TREE -->|"read-only bind, only own agentUuid"| OCR
    ARGV -.->|"flags: --pull never, --network none (default), --userns keep-id<br/>--label io.paperclip.podman.managed=true / run / image"| CREATE
    BR -->|"private_key_jwt token request"| KC
    BR -->|"HTTPS MCP + Bearer token"| AGW
    AGW -->|"fetches realm JWKS, checks signature/aud/exp"| KC
    CLEAN -.->|"force rm + teardown"| CTR
  end
```

Isolation properties enforced by the code:

- **Filesystem:** read-only rootfs; `/tmp` and `/workspace` are per-run tmpfs;
  the only bind mounts are the calling agent's own `config/` and `secrets/`,
  read-only. Configuration cannot inject volumes, binds, capabilities, devices
  or host namespaces.
- **Identity and privileges:** rootless Podman, user namespace with
  `keep-id:uid=1000,gid=1000`, all capabilities dropped, `no-new-privileges`
  and a fixed sandbox UID.
- **Network:** the default is `--network none`. Opt-in restricted egress uses a
  per-attempt internal bridge/netns (`pc-eg-*`), nftables policy gate,
  443-only allowlisting proxy and short-lived token, with idempotent teardown.
- **Lifecycle:** lease acquire creates and starts; release destroys;
  cancellation cleans up by run/managed labels; an unlabelled container is never
  removed.
- **Runtime contents:** both OpenCode, `keycloak-mcp-helper` and declared
  pinned offline tools run only from the digest-pinned image, not from the host.
- **Configuration ownership:** tenant values live in `inventory.yml` and
  convention-named `vault.yml` variables; agent definitions, managed
  instructions and skill definitions come from a pinned structure-only export
  package with an operator-chosen company name. Inventory-declared assertions
  verify instruction markers (including the shared ripwire usage directive),
  skills counts/attachments, review/write identity separation and tool versions.
- **Residual limits:** each agent keeps one fixed MCP service target per realm
  assignment; exact declared aliases, paths and supported provider formats only
  with no wildcard or automatic fallback; the replaced single-alias contract
  has no compatibility layer.

## Keycloak identity and private-key flow

Keycloak enrolls only each agent's public key on a confidential,
service-account-only client using the `client-jwt` authenticator. The private
key is generated during provisioning, stays mode `0600` in the agent's staged
`secrets/` tree, and is mounted read-only into only that agent's sandbox. The
bridge signs a short-lived `private_key_jwt` client assertion and exchanges it
for a Profile-A access token; no `client_secret` fallback exists.

```mermaid
sequenceDiagram
    autonumber
    participant A as Ansible provisioning (host)
    participant FS as Per-agent staged tree
    participant KC as Keycloak realm
    participant OC as OpenCode in sandbox
    participant BR as keycloak-mcp-bridge (stdio)
    participant GW as Agentgateway

    Note over A,KC: Provisioning time — once per declared agent
    A->>A: openssl genpkey RSA-3072<br/>derive public key + kid = pc-sha256(DER pubkey)[:24]
    A->>FS: secrets/private-key.pem 0600 (service user)<br/>config/public-key.pem / kid.txt / bridge.json / realm-jwks.json
    A->>KC: create confidential client clientId = prefix + agentId<br/>client-jwt authenticator / inline public key + kid<br/>service-account only / no interactive or direct grants<br/>fullScopeAllowed=false / 120s tokens
    A->>KC: client mappers → gateway aud + realm_access.roles<br/>target client scope mappers → service aud + namespace {agent_id targets permissions}<br/>per-agent service-account namespace attribute / executor role assignment<br/>optional llm.infer client scope only when llm.enabled
    Note over FS,BR: Runtime — inside exactly one agent sandbox
    OC->>BR: launch local stdio MCP server<br/>KEYCLOAK_MCP_CONFIG=/run/paperclip/config/bridge.json
    BR->>FS: read config / realm JWKS / private key (regular file mode 0600)
    OC->>BR: MCP tool call
    BR->>BR: fixed target → scope + exact audience set
    BR->>BR: sign RS256 client assertion<br/>kid / iss=sub=clientId / aud=tokenEndpoint<br/>iat=nbf / exp-iat≤60s / fresh jti
    BR->>KC: POST token endpoint<br/>grant_type=client_credentials / scope<br/>client_assertion_type=jwt-bearer / client_assertion<br/>no client_secret
    KC->>KC: verify assertion signature with enrolled public key + kid<br/>validate claims
    KC-->>BR: RS256 access token (≤120s)<br/>azp / aud / scope / executor role / namespace claims
    BR->>BR: verify token against realm JWKS<br/>iss / kid / azp / exact aud set / scope / role / exp-iat-jti
    BR->>GW: MCP request + Authorization: Bearer token
    GW->>KC: validate Profile-A signature and claims + strict exp policy
    GW-->>BR: MCP response — at most one 401 retry for replay-safe reads only
    BR-->>OC: response returned to OpenCode
    Note over BR: Key token and assertion never written to disk / env / argv / logs
```

How the identity works:

- **Enrollment binds a public key, not a secret:** Keycloak stores the agent's
  RSA public key and `kid` on its own confidential client. The private key never
  leaves the host's per-agent `secrets/` tree and is never placed in the config
  file, environment, argv or logs.
- **Proof of identity is a one-use signed assertion:** the bridge signs a
  `private_key_jwt` assertion (at most 60 seconds, fresh `jti`) and exchanges it
  for an access token of at most 120 seconds.
- **The token carries the agent's authority:** `azp` is the agent's client ID,
  `aud` is exactly gateway plus target-service audience, `scope` is the fixed
  target scope, the realm execution role is present (alongside any other
  assigned realm roles), and the namespace claim carries `agent_id`, `targets`
  and the role-derived `permissions` union. The service-audience and namespace
  mappers live in the optional target client scope; the gateway-audience and
  realm-role mappers stay on the per-agent client. The bridge verifies all of
  it against its own realm's JWKS before forwarding; Agentgateway independently
  validates the token against the provider matching its issuer and enforces the
  strict expiry boundary. Its authorization also binds the issuer, client ID,
  execution role and tool->permission mapping, so a same-named role, key ID or
  client in another realm is not accepted. When the opt-in LLM feature is
  enabled, a separate `llm.infer` scope yields a single-purpose LLM token
  profile with no MCP service audience or namespace claims; combined-scope
  tokens are rejected by both paths (see
  [ADR 0002](adr/0002-model-access-identity-contract.md)).
- **No interactive or direct-access grants:** each client is service-account
  only, `fullScopeAllowed` is false, all assigned realm roles are allowed in the
  client scope, and only the declared target scope (plus optional `llm.infer`
  when the LLM feature is enabled) is available.
- **Realm isolation and reconciliation:** each agent has one realm, one fixed
  target and its own staged config/JWKS; role changes add or revoke grants on
  reprovisioning. Stale managed role assignments are removed without deleting
  realms, roles, users or clients. See the glossary, ADR, verification guide and
  troubleshooting guide for the configuration contract.
