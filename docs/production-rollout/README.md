# Production rollout package (REYA-557 / P1, readiness-bound for P4)

Status: **production readiness inputs bound; final production render recorded.**
No host, Keycloak realm, agent, credential, provider setting, or current Reytech
Paperclip server has been changed. There is no secret value in this package;
only credential aliases (`opencode_moonshot_token`, `opencode_deepseek_token`)
are named. The changed bytes from the readiness binding require fresh P1/P2/P3
review before any P4 host work.

## Supplied production bindings (REYA-442 readiness record + REYA-560 card)

- Target host: `107.170.15.87` (`paperclip-reytech-foundry`), SSH user
  `services`, SSH key path `/home/paperclip/.ssh/id_rsa_reytech_remote` (path
  only; no key material). This is the new disposable production host, never the
  current Reytech Paperclip server.
- Domains/TLS/admin: `paperclip.reytech.de`, `keycloak.reytech.de`,
  `gateway.reytech.de`; Let's Encrypt and Paperclip admin `admin@reytech.de`;
  Keycloak admin user `admin`; Paperclip company name `Paperclip`;
  `letsencrypt_environment: production`, `letsencrypt_challenge: webroot`.
- Separate realm: `reytech-foundry`, with the same 7-agent list as the current
  Paperclip host. Exact enrolled agent slugs/client IDs:
  - `cto` -> `pc-agent-cto` (architect; `agentgateway/architect`)
  - `chief-of-staff` -> `pc-agent-chief-of-staff`
  - `identity-secrets-engineer` -> `pc-agent-identity-secrets-engineer`
  - `delivery-quality-engineer` -> `pc-agent-delivery-quality-engineer`
  - `pr-review-engineer` -> `pc-agent-pr-review-engineer`
  - `platform-runtime-engineer` -> `pc-agent-platform-runtime-engineer`
  - `security-engineer` -> `pc-agent-security-engineer`

  The six non-CTO agents get the generated `default` alias
  (`agentgateway/default`).
- Provider credential aliases: vault names `opencode_moonshot_token` and
  `opencode_deepseek_token` (names only, never values). They map only to
  gateway-only `MOONSHOT_API_KEY` and `DEEPSEEK_API_KEY`.
- Quota/canary cap: at most **20 total upstream model-API attempts** across P4
  and P5, counting retries, errors, failed streams and auxiliary calls.
- Maintenance/data handling/rollback: the new host is unused and restart/reboot
  is allowed; data handling is accepted for this host; live rollback rehearsal
  is waived and the reviewed config-only runbook is kept for reference.
- MCP: **no Agentgateway MCP backend is intended**; `agentgateway_mcp_targets`
  remains `[]`. Because pinned helper v1.1.2 requires one fixed service target
  and tool rule for its bridge/LLM plugin schema, the inventory declares an
  inert `mcp-disabled` identity target (`target:mcp-disabled`,
  `svc-mcp-disabled`, permission `mcp.disabled`). No gateway MCP backend target
  is configured, so no MCP tool can reach a backend.

## Reviewed baseline and pins

- PR #72 (`feat/reya-557-production-rollout-package`) merged to `main` at
  `34044e603efba53b7481156133f6c8f3ffa0bc77`; prior baseline
  `8ff76599183934ca84ad0e1042ee49e30ad3f9f1` (tree
  `210f2b7b839aef3f2437ef00d4abe4bf6ba8be0d`).
- `components.lock.yml` sha256
  `a6729add53984d59e9503da8445df32a18648adce14cd3875b852ab1a7ef83a6`.
  The optional metadata fix updated only
  `components.adapter.provenance.attestation_url` to the v1.1.4 adapter
  file-artifact build attestation `89097359`
  (`https://github.com/reytech-foundry/paperclip-podman-adapter/attestations/89097359`),
  distinct from the v1.1.4 runtime-image provenance attestation `89096860`.
- Functional pins unchanged: helper `v1.1.2`, adapter `v1.1.4`, runtime image
  `ghcr.io/reytech-foundry/paperclip-podman-runtime@sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31`,
  Agentgateway `v1.6.0`, OpenCode `1.18.34`, Node `24.24.0`, Keycloak image
  `quay.io/keycloak/keycloak@sha256:8671e6d0c04be1cbad611282a4f01180c548af08a2b028686b00245e90c24406`.

## Files

| File | Purpose |
|---|---|
| `inventory-fragment.yml` | Final readiness-bound production fragment for the new host and `reytech-foundry` realm: 7 exact agents, CTO-only `architect`, no PENDING placeholders, no Agentgateway MCP backend. |
| `model-migration-map.template.json` | Reviewed per-agent migration map format (`paperclip-provisioning-model-migration/v1`): CTO -> `agentgateway/architect`; other six -> `agentgateway/default`. Still fail-closed with `PENDING` UUID/prior-model placeholders; fill only after install/enrollment in P5. |
| `render-evidence.json` | Final real production render evidence from `scripts/render_production_rollout.py` (no `--allow-pending`): sanitized hashes, lock pin verification, semantic diffs, 0 pending placeholders. |
| `preflight-capture.md` | Read-only pre-flight capture template for the supplied host. |
| `rollback-runbook.md` | Config-only rollback runbook: `llm.enabled: false`, re-run install to render feature-off config, remove `llm.infer` attachments and provider env mapping, restore prior model selections from backup, restore reviewed component refs, re-verify without real-provider calls. |

## Final render and semantic diff

`python3 scripts/render_production_rollout.py` (without `--allow-pending`)
produces `render-evidence.json` with `status: final`,
`render_mode: real-production-render`, `pending_placeholder_count: 0`:

- `inventory-fragment.yml` sha256
  `e97aa235ae582e0758b6409d02dde5a29bb405610d11e086a1db6a038fb467f3`
- Agentgateway real config sha256
  `78900845a0fd13f3ce895ffa424b61233435315191f515dd15a6e41ec855d534`
  (semantic sha256
  `0718e804ba2abd57e03c2238da58f807c4ffe96ae3f6cddca720d21a06659069`)
- Feature-off Agentgateway config sha256
  `fa60da3ff051ff1fba58b58790bcd78cbe15efe9386dda291c1b75baa08fe583`
- Per-agent hashes are recorded in `render-evidence.json`
  (`rendered.per_agent`); CTO selects `agentgateway/architect`, six agents
  select `agentgateway/default`.
- `initial-agents.json` sha256 `4eb0b9fe...`; `environment-config.json` sha256
  `87b099c2...`.
- Feature-on vs feature-off semantic diff: gateway adds only top-level `llm`,
  `mcp` identical; OpenCode adds only the managed facade/plugin/model/auxiliary
  disable keys with `mcp` identical; bridge adds only `llm`; initial agents add
  only `opencode_model`.
- Real vs fake render semantic diff: equal after removing test-only
  `params.baseUrl` overrides; real render has `architect` at
  `https://api.moonshot.ai/v1` and no `baseUrl` for native DeepSeek `default`;
  no fake endpoint appears.
- Feature-on gateway env variable names are exactly `DEEPSEEK_API_KEY` and
  `MOONSHOT_API_KEY`; feature-off renders none. Values are never recorded or
  hashed.
- Gateway `mcp.targets` is `[]` because `agentgateway_mcp_targets: []`; the
  inert `mcp-disabled` Keycloak/helper target does not create a backend.

## P4/P5 remaining steps

1. Return these readiness-bound bytes for fresh P1/P2/P3 review before any host
   change; then apply them to the supplied host only.
2. Run the pre-flight capture template read-only on `107.170.15.87`; record exact
   agent UUIDs after install/enrollment.
3. Fill `model-migration-map.template.json` with each exact enrolled agent
   UUID/slug, recorded prior model, and CTO `agentgateway/architect` or other
   `agentgateway/default`; this is applied only in P5 after the P4 canary.
4. P4 feature-on install and synthetic canary stay within the 20-attempt cap,
   with no MCP backend configured. Never run P4 on the current Reytech Paperclip
   server.
