# Example production rollout package (generic placeholders)

Status: **example package using invented placeholders only.** No host, realm,
agent, credential, provider setting or existing installation is referenced.
There is no secret value in this package; only convention-derived credential
variable names are illustrated. Replace every example with operator-local
values in a private inventory and vault; never commit them to a public repo.

## Example bindings

- Host: `198.51.100.10` (`example-production-host`), SSH user `operator`, key
  option `~/.ssh/id_ed25519` (path only; no key material).
- Domains/TLS/admin: `paperclip.example.com`, `keycloak.example.com`,
  `gateway.example.com`; Let's Encrypt and admin `operator@example.com`; Keycloak
  admin user `admin`; company name `Example Company`;
  `letsencrypt_environment: production`, `letsencrypt_challenge: webroot`.
- Realm `example-realm`, with invented enrolled agents:
  - `operator1` -> `pc-agent-operator1` (specialist; `agentgateway/specialist`)
  - `reviewer1` -> `pc-agent-reviewer1`
  - `worker1` -> `pc-agent-worker1`
  - `worker2` -> `pc-agent-worker2`
  - `worker3` -> `pc-agent-worker3`
  - `worker4` -> `pc-agent-worker4`
  - `worker5` -> `pc-agent-worker5`
  The other agents receive the generated `default` alias.
- Provider credentials: `agentgateway_llm_models` entries use
  `api_key_env: EXAMPLE_API_KEY` and `api_key_env: EXAMPLE_DEFAULT_API_KEY`,
  resolved by convention to vault variables `example_api_key` and
  `example_default_api_key` (names only, never values). Adding a provider edits
  only inventory and vault.
- Quota/canary cap: at most 20 total upstream model-API attempts across rollout
  phases, counting retries, errors, failed streams and auxiliary calls.

## Files

| File | Purpose |
|---|---|
| `inventory-fragment.yml` | Invented-placeholder example inventory with 7 agents, one specialist role/grant, convention-named credentials and no hardcoded provider edit steps. |
| `model-migration-map.template.json` | Reviewed per-agent migration map format (`paperclip-provisioning-model-migration/v1`) with fail-closed `PENDING` placeholders; fill from observed agent UUIDs only. |
| `render-evidence.json` | Sanitized render evidence from `scripts/render_production_rollout.py` (hashes, lock pins, semantic diffs, 0 pending placeholders). |
| `preflight-capture.md` | Read-only pre-flight capture template for a disposable host. |
| `rollback-runbook.md` | Config-only rollback runbook: disable `llm`, re-run install, remove `llm.infer` attachments/provider env mapping, restore prior model selections from backup, restore reviewed component refs, re-verify without real-provider calls. |

## Render contract

`python3 scripts/render_production_rollout.py` (without `--allow-pending`)
produces `render-evidence.json` with `status: final`,
`render_mode: real-production-render`, `pending_placeholder_count: 0`.

- Feature-on vs feature-off semantic diff: gateway adds only top-level `llm`,
  `mcp` identical; OpenCode adds only the managed facade/plugin/model/auxiliary
  disable keys with `mcp` identical; bridge adds only `llm`; initial agents add
  only `opencode_model`.
- Real vs fake render semantic diff: equal after removing test-only base URL
  overrides; the real render contains only the declared exact provider URLs and
  no fake endpoint.
- Feature-on gateway env variable names are the inventory-derived convention
  names (for the example, `EXAMPLE_API_KEY` and `EXAMPLE_DEFAULT_API_KEY`);
  feature-off renders none. Values are never recorded or hashed.
- Attestation pins in `components.lock.yml` remain the source of truth; this
  example package records only sanitized attestation identifiers.

## Remaining steps for an operator

1. Replace example values in the private inventory and fill the convention-named
   vault variables locally (never commit or share them).
2. Run the read-only pre-flight capture on the disposable host and record exact
   agent UUIDs after install/enrollment.
3. Fill the migration map with each exact enrolled agent UUID/slug and its
   authorized `agentgateway/<alias>` selection; apply only in a reviewed phase.
4. Never run rollout steps on an existing production server; never include
   secrets or real tenant values in public docs, fixtures or evidence.
