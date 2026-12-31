# Production rollout package (REYA-552, approved plan rev 2)

Status: **P1 production package prepared; host-specific values await the
REYA-442 production readiness record.** No host has been contacted or changed,
and the current Reytech Paperclip server, its realms, agents, credentials,
provider settings, and data remain untouched. No secret values are present in
this package, its artifacts, or its documents; provider credentials are
referenced by alias/variable name only.

## Reviewed refs and pinned state

- Provisioning base: `main` @ `8ff76599183934ca84ad0e1042ee49e30ad3f9f1`
  (tree `210f2b7b839aef3f2437ef00d4abe4bf6ba8be0d`).
- This package is delivered on a reviewed branch/PR from that base; the exact
  package commit and tree are recorded on REYA-552 and in the PR.
- `components.lock.yml` sha256 `a6729add53984d59e9503da8445df32a18648adce14cd3875b852ab1a7ef83a6`:
  helper `v1.1.2`, adapter `v1.1.4`, runtime image
  `ghcr.io/reytech-foundry/paperclip-podman-runtime@sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31`.
  The only metadata correction is the optional follow-up carried from the
  program: adapter `provenance.attestation_url` now points at the v1.1.4 build
  provenance attestation (`.../attestations/89097359`) instead of the prior
  v1.1.1 attestation. All versions, archive/checksum digests, runtime digest,
  inventory hashes, and release metadata are unchanged.
- Approved aliases and upstreams only: `agentgateway/architect` (Moonshot
  `kimi-k3.1-pro`, `https://api.moonshot.ai/v1`) and `agentgateway/default`
  (DeepSeek `deepseek-flash`, native preset, no `baseUrl` override). No
  wildcard/fallback/virtual/direct route, no extra provider/model/path, and no
  Agentgateway/OpenCode upgrade.

## Package contents

| Artifact | Purpose |
|---|---|
| [production-binding.template.json](production-binding.template.json) | Non-secret binding template for the supplied host, realm, exact enrolled agents, exact client IDs, and recorded prior models. |
| [inventory-fragment.template.yml](inventory-fragment.template.yml) | Parameterized production inventory fragment: `llm.enabled: true`, `architect` role (no MCP tools), `llm.model_grants`, exact client IDs, exact Paperclip UUIDs. |
| [migration-map.template.json](migration-map.template.json) | Parameterized per-agent migration map (`paperclip-provisioning-model-migration/v1`). CTO maps to `agentgateway/architect`; every other enrolled agent maps to `agentgateway/default`. |
| [preflight-template.md](preflight-template.md) | Read-only pre-flight capture template for the supplied host and current state. |
| [rollback-runbook.md](rollback-runbook.md) | Config-only rollback runbook, including `llm.infer` attachment removal, provider env unmapping, prior-selection restore, and read-only re-verification. |
| [scripts/render_production_package.py](../../scripts/render_production_package.py) | Deterministic binding/render tool. Validates the non-secret binding, rejects credential fields and placeholders, reuses the installation realm validator and Agentgateway template, writes the bound fragment/map/renders/evidence, and enforces the fake/real semantic diff. |
| [evidence/render-evidence.json](evidence/render-evidence.json) | Hashes and semantic diff for the non-live production-shape fixture in `tests/fixtures/production_package/binding.example.json`. |
| [evidence/render-real.yaml](evidence/render-real.yaml), [evidence/render-fake.yaml](evidence/render-fake.yaml), [evidence/render-feature-off.yaml](evidence/render-feature-off.yaml) | The fixture's rendered bytes used for the hashes. These are non-live fixture values (`*.example.com`, `203.0.113.20`), not supplied production values. |
| [evidence/inventory-fragment.yml](evidence/inventory-fragment.yml), [evidence/migration-map.json](evidence/migration-map.json) | Generated fixture fragment/map (shape reference, not production values). |

## Binding the supplied production host

Production readiness inputs are owned by the sanitized record `production-readiness`
on REYA-442 (supplied host access/inventory, separate environment/Keycloak
realm and exact enrolled agent list, credential aliases, quota/cap, maintenance
window, data-handling confirmation, rollback rehearsal choice). Until those
values are supplied, this package is parameterized; no production IP, realm,
agent UUID, or client ID is invented.

1. Copy `production-binding.template.json` to a non-secret binding file outside
   the repo (or a work directory), replace every `<...>` placeholder from the
   readiness record and the host's reviewed pre-rollout inventory, and include
   every enrolled agent in the production realm. Keep only:
   - the CTO identity in the `architect` role and in `llm.model_grants[].clients`
     (exact Keycloak client ID);
   - every other enrolled agent without `architect` and mapped to
     `agentgateway/default`;
   - existing targets, roles, and MCP grants unchanged, plus the new
     `architect` role (no tools) on the CTO only;
   - each agent's exact Paperclip UUID, slug, exact client ID
     (`<client_id_prefix><agent_id>`), and recorded prior model.
2. Run the render tool and inspect the result:
   ```sh
   python3 scripts/render_production_package.py \
     --binding /path/to/production-binding.json \
     --out /path/to/bound-package \
     --label "supplied production host"
   ```
   The tool refuses placeholders, unknown fields, credential-looking fields or
   values, wrong alias/role/client mappings, and any fake/real difference
   beyond the two explicit test-only `params.baseUrl` overrides.
3. Attach the bound `inventory-fragment.yml`, `migration-map.json`,
   `render-real.yaml` (sanitized), and `render-evidence.json` to the rollout
   record. The bound artifacts are the exact production bytes for P4/P5. If
   they differ from the reviewed fixture bytes, return through P1/P2/P3 review
   before any host change per the approved plan.

## Render hashes and semantic diff

Method (same as the host-free checks): `raw_sha256` over the rendered template
bytes; `pyyaml_sha256` over `yaml.safe_dump(parsed, sort_keys=True)`; and
`canonical_json_sha256` over `json.dumps(parsed, sort_keys=True,
separators=(",", ":"))`. The non-live production-shape fixture produces:

| Render | `pyyaml_sha256` | `canonical_json_sha256` | `raw_sha256` |
|---|---|---|---|
| Real (no overrides) | `08e1dd8e74d06b4a9c4edc9bab0aea842083c3d085c4d17a856461461ea86eb9` | `4cf5a0947bf57e3d5e1bd0a06fbd3c41e6f618c46b01cdef6aba830b7dedc9d3` | `ef8601f4be00fee2da8c56ded983bd6034ef488401eb0005918d89667dcf1af4` |
| Fake (test-only base URL overrides) | `f7cbfbbb82746542b7e2845070876fcc05b48bcba148ffdbfa1f03e498360409` | `b81591df043849d938e638c353221dbc1e40004446fd11b770ea291202018ab7` | `4dfd9acf6ea1be9d89d1cf88ae1945b6a97d742ee491310c4f752583e86c4027` |
| Feature-off (no `llm` section) | `3e1743e2624a5ed2e0dcdba562b38bcae8b0fa6048129c225ff7b6ebcd6c02a8` | `c15f59153bc7e26644129a73ad58b2eaae2183d0df475deb066d4198c0b48013` | `c4b736ac9fbf99d9a0c897b42f4785ff8b2804e04316c66a11ab8a05db78fd3b` |

Semantic diff against the reviewed Task 5/Task 8 render pair contract: removing
the per-model `params.baseUrl` overrides makes the fake and real documents
identical (`only_model_base_url_overrides: true`). The only two differences are:

- `llm.models[architect].params.baseUrl`: real `https://api.moonshot.ai/v1`;
  fake `http://127.0.0.1:3901/v1`.
- `llm.models[default].params.baseUrl`: real absent (native DeepSeek preset);
  fake `http://127.0.0.1:3902/v1`.

Both renders keep exact aliases `architect`, `default`, `kimi-k3.1-pro`, and
`deepseek-flash`, strict multi-realm JWT validation, the exact path allowlist,
role-derived default exclusivity, provider key variable references only
(`$MOONSHOT_API_KEY`, `$DEEPSEEK_API_KEY`), and no wildcard/fallback/virtual or
direct OpenAI route. The feature-off render contains no `llm:` section and no
provider references, retaining v1.1.4 MCP behavior.

## Migration map and prior-selection backup

- Fixture map sha256: `d48b8c3e51f81b516b784e89e48208babc3fef0c226c4deaac3153b87231d79c`.
- Map schema: `paperclip-provisioning-model-migration/v1`; entries carry exact
  `agent_id` (Paperclip UUID), `agent_slug`, `from` prior model, and `to` one
  of the two managed aliases. The fixture map is
  [evidence/migration-map.json](evidence/migration-map.json); its schema/shape
  is validated by the render tool and `migrate_agent_models.load_map`.
- Apply only after P4's bounded synthetic canary PASS, using plan mode first
  (`model_migration_apply` defaults to false; plan mode writes the
  prior-selection backup and must be verified mode `0600`), then set
  `model_migration_apply: true` through the reviewed install with the bound
  map. P5 owns applying the bound map; P4 must not set a migration map.
- Prior-selection backup schema:
  `paperclip-provisioning-model-migration-backup/v1`, JSON
  `{schema, createdAt, agents: {<agent_id>: {agent_name, agent_slug, adapterConfig, model, migrated_to}}}`
  written once before mutation at mode `0600` under
  `/opt/paperclip-provisioning/1.1.4/model-migration/prior-models-<UTC>.json`.
  Repeated plan/apply preserves the original pre-migration backup; unrelated
  `adapterConfig` fields are preserved; unlisted or mismatched agents fail
  closed; feature-off performs no migration.
- The bound map exact path/hash must be attached to the P5 evidence and its
  backup path recorded before applying. Restore via
  `migrate_agent_models.py --rollback --backup-in <backup>`; rollback refuses
  if a saved model is no longer the migrated value.

## Scope boundaries

This package authorizes no host change, no change to the current Reytech
Paperclip server, no provider credential handling in comments/documents, no
extra provider/model/path, and no release/visibility/credential changes. P2
(security) and P3 (operability/rollback) review the exact P1 refs; P4 executes
pre-flight/install/canary only after both PASS and readiness confirmation; P5
applies the bound migration map. Any canary failure, denial, or unmanifested
provider call stops the rollout and returns to P1.

Host-free validation of this package: `python3 tests/production_package_test.py`
(also wired into `tests/run-host-free.sh`).
