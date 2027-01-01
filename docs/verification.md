# Verification guide

Host-free verification proves the inventory, helper contract and rendered
gateway policy without touching a host. Hosted verification is read-only and
runs on the disposable host with the locked components.

## Host-free checks

```sh
sh tests/run-host-free.sh
python3 scripts/verify_profile_a.py --self-test
python3 scripts/verify_state.py --self-test
```

The host-free suite includes:

- `tests/runtime_tool_verification_test.py` — deployed image digest and
  declared runtime tool version verification via fake Podman, failure on wrong
  digest/version, lock validation of tool metadata, and lock-only future tool
  addition with the replaced helper-inventory path removed.
- `tests/declarative_realms_schema_test.py` — legacy compatibility, two-realm
  example, duplicate/unknown/cross-realm/tool-less rejection, role union and
  revocation.
- `tests/declarative_realms_wiring_test.py` — per-realm gateway providers,
  issuer-bound agent/role/tool authorization, per-agent bridge issuer/target
  and grants, per-realm JWKS staging and role reconciliation wiring.
- `tests/instruction_bundle_verification_test.py` — inventory-declared
  instruction marker assertions scoped to all agents, roles and explicit agent
  keys, every-agent failure when one agent is missing a marker, forbidden
  marker rejection, actionable failure output, absent-assertion skip and
  wiring into company import and verification.
- `tests/model_access_contract_test.py` — opt-in `llm.model_grants`
  deny-by-default matrix, generated `default` specialized-role exclusions,
  feature-off inertness, target-scope MCP mapper placement, service-account
  namespace attributes, LLM token-profile fixtures and combined-scope
  rejection.
- `tests/agentgateway_llm_routing_test.py` — feature-off/feature-on render
  contracts, exact `architect`/`default` aliases and provider declarations,
  real-vs-fake render semantic diff, MCP target-scope requirement, exact path
  allowlist, gateway-only secret mapping, and (with pinned v1.6.0 binary)
  fake-upstream routing, model-list filtering, streaming/tool-call shapes,
  denial before provider calls, negative claims, multi-realm isolation and
  failure injection without fallback.
- `tests/company_skills_test.py` — fake-API tests for inventory-driven skill
  import and per-agent attachment: arbitrary invented source/ref/count and
  explicit agent selection, exact count/source/ref/trust/compatibility
  fail-closed checks before attachment, preservation of existing desired
  skills, idempotent rerun without re-import or re-sync, and disabled defaults.
- `tests/helper_contract_test.py` — consumes the exact locked
  `keycloak-mcp-helper` package tarball (checksum and version verified from
  `components.lock.yml`; set `HELPER_PACKAGE` to an already downloaded verified
  tarball to run offline). It parses rendered bridge configurations with the
  released helper, accepts additional non-execution roles, enforces the
  role-derived permission union and rejects wrong-realm issuer/JWKS, missing
  execution roles and unmapped permissions. During coordinated staging a
  component-sync lock can reference an unpublished helper draft while the
  public release asset is still absent (HTTP 404); when the locked public tag
  and synchronized bundle fixture are present the check reports
  `helper_contract_tests=skip reason=locked_release_asset_unpublished`, and
  the promotion receiver runs the full contract with `HELPER_PACKAGE` set to
  the authenticated verified tarball.

## Pre-V-1 gate (disposable-host runbook)

Before the operator runs the disposable-host runbook, the host-free pre-V-1 gate
validates the placeholder inventory and plaintext vault template and renders the
inventory through the provisioning render path:

```sh
python3 scripts/pre_v1_gate.py \
  --inventory tests/fixtures/v1/disposable-host-placeholder.inventory.yml \
  --vault-template tests/fixtures/v1/disposable-host-placeholder.vault.yml
python3 tests/pre_v1_gate_test.py
```

Run the same command against the operator's `inventory.yml` and the runbook's
plaintext vault template before encrypting the vault. The gate fails closed when
an operator-supplied value is missing a placeholder, a repository or login is
not a placeholder, the vault template misses an expected key derived from the
inventory conventions (`api_key_env`, identity `token_env`, `default(...)`
references), a vault value is not a placeholder, a secret or command
substitution appears, or the render does not produce the declared agents, the
`default` alias and the review/write identity separation. It emits only
sanitized hashes, counts and rendered identifiers (never values). The host-free
suite (`tests/run-host-free.sh`) runs the gate test with invented tenant-free
fixtures. Existing GAP-1..GAP-13 and GAP-11 acceptance checks remain in the same
suite; the runtime image digest and pinned tool declarations are validated by
the lock/tool checks and the release workflow evidence.

## Pinned Agentgateway v1.6.0 validation

Render the two-realm configuration and validate it with the locked binary,
never a newer-only configuration field:

```sh
export AGENTGATEWAY_BIN=/path/to/verified/agentgateway-v1.6.0
python3 tests/declarative_realms_wiring_test.py
python3 tests/agentgateway_llm_routing_test.py
```

The check asserts the v1.6.0 version, runs `--validate-only` on the rendered
multi-provider configuration, and reports `agentgateway_validation=pass`.
For local validation without HTTPS JWKS reachability, the test substitutes a
local empty JWKS file only in the temporary validation copy; the production
template still renders each realm's HTTPS URL.

## Hosted verification

`playbooks/verify.yml` normalizes the same realm model used by installation
and passes it to the read-only verifiers. It checks every declared realm's
issuer, token endpoint and JWKS discovery; every declared agent's Paperclip
binding; per-realm staged JWKS and bridge issuer/token endpoint; client
authenticity, audiences, scopes, namespace permissions and assigned realm
roles; real token acquisition and `private_key_jwt` flow; the real
gateway's `exp+1s` rejection; and inventory-declared instruction-bundle markers
(including every-agent and role/agent-key scoped assertions, skipped when the
list is absent).

For the full synthetic/MCP and fresh-host qualification (including wrong-realm,
wrong-role, unknown-tool, role addition/revocation and denial before any MCP
backend call), follow the separate qualification procedure with the exact
unpublished candidate references and redacted evidence.

## GAP-11 cross-repo host-free acceptance harness

`tests/run-host-free.sh` runs the cross-repo acceptance harness for the generic
configuration contracts. It is offline, deterministic and uses invented fixtures
only:

- `tests/gap11_acceptance_test.py` — configuration-only extensibility proof
  (a new invented provider/alias and `api_key_env` resolve from inventory plus
  the convention-named vault variable with no code, defaults or playbook
  changes), multi-alias rendering and fail-closed checks across gateway,
  OpenCode, bridge and initial-agent configs, and absence of legacy
  compatibility paths.
- `tests/fixtures/gap11/target-inventory.fixture.yml` — invented target-state
  inventory fixture rendered end to end through
  `scripts/render_production_rollout.py` as the acceptance proof, including
  declarative instruction assertions with an every-agent marker.
- `scripts/publication_tree_scan.py` and
  `tests/publication_tree_scan_test.py` — current-tree secret scan and
  tenant-reference scan whose denylist is supplied out-of-band through
  `PUBLICATION_TENANT_DENYLIST` / `PUBLICATION_TENANT_DENYLIST_FILE` (or
  `--denylist-file`) and never committed. It scans the current tree only,
  never git history, and redacts sensitive paths. The proposed-change
  publication gate (`scripts/publication_gate.py`) remains the CI gate for
  new commits and diffs; its acceptance tests pass on invented fixtures and
  fail on an injected secret or injected tenant-reference fixture.
- `tests/run-cross-repo-acceptance.sh` — runs the adapter and helper contract
  suites when their checkouts are available (via
  `PAPERCLIP_PODMAN_ADAPTER_DIR` / `KEYCLOAK_MCP_HELPER_DIR` or sibling
  `.paperclip-repositories/` worktrees): runtime tool manifest and
  tool-release promotion contract, adapter authorized-alias enforcement,
  helper per-alias authorization and lock-to-manifest tool pin agreement. It
  reports an explicit skip when the repositories are not present (for example
  inside the extracted release archive).

`scripts/release-checks.sh` runs the current-tree scan on the extracted
archive and then the full host-free suite, which includes these checks.
