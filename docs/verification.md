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

## Pre-V-1 host-free gate

`scripts/pre_v1_gate.py` runs the offline pre-V-1 gate against the
disposable-host runbook's placeholder inventory and plaintext vault template
before any operator host step:

```sh
python3 scripts/pre_v1_gate.py \
  --inventory /path/to/disposable-host-placeholder.inventory.yml \
  --vault-template /path/to/disposable-host-placeholder.vault.yaml \
  [--out pre-v1-evidence.json]
```

It exits non-zero on any failure. Fail-closed checks:

- Operator-supplied values stay placeholders (host IP, domains, emails, company
  names, repository/branch/reviewer logins); invented reserved domains are
  accepted.
- The vault template lists every expected key derived from inventory
  conventions (`api_key_env`, identity `token_env` and `default(...)`
  references) as placeholders, with no empty values.
- The secret and command-substitution scan covers every scalar, including
  values wrapped in Jinja `{{ ... }}` templates; it fails on provider keys,
  GitHub tokens, private keys, JWTs, cloud/slack keys, `$(...)` substitution,
  backtick command substitution in the vault and encrypted vault headers.
- Review/write separation holds for every governance identity and role: only
  roles assigned to the review identity may grant `approve`, and only the
  review identity's agent target may hold an approval-capable role in any
  Keycloak realm.
- Every-agent instruction assertions and all-agent skills attachment are
  declared; dual-alias model grants resolve declared aliases, per-realm
  specialized roles and client IDs built from
  `agent_identity.client_id_prefix` within the grant's realm.
- The inventory renders end to end through
  `scripts/render_production_rollout.py`, with the declared agent set, default
  alias and real-vs-fake semantic checks passing.

Evidence is emitted as JSON with schema
`paperclip-provisioning-pre-v1-gate/v1`: status, check results
(`placeholder_values`, `secret_scan`, `render`), sanitized error codes,
inventory/vault-template SHA-256 hashes, expected vault key count, agent
count/IDs, aliases, provider `api_key_ref` names only (no model names or
`base_url`), gateway env variable names, rendered image reference and semantic
check booleans. No vault values or inventory scalar values are printed.

`tests/pre_v1_gate_test.py` exercises the passing fixture render and
fail-closed mutations (placeholders, governance approval separation, skills,
instruction assertions, dual-alias grants, per-realm/prefixed clients, secret
scan on template-wrapped values and evidence redaction) and is wired into
`tests/run-host-free.sh`. Placeholder fixtures live in `tests/fixtures/v1/`.
