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

- `tests/declarative_realms_schema_test.py` — legacy compatibility, two-realm
  example, duplicate/unknown/cross-realm/tool-less rejection, role union and
  revocation.
- `tests/declarative_realms_wiring_test.py` — per-realm gateway providers,
  issuer-bound agent/role/tool authorization, per-agent bridge issuer/target
  and grants, per-realm JWKS staging and role reconciliation wiring.
- `tests/model_access_contract_test.py` — opt-in `llm.model_grants`
  deny-by-default matrix, generated `default` specialized-role exclusions,
  feature-off inertness, target-scope MCP mapper placement, service-account
  namespace attributes, LLM token-profile fixtures and combined-scope
  rejection.
- `tests/agentgateway_llm_routing_test.py` — feature-off/feature-on render
  contracts, inventory-driven exact alias and provider declarations,
  convention-based credential resolution, real-vs-fake render semantic diff,
  MCP target-scope requirement, exact path allowlist, gateway-only secret
  mapping, and (with pinned v1.6.0 binary) fake-upstream routing, multi-alias
  model-list filtering, streaming/tool-call shapes, denial before provider
  calls, negative claims, multi-realm isolation and failure injection without
  fallback.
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
roles; real token acquisition and `private_key_jwt` flow; and the real
gateway's `exp+1s` rejection.

The generic configuration contract implementations are landing separately and
are expected to extend host-free checks to cover: convention based credential
resolution and inventory-only model/provider addition; multi-alias grants and
`default_access`; per-alias helper authorization; structure-only export/import
validation and operator-chosen company name; skill-library count/attachment
checks; declarative instruction-marker verification including the every-agent
shared ripwire directive; review/write identity and policy verification; pinned
runtime tool manifest/version verification and the manifest-driven promotion
pipeline. Confirm this coverage in the final consistency pass before merge. For
the full synthetic/MCP and fresh-host qualification (including wrong-realm,
wrong-role, unknown-tool, role addition/revocation and denial before any MCP
backend call), follow the separate qualification procedure with exact candidate
references and redacted evidence.
