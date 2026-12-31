# Structure-only company export/import

`roles/company_export` imports a pinned Paperclip company export package into
a new company whose name is chosen by the operator. The package is a structure
template, never a company backup: it carries only a minimal company skeleton,
agent definitions/instruction bundles and skill definitions. Projects, goals,
issues, tasks, comments, runs, activity, budgets, memory, history, other
content and secret values are rejected before any preview or apply call.

## Package layout and validation

Allowed files are `COMPANY.md` (frontmatter name/slug only, no narrative body
or description), `.paperclip.yaml` (schema/company/sidebar/agents metadata
only), `agents/<slug>/AGENTS.md` plus instruction bundle files, and
`skills/<key>/SKILL.md` plus skill supporting files. Any other path, any
`projects`/`tasks`/`routines`/`labels`/`blobs`/`embeddedAssets` extension
section, company logo, binary file, symlink, secret-like value, `secret_ref`,
adapter env binding, secret placeholder default, or system-dependent env input
fails closed before preview.

Environment secret placeholders in `.paperclip.yaml` under
`agents.<slug>.inputs.env` are bound from the target vault by convention:
`ENV_NAME` resolves to vault key `env_name`. An explicit override map
(`company_export_secret_bindings`) can map a placeholder key (`ENV_NAME` or
`<agent-key>.ENV_NAME`) to a different lowercase vault key. Every secret
placeholder must resolve to a non-empty value; missing or empty bindings fail
before any API call. Secret values are passed only in the native import
request, never written to the package, logs or receipt.

## Inventory inputs

- `company_export_enabled` (default `false`)
- `company_export_repo_url`: HTTPS repository URL
- `company_export_ref`: full 40-character commit SHA or a tag; resolved
  checkout commit must equal the pinned commit/tag commit
- `company_export_path`: optional package subpath in the repository
- `company_export_include`: subset of `company`, `agents`, `skills`
- `company_export_company_name`: freely chosen target company name; the name
  in the package is ignored and the created company is verified to carry this
  chosen name
- `company_export_collision_policy`: `skip` or `rename` (never `replace`)
- `company_export_token`: read token, defaulting to vault
  `company_export_github_token`
- `company_export_secret_bindings`: optional placeholder-to-vault-key override
  map
- `company_export_agent_bindings`: optional normalized binding overrides keyed
  by stable package agent key (for example `selected_model`, `identity`,
  `defaultEnvironmentId`, `adapterConfig`)
- `agent_instruction_assertions`: optional list of inventory-declared
  required/forbidden marker assertions over imported instruction bundles
  (empty default skips verification)

## Provisioning flow

1. Check out the pinned ref and verify the resolved commit equals the pinned
   SHA/tag commit; reject refs that are not a full SHA or tag.
2. Validate the package structure/content and compute its digest.
3. Resolve all secret bindings from vault; fail closed on any unresolved key.
4. Preview with the native safe import API
   (`POST /api/companies/{companyId}/imports/preview`) and apply only after a
   clean preview (`POST /api/companies/{companyId}/imports/apply`), using the
   board credential and `target: { "mode": "new_company",
   "newCompanyName": <chosen name> }` for a new company. Existing target
   companies on reruns use `existing_company` for the same company ID.
5. Verify the company carries the chosen name.
6. Reconcile imported agents by stable package key to normalized selected
   model/identity bindings (derived from the normalized inventory model or
   explicit overrides; no hardcoded agent names).
7. Record an idempotent receipt at
   `/opt/paperclip-provisioning/company-export-receipt.json` (mode `0600`)
   containing only package/ref digests, non-secret names/keys and agent IDs,
   never secret values. A rerun with the same package, target name, include
   set and collision policy verifies the existing company and agents and does
   not create duplicate companies or agents.
8. Verify imported instruction bundles against inventory-declared
   `agent_instruction_assertions` required/forbidden marker assertions
   (scoped to all agents, roles or explicit package agent keys). Verification
   reads the managed bundles through the Paperclip instructions API, fails
   closed with actionable marker/agent context, and is skipped when the
   inventory assertion list is empty. See "Instruction-bundle verification" in
   [configuration.md](configuration.md).

## Exporting a structure-only package

Use `scripts/export_company_package.py` against any company and an explicit
agent allowlist. It calls the native export preview, validates the preview
against the same structure-only contract, then saves only the explicitly
selected structure files:

```sh
python3 scripts/export_company_package.py \
  --base-url http://127.0.0.1:3100 \
  --token-file /etc/paperclip-provisioning/board-token.json \
  --company-id <company-id> \
  --agents agent-one,agent-two \
  --out ./company-export-package
```

The script fixes `include` to `company`, `agents`, `skills` with `projects`
and `issues` disabled, rejects unknown agent selectors instead of falling back
to all agents, rejects previews containing disallowed files/content/secrets,
and passes an explicit `selectedFiles` allowlist to the export API. Commit the
resulting package to the private repository at a pinned commit SHA and record
that SHA in `company_export_ref`.
