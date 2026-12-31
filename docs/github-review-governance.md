# GitHub review governance runbook

This runbook covers provisioning and verifying separate GitHub review and write
identities, inventory-declared MCP/service targets and roles, per-identity target
bindings, tool separation, live token-permission checks where GitHub exposes
them, and repository branch-protection or ruleset policy checks. All names in
examples are invented; operators supply their own repository, identity, target
and tool names.

## Inventory contract

`github_review_governance` is optional and absent by default. When present it is
validated before any host change. Its schema is:

- `mcp_targets`: unique `name`, HTTPS `url`, `kind` (`review` or `write`) and
  optional `header` HTTP header name. Each MCP target binds exactly one identity.
- `service_targets`: unique `name`, `mcp_target`, matching `kind`, unique
  `serviceAudience`, unique `scope`, and non-empty `permissions`.
- `roles`: unique `name`, `kind`, optional `description`, and non-empty `tools`.
  Each tool grant declares `target`, `tool`, `permission` mapped to that target,
  and non-empty `capabilities` from `read`, `write`, `commit`, `push`,
  `approve`. A review-kind role may only grant `read`/`approve` and must include
  an `approve` capability; a write-kind role may only grant
  `read`/`write`/`commit`/`push` and never `approve`.
- `identities`: unique `name`, `kind`, `service_target` of the same kind, and
  `roles` of the same kind. A role may only grant the identity's bound target.
  `github_login` is optional and used by the policy check as the required
  reviewer login (defaults to the identity name). `token_env` is optional;
  when omitted it is derived as `GITHUB_<UPPERCASED_NAME>_TOKEN`. The vault
  variable is resolved by convention as the lowercased env name, for example
  `GITHUB_QUILL_REVIEWER_TOKEN` maps to `github_quill_reviewer_token`.
- `repositories`: unique `name` (`owner/repo`), `branch`, `review_identity`
  (must be a review identity), `required_approving_reviews` (positive integer,
  default 1), `dismiss_stale_reviews` (default true), `require_pull_request`
  (default true) and `block_direct_pushes` (default true).

There must be at least one review identity and one write identity with distinct
token env names, distinct vault variable names and distinct resolved token
values. Review identities can only hold review roles and write identities only
write roles; target/role identity class mismatches fail closed.

Provisioning resolves each identity token from `vault.yml` by the naming
convention above and renders the review and write MCP targets with separate
backend auth env names. Missing, empty or shared token values fail closed.

## Operator setup: create identities and credentials

1. Create two distinct GitHub accounts or GitHub App installations: one
   review-only identity and one or more write identities. Do not reuse a single
   token across both classes. The review identity must not be an administrator,
   maintainer, or direct-push collaborator on protected repositories.
2. Grant the review identity read access to repository contents and pull
   requests, plus permission to submit pull-request reviews. Do not grant
   contents write, workflow write, administration, or merge permission. For a
   classic token this means no `repo`/`public_repo` or other write scopes; prefer
   a GitHub App installation or fine-grained token with contents read and pull
   request review permission only. Classic token scopes cannot prove read-only
   repository access, so the token check fails closed for a review identity that
   only supplies classic scopes; supply repository collaborator permissions or
   fine-grained capability evidence instead. GitHub does not let an identity
   approve its own pull request, so review and write identities must be
   different accounts.
3. Grant each write identity contents write/pull-request write as needed, and
   no ability to approve pull requests. Keep its review approval tool absent
   from the inventory role.
4. Add the resulting credentials to the encrypted vault under the lowercased
   env-name convention, for example `github_quill_reviewer_token` and
   `github_quill_writer_token`. Keep values out of inventory, generated configs
   and logs.
5. Declare the targets, service targets, role capabilities, identities and
   repository requirements in the governance inventory section. Run
   `playbooks/install.yml`; provisioning normalizes and fails closed on any
   separation, binding, token or policy mismatch before changing the host.

## Verification commands

The CLI reads the `github_review_governance` section from a flat section file
or from an Ansible inventory at `all.vars.github_review_governance`. Pass
`--section <name>` on any subcommand to select a different variable name.

Offline inventory/contract checks (host-free):

```sh
python3 roles/podman_environment/files/github_review_governance.py \
  normalize --inventory inventory.yml
python3 tests/github_review_governance_test.py
```

The normalizer fails closed when review roles grant write/commit/push
capabilities, write roles grant approval, review roles lack approval, roles
grant outside the identity target, identity classes or targets mismatch, or
token env names collide. The unit tests cover inventory-only renaming, target
configuration rendering with two distinct vault tokens, and fail-closed cases.

Repository policy check (offline fixtures or captured GitHub API documents):

```sh
python3 roles/podman_environment/files/github_review_governance.py \
  policy-check --inventory inventory.yml \
  --requirement invented-org/invented-ledger \
  --policy tests/fixtures/github_review_governance/ruleset-compliant.json
```

The checker accepts either a repository ruleset document or a classic branch
protection document. It fails closed unless:

- a pull-request rule or required-pull-request block exists;
- `required_approving_review_count` meets the inventory requirement;
- stale approvals are dismissed on new commits (`dismiss_stale_reviews_on_push`
  for rulesets, `dismiss_stale_reviews` for branch protection);
- the inventory review identity's login is listed as a required reviewer;
- direct pushes are blocked (`enforcement: active` and no bypass actors for
  rulesets; enforced administrators for branch protection);
- a ruleset targets `branch` and its `conditions.ref_name` includes the
  declared `branch` (exact ref, glob, or `~ALL`) and does not exclude it.

Live token permission check where available: retrieve a read-only observation
with `fetch_token_observation` (repository permissions map or classic OAuth
scope header) and pass observations to `verify`:

```sh
python3 roles/podman_environment/files/github_review_governance.py \
  verify --inventory inventory.yml \
  --policy-dir policy-captures \
  --token-observations token-observations.json \
  --require-live
```

Without `--require-live`, an API response that exposes no permission evidence
is reported as `unavailable` rather than silently treated as a pass. With
`--require-live`, missing or unavailable observations are reported as failures
and fail closed. Review
identities pass only with positive read/review evidence: repository
permissions with pull and without push/admin/maintain, or fine-grained
capabilities with contents read and pull request review (write) permission,
administration none and no merge/workflow write. Classic scopes alone cannot
prove read-only repository access and fail closed. Write identities require
positive repository write evidence (push permission or a repository write
scope) and fail if they carry admin/delete scopes or merge/approval
capability. Policy capture filenames are `<owner>__<repo>.json` under
`--policy-dir`.

`playbooks/verify.yml` asserts that every identity resolves to a distinct,
non-empty vault token. When `github_review_governance_policy_dir` is supplied
(optionally with `github_review_governance_token_observations` and
`github_review_governance_require_live: true`), it runs the same `verify`
command on the controller and fails closed on any policy or token mismatch.

## Residual GitHub plan limits

- Classic branch protection on private repositories requires a paid GitHub plan.
  Public repositories and organizations with GitHub Team/Enterprise can use
  branch protection or repository rulesets; free plans have limited private
  repository protection. If the account plan cannot create the required rules,
  the policy check fails closed rather than treating the absence as compliant.
- GitHub rulesets and branch protections are separate mechanisms. The checker
  evaluates one document per repository requirement; if a repository uses both,
  capture and evaluate the document that enforces the required gates.
- Required-reviewer selection, bypass-actor controls, and ruleset enforcement
  vary by plan and by whether the repository is owned by a user or an
  organization. Organization-level rulesets may be required to prevent
  repository administrators from bypassing protections.
- Token permission introspection is partial: classic OAuth tokens expose scopes
  via response headers, fine-grained tokens and GitHub App installation tokens
  may not expose their effective permissions through a read-only probe. Where
  the API exposes no evidence, the check reports `unavailable`; use
  `--require-live` when an operator has captured an authoritative observation.
- GitHub does not allow a user to approve their own pull request and does not
  provide a read-only classic scope for private repositories; use a dedicated
  review-only identity or GitHub App with fine-grained read/review permissions.
- Removing repository protection, narrowing required reviewers, or switching
  the review identity requires updating the inventory and re-running the policy
  check; the check never infers compliance from missing data.
