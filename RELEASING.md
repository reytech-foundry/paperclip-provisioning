# Releasing

Hosted workflow definitions are source deliverables; they are not runtime or
compatibility evidence. Public visibility, registry publication and release
publication are governed actions and are not performed by ordinary development
commands.

## Release automation foundation policy

This repository is being migrated to Conventional Commits plus Release Please
(draft releases only) under the approved release-automation plan. Until the
pipeline implementation lands, these conventions are already enforced:

- Every pull request title is validated as a Conventional Commit title
  (`feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `ci`, `build`, `perf`,
  `revert`; optional scope; `!` or `BREAKING CHANGE:` for a major change).
  Squash merging preserves that title. Release Please will map `fix:` to patch,
  `feat:` to minor, and a breaking-change marker to major, and will create a
  **draft** GitHub Release that only a person may publish.
- Protect `main` and `v*` tags; require an up-to-date branch and the named
  required checks for every dependency pull request. Dependabot and release
  automation receive no bypass, and no dependency pull request auto-merges or
  auto-publishes.
- Provisioning uses key-based Cosign verification keys tracked in `release/`
  for upstream components and GitHub build provenance for its own archive; it
  needs no private signing key. Any signing material used by other repositories
  lives only in their protected GitHub `release` environment secrets
  (`COSIGN_PRIVATE_KEY`, `COSIGN_PASSWORD`) and never in source, logs, release
  notes, or comments.
- Pin every third-party Action by full 40-character commit SHA and every
  downloaded tool by version and digest. Checkouts use
  `persist-credentials: false`. Release jobs never use overwrite flags such as
  `--clobber`; a missing, published, or already-populated draft fails closed.
- Dependabot version updates are configured in `.github/dependabot.yml` for
  `requirements/python.txt` and GitHub Actions. It only opens reviewable pull
  requests.

## Release asset contract

The tag-driven pipeline builds and verifies the deterministic provisioning
archive, `release-manifest.json`, and a two-line `SHA256SUMS` (archive then
manifest) for the exact tagged source commit and locked components. A person
publishes the verified draft release; published immutable releases are never
edited or overwritten, and a defect is fixed forward with a new patch version.
