# Releasing

Maintainers publish immutable GitHub Releases from Conventional Commits through
Release Please and the tag-driven release workflow. Hosted workflow results are
build and release-asset evidence only; they are not live-host or integrated
compatibility evidence.

## Release automation flow

1. Every pull request title is validated as a Conventional Commit title
   (`feat`, `fix`, `chore`, `docs`, `refactor`, `test`, `ci`, `build`, `perf`,
   `revert`; optional scope; `!` or `BREAKING CHANGE:` for a major change).
   Squash merging preserves that title as the commit Release Please reads.
2. Merging to `main` runs `.github/workflows/release-please.yml`. It mints a
   short-lived token for the scoped `reytech-release-automation` GitHub App and
   updates one Release Please pull request with the next semantic version and
   `CHANGELOG.md`. `fix:` selects a patch, `feat:` a minor bump, and a
   breaking-change marker a major bump. The `components.lock.yml` extra-file
   updater keeps `release:` aligned with the tag; it never invents component
   versions, archive digests or runtime image digests.
3. Merging the Release Please pull request creates the version tag and a
   **draft** GitHub Release (`draft: true`, `force-tag-creation: true`). No
   manual tag is created. Keep at most one unpublished versioned draft per
   repository; new commits accumulate in the next Release Please pull request,
   which is not merged until the previous draft has been published or
   explicitly discarded before publication.
4. Tag creation triggers `.github/workflows/release.yml` against the exact tag
   commit. The workflow runs in the protected `release` environment, limited to
   `v*` tags and requiring a designated reviewer. It reruns all host-free,
   lint/syntax, release, deterministic/extracted-archive and scan checks, asserts
   tag/`components.lock.yml`/`CHANGELOG.md` agreement, requires exactly one
   existing empty draft targeting the commit, builds the provisioning archive
   twice with identical SHA-256, validates the in-archive lock, extracts the
   archive and runs the host-free suite from it, generates
   `release-manifest.json` from the actual archive and lock, writes the two-line
   `SHA256SUMS` (archive then manifest), creates and verifies GitHub build
   provenance for the archive and manifest, uploads the exact three assets to
   the existing draft without overwriting anything, proves duplicate upload is
   rejected, reads every asset back, updates the draft notes and re-asserts the
   draft. It never publishes the release and never changes repository or package
   visibility.
5. A person reviews the draft notes, asset inventory, two-line checksum file,
   lock consistency, provenance and qualification results, then clicks
   **Publish release**. Publication is the only human gate that makes the
   release public; immutable releases lock the tag and assets. Never edit or
   replace a published release; fix forward with a new patch version. Discarding
   an unpublished draft requires deleting only that unpublished tag/draft,
   restoring `.release-please-manifest.json` to the last published state,
   removing the generated unpublished changelog section, and letting Release
   Please open a fresh release pull request from the fixed commit; never create
   or move a tag by hand.

## Release asset contract

The tag-driven pipeline produces exactly three assets for
`paperclip-provisioning-X.Y.Z`:

| Draft asset | Production |
|---|---|
| `paperclip-provisioning-X.Y.Z.tar.gz` | Deterministic archive containing the single root `provisioning/` with the playbooks, roles, requirements, scripts, tests, `components.lock.yml` and both tracked component public keys under `release/`; operator files (`vault.yml`, `inventory.yml`), `.git`, `.github`, generated debris and dependency debris are excluded. Built twice and required byte-identical. |
| `release-manifest.json` | Generated from the exact archive bytes, the in-archive `components.lock.yml` digest, locked adapter/runtime-image/helper versions, commits, asset digests and provenance identities, supported platform, network profiles and the provisioning source commit. |
| `SHA256SUMS` | Exactly two lines in this order: provisioning archive, then `release-manifest.json` (two-space delimiter). |

The service has no private signing key: provisioning's own archive and manifest
use GitHub build provenance, while the locked upstream components are verified
with the tracked public keys in `release/`:

- `release/paperclip-podman-adapter-cosign.pub` — SHA-256
  `5ea25bf3571479ae087df7b56c63fbc896121f4b710ffc8957123baf91602008`
- `release/keycloak-mcp-helper-cosign.pub` — SHA-256
  `37f13c9dc614ae278201fe89850254f4c295742ee926daf022ea38be0bbb1cf2`

```sh
sha256sum -c SHA256SUMS
gh attestation verify paperclip-provisioning-1.0.0.tar.gz \
  --repo reytech-foundry/paperclip-provisioning \
  --signer-workflow reytech-foundry/paperclip-provisioning/.github/workflows/release.yml
```

## Component promotion (adapter/image + locked helper -> provisioning)

`.github/workflows/promote-adapter-release.yml` is the ongoing receiver for the
adapter release published by `reytech-foundry/paperclip-podman-adapter`. It
runs on the `adapter-release-published` repository-dispatch event (which sends
only the source repository and tag), daily on a schedule for reconciliation,
and through `workflow_dispatch` with optional `tag` and manual
`allow_draft=true` for initial coordinated staging. Serialized per repository
with cancellation disabled, it:

1. Resolves the release independently and refuses drafts/prereleases unless a
   manual run explicitly passes `allow_draft=true` with an explicit tag.
2. Downloads the seven adapter assets and checks the four-line `SHA256SUMS`,
   the key-based Cosign plugin bundle with the tracked adapter key, the
   tampered-archive and wrong-key negative probes, the four GitHub file
   provenance attestations, and the immutable GHCR runtime image signature,
   CycloneDX SBOM attestation and SLSA provenance. This receiver pins Cosign
   v2.5.2, matching the installer pin and the adapter release pipeline's legacy
   `.sig`/`.att` runtime image signature format.
3. Reads the helper version, canonical URL, tarball digest, source commit,
   bundle digest, key identity and installed inventory from the verified
   adapter manifest and `versions.txt`, rejecting mixed helper/image material.
4. Updates every locked field in `components.lock.yml` (adapter archive/source
   digests, commits, runtime image digest/SBOM/inventories, helper values) with
   canonical public URLs only, refreshes the locked bundle fixtures under
   `tests/fixtures/locked-bundles/` from the verified adapter and helper release
   bundles (exact SHA-256 match to the lock), then runs provisioning host-free,
   release-tool and extracted-archive checks on the synchronized tree.
5. Opens or updates **one** `component-sync/` pull request with before/after
   values, verification evidence, compatibility assessment and the Conventional
   title `fix(components): promote adapter X.Y.Z and helper A.B.C`. If a newer
   compatible upstream release appears while that PR is open, the same PR is
   updated instead of creating a queue. No auto-merge, no automatic provisioning
   release and no publication occur; a person reviews and merges the PR, and
   Release Please then accumulates the change normally.

A new helper is never promoted directly into provisioning by itself; it arrives
only with the adapter/runtime image release whose lock and installed inventory
contain that exact helper. For initial coordinated staging only, the verified
unpublished adapter draft may be used (the lock still records only the final
canonical public URLs and exact digests). Mirrors are never recorded in the
lock. The receiver token requests `contents: write`, `pull-requests: write` and
`attestations: read` for the scoped `reytech-release-automation` App; the
App installation must grant **Attestations: Read** (the adapter receiver needs
the same permission). While the GHCR package is private during staging, the
promotion job reads the immutable image with its own `GITHUB_TOKEN`
(`packages: read`); add `paperclip-provisioning` with **Read** under the
package's **Manage Actions access** (no PAT or extra secret is needed). Later
releases use the public package.

## Required checks for dependency pull requests

Dependabot version updates are configured in `.github/dependabot.yml` for
`pip` at `/requirements` (`python.txt`) and `github-actions` at `/`. It only
opens reviewable pull requests; no dependency pull request auto-merges, and
release environment secrets and write tokens are absent from dependency jobs.

The `protect-main` ruleset requires an up-to-date branch and these exact check
names for every pull request including `dependabot[bot]`, with no bot bypass and
no auto-merge:

- `Checks / Host-free checks` — `tests/run-host-free.sh` (host-free suite, lock
  tamper cases, secret scan, archive extraction) and the source/secret scan.
- `Checks / Release, lint, syntax, archive and scan checks` — release-tool unit
  tests, `ansible-lint playbooks roles`, deterministic archive rebuild,
  in-archive lock validation, extracted-archive host-free tests and the source
  scan.
- `Conventional PR title`
- `Pinned actions and no-overwrite`

A failed, missing, cancelled or stale required check prevents merge. Live-host
qualification remains a later release gate and is not claimed as a per-PR
check.

## Signing key and environment boundary

Only the protected GitHub `release` environment receives draft-release write,
provenance and review gates for this repository. No provisioning private key
exists. The scoped GitHub App only creates Release Please branches, pull
requests, labels, tags, drafts and component-sync pull requests; it has no
environment secret access. Only a human can click **Publish release**.

## Pinned Ansible dependencies

`requirements/collections.yml` and `requirements/roles.yml` install Ansible
dependencies directly from pinned upstream Git repositories at full commit SHAs
with `--no-deps`; CI, release and promotion workflows must not contact a Galaxy
server. To bump a dependency, deliberately update its HTTPS source and full
commit SHA (plus the tag comment for auditability), then run the host-free
checks. The requirements regression test that runs in the host-free and release
checks rejects non-Git, Galaxy-hosted or non-full-commit pins and any install
command missing `--no-deps`.

## Local checks

```sh
pip install -r requirements/python.txt
ansible-galaxy collection install --no-deps -r requirements/collections.yml
ansible-galaxy role install --no-deps -r requirements/roles.yml
sh tests/run-host-free.sh
python3 .github/scripts/scan_source.py
python3 -m unittest discover -s .github/scripts -p 'test_*.py' -v
ansible-lint playbooks roles
RELEASE_TAG="$(python3 -c 'import yaml; print(yaml.safe_load(open("components.lock.yml"))["release"])')" \
  bash scripts/release-checks.sh
```
