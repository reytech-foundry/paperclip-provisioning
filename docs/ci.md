# CI and qualification

Host-free checks run on a clean checkout: pinned requirements, the requirements
regression guard (Git-only, full-commit pins and `--no-deps` install commands),
syntax-check and lint of every public role/playbook, template/assertion tests,
lock parser tamper tests, secret/tree scans, archive build/extract/checksum checks, rerunning
the host-free tests from the extracted archive, and release-tool unit tests for
draft selection, deterministic packaging, manifest/lock validation, adapter
release verification and component lock updates.

Required pull-request check names (including for `dependabot[bot]`, with no bot
bypass, no auto-merge and an up-to-date branch requirement):

- `Conventional PR title`
- `Pinned actions and no-overwrite`
- `Checks / Host-free checks` (includes the publication gate)
- `Checks / Release, lint, syntax, archive and scan checks`

### Publication gate

Every proposed change is evaluated by `scripts/publication_gate.py` as a step
inside `Checks / Host-free checks`. It scans only the new commits and the files
they touch for generic secret patterns and generic tenant-reference rules;
existing history and already-merged content are never scanned, rewritten or
touched. The change may not include a git-history scan, history rewrite, force
push or retroactive edit of merged content.

The gate requires no operator-supplied secret or manual configuration beyond
the repository identity provided by GitHub Actions. It fails closed on any
proposed line, path, touched file or commit message that matches a secret
pattern (for example private-key blocks, provider tokens and secret
assignments) or a tenant-reference rule: non-placeholder email addresses
(outside the `example.com`, `example.org`, `example.net`, `.example`, `.test`,
`.invalid` and `.localhost` placeholders and GitHub noreply addresses),
GitHub repository URLs for the repository owner outside the three public
repositories, internal-only hostname URLs, and non-example inventory or export
file paths. Specific installation, agent and project names that cannot be
matched by a generic rule remain the responsibility of the pull-request
checklist and review. Merge commits are excluded from the per-commit scan so
already-merged base content is not evaluated; the net proposed diff and touched
files are still checked. Findings print only rule identifiers and a
non-sensitive location (path/line, commit, or a `path-sha256:` anchor when a
path itself matches a secret or tenant-reference rule), never the matched
value. Issue identifiers such as `REYA-591` remain allowed in commit messages
and comments. Pull requests use `.github/pull_request_template.md`, which
carries the public-repository hygiene checklist.

CI checks do not substitute for the clean-target qualification gate. All
qualification runs (installation, configuration, reboot, upgrade/rollback,
verification and evidence) run only on the approved remote Ubuntu 24.04 amd64
target. Do not run qualification or supply evidence from an agent/local
workspace, workstation, current control-plane host, GitHub-hosted runner or any
other machine.

Release drafting and component promotion are documented in `RELEASING.md`:
Release Please creates drafts only; the tag-driven release workflow fills the
unpublished draft without overwriting; the adapter-release receiver opens one
reviewed `component-sync/` PR and never auto-merges or publishes.

Host-free templates and assertions are covered by `tests/disabled_features_test.py` (disabled optional features create no vhosts, targets, credential assertions, company clone or optional service configuration). Clean-target qualification also runs the controlled tampered-mirror negative suite (`tests/tampered-mirror-play.yml` via `tests/run-tampered-mirror-tests.sh`) and requires each tampered component/provenance to fail before extraction, worker-load, pull and plugin installation, with no fallback.

### Tampered-mirror fixture layout

`tests/run-tampered-mirror-tests.sh` requires two operator-supplied fixture trees. `MIRROR_DIR` is a flat directory with the exact locked archive and provenance bundle filenames from `components.lock.yml`. `REGISTRY_SRC` holds `blobs/<sha256-hex>` raw blobs and `manifests/<safe-repo>/<name>.json` manifests, where `<safe-repo>` replaces `/` with `_` and manifest names keep tag/digest forms such as `sha256-<hex>.sig.json` and `sha256-<hex>.att.json`; `subjects.json` is the optional referrers index used by the local fixture server. The locked `.sigstore.json` provenance bundles are legacy `{"base64Signature":"..."}` JSON; `tests/tamper_fixtures.py` mutates that shape plus Sigstore `messageSignature`, DSSE envelope and legacy signatures-list bundles, and fails closed on unsupported or empty shapes. For the runtime image it tampers the legacy `.sig`/`.att` OCI tag layer blobs that Cosign v2.5.2 verifies (and any `artifactType` bundle v0.3 referrer blob), failing if no signature blob was mutated. `tests/tampered_mirror_fixture_test.py` checks the helpers against the exact locked bundle bytes under `tests/fixtures/locked-bundles/` and the legacy OCI fixture, and `tests/cosign_legacy_compat_test.py` confirms the pinned Cosign rejects the tampered legacy registry.
