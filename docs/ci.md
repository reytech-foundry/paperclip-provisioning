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
- `Checks / Host-free checks`
- `Checks / Release, lint, syntax, archive and scan checks`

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
