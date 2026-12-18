# CI and qualification

Host-free checks run on a clean checkout: pinned requirements, syntax-check and
lint of every public role/playbook, template/assertion tests, lock parser
tamper tests, secret/tree scans, archive build/extract/checksum checks and
rerunning the host-free tests from the extracted archive.

CI checks do not substitute for the clean-target qualification gate. All
qualification runs (installation, configuration, reboot, upgrade/rollback,
verification and evidence) run only on the approved remote Ubuntu 24.04 amd64
target. Do not run qualification or supply evidence from an agent/local
workspace, workstation, current control-plane host, GitHub-hosted runner or any
other machine.

Host-free templates and assertions are covered by `tests/disabled_features_test.py` (disabled optional features create no vhosts, targets, credential assertions, company clone or optional service configuration). Clean-target qualification also runs the controlled tampered-mirror negative suite (`tests/tampered-mirror-play.yml` via `tests/run-tampered-mirror-tests.sh`) and requires each tampered component/provenance to fail before extraction, worker-load, pull and plugin installation, with no fallback.
