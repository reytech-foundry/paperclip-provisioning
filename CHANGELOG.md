# Changelog

All notable changes to this project are documented in this file.

## v1.0.0 - 2026-12-17

### Added

- Simplifies provisioning around one installation entry point: `playbooks/install.yml`.
- Rootless Podman environment driver, signed-JWT Profile-A enrollment, explicit Podman defaults and verification helper.
- Release lock (`components.lock.yml`) with pinned adapter, runtime image and helper provenance.
- Neutral inventory/vault examples, staging TLS default with production opt-in, and public documentation.
- Public host-free checks and no-clobber release workflows with tag/source/version agreement.
- Fail-closed declared-agent and Agentgateway readiness verification, including negative fixtures.
- Side-by-side versioned upgrade and rollback procedure with enrollment cleanup.
