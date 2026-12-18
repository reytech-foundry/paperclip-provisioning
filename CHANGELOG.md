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
- Fixes clean-target quick-start collection discovery by installing pinned
  collections into the default user path instead of project-relative `./collections`.
- Installs pinned cosign with SHA-256 verification in provisioning and documents
  `python3-venv` and cosign prerequisites for clean Ubuntu 24.04 hosts.
- Reuses the distribution AppArmor profile for Podman instead of attaching a
  second profile to the same binary, which left `/usr/bin/podman` unconfined and
  caused rootless overlay mounts and `podman info` to fail under Ubuntu 24.04
  unprivileged-userns restrictions; stale managed profiles are unloaded and removed.
- Persists staged per-agent credentials, JWKS and CA/config state across
  `paperclip.service` restarts and reboots via persistent bind mounts from
  `/var/lib/paperclip/runtime/` and a boot-time tmpfiles rule, keeping the
  second `install.yml` run idempotent and eliminating key/client drift.
- Fixes Agentgateway config rendering for non-empty `agentgateway_mcp_targets`
  under Ansible's `trim_blocks` template defaults, and flushes pending
  Agentgateway restarts before the readiness check so changed environment
  secrets are loaded.
