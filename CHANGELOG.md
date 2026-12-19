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
- Enforces the Profile-A token `exp` boundary through the Agentgateway
  authorization rule (`request.startTime < timestamp(jwt.exp)`) to eliminate
  the pinned v1.6.0 library's 60-second expiry leeway, adds host-free template
  assertions and a real-service `exp+1s` rejection check in `verify.yml`.
- Wires the optional `restricted_egress` provider config from inventory
  (`restrictedEgress` nested object), installs and documents the operator-owned
  policy gate, nftables policy, allowlisting proxy, per-attempt bridge/netns and
  token helpers and narrow sudoers grant, validates the rendered config against
  the adapter schema, and adds host-free `none`/`restricted_egress` render and
  invalid-config fail-closed tests while leaving the default `none` path
  unchanged.
- Makes `attempt-bridge.sh destroy` deterministic and idempotent across already
  removed/busy namespace and veth state, so probe release/failure cleanup cannot
  strand a `pc-eg-*` bridge. Installer reconciliation now safely recovers stale
  attempt bridges/tokens and recorded `pending_cleanup` leases before probing.
- Restricts external `egress_allowlist` ports to `443` in `prepare_config.py`
  and fails closed on non-443 external ports in both prepared and loaded proxy
  config, matching the nftables `proxy_output` backstop.
- Fixes per-agent credential activation binds for saved Paperclip agents:
  provisioning resolves or creates each declared Paperclip agent before staging,
  writes a verified inventory-slug-to-UUID `agent-map.json`, and stages
  `/run/paperclip/agents/<agentUuid>/{config,secrets}` so Paperclip's saved
  agent UUID passed as the lease `agentId` binds exactly that agent's own
  config/secrets read-only while unstaged/foreign agents still fail closed.
  Missing agents are created unbound and bound only after staging, and
  verification/rollback read the verified UUID map. Adds host-free regression
  coverage for the create argv binds and idempotent agent resolution.
- Keeps pre-staging initial Paperclip agent creation compatible with stock
  runner selection: declared agents are created unbound with explicit legacy
  `opencode_local` selection and a valid provider/model
  (`openai/gpt-5.2-codex`), so stock `POST /agents` neither routes to the
  native `paperclip_runner` OpenCode path with an empty model nor relaxes its
  validation. Existing legacy and pre-bound agents are reused unchanged, and
  host-free regression coverage locks the actual POST body and the rejected
  empty-model failure mode.
- Makes the `restricted_egress` nftables ruleset install idempotent: the
  renderer writes the final plan-owned file only when content changed and
  reports `render_changed=0/1`, so a second `install.yml` run with
  restricted egress enabled reports `changed=0` without staging-file churn.
  Adds host-free regression coverage for unchanged/changed render semantics and
  retains stale temporary-file cleanup for interrupted earlier runs.
- Neutralizes the restricted egress helper layout, status tokens and
  documentation to stable public names (helpers under
  `/usr/local/lib/paperclip-egress/`, config under `/etc/paperclip-egress/`,
  `/etc/sudoers.d/paperclip-egress`, `paperclip-egress-policy.service`, and
  neutral helper filenames) and documents that hosts reused from an earlier
  unreleased candidate must remove those pre-release artifacts before
  running `playbooks/install.yml`.
- Narrows the host-free secret scan so the standard `private_key_jwt`
  protocol term in documentation is not treated as a secret, while still
  flagging an inline JWT-like value assigned to it.
- Replaces the tracked adapter/runtime-image release verification key
  (`release/paperclip-podman-adapter-cosign.pub`) and updates both adapter
  provenance identities in `components.lock.yml` to the new key fingerprint.
- Replaces the tracked helper release verification key
  (`release/keycloak-mcp-helper-cosign.pub`) with the rotated key and updates
  the helper archive checksum, source commit, source archive checksum, and
  provenance identity in `components.lock.yml`.
