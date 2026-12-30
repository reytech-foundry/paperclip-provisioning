# Changelog

All notable changes to this project are documented in this file.

## [1.1.4](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.3...v1.1.4) (2026-12-22)


### Bug Fixes

* **verify:** keep tokens and assertions out of process arguments ([51f5d28](https://github.com/reytech-foundry/paperclip-provisioning/commit/51f5d283c346056f9e3cf0a6b1973114cf1adac7))
* **verify:** keep tokens and assertions out of process arguments ([0638ae4](https://github.com/reytech-foundry/paperclip-provisioning/commit/0638ae4b863a36ae88dc9f4e9f9060629cf3dc1c))


### Tests

* **verify:** pin TLS 1.2 minimum for local HTTPS fixture ([93194a3](https://github.com/reytech-foundry/paperclip-provisioning/commit/93194a3153f9e702b9311fdd81e14711b7ad5f2c))
* **verify:** use secure TLS defaults for local HTTPS fixture ([6f28710](https://github.com/reytech-foundry/paperclip-provisioning/commit/6f28710814903af5cacaab83ded4651a3d672913))

## [1.1.3](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.2...v1.1.3) (2026-12-22)


### Bug Fixes

* **agentgateway:** pass env secrets to validate-only run ([6ffc645](https://github.com/reytech-foundry/paperclip-provisioning/commit/6ffc645b3fbf72b0a387e89651e56c1eadd72c5d))
* **agentgateway:** pass env secrets to validate-only run ([d85bd95](https://github.com/reytech-foundry/paperclip-provisioning/commit/d85bd956d11c284e40b3577e6a09bcd9473941cf))

## [1.1.2](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.1...v1.1.2) (2026-12-22)


### Bug Fixes

* **realms:** make normalization output contract survive merged PTY streams ([99d7317](https://github.com/reytech-foundry/paperclip-provisioning/commit/99d731728ed991dc2990440a220e7c016fb31988))
* **realms:** make normalization output contract survive merged PTY streams ([b039ff8](https://github.com/reytech-foundry/paperclip-provisioning/commit/b039ff8915a303d6584deb9ccaaaa584cdcaeb7a))

## [1.1.1](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.1.0...v1.1.1) (2026-12-22)


### Bug Fixes

* **provisioning:** pass controller-local lock and CA inputs safely ([b814d96](https://github.com/reytech-foundry/paperclip-provisioning/commit/b814d96f101faa76f2f8fdbe81c4247949debad5))
* **provisioning:** pass controller-local lock and CA inputs safely ([4a3dc68](https://github.com/reytech-foundry/paperclip-provisioning/commit/4a3dc681847a77ba60c406ee3e468522ecb2b374))
* **realms:** make normalize_realms.py self-contained for Ansible script ([233a659](https://github.com/reytech-foundry/paperclip-provisioning/commit/233a6598737034ac367bafa3871b100dcd1cb7ca))
* **realms:** make normalize_realms.py self-contained for Ansible script ([d325be4](https://github.com/reytech-foundry/paperclip-provisioning/commit/d325be4b6936ea74ef4f7f75039524829be1bd22))

## [1.1.0](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.9...v1.1.0) (2026-12-21)


### Features

* **realms:** add declarative realm, role, and agent schema ([dc9316d](https://github.com/reytech-foundry/paperclip-provisioning/commit/dc9316dc0f45bdd2320f52324c07b653809c13c7))
* **realms:** wire per-realm enrollment, staging, and gateway validation ([5c2e63b](https://github.com/reytech-foundry/paperclip-provisioning/commit/5c2e63ba89ea337ac6e858153675cb5760b15583))
* **realms:** wire per-realm enrollment, staging, and gateway validation ([985a1cc](https://github.com/reytech-foundry/paperclip-provisioning/commit/985a1cc90905d22f565b3867642a812eb5891fd7))


### Bug Fixes

* **verify:** normalize realm model before read-only verification ([7485482](https://github.com/reytech-foundry/paperclip-provisioning/commit/7485482676d0501ea8bdf6dcd85d25561e50e3d2))


### Miscellaneous Chores

* **lint:** annotate cross-role realm model fact for ansible-lint ([7a3adfd](https://github.com/reytech-foundry/paperclip-provisioning/commit/7a3adfd74e0ac97b201192e75334cdd61da2891d))

## [1.0.9](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.8...v1.0.9) (2026-12-21)


### Bug Fixes

* **components:** promote adapter 1.0.5 and helper 1.0.1 ([7e4fee7](https://github.com/reytech-foundry/paperclip-provisioning/commit/7e4fee704fcd53d63d7d533e5e490faed58b75a9))
* **components:** promote adapter 1.0.5 and helper 1.0.1 ([021f7c3](https://github.com/reytech-foundry/paperclip-provisioning/commit/021f7c3702ee18534852066dc23b3547bbe38ba7))
* **tests:** keep promoted bundle fixture byte-identical ([f2bf6a0](https://github.com/reytech-foundry/paperclip-provisioning/commit/f2bf6a03b1eb654b2326f402245ca24ad42383cb))

## [1.0.8](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.7...v1.0.8) (2026-12-21)


### Bug Fixes

* **bridge:** reconcile helper bridge config and netns keep-id ([193b03f](https://github.com/reytech-foundry/paperclip-provisioning/commit/193b03fc69555f19357c403d7f3d0d3e60bd343a))
* **bridge:** reconcile helper bridge config and netns keep-id ([77aae2a](https://github.com/reytech-foundry/paperclip-provisioning/commit/77aae2a1743abe86ebd308713eec383f93bbd926))

## [1.0.7](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.6...v1.0.7) (2026-12-21)


### Bug Fixes

* **rollback:** activate staged adapter before re-upgrade environment PATCH ([6c1cd59](https://github.com/reytech-foundry/paperclip-provisioning/commit/6c1cd590befca4923c886792168d1e1e3a7f7e1b))
* **rollback:** activate staged adapter before re-upgrade environment PATCH ([cbc16c3](https://github.com/reytech-foundry/paperclip-provisioning/commit/cbc16c333d2ae3447edd261ac9ccc86a5ab6601e))

## [1.0.6](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.5...v1.0.6) (2026-12-21)


### Bug Fixes

* **rollback:** activate previous adapter across image digests and make rollback atomic ([73287e2](https://github.com/reytech-foundry/paperclip-provisioning/commit/73287e210c63e5e3382b76e138c07c1272d15589))
* **rollback:** activate previous adapter across image digests and make rollback atomic ([aa26f1e](https://github.com/reytech-foundry/paperclip-provisioning/commit/aa26f1e07f022d17371b6d69ab87a834ea75e725))

## [1.0.5](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.4...v1.0.5) (2026-12-21)


### Bug Fixes

* **tests:** handle legacy Cosign artifacts in tampered-mirror suite ([52e6307](https://github.com/reytech-foundry/paperclip-provisioning/commit/52e63074a6ab7a89bbe5e59098f2f102f474dccb))
* **tests:** handle legacy Cosign artifacts in tampered-mirror suite ([b91270c](https://github.com/reytech-foundry/paperclip-provisioning/commit/b91270cac05ea0a47a87904f6619022ac82624dc))

## [1.0.4](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.3...v1.0.4) (2026-12-20)


### Bug Fixes

* **cosign:** pin installer cosign v2.5.2 for legacy image signatures ([#31](https://github.com/reytech-foundry/paperclip-provisioning/issues/31)) ([5001d04](https://github.com/reytech-foundry/paperclip-provisioning/commit/5001d045399f31781f96227569b01ebff92b0b29))

## [1.0.3](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.2...v1.0.3) (2026-12-20)


### Bug Fixes

* **components:** promote adapter 1.0.4 and helper 1.0.1 ([6c55c69](https://github.com/reytech-foundry/paperclip-provisioning/commit/6c55c697bbbaa99d3379af56beda974ddbd6416f))
* **components:** promote adapter 1.0.4 and helper 1.0.1 ([bbff0a6](https://github.com/reytech-foundry/paperclip-provisioning/commit/bbff0a6edd03ac48be23e04ccd42970d458ce970))

## [1.0.2](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.1...v1.0.2) (2026-12-20)


### Documentation

* **release:** document GITHUB_TOKEN GHCR read path for promotion ([7c646a0](https://github.com/reytech-foundry/paperclip-provisioning/commit/7c646a0e62db438eb097825763b8d2cf45810b49))


### Continuous Integration

* expose required reusable check names on pull requests ([c4acc1e](https://github.com/reytech-foundry/paperclip-provisioning/commit/c4acc1e34b0caca9da782975b3f7658343d76f61))


### Miscellaneous Chores

* **ci:** read GHCR image with workflow token in adapter promotion ([1e7556f](https://github.com/reytech-foundry/paperclip-provisioning/commit/1e7556fe1688fb062e6ad83831b79a460623ba9b))
* **ci:** use GITHUB_TOKEN packages:read for GHCR in adapter promotion ([62a6b51](https://github.com/reytech-foundry/paperclip-provisioning/commit/62a6b517e7a2ab7feab5358ef5610dbd55dd51ca))

## [1.0.1](https://github.com/reytech-foundry/paperclip-provisioning/compare/v1.0.0...v1.0.1) (2026-12-20)


### Bug Fixes

* **release:** use host-relative adapter signer workflow ([e94f526](https://github.com/reytech-foundry/paperclip-provisioning/commit/e94f5267abe82685b790a3df297eeb4e9cd27069))
* **release:** use host-relative attestation signer workflow ([5ef1d39](https://github.com/reytech-foundry/paperclip-provisioning/commit/5ef1d39439b0771a0faefb0ce3fe9f5558911817))
* **release:** use host-relative attestation signer workflows ([57d5afb](https://github.com/reytech-foundry/paperclip-provisioning/commit/57d5afb88f50e6d8e900249190c373dccbd9ba55))
* **release:** use host-relative attestation signer workflows ([9668f74](https://github.com/reytech-foundry/paperclip-provisioning/commit/9668f74f560671a82bc56bf8c082a8d55327ce2a))

## 1.0.0 (2026-12-20)


### Features

* **components:** add adapter release promotion receiver with atomic lock PR ([bf25cfe](https://github.com/reytech-foundry/paperclip-provisioning/commit/bf25cfe5294e92b91e4541bfe6292d196d7d2488))
* **release:** add Release Please workflow ([3b0bbcd](https://github.com/reytech-foundry/paperclip-provisioning/commit/3b0bbcd5edfaea800e45cbf991d67f16369e6cd2))
* **release:** expand required checks for host-free, release, lint, archive and scan gates ([6ede904](https://github.com/reytech-foundry/paperclip-provisioning/commit/6ede90420917915548005ca7613ab73224d576a4))
* **release:** implement provisioning release pipeline and component promotion ([95fdd78](https://github.com/reytech-foundry/paperclip-provisioning/commit/95fdd78f418d348244b2d54a4f0a1b5a3a3393cf))
* **release:** implement provisioning release pipeline and component promotion ([6a60106](https://github.com/reytech-foundry/paperclip-provisioning/commit/6a60106b2fcf1b0fd32f4f6f9b175e7a89af2986))
* **release:** implement tag-driven three-asset draft pipeline with provenance and readback ([adbec01](https://github.com/reytech-foundry/paperclip-provisioning/commit/adbec019f2756457f16c0a010d379d762c806823))


### Documentation

* add architecture and security model diagrams ([0be69f8](https://github.com/reytech-foundry/paperclip-provisioning/commit/0be69f8c5b28c0e0b3ccdbb5caeb2c4f489815b4))


### Miscellaneous Chores

* **release:** establish release-automation foundation ([62d87cc](https://github.com/reytech-foundry/paperclip-provisioning/commit/62d87cc9e193e06ebba07e9562fc9dbd027ce87b))
* **release:** establish release-automation foundation ([2689966](https://github.com/reytech-foundry/paperclip-provisioning/commit/2689966ae34fc70d06e7f38e139de818d97f09d6))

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
