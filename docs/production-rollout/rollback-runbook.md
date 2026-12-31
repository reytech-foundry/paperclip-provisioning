# Production rollback runbook — config-only reversal (P4/P5)

Scope: **only the newly supplied disposable production host and its separate
disposable environment.** Never run these steps against the current Reytech
Paperclip server, its realms, agents, credentials, provider settings, or data.
This is a **config-only reversal**; it does not use the destructive
`playbooks/rollback.yml` component/enrollment cleanup playbook and does not
delete realms, clients, credentials, runtime state, or backups.

Trigger: any P4/P5 failure, provider denial, unmanifested provider call, canary
failure, or an approved rollback rehearsal. Stop the rollout and return to P1
for any changed production bytes.

## Preconditions

- [ ] Reviewed checkout on the supplied host is the exact reviewed P4 package
      ref (PR #72 merge `34044e603efba53b7481156133f6c8f3ffa0bc77` plus the
      reviewed readiness-binding bytes; record exact HEAD/tree and the lock in
      `docs/production-rollout/render-evidence.json`). Target is only
      `107.170.15.87` (`reytech-foundry`).
- [ ] `components.lock.yml` matches the reviewed package evidence and
      `python3 roles/podman_environment/files/validate_lock.py
      components.lock.yml` prints `lock_valid=ok`.
- [ ] Production inventory (`inventory.yml`, built from
      `inventory-fragment.yml`) is the only inventory edited; vault values stay
      in `vault.yml` and are never printed.
- [ ] Prior per-agent migration backup path is known and mode `0600`:
      `/opt/paperclip-provisioning/1.1.4/model-migration/prior-models-<UTC>.json`
      (or the exact path recorded in P5 plan mode). If no agent was migrated,
      record that no backup exists and skip the model-restore mutation.
- [ ] New agent callers/sessions are stopped or drained; no new sessions are
      started during reversal.

## 1. Stop callers and record start evidence

Stop accepting new agent work and let in-flight turns finish (do not kill a
running migration write). Record sanitized start facts: UTC time, host alias,
separate realm name, reviewed checkout commit/tree, lock sha256, current
`/etc/agentgateway/config.yaml` hash, current provider env variable names only
(never values), current per-agent model selections, and backup path/mode/hash.

## 2. Disable model routing and re-run install (feature-off render)

Set `llm.enabled: false` (and `model_grants: []`) in the production
`inventory.yml` on the reviewed checkout:

```yaml
llm:
  enabled: false
  model_grants: []
```

Remove (or leave commented) `model_migration_map` and set
`model_migration_apply: false`. Keep the reviewed realm roles unchanged (the
`architect` role is inert while `llm.enabled` is false and grants no MCP tools;
role removal is a separate reviewed change).

Re-run the normal installer from the reviewed checkout:

```sh
ansible-playbook -i inventory.yml --ask-vault-pass playbooks/install.yml
```

This renders feature-off configuration and, on feature-off, runs the reviewed
stale-scope reconciliation for declared clients. Confirm:

- Agentgateway config has **no** `llm:` section (record config hash):
  `sudo grep -nE '^llm:' /etc/agentgateway/config.yaml` returns no match.
- `/etc/agentgateway/agentgateway.env` is root-owned mode `0640` and its
  variable-name list contains no `MOONSHOT_API_KEY` and no `DEEPSEEK_API_KEY`
  (check names only with
  `sudo awk -F= 'NF && $1 !~ /^#/ {print $1}' /etc/agentgateway/agentgateway.env`);
  the feature-off rendering maps no provider env variables.
- Keycloak: every declared per-agent client has **no** `llm.infer` optional
  client scope attachment (and no `llm.infer` mapper); record `changed` from
  `reconcile_llm_scope.py` and re-read optional client scopes to confirm. The
  `llm.infer` scope definition may remain inert if present; only attachments
  are removed on feature-off.
- Staged per-agent `opencode.json` has only `$schema` and `mcp` (no
  `agentgateway` provider/plugin/model) and staged `bridge.json` has no `llm`
  block; record hashes.

## 3. Restore prior per-agent model selections from backup

Use the reviewed migration script with `--rollback` and the recorded backup.
From the controller/candidate checkout (or equivalent staged script path on the
host):

```sh
ansible -i inventory.yml -b -m script \
  -a "roles/podman_environment/files/migrate_agent_models.py --base-url http://127.0.0.1:3100 --token-file /etc/paperclip-provisioning/board-token.json --rollback --backup-in /opt/paperclip-provisioning/1.1.4/model-migration/prior-models-<UTC>.json" \
  paperclip_host
```

Expected output: `model_migration=rollback restored=<count> changed=1`. The
script refuses if a saved model is no longer the migrated value or if the
backup schema is invalid; do not force or edit saved agent state by hand.
Confirm each restored agent's `adapterConfig.model` equals the recorded prior
selection and that unrelated `adapterConfig` fields are preserved. Keep the
backup file intact at mode `0600`.

If P4 rollback occurs before any P5 migration, record "no prior-selection
backup exists because no agent was migrated" and skip this mutation; do not
invent a backup.

## 4. Restore reviewed component refs

Confirm the host checkout and lock are the exact reviewed package bytes:

```sh
git rev-parse HEAD && git rev-parse 'HEAD^{tree}'
sha256sum components.lock.yml
python3 roles/podman_environment/files/validate_lock.py components.lock.yml
```

Expected reviewed refs: helper `v1.1.2`, adapter `v1.1.4`, runtime image
`ghcr.io/reytech-foundry/paperclip-podman-runtime@sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31`,
Agentgateway `v1.6.0`. If any component ref/config drifted, restore the
reviewed `components.lock.yml`/files and re-run
`playbooks/install.yml` from the reviewed checkout; record the resulting
plugin/helper/runtime versions and image digest. Do not change repository or
registry visibility, rotate credentials, upgrade Agentgateway/OpenCode, or
install a different provider/model/path.

## 5. Re-verify the no-MCP-backend and feature-off state without provider calls

Run the read-only verification playbook and no-MCP-backend checks without
real-provider calls (no synthetic provider call, no real canary, no real
provider credentials used):

```sh
ansible-playbook -i inventory.yml --ask-vault-pass playbooks/verify.yml
```

Confirm: `agentgateway_mcp_targets: []` and gateway `mcp.targets: []` (no MCP
backend configured; the inert `mcp-disabled` helper target must not create a
backend); MCP endpoint has no backend to reach; target-profile token issuance
and expired-token rejection still pass where verified; readiness metric
`agentgateway_config_synchronized 1`; LLM path is feature-off; gateway
logs/metrics show no provider attempts during rollback. Do not run any real
provider inference as part of rollback verification.

## 6. Evidence and stop conditions

Record sanitized evidence: start/end UTC times; commands and pass/fail results;
feature-off config hash; env variable-name list (no values); optional-scope
state before/after; model restoration output/count or explicit no-op; reviewed
lock/component refs; verify/readiness outputs; confirmation that no provider
call occurred and the current Reytech server was untouched. Never record
tokens, keys, assertion values, vault values, or sensitive prompts.

Stop and escalate without further mutation if: install fails on the supplied
host, feature-off config still exposes `llm:` or provider env mapping,
`llm.infer` attachment remains on any declared client, model restore refuses
or mismatches, component refs cannot be restored to the reviewed pins, MCP
verification fails, or any provider call/denial is observed. Do not delete the
realm, clients, keys, or backups to work around a failure.
