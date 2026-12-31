# Production rollback runbook — config-only reversal (REYA-552 / P5)

Scope: revert the feature-on model routing on the **supplied disposable
production host** to the reviewed feature-off state without real-provider calls.
Never run this against the current Reytech Paperclip server. Never paste or print
credential values, vault contents, bearer tokens, private keys, or provider keys.
Do not use the destructive `playbooks/rollback.yml` for this routine config-only
reversal; it is for side-by-side component rollback and deletes enrollment
material.

## Preconditions and stop-callers gate

- [ ] P4/P5 evidence records the bound migration map, its hash, and the exact
      prior-selection backup path
      `/opt/paperclip-provisioning/1.1.4/model-migration/prior-models-<UTC>.json`
      with mode `0600`. Confirm without printing contents:
      `sudo stat -c '%a %U:%G %n' <backup-path>` -> `600`.
- [ ] Current saved models match the migrated values expected by the backup;
      rollback refuses if any agent no longer has its migrated model.
- [ ] Reviewed component refs are pinned: `components.lock.yml` sha256
      `a6729add53984d59e9503da8445df32a18648adce14cd3875b852ab1a7ef83a6`;
      helper `v1.1.2`, adapter `v1.1.4`, runtime image
      `ghcr.io/reytech-foundry/paperclip-podman-runtime@sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31`.
      If anything drifted, restore the reviewed refs before proceeding; do not
      upgrade or unpin anything.
- [ ] You have the reviewed checkout on the controller and the production
      inventory (with `llm.enabled: false` / `model_grants: []` per step 2) and
      the vault password.
- [ ] Live rollback drill only if the user selected a live rehearsal window;
      otherwise this is readiness plus dry-run/documentation evidence.

**Stop callers first.** Stop `paperclip` and `agentgateway` so no agent can call
the gateway during reversal (Keycloak remains as identity state):

```sh
sudo systemctl stop paperclip agentgateway
systemctl is-active paperclip agentgateway   # expect: inactive, inactive
```

## 1. Capture pre-reversal state (sanitized)

Record: date/time UTC, reviewed commit/tree, lock sha256, backup path/hash,
bound map hash, current per-agent saved models (read-only sanitized snippet in
[preflight-template.md](preflight-template.md#3-current-per-agent-model-selections-read-only-sanitized)),
current feature-on render hash, and a copy of the feature-on `render-evidence.json`.
Never record secret values.

## 2. Render feature-off configuration (config-only reversal)

In the supplied production inventory, reverse the declarative feature block while
keeping the rest of the host inventory intact:

```yaml
llm:
  enabled: false
  model_grants: []
```

This makes the install render no `llm:` gateway section, no provider credential
mapping (`MOONSHOT_API_KEY`/`DEEPSEEK_API_KEY` removed from the gateway env), and
no `llm.infer` token profile. The `architect` role stays declared as an inert
role with no MCP tools; do not remove existing roles/targets or agent bindings.

Re-run the reviewed install from the candidate checkout with the feature-off
inventory and **without** a migration map:

```sh
ansible-playbook -i inventory.yml --ask-vault-pass playbooks/install.yml
```

Expected candidate effects:

- `Remove stale llm.infer optional client scope attachments when model access is
  disabled` runs and reports changed on the first reversal, removing the
  `llm.infer` optional attachment from each declared agent client while keeping
  its MCP target scope (REYA-548 fix). A second run is unchanged.
- `Write the strict-JWT Agentgateway configuration` writes feature-off config
  with no `llm:` section, no provider variable names, and intact MCP target
  policy.
- `Write the optional Agentgateway environment secrets file` writes no
  `MOONSHOT_API_KEY`/`DEEPSEEK_API_KEY` entries.
- Per-agent staged OpenCode/bridge configs return to the v1.1.4 MCP-only shape.
- The migration task is skipped because `llm.enabled` is false; no agent models
  are changed by install.

If the play reaches the unrelated Paperclip environment-reconciliation failure
(such as a stale `pending_cleanup` lease), record the exact output and stop to
investigate; do not report rollback complete until the config reversal and
verification below pass. (The prior disposable rollback saw that residual lease
after the candidate config tasks completed; the orphan sandbox was removed and
feature-off verification passed.)

## 3. Restore recorded prior model selections

Run the candidate `migrate_agent_models.py` rollback from the reviewed checkout
against the supplied host (use the exact recorded backup path; never print its
contents in logs):

```sh
# From the candidate checkout, on the host (or via ansible -m script):
python3 roles/podman_environment/files/migrate_agent_models.py \
  --base-url http://127.0.0.1:3100 \
  --token-file /etc/paperclip-provisioning/board-token.json \
  --rollback \
  --backup-in /opt/paperclip-provisioning/1.1.4/model-migration/prior-models-<UTC>.json
```

Expected: `model_migration=rollback restored=<n> changed=1`. The script restores
each recorded `adapterConfig` (preserving unrelated fields) and refuses if a
saved model is no longer the migrated value. Verify every agent is back at its
recorded prior model using the sanitized read-only snippet and compare with the
pre-flight capture.

## 4. Verify feature-off state without provider calls

Run read-only verification with the feature-off inventory:

```sh
ansible-playbook -i inventory.yml --ask-vault-pass playbooks/verify.yml
```

Expected: exit 0, `verify=pass`, `profile_a=pass` with `failed=0`. Specifically
confirm:

- `*_llm_scope_disabled_absent` passes for every declared agent (no `llm.infer`
  optional attachment remains; MCP target scopes are preserved).
- Signed-JWT/Profile-A and expired-token rejection checks pass with no real
  provider calls.
- MCP discovery/tool behavior is intact and the feature-off state matches v1.1.4.

Sanitized disk checks (never print env values or agent config secrets):

```sh
sudo grep -c '^llm:' /etc/agentgateway/config.yaml || true   # expect 0
sudo cut -d= -f1 /etc/agentgateway/agentgateway.env | grep -x -E 'MOONSHOT_API_KEY|DEEPSEEK_API_KEY' || true  # expect no lines
sudo cut -d= -f1 /etc/agentgateway/agentgateway.env | sort   # names only; record
python3 - <<'PY'
import json, pathlib
root = pathlib.Path('/run/paperclip/agents')
count = {"bridge_llm": 0, "opencode_llm": 0}
for bridge in root.glob('*/config/bridge.json'):
    d = json.loads(bridge.read_text())
    if isinstance(d, dict) and d.get('llm'):
        count["bridge_llm"] += 1
for cfg in root.glob('*/config/opencode.json'):
    d = json.loads(cfg.read_text())
    if isinstance(d, dict) and any(k in d for k in ('provider', 'plugin', 'model', 'llm')):
        # Feature-off keeps only $schema and the MCP agentgateway block.
        count["opencode_llm"] += 1
print(json.dumps(count, sort_keys=True))
PY
```

Expected: `bridge_llm=0`, `opencode_llm=0`; no provider variables in gateway env;
no `llm:` gateway section. Preserve the mode-0600 prior-selection backup (do not
delete it during rollback) and record its path/mode in the rollback evidence.

## 5. Final disposition

- If this was a planned readiness dry-run: record results, leave the supplied
  host in the verified feature-off state, and note that a later rollout returns
  through P1/P2/P3/P4/P5 review. If an incident required stopping services, keep
  `paperclip`/`agentgateway` stopped after verification per incident decision
  and record that disposition.
- If rollout is being aborted: record final host/provider-access disposition,
  confirm no live provider path/caller remains, and return to P1 for any change.
- Never modify or contact the current Reytech Paperclip server. No real provider
  calls are part of rollback.
