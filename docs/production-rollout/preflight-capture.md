# Production pre-flight capture template (P4, read-only)

Status: **template** for the new disposable production host supplied by the
user. Do not run this until P2/P3 PASS and the production readiness record has
the supplied host, separate environment, exact enrolled agents, provider
credential aliases, quota/canary cap, maintenance window, data-handling
confirmation, and rollback rehearsal choice. **No command here may change the
host.** Record only sanitized facts: never paste tokens, vault values, private
keys, bearer assertions, provider keys, or sensitive prompts into the capture,
comments, repo, or documents.

## Capture metadata

- Captured at (UTC): `<PENDING>`
- Operator / run: `<PENDING>`
- Target production host alias: `paperclip_host` (supplied disposable host)
- Target host address: `107.170.15.87` (`paperclip-reytech-foundry`; never
  reuse the current Reytech Paperclip server)
- Separate disposable environment / Keycloak realm: `reytech-foundry`
- Reviewed checkout ref: PR #72 merge
  `34044e603efba53b7481156133f6c8f3ffa0bc77` plus the reviewed readiness-binding
  commit (record exact HEAD and tree during pre-flight); preferred helper
  `v1.1.2`; adapter `v1.1.4`
- Expected `components.lock.yml` sha256: see
  `docs/production-rollout/render-evidence.json` (`lock.components_lock_sha256`)
- Expected pins: helper `v1.1.2`; adapter `v1.1.4`; runtime image
  `ghcr.io/reytech-foundry/paperclip-podman-runtime@sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31`;
  Agentgateway `v1.6.0`; OpenCode `1.18.34`; Node `24.24.0`; Keycloak image
  `quay.io/keycloak/keycloak@sha256:8671e6d0c04be1cbad611282a4f01180c548af08a2b028686b00245e90c24406`.

## Guardrails before capturing

- [ ] Confirm target is the newly supplied disposable production host, NOT the
      current Reytech Paperclip server. Record hostname/IP and compare against
      the current server; if they match, stop.
- [ ] Confirm the separate disposable Keycloak/environment is reachable and
      isolated (no Reytech realm, issuer, JWKS, agent, credential, provider
      setting, or data reachable).
- [ ] Confirm commands are read-only (`systemctl show/status`, `podman inspect`,
      API `GET`, `sha256sum`, file/ls, Keycloak read-only queries). Do not run
      `install.yml`, `rollback.yml`, migration apply, provider calls, or any
      write/restart.
- [ ] Store capture output outside the repo; keep secrets out of every field.

## 1. Host baseline (read-only)

```sh
hostnamectl
cat /etc/os-release
uname -m
date -u
timedatectl
getent hosts paperclip.reytech.de keycloak.reytech.de gateway.reytech.de
podman --version && crun --version
cat /proc/self/cgroup
grep -E '^(paperclip|agentgateway):' /etc/subuid /etc/subgid || true
```

Record: OS (`ubuntu-24.04-amd64` expected), kernel/arch, UTC clock sync state,
DNS answers, rootless Podman `4.9.3` / crun `1.14.1`, cgroup v2, subuid/subgid
blocks. Record any value not yet present; these bindings are supplied in
`inventory-fragment.yml`.

## 2. Reviewed components and lock state (read-only)

Run from the reviewed candidate checkout on the host:

```sh
git rev-parse HEAD && git rev-parse 'HEAD^{tree}' && git status --porcelain
sha256sum components.lock.yml
python3 roles/podman_environment/files/validate_lock.py components.lock.yml
ls -la /opt/paperclip-provisioning/
find /opt/paperclip-provisioning -maxdepth 3 -type f \( -name environment-config.json -o -name installed-state.json -o -name initial-agents.json -o -name agent-map.json \) -print -exec sha256sum {} \;
/usr/local/bin/agentgateway --version 2>/dev/null || true
sha256sum /usr/local/bin/agentgateway 2>/dev/null || true
node --version 2>/dev/null || true
/usr/local/bin/podman --version 2>/dev/null || true
sha256sum /usr/local/bin/cosign 2>/dev/null || true
```

Record: clean checkout expected; lock sha256 matches the reviewed package
evidence; adapter `1.1.4`, helper `1.1.2`, runtime image digest above,
Agentgateway `v1.6.0` binary sha256 `496ed27e...`, Node `24.24.0`, cosign
`v2.5.2`; list existing `/opt/paperclip-provisioning/<version>` directories
and their file hashes. Do not print private keys or secret values.

## 3. Service, gateway, and runtime state (read-only)

```sh
systemctl is-active paperclip agentgateway nginx docker
systemctl show paperclip agentgateway -p MainPID -p ActiveState -p SubState -p ExecMainStartTimestamp
ss -ltnp | grep -E ':(3100|8081|3000|15000|15020|15021)\b' || true
curl -fsS http://127.0.0.1:15020/metrics | grep -E '^agentgateway_config_synchronized\b'
sudo sha256sum /etc/agentgateway/config.yaml 2>/dev/null || true
sudo grep -nE '^llm:|MOONSHOT_API_KEY|DEEPSEEK_API_KEY' /etc/agentgateway/config.yaml 2>/dev/null || true
sudo stat -c '%a %U:%G %n' /etc/agentgateway/agentgateway.env 2>/dev/null || true
sudo awk -F= 'NF && $1 !~ /^#/ {print $1}' /etc/agentgateway/agentgateway.env 2>/dev/null | sort || true
sudo systemctl show paperclip agentgateway -p Requires -p Wants -p After
```

Record: active states; readiness metric `agentgateway_config_synchronized 1`;
current gateway config hash and whether an `llm:` section exists; provider env
**variable names only** (values are never printed or hashed); file mode `0640`
and ownership if present; loopback-only listeners (no public admin/metrics);
runtime persistent mounts from `/var/lib/paperclip/runtime/` if present.

## 4. Keycloak / separate environment state (read-only, sanitized)

Use the existing admin credential alias/source without printing it (never put
values in capture). Record only counts, names, IDs, role names, client IDs,
optional client scope names, and profile names.

- Realm list: record names (must contain the supplied disposable realm
  `reytech-foundry`; no current-host Reytech realm).
- Declared realm `reytech-foundry` exists? `yes/no`; issuer/JWKS URL
  uses the supplied disposable `keycloak_domain`; no cross-realm issuer.
- Per enrolled client: exact client ID (`pc-agent-<agent_id>`), roles
  (`executor`/`architect`/tool roles), optional client scopes (record whether
  `llm.infer` is absent today), token lifetime (`120s` expected), no client
  secret fallback.
- `llm.infer` optional client scope definition present? `yes/no`; if present,
  attached to which clients (pre-flight feature-on will attach to every
  declared agent; rollback must remove attachments).
- Existing MCP scope/mappers and service targets: none expected. No
  Agentgateway MCP backend is intended (`agentgateway_mcp_targets: []`); the
  inventory declares only the inert `mcp-disabled` helper target/tool rule.
  Record any existing target or mapper that would create an MCP backend.

## 5. Paperclip agents and saved model selections (read-only, sanitized)

Use the Paperclip API with the existing board token file
(`/etc/paperclip-provisioning/board-token.json`, field `token`) **without
printing or passing the token in shell arguments/logs**. Capture only agent
UUID, slug/name, company ID, non-secret `adapterConfig` fields, current
`adapterConfig.model`, and environment bindings. Example safe reader shape:

```sh
python3 - <<'PY'
import json, urllib.request
token = json.load(open("/etc/paperclip-provisioning/board-token.json"))["token"]
def get(path):
    req = urllib.request.Request("http://127.0.0.1:3100" + path,
                                 headers={"Authorization": "Bearer " + token})
    return json.load(urllib.request.urlopen(req, timeout=30))
companies = get("/api/companies")
company = (companies.get("companies") if isinstance(companies, dict) else companies)[0]
agents = get(f"/api/companies/{company['id']}/agents")
items = agents.get("agents", agents) if isinstance(agents, dict) else agents
for a in items:
    cfg = a.get("adapterConfig") if isinstance(a.get("adapterConfig"), dict) else {}
    print(json.dumps({
        "id": a.get("id"), "name": a.get("name"),
        "adapterType": a.get("adapterType"),
        "model": cfg.get("model"),
        "adapterConfig_keys": sorted(cfg.keys()),
        "environmentId": a.get("environmentId"),
    }, sort_keys=True))
PY
```

Record: company ID; every agent UUID/name/slug; current model; whether each
agent is bound to the default Podman environment; which agent is the CTO
service account; which agents are enrolled non-CTO agents. This list is the
sole source for the exact inventory client IDs and the reviewed migration map
(no guessed agents). Copy the capture to the operator evidence store, not the
repo.

## 6. Provider access, backups, and readiness confirmations

- Provider credential aliases available on host (names only, never values):
  `opencode_moonshot_token` `<present/absent>`,
  `opencode_deepseek_token` `<present/absent>`.
- Vault file path/permissions: `<PENDING>`; do not print contents/values.
- Provider quota/budget and approved canary cap: **hard cap 20 total upstream
  model-API attempts across P4 and P5** (including retries/errors/failed
  streams/auxiliary calls).
- Maintenance window / downtime tolerance: host unused; restart/reboot allowed;
  no window restriction.
- Data-handling confirmation (prompts/tool context to Moonshot/DeepSeek via
  Agentgateway): accepted for this disposable host.
- Rollback rehearsal choice: live rehearsal waived; keep the config-only
  `rollback-runbook.md` for reference.
- Backup locations (record paths/modes/hashes, never secret contents):
  - prior `/opt/paperclip-provisioning/<prior-version>/{environment-config.json,installed-state.json,initial-agents.json}` and `extracted/environment-plugin` tree: `<PENDING>`
  - Paperclip database/config backup taken before change? `<PENDING>`
  - prior per-agent model selections: captured above; P5 plan mode will also
    write a mode-`0600` backup at
    `/opt/paperclip-provisioning/1.1.4/model-migration/prior-models-<UTC>.json`.
  - Keycloak realm export/reference (sanitized or protected backup): `<PENDING>`

## 7. Pre-flight gate result

| Check | Result | Evidence / note |
|---|---|---|
| Target is supplied production host, not current Reytech server | `<PASS/FAIL/PENDING>` | |
| Separate disposable environment isolated | `<PASS/FAIL/PENDING>` | |
| Clean reviewed checkout and lock sha matches package evidence | `<PASS/FAIL/PENDING>` | |
| Component pins match reviewed baseline (helper/adapter/runtime/gateway/opencode/node) | `<PASS/FAIL/PENDING>` | |
| Services active; readiness metric `1`; loopback listeners | `<PASS/FAIL/PENDING>` | |
| Current gateway config has no `llm:` / provider env (feature-off baseline) | `<PASS/FAIL/PENDING>` | |
| Exact enrolled agent/client list captured; CTO identified | `<PASS/FAIL/PENDING>` | |
| Provider credential aliases present (names only) and readiness/quota confirmed | `<PASS/FAIL/PENDING>` | |
| Backups and rollback path verified | `<PASS/FAIL/PENDING>` | |
| No secret value recorded in capture | `<PASS/FAIL>` | |

**Stop** on any FAIL or missing readiness input; do not run P4 install until
all gates PASS and P2/P3 have PASS verdicts on the exact reviewed bytes.
