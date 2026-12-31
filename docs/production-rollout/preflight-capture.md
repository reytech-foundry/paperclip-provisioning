# Example pre-flight capture template (read-only)

Status: **generic template using invented placeholders only.** No command here
may change the host. Record only sanitized facts: never paste tokens, vault
values, private keys, bearer assertions, provider keys or sensitive prompts
into the capture, comments, repo or documents.

## Capture metadata

- Captured at (UTC): `<PENDING>`
- Operator / run: `<PENDING>`
- Target production host alias: `paperclip_host` (disposable supplied host)
- Target host address: `198.51.100.10` (invented example placeholder)
- Separate disposable environment / Keycloak realm: `example-realm`
- Reviewed checkout ref: record exact HEAD and tree during pre-flight
- Expected component pins: read from `components.lock.yml`; record helper,
  adapter, runtime image digest, Agentgateway, OpenCode, Node and Keycloak image
  versions.

## Guardrails before capturing

- [ ] Confirm the target is the operator-supplied disposable host, not any
      existing production server. Record hostname/IP and compare; if they match
      an existing server, stop.
- [ ] Confirm the separate disposable Keycloak/environment is reachable and
      isolated (no existing realm, issuer, JWKS, agent, credential, provider
      setting or data reachable).
- [ ] Confirm commands are read-only (`systemctl show/status`, `podman inspect`,
      API `GET`, `sha256sum`, file/ls, Keycloak read-only queries). Do not run
      `install.yml`, `rollback.yml`, migration apply, provider calls or any
      write/restart.
- [ ] Store capture output outside the repo; keep secrets out of every field.

## 1. Host baseline (read-only)

```sh
hostnamectl
cat /etc/os-release
uname -m
date -u
timedatectl
getent hosts paperclip.example.com keycloak.example.com gateway.example.com
podman --version && crun --version
cat /proc/self/cgroup
grep -E '^(paperclip|agentgateway):' /etc/subuid /etc/subgid || true
```

Record OS, kernel/arch, UTC clock sync state, DNS answers, rootless Podman/crun
versions, cgroup v2 and subuid/subgid blocks.

## 2. Reviewed components and lock state (read-only)

```sh
git rev-parse HEAD && git rev-parse 'HEAD^{tree}' && git status --porcelain
sha256sum components.lock.yml
ls -la /opt/paperclip-provisioning/
find /opt/paperclip-provisioning -maxdepth 3 -type f \( -name environment-config.json -o -name installed-state.json -o -name initial-agents.json -o -name agent-map.json \) -print -exec sha256sum {} \;
/usr/local/bin/agentgateway --version 2>/dev/null || true
sha256sum /usr/local/bin/agentgateway 2>/dev/null || true
node --version 2>/dev/null || true
```

Record: clean checkout, lock sha256 match, component versions/digests, existing
versioned directories and file hashes. Never print private keys or secret
values.

## 3. Service, gateway and runtime state (read-only)

```sh
systemctl is-active paperclip agentgateway nginx docker
systemctl show paperclip agentgateway -p MainPID -p ActiveState -p SubState -p ExecMainStartTimestamp
ss -ltnp | grep -E ':(3100|8081|3000|15000|15020|15021)\b' || true
curl -fsS http://127.0.0.1:15020/metrics | grep -E '^agentgateway_config_synchronized\b'
sudo sha256sum /etc/agentgateway/config.yaml 2>/dev/null || true
sudo grep -nE '^llm:|API_KEY' /etc/agentgateway/config.yaml 2>/dev/null || true
sudo stat -c '%a %U:%G %n' /etc/agentgateway/agentgateway.env 2>/dev/null || true
sudo awk -F= 'NF && $1 !~ /^#/ {print $1}' /etc/agentgateway/agentgateway.env 2>/dev/null | sort || true
```

Record: active states; readiness metric `agentgateway_config_synchronized 1`;
current gateway config hash and whether an `llm:` section exists; provider env
variable names only (values never printed or hashed); file mode `0640` and
ownership; loopback-only listeners.

## 4. Keycloak / separate environment state (read-only, sanitized)

Use the admin credential without printing it. Record only counts, names, IDs,
role names, client IDs, optional client scope names and profile names.

- Realm list: record names (must contain the disposable realm `example-realm`;
  no existing production realm).
- Declared realm issuer/JWKS URL uses the supplied disposable domain; no
  cross-realm issuer.
- Per enrolled client: exact client ID (`pc-agent-<agent_id>`), roles
  (`executor`/specialized/tool roles), optional client scopes (whether
  `llm.infer` is absent today), token lifetime (`120s` expected), no client
  secret fallback.
- MCP targets: confirm the declared target matches inventory and no unintended
  backend exists.

## 5. Agents and saved model selections (read-only, sanitized)

Use the Paperclip API with the admin token file
(`/etc/paperclip-provisioning/board-token.json`) without printing or passing
the token in shell arguments/logs. Capture only agent UUID, slug/name, company ID,
non-secret `adapterConfig` fields, current `adapterConfig.model` and
environment bindings. Record company ID, every agent UUID/name, current model,
environment bindings and which agent is intended for each alias. This list is
the sole source for exact inventory client IDs and the reviewed migration map;
copy the capture to the operator evidence store, not the repo.

## 6. Provider access, backups and confirmations

- Credential aliases available on host (names only, never values): check the
  convention-derived names from inventory (`example_api_key`,
  `example_default_api_key` in the example) and record present/absent.
- Vault file path/permissions: `<PENDING>`; never print contents/values.
- Provider quota/budget and approved canary cap: record the reviewed hard cap.
- Maintenance window, data handling and rollback rehearsal choice: record the
  operator's confirmed values.
- Backups: record paths/modes/hashes (never secret contents) for prior
  `/opt/paperclip-provisioning/<prior-version>/{environment-config.json,installed-state.json,initial-agents.json}`, the extracted environment plugin tree,
  Paperclip database/config backup, and prior per-agent model selections.

## 7. Pre-flight gate result

| Check | Result | Evidence / note |
|---|---|---|
| Target is supplied disposable host, not an existing server | `<PASS/FAIL/PENDING>` | |
| Separate disposable environment isolated | `<PASS/FAIL/PENDING>` | |
| Clean reviewed checkout and lock sha matches package evidence | `<PASS/FAIL/PENDING>` | |
| Component pins match reviewed baseline | `<PASS/FAIL/PENDING>` | |
| Services active; readiness metric `1`; loopback listeners | `<PASS/FAIL/PENDING>` | |
| Current gateway config has no `llm:` / provider env (feature-off baseline) | `<PASS/FAIL/PENDING>` | |
| Exact enrolled agent/client list captured | `<PASS/FAIL/PENDING>` | |
| Provider credential aliases present (names only) and readiness/quota confirmed | `<PASS/FAIL/PENDING>` | |
| Backups and rollback path verified | `<PASS/FAIL/PENDING>` | |
| No secret value recorded in capture | `<PASS/FAIL>` | |

**Stop** on any FAIL or missing readiness input; do not run rollout install until
all gates PASS on the exact reviewed bytes.
