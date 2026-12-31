# Production pre-flight capture template (read-only)

Complete this template **read-only** on the supplied production host before the
feature-on install in P4. Never print or paste credential values, vault
contents, bearer tokens, private keys, or provider keys. Record only sanitized
facts, file modes, counts, hashes, and non-secret identifiers.

## 0. Run metadata

- [ ] Date/time (UTC): `<YYYY-MM-DDTHH:MM:SSZ>`
- [ ] Operator / issue refs: `<operator>` / REYA-552, REYA-555, REYA-556
- [ ] Reviewed checkout commit/tree: `<commit>` / `<tree>`
- [ ] Reviewed `components.lock.yml` sha256: `a6729add53984d59e9503da8445df32a18648adce14cd3875b852ab1a7ef83a6`
- [ ] Pinned components: helper `v1.1.2`; adapter `v1.1.4`; runtime image
      `ghcr.io/reytech-foundry/paperclip-podman-runtime@sha256:0f6d981a3419c29c7a8e0fe3fc66e742d1eb53088e54314be01bd5dad9395b31`
- [ ] Bound production package binding/map/fragment/render hashes: `<from render-evidence.json>`
- [ ] Supplied host address (non-secret inventory address): `<address>`
- [ ] Separate production realm: `<realm>`; maintenance window: `<window>`
- [ ] Approved readiness record reference: `REYA-442` `production-readiness` revision `<rev>`
- [ ] All P2/P3 verdicts PASS on these exact refs: `<links>`

## 1. Controller pre-flight (read-only)

Run from the reviewed checkout. Expected: clean commit/tree above and matching
lock hash; no local edits to production bytes.

```sh
git rev-parse HEAD
git rev-parse 'HEAD^{tree}'
git status --porcelain
sha256sum components.lock.yml
python3 scripts/render_production_package.py --binding /path/to/production-binding.json --out /tmp/reya552-bound --label "production binding check"
python3 - <<'PY'
import json
d = json.load(open('/tmp/reya552-bound/render-evidence.json'))
print("real_pyyaml_sha256=" + d["renders"]["real"]["pyyaml_sha256"])
print("binding_sha256=" + d["binding"]["sha256"])
print("migration_map_sha256=" + d["migration_map"]["sha256"])
PY
```

Record: commit `<...>`, tree `<...>`, dirty status `<none>`, lock sha256
`<...>`, binding/map/render hashes `<...>`, ansible version `<...>`.

## 2. Host baseline and component state (read-only)

Run on the supplied host (for example via `ansible -i inventory.yml <host> -b -m shell -a '...'`).
Do not read `/etc/agentgateway/agentgateway.env` or `/opt/paperclip-provisioning/board-token.json`
contents; inspect names/modes/counts only.

- [ ] OS/kernel: `uname -srm` -> `<...>`; host clock UTC `<...>`
- [ ] Service state: `systemctl is-active paperclip agentgateway nginx docker` -> `<...>`
- [ ] Keycloak container state (names/status only): `docker ps --format '{{.Names}} {{.Status}}'` -> `<...>`
- [ ] Existing component directories: `ls -1 /opt/paperclip-provisioning/` -> `<...>`
- [ ] Installed state/version evidence (metadata only):
      `stat -c '%a %U:%G %n' /opt/paperclip-provisioning/*/installed-state.json /opt/paperclip-provisioning/*/environment-config.json 2>/dev/null` -> `<...>`
- [ ] Existing gateway config hash/metadata:
      `sudo stat -c '%a %U:%G %n' /etc/agentgateway/config.yaml /etc/agentgateway/agentgateway.env; sudo sha256sum /etc/agentgateway/config.yaml` -> `<...>`
- [ ] Gateway env variable names only (never values):
      `sudo cut -d= -f1 /etc/agentgateway/agentgateway.env | sort` -> `<...>` (expect MCP/other names currently; no `MOONSHOT_API_KEY`/`DEEPSEEK_API_KEY` before bundle unless pre-existing unrelated state)
- [ ] Existing `llm:` section count in gateway config: `sudo grep -c '^llm:' /etc/agentgateway/config.yaml || true` -> `<expected 0 on clean baseline>`
- [ ] Gateway readiness metric: `curl -fsS http://127.0.0.1:15020/metrics | grep '^agentgateway_config_synchronized '` -> `<...>`
- [ ] Keycloak admin/signing state (sanitized): record realm name(s) and existing client count/role names only via read-only admin request; never print admin password/tokens -> `<...>`
- [ ] Existing backups and retention: `ls -l /opt/paperclip-provisioning/*/model-migration/ 2>/dev/null` -> `<none before migration>`; record backup storage path/space and any pre-rollout host/snapshot backup reference `<...>`

## 3. Current per-agent model selections (read-only, sanitized)

Run on the supplied host (or from the controller over the host API tunnel) using
the board API token from `/etc/paperclip-provisioning/board-token.json` without
printing it. Emit only agent id, name, slug, and saved `adapterConfig.model`:

```sh
python3 - /etc/paperclip-provisioning/board-token.json <<'PY'
import json, sys, urllib.request
token = json.load(open(sys.argv[1]))["token"]
base = "http://127.0.0.1:3100"
def get(path):
    req = urllib.request.Request(base + path, headers={"Authorization": "Bearer " + token})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)
companies = get("/api/companies")
items = companies.get("companies", companies) if isinstance(companies, dict) else companies
company = items[0]["id"]
agents = get(f"/api/companies/{company}/agents")
agents = agents.get("agents", agents) if isinstance(agents, dict) else agents
rows = [{"id": a.get("id"), "name": a.get("name"), "slug": a.get("slug"),
         "saved_model": (a.get("adapterConfig") or {}).get("model")} for a in agents]
print(json.dumps({"company_id": company, "agents": sorted(rows, key=lambda x: str(x["id"]))}, indent=2, sort_keys=True))
PY
```

Record every row in the bound migration map's expected `from` prior model.
Every mapped agent must match the map's `from`; any mismatch stops P4/P5 and
returns to P1. Attach this sanitized JSON to the pre-flight record (no tokens).

## 4. Pre-flight gate checklist

- [ ] Host is the newly supplied disposable production host; current Reytech
      Paperclip server was never contacted.
- [ ] Separate production realm and exact enrolled agent list match the bound
      package (`client_ids`, Paperclip UUIDs, slugs, prior models).
- [ ] Provider credential aliases `opencode_moonshot_token` and
      `opencode_deepseek_token` are present in the supplied vault (aliases only;
      do not read/print values); quota/cap and data-handling confirmation are
      recorded on REYA-442.
- [ ] Clean baseline or documented prior state; backups referenced above.
- [ ] Feature-off/on renders and semantic diff match `render-evidence.json`
      (or bound production evidence) and both reviews PASS.
- [ ] Maintenance window confirmed; rollback rehearsal choice recorded.
- [ ] No secret value appears in this record.

Stop and notify the owner if any gate fails. Do not run the feature-on install
until P1/P2/P3 and readiness are all complete.
