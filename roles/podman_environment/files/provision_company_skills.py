#!/usr/bin/env python3
"""Import the inventory-declared skill library and attach it to selected agents.

The company skill library is defined entirely by inventory configuration: a
source URL, a pinned full commit ref, the exact expected skill count and an
attachment selection (all declared agents or explicit inventory agent keys).
Import uses the Paperclip company skills import API with the pinned ref encoded
in the source URL, then verifies every imported skill's exact source, ref,
trust level and count before any agent assignment is changed. Existing desired
skills on each selected agent are preserved by using add mode.
"""
import argparse
import base64
import json
import re
import urllib.error
import urllib.parse
import urllib.request
from uuid import UUID

CONFIG_KEYS = {"source", "ref", "expectedCount", "attach"}
REF_RE = re.compile(r"^[0-9a-f]{40}$")
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
TRUST_LEVELS = ("markdown_only", "assets", "scripts_executables")
AGENT_MAP_SCHEMA = "paperclip-provisioning-agent-map/v1"


class SkillError(Exception):
    pass


def fail(message):
    raise SkillError(message)


def decode_config(raw_b64):
    try:
        decoded = base64.b64decode(raw_b64, validate=True).decode("utf-8")
    except Exception as exc:
        fail(f"skill configuration is not valid base64 JSON: {exc.__class__.__name__}")
    try:
        doc = json.loads(decoded)
    except ValueError as exc:
        fail(f"skill configuration is not valid JSON: {exc}")
    return doc


def validate_source(value):
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        fail("company_skills_source must be a non-empty HTTPS repository URL")
    parsed = urllib.parse.urlsplit(value)
    if parsed.scheme != "https" or not parsed.hostname:
        fail("company_skills_source must use https")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        fail("company_skills_source cannot include credentials, query parameters or fragments")
    segments = [segment for segment in parsed.path.split("/") if segment]
    if len(segments) != 2:
        fail("company_skills_source must be an HTTPS repository URL with exactly owner/repo path segments")
    if segments[1] == ".git" or segments[0] in (".", "..") or segments[1] in (".", ".."):
        fail("company_skills_source repository path is invalid")
    if segments[1].endswith(".git"):
        segments[1] = segments[1][:-4]
    if not segments[0] or not segments[1]:
        fail("company_skills_source repository path is invalid")
    hostname = parsed.hostname.lower()
    if hostname == "github.com":
        segments = [segment.lower() for segment in segments]
    return f"https://{hostname}/" + "/".join(segments)


def normalize_source(value):
    if not isinstance(value, str) or not value.strip():
        return None
    parsed = urllib.parse.urlsplit(value.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        return None
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        return None
    hostname = parsed.hostname.lower()
    path = parsed.path.rstrip("/")
    path = re.sub(r"/tree/[0-9a-fA-F]{40}$", "", path)
    if path.endswith(".git"):
        path = path[:-4]
    if hostname == "github.com":
        path = path.lower()
    return f"https://{hostname}{path}"


def validate_attach(value):
    if value == "all":
        return "all"
    if not isinstance(value, list) or not value:
        fail('company_skills_attach must be "all" or a non-empty list of inventory agent keys')
    keys = []
    for entry in value:
        if not isinstance(entry, str) or not SLUG_RE.fullmatch(entry):
            fail(f"company_skills_attach contains an invalid agent key: {entry!r}")
        keys.append(entry)
    if len(set(keys)) != len(keys):
        fail("company_skills_attach contains duplicate agent keys")
    return sorted(keys)


def validate_config(doc):
    if not isinstance(doc, dict):
        fail("skill configuration must be a JSON object")
    missing = sorted(CONFIG_KEYS - set(doc))
    if missing:
        fail("skill configuration is missing keys: " + ", ".join(missing))
    extra = sorted(set(doc) - CONFIG_KEYS)
    if extra:
        fail("skill configuration contains unknown keys: " + ", ".join(extra))
    source = validate_source(doc.get("source"))
    ref = doc.get("ref")
    if not isinstance(ref, str) or not REF_RE.fullmatch(ref):
        fail("company_skills_ref must be a pinned full 40-character lowercase commit SHA")
    expected_count = doc.get("expectedCount")
    if isinstance(expected_count, bool) or not isinstance(expected_count, int) or expected_count < 1:
        fail("company_skills_expected_count must be a positive integer")
    attach = validate_attach(doc.get("attach"))
    return {
        "source": source,
        "ref": ref,
        "expected_count": expected_count,
        "attach": attach,
        "pinned_source": f"{source}/tree/{ref}",
    }


def load_agent_map(path):
    if not path:
        fail("an agent map file is required to resolve skill attachment targets")
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except OSError as exc:
        fail(f"cannot read agent map: {exc.__class__.__name__}")
    except ValueError as exc:
        fail(f"agent map is not valid JSON: {exc}")
    if not isinstance(doc, dict) or doc.get("schema") != AGENT_MAP_SCHEMA:
        fail("agent map schema is missing or malformed")
    agents = doc.get("agents")
    if not isinstance(agents, dict):
        fail("agent map agents entry is malformed")
    resolved = {}
    seen_ids = set()
    for slug, entry in agents.items():
        if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
            fail(f"agent map contains an invalid inventory agent key: {slug!r}")
        if not isinstance(entry, dict):
            fail(f"agent map entry for {slug!r} is malformed")
        agent_id = entry.get("paperclip_agent_id")
        if not isinstance(agent_id, str):
            fail(f"agent map entry for {slug!r} has no saved Paperclip agent id")
        try:
            canonical = str(UUID(agent_id))
        except (ValueError, AttributeError, TypeError):
            fail(f"agent map entry for {slug!r} has an invalid saved Paperclip agent id")
        if canonical in seen_ids:
            fail(f"agent map contains duplicate saved Paperclip agent id for {slug!r}")
        seen_ids.add(canonical)
        resolved[slug] = canonical
    return resolved


def select_agents(attach, agent_map):
    if attach == "all":
        selected = sorted(agent_map)
    else:
        unknown = [key for key in attach if key not in agent_map]
        if unknown:
            fail("company_skills_attach references undeclared agent keys: " + ", ".join(unknown))
        selected = list(attach)
    if not selected:
        fail("company skill attachment selected no declared agents")
    return selected


def http(method, url, token=None, body=None, expect=(200, 201)):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode(errors="replace")
        if exc.code in expect:
            try:
                return exc.code, (json.loads(raw) if raw else None)
            except ValueError:
                return exc.code, raw
        fail(f"paperclip_api: HTTP {exc.code} {method} {url}: {raw[:500]}")


def ensure_company(api, token, company_name):
    _, payload = http("GET", api + "/api/companies", token)
    companies = payload.get("companies", payload) if isinstance(payload, dict) else payload
    if not isinstance(companies, list):
        fail("company listing response is malformed")
    if companies:
        company = companies[0]
        if not isinstance(company, dict) or not str(company.get("id", "")).strip():
            fail("company listing entry is malformed")
        return str(company["id"]), False
    _, created = http("POST", api + "/api/companies", token, {"name": company_name})
    company = created.get("company", created) if isinstance(created, dict) else None
    if not isinstance(company, dict) or not str(company.get("id", "")).strip():
        fail("company creation response is malformed")
    return str(company["id"]), True


def list_company_skills(api, token, company_id):
    company_path = urllib.parse.quote(company_id, safe="")
    _, payload = http("GET", api + f"/api/companies/{company_path}/skills", token)
    skills = payload.get("skills", payload) if isinstance(payload, dict) else payload
    if not isinstance(skills, list):
        fail("company skills listing response is malformed")
    if any(not isinstance(skill, dict) for skill in skills):
        fail("company skills listing contains a malformed entry")
    return skills


def derived_trust(skill, label):
    inventory = skill.get("fileInventory")
    if not isinstance(inventory, list) or not inventory:
        fail(f"{label} has no file inventory; refusing an unverified trust level")
    kinds = set()
    has_skill_file = False
    for entry in inventory:
        if not isinstance(entry, dict):
            fail(f"{label} file inventory contains a malformed entry")
        path = entry.get("path")
        kind = entry.get("kind")
        if not isinstance(path, str) or not path or not isinstance(kind, str) or not kind:
            fail(f"{label} file inventory contains a malformed entry")
        if path.lower() == "skill.md":
            has_skill_file = True
        kinds.add(kind)
    if not has_skill_file:
        fail(f"{label} file inventory has no SKILL.md")
    if "script" in kinds:
        return "scripts_executables"
    if kinds.intersection({"asset", "other"}):
        return "assets"
    return "markdown_only"


def verify_skill(skill, cfg, label):
    if not isinstance(skill, dict):
        fail(f"{label} is not a skill object")
    key = skill.get("key")
    if not isinstance(key, str) or not key.strip():
        fail(f"{label} has no canonical skill key")
    label = f"{label} ({key})"
    locator = skill.get("sourceLocator")
    if normalize_source(locator) != cfg["source"]:
        fail(f"{label} source mismatch: expected {cfg['source']} got {locator!r}")
    if skill.get("sourceRef") != cfg["ref"]:
        fail(f"{label} ref mismatch: expected {cfg['ref']} got {skill.get('sourceRef')!r}")
    if skill.get("sourceType") != "github":
        fail(f"{label} source type mismatch: expected github got {skill.get('sourceType')!r}")
    if skill.get("compatibility") != "compatible":
        fail(f"{label} compatibility mismatch: got {skill.get('compatibility')!r}")
    trust = skill.get("trustLevel")
    if trust not in TRUST_LEVELS:
        fail(f"{label} has an unknown trust level: {trust!r}")
    expected_trust = derived_trust(skill, label)
    if trust != expected_trust:
        fail(f"{label} trust mismatch: declared {trust} does not match inventory-derived {expected_trust}")
    return key


def verify_skill_set(skills, cfg, label):
    if len(skills) != cfg["expected_count"]:
        fail(f"{label} count mismatch: expected {cfg['expected_count']} got {len(skills)}")
    keys = [verify_skill(skill, cfg, f"{label} entry {index}") for index, skill in enumerate(skills)]
    if len(set(keys)) != len(keys):
        fail(f"{label} contains duplicate canonical skill keys")
    return sorted(keys)


def skills_for_source(skills, source):
    matched = []
    for skill in skills:
        if normalize_source(skill.get("sourceLocator")) == source:
            matched.append(skill)
    return matched


def get_agent_desired_skills(api, token, agent_id):
    path_id = urllib.parse.quote(agent_id, safe="")
    _, snapshot = http("GET", api + f"/api/agents/{path_id}/skills", token)
    if not isinstance(snapshot, dict):
        fail(f"agent {agent_id} skills snapshot is malformed")
    desired = snapshot.get("desiredSkills")
    if not isinstance(desired, list) or any(not isinstance(item, str) or not item for item in desired):
        fail(f"agent {agent_id} skills snapshot has no valid desiredSkills list")
    return list(desired)


def sync_agent_skills(api, token, agent_id, desired):
    path_id = urllib.parse.quote(agent_id, safe="")
    _, snapshot = http(
        "POST",
        api + f"/api/agents/{path_id}/skills/sync",
        token,
        {"mode": "add", "desiredSkills": desired},
    )
    if not isinstance(snapshot, dict):
        fail(f"agent {agent_id} skill sync response is malformed")
    result = snapshot.get("desiredSkills")
    if not isinstance(result, list) or any(not isinstance(item, str) or not item for item in result):
        fail(f"agent {agent_id} skill sync returned no valid desiredSkills list")
    return result


def run(args):
    cfg = validate_config(decode_config(args.config_b64))
    if args.validate_only:
        print("company_skills_config=ok")
        return
    if not args.base_url or not args.token_file:
        fail("--base-url and --token-file are required unless --validate-only is set")
    agent_map = load_agent_map(args.agent_map)
    selected_slugs = select_agents(cfg["attach"], agent_map)
    selected_ids = [agent_map[slug] for slug in selected_slugs]

    try:
        with open(args.token_file, encoding="utf-8") as fh:
            token = json.load(fh)["token"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        fail(f"cannot read Paperclip API token: {exc.__class__.__name__}")
    if not isinstance(token, str) or not token:
        fail("Paperclip API token is empty")

    api = args.base_url.rstrip("/")
    company_id, company_created = ensure_company(api, token, args.company_name)
    mutated = company_created

    company_path = urllib.parse.quote(company_id, safe="")
    existing = list_company_skills(api, token, company_id)
    source_skills = skills_for_source(existing, cfg["source"])
    existing_keys = None
    if len(source_skills) == cfg["expected_count"]:
        try:
            existing_keys = verify_skill_set(source_skills, cfg, "existing company skill library")
        except SkillError:
            existing_keys = None

    if existing_keys is not None:
        target_keys = existing_keys
    else:
        if source_skills:
            refs = sorted({str(skill.get("sourceRef")) for skill in source_skills})
            fail(
                "existing company skill library has skills for this repository that do not match "
                f"the configured pinned ref and inventory (refs: {', '.join(refs)}); "
                "remove or reconcile the existing source before provisioning"
            )
        _, response = http(
            "POST",
            api + f"/api/companies/{company_path}/skills/import",
            token,
            {"source": cfg["pinned_source"]},
        )
        mutated = True
        imported = response.get("imported") if isinstance(response, dict) else None
        if not isinstance(imported, list) or any(not isinstance(skill, dict) for skill in imported):
            fail("skill import response is missing an imported list")
        response_keys = verify_skill_set(imported, cfg, "import response")
        library = list_company_skills(api, token, company_id)
        library_keys = verify_skill_set(
            skills_for_source(library, cfg["source"]),
            cfg,
            "imported company skill library",
        )
        if library_keys != response_keys:
            fail("import response does not match the exact source/ref skills in the company library")
        target_keys = library_keys

    attached = []
    for slug, agent_id in zip(selected_slugs, selected_ids):
        current_desired = get_agent_desired_skills(api, token, agent_id)
        missing = [key for key in target_keys if key not in current_desired]
        if missing:
            synced = sync_agent_skills(api, token, agent_id, missing)
            for original in current_desired:
                if original not in synced:
                    fail(f"agent {slug} skill sync did not preserve existing desired skill {original!r}")
            for key in target_keys:
                if key not in synced:
                    fail(f"agent {slug} skill sync did not attach desired skill {key!r}")
            mutated = True
        attached.append(agent_id)

    print(
        f"company_skills=ok changed={1 if mutated else 0} "
        f"imported={len(target_keys)} attached={len(attached)}"
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="")
    parser.add_argument("--token-file", default="")
    parser.add_argument("--config-b64", required=True)
    parser.add_argument("--agent-map", default="")
    parser.add_argument("--company-name", default="Paperclip")
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    try:
        run(args)
    except SkillError as exc:
        raise SystemExit(f"paperclip_skills: {exc}")


if __name__ == "__main__":
    main()
