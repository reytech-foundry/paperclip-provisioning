#!/usr/bin/env python3
"""Verify imported agent instruction bundles against inventory assertions.

Assertions are declared entirely in inventory; this module contains no rule
text and no agent names. Markers are literal strings checked against each
selected agent's managed instruction bundle read through the Paperclip API.
"""
import argparse
import base64
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

ALLOWED_ASSERTION_KEYS = {"name", "scope", "required_markers", "forbidden_markers"}
ALLOWED_SCOPE_KEYS = {"all_agents", "roles", "agent_keys"}
RECEIPT_SCHEMA = "paperclip-provisioning-company-export-receipt/v1"


def fail(message):
    raise ValueError(message)


def _non_empty_text(value, label):
    if not isinstance(value, str) or not value.strip():
        fail(f"{label} must be a non-empty string")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        fail(f"{label} must not contain control characters")
    return value


def _string_list(value, label, *, allow_omitted=True):
    if value is None and allow_omitted:
        return []
    if not isinstance(value, list):
        fail(f"{label} must be a list of non-empty strings")
    result = []
    seen = set()
    for index, item in enumerate(value):
        text = _non_empty_text(item, f"{label}[{index}]")
        if text in seen:
            fail(f"{label} contains duplicate entry {text!r}")
        seen.add(text)
        result.append(text)
    return result


def normalize_assertions(raw):
    if raw is None:
        return []
    if not isinstance(raw, list):
        fail("agent_instruction_assertions must be a list")
    normalized = []
    names = set()
    for index, entry in enumerate(raw):
        path = f"agent_instruction_assertions[{index}]"
        if not isinstance(entry, dict):
            fail(f"{path} must be a mapping")
        unknown = sorted(set(entry) - ALLOWED_ASSERTION_KEYS)
        if unknown:
            fail(f"{path} has unsupported field(s): " + ", ".join(unknown))
        name = _non_empty_text(entry.get("name"), f"{path}.name")
        if name in names:
            fail(f"{path}.name duplicates assertion name {name!r}")
        names.add(name)

        raw_scope = entry.get("scope")
        if raw_scope is None:
            scope = {"all_agents": True}
        else:
            if not isinstance(raw_scope, dict):
                fail(f"{path}.scope must be a mapping")
            unknown = sorted(set(raw_scope) - ALLOWED_SCOPE_KEYS)
            if unknown:
                fail(f"{path}.scope has unsupported field(s): " + ", ".join(unknown))
            selectors = [key for key in ALLOWED_SCOPE_KEYS if key in raw_scope]
            if len(selectors) != 1:
                fail(f"{path}.scope must select exactly one of all_agents, roles or agent_keys")
            selector = selectors[0]
            if selector == "all_agents":
                if raw_scope["all_agents"] is not True:
                    fail(f"{path}.scope.all_agents must be true")
                scope = {"all_agents": True}
            elif selector == "roles":
                roles = _string_list(raw_scope["roles"], f"{path}.scope.roles", allow_omitted=False)
                if not roles:
                    fail(f"{path}.scope.roles must not be empty")
                scope = {"roles": roles}
            else:
                keys = _string_list(raw_scope["agent_keys"], f"{path}.scope.agent_keys", allow_omitted=False)
                if not keys:
                    fail(f"{path}.scope.agent_keys must not be empty")
                scope = {"agent_keys": keys}

        required = _string_list(entry.get("required_markers"), f"{path}.required_markers")
        forbidden = _string_list(entry.get("forbidden_markers"), f"{path}.forbidden_markers")
        if not required and not forbidden:
            fail(f"{path} must declare at least one required or forbidden marker")
        normalized.append({
            "name": name,
            "scope": scope,
            "required_markers": required,
            "forbidden_markers": forbidden,
        })
    return normalized


def decode_b64_json(value, label, default):
    if value in (None, ""):
        return default
    try:
        decoded = base64.b64decode(value).decode("utf-8")
        return json.loads(decoded)
    except Exception as exc:
        fail(f"{label} must be base64-encoded JSON: {exc}")


def load_token(path):
    if not path:
        fail("an API token or token file is required for instruction verification")
    try:
        with open(path, encoding="utf-8") as fh:
            payload = json.load(fh)
    except OSError as exc:
        fail(f"cannot read API token file: {exc}")
    except ValueError as exc:
        fail(f"API token file is not valid JSON: {exc}")
    token = payload.get("token") if isinstance(payload, dict) else None
    if not isinstance(token, str) or not token:
        fail("API token file does not contain a token")
    return token


def load_receipt(path):
    if not path or not os.path.isfile(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            receipt = json.load(fh)
    except (OSError, ValueError) as exc:
        fail(f"company export receipt is unreadable: {exc}")
    if not isinstance(receipt, dict) or receipt.get("schema") != RECEIPT_SCHEMA:
        fail("company export receipt has an unsupported schema")
    if not isinstance(receipt.get("company_id"), str) or not receipt["company_id"]:
        fail("company export receipt is missing company_id")
    agent_map = receipt.get("agent_map")
    if agent_map is not None and not isinstance(agent_map, dict):
        fail("company export receipt agent_map must be a mapping")
    return receipt


def http(method, url, token=None):
    request = urllib.request.Request(url, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(request, timeout=60) as response:
            raw = response.read().decode("utf-8")
            return response.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        raise ValueError(f"instruction_verification: HTTP {exc.code} {method} {url}: {raw[:300]}")
    except urllib.error.URLError as exc:
        raise ValueError(f"instruction_verification: request failed for {method} {url}: {exc.reason}")


def _get_json(api, token, path):
    _, payload = http("GET", api.rstrip("/") + path, token)
    return payload


def _as_list(payload, key):
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        items = payload.get(key, payload.get("data", []))
        if isinstance(items, list):
            return items
    return None


def resolve_company(api, token, company_name, receipt):
    companies = _as_list(_get_json(api, token, "/api/companies"), "companies")
    if companies is None:
        fail("Paperclip companies response is malformed")
    if receipt and receipt.get("company_id"):
        company_id = str(receipt["company_id"])
        matches = [item for item in companies if isinstance(item, dict) and str(item.get("id")) == company_id]
        if len(matches) != 1:
            fail(f"company export receipt company_id {company_id!r} was not found in Paperclip")
        company = matches[0]
        if company_name and company.get("name") != company_name:
            fail(
                f"company export receipt company name {company.get('name')!r} "
                f"does not match inventory company_export_company_name {company_name!r}"
            )
        return company
    if not company_name:
        fail("instruction verification requires company_export_company_name or a company export receipt")
    matches = [item for item in companies if isinstance(item, dict) and item.get("name") == company_name]
    if not matches:
        fail(f"company {company_name!r} was not found in Paperclip")
    if len(matches) > 1:
        fail(f"multiple companies are named {company_name!r}; refusing ambiguous instruction verification")
    return matches[0]


def _inventory_agents(realm_model):
    if not isinstance(realm_model, dict):
        return []
    agents = realm_model.get("agents")
    if isinstance(agents, list):
        return [item for item in agents if isinstance(item, dict)]
    result = []
    for realm in realm_model.get("realms", []) or []:
        if isinstance(realm, dict) and isinstance(realm.get("agents"), list):
            result.extend(item for item in realm["agents"] if isinstance(item, dict))
    return result


def build_agent_records(company_agents, receipt, realm_model):
    receipt_map = receipt.get("agent_map") if receipt and isinstance(receipt.get("agent_map"), dict) else {}
    keys_by_id = {}
    for slug, entry in receipt_map.items():
        if isinstance(entry, dict) and entry.get("agent_id"):
            keys_by_id[str(entry["agent_id"])] = str(slug)

    inventory = _inventory_agents(realm_model)
    inventory_by_id = {
        str(item["agent_id"]): item for item in inventory if item.get("agent_id")
    }
    inventory_by_name = {
        str(item["agent_name"]): item for item in inventory if item.get("agent_name")
    }

    records = []
    for raw in company_agents:
        if not isinstance(raw, dict) or not raw.get("id"):
            fail("Paperclip agent entry is malformed")
        agent_id = str(raw["id"])
        key = keys_by_id.get(agent_id) or raw.get("urlKey") or agent_id
        name = raw.get("name") or key
        roles = set()
        if isinstance(raw.get("role"), str) and raw["role"]:
            roles.add(raw["role"])
        declared = inventory_by_id.get(str(key)) or inventory_by_name.get(str(name))
        if isinstance(declared, dict):
            for role in declared.get("roles", []) or []:
                if isinstance(role, str) and role:
                    roles.add(role)
        records.append({"id": agent_id, "key": str(key), "name": str(name), "roles": roles})

    known_ids = {record["id"] for record in records}
    for slug, entry in receipt_map.items():
        if isinstance(entry, dict) and entry.get("agent_id") and str(entry["agent_id"]) not in known_ids:
            fail(f"company export receipt agent key {slug!r} maps to missing agent {entry['agent_id']!r}")
    if not records:
        fail("company has no agents to verify")
    return records


def select_agents(assertion, agents):
    scope = assertion["scope"]
    name = assertion["name"]
    if scope.get("all_agents"):
        return agents
    if "roles" in scope:
        matched = []
        unknown = []
        for role in scope["roles"]:
            hits = [agent for agent in agents if role in agent["roles"]]
            if not hits:
                unknown.append(role)
            else:
                matched.extend(hits)
        if unknown:
            fail(f"assertion {name!r} scope references unknown role(s): " + ", ".join(unknown))
        seen = set()
        unique = []
        for agent in matched:
            if agent["id"] not in seen:
                seen.add(agent["id"])
                unique.append(agent)
        return unique
    by_key = {agent["key"]: agent for agent in agents}
    missing = [key for key in scope["agent_keys"] if key not in by_key]
    if missing:
        fail(f"assertion {name!r} scope references unknown agent key(s): " + ", ".join(missing))
    return [by_key[key] for key in scope["agent_keys"]]


def fetch_bundle_text(api, token, agent):
    agent_id = urllib.parse.quote(agent["id"], safe="")
    bundle = _get_json(api, token, f"/api/agents/{agent_id}/instructions-bundle")
    if not isinstance(bundle, dict):
        fail(f"agent {agent['key']!r} has a malformed instruction bundle")
    files = bundle.get("files")
    if not isinstance(files, list) or not files:
        fail(f"agent {agent['key']!r} has no managed instruction bundle files")
    entry_file = bundle.get("entryFile") or "AGENTS.md"
    summary_paths = [item.get("path") for item in files if isinstance(item, dict)]
    if entry_file not in summary_paths:
        fail(f"agent {agent['key']!r} instruction bundle is missing entry file {entry_file!r}")
    texts = []
    ordered = sorted(files, key=lambda item: (item.get("path") != entry_file, str(item.get("path"))))
    for summary in ordered:
        if not isinstance(summary, dict) or not isinstance(summary.get("path"), str):
            fail(f"agent {agent['key']!r} has a malformed instruction file entry")
        if summary.get("binary"):
            continue
        quoted_path = urllib.parse.quote(summary["path"], safe="")
        detail = _get_json(
            api,
            token,
            f"/api/agents/{agent_id}/instructions-bundle/file?path={quoted_path}",
        )
        if not isinstance(detail, dict) or not isinstance(detail.get("content"), str):
            fail(f"agent {agent['key']!r} instruction file {summary['path']!r} has no readable content")
        texts.append(detail["content"])
    return "\n".join(texts)


def run_verification(
    *,
    base_url,
    token,
    assertions,
    receipt_path="",
    company_name="",
    realm_model=None,
):
    normalized = normalize_assertions(assertions)
    if not normalized:
        return {"status": "skip", "assertions": 0, "agents": 0, "checks": 0, "failures": []}
    if not base_url:
        fail("Paperclip base URL is required for instruction verification")
    if not token:
        fail("an API token is required for instruction verification")

    receipt = load_receipt(receipt_path)
    company = resolve_company(base_url, token, company_name, receipt)
    company_id = urllib.parse.quote(str(company["id"]), safe="")
    raw_agents = _as_list(_get_json(base_url, token, f"/api/companies/{company_id}/agents"), "agents")
    if raw_agents is None:
        fail("Paperclip company agents response is malformed")
    agents = build_agent_records(raw_agents, receipt, realm_model)

    failures = []
    checks = 0
    bundle_cache = {}
    for assertion in normalized:
        try:
            selected = select_agents(assertion, agents)
        except ValueError as exc:
            failures.append(str(exc))
            continue
        for agent in selected:
            if agent["id"] not in bundle_cache:
                try:
                    bundle_cache[agent["id"]] = fetch_bundle_text(base_url, token, agent)
                except ValueError as exc:
                    failures.append(str(exc))
                    bundle_cache[agent["id"]] = None
            content = bundle_cache[agent["id"]]
            if content is None:
                continue
            for marker in assertion["required_markers"]:
                checks += 1
                if marker not in content:
                    failures.append(
                        f"assertion {assertion['name']!r}: agent {agent['key']!r} ({agent['name']}) "
                        f"is missing required marker {marker!r}"
                    )
            for marker in assertion["forbidden_markers"]:
                checks += 1
                if marker in content:
                    failures.append(
                        f"assertion {assertion['name']!r}: agent {agent['key']!r} ({agent['name']}) "
                        f"contains forbidden marker {marker!r}"
                    )

    status = "fail" if failures else "pass"
    return {
        "status": status,
        "assertions": len(normalized),
        "agents": len(agents),
        "checks": checks,
        "failures": failures,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", default="http://127.0.0.1:3100")
    parser.add_argument("--token-file", default="")
    parser.add_argument("--token", default="")
    parser.add_argument("--company-name", default="")
    parser.add_argument("--receipt-file", default="")
    parser.add_argument("--assertions-b64", default="")
    parser.add_argument("--realm-model-b64", default="")
    args = parser.parse_args()

    try:
        assertions = decode_b64_json(args.assertions_b64, "--assertions-b64", [])
        realm_model = decode_b64_json(args.realm_model_b64, "--realm-model-b64", {})
        token = args.token or (load_token(args.token_file) if args.token_file else "")
        result = run_verification(
            base_url=args.base_url,
            token=token,
            assertions=assertions,
            receipt_path=args.receipt_file,
            company_name=args.company_name,
            realm_model=realm_model,
        )
    except ValueError as exc:
        print("instruction_verification: " + str(exc), file=sys.stderr)
        print("instruction_verification=fail", file=sys.stderr)
        raise SystemExit(2)

    if result["status"] == "skip":
        print("instruction_verification=skip assertions=0")
        return
    if result["status"] == "fail":
        for failure in result["failures"]:
            print("instruction_verification: " + failure, file=sys.stderr)
        print(
            f"instruction_verification=fail assertions={result['assertions']} "
            f"agents={result['agents']} checks={result['checks']} failures={len(result['failures'])}",
            file=sys.stderr,
        )
        raise SystemExit(2)
    print(
        f"instruction_verification=pass assertions={result['assertions']} "
        f"agents={result['agents']} checks={result['checks']}"
    )


if __name__ == "__main__":
    main()
