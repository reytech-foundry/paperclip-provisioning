#!/usr/bin/env python3
"""Export a structure-only company package for any company and agent allowlist.

Calls the native Paperclip export preview and export APIs with the include set
fixed to company/agents/skills and the project/task selectors empty. The
preview is validated against the structure-only contract before saving, and
the saved package is revalidated and written with an explicit selectedFiles
allowlist. No issues, tasks, projects, history, other content or secrets are
exported.
"""
import argparse
import json
import os
import re
import sys
import urllib.parse

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
ROLE_FILES = os.path.join(SCRIPT_DIR, "..", "roles", "company_export", "files")
sys.path.insert(0, os.path.abspath(ROLE_FILES))

import company_export_bootstrap as ce  # noqa: E402


def slugify(value):
    return re.sub(r"[^a-z0-9]+", "-", str(value or "").strip().lower()).strip("-")


def resolve_company(api, token, company_id):
    _, payload = ce.http("GET", api + "/api/companies", token)
    companies = [item for item in ce._as_list(payload, "companies") if isinstance(item, dict)]
    matches = [
        company for company in companies
        if str(company.get("id")) == str(company_id)
        or company.get("identifier") == company_id
        or company.get("name") == company_id
    ]
    if len(matches) != 1:
        raise ValueError(f"company selector {company_id!r} did not match exactly one company")
    return matches[0]


def resolve_agents(api, token, company_id, selectors):
    quoted = urllib.parse.quote(str(company_id), safe="")
    _, payload = ce.http("GET", api + f"/api/companies/{quoted}/agents", token)
    agents = [item for item in ce._as_list(payload, "agents") if isinstance(item, dict)]
    if not selectors:
        raise ValueError("an explicit --agents allowlist is required")
    resolved = []
    seen = set()
    for selector in selectors:
        matches = [
            agent for agent in agents
            if str(agent.get("id")) == selector
            or agent.get("name") == selector
            or slugify(agent.get("name")) == slugify(selector)
        ]
        if len(matches) != 1:
            raise ValueError(f"agent selector {selector!r} did not match exactly one agent")
        agent = matches[0]
        agent_id = str(agent.get("id"))
        if agent_id not in seen:
            seen.add(agent_id)
            resolved.append(agent_id)
    return resolved


def _text_files(files, label):
    if not isinstance(files, dict):
        raise ValueError(f"{label} did not return a file mapping")
    out = {}
    for path, entry in files.items():
        if isinstance(entry, str):
            out[path] = entry
        else:
            raise ValueError(f"{label} returned binary content for {path}; structure-only packages are text")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--base-url", required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--company-id", required=True)
    parser.add_argument("--agents", required=True, help="comma-separated explicit agent allowlist")
    parser.add_argument("--skills", default="", help="optional comma-separated explicit skill selectors")
    parser.add_argument("--out", required=True)
    parser.add_argument("--force", action="store_true", help="replace an existing non-empty output directory")
    args = parser.parse_args()

    try:
        with open(args.token_file, encoding="utf-8") as fh:
            token = json.load(fh)["token"]
        api = args.base_url.rstrip("/")
        selectors = [part.strip() for part in args.agents.split(",") if part.strip()]
        skill_selectors = [part.strip() for part in args.skills.split(",") if part.strip()]
        company = resolve_company(api, token, args.company_id)
        company_id = str(company["id"])
        agent_ids = resolve_agents(api, token, company_id, selectors)
        quoted = urllib.parse.quote(company_id, safe="")
        body = {
            "include": {
                "company": True,
                "agents": True,
                "skills": True,
                "projects": False,
                "issues": False,
            },
            "agents": agent_ids,
            "skills": skill_selectors,
            "projects": [],
            "issues": [],
            "projectIssues": [],
            "expandReferencedSkills": False,
        }
        _, preview = ce.http("POST", api + f"/api/companies/{quoted}/exports/preview", token, body)
        if not isinstance(preview, dict):
            raise ValueError("export preview returned an unexpected response")
        preview_files = _text_files(preview.get("files"), "export preview")
        validated_preview = ce.validate_package_files(preview_files)
        selected_files = sorted(validated_preview["files"])
        export_body = dict(body)
        export_body["selectedFiles"] = selected_files
        _, result = ce.http("POST", api + f"/api/companies/{quoted}/exports", token, export_body)
        if not isinstance(result, dict):
            raise ValueError("export returned an unexpected response")
        exported_files = _text_files(result.get("files"), "export")
        if sorted(exported_files) != selected_files:
            raise ValueError("export returned files outside the selected structure allowlist")
        package = ce.validate_package_files(exported_files)

        out_dir = os.path.abspath(args.out)
        if os.path.exists(out_dir):
            if not os.path.isdir(out_dir):
                raise ValueError("--out exists and is not a directory")
            if os.listdir(out_dir) and not args.force:
                raise ValueError("--out is not empty; pass --force to replace its contents")
        os.makedirs(out_dir, exist_ok=True)
        for rel in sorted(package["files"]):
            target = os.path.join(out_dir, rel)
            parent = os.path.dirname(target)
            os.makedirs(parent, exist_ok=True)
            with open(target, "w", encoding="utf-8") as fh:
                fh.write(package["files"][rel])
            os.chmod(target, 0o644)
        print(
            f"company_export_package=ok files={len(package['files'])} agents={len(package['agents'])} "
            f"skills={len(package['skills'])} package_digest={package['package_digest']}"
        )
    except ValueError as exc:
        print("company_export_export: " + str(exc), file=sys.stderr)
        raise SystemExit(2)
    except SystemExit:
        raise


if __name__ == "__main__":
    main()
