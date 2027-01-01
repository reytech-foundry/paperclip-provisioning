#!/usr/bin/env python3
"""Validate and apply a pinned structure-only Paperclip company export.

The package is a structure template, never a company backup: only a minimal
company skeleton, agent definitions/instruction bundles and skill definitions
are accepted. Projects, goals, issues, tasks, comments, runs, activity,
budgets, memory, history, other content and secret values fail closed before
any preview or apply call. The imported company name is chosen by the operator
and passed to the native safe import API as ``new_company`` +
``newCompanyName``. Collision policy is ``skip`` or ``rename`` only.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request

import yaml

SCHEMA = "paperclip-provisioning-company-export-receipt/v1"
PLAN_SCHEMA = "paperclip-provisioning-company-export-plan/v1"
ALLOWED_INCLUDES = ("company", "agents", "skills")
ALLOWED_COLLISION = ("skip", "rename")
SAFE_SEGMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
VAULT_KEY_RE = re.compile(r"^[a-z0-9_][a-z0-9_]*$")
COMMIT_RE = re.compile(r"^[0-9a-fA-F]{40}$")
TAG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/+~-]{0,199}$")
DISALLOWED_SEGMENTS = {
    "projects", "goals", "issues", "tasks", "comments", "runs", "activity",
    "budgets", "memory", "history", "blobs", "images", "logs", "attachments",
    "work-products", "routines",
}
DISALLOWED_FILENAMES = {
    "PROJECT.md", "GOAL.md", "ISSUE.md", "TASK.md", "COMMENT.md", "RUN.md",
    "ACTIVITY.md", "BUDGET.md", "HISTORY.md", "MEMORY.md",
}
SECRET_PATTERNS = [
    re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
]
SENSITIVE_ENV_RE = re.compile(
    r"(^key$|_key$|-key$|^token$|_token$|-token$|apikey|api_key|api-key|"
    r"access_token|access-token|secret|passwd|password|credential|jwt|"
    r"privatekey|private_key|private-key|cookie|connectionstring|auth)",
    re.IGNORECASE,
)
SECRET_REF_RE = re.compile(r"secret[_-]?ref|secretId", re.IGNORECASE)


def fail(message):
    raise ValueError(message)


def redact(text, values):
    out = str(text)
    for value in values or []:
        if isinstance(value, str) and value:
            out = out.replace(value, "[redacted]")
    return out


def normalize_rel_path(value):
    if not isinstance(value, str) or not value or "\\" in value:
        fail("unsafe package path")
    if value.startswith("/") or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
        fail("unsafe package path")
    parts = value.split("/")
    if any(part in ("", ".", "..") for part in parts):
        fail("unsafe package path")
    return value


def parse_frontmatter(text):
    if not isinstance(text, str):
        fail("package markdown must be text")
    if text.startswith("---\n") or text.startswith("---\r\n"):
        normalized = text.replace("\r\n", "\n")
        end = normalized.find("\n---", 4)
        if end == -1:
            fail("unterminated frontmatter")
        raw = normalized[4:end]
        body = normalized[end + 4:]
        if body.startswith("\n"):
            body = body[1:]
        try:
            data = yaml.safe_load(raw) or {}
        except Exception as exc:
            fail("invalid frontmatter: " + str(exc).splitlines()[0])
        if not isinstance(data, dict):
            fail("frontmatter must be a mapping")
        return data, body
    return {}, text


def parse_yaml(text, label):
    try:
        data = yaml.safe_load(text)
    except Exception as exc:
        fail(f"{label}: invalid YAML: {str(exc).splitlines()[0]}")
    if not isinstance(data, dict):
        fail(f"{label}: must be a mapping")
    return data


def _is_sensitive_env_key(key):
    normalized = key.strip()
    if SENSITIVE_ENV_RE.search(normalized):
        return True
    return False


def _reject_secret_references(value, path):
    if isinstance(value, dict):
        if str(value.get("type", "")).lower() == "secret_ref":
            fail(f"{path}: unrebindable secret_ref binding in package")
        for key, item in value.items():
            key_text = str(key)
            if SECRET_REF_RE.search(key_text) and item not in (None, "", [], {}):
                fail(f"{path}.{key_text}: unrebindable secret reference in package")
            if SENSITIVE_ENV_RE.search(key_text) and isinstance(item, str) and item.strip():
                if not (item.startswith("${") and item.endswith("}")) and not (item.startswith("{{") and item.endswith("}}")):
                    fail(f"{path}.{key_text}: secret-like value in package")
            _reject_secret_references(item, f"{path}.{key_text}")
    elif isinstance(value, list):
        for index, item in enumerate(value):
            _reject_secret_references(item, f"{path}[{index}]")


def _check_secret_text(path, text):
    for pattern in SECRET_PATTERNS:
        if pattern.search(text):
            fail(f"{path}: secret value detected in package")


def normalize_include(value):
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, (list, tuple)):
        items = list(value)
    else:
        fail("company_export_include must be a list or comma-separated string")
    if not items:
        fail("company_export_include must not be empty")
    normalized = []
    for item in items:
        if not isinstance(item, str) or not item.strip():
            fail("company_export_include entries must be non-empty strings")
        name = item.strip()
        if name not in ALLOWED_INCLUDES:
            fail(f"company_export_include entry {name!r} is not allowed (allowed: company, agents, skills)")
        if name in normalized:
            fail(f"company_export_include has duplicate entry {name!r}")
        normalized.append(name)
    return normalized


def validate_collision_policy(value):
    policy = str(value or "").strip()
    if policy not in ALLOWED_COLLISION:
        fail("company_export_collision_policy must be skip or rename (replace is never allowed)")
    return policy


def validate_company_name(value):
    name = str(value or "").strip()
    if not name:
        fail("company_export_company_name is required")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in name):
        fail("company_export_company_name contains control characters")
    return name


def validate_repo_url(value):
    url = str(value or "").strip()
    if not url.startswith("https://"):
        fail("company_export_repo_url must be an https URL")
    parsed = urllib.parse.urlparse(url)
    if not parsed.hostname or any(ord(ch) < 0x20 for ch in url):
        fail("company_export_repo_url is invalid")
    return url


def parse_ref(value):
    ref = str(value or "").strip()
    if COMMIT_RE.fullmatch(ref):
        return "sha", ref.lower()
    tag = ref[11:] if ref.startswith("refs/tags/") else ref
    if not tag or not TAG_RE.fullmatch(tag) or tag in ("HEAD",) or tag.startswith("refs/") or tag.startswith("origin/") or ".." in tag:
        fail("company_export_ref must be a full 40-character commit SHA or a tag")
    return "tag", tag


def normalize_subpath(value):
    sub = str(value or "").strip().strip("/")
    if not sub:
        return ""
    if "\\" in sub or any(part in ("", ".", "..") for part in sub.split("/")):
        fail("company_export_path is unsafe")
    return sub


def _validate_structure_path(path, agent_roots, skill_roots):
    if path in ("COMPANY.md", ".paperclip.yaml"):
        return
    parts = path.split("/")
    for segment in parts:
        if segment in DISALLOWED_SEGMENTS:
            fail(f"{path}: disallowed content path")
    if parts[-1] in DISALLOWED_FILENAMES:
        fail(f"{path}: disallowed content file")
    if parts[0] == "agents":
        if len(parts) < 3 or not SAFE_SEGMENT_RE.fullmatch(parts[1]):
            fail(f"{path}: unsupported agent file path")
        if not SAFE_SEGMENT_RE.fullmatch(parts[-1]) and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", parts[-1]):
            fail(f"{path}: unsafe agent filename")
        if parts[-1].startswith("."):
            fail(f"{path}: hidden agent file is not allowed")
        return
    if parts[0] == "skills":
        if len(parts) < 3:
            fail(f"{path}: unsupported skill file path")
        for segment in parts[1:]:
            if not SAFE_SEGMENT_RE.fullmatch(segment):
                fail(f"{path}: unsafe skill path segment")
        return
    fail(f"{path}: file is outside the allowed structure set")


def validate_package_files(files):
    if not isinstance(files, dict) or not files:
        fail("package is empty")
    normalized = {}
    for raw_path, content in files.items():
        path = normalize_rel_path(raw_path)
        if isinstance(content, (bytes, bytearray)):
            try:
                content = content.decode("utf-8")
            except UnicodeDecodeError:
                fail(f"{path}: binary content is not allowed in a structure-only package")
        if not isinstance(content, str):
            fail(f"{path}: package entries must be text")
        if path in normalized:
            fail(f"{path}: duplicate package path")
        normalized[path] = content
    if "COMPANY.md" not in normalized:
        fail("package is missing COMPANY.md")
    if ".paperclip.yaml" not in normalized:
        fail("package is missing .paperclip.yaml")

    for path in normalized:
        _validate_structure_path(path, None, None)

    for path, text in normalized.items():
        _check_secret_text(path, text)

    agent_dirs = {}
    for path in normalized:
        if path.startswith("agents/"):
            parts = path.split("/")
            agent_dirs.setdefault(parts[1], []).append(path)
    for slug_dir, paths in agent_dirs.items():
        if f"agents/{slug_dir}/AGENTS.md" not in paths:
            fail(f"agents/{slug_dir}: missing AGENTS.md instruction bundle")

    skill_files = sorted(path for path in normalized if path.startswith("skills/"))
    skill_roots = set()
    for path in skill_files:
        if path.endswith("/SKILL.md"):
            skill_roots.add(path.rsplit("/", 1)[0])
    if skill_files and not skill_roots:
        fail("skills: no SKILL.md definition found")
    for path in skill_files:
        if not any(path == root + "/SKILL.md" or path.startswith(root + "/") for root in skill_roots):
            fail(f"{path}: skill file is outside a SKILL.md skill directory")

    company_fm, company_body = parse_frontmatter(normalized["COMPANY.md"])
    allowed_company_fm = {
        "name", "slug", "description", "schema", "includes",
        "requireBoardApprovalForNewAgents",
    }
    unknown = sorted(set(company_fm) - allowed_company_fm)
    if unknown:
        fail("COMPANY.md: unsupported frontmatter field(s): " + ", ".join(unknown))
    if not isinstance(company_fm.get("name"), str) or not company_fm.get("name").strip():
        fail("COMPANY.md: name is required")
    description = company_fm.get("description")
    if description not in (None, "") and str(description).strip():
        fail("COMPANY.md: company narrative/description content is not allowed in a structure-only package")
    if company_body.strip():
        fail("COMPANY.md: company narrative/body content is not allowed in a structure-only package")
    includes = company_fm.get("includes")
    if includes is not None:
        if not isinstance(includes, list):
            fail("COMPANY.md: includes must be a list")
        for entry in includes:
            entry_path = entry.get("path") if isinstance(entry, dict) else entry
            if not isinstance(entry_path, str) or normalize_rel_path(entry_path) not in normalized:
                fail("COMPANY.md: includes references a missing or disallowed file")
            _validate_structure_path(entry_path, None, None)

    extension = parse_yaml(normalized[".paperclip.yaml"], ".paperclip.yaml")
    allowed_top = {"schema", "schemaVersion", "company", "sidebar", "agents"}
    unknown = sorted(set(extension) - allowed_top)
    if unknown:
        fail(".paperclip.yaml: disallowed content section(s): " + ", ".join(unknown))
    schema_version = extension.get("schemaVersion")
    if not isinstance(schema_version, int) or schema_version <= 0:
        fail(".paperclip.yaml: schemaVersion must be a positive integer")
    _reject_secret_references(extension, ".paperclip.yaml")

    company_ext = extension.get("company", {})
    if company_ext is None:
        company_ext = {}
    if not isinstance(company_ext, dict):
        fail(".paperclip.yaml: company must be a mapping")
    allowed_company_ext = {
        "logoPath", "requireBoardApprovalForNewAgents", "feedbackDataSharingEnabled",
        "feedbackDataSharingConsentAt", "feedbackDataSharingConsentByUserId",
        "feedbackDataSharingTermsVersion",
    }
    unknown = sorted(set(company_ext) - allowed_company_ext)
    if unknown:
        fail(".paperclip.yaml: unsupported company field(s): " + ", ".join(unknown))
    if company_ext.get("logoPath") not in (None, ""):
        fail(".paperclip.yaml: company logo content is not allowed in a structure-only package")

    sidebar = extension.get("sidebar", {})
    if sidebar is not None:
        if not isinstance(sidebar, dict):
            fail(".paperclip.yaml: sidebar must be a mapping")
        unknown = sorted(set(sidebar) - {"agents", "projects"})
        if unknown:
            fail(".paperclip.yaml: unsupported sidebar field(s): " + ", ".join(unknown))
        if sidebar.get("projects"):
            fail(".paperclip.yaml: project content is not allowed in a structure-only package")
        agents_order = sidebar.get("agents", [])
        if agents_order is not None and not isinstance(agents_order, list):
            fail(".paperclip.yaml: sidebar.agents must be a list")

    ext_agents = extension.get("agents", {})
    if ext_agents is None:
        ext_agents = {}
    if not isinstance(ext_agents, dict):
        fail(".paperclip.yaml: agents must be a mapping")

    agents = []
    secret_inputs = []
    plain_inputs = []
    seen_slugs = set()
    for slug_dir in sorted(agent_dirs):
        fm, body = parse_frontmatter(normalized[f"agents/{slug_dir}/AGENTS.md"])
        slug = fm.get("slug") or slug_dir
        if not isinstance(slug, str) or not SAFE_SEGMENT_RE.fullmatch(slug):
            fail(f"agents/{slug_dir}/AGENTS.md: invalid agent slug")
        if slug in seen_slugs:
            fail(f"agents/{slug_dir}/AGENTS.md: duplicate agent slug {slug!r}")
        seen_slugs.add(slug)
        ext = ext_agents.get(slug, {})
        if ext is None:
            ext = {}
        if not isinstance(ext, dict):
            fail(f".paperclip.yaml: agent {slug!r} must be a mapping")
        allowed_agent_ext = {
            "role", "icon", "appearance", "capabilities", "adapter", "runtime",
            "permissions", "permissionGrants", "budgetMonthlyCents", "metadata",
            "inputs", "title", "name", "slug", "reportsTo", "reportsToSlug",
            "reportsToExistingAgentId", "reportsToExistingAgentSlug", "skills",
            "runner",
        }
        unknown = sorted(set(ext) - allowed_agent_ext)
        if unknown:
            fail(f".paperclip.yaml: agent {slug!r} has unsupported field(s): " + ", ".join(unknown))
        adapter = ext.get("adapter", {})
        if adapter is None:
            adapter = {}
        if not isinstance(adapter, dict):
            fail(f".paperclip.yaml: agent {slug!r} adapter must be a mapping")
        unknown = sorted(set(adapter) - {"type", "runner", "config"})
        if unknown:
            fail(f".paperclip.yaml: agent {slug!r} adapter has unsupported field(s): " + ", ".join(unknown))
        if "runner" in adapter and adapter["runner"] not in ("auto", "paperclip", "legacy"):
            fail(f".paperclip.yaml: agent {slug!r} has an invalid runner")
        config = adapter.get("config", {})
        if config is None:
            config = {}
        if not isinstance(config, dict):
            fail(f".paperclip.yaml: agent {slug!r} adapter config must be a mapping")
        if config.get("env"):
            fail(f".paperclip.yaml: agent {slug!r} carries unrebindable env bindings; use inputs.env placeholders")
        if config.get("secretRef") or config.get("secret_ref"):
            fail(f".paperclip.yaml: agent {slug!r} carries an unrebindable secret reference")
        _reject_secret_references(config, f".paperclip.yaml: agents.{slug}.adapter.config")
        runtime = ext.get("runtime", {})
        if runtime is not None and not isinstance(runtime, dict):
            fail(f".paperclip.yaml: agent {slug!r} runtime must be a mapping")
        if isinstance(runtime, dict):
            if runtime.get("env"):
                fail(f".paperclip.yaml: agent {slug!r} runtime env bindings are not allowed")
            _reject_secret_references(runtime, f".paperclip.yaml: agents.{slug}.runtime")
        inputs = ext.get("inputs", {})
        if inputs is None:
            inputs = {}
        if not isinstance(inputs, dict):
            fail(f".paperclip.yaml: agent {slug!r} inputs must be a mapping")
        unknown = sorted(set(inputs) - {"env"})
        if unknown:
            fail(f".paperclip.yaml: agent {slug!r} inputs has unsupported field(s): " + ", ".join(unknown))
        env_inputs = inputs.get("env", {})
        if env_inputs is None:
            env_inputs = {}
        if not isinstance(env_inputs, dict):
            fail(f".paperclip.yaml: agent {slug!r} inputs.env must be a mapping")
        for env_key, record in env_inputs.items():
            if not isinstance(env_key, str) or not ENV_KEY_RE.fullmatch(env_key):
                fail(f".paperclip.yaml: agent {slug!r} has invalid env placeholder name")
            if not isinstance(record, dict):
                fail(f".paperclip.yaml: agent {slug!r} env {env_key} must be a mapping")
            unknown = sorted(set(record) - {"kind", "requirement", "default", "description", "portability"})
            if unknown:
                fail(f".paperclip.yaml: agent {slug!r} env {env_key} has unsupported field(s): " + ", ".join(unknown))
            kind = "plain" if record.get("kind") == "plain" else "secret"
            requirement = "required" if record.get("requirement") == "required" else "optional"
            if record.get("portability") == "system_dependent":
                fail(f".paperclip.yaml: agent {slug!r} env {env_key} is system-dependent and unrebindable")
            default = record.get("default")
            if default is not None and not isinstance(default, str):
                fail(f".paperclip.yaml: agent {slug!r} env {env_key} default must be a string")
            if kind == "secret":
                if default not in (None, ""):
                    fail(f".paperclip.yaml: agent {slug!r} env {env_key} carries a secret value in the package")
                secret_inputs.append({
                    "agent_key": slug,
                    "env_key": env_key,
                    "scoped_key": f"agent:{slug}:{env_key}",
                    "convention_vault_key": env_key.lower(),
                })
            else:
                if _is_sensitive_env_key(env_key) and default:
                    fail(f".paperclip.yaml: agent {slug!r} env {env_key} carries a secret-like plain default")
                if requirement == "required" and not default:
                    fail(f".paperclip.yaml: agent {slug!r} env {env_key} is required but has no default or binding")
                plain_inputs.append({"agent_key": slug, "env_key": env_key, "default": default})
        agents.append({
            "slug": slug,
            "name": fm.get("name") or slug,
            "path": f"agents/{slug_dir}/AGENTS.md",
            "adapter_type": adapter.get("type"),
            "secret_inputs": [item for item in secret_inputs if item["agent_key"] == slug],
        })

    manifest_agent_keys = set(ext_agents)
    package_agent_keys = {agent["slug"] for agent in agents}
    extra = sorted(manifest_agent_keys - package_agent_keys)
    if extra:
        fail(".paperclip.yaml: agent extension(s) without an instruction bundle: " + ", ".join(extra))

    skills = []
    for root in sorted(skill_roots):
        skill_fm, _ = parse_frontmatter(normalized[root + "/SKILL.md"])
        skills.append({
            "slug": skill_fm.get("slug") or root.rsplit("/", 1)[1],
            "path": root + "/SKILL.md",
        })

    digest_input = []
    for path in sorted(normalized):
        digest_input.append(path + "\0" + hashlib.sha256(normalized[path].encode("utf-8")).hexdigest())
    digest = hashlib.sha256(("\n".join(digest_input) + "\n").encode("utf-8")).hexdigest()
    return {
        "files": {path: normalized[path] for path in sorted(normalized)},
        "agents": agents,
        "skills": skills,
        "secret_inputs": secret_inputs,
        "plain_inputs": plain_inputs,
        "package_digest": digest,
    }


def load_package_files(package_dir):
    if not os.path.isdir(package_dir):
        fail("package directory does not exist")
    files = {}
    root_real = os.path.realpath(package_dir)
    for current, dirs, filenames in os.walk(package_dir, followlinks=False):
        for name in list(dirs):
            candidate = os.path.join(current, name)
            if os.path.islink(candidate):
                fail("package contains a symlinked directory")
        for name in filenames:
            candidate = os.path.join(current, name)
            if os.path.islink(candidate):
                fail("package contains a symlink")
            rel = os.path.relpath(candidate, package_dir).replace(os.sep, "/")
            if not os.path.realpath(candidate).startswith(root_real + os.sep):
                fail("package file escapes package root")
            with open(candidate, "rb") as fh:
                raw = fh.read()
            try:
                files[rel] = raw.decode("utf-8")
            except UnicodeDecodeError:
                fail(f"{rel}: binary content is not allowed in a structure-only package")
    return validate_package_files(files)


def resolve_binding_values(package, vault_values, overrides):
    overrides = overrides or {}
    vault_values = vault_values or {}
    if not isinstance(overrides, dict):
        fail("company_export_secret_bindings must be a mapping")
    if not isinstance(vault_values, dict):
        fail("vault values must be a mapping")
    known = {}
    for item in package["secret_inputs"]:
        known[item["scoped_key"]] = item
        known[f"{item['agent_key']}.{item['env_key']}"] = item
        known[item["env_key"]] = item
    for key in overrides:
        if key not in known:
            fail(f"secret binding override for unknown placeholder {key!r}")
    resolved = {}
    binding_keys = []
    for item in package["secret_inputs"]:
        override = (
            overrides.get(item["scoped_key"])
            or overrides.get(f"{item['agent_key']}.{item['env_key']}")
            or overrides.get(item["env_key"])
        )
        vault_key = override if override is not None else item["convention_vault_key"]
        if not isinstance(vault_key, str) or not VAULT_KEY_RE.fullmatch(vault_key):
            fail(f"invalid vault key for {item['scoped_key']}")
        value = vault_values.get(vault_key)
        if not isinstance(value, str) or not value.strip():
            fail(f"missing vault binding {vault_key!r} for env placeholder {item['scoped_key']}")
        resolved[item["scoped_key"]] = value
        binding_keys.append({
            "agent_key": item["agent_key"],
            "env_key": item["env_key"],
            "vault_key": vault_key,
        })
    return resolved, binding_keys


def derive_agent_bindings(package, normalized_model=None, explicit=None):
    bindings = {}
    if normalized_model:
        if not isinstance(normalized_model, dict):
            fail("normalized model input must be a mapping")
        llm = normalized_model.get("llm") if isinstance(normalized_model.get("llm"), dict) else {}
        llm_enabled = bool(llm.get("enabled"))
        llm_agents = {entry.get("agent_id"): entry for entry in llm.get("agents", []) if isinstance(entry, dict)}
        shared = normalized_model.get("shared") if isinstance(normalized_model.get("shared"), dict) else {}
        for agent in normalized_model.get("agents", []) or []:
            if not isinstance(agent, dict):
                continue
            key = agent.get("agent_id")
            if not isinstance(key, str) or not key:
                continue
            binding = {}
            llm_entry = llm_agents.get(key, {})
            if llm_enabled:
                selected = llm_entry.get("selected_alias")
                if isinstance(selected, str) and selected:
                    binding["selected_model"] = "agentgateway/" + selected
            identity = {}
            if llm_entry.get("realm"):
                identity["realm"] = llm_entry["realm"]
            if llm_entry.get("client_id"):
                identity["client_id"] = llm_entry["client_id"]
            elif shared.get("client_id_prefix"):
                identity["client_id"] = str(shared["client_id_prefix"]) + key
            if identity:
                identity["agent_key"] = key
                binding["identity"] = identity
            bindings[key] = binding
        if llm_enabled:
            for entry in llm.get("agents", []) or []:
                if not isinstance(entry, dict):
                    continue
                key = entry.get("agent_id")
                if key and key not in bindings and entry.get("selected_alias"):
                    bindings[key] = {
                        "selected_model": "agentgateway/" + entry["selected_alias"],
                    }
    if explicit:
        if not isinstance(explicit, dict):
            fail("company_export_agent_bindings must be a mapping")
        package_keys = {agent["slug"] for agent in package["agents"]}
        for key, value in explicit.items():
            if key not in package_keys:
                fail(f"agent binding references unknown package key {key!r}")
            if not isinstance(value, dict):
                fail(f"agent binding for {key!r} must be a mapping")
            allowed = {"selected_model", "model", "identity", "defaultEnvironmentId", "adapterConfig"}
            unknown = sorted(set(value) - allowed)
            if unknown:
                fail(f"agent binding for {key!r} has unsupported field(s): " + ", ".join(unknown))
            merged = dict(bindings.get(key, {}))
            if "model" in value:
                merged["selected_model"] = value["model"]
            if "selected_model" in value:
                merged["selected_model"] = value["selected_model"]
            if "identity" in value:
                merged["identity"] = value["identity"]
            if "defaultEnvironmentId" in value:
                merged["defaultEnvironmentId"] = value["defaultEnvironmentId"]
            if "adapterConfig" in value:
                if not isinstance(value["adapterConfig"], dict):
                    fail(f"agent binding adapterConfig for {key!r} must be a mapping")
                merged["adapterConfig"] = dict(value["adapterConfig"])
            bindings[key] = merged
    package_keys = {agent["slug"] for agent in package["agents"]}
    return {key: value for key, value in bindings.items() if key in package_keys}


def _git_env(repo_url, token):
    env = dict(os.environ)
    env["GIT_TERMINAL_PROMPT"] = "0"
    env["GIT_ASKPASS"] = "/bin/true"
    if token:
        host = urllib.parse.urlparse(repo_url).hostname or ""
        header = base64.b64encode(("x-access-token:" + token).encode("utf-8")).decode("ascii")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = f"http.https://{host}/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = "Authorization: Basic " + header
    return env


def _run_git(args, env, cwd=None):
    proc = subprocess.run(
        ["git"] + args,
        cwd=cwd,
        env=env,
        text=True,
        capture_output=True,
        timeout=180,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        message = detail[-1] if detail else "git failed"
        raise ValueError("pinned checkout failed: " + message[:300])
    return (proc.stdout or "").strip()


def checkout_pinned_package(repo_url, ref, subpath, work_dir, token):
    kind, requested = parse_ref(ref)
    sub = normalize_subpath(subpath)
    os.makedirs(work_dir, exist_ok=True)
    checkout_dir = os.path.join(work_dir, "checkout")
    if os.path.exists(checkout_dir):
        shutil.rmtree(checkout_dir)
    os.makedirs(checkout_dir, mode=0o700)
    env = _git_env(repo_url, token)
    _run_git(["init", "-q"], env, cwd=checkout_dir)
    _run_git(["remote", "add", "origin", repo_url], env, cwd=checkout_dir)
    if kind == "sha":
        _run_git(["fetch", "--depth=1", "--no-tags", "origin", requested], env, cwd=checkout_dir)
        _run_git(["checkout", "--detach", "-q", "FETCH_HEAD"], env, cwd=checkout_dir)
        resolved = _run_git(["rev-parse", "HEAD"], env, cwd=checkout_dir).lower()
        if resolved != requested:
            raise ValueError(f"resolved checkout {resolved} does not equal pinned commit {requested}")
    else:
        refspec = f"refs/tags/{requested}:refs/tags/{requested}"
        _run_git(["fetch", "--depth=1", "--no-tags", "origin", refspec], env, cwd=checkout_dir)
        tag_commit = _run_git(["rev-parse", "--verify", f"refs/tags/{requested}^{{commit}}"], env, cwd=checkout_dir).lower()
        if not COMMIT_RE.fullmatch(tag_commit):
            raise ValueError(f"pinned tag {requested!r} did not resolve to a commit")
        _run_git(["checkout", "--detach", "-q", tag_commit], env, cwd=checkout_dir)
        resolved = _run_git(["rev-parse", "HEAD"], env, cwd=checkout_dir).lower()
        if resolved != tag_commit:
            raise ValueError(f"resolved checkout {resolved} does not equal pinned tag commit {tag_commit}")
    package_dir = os.path.join(checkout_dir, sub) if sub else checkout_dir
    real_checkout = os.path.realpath(checkout_dir)
    real_package = os.path.realpath(package_dir)
    if real_package != real_checkout and not real_package.startswith(real_checkout + os.sep):
        raise ValueError("company_export_path escapes the pinned checkout")
    if not os.path.isdir(real_package):
        raise ValueError("company_export_path does not exist in the pinned checkout")
    return real_package, resolved, checkout_dir


def http(method, url, token=None, body=None, expect=(200, 201, 204), secret_values=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    req.add_header("Content-Type", "application/json")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(req, timeout=60) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, (json.loads(raw) if raw else None)
    except urllib.error.HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        if exc.code in expect:
            try:
                return exc.code, (json.loads(raw) if raw else None)
            except ValueError:
                return exc.code, raw
        raise SystemExit(redact(f"company_export: HTTP {exc.code} {method} {url}: {raw[:500]}", secret_values))


def _as_list(payload, key):
    if isinstance(payload, dict):
        items = payload.get(key, payload.get("data", []))
    else:
        items = payload
    return items if isinstance(items, list) else []


def _list_companies(api, token, secret_values):
    _, payload = http("GET", api + "/api/companies", token, secret_values=secret_values)
    return [item for item in _as_list(payload, "companies") if isinstance(item, dict)]


def _list_agents(api, token, company_id, secret_values):
    quoted = urllib.parse.quote(str(company_id), safe="")
    _, payload = http("GET", api + f"/api/companies/{quoted}/agents", token, secret_values=secret_values)
    return [item for item in _as_list(payload, "agents") if isinstance(item, dict)]


def _verify_company_name(api, token, company_id, chosen_name, secret_values):
    for company in _list_companies(api, token, secret_values):
        if str(company.get("id")) == str(company_id) and company.get("name") == chosen_name:
            return company
    fail(f"imported company {company_id} does not carry the chosen name {chosen_name!r}")


def _reconcile_agents(api, token, company_id, agent_map, bindings, secret_values):
    if not bindings:
        return {}, 0
    by_id = {str(agent.get("id")): agent for agent in _list_agents(api, token, company_id, secret_values)}
    applied = {}
    changed = 0
    for slug in sorted(bindings):
        binding = bindings[slug]
        mapped = agent_map.get(slug)
        if not mapped or not mapped.get("agent_id"):
            fail(f"imported agent binding for {slug!r} has no imported agent id")
        agent_id = str(mapped["agent_id"])
        agent = by_id.get(agent_id)
        if agent is None:
            fail(f"imported agent {slug!r} ({agent_id}) was not found for reconciliation")
        old_config = agent.get("adapterConfig") if isinstance(agent.get("adapterConfig"), dict) else {}
        new_config = json.loads(json.dumps(old_config))
        if "adapterConfig" in binding:
            new_config.update(binding["adapterConfig"])
        selected_model = binding.get("selected_model", binding.get("model"))
        if selected_model is not None:
            new_config["model"] = selected_model
        if "identity" in binding:
            new_config["identity"] = binding["identity"]
        body = {}
        if new_config != old_config:
            body["adapterConfig"] = new_config
        if "defaultEnvironmentId" in binding and agent.get("defaultEnvironmentId") != binding["defaultEnvironmentId"]:
            body["defaultEnvironmentId"] = binding["defaultEnvironmentId"]
        if body:
            quoted = urllib.parse.quote(agent_id, safe="")
            http("PATCH", api + f"/api/agents/{quoted}", token, body, secret_values=secret_values)
            changed += 1
        applied[slug] = {
            "agent_id": agent_id,
            **({"selected_model": selected_model} if selected_model is not None else {}),
            **({"identity": binding["identity"]} if "identity" in binding else {}),
            **({"defaultEnvironmentId": binding["defaultEnvironmentId"]} if "defaultEnvironmentId" in binding else {}),
        }
    return applied, changed


def _desired_instruction_files(package, agent):
    path = agent.get("path")
    if not isinstance(path, str) or "/" not in path or path not in package["files"]:
        fail(f"agent {agent.get('slug')!r} has no instruction file in the package")
    prefix, entry_rel = path.rsplit("/", 1)
    prefix += "/"
    _, body = parse_frontmatter(package["files"][path])
    body_text = body.strip()
    files = {}
    for file_path, content in package["files"].items():
        if not file_path.startswith(prefix):
            continue
        rel = file_path[len(prefix):]
        if rel == entry_rel or rel == "AGENTS.md":
            files[rel] = body_text
        else:
            files[rel] = content
    files[entry_rel] = body_text
    return entry_rel, files


def _reconcile_instruction_bundles(api, token, agent_map, package, secret_values):
    repaired = 0
    checked = 0
    for agent in package.get("agents", []):
        slug = agent["slug"]
        mapped = agent_map.get(slug)
        if not mapped or not mapped.get("agent_id"):
            fail(f"imported agent binding for {slug!r} has no imported agent id")
        agent_id = urllib.parse.quote(str(mapped["agent_id"]), safe="")
        entry_rel, desired_files = _desired_instruction_files(package, agent)
        for rel in sorted(desired_files):
            desired = desired_files[rel]
            checked += 1
            file_url = (
                api + f"/api/agents/{agent_id}/instructions-bundle/file"
                f"?path={urllib.parse.quote(rel, safe='')}"
            )
            reconciled = False
            last_status = None
            last_reason = ""
            for attempt in range(2):
                status, detail = http("GET", file_url, token, expect=(200, 404), secret_values=secret_values)
                if status == 200 and isinstance(detail, dict) and detail.get("content") == desired:
                    reconciled = True
                    break
                payload = {"path": rel, "content": desired}
                if rel == entry_rel:
                    revision = None
                    if status == 200 and isinstance(detail, dict):
                        rev = detail.get("revision")
                        if isinstance(rev, dict) and isinstance(rev.get("id"), str):
                            revision = rev["id"]
                    payload["baseRevisionId"] = revision
                else:
                    base_hash = None
                    if status == 200 and isinstance(detail, dict):
                        base_hash = detail.get("contentHash")
                    payload["baseHash"] = base_hash
                status, response = http(
                    "PUT",
                    api + f"/api/agents/{agent_id}/instructions-bundle/file",
                    token,
                    payload,
                    expect=(200, 201, 409),
                    secret_values=secret_values,
                )
                if status in (200, 201):
                    repaired += 1
                    reconciled = True
                    break
                last_status = status
                if isinstance(response, dict):
                    last_reason = str(response.get("error") or response.get("message") or "")
                elif isinstance(response, str):
                    last_reason = response
                if status == 409 and attempt == 0:
                    continue
                break
            if not reconciled:
                suffix = f"HTTP {last_status}" if last_status is not None else "retry exhausted"
                if last_reason:
                    suffix += " " + last_reason[:200]
                fail(
                    f"could not reconcile instruction file {rel!r} for imported agent {slug!r}: {suffix}"
                )
    return repaired, checked


def run_import(
    *,
    base_url,
    token,
    package,
    resolved_commit,
    include,
    company_name,
    collision_policy,
    secret_values,
    binding_keys,
    receipt_path,
    repo_url="",
    ref="",
    subpath="",
    agent_bindings=None,
    bootstrap_company_name="",
):
    api = base_url.rstrip("/")
    include = normalize_include(include)
    company_name = validate_company_name(company_name)
    collision_policy = validate_collision_policy(collision_policy)
    if not isinstance(package, dict) or "package_digest" not in package:
        fail("validated package is required")
    secret_values = secret_values or {}
    for item in package.get("secret_inputs", []):
        value = secret_values.get(item["scoped_key"])
        if not isinstance(value, str) or not value.strip():
            fail(f"missing vault binding {item['convention_vault_key']!r} for env placeholder {item['scoped_key']}")
    secret_list = list(secret_values.values())
    companies = _list_companies(api, token, secret_list)
    by_name = [company for company in companies if company.get("name") == company_name]
    if len(by_name) > 1:
        fail(f"multiple companies are named {company_name!r}; refusing ambiguous import")
    target_company = by_name[0] if by_name else None

    receipt = None
    if receipt_path and os.path.isfile(receipt_path):
        try:
            with open(receipt_path, encoding="utf-8") as fh:
                candidate = json.load(fh)
            if isinstance(candidate, dict) and candidate.get("schema") == SCHEMA:
                receipt = candidate
        except Exception:
            receipt = None

    receipt_matches = bool(
        receipt
        and target_company
        and receipt.get("company_name") == company_name
        and receipt.get("package_digest") == package["package_digest"]
        and receipt.get("resolved_commit") == resolved_commit
        and receipt.get("include") == include
        and receipt.get("collision_policy") == collision_policy
        and str(receipt.get("company_id")) == str(target_company.get("id"))
    )
    changed = 0
    if receipt_matches:
        company_id = str(target_company["id"])
        company_action = receipt.get("company_action") or "unchanged"
        warnings = receipt.get("warnings") if isinstance(receipt.get("warnings"), list) else []
        agent_map = {
            slug: dict(entry)
            for slug, entry in (receipt.get("agent_map") or {}).items()
            if isinstance(entry, dict) and entry.get("agent_id")
        }
        existing_ids = {str(agent.get("id")) for agent in _list_agents(api, token, company_id, secret_list)}
        if not agent_map or any(str(entry["agent_id"]) not in existing_ids for entry in agent_map.values()):
            receipt_matches = False

    if not receipt_matches:
        source = {
            "type": "inline",
            "files": package["files"],
            "expectedFileCount": len(package["files"]),
        }
        include_payload = {
            "company": "company" in include,
            "agents": "agents" in include,
            "skills": "skills" in include,
            "projects": False,
            "issues": False,
        }
        if target_company is not None:
            company_id = str(target_company["id"])
            route_company_id = company_id
            target = {"mode": "existing_company", "companyId": company_id}
        else:
            if not companies:
                fail("safe company import requires an existing source company context")
            source_company = None
            if bootstrap_company_name:
                source_company = next((c for c in companies if c.get("name") == bootstrap_company_name), None)
            source_company = source_company or companies[0]
            route_company_id = str(source_company["id"])
            target = {"mode": "new_company", "newCompanyName": company_name}
        body = {
            "source": source,
            "include": include_payload,
            "target": target,
            "collisionStrategy": collision_policy,
        }
        quoted_route = urllib.parse.quote(route_company_id, safe="")
        _, preview = http(
            "POST",
            api + f"/api/companies/{quoted_route}/imports/preview",
            token,
            body,
            secret_values=secret_list,
        )
        if not isinstance(preview, dict):
            fail("company import preview returned an unexpected response")
        if preview.get("errors"):
            fail("company import preview failed: " + "; ".join(str(item) for item in preview["errors"])[:500])
        preview_name = preview.get("targetCompanyName")
        if preview_name is not None and preview_name != company_name:
            fail(f"company import preview resolved target name {preview_name!r} instead of chosen name {company_name!r}")
        apply_body = dict(body)
        if secret_values:
            apply_body["secretValues"] = dict(secret_values)
        _, result = http(
            "POST",
            api + f"/api/companies/{quoted_route}/imports/apply",
            token,
            apply_body,
            secret_values=secret_list,
        )
        if not isinstance(result, dict) or not isinstance(result.get("company"), dict):
            fail("company import apply returned an unexpected response")
        company = result["company"]
        if company.get("name") != company_name:
            fail(f"company import applied name {company.get('name')!r} instead of chosen name {company_name!r}")
        company_id = str(company.get("id"))
        company_action = company.get("action") or ("created" if target["mode"] == "new_company" else "unchanged")
        _verify_company_name(api, token, company_id, company_name, secret_list)
        result_agents = result.get("agents") if isinstance(result.get("agents"), list) else []
        by_slug = {entry.get("slug"): entry for entry in result_agents if isinstance(entry, dict)}
        existing_agents = None
        agent_map = {}
        for agent in package["agents"]:
            slug = agent["slug"]
            entry = by_slug.get(slug)
            if entry and entry.get("id"):
                agent_map[slug] = {
                    "agent_id": str(entry["id"]),
                    "name": entry.get("name") or agent.get("name") or slug,
                    "action": entry.get("action") or "unchanged",
                }
                continue
            if existing_agents is None:
                existing_agents = _list_agents(api, token, company_id, secret_list)
            match = next((item for item in existing_agents if str(item.get("id")) == str((entry or {}).get("id"))), None)
            if match is None:
                match = next((item for item in existing_agents if item.get("name") == (agent.get("name") or slug)), None)
            if match is None:
                fail(f"imported agent {slug!r} was not returned by apply or found in the company")
            agent_map[slug] = {
                "agent_id": str(match.get("id")),
                "name": match.get("name") or agent.get("name") or slug,
                "action": (entry or {}).get("action") or "skipped",
            }
        changed = 1
        warnings = result.get("warnings") if isinstance(result.get("warnings"), list) else []

    applied_bindings, reconciled_changes = _reconcile_agents(
        api, token, company_id, agent_map, agent_bindings or {}, secret_list
    )
    changed = changed or reconciled_changes
    instruction_repaired, instruction_checked = _reconcile_instruction_bundles(
        api, token, agent_map, package, secret_list
    )
    changed = changed or instruction_repaired

    new_receipt = {
        "schema": SCHEMA,
        "repo_url": repo_url,
        "requested_ref": ref,
        "resolved_commit": resolved_commit,
        "package_path": subpath,
        "include": include,
        "package_digest": package["package_digest"],
        "company_name": company_name,
        "company_id": company_id,
        "company_action": company_action,
        "collision_policy": collision_policy,
        "agent_map": {key: agent_map[key] for key in sorted(agent_map)},
        "agent_bindings": {key: applied_bindings[key] for key in sorted(applied_bindings)},
        "secret_binding_keys": sorted(binding_keys, key=lambda item: (item["agent_key"], item["env_key"])),
        "warnings": warnings,
    }
    rendered = json.dumps(new_receipt, indent=2, sort_keys=True) + "\n"
    if receipt_path:
        existing_text = None
        if os.path.isfile(receipt_path):
            try:
                with open(receipt_path, encoding="utf-8") as fh:
                    existing_text = fh.read()
            except OSError:
                existing_text = None
        if existing_text != rendered:
            parent = os.path.dirname(receipt_path) or "."
            os.makedirs(parent, exist_ok=True)
            tmp = f"{receipt_path}.tmp.{os.getpid()}"
            with open(tmp, "w", encoding="utf-8") as fh:
                fh.write(rendered)
            os.chmod(tmp, 0o600)
            os.replace(tmp, receipt_path)
            changed = 1
    print(
        f"company_export=ok changed={1 if changed else 0} company_id={company_id} "
        f"agents={len(agent_map)} instructions_checked={instruction_checked} "
        f"instructions_repaired={instruction_repaired} package_digest={package['package_digest']}"
    )
    return new_receipt


def _decode_b64_json(value, label):
    if value in (None, ""):
        return {}
    try:
        return json.loads(base64.b64decode(value).decode("utf-8"))
    except Exception:
        fail(f"{label} must be base64-encoded JSON")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--phase", choices=["plan", "apply"], default="apply")
    parser.add_argument("--base-url", default="http://127.0.0.1:3100")
    parser.add_argument("--token-file", default="")
    parser.add_argument("--repo-url", required=True)
    parser.add_argument("--ref", required=True)
    parser.add_argument("--path", default="")
    parser.add_argument("--include", default="company,agents,skills")
    parser.add_argument("--company-name", required=True)
    parser.add_argument("--collision-policy", default="skip")
    parser.add_argument("--token", default=os.environ.get("COMPANY_EXPORT_GIT_TOKEN", ""))
    parser.add_argument("--work-dir", required=True)
    parser.add_argument("--plan-out", default="")
    parser.add_argument("--plan-file", default="")
    parser.add_argument("--receipt-file", default="")
    parser.add_argument("--secret-bindings-b64", default="")
    parser.add_argument("--agent-bindings-b64", default="")
    parser.add_argument("--normalized-model-b64", default="")
    parser.add_argument("--bootstrap-company-name", default="")
    parser.add_argument("--vault-values-b64", default="")
    args = parser.parse_args()

    try:
        repo_url = validate_repo_url(args.repo_url)
        ref = str(args.ref or "").strip()
        if not ref:
            fail("company_export_ref is required")
        include = normalize_include(args.include)
        company_name = validate_company_name(args.company_name)
        collision_policy = validate_collision_policy(args.collision_policy)
        overrides = _decode_b64_json(args.secret_bindings_b64, "--secret-bindings-b64")
        explicit_bindings = _decode_b64_json(args.agent_bindings_b64, "--agent-bindings-b64")
        normalized_model = _decode_b64_json(args.normalized_model_b64, "--normalized-model-b64") if args.normalized_model_b64 else None

        if args.phase == "plan":
            if not args.plan_out:
                fail("--plan-out is required for plan phase")
            package_dir, resolved_commit, checkout_dir = checkout_pinned_package(
                repo_url, ref, args.path, args.work_dir, args.token
            )
            package = load_package_files(package_dir)
            required = []
            for item in package["secret_inputs"]:
                override = (
                    overrides.get(item["scoped_key"])
                    or overrides.get(f"{item['agent_key']}.{item['env_key']}")
                    or overrides.get(item["env_key"])
                )
                vault_key = override if override is not None else item["convention_vault_key"]
                if not isinstance(vault_key, str) or not VAULT_KEY_RE.fullmatch(vault_key):
                    fail(f"invalid vault key for {item['scoped_key']}")
                required.append({
                    "agent_key": item["agent_key"],
                    "env_key": item["env_key"],
                    "scoped_key": item["scoped_key"],
                    "vault_key": vault_key,
                })
            plan = {
                "schema": PLAN_SCHEMA,
                "repo_url": repo_url,
                "requested_ref": ref,
                "resolved_commit": resolved_commit,
                "package_path": normalize_subpath(args.path),
                "package_dir": package_dir,
                "checkout_dir": checkout_dir,
                "include": include,
                "company_name": company_name,
                "collision_policy": collision_policy,
                "package_digest": package["package_digest"],
                "required_bindings": required,
            }
            rendered = json.dumps(plan, indent=2, sort_keys=True) + "\n"
            parent = os.path.dirname(args.plan_out) or "."
            os.makedirs(parent, exist_ok=True)
            with open(args.plan_out, "w", encoding="utf-8") as fh:
                fh.write(rendered)
            print(f"company_export_plan=ok files={len(package['files'])} package_digest={package['package_digest']}")
            return

        if args.plan_file:
            with open(args.plan_file, encoding="utf-8") as fh:
                plan = json.load(fh)
            if not isinstance(plan, dict) or plan.get("schema") != PLAN_SCHEMA:
                fail("company export plan is malformed")
            if plan.get("repo_url") != repo_url or plan.get("requested_ref") != ref:
                fail("company export plan does not match the requested repo/ref")
            include = normalize_include(plan.get("include"))
            company_name = validate_company_name(plan.get("company_name"))
            collision_policy = validate_collision_policy(plan.get("collision_policy"))
            package = load_package_files(plan["package_dir"])
            if package["package_digest"] != plan.get("package_digest"):
                fail("company export package changed after validation")
            resolved_commit = plan.get("resolved_commit")
            repo_url = plan.get("repo_url", repo_url)
            ref = plan.get("requested_ref", ref)
            subpath = plan.get("package_path", normalize_subpath(args.path))
        else:
            package_dir, resolved_commit, _ = checkout_pinned_package(
                repo_url, ref, args.path, args.work_dir, args.token
            )
            package = load_package_files(package_dir)
            subpath = normalize_subpath(args.path)

        raw_vault_b64 = args.vault_values_b64 or os.environ.get("COMPANY_EXPORT_VAULT_VALUES_B64", "")
        vault_values = _decode_b64_json(raw_vault_b64, "vault values")
        secret_values, binding_keys = resolve_binding_values(package, vault_values, overrides)
        agent_bindings = derive_agent_bindings(package, normalized_model, explicit_bindings)
        token = args.token
        if args.token_file:
            with open(args.token_file, encoding="utf-8") as fh:
                token = json.load(fh)["token"]
        if not token:
            fail("company export API token is required")
        run_import(
            base_url=args.base_url,
            token=token,
            package=package,
            resolved_commit=resolved_commit,
            include=include,
            company_name=company_name,
            collision_policy=collision_policy,
            secret_values=secret_values,
            binding_keys=binding_keys,
            receipt_path=args.receipt_file,
            repo_url=repo_url,
            ref=ref,
            subpath=subpath,
            agent_bindings=agent_bindings,
            bootstrap_company_name=args.bootstrap_company_name,
        )
    except ValueError as exc:
        print("company_export: " + str(exc), file=sys.stderr)
        raise SystemExit(2)


if __name__ == "__main__":
    main()
