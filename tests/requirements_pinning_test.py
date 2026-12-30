#!/usr/bin/env python3
"""Guard against reintroducing a Galaxy dependency for Ansible requirements."""
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

import yaml

ROOT = Path(__file__).resolve().parents[1]
FULL_COMMIT = re.compile(r"^[0-9a-f]{40}$")
INSTALL_RE = re.compile(r"ansible-galaxy\s+(?:collection|role)\s+install\b")
GALAXY_HOST_RE = re.compile(r"(?:^|\.)galaxy\.ansible\.(?:com|org)$|galaxy", re.IGNORECASE)


def source_errors(source, label):
    errors = []
    if not isinstance(source, str) or not source:
        return [f"{label}: missing Git source URL"]
    parsed = urlparse(source)
    if parsed.scheme != "https":
        errors.append(f"{label}: source must use HTTPS: {source}")
    if not parsed.hostname:
        errors.append(f"{label}: source has no host: {source}")
    elif GALAXY_HOST_RE.search(parsed.hostname):
        errors.append(f"{label}: source points at Galaxy: {source}")
    if parsed.username or parsed.password:
        errors.append(f"{label}: source must not embed credentials: {source}")
    if not parsed.path.endswith(".git"):
        errors.append(f"{label}: source must be an exact Git repository URL ending in .git: {source}")
    return errors


def version_errors(item, label):
    version = item.get("version")
    if not isinstance(version, str) or not FULL_COMMIT.match(version):
        return [f"{label}: version must be a full 40-character commit SHA, got {version!r}"]
    return []


def collection_errors(doc):
    collections = doc.get("collections") if isinstance(doc, dict) else None
    if not isinstance(collections, list) or not collections:
        return ["collections: expected a non-empty list"]
    errors = []
    for index, item in enumerate(collections):
        label = f"collections[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{label}: expected a mapping")
            continue
        name = item.get("name")
        label = f"collections[{index}] {name or '<unnamed>'}"
        if item.get("type") != "git":
            errors.append(f"{label}: must declare type: git")
        errors.extend(source_errors(name, label))
        errors.extend(version_errors(item, label))
    return errors


def role_errors(doc):
    roles = doc.get("roles") if isinstance(doc, dict) else None
    if not isinstance(roles, list) or not roles:
        return ["roles: expected a non-empty list"]
    errors = []
    for index, item in enumerate(roles):
        label = f"roles[{index}]"
        if not isinstance(item, dict):
            errors.append(f"{label}: expected a mapping")
            continue
        name = item.get("name")
        label = f"roles[{index}] {name or '<unnamed>'}"
        if not isinstance(name, str) or not name:
            errors.append(f"{label}: must declare a role name")
        if item.get("scm") != "git":
            errors.append(f"{label}: must declare scm: git")
        errors.extend(source_errors(item.get("src"), label))
        errors.extend(version_errors(item, label))
    return errors


def install_command_errors():
    errors = []
    paths = sorted(
        p
        for p in ROOT.rglob("*")
        if p.is_file()
        and ".git" not in p.parts
        and p.name != Path(__file__).name
        and (
            (p.suffix in {".yml", ".yaml"} and ".github" in p.parts)
            or p.suffix == ".md"
        )
    )
    checked = 0
    for path in paths:
        try:
            lines = path.read_text(encoding="utf-8").splitlines()
        except UnicodeDecodeError:
            continue
        for lineno, line in enumerate(lines, 1):
            if INSTALL_RE.search(line):
                checked += 1
                if "--no-deps" not in line:
                    errors.append(
                        f"{path.relative_to(ROOT)}:{lineno}: install command must use --no-deps"
                    )
    if checked == 0:
        errors.append("no ansible-galaxy install commands found")
    return errors


def self_check():
    good_collection = {
        "collections": [
            {
                "name": "https://github.com/example/collection.git",
                "type": "git",
                "version": "a" * 40,
            }
        ]
    }
    good_role = {
        "roles": [
            {
                "name": "example.role",
                "src": "https://github.com/example/role.git",
                "scm": "git",
                "version": "b" * 40,
            }
        ]
    }
    assert collection_errors(good_collection) == []
    assert role_errors(good_role) == []
    cases = [
        (collection_errors, good_collection, lambda d: d["collections"][0].pop("type")),
        (collection_errors, good_collection, lambda d: d["collections"][0].update(type="galaxy")),
        (collection_errors, good_collection, lambda d: d["collections"][0].update(version="2.2.2")),
        (collection_errors, good_collection, lambda d: d["collections"][0].update(version="a" * 39)),
        (
            collection_errors,
            good_collection,
            lambda d: d["collections"][0].update(name="https://galaxy.ansible.com/example/collection.git"),
        ),
        (collection_errors, good_collection, lambda d: d["collections"][0].update(name="http://github.com/example/collection.git")),
        (role_errors, good_role, lambda d: d["roles"][0].pop("scm")),
        (role_errors, good_role, lambda d: d["roles"][0].update(scm="galaxy")),
        (role_errors, good_role, lambda d: d["roles"][0].update(version="8.0.0")),
        (role_errors, good_role, lambda d: d["roles"][0].update(src="https://galaxy.ansible.com/example/role.git")),
        (role_errors, good_role, lambda d: d["roles"][0].pop("src")),
    ]
    for checker, template, mutate in cases:
        doc = yaml.safe_load(yaml.safe_dump(template))
        mutate(doc)
        if not checker(doc):
            raise AssertionError(f"guard self-check accepted invalid requirement: {doc}")


def main():
    self_check()
    errors = []
    collections_path = ROOT / "requirements/collections.yml"
    roles_path = ROOT / "requirements/roles.yml"
    errors.extend(collection_errors(yaml.safe_load(collections_path.read_text(encoding="utf-8"))))
    errors.extend(role_errors(yaml.safe_load(roles_path.read_text(encoding="utf-8"))))
    errors.extend(install_command_errors())
    if errors:
        for error in errors:
            print(f"requirements_pinning=fail {error}", file=sys.stderr)
        return 1
    print("requirements_pinning=pass")
    return 0


if __name__ == "__main__":
    sys.exit(main())
