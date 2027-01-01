#!/usr/bin/env python3
"""Acceptance tests for current-tree and proposed-change publication scans (REYA-589)."""
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TREE_SCAN = ROOT / "scripts" / "publication_tree_scan.py"
GATE = ROOT / "scripts" / "publication_gate.py"
TEST_REPOSITORY = "example-org/public-example"


def fake_token():
    return "ghp" + "_" + "A" * 36


def fake_private_key():
    return "\n".join(
        [
            "-----BEGIN " + "PRIVATE KEY-----",
            "A" * 64,
            "-----END " + "PRIVATE KEY-----",
        ]
    )


def invented_tenant_token():
    return "-".join(["acme", "tenant", "marker"])


def invented_tenant_email():
    return "tenant" + "-" + "marker@" + ".".join(["mail", "nonexample"])


def git(repo, *args):
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip()


class Repo:
    def __init__(self):
        self.path = Path(tempfile.mkdtemp(prefix="publication-scan-"))
        git(self.path, "init", "-q", "-b", "main")
        git(self.path, "config", "user.email", "author@example.test")
        git(self.path, "config", "user.name", "Example Author")

    def commit(self, message, files):
        for rel, content in files.items():
            target = self.path / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        git(self.path, "add", "-A")
        git(self.path, "commit", "-q", "-m", message)
        return git(self.path, "rev-parse", "HEAD")

    def tree_scan(self, env_extra=None):
        env = {key: value for key, value in os.environ.items() if key not in ("PUBLICATION_TENANT_DENYLIST", "PUBLICATION_TENANT_DENYLIST_FILE")}
        env.update(env_extra or {})
        return subprocess.run(
            [sys.executable, str(TREE_SCAN), "--root", str(self.path)],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def gate(self, base, head):
        env = dict(os.environ)
        env["GITHUB_REPOSITORY"] = TEST_REPOSITORY
        return subprocess.run(
            [sys.executable, str(GATE), "--root", str(self.path), "--base", base, "--head", head],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def cleanup(self):
        shutil.rmtree(self.path, ignore_errors=True)


def output(result):
    return result.stdout + result.stderr


def test_current_tree_clean_fixture_passes_with_invented_values():
    repo = Repo()
    try:
        repo.commit(
            "chore: invented fixture (REYA-589)",
            {
                "README.md": "# Invented example\nContact: operator@example.com\n",
                "docs/notes.md": "Repo: https://github.com/example-org/public-example\n",
            },
        )
        result = repo.tree_scan()
        assert result.returncode == 0, output(result)
        assert "publication_tree_scan=pass" in output(result)
        assert "denylist_entries=0" in output(result)
    finally:
        repo.cleanup()


def test_current_tree_secret_fails_without_echoing_value():
    repo = Repo()
    try:
        token = fake_token()
        key = fake_private_key()
        repo.commit("docs: add example config", {"config.txt": f"value = {token}\n{key}\n"})
        result = repo.tree_scan()
        text = output(result)
        assert result.returncode == 1, text
        assert "github-token" in text
        assert "private-key-block" in text
        assert token not in text
        assert "A" * 64 not in text
    finally:
        repo.cleanup()


def test_current_tree_tenant_scan_uses_out_of_band_denylist_only():
    repo = Repo()
    try:
        marker = invented_tenant_token()
        repo.commit("docs: tenant reference", {"docs/notes.md": f"Installation {marker}.\n"})
        clean = repo.tree_scan()
        assert clean.returncode == 0, output(clean)
        injected = repo.tree_scan({"PUBLICATION_TENANT_DENYLIST": marker})
        text = output(injected)
        assert injected.returncode == 1, text
        assert "tenant-denylist" in text
        assert marker not in text
        assert "denylist_entries=1" not in text

        denylist_file = repo.path / "operator-denylist.txt"
        denylist_file.write_text(marker + "\n", encoding="utf-8")
        from_file = repo.tree_scan({"PUBLICATION_TENANT_DENYLIST_FILE": str(denylist_file)})
        assert from_file.returncode == 1, output(from_file)
        assert "tenant-denylist" in output(from_file)
    finally:
        repo.cleanup()


def test_current_tree_ignores_old_git_history_and_redacts_sensitive_paths():
    repo = Repo()
    try:
        token = fake_token()
        marker = invented_tenant_token()
        repo.commit("chore: legacy", {"legacy.txt": f"{token}\n{marker}\n"})
        repo.commit("docs: clean current tree", {"legacy.txt": "clean placeholder\n"})
        result = repo.tree_scan({"PUBLICATION_TENANT_DENYLIST": marker})
        assert result.returncode == 0, output(result)

        repo.commit("docs: sensitive path", {f"docs/{token}.txt": "clean placeholder\n"})
        secret_path = repo.tree_scan()
        text = output(secret_path)
        assert secret_path.returncode == 1, text
        assert "github-token" in text
        assert "path-sha256:" in text
        assert token not in text

        repo.commit("docs: tenant path", {f"docs/{marker}/notes.md": "clean placeholder\n"})
        tenant_path = repo.tree_scan({"PUBLICATION_TENANT_DENYLIST": marker})
        text = output(tenant_path)
        assert tenant_path.returncode == 1, text
        assert "tenant-denylist" in text
        assert "path-sha256:" in text
        assert marker not in text
    finally:
        repo.cleanup()


def test_proposed_change_gate_passes_clean_fails_secret_and_tenant_fixtures():
    repo = Repo()
    try:
        base = repo.commit("chore: base", {"README.md": "# Invented example\n"})
        clean = repo.commit(
            "docs: clean invented change (REYA-589)",
            {"docs/added.md": "Placeholder: operator@example.com\nIssue REYA-589\n"},
        )
        passed = repo.gate(base, clean)
        assert passed.returncode == 0, output(passed)
        assert "publication_gate=pass" in output(passed)

        token = fake_token()
        secret_head = repo.commit("docs: injected secret", {"docs/secret.txt": f"value = {token}\n"})
        secret_result = repo.gate(clean, secret_head)
        assert secret_result.returncode == 1, output(secret_result)
        assert "github-token" in output(secret_result)
        assert token not in output(secret_result)

        git(repo.path, "checkout", "-q", clean)
        email = invented_tenant_email()
        tenant_head = repo.commit("docs: injected tenant", {"docs/tenant.md": f"Contact {email}\n"})
        tenant_result = repo.gate(clean, tenant_head)
        text = output(tenant_result)
        assert tenant_result.returncode == 1, text
        assert "tenant-email" in text
        assert email not in text
    finally:
        repo.cleanup()


def main():
    tests = [
        test_current_tree_clean_fixture_passes_with_invented_values,
        test_current_tree_secret_fails_without_echoing_value,
        test_current_tree_tenant_scan_uses_out_of_band_denylist_only,
        test_current_tree_ignores_old_git_history_and_redacts_sensitive_paths,
        test_proposed_change_gate_passes_clean_fails_secret_and_tenant_fixtures,
    ]
    for test in tests:
        test()
        print("PASS", test.__name__)
    print("publication_tree_scan_test=pass")


if __name__ == "__main__":
    main()
