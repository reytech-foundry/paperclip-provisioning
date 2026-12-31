#!/usr/bin/env python3
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
GATE = ROOT / "scripts" / "publication_gate.py"


def fake_github_token():
    return ["ghp", "A" * 36][0] + "_" + "A" * 36


def fake_private_key():
    return "\n".join(
        [
            "-----BEGIN " + "PRIVATE KEY-----",
            "A" * 64,
            "-----END " + "PRIVATE KEY-----",
        ]
    )


def invented_tenant():
    return "-".join(["zephyr", "tenant", "marker", "4f8a"])


def invented_marker():
    return "-".join(["invented", "tenant", "marker"])


def other_invented_term():
    return "-".join(["other", "invented", "term"])


class PublicationGateTest(unittest.TestCase):
    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="publication-gate-"))
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "author@example.test")
        self.git("config", "user.name", "Example Author")

    def tearDown(self):
        shutil.rmtree(self.repo, ignore_errors=True)

    def git(self, *args):
        result = subprocess.run(
            ["git", "-C", str(self.repo), *args],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def commit(self, message, files):
        for rel, content in files.items():
            path = self.repo / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)
        return self.git("rev-parse", "HEAD")

    def run_gate(self, base, head, denylist):
        env = {key: value for key, value in os.environ.items() if key != "PUBLICATION_DENYLIST"}
        if denylist is not None:
            env["PUBLICATION_DENYLIST"] = denylist
        return subprocess.run(
            [sys.executable, str(GATE), "--root", str(self.repo), "--base", base, "--head", head],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )

    def output(self, result):
        return result.stdout + result.stderr

    def test_clean_change_passes_and_issue_ids_are_allowed(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        head = self.commit(
            "docs: add invented example (REYA-591)",
            {"docs/notes.md": "Placeholder project: example-org\nIssue REYA-591\n"},
        )
        result = self.run_gate(base, head, invented_marker() + "\n" + other_invented_term())
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("publication_gate=pass", self.output(result))

    def test_secret_in_proposed_change_fails_without_echoing_value(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        token = fake_github_token()
        key = fake_private_key()
        head = self.commit("docs: add config", {"config.txt": f"value = {token}\n{key}\n"})
        result = self.run_gate(base, head, invented_marker())
        self.assertEqual(result.returncode, 1, self.output(result))
        text = self.output(result)
        self.assertIn("github-token", text)
        self.assertIn("private-key-block", text)
        self.assertNotIn(token, text)
        self.assertNotIn("A" * 64, text)

    def test_tenant_reference_fails_without_echoing_denylist(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        tenant = invented_tenant()
        head = self.commit("docs: add contact", {"docs/contact.md": f"Contact {tenant} for access.\n"})
        result = self.run_gate(base, head, f"{tenant}\nanother-invented-term")
        self.assertEqual(result.returncode, 1, self.output(result))
        text = self.output(result)
        self.assertIn("tenant-denylist", text)
        self.assertNotIn(tenant, text)

    def test_missing_or_empty_denylist_fails_closed(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        head = self.commit("docs: clean", {"docs/notes.md": "clean placeholder\n"})
        for denylist in (None, "", "   \n", "# comment only\n"):
            result = self.run_gate(base, head, denylist)
            self.assertEqual(result.returncode, 2, self.output(result))
            self.assertIn("PUBLICATION_DENYLIST", self.output(result))

    def test_commit_introducing_secret_then_removing_it_fails(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        token = fake_github_token()
        self.commit("docs: add token", {"leak.txt": f"{token}\n"})
        head = self.commit("docs: remove token", {"leak.txt": "clean placeholder\n"})
        result = self.run_gate(base, head, invented_marker())
        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn("github-token", self.output(result))
        self.assertNotIn(token, self.output(result))

    def test_existing_history_is_not_scanned(self):
        token = fake_github_token()
        tenant = invented_tenant()
        base = self.commit("chore: legacy", {"legacy.txt": f"{token}\n{tenant}\n"})
        head = self.commit("docs: clean addition", {"docs/notes.md": "clean placeholder\n"})
        result = self.run_gate(base, head, tenant)
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("publication_gate=pass", self.output(result))

    def test_touched_file_content_is_scanned(self):
        tenant = invented_tenant()
        base = self.commit("chore: base", {"notes.txt": f"Old line: {tenant}\n"})
        head = self.commit("docs: append clean line", {"notes.txt": f"Old line: {tenant}\nNew line: clean\n"})
        result = self.run_gate(base, head, tenant)
        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn("tenant-denylist", self.output(result))
        self.assertNotIn(tenant, self.output(result))

    def test_commit_message_tenant_reference_fails(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        tenant = invented_tenant()
        head = self.commit(f"docs: mention {tenant}", {"docs/notes.md": "clean placeholder\n"})
        result = self.run_gate(base, head, tenant)
        self.assertEqual(result.returncode, 1, self.output(result))
        self.assertIn("tenant-denylist", self.output(result))
        self.assertNotIn(tenant, self.output(result))

    def test_denylist_term_in_path_is_redacted_from_output(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        tenant = invented_tenant()
        head = self.commit(
            "docs: add nested notes",
            {f"docs/{tenant}/notes.md": "clean placeholder\n"},
        )
        result = self.run_gate(base, head, tenant)
        self.assertEqual(result.returncode, 1, self.output(result))
        text = self.output(result)
        self.assertIn("tenant-denylist", text)
        self.assertIn("path-sha256:", text)
        self.assertNotIn(tenant, text)

    def test_secret_in_path_fails_without_echoing_value(self):
        base = self.commit("chore: base", {"README.md": "# Example\n"})
        token = fake_github_token()
        head = self.commit(
            "docs: add file with unusual name",
            {f"docs/{token}.txt": "clean placeholder\n"},
        )
        result = self.run_gate(base, head, invented_marker())
        self.assertEqual(result.returncode, 1, self.output(result))
        text = self.output(result)
        self.assertIn("github-token", text)
        self.assertIn("path-sha256:", text)
        self.assertNotIn(token, text)

    def test_merge_commit_does_not_scan_already_merged_base_content(self):
        root = self.commit("chore: base", {"README.md": "# Example\n"})
        self.git("checkout", "-q", "-b", "feature")
        self.commit("docs: clean feature note", {"docs/notes.md": "clean placeholder\n"})
        self.git("checkout", "-q", "main")
        token = fake_github_token()
        base = self.commit("chore: legacy base content", {"legacy.txt": f"{token}\n"})
        self.git("checkout", "-q", "feature")
        self.git("merge", "--no-ff", "-m", "Merge main into feature", "main")
        head = self.git("rev-parse", "HEAD")
        self.assertNotEqual(root, base)
        result = self.run_gate(base, head, invented_marker())
        self.assertEqual(result.returncode, 0, self.output(result))
        self.assertIn("publication_gate=pass", self.output(result))


if __name__ == "__main__":
    unittest.main()
