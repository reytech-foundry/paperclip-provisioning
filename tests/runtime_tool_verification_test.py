#!/usr/bin/env python3
import base64
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "roles/podman_environment/files/verify_runtime_tools.py"
VALIDATOR = ROOT / "roles/podman_environment/files/validate_lock.py"


def invented_tool(name="exampletool", version="2.4.6", path="/usr/local/bin/exampletool"):
    return {
        "name": name,
        "version": version,
        "source_repository": "example-org/example-releases",
        "source_url": f"https://github.com/example-org/example-releases/releases/download/v{version}/{name}-{version}-linux-x64.tar.gz",
        "sha256": "a" * 64,
        "install_path": path,
        "version_check": f"{Path(path).name} --version",
    }


def invented_lock(tools=None, digest=None):
    digest = digest or ("b" * 64)
    return {
        "schema": "paperclip-provisioning-components/v1",
        "release": "v0.0.0",
        "components": {
            "adapter": {
                "runtime_image": {
                    "repository": "ghcr.io/example-org/example-runtime",
                    "tag": "v0.0.0",
                    "digest": f"sha256:{digest}",
                    "platform": "linux/amd64",
                    "tools": tools if tools is not None else [invented_tool()],
                }
            }
        },
    }


class RuntimeToolVerificationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.podman = self.dir / "fake-podman"
        self.state = self.dir / "state.json"
        self.podman.write_text(
            "#!/usr/bin/env python3\n"
            "import json, os, pathlib, sys\n"
            "here = pathlib.Path(sys.argv[0]).resolve().parent\n"
            "with open(here / 'cwd.log', 'a', encoding='utf-8') as log:\n"
            "    log.write(os.getcwd() + '\\n')\n"
            "state = json.loads((here / 'state.json').read_text())\n"
            "args = sys.argv[1:]\n"
            "if args[:2] == ['image', 'inspect']:\n"
            "    print(json.dumps([state['inspect']]))\n"
            "    raise SystemExit(0)\n"
            "if args and args[0] == 'run':\n"
            "    cmd = args[-1]\n"
            "    entry = state['commands'].get(cmd, {'rc': 127, 'output': 'not found'})\n"
            "    print(entry['output'], end='')\n"
            "    raise SystemExit(entry.get('rc', 0))\n"
            "raise SystemExit(99)\n",
            encoding="utf-8",
        )
        self.podman.chmod(0o755)

    def write_state(self, *, digest="b" * 64, commands=None, os_name="linux", arch="amd64"):
        state = {
            "inspect": {
                "Digest": f"sha256:{digest}",
                "Os": os_name,
                "Architecture": arch,
            },
            "commands": commands if commands is not None else {
                "exampletool --version": {"rc": 0, "output": "exampletool 2.4.6\n"},
            },
        }
        self.state.write_text(json.dumps(state), encoding="utf-8")

    def write_lock(self, lock):
        path = self.dir / "components.lock.yml"
        path.write_text(yaml.safe_dump(lock, sort_keys=False), encoding="utf-8")
        return path

    def run_verify(self, lock_path, *extra):
        return subprocess.run(
            [sys.executable, str(VERIFY), str(lock_path), "--podman-bin", str(self.podman), *extra],
            capture_output=True,
            text=True,
        )

    def test_passes_on_matching_digest_and_declared_tool_version(self):
        self.write_state()
        result = self.run_verify(self.write_lock(invented_lock()))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("runtime_tool=exampletool expected=2.4.6 result=ok", result.stdout)
        self.assertIn("runtime_tool_verification=pass", result.stdout)

    def test_fails_closed_on_wrong_deployed_digest(self):
        self.write_state(digest="c" * 64)
        result = self.run_verify(self.write_lock(invented_lock()))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match lock", result.stderr)

    def test_fails_closed_on_wrong_tool_version(self):
        self.write_state(commands={"exampletool --version": {"rc": 0, "output": "exampletool 2.4.5\n"}})
        result = self.run_verify(self.write_lock(invented_lock()))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not report expected version 2.4.6", result.stderr)

    def test_fails_closed_when_version_check_fails(self):
        self.write_state(commands={"exampletool --version": {"rc": 2, "output": "boom\n"}})
        result = self.run_verify(self.write_lock(invented_lock()))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("version check for exampletool failed", result.stderr)

    def test_verifies_environment_config_image_matches_lock(self):
        self.write_state()
        digest = "b" * 64
        lock_path = self.write_lock(invented_lock(digest=digest))
        config = self.dir / "environment-config.json"
        config.write_text(json.dumps({"image": f"ghcr.io/example-org/example-runtime@sha256:{digest}"}), encoding="utf-8")
        ok = self.run_verify(lock_path, "--environment-config", str(config))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        config.write_text(json.dumps({"image": "ghcr.io/example-org/example-runtime@sha256:" + "d" * 64}), encoding="utf-8")
        bad = self.run_verify(lock_path, "--environment-config", str(config))
        self.assertNotEqual(bad.returncode, 0)
        self.assertIn("deployed environment image does not match the lock", bad.stderr)

    def test_future_tool_addition_is_lock_data_only(self):
        self.write_state(commands={
            "exampletool --version": {"rc": 0, "output": "exampletool 2.4.6\n"},
            "fixtureprobe version": {"rc": 0, "output": "fixtureprobe v9.1.2 (offline)\n"},
        })
        tools = [
            invented_tool(),
            invented_tool(name="fixtureprobe", version="9.1.2", path="/opt/fixtureprobe/bin/fixtureprobe"),
        ]
        # version output carries a leading v, as the version matcher allows non-digit boundaries.
        tools[1]["version_check"] = "fixtureprobe version"
        result = self.run_verify(self.write_lock(invented_lock(tools=tools)))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("runtime_tool=fixtureprobe expected=9.1.2 result=ok", result.stdout)
        self.assertIn("runtime_tools_checked=2", result.stdout)

    def test_accepts_lock_b64_input(self):
        self.write_state()
        lock_path = self.write_lock(invented_lock())
        encoded = base64.b64encode(lock_path.read_bytes()).decode()
        result = subprocess.run(
            [sys.executable, str(VERIFY), "--lock-b64", encoded, "--podman-bin", str(self.podman)],
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("runtime_tool_verification=pass", result.stdout)

    def test_invokes_podman_from_world_traversable_working_directory(self):
        self.write_state()
        lock_path = self.write_lock(invented_lock())
        caller_cwd = self.dir / "private-caller-home"
        caller_cwd.mkdir(mode=0o700)
        result = subprocess.run(
            [sys.executable, str(VERIFY), str(lock_path), "--podman-bin", str(self.podman)],
            capture_output=True,
            text=True,
            cwd=str(caller_cwd),
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        cwd_log = self.dir / "cwd.log"
        invocations = cwd_log.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(invocations), 2)
        self.assertEqual(set(invocations), {"/"})


class RuntimeToolLockTests(unittest.TestCase):
    def test_repository_lock_declares_tools_and_drops_old_inventory_path(self):
        lock = yaml.safe_load((ROOT / "components.lock.yml").read_text(encoding="utf-8"))
        runtime = lock["components"]["adapter"]["runtime_image"]
        helper = lock["components"]["helper"]
        self.assertNotIn("helper_inventory_sha256", runtime)
        self.assertNotIn("installed_inventory_sha256", runtime)
        self.assertNotIn("installed_inventory_sha256", helper)
        tools = runtime["tools"]
        self.assertTrue(any(tool["name"] == "ripwire" and tool["version"] == "0.7.3" for tool in tools))
        result = subprocess.run([sys.executable, str(VALIDATOR), str(ROOT / "components.lock.yml")], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_lock_rejects_malformed_tool_declarations(self):
        base = invented_lock()
        cases = [
            lambda d: d["components"]["adapter"]["runtime_image"].update(tools=[]),
            lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(version="latest"),
            lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(version_check="other --version"),
            lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(install_path="../bin/exampletool"),
            lambda d: d["components"]["adapter"]["runtime_image"]["tools"][0].update(source_url="https://example.com/exampletool.tar.gz"),
            lambda d: d["components"]["adapter"]["runtime_image"].update(tools=[invented_tool(), invented_tool()]),
        ]
        with tempfile.TemporaryDirectory() as td:
            for index, mutate in enumerate(cases):
                lock = copy.deepcopy(base)
                mutate(lock)
                path = Path(td) / f"lock-{index}.yml"
                path.write_text(yaml.safe_dump(lock, sort_keys=False), encoding="utf-8")
                result = subprocess.run([sys.executable, str(VALIDATOR), str(path)], capture_output=True, text=True)
                self.assertNotEqual(result.returncode, 0, f"tamper case {index} unexpectedly passed")

    def test_pre_tool_helper_inventory_verification_is_removed_from_playbooks(self):
        role = (ROOT / "roles/podman_environment/tasks/main.yml").read_text(encoding="utf-8")
        playbook = (ROOT / "playbooks/verify.yml").read_text(encoding="utf-8")
        self.assertNotIn("helper inventory inside the runtime image", role)
        self.assertNotIn("installed_inventory_sha256", role)
        self.assertIn("verify_runtime_tools.py", role)
        self.assertIn("verify_runtime_tools.py", playbook)
        self.assertIn("--lock-b64 {{ verify_components_lock_b64 }}", playbook)

if __name__ == "__main__":
    unittest.main()
