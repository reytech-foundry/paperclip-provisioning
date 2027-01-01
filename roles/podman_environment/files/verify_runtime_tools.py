#!/usr/bin/env python3
"""Verify the deployed runtime image digest and declared runtime tool versions."""
import argparse
import base64
import json
import pwd
import re
import subprocess
import sys

import yaml


def fail(message):
    print("runtime_tool_verification=fail " + message, file=sys.stderr)
    sys.exit(2)


def load_lock(path, lock_b64):
    if (path is None) == (lock_b64 is None):
        fail("provide exactly one lock path or --lock-b64")
    if lock_b64 is not None:
        try:
            raw = base64.b64decode(lock_b64, validate=True).decode("utf-8")
        except Exception:
            fail("lock base64 is malformed")
    else:
        try:
            with open(path, encoding="utf-8") as fh:
                raw = fh.read()
        except OSError:
            fail("lock file is unreadable")
    try:
        lock = yaml.safe_load(raw)
    except yaml.YAMLError:
        fail("lock is not valid YAML")
    if not isinstance(lock, dict):
        fail("lock must be a mapping")
    return lock


def podman_command(podman_bin, service_user):
    if not service_user:
        return [podman_bin]
    try:
        user = pwd.getpwnam(service_user)
    except KeyError:
        fail(f"service user not found: {service_user}")
    return [
        "sudo",
        "-u",
        service_user,
        "-H",
        "env",
        f"XDG_RUNTIME_DIR=/run/user/{user.pw_uid}",
        f"HOME={user.pw_dir}",
        podman_bin,
    ]


PODMAN_WORKING_DIRECTORY = "/"


def run(argv, timeout=180):
    try:
        result = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout,
            cwd=PODMAN_WORKING_DIRECTORY,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"command failed to run: {' '.join(argv)}: {exc}")
    return result


def version_matches(output, version):
    pattern = r"(^|[^0-9.])" + re.escape(str(version)) + r"([^0-9.]|$)"
    return re.search(pattern, str(output)) is not None


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("lock", nargs="?")
    parser.add_argument("--lock-b64")
    parser.add_argument("--podman-bin", default="/usr/bin/podman")
    parser.add_argument("--service-user", default="")
    parser.add_argument("--environment-config", default="")
    args = parser.parse_args()

    lock = load_lock(args.lock, args.lock_b64)
    try:
        runtime = lock["components"]["adapter"]["runtime_image"]
        digest = runtime["digest"]
        repository = runtime["repository"]
        platform = runtime["platform"]
        tools = runtime["tools"]
    except (KeyError, TypeError):
        fail("lock is missing runtime image or tool declarations")
    if not isinstance(tools, list) or not tools:
        fail("lock declares no runtime tools")
    if platform != "linux/amd64":
        fail(f"unsupported runtime image platform in lock: {platform}")
    expected_ref = f"{repository}@{digest}"

    if args.environment_config:
        try:
            with open(args.environment_config, encoding="utf-8") as fh:
                config = json.load(fh)
        except Exception as exc:
            fail(f"deployed environment config is unreadable: {exc}")
        if not isinstance(config, dict) or config.get("image") != expected_ref:
            fail(
                "deployed environment image does not match the lock: "
                f"{config.get('image') if isinstance(config, dict) else config}"
            )

    base = podman_command(args.podman_bin, args.service_user)

    inspected = run(base + ["image", "inspect", expected_ref])
    if inspected.returncode != 0:
        fail(f"could not inspect the deployed runtime image: {(inspected.stderr or inspected.stdout).strip()}")
    try:
        metadata = json.loads(inspected.stdout)
        image = metadata[0] if isinstance(metadata, list) else metadata
    except Exception as exc:
        fail(f"runtime image inspect output is not valid JSON: {exc}")
    if not isinstance(image, dict):
        fail("runtime image inspect output is not an image object")
    if image.get("Digest") != digest:
        fail(f"deployed image digest {image.get('Digest')} does not match lock {digest}")
    if image.get("Os") != "linux" or image.get("Architecture") != "amd64":
        fail(
            "deployed image platform "
            f"{image.get('Os')}/{image.get('Architecture')} does not match linux/amd64"
        )

    for index, tool in enumerate(tools):
        if not isinstance(tool, dict):
            fail(f"lock runtime tool at index {index} is not a mapping")
        name = tool.get("name")
        version = tool.get("version")
        check = tool.get("version_check")
        if not all(isinstance(value, str) and value for value in (name, version, check)):
            fail(f"lock runtime tool at index {index} is missing name, version or version_check")
        result = run(base + ["run", "--rm", "--network", "none", expected_ref, "sh", "-c", check])
        output = f"{result.stdout or ''}{result.stderr or ''}".strip()
        if result.returncode != 0:
            fail(f"version check for {name} failed in the deployed image (exit {result.returncode}): {output}")
        if not version_matches(output, version):
            fail(f"tool {name} does not report expected version {version} in the deployed image: {output}")
        print(f"runtime_tool={name} expected={version} result=ok")

    print(f"runtime_tools_checked={len(tools)}")
    print("runtime_tool_verification=pass")


if __name__ == "__main__":
    main()
