# Contributing

## Scope

This repository delivers the public single-installation provisioning release.
Changes must keep `playbooks/install.yml` as the only installation entry point
and `playbooks/verify.yml` read-only.

## Local checks

Run the host-independent suite from a clean clone on a supported machine:

```sh
sudo apt-get update && sudo apt-get install -y python3-venv
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements/python.txt
ansible-galaxy collection install -r requirements/collections.yml
ansible-galaxy role install -r requirements/roles.yml
sh tests/run-host-free.sh
```

CI runs the same host-free checks and never claims to substitute for the
qualified clean-VM gate. Qualification runs are performed only on the approved
remote target described in `docs/ci.md`.

## Pull requests

- Keep secrets out of commits, logs, fixtures and tests.
- Add or update tests for behavior changes.
- Pin every dependency and action by full version or commit SHA.
- Do not change `components.lock.yml` except to record a reviewed, tested release.
