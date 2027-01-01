# Contributing

## Scope

This repository delivers the public single-installation provisioning release.
Changes must keep `playbooks/install.yml` as the only installation entry point
and `playbooks/verify.yml` read-only.

## Local checks

Run the host-independent suite from a clean clone on a supported machine:

```sh
sudo apt-get update && sudo apt-get install -y python3-venv git
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements/python.txt
ansible-galaxy collection install --no-deps -r requirements/collections.yml
ansible-galaxy role install --no-deps -r requirements/roles.yml
sh tests/run-host-free.sh
```

`requirements/collections.yml` and `requirements/roles.yml` are pinned to exact
Git repositories and full commit SHAs and must always be installed with
`--no-deps`; no Galaxy server is used. To bump a dependency deliberately,
update its URL/commit and tag comment in the requirements file and run
`sh tests/run-host-free.sh`, which fails on any non-Git, Galaxy-hosted or
non-full-commit pin or any install command missing `--no-deps`.

CI runs the same host-free checks and never claims to substitute for the
qualified clean-VM gate. Qualification runs are performed only on the approved
remote target described in `docs/ci.md`.

## Pull requests

- Complete the public-repository hygiene checklist in `.github/pull_request_template.md`.
- Keep secrets out of commits, logs, fixtures and tests; use invented placeholders only.
- The CI publication gate evaluates proposed commits and touched files against generic secret patterns and built-in tenant-reference rules (non-placeholder email addresses, same-owner private repository URLs, internal hostname URLs, and non-example inventory or export paths) and fails closed; issue identifiers may appear in commit messages and comments.
- Add or update tests for behavior changes.
- Pin every dependency and action by full version or commit SHA.
- Do not change `components.lock.yml` except to record a reviewed, tested release.
