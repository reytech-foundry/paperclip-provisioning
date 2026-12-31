# Paperclip Provisioning

Single-installation provisioning for Paperclip with the released rootless
Podman environment adapter and the released signed-JWT helper. One command
installs and configures Paperclip, Keycloak, Agentgateway, the adapter plugin,
the default Podman environment, and optional initial agent enrollment.

## Platform

The first public target is **Ubuntu 24.04 amd64 only**, with cgroup v2, rootless
Podman + crun, and subuid/subgid ranges managed by the installer. Distribution
is a Git clone or tagged `tar.gz` with pinned `requirements/collections.yml`,
`requirements/roles.yml` and `requirements/python.txt`. Fresh public history
starts at `v1.0.0`. MIT is the only license.

## Prerequisites

- Ubuntu 24.04 amd64 target host reachable over SSH with sudo.
- Controller host on Ubuntu 24.04 with Python 3.12+, `python3-venv`, `Git`
  and `openssl` (`sudo apt-get update && sudo apt-get install -y python3-venv git openssl`).
- Ansible installed from `requirements/python.txt` inside the virtualenv.
- DNS records for the Paperclip, Keycloak and Agentgateway domains.
- DNS/HTTP port 80 reachable for the ACME webroot challenge.
- The playbook installs pinned `cosign` v2.5.2 (SHA-256
  `bcfeae05557a9f313ee4392d2f335d0ff69ebbfd232019e3736fb04999fe1734`
  verified) to `/usr/local/bin/cosign` on the target; no manual cosign
  installation is required. This pin matches the legacy `.sig`/`.att` runtime
  image signature format produced by the adapter release pipeline. If you
  install it manually instead, use the official `cosign-linux-amd64` asset from
  the `sigstore/cosign` `v2.5.2` release and verify its SHA-256 before placing
  it at `/usr/local/bin/cosign`.

## Quick start

> **Warning:** the default `letsencrypt_environment: staging` issues Let's
> Encrypt **staging** certificates that are **not publicly trusted** by
> browsers or normal clients. Use `letsencrypt_environment: production` for a
> publicly trusted certificate. Staging certificate authorities are never
> installed into system trust.

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install -r requirements/python.txt
ansible-galaxy collection install --no-deps -r requirements/collections.yml
ansible-galaxy role install --no-deps -r requirements/roles.yml
cp inventory.example.yml inventory.yml
cp vault.example.yml vault.yml
ansible-vault encrypt vault.yml
ansible-playbook -i inventory.yml --ask-vault-pass playbooks/install.yml
ansible-playbook -i inventory.yml --ask-vault-pass playbooks/verify.yml
```

The pinned collections install into the default user collection path
(`~/.ansible/collections`) because `ansible.cfg` does not set a
project-relative `collections_path`. This keeps them visible to delegated
`localhost` tasks (for example the nginx role validation running from `/tmp`)
regardless of the current working directory. Do not relocate collections to a
project-relative directory.

Ansible dependencies are Git-pinned: each collection and role in
`requirements/` installs from its exact HTTPS upstream repository at a full
commit SHA, and both install commands use `--no-deps` so no Galaxy server is
contacted. `fedora.linux_system_roles` is intentionally omitted as an unused
metadata-only dependency. To bump a pin deliberately, update its repository
URL/commit and tag comment in the requirements file, then run
`sh tests/run-host-free.sh`; the requirements regression test rejects any
non-Git, Galaxy-hosted or non-full-commit pin and any install command missing
`--no-deps`.

Edit `inventory.yml` (ignored) with real domains, SSH host/user/key option and
TLS email. The tracked verification public keys under `release/` are staged
automatically; canonical release assets are used by default, or set the
documented mirror variables to an approved mirror. Generate each required vault
value once with `openssl rand -hex 32` (and `openssl rand -hex 8` for the
16-hex salt), then encrypt `vault.yml`. Never put command substitution in YAML.
Never place an SSH private key in either file. Verification requires at least
one declared `initial_agents` entry so declared-agent binding is checked
non-vacuously.

## Required configuration

Model routing (inventory-declared exact aliases, convention-resolved gateway-only credentials, generic multi-alias grants and deny-by-default extension) is documented in `docs/model-routing-registry.yml` and the `docs/model-routing-*.md` guides. Adding a model or provider edits only `inventory.yml` and the convention-named `vault.yml` value; agent content, skills, instruction markers, runtime tools and review governance are configured through the generic `inventory.yml` inputs described in `docs/configuration.md`.

See `docs/configuration.md` for the complete neutral inventory/vault reference,
`docs/verification.md` and `docs/troubleshooting.md` for checks and failure
examples, and `docs/glossary.md` plus `docs/adr/` for domain terms and decisions.
Required inputs include host/SSH details, Paperclip/Keycloak/Agentgateway
domains, Let's Encrypt email, neutral realm/admin user names, safe ports,
`podman_network_mode: none`, empty egress allowlist, and empty initial agent
enrollment by default. Optional feature inputs are required only when enabled.

## Minimal installation

`playbooks/install.yml` is the only installation entry point. It installs
Paperclip, Keycloak, Agentgateway, the released adapter plugin and the runtime
image's helper. No follow-up component installer or manual component
configuration is needed. The helper runs inside the adapter image; there is no
second host helper installation.

## Podman-only execution and host absence

The company and every declared agent explicitly select the rootless Podman
environment. The runtime image is verified with cosign, pulled only by digest
into the service user's rootless Podman store, and used to create and probe the
default environment. No host OpenCode executable/package/configuration and no
OpenDesign service/configuration exist.

## Verification

`playbooks/verify.yml` is read-only. It checks all three products, the adapter
plugin and default environment, explicit Podman defaults, TLS validation
(test-only client trust in staging, normal public chain in production), and
the absence of host OpenCode/OpenDesign.

## Idempotence

Re-running `playbooks/install.yml` reuses valid certificates, existing
versioned directories, keypairs and installed state instead of reissuing or
recreating them. Drift is reported or corrected rather than hidden.

## Optional features

Structure-only company import/export, skills import, instruction-marker
verification, declared runtime tools, Agentgateway UI, DNS ACME, restricted
egress, model providers, review governance and MCP targets are optional and
disabled by default. Restricted egress is an
explicit opt-in that also requires `restricted_egress_enabled: true`; see
`docs/configuration.md` for the complete provider/helper configuration and
`docs/components.md` for the strict token-expiry boundary.
