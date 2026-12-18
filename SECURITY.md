# Security Policy

## Supported versions

Security fixes are provided for the latest `v1.x` release.

## Reporting a vulnerability

Report vulnerabilities through the repository's private security advisory
channel. Do not open a public issue for a suspected vulnerability. Include a
concise description, affected component, reproduction if available, and any
impact assessment. Do not include live credentials, private keys, tokens or
vault contents in a report.

## Security model

- Rootless Podman is preferred; the runtime socket is never exposed to agents.
- Mounts and privileges are declarative and restricted. Workloads receive no
  host bind mount other than the adapter-owned per-agent read-only config and
  key trees.
- The installer never enables an unauthenticated gateway fallback, never
  installs staging certificate authorities into system trust, and never copies
  client secrets for agent authentication.

## Disclosure

We will acknowledge a report within five business days and coordinate a fix
and disclosure timeline with the reporter.
