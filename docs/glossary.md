# Glossary

- **Inventory ownership** — tenant-specific infrastructure, realms, roles,
  agents, model aliases, providers, grants, instruction assertions, skills
  sources, tool expectations and policy requirements live in `inventory.yml`.
  No tenant value is hardcoded in role defaults, templates or playbooks.
- **Export package ownership** — agent definitions, managed instruction
  bundles and skill definitions come from a pinned structure-only package
  supplied by an operator-selected repository and ref. The package contains no
  projects, goals, issues, tasks, comments, runs, activity, budgets, memory,
  history or secret values, and the target company name is chosen by the
  operator at import.
- **Convention over mapping** — a gateway env var name maps to the vault
  variable `lowercase(env_name)`: `EXAMPLE_API_KEY` resolves to
  `example_api_key`. The same rule applies to LLM alias `api_key_env` and MCP
  target `token_env`. An explicit override map exists only for non-conforming
  exceptions; missing or empty resolved values fail closed before any host
  change.
- **Execution role** — the realm role named by a realm's `execution_role`.
  Every agent assigned to that realm must include it. Keycloak issues it in
  `realm_access.roles`, the helper requires it in Profile-A tokens, and
  Agentgateway requires it together with the realm issuer and agent client ID.
- **Executor role** — the realm execution role used by ordinary enrolled
  agents (the default name is `executor`). It authorizes the MCP Profile-A path
  and the generated `default` model grant unless the identity retains or is
  excluded by a registered specialized model role.
- **Specialized model role** — a realm role registered in one or more model
  grant matrix entries to authorize exact managed model aliases. It grants no
  MCP tools, may authorize multiple aliases, and its presence excludes the
  identity from the generated `default` grant in that realm unless a grant
  sets `default_access: retain`.
- **Realm assignment** — an agent's single Keycloak realm, its one fixed MCP
  service target in that realm, and the realm roles assigned to it. An agent
  appears once across the whole inventory; role and target names may repeat in
  another realm because the issuer binds them apart. One fixed MCP target per
  agent is a known residual limit.
- **Role-derived tool grant** — the union of `{target, tool, permission}` rules
  attached to the realm roles assigned to an agent. Adding or removing an
  assigned role adds or revokes its rules and permissions after reprovisioning.
  Role grants affect MCP tool permissions only; they never select a model,
  model route or provider.
- **Model grant matrix** — the deny-by-default `llm.model_grants` inventory
  entries. Each entry binds one realm, one exact non-`default` managed model
  alias, a specialized model role and explicitly listed per-agent Keycloak
  client IDs, with optional `default_access: retain | revoke` (default
  `revoke`). A client may appear in any number of grants and a specialized role
  may authorize multiple aliases. A role name, job title or convention alone
  grants nothing; the generated `default` grant lists enrolled clients that
  hold the realm execution role and no excluded specialized model role unless
  retained.
- **Authorized aliases** — the normalized set of exact model aliases an
  identity may select: every alias granted to its client plus `default` when
  retained. Only this set is staged into the identity's OpenCode config and
  accepted by the adapter.
- **Selected alias** — the identity's default model selection, normalized
  fail-closed: `default` when authorized, otherwise its single authorized
  alias; multiple specialized aliases without `default` is ambiguous and
  rejected. Per-task/per-agent overrides may switch only among the identity's
  authorized aliases.
- **Managed model alias** — an exact public model name selected as
  `agentgateway/<alias>`. Each alias is declared in `inventory.yml`
  `agentgateway_llm_models` and maps to one exact gateway provider route and
  upstream model with no wildcard, arbitrary upstream model ID, virtual model
  or automatic provider fallback.
- **Allowed gateway path** — an exact request path the client and gateway may
  use for an approved model path (initially model discovery and Chat
  Completions under the configured `/v1` API), declared by
  `agentgateway_llm_allowed_paths`. Prefix forwarding, redirects and any
  unlisted path fail closed before a provider call.
- **LLM scope** — the optional Keycloak `llm.infer` client scope with
  `include.in.token.scope: "true"` and no MCP service-audience, namespace,
  target or tool-permission mapper. It is attached to each per-agent client
  only when the LLM feature is enabled.
- **MCP Profile-A** — the MCP token profile: `scope` is exactly the agent's
  target scope, `aud` contains the gateway and fixed service audiences, the
  signed namespace carries agent/target/permission claims, the realm execution
  role is present and lifetime is at most 120 seconds. Its service-audience
  and namespace mappers live in the optional MCP target client scope, while the
  gateway-audience and realm-role mappers stay on the per-agent client.
- **LLM token profile** — the separate single-purpose LLM token: `scope` is
  exactly `llm.infer`, `aud` contains only the gateway audience (as a scalar
  string or one-element array, matching Keycloak's single-audience encoding)
  with no MCP service audience, the per-agent `azp`, issuer, subject, `jti` and
  temporal claims are valid, the execution role is present, and specialized
  roles appear only for explicitly granted identities with no MCP
  namespace/target/permission claim. A combined-scope token matches neither
  profile and is rejected by both paths.
- **Per-alias authorization map** — the generic helper contract
  `llm.aliases.<alias>.requiredRoles/forbiddenRoles` rendered from the
  normalized grant matrix. The helper validates the exact requested alias
  before any provider request; unknown or unconfigured aliases fail closed.
- **Gateway provider credential** — an upstream provider secret resolved by
  convention from an alias `api_key_env` (or explicit override) and mapped only
  into Agentgateway's protected environment. It never enters OpenCode
  configuration, sandbox mounts, process arguments, logs, documents or
  evidence, and the upstream provider never receives the Keycloak JWT.
- **Structure-only company export** — the pinned export package consumed by
  `company_export_*` inventory inputs: minimal company skeleton, agent
  definitions/instruction bundles and skill definitions only. Packages with
  projects, goals, issues, tasks, comments, runs, activity, budgets, memory,
  other history/content or unrebindable secrets are rejected before apply.
  Import previews then applies through the safe company import API with the
  operator-chosen `company_export_company_name`; collision policy is
  `skip` or `rename`, never `replace`, and reruns are idempotent.
- **Skill library** — the inventory-declared skills source URL, pinned ref,
  expected count and attachment selection (`all` or explicit agent keys). Import
  requires the exact source/ref and count, attaches to selected agents while
  preserving existing desired skills, and fails closed on mismatch.
- **Instruction-bundle verification** — inventory-declared required/forbidden
  marker assertions checked against imported agent instruction bundles, scoped
  to all agents, roles or explicit agent keys. An every-agent assertion
  requires a marker (for example the shared ripwire usage directive) in every
  agent's bundle; no rule text or agent name is hardcoded in provisioning code.
- **Runtime tool manifest** — the pinned declaration consumed by the runtime
  image build listing each tool's name, version, source URL, SHA-256, install
  path and version-check command. Adding a tool is a manifest entry and image
  release, not a Dockerfile/code change.
- **Tool-release promotion pipeline** — the manifest-driven pipeline triggered
  by upstream release dispatch, scheduled check or manual dispatch that verifies
  source repository, plain version tag, release asset, checksum and version,
  updates the pinned tool entry and opens or updates exactly one reviewed
  `fix(tool): sync <tool> <version>` PR per tool. No auto-merge and no automatic
  image release; the existing runtime image publish workflow builds after
  merge.
- **Shared rules and ripwire directive** — shared rules live in managed agent
  instruction bundles (or a referenced shared rules file). The ripwire usage
  directive is required in every agent's instructions and asserted by an
  every-agent instruction marker.
- **Review governance** — distinct inventory-declared review and write
  identities use separate MCP targets, service targets, roles, per-agent
  target bindings and convention-named vault tokens. Verification fails closed
  unless review roles hold no commit/push/review-approval-free write tools,
  write roles hold no approval tool, and inventory-declared branch
  protection/ruleset requirements are satisfied. GitHub plan limits may force
  a documented operator workaround as residual risk.
