## Summary

Describe the change and the problem it solves.

## Public repository hygiene checklist

- [ ] No credentials, tokens, private keys, vault contents or secret values are added; fixtures use invented placeholders only.
- [ ] No references to a private installation or tenant are added: no company or installation names, hosts or domains, email addresses, agent names or slugs, project names, private repository URLs, or real inventory/export content.
- [ ] New documentation, examples, tests and fixtures use invented placeholder names only.
- [ ] Issue identifiers (for example `REYA-123`) are allowed in commit messages, comments and documentation.
- [ ] The CI publication gate ran with the operator-supplied `PUBLICATION_DENYLIST` secret and passed; findings never print matched values.
- [ ] The change applies forward only: no git-history scan, history rewrite, force push or retroactive edit of already-merged content is included.
- [ ] Tests or offline checks cover the behavior change, and any dependency or action pin uses a full version or commit SHA.
