# Rules for coding agents

NotTonight is a security tool. Read `docs/spec.md` and `docs/architecture.md` before changing anything.

## Security

- Write the attack test first, then the code.
- Fail closed: any error or doubt means deny.
- Never loosen a check in `policy`, `approval` or `issuer` to make a test pass.
- Never log, print or commit credentials or tokens.
- Unit tests must not call real AWS.

## Code

- Product code is Go. Spikes under `spikes/` are throwaway and may use shell or Python; never import them into the product.
- Standard library and AWS SDK only. Ask before adding a dependency.
- Keep changes small enough for one person to review.
- Code, comments and docs are in English.

## Complexity

- Run `golangci-lint run ./...` before you finish. It must report no issues.
- The limits are in `.golangci.yml`. Do not raise them or add exclusions without asking.
- If a function is over a limit, split it by responsibility. Do not split it only to satisfy the number.
- `//nolint` needs the linter name and a reason, and a maintainer must agree.
- Prefer plain, explicit code to clever constructs.

## Comments

Comment generously: a reviewer should understand a security decision without reconstructing it.

- Every package and every exported identifier has a doc comment.
- Every function that allows, denies or changes a policy says what it rejects and why, exported or not.
- Explain why, not what: the threat, the AWS behaviour or the requirement (e.g. `FR-05`) behind a line.
- Comment each entry group in allow and block lists.
- Update comments in the same change as the code. A wrong comment is a bug.
