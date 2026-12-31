# Rules for coding agents

NotTonight is a security tool. Read `docs/spec.md` and `docs/architecture.md` before changing anything.

- Write the attack test first, then the code.
- Fail closed: any error or doubt means deny.
- Standard library and AWS SDK only. Ask before adding a dependency.
- Never loosen a check in `policy`, `approval` or `issuer` to make a test pass.
- Never log, print or commit credentials or tokens.
- Unit tests must not call real AWS.
- Code, comments and docs are in English.
- Keep changes small enough for one person to review.
- Product code is Go. Spikes under spikes/ are throwaway and may use shell or Python; never import them into the product.
