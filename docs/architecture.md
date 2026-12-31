# Internal architecture

One binary, two roles: `serve` runs on the host as the broker; `elevate` and `creds` run in the sandbox as thin clients.

```
cmd/nottonight/    subcommands
internal/
  server/          HTTP, token -> sandbox
  policy/          parse, validate, harden
  approval/        display, yes/no, single use
  issuer/          STS, account check
  audit/           JSON Lines
```

A request flows one way: raw request -> `policy` (validated policy) -> `approval` -> `issuer` (credentials).

## Rules
- Only `issuer` sees the source session.
- `policy` is pure logic: no AWS, no network.
- `issuer` accepts an approval, never a raw request, and rejects a zero-value approval.
- The policy is regenerated, never passed through. Display, hash and STS call use the same bytes.
- `encoding/json` accepts duplicate keys and matches field names case-insensitively. Reject both explicitly.
- AWS sits behind its own package boundary so another provider can be added later. Do not generalize the interface before a second provider exists.
