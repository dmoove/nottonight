# Internal architecture

One binary, two roles: `serve` runs on the host as the broker; `elevate` and `creds` run in the sandbox as thin clients.

```
cmd/nottonight/    subcommands
internal/
  server/          HTTP on 127.0.0.1, token -> sandbox, order of all steps
  policy/          parse, validate, harden
  approval/        display, yes/no, single use
  issuer/          account check, lifetime, baseline policy
    internal/awssts/  the only user of the AWS SDK: source session, STS
  audit/           JSON Lines
```

A request flows one way: raw request -> `policy` (validated policy) -> `approval` -> `issuer` (credentials). `server` calls these steps in this order.

`server` checks every request in a fixed order: host, token, path and method, a free slot, content. A request without a valid token ends at the second step at the latest. It never reaches the terminal, the audit log or AWS.

## Rules
- Only `issuer` sees the source session. `awssts` is internal to it, so the compiler rejects every other import. `awssts` takes no decisions.
- `issuer` reads the session once per issuance. Account check, lifetime check and STS call use this one copy, because the SDK may renew the session at any time.
- `policy` is pure logic: no AWS, no network.
- `issuer` accepts an approval, never a raw request, and rejects a zero-value approval.
- `issuer` redeems an approval with the sandbox ID derived from the token and the account it has just read from AWS, never with values from the request. It issues only what the grant contains, and does not shorten the lifetime.
- `Elevate` consumes the approval in any case, also if it fails before AWS is asked for credentials. It never repeats a request for credentials.
- `Baseline` takes no input. After a change of its policy, check it against the action list of AWS (`spikes/baseline-policy`), then update `testdata/baseline-confirmed.json`.
- `cmd` creates the issuer with `issuer.Open` and ends on an error. Its text is for the operator only.
- `cmd` creates exactly one `approval.Approver` per run. It remembers which codes were used.
- `Denied.Cause`, `Denied.RequestID`, `Refused.Cause` and `Refused.Detail` go to the audit log, never to the agent.
- `server` identifies a sandbox by its token only. Requests arrive through the `sbx` proxy on the host, so the source address says nothing. The proxy also replaces the host with `localhost`.
- `server` records every issuance before AWS is asked and again before the credentials leave the broker. Without the record nothing is handed out. `server.Listen` rejects a missing audit log; there is no default.
- `server` reads the content to its end before it asks the human. Only then does Go notice that a client disconnects, and only if the client sent nothing after the content.
- `audit` will implement `server.AuditLog`. `Record` returns nil only once the event is stored, and can be called in parallel.
- `cmd` passes the same account to `issuer.Open` and `server.Listen`. With different ones no approval can be redeemed.
- `cmd` gives the token from `server.Listen` only to the sandbox.
- `cmd` passes the value of `--confirm` to `approval.ParseConfirmation` unchanged and ends on an error. The same applies if `approval.OpenTerminal` fails.
- While the broker runs, only `approval` writes to the terminal. It must be at least 72 columns wide, otherwise wrapped lines lose their prefix.
- The policy is regenerated, never passed through. Display, hash and STS call use the same bytes.
- `encoding/json` accepts duplicate keys and matches field names case-insensitively. Reject both explicitly.
- AWS sits behind its own package boundary so another provider can be added later. Do not generalize the interface before a second provider exists.
