# Proposal

## Why

Policy check, approval and issuance exist, but no sandbox can reach them yet. The server is the only part that takes input directly from the untrusted side, so it has to decide who is asking, keep everybody else away from the terminal, and hand out credentials only at the end of the full path (FR-01, FR-02, FR-03, FR-07, FR-11, T9).

## What Changes

- Add the package `internal/server`: an HTTP server on `127.0.0.1` with two operations, baseline and elevate.
- Create one random token per start. It belongs to exactly one sandbox, customer and account. The identity of a caller comes from the token alone: requests from a sandbox arrive through the `sbx` proxy on the host, so the source address says nothing.
- Refuse requests with an unexpected `Host` header, without a token or with a wrong one, before anything else is read. They never reach the terminal.
- Limit size, duration and number of parallel requests.
- Read elevate requests strictly. Policy, goal, reason and command are mandatory (FR-03).
- Define the interface for the audit log and call it before and after every issuance. If a record cannot be written, no credentials are handed out. The server cannot be created without an audit log.
- Make the request ID that the human saw available to the audit log, with a small addition to `internal/approval`.

Not included:
- the audit log itself (FR-09, `internal/audit`); there is no built-in replacement that drops records
- subcommands, bringing the token into the sandbox, and the clients `creds` and `elevate` (`cmd`)
- TLS, several sandboxes per broker, remote access

## Capabilities

### New Capabilities
- `broker-api`: who may talk to the broker, what a request must look like, its limits, and what is recorded before credentials are handed out.

### Modified Capabilities
- `request-approval`: adds that the broker can read the request ID of an approved or denied request. The existing requirements stay as they are.

## Impact

- New: `internal/server/`.
- `internal/approval`: a read-only `RequestID` on `Approval` and on `Denied`. No check changes. The open change `improve-approval-display` touches other files of this package.
- `docs/architecture.md`: rules for users of `server` and for the later audit package.
- No new dependency. No change to `policy`, `issuer` or `.golangci.yml`.
- Nothing can be started yet: that needs `audit` and `cmd`.
