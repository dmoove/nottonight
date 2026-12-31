# Proposal

## Why

The server hands out credentials only if it could record the issuance, but nothing stores these records yet. Without `internal/audit` the broker cannot start. The log is also the only place that shows afterwards what an agent asked for, what a human decided, and which access key resulted from it (FR-09).

## What Changes

- Add the package `internal/audit`. It implements `server.AuditLog` and writes JSON Lines.
- `Record` returns only after the line has reached the disk (`fsync`). After the first error the log accepts nothing more, so nothing more is issued until the broker is restarted.
- Every start writes a new file. No file of an earlier run is opened, changed or deleted. A half line after a crash therefore stays where it is and cannot damage a later record.
- Characters that could control a terminal are stored in the same visible notation as in the approval display, such as `<U+001B>`. This also protects readers that decode JSON, such as `jq`.
- Files and directory are accessible to the owner only. The broker does not start if the file system cannot guarantee that.
- The log must lie outside of every directory that is mounted into the sandbox. The broker does not start otherwise.
- One run can write at most 64 MiB. A sandbox that fills the log ends its own access, not the disk of the host.
- Move the function for the visible notation from `internal/approval` into a small package that both use.

Not included:
- rotation, deletion, upload, or a command to read the log
- protection against the operator or other programs of the same user
- the command line options for directory and workspace (`cmd`)

## Capabilities

### New Capabilities
- `audit-log`: what a record contains, when it counts as stored, where the log lies, who can read it, and what happens if it breaks or is full.

### Modified Capabilities

None. `broker-api` already defines when the broker records, and `request-approval` keeps its behavior.

## Impact

- New: `internal/audit/`, `internal/plaintext/`.
- `internal/approval`: uses `plaintext` instead of its own function. The display does not change. The open change `improve-approval-display` names `visible` in its design and has to use the new name.
- `docs/spec.md`: details of FR-09 and a new threat, a sandbox that fills the log. `docs/architecture.md`: rules for `cmd`.
- No new dependency. No change to `policy`, `issuer`, `server` or `.golangci.yml`.
