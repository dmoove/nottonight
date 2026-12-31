# Proposal

## Why

All parts of the broker exist, but nothing connects them: there is no program to start, and the sandbox has no way to ask. The rules that the packages leave to `cmd` (order of the start, who writes to the terminal, who gets the token) are only text in `docs/architecture.md` so far.

## What Changes

- Add the program `cmd/nottonight` with three subcommands. Standard library only, apart from the existing packages.
- `serve` runs on the host. It takes profile, account, sandbox, customer, environment, port, confirmation, audit directory and the mounted directories as flags. It does not start if terminal, account check, audit log or port fail.
- `serve` shows once how to set up the sandbox (URL and token), on the terminal only. It ends with Ctrl+C, and when the audit log breaks.
- While `serve` runs, nothing but the approval display uses the terminal. This includes helper programs that the AWS SDK starts for a profile.
- `creds` runs in the sandbox and prints baseline credentials in the format of `credential_process`, and nothing else.
- `elevate` runs in the sandbox. It asks for approval and then runs exactly the command that it sent, with the credentials only in the environment of that command.
- Both read URL and token of the broker from environment variables, never from flags.

Not included:
- a configuration file for `serve`
- any setup of the sandbox itself, such as network rules, `~/.aws/config` or installing the binary
- a command to read the audit log
- a check that the terminal is wide enough
- release builds

## Capabilities

### New Capabilities
- `broker-operation`: how the operator starts the broker, what stops it from starting, what it shows, and when it ends.
- `sandbox-commands`: how `creds` and `elevate` talk to the broker, what they print, and how an approved command runs.

### Modified Capabilities
- `broker-api`: the requirement "Server never writes to the terminal" says that only the approval display may use the terminal. It now says that this applies while the broker answers requests, because the setup lines are shown before that.

## Impact

- New: `cmd/nottonight/`, `internal/client/`.
- No change to `policy`, `approval`, `issuer`, `server`, `audit` or `.golangci.yml`. No new dependency.
- `docs/spec.md` (FR-03: optional lifetime, exact command), `docs/architecture.md` (`client`, rules for `cmd`), `README.md` (how to start).
- Independent of the open change `improve-approval-display`.
