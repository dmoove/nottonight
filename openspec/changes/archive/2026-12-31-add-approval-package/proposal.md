# Proposal

## Why

A validated policy says what an agent may request, not that a human agreed to it. The broker needs one place that shows the request without being misled by the agent (T5), takes the decision, and turns a yes into something that can be used exactly once (FR-06, FR-07, FR-08, FR-11).

## What Changes

- Add the package `internal/approval`. It takes a validated policy with the statements of the agent, shows both on the broker's terminal, reads the answer and returns a single-use approval.
- It checks what `policy` does not cover: goal, reason and command are present, and the lifetime is within 15 minutes.
- The human confirms with a random four-digit code. A plain `y` is opt-in and can only be set when the broker starts on the host, never by a request. An unknown setting aborts the start.
- It opens the terminal itself, so that neither piped input nor a redirected display can lead to a yes.
- Everything except an explicit yes is a denial: no answer, error, timeout, blocked output, or a second request while one is open.

Not included:
- HTTP, tokens and the deadline of the client (`server`)
- STS, `GetCallerIdentity` and the remaining lifetime of the source session (`issuer`)
- the audit log (`audit`); this package only provides the request ID and the reason of a denial
- the start flag and wiring the packages together (`cmd`); this package only checks the value of the flag

## Capabilities

### New Capabilities
- `request-approval`: how a request is shown to a human, what counts as a yes, and what an approval permits.

### Modified Capabilities

None. `request-policy` is used as it is.

## Impact

- New: `internal/approval/`, with one small file per platform for the terminal. Standard library only.
- `docs/spec.md`: FR-06 names the two ways to confirm; the security requirement says that control characters are replaced visibly.
- `docs/architecture.md`: the rules that later packages must follow when they use an approval.
- No change to `internal/policy`, the CI or `.golangci.yml`.
