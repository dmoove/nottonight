# Tasks

Every group starts with its attack tests. They must fail before the code of the group exists.

## 1. Request

- [x] 1.1 Write the attack tests for "Complete requests only" and "Bounded lifetime", including a zero-value policy and statements made of invisible characters; verify that they fail
- [x] 1.2 Implement the visible notation and the checks in `text.go` and `request.go`; verify that the tests from 1.1 pass

## 2. Display

- [x] 2.1 Write the attack tests for the display: escape sequences, bidirectional and zero-width characters, invalid UTF-8, forged lines through line breaks and spaces in statements, resources and condition values, unknown action as a write; verify that they fail
- [x] 2.2 Implement wrapping and `render.go`; verify that the tests from 2.1 pass and that a test compares one complete display with the expected text
- [x] 2.3 Add a fuzz test for the display (only permitted characters, no line over 72 characters, every line of a statement has the prefix); verify with a 30 second run

## 3. Approval

- [x] 3.1 Write the attack tests for `Redeem`: zero value, second use, copies, parallel attempts, wrong sandbox, wrong account, correct attempt after a failed one, too late, clock set back; verify that they fail
- [x] 3.2 Implement `approval.go`; verify that the tests from 3.1 pass with `go test -race`

## 4. Terminal

- [x] 4.1 Write the attack tests for `DiscardInput` on Linux with a real pseudo-terminal: `y` with and without Enter is gone, a pipe returns an error; verify that they fail
- [x] 4.2 Implement `terminal_linux.go`, `terminal_darwin.go` and `terminal_windows.go`; verify that the tests from 4.1 pass and that `go vet` and `go build` succeed for linux, darwin and windows on amd64 and arm64
- [x] 4.3 Lint with `GOOS=darwin` and `GOOS=windows`; if `gosec` reports the `unsafe` on macOS, ask the maintainer before adding a `//nolint`; verify that no issue remains

## 5. Question

- [x] 5.1 Write the attack tests for `ParseConfirmation`: unknown value, `Y`, `yes`, spaces and empty text are errors, and the zero value is the code; verify that they fail
- [x] 5.2 Write the attack tests for `Ask` with both settings: empty and overlong line, rest of an overlong line, late answer after a timeout, end of input, failed and short write, cancellation, parallel request, denial that reveals no cause; verify that they fail
- [x] 5.3 Write the attack tests for the code: `y`, wrong code, code of an earlier request, statements of the agent that ask for `y`; verify that they fail
- [x] 5.4 Write the attack tests for `y`: `Y`, `yes`, spaces around it, typed ahead with and without Enter, late `y` that meets the next request, failed discarding, reading before discarding; verify that they fail
- [x] 5.5 Implement `confirm.go` and `ask.go`; verify that the tests from 5.1 to 5.4 pass with `go test -race`
- [x] 5.6 Extend FR-06 in `docs/spec.md`: "The human confirms with a random four-digit code. A plain `y` is opt-in, set only when the broker starts on the host, never by a request. An unknown setting aborts the start; any other answer denies." Verify that it matches the spec of this change and the code

## 6. Integration

- [x] 6.1 Add the rules for users of an approval to `docs/architecture.md` (redeem with the sandbox ID from the token and the account just read, use only values of the grant, only `approval` writes to the terminal, `cmd` passes the flag to `ParseConfirmation` unchanged and ends on an error); verify that every rule matches the code
- [x] 6.2 Install `golangci-lint` v2.14.0 as in CI if it is missing, then run `gofmt -l .`, `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`; verify that all report no issues without a new exclusion in `.golangci.yml`
- [x] 6.3 Verify that `go.mod` lists no dependency and that `go list -deps ./internal/approval` contains neither `net/http` nor an AWS package
- [x] 6.4 Try the question by hand with both settings in a WSL2 terminal with a throwaway program outside the repository; verify yes, denial, timeout, Enter after a timeout, typing ahead and piped input

## 7. Findings of the verification

- [x] 7.1 Write tests that fail for blocked output (timeout, cancellation, blocked confirmation, request and input while old output hangs), then write in the background; verify that they pass with `go test -race` and with a real Ctrl+S in a pseudo-terminal
- [x] 7.2 Write a test that fails because a code repeats, and remove the `Skip` in the test for earlier codes; then use every code once per run; verify that both pass and that request 10,001 is denied
- [x] 7.3 Add a test for piped answers with a real pseudo-terminal; verify that it fails if the terminal reads from standard input
- [x] 7.4 Write a test that fails for unchecked platforms, then reject them when the terminal is opened; verify that the test passes and `go.mod` lists no dependency
- [x] 7.5 Correct the comment on `Denied`, record the timing as a residual risk and the unreachable branch as a test gap in `design.md`; verify that both are there
- [x] 7.6 Adapt the wording on control characters in `docs/spec.md` and on invisible letters in the spec of this change; verify against `text.go`
