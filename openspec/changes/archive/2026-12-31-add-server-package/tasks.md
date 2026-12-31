# Tasks

Every group starts with its attack tests. They must fail before the code of the group exists. No test calls AWS or leaves the local machine.

## 1. Check the proxy

- [x] 1.1 With the operator, send requests from a real sandbox to a throwaway server outside the repository, without real credentials: which `Host` arrives, does `Authorization` arrive unchanged, does an answer after 2 minutes and 30 seconds still arrive, is a disconnect noticed; verify by recording the results in `design.md`, and stop to revise the design if one of its assumptions is wrong

## 2. Request ID

- [x] 2.1 Write the tests for the request ID in `internal/approval`: same ID as displayed, for a yes, a no and a timeout; empty for a busy approver and the zero value; not in the text of the denial; reading does not consume; verify that they fail
- [x] 2.2 Add `Approval.RequestID` and `Denied.RequestID`; verify that all tests of the package pass with `go test -race` and that no existing test was changed

## 3. Gate

- [x] 3.1 Define `AuditLog`, `Event`, the unexported issuer interface, and fakes for tests; verify with a test that `Event` has no field for a secret or token
- [x] 3.2 Write the attack tests for start and address: other address of the host, port taken, missing values, missing audit log, a new token at every start; verify that they fail
- [x] 3.3 Write the attack tests for host and token: rebinding names, wrong or missing port, missing, wrong, shortened and doubled token, forwarding headers, unknown path, preflight, `OPTIONS *`, a flood during an open question; verify that they fail, and that each checks terminal, issuer and audit log for no effect
- [x] 3.4 Write the attack tests for limits: large header, large content with and without a stated length, slow header, slow content, too many parallel requests; verify that they fail
- [x] 3.5 Implement `server.go`, `gate.go`, `token.go` and `answer.go`; verify that the tests from 3.2 to 3.4 pass with `go test -race`

## 4. Baseline

- [x] 4.1 Write the attack tests for baseline: content, refused by the issuer, first and second record fails, client gives up, no output on the terminal, answer not cacheable, no secret in the events; verify that they fail
- [x] 4.2 Implement `baseline.go`; verify that the tests from 4.1 pass and that the answer has the format of `credential_process`

## 5. Elevate

- [x] 5.1 Write the attack tests for reading: missing fields, unknown, doubled and differently spelled fields, invalid UTF-8, trailing data, invalid policy, lifetimes that are zero, negative, fractional or overflow; verify that they fail and that nothing is shown
- [x] 5.2 Write the attack tests for the path: agent approves itself, same request twice, parallel requests, denial, timeout, client gives up while the question is open, first and second record fails, approval unusable after a failed record, same answer for every cause; verify that they fail
- [x] 5.3 Implement `body.go` and `elevate.go`; verify that the tests from 5.1 and 5.2 pass with `go test -race`
- [x] 5.4 Add a fuzz test for the content of elevate requests and run it for 30 seconds; verify that nothing is shown without a valid policy and all statements

## 6. Stop and crash

- [x] 6.1 Write the tests for stopping during a question and during an issuance, for a crash in an operation, and for faulty HTTP with nothing on standard output and standard error; verify that they fail
- [x] 6.2 Implement both; verify that the tests from 6.1 pass and that no goroutine stays behind except a waiting read of the terminal

## 7. Integration

- [x] 7.1 Update `docs/architecture.md`: order of the checks, identity only from the token, records before and after issuance, no default audit log, `cmd` passes the same account to `issuer` and `server`; verify every sentence against the code
- [x] 7.2 Run `gofmt -l .`, `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`, and build for linux, darwin and windows on amd64 and arm64; verify that all report no issues without a new exclusion, and that `go.mod` is unchanged
- [x] 7.3 Repeat 1.1 from a real sandbox with the finished package, a real terminal and the fake issuer, through a throwaway test in the package that is not committed: baseline, elevate with yes, no and timeout, wrong token; verify the results and record them in `design.md`
