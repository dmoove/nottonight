# Tasks

Every group starts with its attack tests. They must fail before the code of the group exists. No test calls AWS or needs a network.

## 1. Baseline policy

- [x] 1.1 Write the tests for "Built-in policy is checked" with a copy of the sensitive reads as test data: length, account condition, no `sts`, exact service names, no sensitive match; include deliberately broken policies such as `lambda:Get*`; verify that they fail
- [x] 1.2 Implement `baseline.go` with a comment for every group of actions and every deny; verify that the tests from 1.1 pass and that the document has 1,942 characters
- [x] 1.3 Compare the document with `spikes/baseline-policy/baseline.json` in content and run `python3 spikes/baseline-policy/check_policy.py`; verify that only the notation of `Resource` differs and that it reports 0 violations; then store the document as the confirmed version and verify that a changed pattern fails the test

## 2. Credentials and refusals

- [x] 2.1 Write the attack tests for "Secrets are not printed by accident" (all `fmt` verbs, inside another struct, `slog`, JSON) and for the text of `Refused`; verify that they fail
- [x] 2.2 Implement `credentials.go` and `refused.go`; verify that the tests from 2.1 pass

## 3. Issuing

- [x] 3.1 Define the unexported interface and a fake for it, and a helper that gets real approvals through `approval.Ask` with a fake terminal; verify that `internal/approval` stays unchanged
- [x] 3.2 Write the attack tests for the account: wrong at start, switch after start, approval for the wrong account, failed or empty answer, other partition, session replaced between check and issuance; verify that they fail
- [x] 3.3 Write the attack tests for `Elevate`: zero value, other sandbox, expired, second use, parallel attempts, approval presented again after a failed session read, exact document and lifetime, description without agent text; verify that they fail
- [x] 3.4 Write the attack tests for lifetime and answer, for `Elevate` and `Baseline`: one second too short, unknown expiry, `InsufficientSessionLifetime`, incomplete answer, AWS hangs, client gives up; verify that they fail and that none of them shortens the lifetime
- [x] 3.5 Implement `identity.go` and `issuer.go`; verify that the tests from 3.2 to 3.4 pass with `go test -race`

## 4. AWS SDK

- [x] 4.1 Add the SDK modules at the versions named in `design.md`, or newer ones after reading their changelog; verify with `go mod verify` and that `go list -m all` contains only modules from `github.com/aws` besides our own
- [x] 4.2 Write the attack tests for `awssts` with invented login files and a replaced HTTP client: keys in the environment, `AWS_ENDPOINT_URL`, unknown profile, missing region, no expiry, lost answer sent only once, duration always sent, error message with an ARN, nothing written to standard error; verify that they fail
- [x] 4.3 Implement `internal/issuer/internal/awssts`; verify that the tests from 4.2 pass and that the package makes no decisions of its own
- [x] 4.4 Connect `Open` with `awssts`; verify with a test through both packages that a wrong account at start returns no issuer
- [x] 4.5 Enable the Go cache in `.github/workflows/ci.yml` and correct its comment; verify that no other step changes

## 5. Integration

- [x] 5.1 Update `docs/architecture.md` (nested package, one snapshot per issuance, `Refused.Cause` only for the audit log, `Elevate` consumes the approval in any case) and FR-02 in `docs/spec.md` (4 minutes, refused if the session is shorter); verify every sentence against the code
- [x] 5.2 Run `gofmt -l .`, `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`, and build for linux, darwin and windows on amd64 and arm64; verify that all report no issues without a new exclusion
- [x] 5.3 Verify with `go list -deps` that `policy` and `approval` contain no AWS package, and that only `awssts` imports the SDK
- [x] 5.4 With the operator's consent and a **test account**, try a real `aws login` session with a throwaway program outside the repository that prints no secrets: baseline, elevate, a renewal of the session, and a wrong account ID; verify the results and record them in `design.md`
