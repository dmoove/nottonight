# Tasks

Every group starts with its attack tests. They must fail before the code of the group exists. No test calls AWS or writes outside of a temporary directory.

## 1. Shared notation

- [x] 1.1 Move `visible` and `isPlain` with their tests from `internal/approval` to `internal/plaintext` as an exported function, without changing them; verify that all tests of `approval` pass unchanged apart from the moved one, and that the expected displays are identical
- [x] 1.2 Correct the name in `openspec/changes/improve-approval-display/design.md`; verify with `openspec validate --all --strict`

## 2. Lines

- [x] 2.1 Write the attack tests for lines: line break with a forged record, ESC, DEL, C1, bidirectional override, zero-width, invalid UTF-8, umlauts; each for every text field of `Event` by reflection, for the raw line and for the decoded value; verify that they fail
- [x] 2.2 Write the tests for the content: all fields of an issued event, policy byte for byte, empty fields left out, missing kind or exchange ID, policy that is no object or not printable ASCII, a new field in `Event` that no line contains; verify that they fail
- [x] 2.3 Implement `line.go`; verify that the tests from 2.1 and 2.2 pass, then fuzz it for 30 seconds and verify that every result is one line of permitted characters

## 3. Location and permissions

- [x] 3.1 Write the attack tests for the location: log in the mounted directory, below it, through a link, through `..`, similar name, several mounted directories, none named, one that does not exist; default with and without `XDG_STATE_HOME`, relative value, no home directory; verify that they fail
- [x] 3.2 Write the attack tests for permissions and files: directory open to group or others, mode after a permissive umask, existing file or link with the same name, files of earlier runs unchanged; verify that they fail
- [x] 3.3 Implement `location.go` and `file*.go`; verify that the tests from 3.1 and 3.2 pass, and that the packages build for linux, darwin and windows on amd64 and arm64
- [x] 3.4 Try `Open` once on `/mnt/c` in WSL2 with a throwaway test outside the repository; verify that it refuses, and record the result in `design.md`

## 4. Writing

- [x] 4.1 Write the attack tests with a fake file: partial write, write error, `Sync` error, error at the first and at a later record, disk that works again, record after `Close`; verify that they fail, and that each checks for an error and that nothing more is written
- [x] 4.2 Write the tests for parallel records, for two logs in the same directory, and for a half line of an earlier run; verify that they fail
- [x] 4.3 Write the attack tests for the limit: flood up to the limit, last record names the reason, file never larger than the limit, no kind left out before it, `Broken` and `Err` afterwards; verify that they fail
- [x] 4.4 Implement `log.go`; verify that the tests from 4.1 to 4.3 pass with `go test -race`

## 5. Integration

- [x] 5.1 Write a test that connects `audit` with a real `server.Server` over HTTP, with an empty `issuer.Issuer` that must never be reached: rejected request in the file, baseline with a broken log is refused before the issuer, no broker token in the file; verify that it passes
- [x] 5.2 Update `docs/spec.md` (FR-09: location, permissions, `fsync`, limit; new threat for a flooded log) and `docs/architecture.md` (`cmd` names all mounted directories, stops the broker when the log is broken, closes the log after `Serve`; how to read the files); verify every sentence against the code
- [x] 5.3 Run `gofmt -l .`, `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`; verify that all report no issues without a new exclusion, and that `go.mod` is unchanged

## 6. Findings of the verification

- [x] 6.1 Hand out credentials for a baseline and an elevate request with the real log and look for all secrets in the file; verify that the test fails if a secret is recorded
- [x] 6.2 Correct the texts: `log-full` has no exchange ID (spec), line inside of the mutex and tests (design), how to list the mounted directories (`docs/architecture.md`); verify them against the code and the help of `sbx`
- [ ] 6.3 Run the tests on macOS and Windows in CI, with the default location and other upper and lower case; verify that they pass on Windows, and on macOS with the first run of the pull request
- [x] 6.4 Test that a failure to store the directory is an error; verify that the test fails without the call
