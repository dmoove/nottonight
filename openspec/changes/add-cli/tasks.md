# Tasks

Every group starts with its attack tests. They must fail before the code of the group exists. No test calls AWS or writes outside of a temporary directory.

## 1. Assumption about the proxy

- [x] 1.1 Check with a throwaway server outside of the repository that a request from a real sandbox through the `sbx` proxy still gets its answer after 150 seconds of silence, and that the server notices when the client gives up; verify by recording both results in `design.md`. If one fails, stop and revise the design first

## 2. Client

- [x] 2.1 Write the attack tests for URL and token: missing, empty, other host, similar host, other scheme, user name, path, no port, line break in the token; verify that they fail, and that each checks that nothing was sent and that no error contains a value
- [x] 2.2 Write the attack tests for answers with `httptest`: redirect with 302 and 307 to a second server that must not be reached, endless answer, one byte over the limit, HTML with status 200, missing, empty, unknown and duplicate field, other version, escape sequence and overlong text in a refusal, server that never answers, connection that closes early without a second request; verify that they fail
- [x] 2.3 Write a test that prints the credentials in every general way (`%v`, `%+v`, `%#v`, `slog`, JSON) and looks for the secrets; verify that it fails
- [x] 2.4 Implement `internal/client`; verify that the tests from 2.1 to 2.3 pass with `go test -race`

## 3. creds

- [x] 3.1 Write the tests for `creds`: exact bytes on standard output and nothing on standard error, nothing on standard output after every kind of failure, arguments and `--token` rejected, failing standard output; verify that they fail
- [x] 3.2 Implement `main.go` with the choice of the subcommand, and `creds.go`; verify that the tests from 3.1 pass, and that no or an unknown subcommand ends with code 2

## 4. elevate

- [x] 4.1 Write the tests for the text of the command: spaces, quotes, empty argument, `$(id)`, `=` in the program, line break, umlauts, invalid UTF-8; take the text apart again and compare it with the list; verify that they fail
- [x] 4.2 Implement `elevate_command.go`; verify that the tests from 4.1 pass, then fuzz it for 30 seconds and verify that every text leads back to the same list
- [x] 4.3 Write the attack tests for flags: every mandatory part missing, `--` missing, `--goal -- command`, unknown command, policy missing, too large, no JSON, with duplicate keys; lifetime 0, negative, with a fraction, not given; verify that they fail, and that each checks that nothing was sent
- [x] 4.4 Write the attack tests for the run: nothing runs after a no, an error, incomplete credentials or an interruption; the child gets exactly the arguments; every variable of the list in `design.md` is gone, also in lower case, and `AWS_REGION` stays; no secret in output, arguments or a new file; exit codes 0, 3, 125 and a signal; SIGTERM reaches the child; verify that they fail
- [x] 4.5 Implement `elevate_flags.go`, `elevate_child.go` and `elevate.go`; verify that the tests from 4.3 and 4.4 pass with `go test -race`
- [x] 4.6 Write a test that connects `elevate` with a real `server.Server` and a terminal of the test; verify that the shown command is the text from 4.2, and that nothing runs after a no

## 5. serve

- [x] 5.1 Write the tests for the flags: defaults, every mandatory flag missing, no `--mounted`, several, `--confirm` with `Y`, `yes` and empty, remaining arguments; verify that they fail
- [x] 5.2 Write the tests for the start with replaced openers: order of the steps, failure of each step, no later step, no token anywhere, everything open is closed, the same account for issuer and server; verify that they fail
- [x] 5.3 Write the attack tests for the terminal: token only on the terminal and neither in standard output, standard error nor the audit log; in a process of its own a child with inherited streams and the default logger write nothing and read nothing; verify that they fail
- [x] 5.4 Write the tests for the end: signal gives 0, broken log gives its reason and 1, both at once give the reason, the log is closed only after `Serve` has returned, setup lines that cannot be written prevent `Serve`; verify that they fail
- [x] 5.5 Implement `serve_flags.go`, `serve_setup.go`, `serve_silence.go` and `serve.go`; verify that the tests from 5.1 to 5.4 pass with `go test -race`

## 6. Documentation and integration

- [x] 6.1 Update `docs/spec.md` (FR-03) and `docs/architecture.md` (`client`, order of the start, streams, exit codes); verify every sentence against the code
- [ ] 6.2 Describe the use in `README.md`: start on the host, the binary outside of mounted directories, the rule for `localhost:<port>` in `sbx`, setup lines, `credential_process` and `AWS_REGION` in the sandbox, time limit of the agent for `elevate`; verify by following it step by step
- [x] 6.3 Run `gofmt -l .`, `go vet ./...`, `golangci-lint run ./...` and `go test -race ./...`, and build for linux, darwin and windows on amd64 and arm64; verify that all report no issues without a new exclusion, and that `go.mod` is unchanged
- [x] 6.4 Try it by hand with a real sandbox and a test account, together with the operator: `creds` through the AWS CLI, `elevate` with yes, no and no answer, Ctrl+C during a question, redirected output of `serve`; verify that the behavior matches the specs, and record the result in `design.md`

## 7. Findings of the verification

- [x] 7.1 Test the exit code of `serve` after a signal and after a failure; verify that the tests fail with a wrong code
- [x] 7.2 Keep the original streams open while the others are silenced; verify that the test fails without it
- [x] 7.3 Correct `design.md`: signature of `run`, number of functions, signal channel, region; verify against the code
- [x] 7.4 Show the whole command with `-h`, because Claude Code in a sandbox did not learn from it that `-- <command>` is needed; verify with a test for all three subcommands
