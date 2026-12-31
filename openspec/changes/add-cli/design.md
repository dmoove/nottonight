# Design

## Context

See `proposal.md` for the motivation. What shapes the approach:

- `server.Listen` needs approver, issuer and audit log, takes the port and returns the token once. From that moment the system accepts connections, but nothing is answered before `Serve`.
- `audit.Open` creates a new file on every call. `issuer.Open` calls AWS. `approval.OpenTerminal` opens `/dev/tty` or the console, not the standard streams.
- `Log.Close` also closes `Broken` and sets `Err`, if the log was not broken before.
- The broker limits an elevate request to 3 minutes: 10 seconds for the request, 2 minutes for the question, 20 seconds for AWS, plus reserve. If the client disconnects, the question ends, but only if the client sent nothing after the content.
- A refusal is plain text, credentials are the JSON of `credential_process`.
- The `command` of a request is one text of at most 1,000 characters as shown.

Checked on 2026-12-31:
- For a profile with `credential_process`, the AWS SDK starts the program with `os.Stdin` and `os.Stderr` of the broker, at every renewal (`processcreds/provider.go`). It would write past `approval` and could take the answer of the human. Its other two uses of standard error are loggers, which `awssts` already replaces.
- `net/http` writes some messages to the default logger of package `log`, which is standard error.
- `encoding/json/v2` refuses to encode invalid UTF-8, and a raw value that is no JSON or has duplicate keys.
- A request from a sandbox gets its answer after 150 seconds of silence, through the `sbx` proxy and past it, from a `claude` and from a `shell` sandbox (sbx 0.57.0). If the client gives up, the server notices within a second.
- The clock of the sandbox was 6 to 9% faster than that of the host: 149 seconds of waiting were 158 seconds there.
- `botocore` looks at `AWS_SECURITY_TOKEN` before `AWS_SESSION_TOKEN`.

## Goals / Non-Goals

**Goals:** a `main` without decisions; every rule for `cmd` in `docs/architecture.md` covered by a test; a client that fails closed although it runs in the sandbox.

**Non-Goals:**
- Protection of the client against the sandbox. The agent can replace the binary, read the token and call the API itself. The checks in the client prevent mistakes; the broker enforces.
- Making sure that only the stated command uses the credentials (T2).
- Protection against programs of the operator that open the terminal themselves.

## Decisions

### Files

| File | Content |
|---|---|
| `cmd/nottonight/main.go` | `main` calls `run` and exits with its result; `run` picks the subcommand |
| `serve_flags.go` | flags of `serve` |
| `serve.go` | order of the start, end of the run |
| `serve_setup.go` | text with the setup lines |
| `serve_silence.go` | keeps everybody else away from the terminal |
| `creds.go` | `creds` |
| `elevate.go`, `elevate_flags.go` | `elevate` |
| `elevate_command.go` | text of the command |
| `elevate_child.go` | environment, signals and exit code of the child |
| `internal/client/` | the HTTP side that `creds` and `elevate` share: variables, request, answer, credentials |

`run(arguments, streams) int` gets arguments and streams passed in, so tests call it directly. `serve` gets five functions in a struct: the openers for terminal, issuer, audit log and server, and the one that silences the other streams. Tests replace them, record the order, and need no AWS.

`client` is a package of its own, because it is the only part that sees token and credentials on the side of the sandbox. Alternative: everything in `cmd`. Then every file there could reach the secrets.

Flags use package `flag`, one `FlagSet` per subcommand. Remaining arguments are an error.

### Order of the start

| # | Step | Why here |
|---|---|---|
| 1 | Check flags, including `approval.ParseConfirmation` | costs nothing and has no effect |
| 2 | Open the terminal | local and fast; without it, no approval is possible |
| 3 | `issuer.Open`: profile and account | the most frequent failure is an expired login; it must leave nothing behind |
| 4 | `audit.Open` | creates a file, so it comes after everything that fails often |
| 5 | `server.Listen` | needs all of the above and creates the token |
| 6 | Silence the other streams | up to here, a helper program of the profile may talk to the operator |
| 7 | Show the setup lines | the token exists only now |
| 8 | `Serve` | |

The first error ends the program. The audit log is closed; terminal and port are closed by the end of the program, and until then nobody gets an answer. Messages about the start go to standard error, which nobody else uses yet.

Alternative: audit log before the account check, so that all local checks come first. Then every start with an expired login leaves an empty file, and NotTonight never deletes logs. A port that is taken still leaves one; that is rare.

Clients that connect between step 5 and 8 wait until `Serve` accepts them. Without the token they are refused as always.

### Setup lines go to the terminal, not to standard output

```
Sandbox acme-1, customer Acme, environment test, account 111122223333
Audit log: /home/me/.local/state/nottonight/audit/20261231T161500Z-K7QX2M4R.jsonl

Run this in the sandbox. The token is shown only once:
  export NOTTONIGHT_URL=http://host.docker.internal:8765
  export NOTTONIGHT_TOKEN=...
```

`cmd` writes them directly to the opened terminal. With `serve > log.txt`, standard output would put the token into a file. No question can be open yet, so the text cannot mix with one. If the write fails, the broker does not serve.

The lines are meant for a shell **inside** the sandbox. A complete `sbx exec --env ...` line would be more convenient, but puts the token into the shell history and the process list of the host.

### Nobody else on the terminal
Before the setup lines are shown, `cmd` points `os.Stdin`, `os.Stdout` and `os.Stderr` to `os.DevNull` and the default logger to `io.Discard`. The original standard error is kept for the message after the end of `Serve`. The values are not set back, because a request that is being cancelled could still use them. `cmd` holds the original files until the end of the run: Go closes a file that nobody refers to, and a network connection could then get the number of standard error, and with it the message of a crash.

Changing global variables is unusual, but it is the only place that reaches the helper programs of the SDK: `config` offers no option for their streams. It also covers later libraries without anybody having to think of it.

| Alternative | Why not |
|---|---|
| Reject profiles with `credential_process` | common with SSO tools; the operator could not use the broker |
| Redirect the file descriptors (`dup2`) | also catches the Go runtime, but needs code per system |

A profile whose helper program asks for something during the run can no longer do so. The renewal then fails and nothing is issued.

### End of the run
`signal.NotifyContext` ends the context on SIGINT, SIGTERM and SIGHUP. After the first signal the default behavior is restored, so a second Ctrl+C ends the program at once.

A goroutine waits for `Broken` and cancels the same context. When `Serve` has returned, `cmd` reads `log.Err()` **before** `log.Close()`, because `Close` sets an error itself. This way the reason is not lost if both happen at the same time.

| Reason | Exit code |
|---|---|
| Signal | 0 |
| Audit log broken, `Serve` failed, start failed | 1 |
| Wrong flags | 2 |

### Client

| Point | Decision |
|---|---|
| URL | `http`, one of the three names that the broker accepts, a port, nothing else. A typo cannot send the token into a network |
| Proxy | as in the environment, because the sandbox reaches the host through the `sbx` proxy |
| Redirects | not followed (`http.ErrUseLastResponse`); status 3xx is a failure like any other |
| Repeats | none. The body is sent so that `net/http` cannot repeat the request either: every elevate request asks the human |
| Time limit | `elevate` 3 minutes 30 seconds, `creds` 40 seconds |
| Size | 64 KiB, read through a limit; one byte more is a failure |
| Answer | status 200 and strict JSON with `encoding/json/v2`: unknown and duplicate fields rejected, version 1, nothing empty, valid expiry |
| Other status | text shortened to 1,000 characters, through `plaintext.Visible`, to standard error. Only if it is `text/plain`, as the broker sends it: credentials with a wrong status must not be shown |

The limit of `elevate` is longer than the 3 minutes of the broker, also with the fast clock of a sandbox. So normally the broker decides how a request ends. 40 seconds for `creds` are longer than the 20 seconds of an issuance and shorter than the minute after which the Go SDK gives up on a `credential_process`.

Errors never contain the values of the two variables: the operator could have pasted them the wrong way round.

Credentials are a type with private fields that prints only a placeholder, as in `issuer`. It offers two getters: the JSON for `creds`, the variables for `elevate`. `creds` writes the checked bytes of the broker with a single write.

### Text of the command
Sent is one text, run is a list of arguments. To make both the same thing, the text is formed from the list by a fixed rule:

- An argument of letters, digits and `_@%+=:,./-` stays as it is. The program itself must not contain `=`, otherwise a shell would read it as a variable.
- Every other one is put in single quotes, `'` becomes `'\''`, an empty one `''`.
- The arguments are joined by one space.

Different lists always give different texts, and a POSIX shell would read the text as the same list. A test takes the text apart again and compares. The list is run directly with `os/exec`, never the text through a shell.

| Alternative | Why not |
|---|---|
| Join with spaces | `a b` and `a`, `b` look the same |
| Send a list | changes API, display, limit and audit log; the text already says the same |
| Send one text and run it with `sh -c` | exact too, but every mistake in quoting becomes an execution; no shell on Windows |

The program is looked up before the request with `exec.LookPath`, because `exec.Command` alone does not check a program that is given with its path. If it does not exist, nobody is asked for nothing. The path that was found is the one that runs. A program that was found only in the current directory is rejected.

The caller must write `--`. The arguments are split there before `flag` sees them, because `flag` accepts a command without it, and `--goal -- rm` would become the goal `--`.

### Policy file
Read once, at most 32 KiB, sent as raw JSON. The client does not check it further: only `policy` interprets it, and the broker tells what to correct. Something that is no JSON or has duplicate keys fails while encoding.

`--lifetime` takes a duration such as `90s` or `5m`. If it is missing, the field is not sent. A given `0s` is sent as 0, so that the broker rejects it. Fractions of a second cannot be sent and are rejected locally.

### Environment of the child
Removed, regardless of upper and lower case:

| Group | Variables |
|---|---|
| Profile | `AWS_PROFILE`, `AWS_DEFAULT_PROFILE` |
| Keys | `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_CREDENTIAL_EXPIRATION` |
| Old names | `AWS_ACCESS_KEY`, `AWS_SECRET_KEY`, `AWS_SECURITY_TOKEN`, `AWS_CREDENTIAL_FILE` |
| Role | `AWS_ROLE_ARN`, `AWS_ROLE_SESSION_NAME`, `AWS_WEB_IDENTITY_TOKEN_FILE` |
| Container | `AWS_CONTAINER_CREDENTIALS_RELATIVE_URI`, `AWS_CONTAINER_CREDENTIALS_FULL_URI`, `AWS_CONTAINER_AUTHORIZATION_TOKEN`, `AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE` |
| Bearer token | every name that starts with `AWS_BEARER_TOKEN_` |

Then access key ID, secret key and session token are added.

This is a block list, although this project prefers allow lists. A forgotten variable leads to a command with the wrong permissions, not to more permissions: the sandbox had it before. An allow list would break settings such as `AWS_ENDPOINT_URL` or `AWS_CA_BUNDLE` without a message.

`AWS_CONFIG_FILE` and `AWS_SHARED_CREDENTIALS_FILE` stay, because they also hold settings such as the region, and keys in the environment win over them. `NOTTONIGHT_*` stays too: the command can read it in the sandbox anyway, and a script may call `elevate` itself.

If the region is only set in the profile that `AWS_PROFILE` names, it is lost. The documentation therefore puts the region into the profile `default`, and names `AWS_REGION` as the alternative.

### Child process
Standard streams are passed through. `elevate` itself writes nothing after a yes.

Signals after the start: SIGTERM and SIGHUP are passed on. SIGINT is received and dropped, because Ctrl+C reaches the whole process group and the child would otherwise get it twice. It is received with `signal.Notify` and not switched off with `signal.Ignore`, because a child inherits the latter. Before the start, all three cancel the request. One channel receives them for the whole time, and it is checked once more before the child starts.

Exit code: that of the child, or 128 plus signal. `ExitCode()` returns -1 for a signal, which would become 255. If nothing ran, `elevate` returns 125, as `docker` and `sbx exec` do.

Alternative: replace the process (`execve`). Signals and exit code would then need no code. But it does not exist on Windows, and there would be two ways to test.

### Tests
- The child in tests is the test binary itself, started with a marker in its environment. It reports arguments and environment. This works on all three systems.
- One test connects `elevate` with a real `server.Server` and a terminal of the test: the shown command is the text of the arguments, and nothing runs after a no. The positive case uses an `httptest` server, because `server.Listen` accepts only a real issuer.
- `//nolint:gosec` stands at five lines, agreed with the maintainer: `elevate` starts the command and opens the policy file of the caller, and three tests start themselves.
- Tests for the silenced streams run in a process of their own, because they change global variables.
- Streams, port and signals are checked once by hand with a real sandbox.

### Trial with a real sandbox and a real account
On 2026-12-31 on WSL2 with a `claude` sandbox (sbx 0.57.0), with standard output and standard error of `serve` redirected to files. The policy allowed only `kms:GenerateRandom`, which the baseline denies.

| Step | Result |
|---|---|
| `creds`, and the AWS CLI with `credential_process` | works, right account, nothing on standard error |
| `GenerateRandom` with the baseline | denied by AWS |
| `elevate`, code typed | command ran, exit code 0 |
| `elevate`, answered with `n` | "Not tonight.", 125 |
| `elevate`, no answer | "Not tonight.", 125, after 126 seconds on the clock of the sandbox |
| second `elevate` while a question is open | refused at once, 125 |
| `creds` while a question is open | works |
| Ctrl+C during a question | "Not tonight.", 125, port closed |
| redirected output | both files empty, the questions appeared on the terminal |

Not looked at in this trial: the exit code of `serve` after Ctrl+C and the content of the audit log. Tests cover both, the exit code since the verification of this change.

In a second trial Claude Code itself worked in the sandbox, set up as in `README.md`, with `BASH_DEFAULT_TIMEOUT_MS=240000`: the baseline call was denied, it requested only `kms:GenerateRandom`, and the command ran after a yes that came after more than 100 seconds. It first forgot `-- <command>`, because the help did not name it; now it does. The `sbx` rule for a single sandbox was accepted, but a global rule already allowed the port, so it was not shown that the single rule is enough. The exit code of `serve` was again not looked at.

The silenced streams were tried with the real AWS SDK and a `credential_process` that asks for something: without them its text appeared and it read the input, with them neither happened.

## Risks / Trade-offs

- [A later version of `sbx` could end a connection that stays silent for 2 minutes] → 0.57.0 does not. If it happens, the question ends and nothing is issued.
- [Claude Code ends a shell command after 2 minutes by default, so `elevate` can be killed while the question is open] → the connection closes, the question ends, nothing is issued. The documentation says to raise the limit for this command.
- [A crash of the Go runtime writes to the real standard error] → the broker has ended then, and nothing can be approved any more.
- [A helper program opens `/dev/tty` itself] → not prevented. The profile belongs to the operator; the documentation names it.
- [The token stays in the scrollback of the terminal] → it is worthless after the run.
- [An agent hides the real command in a script] → known (T2). The human sees `sh script.sh` and has to judge the permissions.
- [`--profile` inside the command brings back the baseline credentials] → the command then has fewer permissions, not more.
- [SIGINT sent only to `elevate` and not to its group is dropped] → SIGTERM works.
- [SIGKILL to `elevate` leaves the command running] → its credentials end with their lifetime.
- [The operator starts a binary that lies in a mounted directory, and the sandbox has replaced it (T11)] → the documentation says to install it outside.
