# Internal architecture

One binary, two roles: `serve` runs on the host as the broker; `elevate` and `creds` run in the sandbox as thin clients.

```
cmd/nottonight/    subcommands, connects the packages
internal/
  server/          HTTP on 127.0.0.1, token -> sandbox, order of all steps
  policy/          parse, validate, harden
  approval/        display, yes/no, single use
  issuer/          account check, lifetime, baseline policy
    internal/awssts/  the only user of the AWS SDK: source session, STS
  audit/           JSON Lines, one file per run
  client/          sandbox side: asks the broker, checks the answer
  plaintext/       visible notation for control characters
```

A request flows one way: raw request -> `policy` (validated policy) -> `approval` -> `issuer` (credentials). `server` calls these steps in this order.

`server` checks every request in a fixed order: host, token, path and method, a free slot, content. A request without a valid token ends at the second step at the latest. It never reaches the terminal, the audit log or AWS.

## Rules
- Only `issuer` sees the source session. `awssts` is internal to it, so the compiler rejects every other import. `awssts` takes no decisions.
- `issuer` reads the session once per issuance. Account check, lifetime check and STS call use this one copy, because the SDK may renew the session at any time.
- `policy` is pure logic: no AWS, no network.
- `issuer` accepts an approval, never a raw request, and rejects a zero-value approval.
- `issuer` redeems an approval with the sandbox ID derived from the token and the account it has just read from AWS, never with values from the request. It issues only what the grant contains, and does not shorten the lifetime.
- `Elevate` consumes the approval in any case, also if it fails before AWS is asked for credentials. It never repeats a request for credentials.
- `Baseline` takes no input. After a change of its policy, check it against the action list of AWS (`spikes/baseline-policy`), then update `testdata/baseline-confirmed.json`.
- `cmd` creates the issuer with `issuer.Open` and ends on an error. Its text is for the operator only.
- `cmd` creates exactly one `approval.Approver` per run. It remembers which codes were used.
- `Denied.Cause`, `Denied.RequestID`, `Refused.Cause` and `Refused.Detail` go to the audit log, never to the agent.
- `server` identifies a sandbox by its token only. Requests arrive through the `sbx` proxy on the host, so the source address says nothing. The proxy also replaces the host with `localhost`.
- `server` records every issuance before AWS is asked and again before the credentials leave the broker. Without the record nothing is handed out. `server.Listen` rejects a missing audit log; there is no default.
- `server` reads the content to its end before it asks the human. Only then does Go notice that a client disconnects, and only if the client sent nothing after the content.
- `audit` implements `server.AuditLog`. `Record` returns nil only once the line is on the disk (`fsync`), and can be called in parallel. After the first failed write, or when the 64 MiB of a run are used up, it rejects everything until the broker is restarted.
- `audit` writes a new file for every run and never touches those of earlier runs. Nothing is deleted automatically.
- `cmd` opens the log with `audit.Open` before `server.Listen` and ends on an error. It passes **every** directory that is mounted into the sandbox. `audit` cannot find them out itself; a forgotten one is not noticed.
- `cmd` stops the broker when `Broken` is closed and shows `Err`. It closes the log only after `Serve` has returned, and reads `Err` before that, because `Close` sets an error too.
- Text of the agent goes through `plaintext.Visible` before it reaches the terminal or the log. There is only this one list of permitted characters.
- `cmd` passes the same account to `issuer.Open` and `server.Listen`. With different ones no approval can be redeemed.
- `cmd` writes the token from `server.Listen` once to the terminal that `approval.OpenTerminal` returned, before `Serve`. Never to standard output, which can be a file.
- `cmd` starts in this order: flags, terminal, issuer, audit log, port. The audit log comes after the issuer, because every start with an expired login would otherwise leave an empty file.
- `cmd` passes the value of `--confirm` to `approval.ParseConfirmation` unchanged and ends on an error. The same applies if `approval.OpenTerminal` fails.
- While the broker runs, only `approval` writes to the terminal. `cmd` therefore replaces the standard streams and the default logger before `Serve`. For a profile with `credential_process`, the AWS SDK would otherwise start a program that writes between the questions and reads the answer. A program that opens the terminal itself is not stopped.
- The terminal must be at least 72 columns wide, otherwise wrapped lines lose their prefix.
- The policy is regenerated, never passed through. Display, hash and STS call use the same bytes.
- `encoding/json` accepts duplicate keys and matches field names case-insensitively. Reject both explicitly.
- AWS sits behind its own package boundary so another provider can be added later. Do not generalize the interface before a second provider exists.

## In the sandbox
- The sandbox can replace the binary and use the token without it. The checks of `client` and `elevate` prevent mistakes; only the broker enforces anything.
- Only `client` handles token and credentials. It accepts only the names of the broker, follows no redirect and sends every request once.
- The text of the command comes from the list of arguments by a fixed rule (`describeCommand`), and the list is what runs. Never run the text.
- `elevate` removes all other AWS credentials from the environment of the command. A new variable of AWS tools has to be added in `elevate_child.go`.
- Exit codes of `elevate`: 125 if the command did not run, 128 plus signal if a signal ended it, otherwise that of the command. `serve` returns 0 after Ctrl+C, 1 after a failure and 2 for wrong flags.

## Which directories are mounted
`sbx inspect <sandbox>` lists the workspace and all further mounts. Every path on the host counts, also read-only ones: the sandbox could read the log there. Check it again after a sandbox was created anew with other paths.

## Reading the audit log
The files lie in `~/.local/state/nottonight/audit` on Linux, or below `$XDG_STATE_HOME` if it is set. On macOS they lie in `~/Library/Application Support/nottonight/audit`, on Windows in `%LocalAppData%\nottonight\audit`.

- Read file by file, for example `jq . <file>`. If files are joined, a half line runs into the first line of the next file.
- A half last line means that the broker was stopped while writing. Nothing was handed out for it. If it is an `issued` record, the credentials exist until they expire, but nobody received them.
- An `issued` record does not prove that the credentials were handed out. If the disk did not confirm the line, the broker dropped them, but the line can still be complete. It is then the last one of the file. The client can also have disconnected before the answer.
- `issuing` without a later `issued`, `refused` or `failed` record of the same `exchange_id` means that the outcome is unknown.
- `log-full` as the last record means that the limit of the run was reached. Look at the `rejected` records before it: normal use does not get there.
- On Windows the permissions are not checked. Keep the default location, which lies in your profile.
