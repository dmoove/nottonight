# Design

## Context

Implements FR-06, FR-07, FR-08, FR-11 and T5 from `docs/spec.md`, except for the parts that need the source session. `policy.Validated` already guarantees printable ASCII, exact actions and the account condition. It does not limit the length of a single resource, and resources and condition values may contain spaces.

A broker serves exactly one sandbox (FR-01). The agent waits for the answer, so question, yes and issuance happen within one call.

## Goals / Non-Goals

**Goals:** one type that proves a human said yes; a display that the agent cannot forge; small enough to review in one sitting.

**Non-Goals:**
- Storing approvals or looking them up by ID. There is nothing to look up while the call waits.
- Slowing down an agent that asks again after a denial (T6 remains).
- Judging whether goal, reason and command fit the policy.

## Decisions

### API

```go
type Request struct {
    SandboxID, Customer, Environment string // from the broker, never from the agent
    Policy                           policy.Validated
    Lifetime                         time.Duration
    Goal, Reason, Command            string // from the agent, unverified
}

// Confirmation is the way to say yes. The zero value is the code.
type Confirmation int

func ParseConfirmation(value string) (Confirmation, error) // "code" or "y"

// Terminal is an interface so that tests need no real terminal.
type Terminal interface {
    io.ReadWriter
    DiscardInput() error
}

func OpenTerminal() (Terminal, error)
func NewApprover(terminal Terminal, confirmation Confirmation) *Approver
func (a *Approver) Ask(ctx context.Context, request Request) (Approval, error)

func (a Approval) Redeem(sandboxID, account string) (Grant, error)
```

- The account is not a field of `Request`. It comes from `Policy.Account()`, so the two cannot differ.
- `Grant` holds request ID, sandbox ID, validated policy and lifetime, readable through getters only. `issuer` uses these values and has no others.
- A faulty request returns an ordinary error that names the problem. A denial returns `*Denied`: its `Error()` is always "Not tonight."; its cause (`answer`, `timeout`, `terminal`, `cancelled`, `busy`, `unfinished-input`, `blocked-output`, `codes-exhausted`, `internal`) is a separate field for the audit log.

| File | Content |
|---|---|
| `approval.go` | `Approval`, `Grant`, `Redeem` |
| `request.go` | `Request` and its checks |
| `ask.go` | `Approver`, question, answer, timeout |
| `output.go` | writing in the background, blocked output |
| `confirm.go` | `Confirmation`, its values, expected answer, supply of codes |
| `terminal.go` | `Terminal`, reading one line, supported platforms |
| `terminal_unix.go`, `terminal_linux.go`, `terminal_darwin.go`, `terminal_windows.go` | open the terminal, discard input |
| `render.go` | display of the request |
| `text.go` | visible notation, wrapping |

### Single use through shared state
`Approval` only holds a pointer to private state with an atomic flag. Copies share the flag, and the zero value has no state and always fails. `Redeem` sets the flag **first** and checks afterwards, so a failed attempt consumes the approval too.

Alternative: a store of open approvals by request ID. It needs locking and cleanup, and an ID that can be guessed or mixed up.

### `Redeem` checks again, so that `issuer` cannot forget it
FR-11 requires a second validation at issuance. `Redeem` is the only way to the policy, so the check sits there: it runs `policy.Validate` on the document and compares the result. The caller passes the sandbox ID from the token and the account that it has just read via `GetCallerIdentity`. An account switch after the yes therefore fails here.

### The display is derived from the document
The renderer validates `Document()` again and shows the statements of that result. What the human reads and what goes to STS then provably have the same source. The raw JSON is not shown as well: it would add up to 29 lines and push the permissions out of view.

### A random code by default, "y" as opt-in
By default the human types a four-digit code from `crypto/rand` that appears in the last line. Anything else denies.

| Problem with `y` | With the code | With `y` |
|---|---|---|
| Typed ahead before the question appears | does not match | input is discarded, see below |
| Answer to a request that has just timed out hits the next one | does not match | new questions are denied until that input is finished |
| Piped input | does not match | the broker reads from the terminal, not from standard input |
| Confirmed by habit (T6) | takes a look at the end of the display | **remains** |

The code is not a secret against guessing: the agent has no access to the terminal. The price is four digits per approval, and an operator can decide against paying it.

Every approver starts with all 10,000 codes and draws a random one for each request, so a code never comes back in the same run. Codes that are only chosen at random would repeat, on average once in 10,000 requests. When none is left, requests are denied until the broker is restarted. `cmd` must create one approver per run, otherwise the supply starts again.

### The choice is made at start and only there
`cmd` will offer `serve --confirm=code|y` and pass the text to `ParseConfirmation`. Every other value is an error that ends the start, including `Y` and an empty text: whoever mistypes a security setting must notice. `cmd` must not replace an empty value by the default; the default belongs to the flag itself.

`Request` has no field for it, and `Approver` cannot be changed after `NewApprover`. A forgotten value is the zero value and therefore the code. A flag instead of an environment variable or a file keeps the setting visible in the command that started the broker.

The answer is compared exactly, after removing only the line ending (`\n` or `\r\n`). No trimming and no change of case.

### Discarding typed-ahead input
A terminal keeps an unfinished line to itself, so a program cannot see that a `y` is already waiting. It has to tell the system to drop it:

| System | Terminal | Call | Standard library |
|---|---|---|---|
| Linux | `/dev/tty` | `ioctl(TCFLSH, TCIFLUSH)` | yes; the constant `0x540B` is missing in `syscall` on amd64 and is defined here |
| macOS | `/dev/tty` | `ioctl(TIOCFLUSH)` with a pointer to `FREAD` | yes, with one use of `unsafe` |
| Windows | `CONIN$`, `CONOUT$` | `FlushConsoleInputBuffer` in `kernel32.dll` | yes, through `syscall.NewLazyDLL`; the handle needs write access |

**No dependency is needed.** `golang.org/x/sys` offers all three calls, but would only save the constant and the `unsafe`. That does not justify the first dependency of a security tool. `gosec` probably reports the `unsafe`; a `//nolint` with a reason then needs the consent of the maintainer. CI lints for Linux only, so the macOS file has to be linted with `GOOS=darwin`.

The numbers differ between processors: on MIPS and PowerPC, Linux uses another value for `TCFLSH`, and a wrong number can report success without discarding anything. So `checkPlatform` names the supported combinations: linux, darwin and windows, each on amd64 and arm64. Everywhere else the package compiles, but `OpenTerminal` fails, and the broker does not start. For Linux the value was compared with the definitions in Go for both processors; for macOS and Windows the definitions come from Go and the system itself.

What is known:
- Linux: tried on WSL2 with a pseudo-terminal. `y` was dropped with and without Enter. On a pipe the call returns an error.
- macOS and Windows: the calls compile for amd64 and arm64, but have not been run.
- Windows: Microsoft advises against `FlushConsoleInputBuffer` in general, because it drops everything at once. That is what we want here. The documentation does not say what happens to a line that a pending read already holds. The next decision avoids that case.

### Reading starts only after the question
A reader that always runs could have taken a `y` just before the input is discarded, and deliver it afterwards. So `Ask` works in this order: write the complete display, discard the input, and only then start one read in a goroutine.

A blocked read on a terminal cannot be cancelled portably, so it survives a timeout or a cancellation. What then happens depends on the setting:
- `code`: the next question takes over the pending read. No code is used twice, so an old line cannot contain the new one. The worst case is a denial.
- `y`: the next question is denied without display (`unfinished-input`) until the pending read has returned. The terminal says "Press Enter to accept new requests." when the question ends. The line that is read then is thrown away.

There is never more than one read. An overlong line is read to its end before it counts as finished, so that its rest cannot become the next answer. When the input ends, every later question is denied. With the code, input is discarded as well, but only for comfort; an error there does not matter.

### Output is written in the background
A terminal can stop accepting output, for example after Ctrl+S, and a blocked write cannot be cancelled. If `Ask` waited for it, neither the timeout nor the client could end the question. So every write runs in a goroutine, and `Ask` waits for the write, the timeout or the client, whichever comes first. The two minutes cover the whole question, including output.

- While a write is blocked, nothing is approved. This includes the line "Approved.": if it does not get through in time, the yes is taken back.
- A new request waits one second for earlier output and is then denied (`blocked-output`).
- Later messages are written after the blocked one, in order. When the terminal continues, the human sees the old question directly followed by "Not tonight. Time is up."
- No read starts before the question is written. What was typed meanwhile is discarded before the next question, and an old code does not fit it.

### The package opens the terminal itself
Standard input and output can be redirected: `yes | nottonight serve --confirm=y` would approve everything, and with a redirected output nobody would see the question. `OpenTerminal` therefore opens the terminal of the process. If there is none, the broker does not start.

### Denied instead of queued
A queue would let an agent pile up questions, and the human would answer them in a row. A second request is therefore denied at once. With one sandbox per broker nobody else is affected.

### Visible notation for agent text
Allowed as they are: printable ASCII and the letters and signs from U+00A1 to U+017F without the soft hyphen, so that names and German text stay readable. Everything else becomes `<U+202E>`, or `<0xFF>` for invalid bytes. Replacing keeps the character from the terminal like removing does, but does not hide that it was there. In a command this matters: a removed line break would join two commands into one.

An allowlist is used because lists of dangerous characters are never complete. The cost: dashes such as U+2014 and emojis appear as code points.

### Fixed line width and prefix
The renderer wraps every line at 72 characters itself. Lines with agent text start with `| `. Resources, condition keys and condition values are quoted, because all of them may contain spaces, and their continuation lines are indented with a marker. Limits after conversion: goal 200, reason 500, command 1,000 characters, so the statements stay below about 30 lines.

The text is built completely in memory and written once. A short or failed write denies.

```
=== Request 5J2K... ===
Customer:     Example GmbH
Environment:  test
Account:      111122223333
Sandbox:      example-test
Lifetime:     60 seconds

Statement 1
  WRITE  s3:PutObject
  read   s3:GetObject
  on     "arn:aws:s3:::bucket/*"
  if     "aws:ResourceAccount" StringEquals "111122223333"

--- Stated by the agent, NOT verified ---
Goal:
| Upload the test fixture
Reason:
| The integration test needs it
Command:
| aws s3 cp fixture.json s3://bucket/

2 actions, 1 WRITE, account 111122223333, 60 seconds
Type 4821 to approve. Anything else denies:
```

With `--confirm=y` the last line is `Type y to approve. Anything else denies:`.

### Read by name, everything else is a write
A read is an action whose name starts with `BatchGet`, `Describe`, `Get` or `List`, and additionally `dynamodb:Query`, `dynamodb:Scan` and `logs:FilterLogEvents`. The list lives in `approval`: `policy` uses similar prefixes to block, and changing one must not silently change the other. No colors: they would need terminal detection, and the word is enough.

### Time
Two minutes for the answer and 30 seconds until redemption are constants without configuration. Go's monotonic clock stands still on Linux while the computer sleeps. Both checks therefore also compare the wall clock, and deny if it ran backwards. The comparison is a pure function; the rest is tested with `testing/synctest`.

### Lifetime of zero is an error
`GetScopedCredentials` without a duration returns credentials that live as long as the source session. A forgotten value must not end up there. `DefaultLifetime` is an exported constant; `server` applies it if the agent names no lifetime.

## Known test gap

`revalidate` denies if a policy validates again, but gives another document. No test reaches this branch: `policy.Validated` cannot be built outside its package, and validation is idempotent (tested and fuzzed in `policy`). The branch stays as a second line of defence if that ever changes. A way to inject a wrong policy only for the test would weaken the guarantee that makes the branch unreachable. The first branch, a policy that does not validate at all, is tested with the zero value.

## Risks / Trade-offs

- [The time until a denial tells the agent something: `busy` comes at once, a wrong answer when somebody is at the terminal, a timeout after two minutes] → accepted. The text is always the same, but hiding the time would delay every denial to two minutes. The agent learns whether somebody is there, not how to get a yes.
- [An agent can use up all codes with requests that it cancels] → requests are then denied until a restart. This is the safe direction, and the terminal shows every one of these requests.
- [A terminal program that hangs itself, while the system still accepts output] → the package cannot notice this. With the code nobody can answer blindly; with `y` it is possible.

- [The operator does not read] → summary and code directly at the question; the residual risk stays (T5).
- [With `y` the human confirms by habit] → opt-in, and the help text of the flag names it. The risk stays (T6).
- [With `y` a key pressed right after the question appears counts, although nobody can have read it] → accepted. A forced pause would be the remedy, but nobody asked for it.
- [With `y` requests are denied after a timeout until Enter is pressed] → the safe direction; the terminal says what to do.
- [macOS and Windows are untested] → as in the spec, v0.1 is only tested on WSL2 Ubuntu. An error of the call denies.
- [A `Get` action has side effects or returns sensitive data] → the mark is a hint, not a check. The blocklist in `policy` is responsible for known cases.
- [A terminal narrower than 72 columns wraps by itself, and the rest of a line appears without prefix] → documented as a requirement for operation. Reading the width needs system calls per platform.
- [A long policy scrolls the top out of view] → account, number of writes and lifetime are repeated at the end.
- [The remaining lifetime of the session is only checked after the yes, in `issuer`] → the human may approve in vain. This is the safe direction, and only `issuer` may see the session.
- [Other output of the broker on the same terminal could mix with the question] → rule in `docs/architecture.md`: while a broker runs, only `approval` writes to the terminal.
