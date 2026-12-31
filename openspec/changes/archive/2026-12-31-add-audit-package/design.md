# Design

## Context

See `proposal.md` for the motivation. What shapes the approach:

- `server.AuditLog` has one method, `Record(event server.Event) error`. The server calls it in parallel, before AWS is asked and again before credentials leave the broker. An error there means that nothing is handed out.
- For `rejected`, `denied`, `refused` and `failed` the server ignores the error, because the answer is a no in any case.
- `Event` has no time. Its texts come from the agent unchanged. `Detail` of rejected requests is cut after 500 bytes.
- `policy` lets only printable ASCII through, so a validated document contains no control characters.
- `approval` already has an allowlist for characters (`visible`), but does not export it.
- The agent has no access to the host, except for the directories mounted into the sandbox.

Tried on 2026-12-31 on WSL2 (ext4), with 500 lines of 4 kB:

| | Median | 99 % | Longest |
|---|---|---|---|
| Write | 3 µs | 8 µs | 18 µs |
| Write and `fsync` | 4.5 ms | 7.0 ms | 8.3 ms |

## Goals / Non-Goals

**Goals:** a `nil` from `Record` that can be trusted; a file that is safe to look at with ordinary tools; as little code as possible in between.

**Non-Goals:**
- Tamper protection against the operator or programs of the same user. The host is trusted (threat model). Hash chains or signatures would need a key that lies on the same host.
- A guarantee against broken hardware, or a virtual disk that confirms too early.
- Several logs per broker, other formats, or a network target.

## Decisions

### API

```go
type Config struct {
    // Directory is where the log lies. Empty means the default location.
    Directory string
    // Mounted are all directories that the sandbox can see. At least one.
    Mounted []string
}

// Open creates the log file of this run.
func Open(config Config) (*Log, error)

func (l *Log) Record(event server.Event) error
// Broken is closed once the log accepts nothing more. Err says why.
func (l *Log) Broken() <-chan struct{}
func (l *Log) Err() error
func (l *Log) Path() string
func (l *Log) Close() error
```

| File | Content |
|---|---|
| `log.go` | `Open`, `Record`, `Close`, broken state, limit |
| `line.go` | event to line |
| `location.go` | default location, check against mounted directories |
| `file.go`, `file_unix.go`, `file_windows.go` | new file, permissions, storing the directory |

`audit` imports `server` for `Event`, and through it the AWS SDK. That is accepted: the interface stays where it is used, and `audit` never touches the SDK. Alternative: a package only for `Event`. It would be one more package without a decision of its own.

### `fsync` is needed
`Record` calls `Sync` after every line and returns `nil` only if both succeed. Without it, three doubts remain:

- A successful write only means that the line is in memory. If WSL2 or the host stops hard, it is gone, but the credentials exist.
- Some errors, such as a full or failing disk, may be reported only when the system stores the data.
- `issuing` is there to notice a broken disk **before** AWS is asked. Without `fsync` it might not.

The price is about 5 ms per record, 10 ms per issuance. A call to STS takes much longer.

It applies to all kinds of events. An exception for `rejected` would save time only for an agent that floods the log, and `Record` would have two meanings.

After creating the file, the directory is stored too, otherwise a crash can lose the whole file with its lines. Windows offers no such call in the standard library; there this step is left out. On macOS, `Sync` of Go already uses `F_FULLFSYNC`.

### After the first error nothing more
When `fsync` fails, Linux may drop the data and report success the next time. Trying again would therefore turn an error into a wrong `nil`. After a partial write, the next line would continue the half one.

So the first error while writing closes the log for good. `Broken` tells `cmd`, which stops the broker and shows the reason. Going on would be useless, because every issuance would be refused without the operator knowing why.

An event that is rejected because of its content does not break the log, because nothing was written.

### A new file for every run
Name: `<UTC time>-<random>.jsonl`, for example `20261231T161500Z-K7QX2M4R.jsonl`, opened with `O_CREATE|O_EXCL|O_WRONLY|O_APPEND`.

| Question | Answer with a new file |
|---|---|
| Half last line of an earlier run | stays where it is; nothing is repaired |
| Two brokers at the same time | separate files; no lock between processes |
| Wrong permissions or a link in place of the file | `O_EXCL` does not open anything that exists |
| Limit | counts from zero |

Alternative: one file for everything. Then the half line must be completed or cut off at start, which means changing an existing log, and it needs a file lock that differs between systems.

Price: many small files. `grep` handles that well. If files are joined, for example with `cat *.jsonl | jq`, a half line runs into the first line of the next file. The documentation therefore says to read file by file.

**A half line** means that `Record` never returned `nil`. If it was an `issuing`, AWS was not asked. If it was an `issued`, the credentials were not handed out, but they exist until they expire. The reverse is not true: a complete last line may belong to a record whose `fsync` failed.

### Mutex and one write
A mutex covers time, size check, write and `Sync`. The line is built completely, then written with one call. `O_APPEND` is the second barrier. The time is taken inside the lock, so the order of the lines is the order of the times, unless the clock is changed.

### Visible notation instead of only JSON escapes
JSON escapes line breaks and `ESC`, so a line can never break. That is not enough for the terminal:

- `encoding/json` does not escape C1 control characters, bidirectional overrides or zero-width characters.
- Readers decode. Tried with `jq` 1.7: `jq .` prints U+009B, U+202E and U+200B raw, and `jq -r` even `ESC`.

Every text therefore goes through the same function as in the approval display **before** it is encoded. The stored value itself is harmless, whatever a reader does with it, and it looks the same as what the human saw.

Price: the exact original is lost, and an agent can write `<U+001B>` literally. Both do not matter for the question what was requested. The spec already demands this notation.

The function moves to `internal/plaintext`, unchanged, with its tests. Copying it would create two allowlists that drift apart. Alternative: export it from `approval`. Then the log would depend on the package that talks to the human.

It is applied to all text fields, not only to the four of the agent. Then nobody has to remember which ones are dangerous, and a test can check every field of `Event` by reflection.

### Fields

| Field | From |
|---|---|
| `time` | log, UTC, RFC 3339 with fractions |
| `kind`, `operation`, `exchange_id`, `request_id` | event |
| `sandbox_id`, `account` | event |
| `policy` | event, as a JSON object |
| `lifetime_seconds` | event |
| `goal`, `reason`, `command` | event, visible notation |
| `cause`, `detail` | event, visible notation |
| `access_key_id`, `expires` | event |

The policy is stored as an object and not as text, so that it can be searched. It contains only printable ASCII and is not changed; a test compares the bytes. A document that is not a JSON object, contains other characters, or would be rewritten by the encoder (spaces, `\u0041`) is an error, because then it does not come from `policy`.

A test fails if `Event` gets a field that no line contains.

### Permissions
Directory `0700`, file `0600`. After opening, the mode is read again: if group or others have any right, `Open` fails. The umask can only remove rights, so this mainly finds two cases: a directory that already existed, and file systems that ignore permissions, such as `/mnt/c` in WSL2.

Tried on 2026-12-31: on `/mnt/c` a new directory has mode 0777, and `Open` refuses with an error that names the problem.

An existing directory is not corrected silently. Whoever opened it may have had a reason, and somebody may have read it already.

Windows: Go's permissions have no effect there. The default location lies in the profile of the user, which other normal users cannot read. This is documented, not checked.

### Location

| System | Default |
|---|---|
| Linux | `$XDG_STATE_HOME/nottonight/audit`, otherwise `~/.local/state/nottonight/audit` |
| macOS | `~/Library/Application Support/nottonight/audit` |
| Windows | `%LocalAppData%\nottonight\audit` |

**Check against mounted directories:** the broker cannot know what `sbx` mounts, so the operator has to name it. An empty list is an error; forgetting it would switch the check off without notice.

The directory of the log is resolved with `filepath.EvalSymlinks`. Then it and all its parents are compared with every mounted directory by `os.SameFile`. This compares the file itself, not its name, so links, `..`, and upper and lower case on macOS and Windows make no difference. Comparing texts would fail there, and for `/home/me/app` and `/home/me/app-logs`. A mounted directory that does not exist is an error.

If the directory of the log is missing, it is created before the check. A wrong setting can therefore leave an empty directory in the workspace.

### Limit instead of rotation
A holder of the token can cause records without a human: rejected content, unknown paths, a second question while one is open. The largest ones have about 6 kB. With about 5 ms per record this makes more than 1 MB per second, or about 100 GB per day.

**64 MiB per run.** That is enough for about 5,000 approved requests with the largest texts. When a line does not fit any more, the log writes a last record with the kind `log-full`, for which space is reserved, and is broken from then on.

| Alternative | Why not |
|---|---|
| No limit, accepted risk | fills the disk of the host and stops more than the broker |
| Leave out `rejected` when space gets short | an attacker could first flood the log and then act without records |
| Rotation with deletion | an attacker could push out the records that show the attack |
| Limit per minute | same gap as leaving out, plus a clock |

**Accepted:** the sandbox can end its own access, in the worst case in about a minute. It gains nothing, the operator sees why, and a restart needs a new token. Only the operator starts the broker, so the number of files stays in human hands. NotTonight never deletes logs.

### Tests
Real files in a temporary directory. Errors of the disk come from a small unexported interface for write, sync and close, because a full disk cannot be created portably. Whether the directory is really stored would only show after a crash of the system; a test checks that a failure of this step is an error. Tests with `server` use real HTTP requests; one of them hands out credentials and looks for the secrets in the file.

CI runs the tests on Linux, macOS and Windows, because default location, permissions and upper and lower case differ.

## Risks / Trade-offs

- [`fsync` can hang, for example with a network drive] → `Record` hangs too. An approval expires after 30 seconds and the answer after 3 minutes, so nothing is handed out.
- [WSL2 stores its disk in a file on Windows; whether Windows confirms honestly is out of reach] → affects only a hard stop of the whole computer.
- [The operator names the wrong mounted directory] → the check passes although it should not. The default location is outside of a normal workspace; `docs/architecture.md` shows how to list the mounts with `sbx inspect`.
- [Whoever mounts the whole home directory gives the sandbox the log, but also `~/.aws`] → the check finds it, if it is named.
- [During a flood, records wait for each other: rejections because of `busy`, an unknown path or a wrong method are recorded outside of the slots of `server`, so their number is not limited. With 5,000 waiting records and 4.5 ms each, one more would wait about 22 seconds (calculated), and an issuance needs two] → an approval can expire, and nothing is handed out. Only the own sandbox is affected, but connections pile up on the host. To be solved in `server` by a limit for connections, in a change of its own. Leaving out these records would create a gap.
- [Files pile up] → small in normal use. The documentation names the location; deleting is up to the operator.
- [Goal, reason and command can contain customer data] → readable for the owner only, never uploaded.
