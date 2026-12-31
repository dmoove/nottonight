# audit-log Specification

## Purpose

Defines what the audit log of the broker contains, when a record counts as stored, who can read it, where it lies, and what happens if it breaks or is full. Any doubt means that nothing is issued.

## Requirements

### Requirement: One JSON object per line
The log MUST contain one JSON object per event, each on a line of its own that ends with a line break. Every record MUST contain the time at which it was written, the kind of the event and the exchange ID. Fields without a value MUST be left out. The last record of a full log belongs to no request and has no exchange ID.

#### Scenario: Issued credentials
- **WHEN** credentials were issued for an approved request
- **THEN** the record contains request ID, sandbox, account, policy, lifetime, goal, reason, command, access key ID and expiry

#### Scenario: Policy
- **WHEN** a record contains a policy
- **THEN** it is exactly the document that was validated

#### Scenario: Event without a kind or exchange ID
- **WHEN** an event lacks its kind or exchange ID, or has a policy that is not a JSON object
- **THEN** it is not recorded and an error is reported

### Requirement: No secrets in the log
The log MUST NOT contain a secret key, a session token, the token of the broker or an approval code.

#### Scenario: Complete run
- **WHEN** a baseline and an elevate request were answered with credentials
- **THEN** none of these values appears in the file

### Requirement: Success means stored
A record MUST be reported as successful only after the operating system confirmed that the complete line is on the disk. An incomplete write, an error, or a confirmation that fails MUST be reported as an error.

#### Scenario: Disk is full
- **WHEN** only a part of a line can be written
- **THEN** an error is reported

#### Scenario: Disk does not confirm
- **WHEN** the line was written, but the operating system reports an error when it is asked to store it
- **THEN** an error is reported, although the line may be in the file

#### Scenario: New file
- **WHEN** the broker starts
- **THEN** the new file itself is stored in its directory before the first record can succeed

### Requirement: A broken log stays broken
After the first error while writing, the log MUST reject every further record until the broker is restarted, and MUST tell the broker so that it can stop. It MUST NOT try again.

#### Scenario: Disk works again
- **WHEN** a write failed and the next one would succeed
- **THEN** the next record is rejected too, and nothing more is written

#### Scenario: Faulty event
- **WHEN** an event is rejected because of its content, before anything was written
- **THEN** later records still work

### Requirement: Parallel records never mix
Records that arrive at the same time MUST end up as complete lines, one after the other. Two brokers that run at the same time MUST NOT write into the same file.

#### Scenario: Many records at once
- **WHEN** many records are written in parallel
- **THEN** every line is one complete record, and each record appears exactly once

#### Scenario: Two brokers
- **WHEN** two brokers start in the same moment
- **THEN** each one has a file of its own

### Requirement: Text cannot control a reader
A line MUST consist only of printable ASCII and the letters and signs of Latin-1 and Latin Extended-A. Every other character of a value MUST be stored in the visible notation of the approval display. This MUST also hold after a reader has decoded the JSON.

#### Scenario: Line break in a goal
- **WHEN** a goal contains a line break followed by text that looks like a record
- **THEN** the log contains one line, and the line break is shown as `<U+000A>`

#### Scenario: Escape sequence
- **WHEN** goal, reason, command or detail contains an ANSI escape sequence, a C1 control character, a bidirectional override or invalid UTF-8
- **THEN** neither the line nor the decoded value contains it, and the reader sees that it was there

#### Scenario: Umlauts
- **WHEN** a reason contains `ü`
- **THEN** it stays readable

### Requirement: Only the owner has access
Directory and file MUST be accessible to the owner only. On systems with POSIX permissions, the broker MUST check this after creating them and MUST NOT start if others have access.

#### Scenario: Directory is open to others
- **WHEN** the directory exists and others may read, write or enter it
- **THEN** the broker does not start, names the problem, and does not change the permissions itself

#### Scenario: File system without permissions
- **WHEN** the file system ignores permissions, such as a Windows drive in WSL2
- **THEN** the broker does not start

### Requirement: Existing records are never touched
The log MUST only append to a file that it created itself in this run. It MUST NOT open, change, rename or delete a file of an earlier run.

#### Scenario: File exists already
- **WHEN** a file or a link with the name of the new file exists
- **THEN** the broker does not start, and the existing file stays as it is

#### Scenario: Half line after a crash
- **WHEN** an earlier run ended in the middle of a line
- **THEN** that line stays as it is, and the new run writes into another file

#### Scenario: Meaning of a half line
- **WHEN** the last line of a file is not complete
- **THEN** its record was never confirmed: the broker did not take the step that depended on it

### Requirement: Outside of the sandbox
The operator MUST name every directory that is mounted into the sandbox. The broker MUST NOT start if the log lies in one of them, or if none is named.

#### Scenario: Log in the workspace
- **WHEN** the directory of the log is a mounted directory or lies below one
- **THEN** the broker does not start

#### Scenario: Detour
- **WHEN** the path leads into a mounted directory through a symbolic link, `..` or other upper and lower case
- **THEN** the broker does not start

#### Scenario: Similar name
- **WHEN** the workspace is `/home/me/app` and the log lies in `/home/me/app-logs`
- **THEN** the broker starts

### Requirement: Safe default location
Without a setting, the log MUST lie in the directory for application state of the user, not in the current directory.

#### Scenario: Default on Linux
- **WHEN** no directory is set
- **THEN** the log lies in `nottonight/audit` below `$XDG_STATE_HOME`, or below `~/.local/state` if the variable is empty or not an absolute path

#### Scenario: No home directory
- **WHEN** the directory of the user cannot be determined
- **THEN** the broker does not start, and it does not use another location

### Requirement: Bounded size
One run MUST NOT write more than 64 MiB. When the next record does not fit any more, the log MUST write a last record that says so and then behave like a broken log.

#### Scenario: Sandbox floods the log
- **WHEN** the holder of the token causes rejected requests until the limit is reached
- **THEN** nothing more is recorded or issued until the operator restarts the broker, and the last record of the file names the reason

#### Scenario: No silent gap
- **WHEN** the limit is near
- **THEN** no kind of record is left out to save space
