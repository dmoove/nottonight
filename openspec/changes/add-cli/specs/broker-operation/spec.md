# Spec Delta

## Purpose

Defines how the operator starts the broker on the host, what prevents a start, what the broker shows on the terminal besides requests, and when it ends.

## ADDED Requirements

### Requirement: Settings come from the operator only
`serve` MUST take all settings from its flags: profile, account, sandbox, customer, environment, port, confirmation, audit directory and mounted directories. Only port (8765), confirmation (`code`) and audit directory have a default. It MUST reject unknown flags and additional arguments.

#### Scenario: Missing setting
- **WHEN** profile, account, sandbox, customer or environment is missing
- **THEN** the broker does not start and names the missing flag

#### Scenario: Forgotten dashes
- **WHEN** an argument remains after the flags, such as `confirm y`
- **THEN** the broker does not start

### Requirement: Confirmation is a flag of the start
The way to confirm MUST be set only by `--confirm` with the value `code` or `y`. An environment variable, a file or a request MUST NOT be able to change it.

#### Scenario: Unknown value
- **WHEN** `--confirm` is empty or has a value such as `Y`, `yes` or `none`
- **THEN** the broker does not start

#### Scenario: No value
- **WHEN** `--confirm` is not given
- **THEN** requests are confirmed with a code

### Requirement: Mounted directories are named
`serve` MUST require at least one `--mounted` and accept it several times. Every named directory MUST be part of the check that keeps the audit log away from the sandbox.

#### Scenario: None named
- **WHEN** `--mounted` is missing
- **THEN** the broker does not start

#### Scenario: Several directories
- **WHEN** three directories are named and the audit log lies in the last one
- **THEN** the broker does not start

### Requirement: No start with a failed part
The broker MUST NOT accept requests, and MUST NOT show a token, unless the settings are valid and terminal, account check, audit log and port all succeeded. It MUST end with an exit code other than 0 and name the part that failed.

#### Scenario: One part fails
- **WHEN** the terminal, the account check, the audit log or the port fails
- **THEN** the broker ends, no later part is started, no token is shown, and the port accepts no connection

#### Scenario: Wrong account
- **WHEN** the session of the profile belongs to another account than `--account`
- **THEN** the broker ends and creates no audit file

### Requirement: Setup lines are shown once
After a successful start and before it answers the first request, the broker MUST show once the lines that set URL and token in the sandbox, together with sandbox, customer, environment, account and the path of the audit log. It MUST NOT serve if they cannot be shown.

#### Scenario: Setup lines work
- **WHEN** the operator pastes the shown lines into a shell in the sandbox
- **THEN** `creds` and `elevate` find the broker there without further flags

### Requirement: Token appears on the terminal only
The token MUST be written to the terminal that the broker was started from, never to standard output, standard error, a file or a log.

#### Scenario: Redirected output
- **WHEN** standard output and standard error of `serve` are redirected to files
- **THEN** the token appears on the terminal and in none of the files

#### Scenario: Audit log
- **WHEN** a run has ended
- **THEN** its audit log does not contain the token

### Requirement: Only the approval display uses the terminal while serving
From the first request until the server has ended, nothing else in the broker MUST write to the terminal, standard output or standard error, or read from standard input. This includes messages of libraries and programs that the AWS profile starts through these streams.

#### Scenario: Profile with a helper program
- **WHEN** the profile uses `credential_process`, and the program writes to standard error or reads standard input during a renewal
- **THEN** its text does not appear on the terminal, and it receives no input

#### Scenario: Message of a library
- **WHEN** a library writes a message to its default log
- **THEN** it does not appear on the terminal

### Requirement: Operator can stop the broker
Ctrl+C MUST stop the broker. It MUST accept no new requests, end open ones without issuing anything further, close the audit log after that, and exit with code 0.

#### Scenario: Stop during a question
- **WHEN** the operator presses Ctrl+C while a question is open
- **THEN** the request is denied, nothing is issued, and the broker ends

#### Scenario: Broker hangs while it stops
- **WHEN** the operator presses Ctrl+C a second time
- **THEN** the program ends at once

### Requirement: Broken audit log stops the broker
When the audit log accepts nothing more, the broker MUST stop by itself, show the reason that the log gives, and exit with a code other than 0.

#### Scenario: Log is full
- **WHEN** the sandbox has filled the audit log of the run
- **THEN** the broker ends and says that the log is full

#### Scenario: Broken log and Ctrl+C
- **WHEN** the log breaks and the operator presses Ctrl+C at the same time
- **THEN** the reason is still shown and the exit code is not 0
