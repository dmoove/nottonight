# Spec Delta

## Purpose

Defines how the commands inside the sandbox reach the broker, what they print, and how an approved command runs with its credentials and with nothing else.

## ADDED Requirements

### Requirement: Broker is named by the environment
`creds` and `elevate` MUST read the URL of the broker from `NOTTONIGHT_URL` and the token from `NOTTONIGHT_TOKEN`. They MUST NOT offer a flag for either, and MUST NOT print the token. If one is missing or invalid, nothing MUST be sent.

#### Scenario: Token as a flag
- **WHEN** a caller passes `--token`
- **THEN** the command fails because of an unknown flag

#### Scenario: Missing variable
- **WHEN** `NOTTONIGHT_URL` or `NOTTONIGHT_TOKEN` is not set or empty
- **THEN** the command fails and names the variable, but not its value

### Requirement: Token goes to the broker only
The commands MUST only accept a URL of the form `http://<host>:<port>` whose host is `host.docker.internal`, `localhost` or `127.0.0.1`. They MUST NOT follow redirects.

#### Scenario: Other host
- **WHEN** the URL names another host, contains a user name or a path, or uses another scheme
- **THEN** nothing is sent

#### Scenario: Redirect
- **WHEN** the answer is a redirect, to whatever target
- **THEN** the target receives no request, and the command fails

### Requirement: Answers are bounded and checked
The commands MUST accept credentials only from an answer with status 200 of at most 64 KiB that is exactly one JSON object with version 1, access key ID, secret key, session token and expiry, all filled in. Everything else MUST be a failure.

#### Scenario: Oversized answer
- **WHEN** the answer is larger than the limit or never ends
- **THEN** the command stops reading and fails

#### Scenario: Incomplete credentials
- **WHEN** a field is missing, empty, unknown or appears twice
- **THEN** the command fails and prints no part of the answer

#### Scenario: Error page with status 200
- **WHEN** something in between answers with an HTML page and status 200
- **THEN** the command fails

### Requirement: Commands wait long enough and not forever
`elevate` MUST wait longer than the broker needs for the 2 minutes of the question and the issuance, and then give up. `creds` MUST give up earlier, because nobody is asked. Neither MUST repeat a request.

#### Scenario: Late yes
- **WHEN** the human approves shortly before the 2 minutes end
- **THEN** the command still runs

#### Scenario: Broker hangs
- **WHEN** the broker accepts the connection and never answers
- **THEN** the command fails after its time limit, and nothing runs

### Requirement: Text from outside is harmless
Text of an answer that is shown on standard error MUST be limited in length and MUST use the visible notation for control characters.

#### Scenario: Escape sequence in an answer
- **WHEN** the text of a refusal contains an escape sequence
- **THEN** it appears as visible notation and has no effect on the terminal

### Requirement: creds prints credentials and nothing else
`creds` MUST take no arguments. On success it MUST write exactly the `credential_process` JSON to standard output and nothing to standard error. On failure it MUST write nothing to standard output, the reason to standard error, and exit with a code other than 0.

#### Scenario: Success
- **WHEN** an AWS tool runs `nottonight creds` as its `credential_process`
- **THEN** it can use the output as it is

#### Scenario: Failure
- **WHEN** the broker refuses or cannot be reached
- **THEN** standard output is empty, and the exit code is not 0

### Requirement: elevate needs a complete request
`elevate` MUST require `--policy` with a file, `--goal`, `--reason`, and `--` followed by a command. `--lifetime` is optional; without it, the broker decides. It MUST fail before it sends anything if one of them is missing, the policy file cannot be read or is no JSON, or the command does not exist.

#### Scenario: Missing part
- **WHEN** `--policy`, `--goal`, `--reason`, `--` or the command is missing
- **THEN** nothing is sent and nothing runs

#### Scenario: Unknown command
- **WHEN** the program of the command is not found
- **THEN** the human is not asked

#### Scenario: Impossible lifetime
- **WHEN** `--lifetime` is given as zero, negative or with a fraction of a second
- **THEN** it is rejected and never replaced by the default

### Requirement: The command that was sent is the one that runs
The text that `elevate` sends MUST describe the program and every argument unambiguously. After the approval exactly this program MUST run with exactly these arguments, without a shell in between. A command that cannot be described exactly MUST be rejected before anything is sent.

#### Scenario: Different arguments look different
- **WHEN** one command has the argument `a b` and another one has the two arguments `a` and `b`
- **THEN** the human sees different texts

#### Scenario: Shell characters
- **WHEN** an argument contains `$(id)`, `;`, `*` or a quote
- **THEN** the program receives it unchanged, and nothing in it is executed

#### Scenario: Invalid text
- **WHEN** an argument is not valid UTF-8
- **THEN** nothing is sent and nothing runs

### Requirement: Nothing runs without a yes
If the broker does not hand out complete credentials for whatever reason, `elevate` MUST NOT run the command. It MUST show the reason on standard error and exit with code 125.

#### Scenario: Denied
- **WHEN** the human denies the request
- **THEN** the command does not run, standard error shows "Not tonight.", and the exit code is 125

#### Scenario: Cancelled while waiting
- **WHEN** `elevate` is interrupted while the question is open
- **THEN** the connection is closed, so that the question ends, and the command does not run

### Requirement: Credentials only in the environment of the command
`elevate` MUST pass the credentials only through the environment of the command. It MUST NOT write them to a file, standard output or standard error, or pass them as arguments.

#### Scenario: Successful run
- **WHEN** an approved command has ended
- **THEN** no file was written by `elevate`, and its output contains only what the command wrote

### Requirement: No other AWS credentials reach the command
`elevate` MUST remove `AWS_PROFILE` and all other known variables that name or contain AWS credentials from the environment of the command, before it adds the approved ones. All other variables MUST stay as they are.

#### Scenario: Baseline profile is set
- **WHEN** `AWS_PROFILE` points to the profile with the baseline credentials
- **THEN** the command uses the approved credentials

#### Scenario: Old session token
- **WHEN** `AWS_SECURITY_TOKEN`, a role or a container endpoint is set
- **THEN** the command does not see it

#### Scenario: Region
- **WHEN** `AWS_REGION` is set
- **THEN** the command sees it unchanged

### Requirement: Result of the command is passed on
The command MUST use standard input, output and error of `elevate`. `elevate` MUST exit with the exit code of the command, or with 128 plus the number of the signal that ended it. If the command could not be started after the approval, the exit code MUST be 125.

#### Scenario: Command fails
- **WHEN** the approved command exits with code 3
- **THEN** `elevate` exits with code 3

#### Scenario: Command is killed
- **WHEN** a signal ends the command
- **THEN** `elevate` does not exit with 0

#### Scenario: elevate is asked to end
- **WHEN** `elevate` receives a termination signal while the command runs
- **THEN** it passes it on and waits for the command, so that no command keeps running with credentials unnoticed
