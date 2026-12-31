# request-approval Specification

## Purpose

Defines how the broker shows a validated request to a human, which answer counts as a yes, and what the resulting approval permits. Everything else is a denial.

## Requirements

### Requirement: Complete requests only
The broker MUST reject a request before display if the policy is not validated, or if sandbox, customer, environment, goal, reason or command is missing. The error MUST name what is wrong, so that the agent can correct it.

#### Scenario: Policy was not validated
- **WHEN** a request carries a policy that did not come from a successful validation
- **THEN** it is rejected and nothing is shown

#### Scenario: Missing statement
- **WHEN** goal, reason or command is empty or contains neither a visible letter nor a digit; letters that Unicode defines as invisible, such as the Hangul filler, do not count
- **THEN** the request is rejected and nothing is shown

#### Scenario: Oversized statement
- **WHEN** goal, reason or command is longer in its displayed form than its limit
- **THEN** the request is rejected, not shortened, because a shortened text hides something from the human

### Requirement: Bounded lifetime
The lifetime MUST be a whole number of seconds from 1 second to 15 minutes. The default for a request that names none is 60 seconds. The broker MUST NOT adjust a lifetime silently.

#### Scenario: Outside the limits
- **WHEN** the lifetime is zero, negative, longer than 15 minutes or contains a fraction of a second
- **THEN** the request is rejected and nothing is shown

#### Scenario: Shown lifetime
- **WHEN** a request is shown
- **THEN** the display contains exactly the lifetime that the approval will carry

### Requirement: Readable display of the permissions
The broker MUST show request ID, sandbox, customer, environment, account, lifetime, and every action, resource and condition of the policy. The permissions MUST be derived from the exact document that the approval will carry.

#### Scenario: Several statements
- **WHEN** a policy has several statements
- **THEN** each one is shown with its own actions, resources and conditions, including the account condition that the broker added

#### Scenario: All resources
- **WHEN** a statement has the resource `*`
- **THEN** the display says that it means every resource in the account

#### Scenario: Condition that is weaker than it looks
- **WHEN** a condition uses `ForAllValues:StringEquals`
- **THEN** the display says that it is also met if the key is missing

### Requirement: Write permissions are highlighted
The broker MUST mark every action as a write unless its name is known to be a read. The mark MUST be text and MUST NOT depend on color.

#### Scenario: Unknown action
- **WHEN** an action has a name that the broker does not recognize as a read
- **THEN** it is marked as a write

#### Scenario: Summary next to the question
- **WHEN** a request is shown
- **THEN** the number of actions, the number of writes, the account and the lifetime are repeated directly above the question

### Requirement: Agent statements are separate and unverified
Goal, reason and command MUST appear below the permissions, under a heading that marks them as unverified statements by the agent. Every displayed line of them MUST carry a prefix that the agent cannot remove.

#### Scenario: Statement imitates the display
- **WHEN** a goal contains line breaks or long runs of spaces followed by text such as `Account: 111122223333`
- **THEN** that text only appears in lines that carry the prefix

### Requirement: No text controls the terminal
Text that the agent can influence, including resources and condition values, MUST NOT reach the terminal with control characters, or with invisible or direction-changing characters. In statements by the agent such characters MUST be replaced by a visible notation.

#### Scenario: Escape sequence
- **WHEN** a statement contains an ANSI escape sequence, a carriage return or a backspace
- **THEN** the terminal receives none of these characters and the human sees that they were there

#### Scenario: Invisible or direction-changing character
- **WHEN** a statement contains a zero-width character, a bidirectional override or invalid UTF-8
- **THEN** it is shown in visible notation

#### Scenario: Long resource
- **WHEN** a resource or condition value contains enough spaces to wrap into a new line
- **THEN** the continuation is recognizable as part of that value

### Requirement: Only an explicit yes approves
The broker MUST approve only if the human enters exactly the expected answer: the random code shown with this request, or `y` if the broker was started that way. A code MUST NOT be used twice while the broker runs, and MUST NOT leave the terminal.

#### Scenario: Correct code
- **WHEN** the broker asks for a code and the human enters the shown code in time
- **THEN** the request is approved

#### Scenario: Any other answer to the code
- **WHEN** the broker asks for a code and the human enters nothing, `y`, `yes`, a wrong code or an overlong line
- **THEN** the request is denied without a second attempt

#### Scenario: Plain y
- **WHEN** the broker was started with `y` and the human enters exactly `y` in time
- **THEN** the request is approved

#### Scenario: Almost y
- **WHEN** the broker was started with `y` and the human enters nothing, `Y`, `yes`, `y` with a space before or after it, or an overlong line
- **THEN** the request is denied without a second attempt

#### Scenario: All codes are used
- **WHEN** every possible code was used since the broker started
- **THEN** further requests are denied without display, and the terminal says that the broker has to be restarted

### Requirement: Confirmation is chosen at start
The way to confirm MUST be set only when the broker starts on the host. Without a setting it MUST be the code. Nothing in a request MUST be able to change or name it.

#### Scenario: No setting
- **WHEN** the broker starts without a setting
- **THEN** it asks for the code

#### Scenario: Unknown value
- **WHEN** the setting is anything but `code` or `y`, including `Y` and an empty value
- **THEN** the broker does not start, and it does not fall back to a default

#### Scenario: Agent asks for y
- **WHEN** the statements of an agent ask to confirm with `y` while the broker uses the code
- **THEN** `y` still denies the request

### Requirement: Typed-ahead input never approves
Input from before the question is shown MUST NOT approve a request. With `y` the broker MUST discard such input after the request is shown and before it accepts an answer, and MUST deny if it cannot make sure of that.

#### Scenario: Typed ahead
- **WHEN** `y` was typed before the question, with or without Enter
- **THEN** it does not approve the request, also if the human presses Enter afterwards

#### Scenario: Code of an earlier request
- **WHEN** the code of a request that timed out is entered while a later request is open
- **THEN** it does not approve the later request

#### Scenario: Late y
- **WHEN** a question with `y` has timed out and its input was not completed
- **THEN** further requests are denied without display until the human presses Enter, and the terminal says so

#### Scenario: Discarding fails
- **WHEN** the broker uses `y` and the terminal reports an error while discarding input
- **THEN** the request is denied

### Requirement: Real terminal only
The broker MUST show requests and read answers on the terminal that it was started from, also if its standard input or output is redirected.

#### Scenario: Piped answers
- **WHEN** a program feeds `y` lines into the standard input of the broker
- **THEN** they do not approve anything

#### Scenario: No terminal
- **WHEN** the broker is started without a terminal
- **THEN** it does not start

#### Scenario: Platform that was not checked
- **WHEN** the broker is started on a system or processor for which discarding input was not checked
- **THEN** it does not start, and it never reports that input was discarded there

### Requirement: Doubt means denial
The broker MUST deny a request if no answer arrives within 2 minutes, if the terminal fails, or if the client gives up. A denial MUST carry the message "Not tonight." and MUST NOT tell the agent the cause; the cause is available to the broker.

#### Scenario: Timeout
- **WHEN** no answer arrives in time
- **THEN** the request is denied, and a later answer has no effect

#### Scenario: Terminal fails
- **WHEN** the request cannot be written completely, or the input ends or returns an error
- **THEN** the request is denied

#### Scenario: Client gives up
- **WHEN** the request is cancelled while the question is open
- **THEN** it is denied and the terminal says so

### Requirement: Blocked output approves nothing
The timeout and a cancellation MUST end a request also while the terminal does not accept output. Nothing MUST be approved until all earlier output is written, whatever is entered meanwhile.

#### Scenario: Output blocks while the request is shown
- **WHEN** the terminal does not accept output, for example after Ctrl+S, and the time is up or the client gives up
- **THEN** the request is denied without waiting for the terminal

#### Scenario: Output blocks after the yes
- **WHEN** the human answered correctly, but the terminal does not accept the confirmation in time
- **THEN** the request is denied, and the terminal says so once it continues

#### Scenario: Request while old output is blocked
- **WHEN** a request arrives while output of an earlier one is still blocked
- **THEN** it is denied without display

#### Scenario: Late answer to a blocked question
- **WHEN** the terminal continues and shows a question that has already ended
- **THEN** it also shows that the question is over, and an answer to it does not approve any later request

### Requirement: One question at a time
The broker MUST show at most one open request. A further request MUST be denied immediately and MUST NOT wait in a queue.

#### Scenario: Parallel requests
- **WHEN** a second request arrives while a question is open
- **THEN** the second one is denied without display, and the open question is not affected

### Requirement: Approval is bound to what was shown
An approval MUST be bound to the request ID, sandbox ID, account, policy document and lifetime that were shown. The broker MUST generate the request ID itself. None of these values can be changed afterwards.

#### Scenario: Other sandbox or account
- **WHEN** an approval is redeemed for another sandbox or another account
- **THEN** nothing is released

#### Scenario: Policy is validated again
- **WHEN** an approval is redeemed
- **THEN** its policy is validated again, and nothing is released unless the result is the identical document

#### Scenario: Not a real approval
- **WHEN** an approval did not come from a yes by the human
- **THEN** redeeming it fails

### Requirement: Approval works exactly once
An approval MUST release its content at most once, also with parallel attempts. Every attempt MUST consume it, including a failed one.

#### Scenario: Parallel attempts
- **WHEN** many attempts redeem the same approval or copies of it at the same time
- **THEN** exactly one succeeds

#### Scenario: Attempt after a failure
- **WHEN** an attempt failed, for example because of the wrong account
- **THEN** a correct attempt afterwards fails too

### Requirement: Approval expires
An approval MUST be redeemed within 30 seconds after the yes. This is independent of the lifetime of the credentials.

#### Scenario: Too late
- **WHEN** an approval is redeemed after 30 seconds
- **THEN** nothing is released

#### Scenario: Computer was suspended or the clock was set back
- **WHEN** the wall clock shows that the period has passed, or shows a time before the yes
- **THEN** nothing is released

### Requirement: Request ID is available for the audit log
The broker MUST be able to read the request ID of an approval and of a denied request that was prepared for display. Reading it MUST NOT consume the approval. The message of a denial MUST NOT contain it.

#### Scenario: Approved request
- **WHEN** a request was approved
- **THEN** the broker can read the ID that the human saw, and the approval still works exactly once

#### Scenario: Denied after display
- **WHEN** a request was shown and then denied
- **THEN** the broker can read the ID that the human saw

#### Scenario: Denied without display
- **WHEN** a request was denied before it was prepared for display, for example because another question was open
- **THEN** there is no request ID

#### Scenario: Not a real approval
- **WHEN** an approval did not come from a yes by the human
- **THEN** its request ID is empty
