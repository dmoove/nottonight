# broker-api Specification

## Purpose

Defines who may talk to the broker, what a request from the sandbox must look like, which limits apply, and what must be recorded before credentials are handed out. Everything else is refused.

## Requirements

### Requirement: Local address only
The broker MUST accept connections on the IPv4 address `127.0.0.1` only. No setting MUST be able to change the address.

#### Scenario: Other interface
- **WHEN** a client connects to the port on any other address of the host
- **THEN** no connection is established

#### Scenario: Port is taken
- **WHEN** another program already uses the port
- **THEN** the broker does not start, and it does not choose another port

### Requirement: Identity comes from the token alone
The broker MUST derive the sandbox only from the token of a request. It MUST NOT use the source address, any other header or the content for this.

#### Scenario: Request through the proxy
- **WHEN** a request of the sandbox arrives from a local address, because the `sbx` proxy forwards it
- **THEN** it is treated like any other: without the token it is refused, with the token it belongs to the sandbox of the token

#### Scenario: Agent names another sandbox
- **WHEN** a request with a valid token names a sandbox, a customer or an account in its content
- **THEN** it is rejected because of the unknown field

#### Scenario: Forwarding headers
- **WHEN** a request carries headers such as `X-Forwarded-For` or `Forwarded`
- **THEN** they have no effect

### Requirement: One random token per start
The broker MUST create a new random token with at least 128 bits at every start, bound to one sandbox, customer, environment and account. Nobody MUST be able to choose it.

#### Scenario: Token of an earlier start
- **WHEN** a request carries the token of an earlier run
- **THEN** it is refused

#### Scenario: Incomplete setup
- **WHEN** sandbox, customer, environment, account or audit log is missing at start
- **THEN** the broker does not start

### Requirement: No valid token, no effect
The broker MUST refuse a request without exactly one valid token before it reads the content. The refusal MUST NOT reach the terminal, AWS or the approval, and MUST NOT tell what was wrong or whether the path exists.

#### Scenario: Missing or wrong token
- **WHEN** a request has no token, a wrong one, only the start of the right one, or two authorization headers
- **THEN** it is refused, with the same answer in all cases

#### Scenario: Flood of requests
- **WHEN** many requests with wrong tokens arrive while a question is open
- **THEN** the terminal shows nothing about them, and the open question can still be answered

#### Scenario: Unknown path without a token
- **WHEN** a request without a token names an unknown path
- **THEN** the answer is the same as for a known path

### Requirement: Host header is checked first
The broker MUST refuse a request, even with a valid token, unless its host is `127.0.0.1`, `localhost` or `host.docker.internal` together with the port of the broker. This prevents DNS rebinding.

#### Scenario: DNS rebinding
- **WHEN** a web page lets its own name point to `127.0.0.1` and sends a request to the broker
- **THEN** it is refused because the host is the name of the page

#### Scenario: Similar names
- **WHEN** the host is empty, has another port or no port, or is a name such as `localhost.example.com`
- **THEN** the request is refused

### Requirement: Web pages get no access
The broker MUST NOT send any header that permits a web page of another origin to read an answer or to send the token.

#### Scenario: Preflight
- **WHEN** a browser asks with `OPTIONS` whether a page may send an authorization header
- **THEN** the answer is a refusal without permission headers

### Requirement: Bounded size
The broker MUST reject a request whose header or content exceeds a fixed limit. It MUST NOT process the part that it has read.

#### Scenario: Oversized content
- **WHEN** the content is larger than 32 KiB, with or without a stated length
- **THEN** the request is rejected and nothing is shown

#### Scenario: Oversized header
- **WHEN** the header is much larger than 8 KiB
- **THEN** the request is refused

### Requirement: Bounded duration
The broker MUST end every request after a fixed time. Header and content MUST arrive within 10 seconds. Later answers MUST NOT hand out credentials.

#### Scenario: Slow client
- **WHEN** a client sends its header or content byte by byte for longer than the limit
- **THEN** the connection is closed and nothing is shown

#### Scenario: Time for the human
- **WHEN** the human answers shortly before the question times out
- **THEN** the credentials still reach the client

#### Scenario: Client gives up
- **WHEN** the client closes the connection while the question is open, and sent nothing after its request
- **THEN** the question ends and nothing is issued

#### Scenario: Client sends more than its request and gives up
- **WHEN** the client sends further bytes after its request and then closes the connection
- **THEN** the question can stay open until its timeout, a yes is still needed, and credentials that are issued after it reach nobody

### Requirement: Bounded parallel work
The broker MUST process only a few requests with a valid token at the same time and MUST refuse further ones at once, without a queue.

#### Scenario: Too many requests
- **WHEN** a sandbox sends more requests than permitted in parallel
- **THEN** the surplus is refused without a call to AWS and without display

### Requirement: Baseline without input
A baseline request MUST NOT carry any content. The broker MUST answer it without asking the human.

#### Scenario: Baseline credentials
- **WHEN** a sandbox with a valid token asks for baseline credentials
- **THEN** it gets them without any output on the terminal

#### Scenario: Baseline with wishes
- **WHEN** a baseline request carries content, such as a policy or a lifetime
- **THEN** it is rejected, not answered without the wishes

### Requirement: Elevate requests are read strictly
An elevate request MUST be one JSON object with policy, goal, reason and command, and optionally a lifetime in whole seconds. The broker MUST reject everything else before display and MUST say what to correct.

#### Scenario: Missing statement
- **WHEN** policy, goal, reason or command is missing
- **THEN** the request is rejected, the answer names the problem, and nothing is shown

#### Scenario: Ambiguous JSON
- **WHEN** the content has an unknown field, a field that appears twice, a field in other upper or lower case, invalid UTF-8, or data after the object
- **THEN** the request is rejected and nothing is shown

#### Scenario: Invalid policy
- **WHEN** the policy does not pass validation
- **THEN** the request is rejected and nothing is shown

#### Scenario: No lifetime
- **WHEN** the request names no lifetime
- **THEN** the human is asked about 60 seconds

#### Scenario: Extreme lifetime
- **WHEN** the lifetime is zero, negative, a fraction, or so large that converting it to another unit would overflow
- **THEN** the request is rejected and nothing is shown

### Requirement: Elevated credentials only after a yes
The broker MUST answer an elevate request with credentials only if the human approved exactly this request. It MUST present the approval with the sandbox of the token, and MUST NOT keep it for a later request.

#### Scenario: Agent approves itself
- **WHEN** a request contains fields or headers that claim an approval, a code or a request ID
- **THEN** unknown fields are rejected, headers have no effect, and the human is still asked

#### Scenario: Same request again
- **WHEN** an approved request is sent a second time
- **THEN** the human is asked again

### Requirement: Denials name no cause
Every refusal after a valid request, and every one because of host or token, MUST carry the message "Not tonight." and no cause. The cause goes to the audit log if the token was valid. Faulty HTTP is refused before these checks and with a text of its own.

#### Scenario: Denied, refused or not recorded
- **WHEN** the human denies, AWS refuses, the audit log fails or the broker has an internal error
- **THEN** the answer is the same in all four cases

#### Scenario: Faulty HTTP
- **WHEN** a request is not valid HTTP, for example because it has no host header
- **THEN** it is refused with an HTTP error that says nothing about token, path or broker

### Requirement: No issuance without a record
The broker MUST record every issuance before it asks AWS, and again with access key ID and expiry before it hands out the credentials. If the first record fails, AWS MUST NOT be asked. If the second one fails, the credentials MUST NOT leave the broker.

#### Scenario: Audit log fails before the issuance
- **WHEN** the first record of a baseline or elevate request cannot be written
- **THEN** AWS receives no request, and a given approval cannot be used any more

#### Scenario: Audit log fails after the issuance
- **WHEN** AWS has issued credentials and the second record cannot be written
- **THEN** the sandbox does not get them, and they expire unused

### Requirement: Other outcomes are recorded
The broker MUST record rejected, denied and refused requests with a valid token, together with the cause. A failure to record them MUST NOT turn them into a success.

#### Scenario: Denied request
- **WHEN** the human denies a request
- **THEN** the record contains the request ID that the human saw, the policy, the statements of the agent and the cause

#### Scenario: Unknown path or method
- **WHEN** a request with a valid token names an unknown path or uses another method than `POST`
- **THEN** it is rejected and recorded

#### Scenario: Long text from the agent
- **WHEN** the reason for a rejection quotes a very long text of the agent
- **THEN** it is shortened in the record and in the answer

#### Scenario: Request without a valid token
- **WHEN** a request is refused because of its host or token
- **THEN** nothing is recorded, so that a stranger cannot fill the log

### Requirement: Secrets stay in the answer
Secret key and session token MUST appear only in the successful answer to the sandbox. Records MUST NOT contain them or the token of the broker. Answers MUST forbid caching.

#### Scenario: Records of a successful request
- **WHEN** credentials were issued
- **THEN** the records contain the access key ID, but neither secret key, session token nor broker token

#### Scenario: Proxy in between
- **WHEN** an answer passes the proxy
- **THEN** it carries `Cache-Control: no-store`

### Requirement: Server never writes to the terminal
The server MUST NOT write to standard output, standard error or the terminal, also after faulty HTTP or an internal error. Only the approval display may use the terminal.

#### Scenario: Faulty HTTP
- **WHEN** a client sends something that is not HTTP, with escape sequences in it
- **THEN** nothing appears on the terminal

#### Scenario: Internal error
- **WHEN** processing a request crashes
- **THEN** the request is refused, the crash is recorded, and nothing appears on the terminal

### Requirement: Stopping ends open requests
When the broker stops, it MUST accept no new requests and MUST end open ones without issuing anything further.

#### Scenario: Stop during a question
- **WHEN** the broker is stopped while a question is open
- **THEN** the request is denied and nothing is issued
