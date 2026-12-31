# credential-issuance Specification

## Purpose

Defines when the broker issues AWS credentials derived from the operator's session, what these credentials contain, and when it refuses. Every doubt is a refusal.

## Requirements

### Requirement: Elevated credentials need an approval
The broker MUST issue elevated credentials only for an approval that it has redeemed for the sandbox of the caller and for the account that it has just read from AWS. A request, a policy or a statement by the agent MUST NOT be enough.

#### Scenario: Approved request
- **WHEN** an unused approval is presented for its own sandbox and account
- **THEN** credentials are issued once

#### Scenario: Not a real approval
- **WHEN** the approval did not come from a yes by the human
- **THEN** nothing is issued

#### Scenario: Other sandbox
- **WHEN** the approval belongs to another sandbox
- **THEN** nothing is issued

#### Scenario: Expired approval
- **WHEN** the approval was given too long ago
- **THEN** nothing is issued

### Requirement: Exactly what was approved
Elevated credentials MUST be requested with the exact policy document and the exact lifetime of the redeemed approval. They MUST be derived from the operator's session, not from baseline credentials.

#### Scenario: Policy and lifetime
- **WHEN** an approval for a policy and 60 seconds is redeemed
- **THEN** AWS receives this document unchanged and a duration of 60 seconds

#### Scenario: Duration is always sent
- **WHEN** any credentials are requested
- **THEN** the request names a duration, because without one AWS returns credentials that live as long as the session

### Requirement: One approval, one issuance
An approval MUST lead to at most one request for credentials to AWS, also with parallel attempts. Every attempt MUST consume the approval, whatever fails and however early.

#### Scenario: Parallel attempts
- **WHEN** many attempts use the same approval at the same time
- **THEN** AWS receives exactly one request for credentials

#### Scenario: Session cannot be read
- **WHEN** reading the session or the account fails, and the same approval is presented again once this works
- **THEN** nothing is issued

#### Scenario: AWS does not answer
- **WHEN** the request for credentials fails or its answer is lost
- **THEN** it is not repeated, because AWS may already have issued credentials

### Requirement: Account check before every issuance
The broker MUST ask AWS for the account of the session at start and before every issuance, baseline and elevated. If it is not the customer account, or cannot be read, nothing MUST be issued.

#### Scenario: Wrong account at start
- **WHEN** the session belongs to another account when the broker starts
- **THEN** the broker does not start

#### Scenario: Account switch after start
- **WHEN** the session changes to another account while the broker runs
- **THEN** every further issuance is refused

#### Scenario: Approval for the wrong account
- **WHEN** session and approval name the same account, but it is not the customer account
- **THEN** nothing is issued

#### Scenario: AWS does not name the account
- **WHEN** the call fails or its answer contains no account
- **THEN** nothing is issued

#### Scenario: Other AWS partition
- **WHEN** the session belongs to a partition other than `aws`, such as `aws-cn`
- **THEN** nothing is issued, because the denies of the baseline policy only name resources in `aws`

### Requirement: Checked session is the used session
The credentials whose account was checked MUST be the same ones that issue. A session that is renewed or replaced in between MUST NOT be used without a check of its own.

#### Scenario: Session changes between check and issuance
- **WHEN** the session is replaced after the account check
- **THEN** the credentials are requested with the session that was checked, or not at all

### Requirement: Session must last long enough
The broker MUST refuse if the remaining lifetime of the session is shorter than the lifetime of the credentials. It MUST NOT shorten the lifetime, neither for baseline nor for elevated credentials.

#### Scenario: Session expires too soon
- **WHEN** credentials for 60 seconds are requested and the session has 59 seconds left
- **THEN** nothing is requested from AWS and nothing is issued

#### Scenario: AWS sees less time left
- **WHEN** AWS rejects the request because the session expires too soon
- **THEN** nothing is issued, and it is not tried again with a shorter lifetime

#### Scenario: End of the session is unknown
- **WHEN** the session has no expiry, for example with permanent access keys
- **THEN** nothing is issued

### Requirement: Baseline without any input
Baseline credentials MUST always carry the built-in read-only policy, bound to the customer account, and live for 4 minutes. No caller MUST be able to choose policy, account or lifetime.

#### Scenario: Baseline credentials
- **WHEN** a sandbox asks for baseline credentials
- **THEN** AWS receives the built-in policy with the customer account and a duration of 240 seconds

#### Scenario: No approval needed
- **WHEN** baseline credentials are issued
- **THEN** no human is asked, and no approval is used up

### Requirement: Built-in policy is checked
The built-in policy MUST be checked by tests that need no network. A change that allows an action known to be sensitive, removes the account condition, allows an `sts` action or exceeds 2,048 characters MUST make them fail.

#### Scenario: Pattern becomes too wide
- **WHEN** an allowed pattern is changed so that it matches a known sensitive read, such as `lambda:GetFunction`
- **THEN** the tests fail and name the pattern and the action

#### Scenario: Any other change
- **WHEN** the policy differs from the one that was last checked against the action list of AWS
- **THEN** the tests fail until the new version is confirmed

### Requirement: Refusal reveals no cause to the agent
Every refusal MUST carry the message "Not tonight." and no cause. The cause MUST be available to the broker. It MUST NOT contain credentials or the text of an AWS error message; the AWS error code is permitted.

#### Scenario: AWS denies the call
- **WHEN** AWS answers with `AccessDenied` and a message that names an ARN
- **THEN** the agent sees "Not tonight.", and the broker can log `AccessDenied` without the ARN

### Requirement: Secrets are not printed by accident
Issued credentials MUST NOT show the secret key or the session token when they are printed, logged or encoded by a general mechanism. Both MUST only be available through an explicit request for them.

#### Scenario: Credentials in a log line
- **WHEN** credentials, or a value that contains them, are formatted, logged or encoded as JSON
- **THEN** the output contains neither the secret key nor the session token

### Requirement: Incomplete answer issues nothing
The broker MUST refuse if the answer of AWS lacks the access key ID, the secret key, the session token or the expiry.

#### Scenario: Missing session token
- **WHEN** AWS answers without a session token
- **THEN** nothing is handed out

### Requirement: Bounded waiting time
An issuance MUST end after 20 seconds, or earlier if the client gives up. After that nothing MUST be handed out.

#### Scenario: AWS hangs
- **WHEN** AWS does not answer
- **THEN** the issuance is refused after 20 seconds at the latest

### Requirement: Issuance is recognizable in CloudTrail
Every request for credentials MUST carry a description that tells baseline and elevated apart. For elevated credentials it MUST contain the request ID that the broker assigned. It MUST NOT contain text from the agent.

#### Scenario: Elevated credentials
- **WHEN** elevated credentials are issued
- **THEN** the description contains the request ID that the human saw

#### Scenario: Goal in the description
- **WHEN** the agent states a goal
- **THEN** the description does not contain it
