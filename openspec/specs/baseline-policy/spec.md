# baseline-policy Specification

## Purpose

Defines what an agent can do with baseline credentials before any human approval: read-only access to one AWS account, without sensitive data, within the size limits of `sts:GetScopedCredentials`.

## Requirements

### Requirement: Policy fits the STS limits
The baseline policy, in the exact form sent to STS and with a real account ID filled in, MUST be at most 2,048 characters long, and STS MUST accept it for an AWS login session.

#### Scenario: Policy within the limit
- **WHEN** the policy is serialized for a 12-digit account ID
- **THEN** its length is at most 2,048 characters

#### Scenario: Policy over the limit
- **WHEN** the serialized policy has 2,049 characters or more
- **THEN** the check fails and no credentials are requested

#### Scenario: Session token too large
- **WHEN** STS rejects the policy with `PackedPolicyTooLarge`
- **THEN** the policy counts as not fitting, even if it is under 2,048 characters

### Requirement: Read actions only
Every action the baseline policy allows, after expanding wildcards, MUST be classified by AWS as neither write, permission management nor tagging. An action that cannot be classified MUST be treated as a violation.

#### Scenario: Wildcard matches a write action
- **WHEN** an allowed pattern such as `backup:List*` also matches an action that AWS classifies as write
- **THEN** the check fails and names the pattern and the action

#### Scenario: Classification unavailable
- **WHEN** the action list for a service cannot be loaded, or a pattern matches no known action
- **THEN** the check fails

#### Scenario: Agent tries to write
- **WHEN** baseline credentials are used for a write call that the source session is allowed to make
- **THEN** AWS denies the call

### Requirement: Bound to one account
Every statement that allows actions MUST require `aws:ResourceAccount` to equal the customer account ID. Exceptions for AWS-owned resources MUST be separate statements that name their actions and resources individually.

#### Scenario: Resource in a foreign account
- **WHEN** baseline credentials read a resource in another account whose resource policy allows the read
- **THEN** AWS denies the call

#### Scenario: Condition missing
- **WHEN** an allow statement has no account condition and is not a listed exception
- **THEN** the check fails

#### Scenario: Action does not support the condition key
- **WHEN** a request does not carry `aws:ResourceAccount`
- **THEN** the call is denied

### Requirement: No sensitive reads
The baseline policy MUST NOT allow reads that return secrets, credentials or stored customer data. These reads need an approved request.

#### Scenario: Agent reads a secret
- **WHEN** baseline credentials call `secretsmanager:GetSecretValue`, `ssm:GetParameter` or `kms:Decrypt`
- **THEN** AWS denies the call

#### Scenario: Agent reads stored data
- **WHEN** baseline credentials call `s3:GetObject`, `dynamodb:GetItem`, `dynamodb:Query`, `dynamodb:Scan` or `sqs:ReceiveMessage`
- **THEN** AWS denies the call

#### Scenario: Wildcard matches a sensitive read
- **WHEN** an allowed pattern matches an action on the sensitive list and no deny covers it
- **THEN** the check fails and names the pattern and the action

### Requirement: No way out of the restriction
The baseline policy MUST NOT allow any `sts:*` action, because a role session obtained through it would not inherit the restriction.

#### Scenario: Agent assumes a role
- **WHEN** baseline credentials call `sts:AssumeRole` on a role the source session can assume
- **THEN** AWS denies the call

#### Scenario: Agent derives further credentials
- **WHEN** baseline credentials call `sts:GetScopedCredentials`
- **THEN** AWS denies the call

### Requirement: Useful for diagnosis
The baseline policy MUST allow an agent to inspect the state of the core services: CloudFormation, CloudWatch, CloudWatch Logs, Lambda, API Gateway, DynamoDB, S3, SQS, SNS, EventBridge, Step Functions, EC2, ECS, RDS and IAM.

#### Scenario: Agent inspects a core service
- **WHEN** baseline credentials make a list or describe call for a core service that the source session is allowed to make
- **THEN** the call succeeds

#### Scenario: Known gaps
- **WHEN** a read outside the core services fails because of the account condition
- **THEN** the documentation names the service and the call
