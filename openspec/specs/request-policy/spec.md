# request-policy Specification

## Purpose

Defines which policies an agent may request from the broker, and how the broker turns a valid request into the exact document that is shown, approved and sent to STS.

## Requirements

### Requirement: Strict parsing
The broker MUST reject a requested policy that contains anything it does not know or that can be read in two ways. Element names are case-sensitive.

#### Scenario: Unknown or differently spelled element
- **WHEN** a policy contains `NotAction`, `NotResource`, `Principal`, `Sid`, `effect` or any other unknown element
- **THEN** it is rejected

#### Scenario: Duplicate key
- **WHEN** any JSON object in the policy contains the same key twice
- **THEN** it is rejected

#### Scenario: Wrong type or trailing data
- **WHEN** a value has an unexpected type, is `null`, or data follows the policy
- **THEN** it is rejected

#### Scenario: Characters outside printable ASCII
- **WHEN** any name or value contains a control character or a character outside ASCII, also in escaped form
- **THEN** it is rejected

### Requirement: Only allow statements with exact actions
Every statement MUST have the effect `Allow` and name at least one action and one resource. Actions MUST name service and action exactly.

#### Scenario: Wildcard in an action
- **WHEN** an action contains `*` or `?`
- **THEN** the policy is rejected

#### Scenario: Deny statement
- **WHEN** a statement has the effect `Deny`
- **THEN** the policy is rejected

### Requirement: Blocked actions
The broker MUST reject policies with actions that manage access, delete data or backups, read secrets, or let code run with the permissions of another role. Upper and lower case MUST NOT make a difference.

#### Scenario: Blocked service
- **WHEN** a policy contains an action of `iam`, `sts`, `organizations` or `cloudtrail`
- **THEN** it is rejected

#### Scenario: Deletion
- **WHEN** a policy contains an action whose name starts with `Delete`, `Terminate` or `Purge`, or another known way to delete data or backups
- **THEN** it is rejected

#### Scenario: Known indirect path
- **WHEN** a policy contains a path named in FR-12, such as `lambda:UpdateFunctionCode` or `ssm:SendCommand`
- **THEN** it is rejected

### Requirement: Resources belong to the customer account
A resource MUST be `*` or an ARN. An account ID in the ARN MUST be the customer account.

#### Scenario: ARN of another account
- **WHEN** a resource names another account or has a wildcard in the account field
- **THEN** the policy is rejected

#### Scenario: Policy variable
- **WHEN** a resource or condition value contains `${`
- **THEN** the policy is rejected, because the reader cannot see what it stands for

### Requirement: Supported conditions
A condition MUST use one of the operators `StringEquals`, `ArnEquals` and `ForAllValues:StringEquals`.

#### Scenario: Unsupported operator
- **WHEN** a condition uses another operator, such as `StringLike` or `StringEqualsIfExists`
- **THEN** the policy is rejected

#### Scenario: Agent sets the account condition
- **WHEN** a policy contains `aws:ResourceAccount` with another value, spelling or operator than the broker would set
- **THEN** it is rejected

### Requirement: Account condition is always added
The broker MUST add `aws:ResourceAccount` equal to the customer account to every statement.

#### Scenario: Request without a condition
- **WHEN** a valid policy without any condition is validated
- **THEN** every statement of the result requires the customer account

### Requirement: Regenerated document
The broker MUST generate the document from the validated content and never pass on the text of the request. The document has at most 2,048 characters, including the account condition.

#### Scenario: Too long
- **WHEN** the generated document has more than 2,048 characters
- **THEN** the policy is rejected

#### Scenario: Validated again at issuance
- **WHEN** a generated document is validated again for the same account
- **THEN** the result is the identical document

#### Scenario: Not validated
- **WHEN** a policy value did not come from a successful validation
- **THEN** it is recognizable as invalid and contains no document
