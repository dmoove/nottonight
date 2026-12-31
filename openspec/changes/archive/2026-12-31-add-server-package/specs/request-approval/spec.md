# Spec Delta

## ADDED Requirements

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
