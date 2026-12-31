# Spec Delta

## MODIFIED Requirements

### Requirement: Server never writes to the terminal
The server MUST NOT write to standard output, standard error or the terminal, also after faulty HTTP or an internal error. While the broker answers requests, only the approval display may use the terminal.

#### Scenario: Faulty HTTP
- **WHEN** a client sends something that is not HTTP, with escape sequences in it
- **THEN** nothing appears on the terminal

#### Scenario: Internal error
- **WHEN** processing a request crashes
- **THEN** the request is refused, the crash is recorded, and nothing appears on the terminal
