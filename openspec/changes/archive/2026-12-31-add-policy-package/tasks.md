# Tasks

## 1. Attack tests

- [x] 1.1 Create `go.mod` and write the attack tests for every scenario in the spec; verify that they fail without an implementation

## 2. Implementation

- [x] 2.1 Implement strict parsing; verify that the parsing tests pass
- [x] 2.2 Implement the rules for actions, resources and conditions; verify that all tests pass
- [x] 2.3 Add a fuzz test for the invariants (valid result is within the limit, bound to the account, idempotent); verify with a 30 second run

## 3. CI

- [x] 3.1 Add the Go job with format check, vet and race tests; verify that the same commands pass locally and that the workflow passes `actionlint`
