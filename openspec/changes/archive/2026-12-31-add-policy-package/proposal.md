# Proposal

## Why

The broker must never show or issue a policy it has not fully understood (FR-05, FR-10, FR-12). `policy` is the first Go package because everything else depends on it and it needs neither AWS nor a network.

## What Changes

- Add the Go module and the package `internal/policy`. It parses a requested policy strictly, validates it, adds the account condition and regenerates the document.
- Add a Go job to the CI.

Not included: display, approval, STS calls, goal, reason and command of a request, the baseline policy.

## Capabilities

### New Capabilities
- `request-policy`: which policies an agent may request, and what the broker turns them into.

### Modified Capabilities

None.

## Impact

- New: `go.mod`, `internal/policy/`. Standard library only.
- `.github/workflows/ci.yml`: vet, format and tests for Go.
