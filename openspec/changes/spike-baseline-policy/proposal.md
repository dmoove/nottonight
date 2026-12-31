# Proposal

## Why

FR-02 and FR-10 assume that a useful read-only baseline, bound to one account with `aws:ResourceAccount`, fits into the 2,048 characters `sts:GetScopedCredentials` accepts. Nobody has checked this (open questions 1 and 6 in `docs/spec.md`). If it is wrong, the design changes, so it has to be answered before any Go code exists.

## What Changes

- Add a baseline policy as a JSON file: read-only actions, the `aws:ResourceAccount` condition, denies for sensitive reads.
- Add an offline check: size, only read actions after wildcard expansion, no sensitive reads, account condition present.
- Add a live probe, run by hand against a test account. It issues scoped credentials and records which reads work, which break, and whether the condition is the cause.
- Record the findings and answer open questions 1 and 6 in `docs/spec.md`.

Not included: Go code, the broker, elevate, the agent role, CI integration.

## Capabilities

### New Capabilities
- `baseline-policy`: what the baseline credentials allow and deny, their account binding, and the size limits the policy has to meet.

### Modified Capabilities

None.

## Impact

- New directory `spikes/baseline-policy/` with the policy, two Python scripts and their tests. Python standard library only.
- `docs/spec.md`: open questions 1 and 6, plus FR-02, FR-10 or T12 if the findings contradict them.
- Host tooling: the live probe needs AWS CLI 2.41.2 or newer. That is the first version with `get-scoped-credentials`; 2.34.37 is installed on the development machine today.
- AWS: read calls and harmless denied-write attempts in a test account. No resources are created.
