# Proposal

## Why

The broker can validate a request and get a yes for it, but it cannot issue credentials yet. This is the only step that touches your AWS session, so it needs one small place that checks the account every time, issues exactly what was approved, and refuses in every other case (FR-02, FR-04, FR-08, FR-10, FR-11).

## What Changes

- Add the package `internal/issuer` with two separate ways to issue credentials:
  - **Elevate** takes an approval and the sandbox ID from the token. It redeems the approval and issues only what the grant contains. There is no way to pass a policy or a raw request.
  - **Baseline** takes no policy, account or lifetime. It always uses the built-in read-only policy.
- Take over the baseline policy of the spike as commented Go code, with tests that check it. Nothing is imported from `spikes/`.
- Check the account with `GetCallerIdentity` at start and before every issuance, with the same credentials that are then used to issue. On a mismatch nothing is issued.
- Refuse if the source session expires too soon or its end is unknown. A lifetime is never shortened.
- Put everything that knows AWS into a nested package that only `issuer` can import. Unit tests replace it and never call AWS.
- Add the first dependency, the AWS SDK for Go v2. `design.md` gives the reasons and shows that it reads `aws login` sessions.

Not included:
- HTTP, tokens and the output format of `credential_process` (`server`, `cmd`)
- writing the audit log (`audit`); this package provides access key ID, expiry and the cause of a refusal, and sets the session description
- named exceptions to the account condition (FR-10); the policy package does not support them yet
- agent roles through `AssumeRole`

## Capabilities

### New Capabilities
- `credential-issuance`: when the broker issues AWS credentials, what they contain, and when it refuses.

### Modified Capabilities

None. `baseline-policy` and `request-approval` are used as they are.

## Impact

- New: `internal/issuer/`, `internal/issuer/internal/awssts/`.
- `go.mod` and the new `go.sum`: AWS SDK for Go v2 and `smithy-go`, 14 modules in total.
- `.github/workflows/ci.yml`: enable the Go cache, because there are dependencies now.
- `docs/spec.md`: FR-02 names the lifetime of baseline credentials. `docs/architecture.md`: the package boundary and the rules for users of `issuer`.
- No change to `internal/policy`, `internal/approval` or `.golangci.yml`.
