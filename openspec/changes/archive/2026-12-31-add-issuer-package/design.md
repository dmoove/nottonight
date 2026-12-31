# Design

## Context

See `proposal.md` for the motivation. What shapes the approach:

- `approval.Approval.Redeem(sandboxID, account)` is the only way to a grant. It consumes the approval first and validates the policy again (FR-11). It needs the account that was just read from AWS.
- The spike proved the baseline policy live: 1,938 characters, all core reads work, all attacks are denied. The offline check was repeated on 2026-12-31: 35 services, 0 violations.
- `GetScopedCredentials` needs temporary credentials and a regional endpoint. Without `DurationSeconds` the result lives as long as the source session. If the duration is too long, AWS answers `InsufficientSessionLifetime` and does not shorten it.
- `aws login` credentials last 15 minutes. CLI and SDKs renew them for up to 12 hours.

## Goals / Non-Goals

**Goals:** a type signature that makes issuing without an approval impossible; one path to STS that is short enough to review line by line.

**Non-Goals:**
- An interface for other cloud providers.
- Protection against a manipulated host. `~/.aws`, the environment and the clock are trusted (threat model).
- A cache for issued credentials. Every call issues new ones.

## Decisions

### API

```go
// Open loads the profile and checks the account (FR-01).
func Open(ctx context.Context, profile, account string) (*Issuer, error)

func (i *Issuer) Elevate(ctx context.Context, approved approval.Approval, sandboxID string) (Credentials, error)
func (i *Issuer) Baseline(ctx context.Context) (Credentials, error)

// Credentials hides its secrets. The zero value contains nothing.
func (c Credentials) AccessKeyID() string
func (c Credentials) SecretAccessKey() string
func (c Credentials) SessionToken() string
func (c Credentials) Expires() time.Time

// Refused is the only error of Elevate and Baseline. Error() is always "Not tonight."
type Refused struct {
    Cause  Cause  // for the audit log
    Detail string // text of the broker, at most with an AWS error code, never a message from AWS
}
```

There is no function that takes a policy. `Open` returns no issuer if the account is wrong, so a broker without a checked account cannot exist. The errors of `Open` go to the operator, not to the agent, and may name the problem.

Causes: `session`, `account`, `approval`, `lifetime`, `sts`, `response`, `timeout`, `cancelled`.

| File | Content |
|---|---|
| `open.go` | `Open`, connection to `awssts` |
| `issuer.go` | `Elevate`, `Baseline`, the shared steps |
| `session.go` | the unexported interface |
| `identity.go` | account and partition check |
| `baseline.go` | the built-in policy |
| `credentials.go` | `Credentials` and its redaction |
| `refused.go` | `Refused`, causes |
| `internal/awssts/` | everything that imports the AWS SDK |

### AWS behind `internal/issuer/internal/awssts`
Only code below `internal/issuer` can import this package; the Go compiler enforces it. This turns the rule "only `issuer` sees the source session" into a build error for everybody else.

`awssts` contains no decisions. It offers: read the session, ask for its identity, request scoped credentials. It returns its own plain types, no SDK types. `issuer` uses it through a small unexported interface:

```go
type sessionSource interface {
    Session(ctx context.Context) (session, error)
}

type session interface {
    Expires() (at time.Time, known bool)
    Identity(ctx context.Context) (awssts.Identity, error)
    Scope(ctx context.Context, order awssts.Order) (awssts.Issued, error)
}
```

Unit tests of `issuer` use a fake for it. `awssts` itself is tested with a replaced HTTP client, so no test needs a network.

Alternative: `cmd` creates the AWS client and passes it to `issuer`. Then `cmd` would hold the source session too.

### One snapshot of the session per issuance
The SDK renews credentials on its own, before any call. With an ordinary client, `GetCallerIdentity` could therefore run with other credentials than `GetScopedCredentials`, and the account check would say nothing about the credentials that issue.

`Session` therefore reads the credentials **once** and both calls use this fixed copy. The remaining lifetime comes from the same copy.

### Order of `Elevate`
1. Read the session, ask for its identity, compare with the customer account.
2. Redeem the approval, **also if step 1 failed**. In that case the account is empty, which matches no approval; the attempt consumes it as FR-11 demands.
3. Refuse if step 1 or step 2 failed. The result of step 1 comes first as the cause.
4. Compare the remaining lifetime with the lifetime of the grant.
5. Request the credentials, once.

Without the rule in step 2, an approval would survive a failed session read and could be used within its 30 seconds. Comparing the account twice is intended: `Redeem` compares it with the approval, step 1 with the configured customer.

`Baseline` runs steps 1, 4 and 5. Both share one unexported function for steps 4 and 5.

### No repeated request
The SDK sends a failed request up to three times. If only the answer got lost, a second try would issue a second set of credentials for one approval (FR-08). `GetScopedCredentials` therefore uses `aws.NopRetryer`. Reading the session and `GetCallerIdentity` issue nothing and keep the standard behaviour.

### Lifetime
- The check is `remaining < lifetime` → refuse. AWS has the last word: `InsufficientSessionLifetime` is a refusal as well.
- An unknown expiry is a refusal. It affects permanent keys, which AWS would reject anyway, and temporary keys copied into `~/.aws/credentials`.
- The shared function rejects lifetimes outside 1 second to 15 minutes once more. `approval` guarantees this, but a zero here would be the most dangerous value.

**Baseline: 4 minutes**, a constant. The spec names no value. The SDK renews an `aws login` session when less than 5 minutes are left, so a renewed session always has more than 4 minutes. Longer lifetimes would be refused regularly. Alternatives: whatever is left of the session, which means a different lifetime every time and in the end the shortening that we do not want; or 60 seconds as for elevate, which means many more calls to STS.

The first read after the start does not renew the session, even if it is about to expire (tried, see below). The account check in `Open` takes this first read, so later calls get a renewed session.

**Only the wall clock counts.** When the SDK renews an `aws login` session, it calculates the expiry with Go's monotonic clock, which stands still on Linux while the computer sleeps. After a standby, SDK and broker would believe in a session that has long expired: the SDK would not renew it, and every issuance would be refused for up to about 10 minutes, each time using up an approval. `awssts` recognizes such an expiry and lets the SDK read the session again from the login file, where the time is plain wall time. Found during verification; tested without a real standby.

### The baseline policy is Go code
`baseline.go` contains the actions as lists, grouped and commented as `AGENTS.md` demands. JSON has no comments, so embedding the file would lose the reasons. The account is set as a value and the document is generated with `encoding/json`, without replacing text.

`Resource` is always a list here, while the spike has the text `"*"` twice. The meaning is the same; the document has 1,942 instead of 1,938 characters.

`policy.Validate` cannot check this policy: it rejects wildcards and `Deny` on purpose (FR-05 applies to requests). Own checks replace it:

| Check | Where |
|---|---|
| Length with a 12-digit account, account condition in every allow, no `sts`, exact service names | unit test |
| No pattern matches the known sensitive reads unless they are denied; copy of `sensitive-reads.json` as test data | unit test |
| Document equals the confirmed version, stored as test data | unit test |
| Equal in content to the spike's policy | once, during implementation |
| Every action is a read according to AWS | `check_policy.py`, by hand: it needs the network |

The stored version makes every change visible: whoever changes a pattern must run the check against the AWS action list again and then update the file.

### Only the partition `aws`
The policy denies API key values with `arn:aws:apigateway:…`. In China or GovCloud the ARN starts differently, the deny would not match, and the baseline could read API keys. The identity check therefore refuses every caller ARN that does not start with `arn:aws:`. This also excludes the European Sovereign Cloud for now.

### Secrets behind a function
`Credentials` holds its private content in a function. A `String` method alone is not enough: `fmt` does not call methods on unexported fields, so credentials inside another struct would be printed. The first plan was a pointer, as in `Approval`; a test showed that `fmt` follows it for `%s` and `%q` and prints the secrets. A function is only ever printed as an address. `Format` and `LogValue` cover the direct case; JSON sees no exported field.

### Settings of the SDK
| Setting | Reason |
|---|---|
| Profile is always set explicitly | `AWS_ACCESS_KEY_ID` in the environment then does not replace it (tried) |
| `BaseEndpoint = nil` for STS | otherwise `AWS_ENDPOINT_URL` or the profile can redirect the account check and the session token to another host (tried) |
| Logger discards everything | the default writes to standard error, but only `approval` may write to the terminal |
| No region in the profile and none in `AWS_REGION` → `Open` fails | `GetScopedCredentials` has no global endpoint. The environment may name a region, because it cannot replace the session with it |

### Dependency: AWS SDK for Go v2
**Why:** the package must read sessions (`aws login`, SSO, roles), renew them, and sign requests. `aws login` alone needs a proof-of-possession signature and a token file shared with the CLI. Writing this ourselves means more security code to review than using the SDK.

| Alternative | Why not |
|---|---|
| Only the standard library | own signing, own `aws login` and SSO implementation |
| Call the `aws` CLI | the program found in `PATH` would receive the session; more to install; output has to be parsed. `aws configure export-credentials` would print the session |
| Only `service/sts`, reading the profile ourselves | saves little: the providers for login and SSO are the larger part |

**Can it read `aws login`? Yes.** Checked with `config` v1.34.6, `credentials` v1.22.6 and `service/sts` v1.57.6:

- `config` recognizes `login_session` in the profile and uses the provider `credentials/logincreds`. AWS documents the same for all SDKs ("Login credentials provider").
- The provider reads `~/.aws/login/cache`, returns the expiry and renews the session. It never opens a browser. After 12 hours an error asks to log in again.
- Tried with an invented token file and without network: key and expiry are read, and with less than 5 minutes left the second read tries to renew.
- `service/sts` contains `GetScopedCredentials` with typed errors, and uses the regional endpoint.

**Live check** on 2026-12-31 with a test account and a throwaway program (task 5.4):

| Check | Result |
|---|---|
| Wrong account ID at start | rejected, no issuer |
| Baseline | works, valid for 4 minutes |
| Elevate after a yes in the terminal | works, valid for 60 seconds |
| Second use of the approval | refused (`approval`) |
| `GetScopedCredentials` with issued credentials | `AccessDenied`, for baseline and elevate |
| Baseline once a minute for 16 minutes | 16 of 16 issued, none refused |

The remaining lifetime was shown as up to one second more or less than requested, probably because of rounding and the clock of the host.

An `aws login` session lasts 15 minutes and must still have 4 minutes left for a baseline. The profile used `aws login` (confirmed by the operator), so the last issuances prove that the SDK renewed the session.

**Size:** 14 modules, all from `github.com/aws`, Apache 2.0. A minimal program is 12 MB. It builds for Linux, macOS and Windows on amd64 and arm64. `go.sum` pins the content. Imported directly: `aws-sdk-go-v2`, `config`, `service/sts` and `smithy-go` (error codes, logger).

## Risks / Trade-offs

- [The SDK is far more code than NotTonight, and it holds the session] → only `awssts` imports it, versions are pinned, updates are reviewed changes. A compromised SDK release remains a risk that an agent role limits (T17).
- [The SDK renews the login session and writes it to `~/.aws/login/cache`, as the CLI does. If both renew at the same moment, one may fail] → the issuance is refused; a new login helps. Whether this happens in practice is not known.
- [A damaged login file can crash the SDK (seen with an invalid key in the file)] → the broker ends and issues nothing. The file belongs to the host and is trusted.
- [A profile without credentials makes the SDK ask the metadata service at 169.254.169.254] → whatever it finds still has to pass the account check, and `Open` ends after 20 seconds.
- [A `credential_process` in the profile can write to the terminal] → the program is chosen by the operator. The documentation recommends `aws login` or SSO.
- [Elevate for more than about 5 minutes fails now and then with `aws login`, depending on the age of the session] → the safe direction, and known from FR-08. The human then approved in vain.
- [Clients renew 4-minute credentials often; some do so before every call because less than 10 minutes are left] → more calls to STS, no loss of security. If it hurts in practice, a longer session is the remedy.
- [A wrong clock on the host distorts the remaining lifetime] → AWS checks again and never extends a session.
- [New AWS actions can match a wildcard of the baseline] → known from the spike; the check by hand finds them.
- [A lost answer can leave issued credentials that nobody has] → they expire on their own; the approval is used up.
