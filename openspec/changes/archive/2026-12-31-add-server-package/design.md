# Design

## Context

See `proposal.md` for the motivation. What shapes the approach:

- `approval.Approver.Ask` returns an ordinary error for a faulty request and `*Denied` for everything else. It allows one open question and ends after 2 minutes.
- `issuer.Elevate` takes the approval and the sandbox ID, `issuer.Baseline` takes nothing. Both end after 20 seconds and return `*Refused`.
- The sbx test (`docs/spec.md`, open question 2): a sandbox reaches a server on `127.0.0.1` through `host.docker.internal`, and the request arrives through the proxy on the host. All callers look local.
- A second test on 2026-12-31 with sbx 0.57.0 and a throwaway server (task 1.1) shows what the proxy does:

| Question | Result |
|---|---|
| Which `Host` arrives? | `localhost:8765`: the proxy replaces `host.docker.internal` |
| Does `Authorization` arrive unchanged? | yes |
| Does an answer after 2 minutes and 30 seconds arrive? | yes |
| Is a disconnect of the client noticed? | yes, at once |
| Source address | `127.0.0.1`; the proxy uses one connection for several requests |

## Goals / Non-Goals

**Goals:** one place for each check, in a fixed order; an untrusted request can only reach the terminal after all of them.

**Non-Goals:**
- Protection against a process that holds the token (T9): it gets the baseline and may ask the human.
- Protection against the `sbx` proxy. It runs on the trusted host and sees token and credentials in plain text.
- A general HTTP framework or middleware chain.

## Decisions

### API

```go
type Config struct {
    Port        int
    SandboxID   string // chosen by the operator, bound to the token
    Customer    string
    Environment string
    Account     string
    Approver    *approval.Approver
    Issuer      *issuer.Issuer
    Audit       AuditLog
}

// Listen takes the port and creates the token. It returns the token once.
func Listen(config Config) (*Server, string, error)

// Serve answers requests until ctx ends.
func (s *Server) Serve(ctx context.Context) error
```

`Config` has no address. `Listen` always uses `tcp4` and `127.0.0.1`. It rejects missing values and a missing audit log: `cmd` cannot forget it, and there is no default that drops records.

`Account` is given to `issuer.Open` and to `Listen`. If `cmd` passed different ones, `Redeem` would refuse every approval, because the account comes from AWS there.

| File | Content |
|---|---|
| `server.go` | `Config`, `Listen`, `Serve`, limits |
| `gate.go` | host, token, method and path, parallel requests |
| `token.go` | create and compare |
| `baseline.go`, `elevate.go` | the two operations |
| `body.go` | strict reading |
| `issue.go` | records and issuance, shared by both operations |
| `issuer.go` | the unexported interface to `issuer` |
| `answer.go` | all answers |
| `audit.go` | `AuditLog`, `Event` |

### HTTP interface

| | Baseline | Elevate |
|---|---|---|
| Request | `POST /v1/baseline`, empty | `POST /v1/elevate`, JSON |
| Fields | – | `policy` (object), `goal`, `reason`, `command`, optional `lifetime_seconds` |
| Success | 200 | 200 |

Header: `Authorization: Bearer <token>`. A successful answer already has the format that `credential_process` expects (`Version`, `AccessKeyId`, `SecretAccessKey`, `SessionToken`, `Expiration`), so the client only passes it on.

| Status | When | Text |
|---|---|---|
| 400, 413 | rejected request, valid token | what to correct |
| 401 | host or token | "Not tonight." |
| 400, 431 | faulty HTTP, for example without a host header | text of Go, before our checks |
| 403 | denied, refused, not recorded, internal error | "Not tonight." |
| 404, 405 | wrong path or method, valid token | short text |
| 503 | too many parallel requests | "Not tonight." |

Baseline is a `POST` because every call creates credentials.

### Order of the checks
1. Host
2. Token
3. Path and method
4. A free slot
5. Read the content completely
6. The operation itself

Steps 1 to 4 use the header only. The gate wraps the whole server. `DisableGeneralOptionsHandler` is set, otherwise Go answers `OPTIONS *` without calling it.

### Token
`rand.Text()` gives at least 128 random bits. The server keeps only the SHA-256 hash and compares hashes with `subtle.ConstantTimeCompare`, so neither length nor content can be measured. More than one `Authorization` header is refused, because proxy and server could read different ones.

The sandbox ID is a name that the operator gives. "Derived from the token" (FR-11) means: the server looks it up by token. Alternative: compute it from the hash. That is unreadable, and the human should recognize the sandbox in the display (T7).

Alternative: identify the sandbox by its address. The sbx test rules this out.

### Host header
Permitted: `127.0.0.1`, `localhost`, `host.docker.internal`, each with the actual port, ignoring case. An attacker on the internet controls none of these names. The token already stops DNS rebinding; the host check is a second barrier that also works if the token leaks into a browser. Through the proxy only `localhost` was seen; `host.docker.internal` stays permitted for clients that do not use it.

### Limits

| Limit | Value | Reason |
|---|---|---|
| Header | 8 KiB (`MaxHeaderBytes`; Go adds 4 KiB) | only the token is needed |
| Content | 32 KiB | policy and statements at their limits, also if escaped |
| Header and content arrive | 10 s (`ReadHeaderTimeout` 5 s, `ReadTimeout` 10 s) | slow clients |
| Whole answer | 3 min (`WriteTimeout`) | 10 s + 2 min + 20 s, plus reserve |
| Parallel, valid token | 4 | one question and a few baseline calls; protects STS from a loop |

Keep-alive is off: one connection, one request.

**The content must be read to its end before the human is asked.** Tried with Go 1.27.5: only then does the server notice that a client disconnects and cancel the request. Otherwise the question would stay open. Also tried: `ReadTimeout` does not cancel a waiting handler, and after `WriteTimeout` the client gets nothing.

### Strict JSON with `encoding/json/v2`
It is part of the standard library and enabled by default in Go 1.27.5. By default it rejects duplicate names, wrong case and invalid UTF-8; `RejectUnknownMembers` adds unknown fields. `policy` stays raw JSON and goes to `policy.Validate` unchanged.

Alternative: the hand-written parser in `internal/policy`. It is private and speaks about IAM elements; exporting or copying it means more security code to review.

`lifetime_seconds` is compared with the limits **before** it is converted. Multiplying first can overflow into a permitted value.

### Audit interface
```go
type AuditLog interface {
    // Record returns nil only once the event is stored. It is called in parallel.
    Record(event Event) error
}
```

`Event` has no field for a secret, so none can be recorded by mistake. It contains: kind, operation, exchange ID, request ID, sandbox, account, policy, lifetime, the statements, cause and detail, access key ID, expiry. The exchange ID is random per HTTP request and connects its events; baseline requests have no request ID.

| Kind | When | If recording fails |
|---|---|---|
| `rejected` | faulty request, unknown path or method, or no free slot | stays rejected |
| `denied` | no yes | stays denied |
| `issuing` | before `Elevate` or `Baseline` | AWS is not asked |
| `issued` | before the answer | credentials are dropped |
| `refused` | the issuer refused | stays refused |
| `failed` | crash | stays refused |

One record is not enough: access key ID and expiry exist only afterwards, but a full disk must be noticed before AWS is asked. If only the second record fails, credentials exist that nobody has. `issuing` without a later event shows this.

If `issuing` fails for elevate, the approval is dropped. It exists only in this function and is never stored.

`Record` gets no context: a client that gives up must not prevent a record. If it hangs, the approval expires after 30 seconds and the answer after 3 minutes.

The interface lives in `server`, where it is used. `internal/audit` will implement it. Refused hosts and tokens are not recorded.

### Request ID from `approval`
Today only the issuer sees the request ID, inside the grant. The log needs it, otherwise display, log and CloudTrail cannot be connected. Added: `Approval.RequestID()` and the field `Denied.RequestID`, empty if nothing was prepared for display.

Alternative: the server creates the ID and passes it in. Then `approval` would have to trust that it is new.

### Nothing on the terminal
`http.Server` writes errors to standard error by default, partly with text from the client. `ErrorLog` therefore discards everything. The gate catches crashes itself, records `failed` with a fixed text and answers 403.

### Stopping
`BaseContext` is the context of `Serve`. When it ends, open questions and issuances are cancelled. The server waits 5 seconds for open answers and then closes all connections.

### Tests
Real HTTP over a real local port. `approval` is real, with a fake terminal. The issuer sits behind a small unexported interface, because tests cannot create `issuer.Credentials`; an adapter as in `issuer/open.go` connects the real one.

**Live check** on 2026-12-31 from a real sandbox (sbx 0.57.0), with the finished package, a real terminal and a fake issuer with invented credentials (task 7.3):

| Request | Result |
|---|---|
| Wrong token | 401, "Not tonight." |
| Baseline | 200, credentials |
| Elevate, code entered | 200, credentials |
| Elevate, `no` entered | 403, "Not tonight." |
| Elevate, no answer for 2 minutes | 403, "Not tonight." |

## Risks / Trade-offs

- [If a client sends further bytes after its request and then disconnects, Go does not notice it (found during verification)] → the question stays open until its timeout of 2 minutes. A yes is still needed, and the credentials reach nobody. Not tried through the proxy.
- [A later version of `sbx` may treat host, waiting time or disconnect differently] → the test above has to be repeated then. Every difference leads to a refusal or an unused question, not to an issuance without approval.
- [WSL2 forwards `localhost` from Windows, so Windows programs and browsers reach the port too] → they are strangers without a token.
- [A local process can hold many connections open without a token] → each ends after 5 to 10 seconds. It can disturb the broker, but gets nothing.
- [The agent can call elevate in a loop and tire the human (T6)] → one question at a time; it remains a risk of the spec. A pause after a denial would be a change of its own.
- [An agent with a token can fill the log with rejected requests] → raw content is not recorded, and the text of a rejection is cut after 500 bytes. A full disk stops every issuance, which is the safe direction. Rotation belongs to `audit`.
- [Token and credentials cross the host without encryption] → only over the loopback interface and the trusted proxy.
