# NotTonight — Spec (v0.1, Preview)

## Overview
NotTonight is a local credential broker for coding agents running in a sandbox. By default the agent gets a copy of your AWS session that is scoped down to read access. For more permissions it submits a policy as a request, which a human approves or denies. Open source, written in Go.

## Goals
- Agents may do almost anything inside the sandbox, but in AWS only what has been approved.
- No pre-maintained allow rules that gradually widen the baseline.
- No deployment required in the customer account.
- Simple enough that the maintainer can review the security core personally.

## Scope
NotTonight does **permission management only**: scope down credentials, validate requests, approve, log. Isolation and network rules are the sandbox's job. NotTonight documents a reference setup for this, without any code of its own.

## Reference setup: two sandbox profiles
The separation is by **data**, not by work phase. The key question for the network: can an attacker see what arrives at the destination?

| | **AWS** (normal case: planning, implementing, debugging) | **Open** (rare) |
|---|---|---|
| AWS | read-only + elevate | no credentials, no customer data |
| Web search | allowed | allowed |
| Fetching pages | fixed list (AWS endpoints, model API, docs such as `docs.aws.amazon.com`, `pkg.go.dev`) | unrestricted |
| Other URLs | blocked, approved one by one per domain (the proxy only sees the full URL with TLS interception) | unrestricted |
| MCP | off | allowed, without access to customer data |

- The agent cannot change these rules.
- No sandbox combines AWS data with unrestricted network access.
- There is no direct connection between the sandboxes; the human hands things over.
- GitHub and package registries must not simply be on the list (uploads with foreign tokens are possible): read-only (needs TLS interception) or via a mirror.

## Reference setup: agent role (recommended, optional)
The broker does not start from your admin session but from a dedicated agent role (e.g. as a permission set) that you log in to with AWS login.

- The role is the upper bound, even if the broker has a bug.
- It allows the most that elevate should ever be able to grant, plus `sts:GetScopedCredentials`.
- Explicit denies (IAM, Organizations, CloudTrail, secrets, deleting backups) live in the role. They apply to baseline and elevate. Whether this lets the baseline policy get shorter has to be tested.
- Requires setup in the account. NotTonight also works without it; then your session is the upper bound.
- If you assume the role from another role (role chaining), the session lasts one hour at most.

## Stakeholders
| Role | Interest |
|---|---|
| Operator (carries the responsibility) | control and traceability |
| Agent (untrusted) | get work done, request more permissions |
| Customer (account owner) | no damage, no data leaks |
| Contributors | small, readable code |

## Functional requirements

### v0.1
- **FR-01** One start per sandbox, with exactly one customer account and its own broker token. The broker checks the account ID via `GetCallerIdentity` and aborts on mismatch.
- **FR-02** Baseline credentials via `credential_process`: your session, scoped down with `sts:GetScopedCredentials` to a read-only policy. They live for 4 minutes; if the session expires sooner, the broker refuses.
- **FR-03** `nottonight elevate --policy req.json --goal "…" --reason "…" [--lifetime 5m] -- <command>`: the agent requests specific actions and resources. **What it wants to achieve**, **why** and **which command it wants to run** are mandatory. If anything is missing, the request is rejected. After the approval `elevate` runs exactly the command that it sent, without a shell, with the credentials only in its environment. Without an approval nothing runs.
- **FR-04** Elevated credentials are derived from **your** session (not from the baseline) and contain only the requested permissions.
- **FR-05** Validation before display. Rejected: wildcards in actions, `NotAction`, `NotResource`, `Deny`, unknown fields, unsupported conditions (allowed: `StringEquals`, `ArnEquals`, `ForAllValues:StringEquals`), more than 2,048 characters, blocked actions (`iam:*`, `sts:*`, `organizations:*`, `cloudtrail:*`, deletion of data and backups, indirect paths per FR-12).
- **FR-06** Approval in the broker's terminal, outside the sandbox. Shown in readable form: customer, environment, account, actions, resources, duration, conditions. Goal, reason and planned command appear separately below, marked as unverified statements by the agent. Write permissions are highlighted. The human confirms with a random four-digit code. A plain `y` is opt-in, set only when the broker starts on the host, never by a request. An unknown setting aborts the start; any other answer denies.
- **FR-07** No answer, error or timeout means denial. A denial reports "Not tonight."
- **FR-08** Each approval is valid for exactly one credential issuance. Default lifetime 60 seconds. The agent may request longer (15 minutes at most); the lifetime is shown in the approval. It can never exceed the remaining lifetime of the source session. If the session expires too soon, the broker denies the request; it never shortens an approved lifetime (FR-11). Credentials from `aws login` last 15 minutes in total, so the full 15 minutes are practically out of reach there.
- **FR-09** Audit log as JSON Lines: request, decision, policy, access key ID, expiry. No secrets. `ScopedSessionDescription` is set. A record counts only once it is on the disk; without it nothing is issued. Each run writes its own file, readable by the owner only and outside of everything that is mounted into the sandbox. One run writes at most 64 MiB.
- **FR-10 Mandatory account isolation:** the account ID of the source session is checked via `GetCallerIdentity` at start **and before every credential issuance**. A mismatch means nothing is issued. An identity in the customer account does not mean the resources live there: resource policies allow access to other accounts. The broker therefore adds the condition `aws:ResourceAccount` = customer account to every policy (baseline and elevate). Exceptions are named individually and visible in the approval.
- **FR-11 Immutability and atomicity:** every approval is bound to request ID, sandbox ID, AWS account, validated policy and credential lifetime. The broker assigns the request ID; the sandbox ID is derived from the token, never from anything the agent states. If any value changes, a new approval is required. Even with parallel requests it is consumed exactly once, and a failed issuance consumes it too. The policy is **validated again** at issuance.
- **FR-12 Indirect permissions:** direct permissions only take effect through the call itself. Indirect ones let code or commands run with the permissions of other roles, or open up access. Known critical paths are **blocked** in v0.1, among them `iam:PassRole`, changing Lambda code and configuration, `ssm:SendCommand` and `ssm:StartSession`, `ecs:ExecuteCommand`/`RunTask`/`RegisterTaskDefinition`, changing CloudFormation stacks, `codebuild:StartBuild`, `states:UpdateStateMachine`, EKS access entries and reading secrets. The list is **not complete**. Larger deployments keep running through CDK and GitLab CI/CD; NotTonight is not a deployment broker.

### Later
- Dedicated agent roles via `AssumeRole`
- Approval by phone, web UI
- MCP proxy as a second adapter
- AWS proxy (to be evaluated): limits itself through its own IAM permissions, reads need no approval. No engine that judges commands; that would only be needed for proxies to other tools
- Running on EKS

## Non-functional requirements
- **Security:** fail closed; the broker listens on `127.0.0.1` only; the policy shown is exactly the one sent to STS; control characters in agent-provided text are replaced by a visible notation such as `<U+001B>` and never reach the terminal.
- **Portability:** one binary for Linux, macOS, Windows (x86, ARM). v0.1 is only tried out on WSL2 Ubuntu; the unit tests also run on macOS and Windows.
- **Maintainability:** standard library and AWS SDK; new dependencies only after review.
- **Effort:** about one day per week, weekly preview updates.

## Constraints
- Sandbox: Docker Sandboxes (`sbx`, microVM). The broker is reached via `host.docker.internal:8765`.
- `GetScopedCredentials` needs temporary credentials, the `sts:GetScopedCredentials` permission and a regional STS endpoint.
- The inline policy is limited to 2,048 characters. The result never has more permissions than your session.
- Scope layers add up (three at most). If your session is already restricted several times, the call may fail.
- Some services do not work with scoped credentials: MemoryDB, Amazon Quick, CloudSearch, and older versions of Neptune and OpenSearch.

## Architecture

```mermaid
graph LR
  subgraph WSL[WSL2 - trusted]
    U[You] --> B[NotTonight broker]
    S[SSO session] --> B
    P[sbx egress proxy]
  end
  subgraph VM[MicroVM - untrusted]
    A[Claude Code]
  end
  A -->|request| B
  B -->|scoped credentials| A
  B -->|GetScopedCredentials| STS[AWS STS]
  A --> P --> AWS[Customer account]
```

## Threat model

### Assets
Your session, customer resources and data, the audit log, the approval decision.

### Assumptions
- The agent may behave in a hostile way at any time (bugs, prompt injection).
- It can read and change everything inside the microVM, including the token and issued credentials.
- Host (WSL2), hypervisor, AWS and the operator are trusted.

### Threats
| # | Threat | Mitigation | Residual risk |
|---|---|---|---|
| T1 | Agent obtains the source session | session stays outside the VM | sandbox escape |
| T2 | Agent uses elevated credentials for something other than the stated command | narrow policy, short lifetime | **cannot be prevented:** what is approved is permissions for a time, not a command |
| T3 | Escalation via `sts:AssumeRole`: the new role session does not inherit the restriction | `sts:*` blocked | `cdk diff` with the lookup role does not work |
| T4 | Indirect escalation (`iam:PassRole`, changing Lambda code, `ssm:SendCommand`, CloudFormation with a service role) | known paths blocked (FR-12) | list is incomplete; changes through CI/CD are outside NotTonight |
| T5 | Misleading reason or display | render permissions ourselves, mark the reason, filter control characters | operator does not read |
| T6 | Approval fatigue | one request per work step, small policies | remains |
| T7 | Request for the wrong customer | token per sandbox, account check, display | sandbox started incorrectly |
| T8 | Data exfiltration to foreign AWS accounts using foreign credentials | AWS profile with endpoint allowlist | **open in v0.1:** the signing key is not checked |
| T9 | Another local process talks to the broker | bind to localhost, token, approval | a process holding the token gets the baseline |
| T10 | Approved credentials must be gone immediately | short lifetime | revocation only together with the source session |
| T11 | Agent tampers with NotTonight itself | broker runs outside, installed only by you, review | undetected bug in the code |
| T12 | Read-only reads sensitive data (logs, configuration) | no stored data or secrets in the baseline policy, denies for known exceptions | logs, environment variables and Step Functions inputs stay readable; the list of sensitive reads is incomplete |
| T13 | Prompt injection via logs, data, search results or web pages leads to data exfiltration | no unrestricted URL fetching next to AWS data | model API, handover between profiles, T8 |
| T14 | Server-side tools bypass the egress proxy | MCP off in the AWS profile; web search allowed because the query does not reach an attacker's server | search results may contain injections |
| T15 | Upload via allowed destinations (GitHub, package registry) with a foreign token | read-only or mirror | open as long as the method is not checked |
| T16 | Issued credentials access resources in foreign accounts (e.g. upload to a foreign bucket) | `aws:ResourceAccount` in every policy (FR-10) | services without support; foreign credentials remain T8 |
| T17 | Broker bug or an overlooked approval grants too much | agent role as upper bound | without an agent role your session is the upper bound |
| T18 | Agent floods the audit log with rejected requests to fill the disk or to act without records | 64 MiB per run, then nothing is issued until a restart (FR-09) | the agent can lock itself out |

**Later (optional):** the proxy only lets through requests signed with an access key ID issued by NotTonight (needs TLS interception).

### CloudTrail
Actions run under your identity. Agent and human can only be told apart by the access key ID of the issuance.

## Not in v0.1
Own IAM roles, web or mobile approval, proxies for other systems, multiple customers per sandbox, TLS interception.

## Tests first
Tests are written as attacks, e.g. "agent approves itself".

Rejection of a missing goal or reason, unsupported conditions, wildcards, blocked actions, unknown fields, oversize policies, wrong account, wrong token, expired or reused approval. Also: account switch after start, parallel requests on the same approval, every blocked indirect path, access to a resource in a foreign account.

## Open questions
| # | Topic | Next step |
|---|---|---|
| 1 | Does a useful read-only baseline fit into 2,048 characters? | **Yes:** 1,938 characters for 35 services, accepted by STS at 60% token utilization ([spike](../spikes/baseline-policy/README.md)) |
| 2 | Does `sbx` run in WSL2 (Ubuntu 24.04+, `/dev/kvm`)? | **Yes:** sbx 0.57.0 runs on WSL2 (Ubuntu 24.04). A sandbox reaches a server bound to 127.0.0.1 via host.docker.internal once `localhost:<port>` is allowed. Other ports are blocked, also when the client bypasses the proxy. A blocked request creates a pending approval on the host. |
| 3 | Is agent use contractually cleared with every customer? | before using it with customers |
| 4 | License (proposal: Apache 2.0) and GitHub organization | before publishing |
| 5 | Who reviews the Go core externally? | before 1.0 |
| 6 | Which services and reads break with `aws:ResourceAccount`, and does the condition fit into 2,048 characters? | **It fits.** Of 42 tested reads only `iam:GetPolicy` on AWS managed policies breaks; no exception planned. Most tested reads are list calls, so watch for more in use |
