# Design

## Context

See proposal.md for the motivation. Facts that shape the approach, checked on 2026-12-31:

- **Size is plausible.** A throwaway candidate with 89 action patterns across 43 services, the account condition and two denies came to 1,922 characters minified. The condition costs 68. This leaves 126 characters, enough for about one exception statement. The candidate was not tested against AWS and its deny list was incomplete.
- **There are two size limits.** Besides the 2,048 characters, STS rejects a policy with `PackedPolicyTooLarge` when the session token gets too big. This depends on the source session and can only be tested live. The response reports `SessionTokenUtilization`.
- **`aws:ResourceAccount` has documented gaps.** All EBS direct API actions (`ebs:*`) lack the key. The other listed actions are writes and do not matter here. AWS also warns about AWS-owned resources, without a complete list.
- **Scoped credentials have their own gaps.** AWS lists MemoryDB, Quick, CloudSearch, and older Neptune and OpenSearch versions as unsupported. `docs/spec.md` only names the first two as examples.
- **AWS publishes a machine-readable action list** at `servicereference.us-east-1.amazonaws.com`, with a write / permission management / tagging flag per action. It needs no credentials. It already caught one mistake: `backup:List*` matches `backup:ListIndexedRecoveryPointsForSearch`, which is flagged as write.

## Goals / Non-Goals

**Goals:**
- A yes or no for open question 1, and a table of broken reads for open question 6, both backed by real calls.
- A policy the Go code can later take over unchanged.

**Non-Goals:**
- Code reuse. The scripts are spike tooling and are not part of the product.
- Full coverage of all AWS services.
- Testing whether an agent role makes the baseline shorter.

## Decisions

### Allow list, not `NotAction`
`Allow` with `NotAction` would be much shorter, but every new AWS action would be allowed by default. That contradicts "fail closed". The allow list uses wildcards per service (`ec2:Describe*`), otherwise it does not fit.

FR-05 forbids wildcards and `Deny` in *agent requests*. The baseline is written by us, so FR-05 does not apply to it.

### Metadata yes, stored content no
The baseline covers configuration, state, metrics and logs. Object contents, table items, messages, secrets and parameters need elevate. Logs stay in because debugging without them is pointless; T12 already accepts that risk.

Some describe calls return secrets as a side effect. The sensitive list therefore also has to contain at least:

| Action | Returns |
|---|---|
| `ec2:DescribeInstanceAttribute`, `ec2:DescribeLaunchTemplateVersions` | user data |
| `cognito-idp:DescribeUserPoolClient` | client secret |
| `cognito-idp:ListUsers` | personal data |
| `wafv2:GetDecryptedAPIKey` | decrypted key |
| `lambda:GetFunction` | code download URL |
| `ec2:DescribeVpnConnections` | pre-shared keys |
| `cloudwatch:GetSpaceCredentials`, `codepipeline:GetJobDetails` | temporary credentials |
| `cognito-idp:ListUserPoolClientSecrets`, `appsync:ListApiKeys` | secrets, API keys |

`apigateway:GET` is a single action for everything, including API key values. It is therefore denied on the resources `/apikeys*` and `/usageplans/*/keys*`. The check requires exactly these denies. A deny limited to a resource never counts as covering a whole action.

Environment variables remain readable through `lambda:ListFunctions`, `ecs:DescribeTaskDefinition` and `codebuild:BatchGetProjects`. Blocking these would make the baseline useless for debugging. This is a residual risk to document under T12, not something the spike solves.

### Prefer narrow patterns to denies
Where a wildcard matches a write or a sensitive read, narrow the pattern first and use a deny only if that is shorter. Denies carry no condition, so they always apply.

### Two scripts, separated by whether they need credentials
```
spikes/baseline-policy/
  baseline.json          policy with a placeholder account ID
  sensitive-reads.json   actions and resources the baseline must never allow
  check_policy.py        offline check, no credentials
  test_check_policy.py
  probes.json            the calls to try, as data
  probe_policy.py        live probe, run by hand
  test_probe_policy.py
  README.md              how to run it, findings
```
The unit tests use fixtures and call neither AWS nor the network. `check_policy.py` downloads the public action list and fails if it cannot.

Python with the standard library, calling the `aws` CLI. Bash with `jq` was the alternative, but wildcard expansion and keeping credentials out of the output are easier to review in Python. boto3 would be a new dependency.

The account ID is set in the parsed JSON, which is then serialized again; no text replacement. The same bytes are measured and sent.

### Three sessions per probe
Each call runs with three sets of credentials, so a failure can be attributed:

| Source session | Scoped, without condition | Scoped, with condition | Finding |
|---|---|---|---|
| works | works | works | OK |
| works | works | denied | broken by `aws:ResourceAccount` |
| works | denied | denied | scoped credentials unsupported, or action missing in the policy |
| denied | any | any | inconclusive |

Both scoped sets come directly from the source session, not from each other. Anything other than success or an access denied error, such as throttling or a wrong region, is inconclusive and never counts as a pass.

### Attack probes need a control
A denial only proves something if the source session is allowed to make the same call.

- **Writes** target random names that do not exist. The source session gets "not found", the baseline must get "access denied". Nothing changes, even if the policy is wrong.
- **`s3:GetObject`** needs an existing object, passed as an argument. For a missing one, S3 answers `NoSuchKey` to anyone with `s3:ListBucket`, whether or not `s3:GetObject` is allowed.
- **Foreign account** uses a public S3 bucket passed as an argument. The source session can list it, the baseline must not. No second account is needed.
- **`sts:AssumeRole`** needs a role the source session can assume, passed as an argument. Without it the probe reports inconclusive. The offline check covers `sts:*` in any case.

### Guard rails for the live probe
- Profile, region and expected account ID are mandatory arguments. A mismatch with `GetCallerIdentity` aborts before anything is issued.
- `check_policy.py` must pass first; the probe calls it itself.
- Credentials live for 240 seconds, because `aws login` credentials last only 15 minutes and are refreshed shortly before they expire. They stay in memory and reach the CLI through the child process environment. They are never printed or written to disk. Error output is reduced to the error code.
- Test account only, never a customer account (open question 3).

### What counts as an answer
- **Yes:** both limits are met, all attack probes are denied, all core services work.
- **Yes, with cuts:** as above, but services outside the core had to go. The README lists them.
- **No:** a core service or a required deny does not fit. Then the spec needs a decision, for example moving denies to the agent role, before Go code starts.

## Risks / Trade-offs

- [AWS adds an action that matches a wildcard] → the offline check catches it on the next run. Between runs a new `Describe*` action is allowed automatically. This is the price of wildcards.
- [AWS classifies an action wrongly] → the sensitive list and the denies are maintained by hand and do not depend on the classification.
- [The test account does not use every service] → list calls on an empty service still test permissions. Calls that need an existing resource are inconclusive and are listed as such.
- [Token size differs between customers] → record the utilization and session type. The number applies to the tested session only.
- [The answer is no] → the spec delta must be revised with the decision before this change is archived.
