# Spike: baseline policy

Does a useful read-only baseline with `aws:ResourceAccount` fit into the 2,048 characters of `sts:GetScopedCredentials`? See open questions 1 and 6 in [the spec](../../docs/spec.md).

**Answer: yes.** STS accepts the policy, every core read works, and all 14 attack probes are denied, each with a working control.

| | |
|---|---|
| Length | 1,938 of 2,048 characters |
| Services | 35, including all core services |
| Free | 110 characters, about one exception statement |
| Session token utilization | 60% (`aws login`, assumed role, one scope layer) |
| Reads broken by `aws:ResourceAccount` | 1 of 42: `iam:GetPolicy` on AWS managed policies |

## Findings

Final live run: 56 probes, 0 failed. The policy did not change between the runs.

- All 42 reads work with scoped credentials. With the account condition, 41 still work.
- `iam:GetPolicy` on an AWS managed policy is denied, because AWS owns the policy and not the account. We add no exception: the contents are public documentation, and customer managed policies belong to the account, so they should work (not tested).
- Listing a public bucket in another account works without the condition and is denied with it. The condition does what FR-10 needs.
- All 13 attacks in the own account are denied, including `sts:AssumeRole` on a role the source session can assume (T3).
- `s3:GetObject` can only be tested on an existing object. For a missing one, S3 answers `NoSuchKey` to anyone with `s3:ListBucket`. The first run failed because of this.
- `aws login` credentials live for 15 minutes only. Scoped credentials cannot outlive them, which also limits elevate (FR-08).

Limits of this result: most reads are list calls. A list call that works does not prove that every describe call in that service works with the condition.

## Offline check

Needs Python 3 and access to the public AWS action list, no credentials.

```sh
python3 check_policy.py          # size, read-only, sensitive reads, account condition
python3 check_policy.py --list   # every action the policy allows
python3 -m unittest              # no network needed
```

The AWS "read" classification is not enough. AWS also classifies calls that return credentials as plain reads, for example `cloudwatch:GetSpaceCredentials`, `codepipeline:GetJobDetails` and `cognito-idp:ListUserPoolClientSecrets`. `sensitive-reads.json` lists the ones we know. It is maintained by hand and not complete, so read the `--list` output after changing a pattern.

The check accepts no allow statement without the account condition. If the live probe shows that an exception is needed, the check has to learn it first.

## Live probe

**Use a test account, never a customer account.** Needs AWS CLI 2.41.2 or newer.

```sh
python3 probe_policy.py \
  --profile <profile> --region <region> --account <test account ID> \
  --test-bucket <bucket in the test account> \
  --test-object <key of a non-empty object in that bucket> \
  --foreign-bucket <public bucket in another account> \
  --assumable-role <ARN of a role the profile can assume>
```

- The profile needs temporary credentials (AWS login or a role), `sts:GetScopedCredentials`, read access, and permission to make the calls under `attacks` in `probes.json`. Otherwise those probes are inconclusive.
- Nothing is created or deleted. One byte of the test object is read and discarded. Write attempts use random names that do not exist, or `--dry-run`. The source session makes the same calls as a control.
- The calls show up in CloudTrail under your identity, including one `AssumeRole`.
- The output contains actions, error codes and verdicts. It contains no credentials, account IDs or resource names.

| Verdict | Meaning |
|---|---|
| `OK` / `DENIED` | as intended |
| `BROKEN BY CONDITION` | works without `aws:ResourceAccount`, fails with it |
| `BROKEN BY SCOPING` | fails with both scoped sessions |
| `NOT DENIED` | an attack got past authorization |
| `INCONCLUSIVE` | the control did not work, or another error got in the way |

The exit code is 0 only if every attack is denied and every core read works.

Not covered live: `kms:Decrypt`, `sqs:ReceiveMessage`, `dynamodb:GetItem` and `dynamodb:Query`, and writes to S3. They need real resources or would change something. The offline check covers them.

## Left out

- **For space:** EFS, Service Quotas, Glue, Athena, AppSync, Batch, Backup, Firehose, EventBridge Pipes, Cost Explorer, Budgets.
- **Because of secrets:** CloudFront. Distribution settings can contain secret origin headers, and the list call returns them too.
- **Narrowed because of secrets or data:** CloudWatch, CloudTrail, CodeBuild, CodePipeline, Cognito, Lambda, WAF.

## Remaining risks

Still readable, because blocking it would make the baseline useless for debugging:

- environment variables (`lambda:ListFunctions`, `ecs:DescribeTaskDefinition`, `codebuild:BatchGetProjects`)
- log contents, and the input and output of Step Functions executions
- API Gateway stage variables, CloudFormation templates and parameters without `NoEcho`

Wildcards also allow new AWS actions that match them. The check only notices on its next run.
