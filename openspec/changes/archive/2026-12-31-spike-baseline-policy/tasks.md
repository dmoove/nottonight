# Tasks

## 1. Offline check

- [x] 1.1 Write `test_check_policy.py` with attack cases against fixture data: 2,049 characters, wildcard matching a write action, wildcard matching a sensitive read, missing account condition, wrong operator (`StringLike`), `NotAction`, `NotResource`, any `sts:` action, unknown service, pattern without a match. Verify that the tests run and fail because the check does not exist yet
- [x] 1.2 Add `sensitive-reads.json` with the actions from the spec and the table in design.md; verify that every entry exists in the public AWS action list
- [x] 1.3 Implement `check_policy.py`; verify that `python3 -m unittest` passes in `spikes/baseline-policy/` without network access and that a failed download of the action list exits non-zero

## 2. Baseline policy

- [x] 2.1 Write `baseline.json` with the core services, the account condition and the required denies; verify that `check_policy.py` passes and record the character count
- [x] 2.2 Add further services in order of usefulness until the limit is reached, keeping about 100 characters free for one exception; verify that `check_policy.py` still passes and list the services left out in `README.md`

## 3. Live probe

- [x] 3.1 Write `test_probe_policy.py` with a fake CLI: wrong account aborts before issuance, a failed policy check aborts before issuance, throttling is inconclusive, a denial without a working control is inconclusive, no credentials in stdout or stderr. Verify that the tests run and fail
- [x] 3.2 Add `probes.json` with at least one read per service in the baseline, the write attempts, the sensitive reads, the foreign bucket and the `sts:*` calls; verify with a test that every service in `baseline.json` has a probe
- [x] 3.3 Implement `probe_policy.py` with the three sessions and the classification from design.md; verify that `python3 -m unittest` passes without network access
- [x] 3.4 Document usage, required permissions and the test account rule in `README.md`; verify that the documented offline commands run as written

## 4. Run and record

- [x] 4.1 Update the AWS CLI to 2.41.2 or newer (done by the operator); verify that `aws sts get-scoped-credentials help` works
- [x] 4.2 Run the probe against a test account with an AWS login session (operator provides profile, region, account ID, public bucket and assumable role); verify that STS accepts the policy, that every attack probe is denied and that every core service works
- [x] 4.3 Fix findings in `baseline.json`, adding individually named exceptions where AWS-owned resources need them, and repeat 4.2; verify that the final run used the committed policy
- [x] 4.4 Record in `README.md`: character count, `SessionTokenUtilization`, session type, reads broken by `aws:ResourceAccount`, inconclusive probes, and the answer (yes, yes with cuts, no). Verify that it contains no account IDs, resource names or credentials
- [x] 4.5 Update open questions 1 and 6 in `docs/spec.md`, the list of services that do not work with scoped credentials, and the residual risk of T12; verify that every statement matches the README findings

## Workflow follow-up

- If the answer is "no", revise the spec delta with the resulting decision before archiving.
