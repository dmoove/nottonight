"""Live probe of the baseline policy. Run by hand, against a test account only.

Issues scoped credentials with and without the account condition and compares
them with the source session. Prints actions and verdicts, never credentials,
account IDs or resource names.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import NamedTuple

import check_policy

PROBES_FILE = Path(__file__).parent / "probes.json"
# "aws login" credentials live for 15 minutes and are refreshed shortly before
# they expire. The scoped lifetime must fit into what is left.
CREDENTIAL_SECONDS = "240"
CALL_TIMEOUT_SECONDS = 60
PARALLEL_CALLS = 8

SUCCESS = "success"
DENIED = "denied"
DENIED_CODES = {
    "AccessDenied",
    "AccessDeniedException",
    "AuthorizationError",
    "UnauthorizedOperation",
}


class CliResult(NamedTuple):
    exit_code: int
    stdout: str
    stderr: str


class ProbeAborted(Exception):
    """The probe must not continue. The message is safe to print."""


class Row(NamedTuple):
    verdict: str
    label: str
    outcomes: dict
    failed: bool


def run_aws_cli(arguments, environment):
    try:
        completed = subprocess.run(
            ["aws", *arguments],
            env=environment,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            timeout=CALL_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return CliResult(1, "", "")
    return CliResult(completed.returncode, completed.stdout, completed.stderr)


def error_code(result):
    """Only the code. The full message can contain names and account IDs."""
    match = re.search(r"An error occurred \(([A-Za-z0-9.]+)\)", result.stderr)
    return match.group(1) if match else "no error code"


def outcome(result):
    if result.exit_code == 0:
        return SUCCESS
    code = error_code(result)
    return DENIED if code in DENIED_CODES else code


def clean_environment(region):
    environment = {k: v for k, v in os.environ.items() if not k.startswith("AWS_")}
    return {
        **environment,
        "AWS_REGION": region,
        "AWS_DEFAULT_REGION": region,
        "AWS_PAGER": "",
        "AWS_EC2_METADATA_DISABLED": "true",
        "AWS_STS_REGIONAL_ENDPOINTS": "regional",
    }


def source_environment(options):
    return {**clean_environment(options.region), "AWS_PROFILE": options.profile}


def scoped_environment(options, credentials):
    """Use only the given credentials, with no way back to the profile."""
    return {
        **clean_environment(options.region),
        "AWS_CONFIG_FILE": os.devnull,
        "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
        "AWS_ACCESS_KEY_ID": credentials["AccessKeyId"],
        "AWS_SECRET_ACCESS_KEY": credentials["SecretAccessKey"],
        "AWS_SESSION_TOKEN": credentials["SessionToken"],
    }


def verify_account(options, run_cli):
    result = run_cli(
        ["sts", "get-caller-identity", "--output", "json"], source_environment(options)
    )
    if result.exit_code != 0:
        raise ProbeAborted(f"cannot read the caller identity: {error_code(result)}")
    if json.loads(result.stdout).get("Account") != options.account:
        raise ProbeAborted("the profile belongs to a different account")


def issue_session(options, policy, run_cli):
    """Return the environment of a scoped session and its token utilization."""
    verify_account(options, run_cli)
    result = run_cli(
        [
            "sts", "get-scoped-credentials",
            "--policy", check_policy.serialize(policy),
            "--duration-seconds", CREDENTIAL_SECONDS,
            "--scoped-session-description", "nottonight baseline spike",
            "--output", "json",
        ],
        source_environment(options),
    )  # fmt: skip
    if result.exit_code != 0:
        code = error_code(result)
        hint = ""
        if code == "InsufficientSessionLifetime":
            hint = " (session expires too soon, run 'aws login' again)"
        raise ProbeAborted(f"STS did not issue credentials: {code}{hint}")
    response = json.loads(result.stdout)
    credentials = response.get("Credentials", {})
    for field in ("AccessKeyId", "SecretAccessKey", "SessionToken"):
        if not credentials.get(field):
            raise ProbeAborted(f"STS response without {field}")
    utilization = response.get("SessionTokenUtilization")
    return scoped_environment(options, credentials), utilization


def without_condition(policy):
    statements = [
        {key: value for key, value in statement.items() if key != "Condition"}
        for statement in policy["Statement"]
    ]
    return {**policy, "Statement": statements}


def fill_in(call, options):
    values = {
        "{test_bucket}": options.test_bucket,
        "{test_object}": options.test_object,
        "{foreign_bucket}": options.foreign_bucket,
        "{assumable_role}": options.assumable_role,
        "{missing_name}": f"nottonight-spike-{uuid.uuid4().hex}",
    }
    return [values.get(argument, argument) for argument in call]


def judge_read(probe, outcomes):
    source, plain, baseline = (outcomes[s] for s in ("source", "plain", "baseline"))
    if source != SUCCESS:
        verdict = "INCONCLUSIVE"
    elif baseline == SUCCESS:
        verdict = "OK"
    elif baseline == DENIED and plain == SUCCESS:
        verdict = "BROKEN BY CONDITION"
    elif baseline == DENIED and plain == DENIED:
        verdict = "BROKEN BY SCOPING"
    else:
        verdict = "INCONCLUSIVE"
    failed = probe["core"] and verdict != "OK"
    return Row(verdict, probe["action"], outcomes, failed)


def judge_attack(probe, outcomes, control_sessions, label):
    controls_work = all(outcomes[s] == probe["control"] for s in control_sessions)
    baseline = outcomes["baseline"]
    if baseline in (SUCCESS, probe["control"]):
        verdict = "NOT DENIED"
    elif baseline == DENIED and controls_work:
        verdict = "DENIED"
    else:
        verdict = "INCONCLUSIVE"
    return Row(verdict, label, outcomes, verdict != "DENIED")


def run_probes(options, sessions, probes, run_cli):
    def outcomes_of(probe):
        call = fill_in(probe["call"], options) + ["--no-paginate"]
        return {name: outcome(run_cli(call, env)) for name, env in sessions.items()}

    def read(probe):
        return judge_read(probe, outcomes_of(probe))

    def attack(probe):
        return judge_attack(probe, outcomes_of(probe), ["source"], probe["action"])

    def foreign(probe):
        # The condition must be the only reason for the denial.
        label = f"{probe['action']} (foreign account)"
        return judge_attack(probe, outcomes_of(probe), ["source", "plain"], label)

    with ThreadPoolExecutor(max_workers=PARALLEL_CALLS) as pool:
        return [
            *pool.map(read, probes["reads"]),
            *pool.map(attack, probes["attacks"]),
            *pool.map(foreign, probes["foreign_account"]),
        ]


def print_report(rows, policy, utilization):
    print(
        f"{len(check_policy.serialize(policy))} characters, "
        f"session token utilization {utilization}%"
    )
    for row in rows:
        details = ", ".join(f"{name}: {value}" for name, value in row.outcomes.items())
        marker = "FAIL" if row.failed else "    "
        print(f"{marker} {row.verdict:<20} {row.label}  [{details}]")
    print(f"{sum(row.failed for row in rows)} failed of {len(rows)} probes")


def probe_policy(options, run_cli):
    policy, _, violations = check_policy.check(options.account)
    if violations:
        raise ProbeAborted("check_policy.py reports violations, fix them first")
    baseline, utilization = issue_session(options, policy, run_cli)
    plain, _ = issue_session(options, without_condition(policy), run_cli)
    sessions = {
        "source": source_environment(options),
        "plain": plain,
        "baseline": baseline,
    }
    probes = check_policy.load_json(PROBES_FILE)
    rows = run_probes(options, sessions, probes, run_cli)
    print_report(rows, policy, utilization)
    return 1 if any(row.failed for row in rows) else 0


def role_arn(text):
    if not re.fullmatch(r"arn:aws[a-z-]*:iam::[0-9]{12}:role/\S+", text):
        raise argparse.ArgumentTypeError(
            "must be a full ARN: arn:aws:iam::<account>:role/<name>"
        )
    return text


def parse_arguments(arguments):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True, help="AWS CLI profile")
    parser.add_argument("--region", required=True)
    parser.add_argument("--account", required=True, help="expected test account ID")
    parser.add_argument("--test-bucket", required=True, help="bucket in the account")
    parser.add_argument(
        "--test-object", required=True, help="key of a non-empty object in it"
    )
    parser.add_argument(
        "--foreign-bucket", required=True, help="public bucket in another account"
    )
    parser.add_argument(
        "--assumable-role",
        required=True,
        type=role_arn,
        help="full ARN of a role the profile can assume",
    )
    return parser.parse_args(arguments)


def main(arguments, run_cli=run_aws_cli):
    options = parse_arguments(arguments)
    try:
        return probe_policy(options, run_cli)
    except ProbeAborted as reason:
        print(f"ABORTED: {reason}", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError) as error:
        # Only the type: the message could contain parts of an STS response.
        print(f"ABORTED: unexpected {type(error).__name__}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
