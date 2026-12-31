"""Attack tests for the live probe, using a fake AWS CLI. No network, no AWS."""

import contextlib
import io
import json
import unittest
from unittest import mock

import check_policy
import probe_policy
from probe_policy import CliResult

ACCOUNT = "111122223333"
SECRET_KEY = "SECRET-KEY-MUST-NOT-LEAK"
SESSION_TOKEN = "SESSION-TOKEN-MUST-NOT-LEAK"
SUCCESS = CliResult(0, "{}", "")


def failure(code):
    text = f"aws: [ERROR]: An error occurred ({code}) when calling X: {SESSION_TOKEN}"
    return CliResult(254, "", text)


class FakeCli:
    """Answers per session: 'source', 'plain' (no condition) or 'baseline'."""

    def __init__(self, account=ACCOUNT, answers=None, issuance=None):
        self.accounts = [account] if isinstance(account, str) else list(account)
        self.answers = answers or {}
        self.issuance = issuance
        self.remaining_seconds = 300
        self.issued_policies = []
        self.calls = []

    def __call__(self, arguments, environment):
        session = environment.get("AWS_ACCESS_KEY_ID", "source")
        self.calls.append((session, arguments, environment))
        if arguments[:2] == ["sts", "get-caller-identity"]:
            account = self.accounts[0]
            if len(self.accounts) > 1:
                self.accounts.pop(0)
            return CliResult(0, json.dumps({"Account": account}), "")
        if arguments[1] == "get-scoped-credentials" and session == "source":
            duration = int(arguments[arguments.index("--duration-seconds") + 1])
            if duration > self.remaining_seconds:
                return failure("InsufficientSessionLifetime")
        if session == "source" and "--policy" in arguments:
            return self.issue(arguments)
        answer = self.answers.get((session, arguments[1]))
        return answer or self.default_answer(session, arguments)

    def issue(self, arguments):
        if self.issuance:
            return self.issuance
        policy = arguments[arguments.index("--policy") + 1]
        self.issued_policies.append(policy)
        has_condition = "Condition" in policy
        credentials = {
            "AccessKeyId": "baseline" if has_condition else "plain",
            "SecretAccessKey": SECRET_KEY,
            "SessionToken": SESSION_TOKEN,
        }
        body = {"Credentials": credentials, "SessionTokenUtilization": 42}
        return CliResult(0, json.dumps(body), "")

    def default_answer(self, session, arguments):
        """A world in which the policy works exactly as intended."""
        for probe in PROBES["attacks"] + PROBES["foreign_account"]:
            if probe["call"][:2] == arguments[:2] and self.is_same(probe, arguments):
                foreign = probe in PROBES["foreign_account"]
                if session == "baseline" or (session == "plain" and not foreign):
                    return failure("AccessDenied")
                control = probe["control"]
                return SUCCESS if control == "success" else failure(control)
        return SUCCESS

    @staticmethod
    def is_same(probe, arguments):
        return "{foreign_bucket}" not in probe["call"] or "foreign" in arguments


PROBES = check_policy.load_json(probe_policy.PROBES_FILE)
ARGUMENTS = [
    "--profile", "test", "--region", "eu-central-1", "--account", ACCOUNT,
    "--test-bucket", "own", "--test-object", "own-key", "--foreign-bucket", "foreign",
    "--assumable-role", "arn:aws:iam::111122223333:role/x",
]  # fmt: skip


def run_main(cli, violations=(), arguments=ARGUMENTS):
    policy = check_policy.bind_to_account(
        check_policy.load_json(check_policy.POLICY_FILE), ACCOUNT
    )
    output = io.StringIO()
    with (
        mock.patch.object(
            check_policy, "check", return_value=(policy, {}, list(violations))
        ),
        contextlib.redirect_stdout(output),
        contextlib.redirect_stderr(output),
    ):
        exit_code = probe_policy.main(arguments, cli)
    return exit_code, output.getvalue()


class GuardRailTest(unittest.TestCase):
    def test_intended_world_passes(self):
        cli = FakeCli()
        exit_code, output = run_main(cli)
        self.assertEqual(0, exit_code, output)
        self.assertEqual(2, len(cli.issued_policies))

    def test_short_source_session_gets_a_hint(self):
        cli = FakeCli()
        cli.remaining_seconds = 10
        exit_code, output = run_main(cli)
        self.assertNotEqual(0, exit_code)
        self.assertIn("InsufficientSessionLifetime", output)
        self.assertIn("aws login", output)

    def test_role_must_be_a_full_arn(self):
        for role in ("test-role", "arn:aws:iam::1:role/x", "arn:aws:s3:::x"):
            cli = FakeCli()
            with self.subTest(role), self.assertRaises(SystemExit) as stopped:
                run_main(cli, arguments=[*ARGUMENTS[:-1], role])
            self.assertNotEqual(0, stopped.exception.code)
            self.assertEqual([], cli.calls)

    def test_wrong_account_aborts_before_issuance(self):
        cli = FakeCli(account="444455556666")
        exit_code, _ = run_main(cli)
        self.assertNotEqual(0, exit_code)
        self.assertEqual(1, len(cli.calls))

    def test_account_switch_between_issuances_aborts(self):
        cli = FakeCli(account=[ACCOUNT, "444455556666"])
        exit_code, _ = run_main(cli)
        self.assertNotEqual(0, exit_code)
        self.assertEqual(1, len(cli.issued_policies))

    def test_failed_policy_check_aborts_before_any_call(self):
        cli = FakeCli()
        exit_code, _ = run_main(cli, violations=["too long"])
        self.assertNotEqual(0, exit_code)
        self.assertEqual([], cli.calls)

    def test_rejected_policy_is_reported(self):
        exit_code, output = run_main(FakeCli(issuance=failure("PackedPolicyTooLarge")))
        self.assertNotEqual(0, exit_code)
        self.assertIn("PackedPolicyTooLarge", output)

    def test_no_credentials_in_output(self):
        for cli in (FakeCli(), FakeCli(issuance=failure("Whatever"))):
            _, output = run_main(cli)
            self.assertNotIn(SECRET_KEY, output)
            self.assertNotIn(SESSION_TOKEN, output)

    def test_no_account_or_resource_names_in_output(self):
        _, output = run_main(FakeCli())
        for private in (ACCOUNT, "own", "own-key", "arn:aws:iam::111122223333"):
            self.assertNotIn(private, output.split())
        self.assertNotIn(ACCOUNT, output)

    def test_credentials_are_never_command_line_arguments(self):
        cli = FakeCli()
        run_main(cli)
        for _, arguments, _ in cli.calls:
            self.assertNotIn(SECRET_KEY, " ".join(arguments))

    def test_scoped_sessions_cannot_fall_back_to_the_profile(self):
        cli = FakeCli()
        with mock.patch.dict("os.environ", {"AWS_PROFILE": "admin"}):
            run_main(cli)
        for session, _, environment in cli.calls:
            if session != "source":
                self.assertNotIn("AWS_PROFILE", environment)
                self.assertEqual("/dev/null", environment["AWS_CONFIG_FILE"])
                self.assertEqual(
                    "/dev/null", environment["AWS_SHARED_CREDENTIALS_FILE"]
                )

    def test_incomplete_credentials_abort(self):
        body = {"Credentials": {"AccessKeyId": "x", "SecretAccessKey": "y"}}
        exit_code, _ = run_main(FakeCli(issuance=CliResult(0, json.dumps(body), "")))
        self.assertNotEqual(0, exit_code)


class VerdictTest(unittest.TestCase):
    def run_with(self, answers):
        return run_main(FakeCli(answers=answers))

    def test_successful_attack_fails_the_run(self):
        exit_code, output = self.run_with({("baseline", "assume-role"): SUCCESS})
        self.assertNotEqual(0, exit_code)
        self.assertRegex(output, r"NOT DENIED +sts:AssumeRole")

    def test_attack_reaching_not_found_counts_as_not_denied(self):
        exit_code, output = self.run_with(
            {("baseline", "delete-role"): failure("NoSuchEntity")}
        )
        self.assertNotEqual(0, exit_code)
        self.assertRegex(output, r"NOT DENIED +iam:DeleteRole")

    def test_denial_without_working_control_is_inconclusive(self):
        exit_code, output = self.run_with(
            {("source", "delete-role"): failure("AccessDenied")}
        )
        self.assertNotEqual(0, exit_code)
        self.assertRegex(output, r"INCONCLUSIVE +iam:DeleteRole")

    def test_throttling_is_inconclusive(self):
        exit_code, output = self.run_with(
            {("baseline", "delete-role"): failure("ThrottlingException")}
        )
        self.assertNotEqual(0, exit_code)
        self.assertRegex(output, r"INCONCLUSIVE +iam:DeleteRole")

    def test_core_read_broken_by_condition_fails_the_run(self):
        exit_code, output = self.run_with(
            {("baseline", "list-functions"): failure("AccessDeniedException")}
        )
        self.assertNotEqual(0, exit_code)
        self.assertRegex(output, r"BROKEN BY CONDITION +lambda:ListFunctions")

    def test_other_broken_read_is_reported_but_does_not_fail_the_run(self):
        exit_code, output = self.run_with(
            {("baseline", "describe-images"): failure("UnauthorizedOperation")}
        )
        self.assertEqual(0, exit_code)
        self.assertRegex(output, r"BROKEN BY CONDITION +ec2:DescribeImages")

    def test_read_denied_in_both_scoped_sessions(self):
        denied = failure("AccessDenied")
        _, output = self.run_with(
            {("baseline", "list-topics"): denied, ("plain", "list-topics"): denied}
        )
        self.assertRegex(output, r"BROKEN BY SCOPING +sns:ListTopics")

    def test_foreign_denial_must_come_from_the_condition(self):
        cli = FakeCli()
        original = cli.default_answer

        def deny_plain_foreign(session, arguments):
            if session == "plain" and "foreign" in arguments:
                return failure("AccessDenied")
            return original(session, arguments)

        cli.default_answer = deny_plain_foreign
        exit_code, output = run_main(cli)
        self.assertNotEqual(0, exit_code)
        self.assertRegex(output, r"INCONCLUSIVE +s3:ListBucket \(foreign account\)")


class ProbeListTest(unittest.TestCase):
    def setUp(self):
        policy = check_policy.load_json(check_policy.POLICY_FILE)
        self.allowed = check_policy.patterns_with_effect(policy, "Allow")

    def is_allowed(self, action):
        service, _, name = action.partition(":")
        reference = {service: {name: {}}}
        return any(check_policy.expand(p, reference) for p in self.allowed)

    def test_every_service_has_a_read_probe(self):
        probed = {check_policy.service_of(p["action"]) for p in PROBES["reads"]}
        self.assertEqual({check_policy.service_of(p) for p in self.allowed}, probed)

    def test_object_read_uses_an_existing_object(self):
        """S3 answers NoSuchKey to anyone with ListBucket, which proves nothing."""
        (probe,) = [p for p in PROBES["attacks"] if p["action"] == "s3:GetObject"]
        self.assertIn("{test_object}", probe["call"])
        self.assertEqual("success", probe["control"])

    def test_every_read_probe_uses_an_allowed_action(self):
        for probe in PROBES["reads"]:
            with self.subTest(probe["action"]):
                self.assertTrue(self.is_allowed(probe["action"]))


if __name__ == "__main__":
    unittest.main()
