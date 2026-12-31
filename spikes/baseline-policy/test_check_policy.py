"""Attack tests for the offline policy check. No network, no AWS."""

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import check_policy

ACCOUNT = "111122223333"
READ = {"IsWrite": False, "IsPermissionManagement": False, "IsTaggingOnly": False}
WRITE = {**READ, "IsWrite": True}

REFERENCE = {
    "backup": {
        "ListBackupPlans": READ,
        "ListIndexedRecoveryPointsForSearch": WRITE,
    },
    "ec2": {
        "DescribeInstances": READ,
        "DescribeInstanceAttribute": READ,
        "ModifyThing": {**READ, "IsPermissionManagement": True},
        "TagThing": {**READ, "IsTaggingOnly": True},
        "UnclassifiedThing": {"IsWrite": False},
    },
    "apigateway": {"GET": READ},
    "sts": {"GetCallerIdentity": READ, "AssumeRole": WRITE},
}
KEY_ARNS = ["arn:aws:apigateway:*::/apikeys*", "arn:aws:apigateway:*::/usageplans/*"]
SENSITIVE = {
    "actions": ["ec2:DescribeInstanceAttribute"],
    "resources": {"apigateway:GET": KEY_ARNS},
}


def allow(*actions, **overrides):
    statement = {
        "Effect": "Allow",
        "Action": list(actions),
        "Resource": "*",
        "Condition": {"StringEquals": {"aws:ResourceAccount": ACCOUNT}},
    }
    statement.update(overrides)
    return {key: value for key, value in statement.items() if value is not None}


def deny(*actions, **overrides):
    return {"Effect": "Deny", "Action": list(actions), "Resource": "*", **overrides}


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


class FindViolationsTest(unittest.TestCase):
    def violations(self, *statements):
        return check_policy.find_violations(
            policy(*statements), ACCOUNT, REFERENCE, SENSITIVE
        )

    def assert_rejected(self, expected_text, *statements):
        found = self.violations(*statements)
        self.assertTrue(
            any(expected_text in violation for violation in found),
            f"{expected_text!r} not in {found}",
        )

    def test_accepts_a_safe_policy(self):
        self.assertEqual([], self.violations(allow("ec2:DescribeInstances")))

    def test_size_limit_is_exact(self):
        base = policy(allow("ec2:DescribeInstances", Sid=""))
        padding = 2048 - len(check_policy.serialize(base))
        at_limit = allow("ec2:DescribeInstances", Sid="x" * padding)
        over_limit = allow("ec2:DescribeInstances", Sid="x" * (padding + 1))
        self.assertEqual([], self.violations(at_limit))
        self.assert_rejected("2049 characters", over_limit)

    def test_wildcard_matching_a_write_action(self):
        self.assert_rejected(
            "backup:List* allows backup:ListIndexedRecoveryPointsForSearch",
            allow("backup:List*"),
        )

    def test_permission_management_tagging_and_unclassified_actions(self):
        for action in ("ec2:ModifyThing", "ec2:TagThing", "ec2:UnclassifiedThing"):
            with self.subTest(action):
                self.assert_rejected(f"allows {action}", allow(action))

    def test_wildcard_matching_a_sensitive_read(self):
        self.assert_rejected(
            "ec2:Describe* allows sensitive ec2:DescribeInstanceAttribute",
            allow("ec2:Describe*"),
        )

    def test_action_names_are_case_insensitive(self):
        self.assert_rejected("sensitive", allow("EC2:describeinstanceattribute"))

    def test_deny_covers_a_sensitive_read(self):
        self.assertEqual(
            [],
            self.violations(
                allow("ec2:Describe*"), deny("ec2:DescribeInstanceAttribute")
            ),
        )

    def test_deny_limited_to_a_resource_does_not_cover_the_action(self):
        self.assert_rejected(
            "allows sensitive ec2:DescribeInstanceAttribute",
            allow("ec2:Describe*"),
            deny(
                "ec2:DescribeInstanceAttribute",
                Resource=["arn:aws:ec2:*:*:instance/i-1"],
            ),
        )

    def test_deny_with_a_condition_is_rejected(self):
        condition = {"StringEquals": {"aws:RequestedRegion": "eu-west-1"}}
        self.assert_rejected(
            "Condition",
            allow("ec2:Describe*"),
            deny("ec2:DescribeInstanceAttribute", Condition=condition),
        )

    def test_sensitive_resources_need_a_deny(self):
        read = allow("apigateway:GET")
        self.assert_rejected(KEY_ARNS[0], read)
        self.assert_rejected(
            KEY_ARNS[1], read, deny("apigateway:GET", Resource=KEY_ARNS[:1])
        )
        self.assertEqual(
            [], self.violations(read, deny("apigateway:GET", Resource=KEY_ARNS))
        )

    def test_allow_must_not_name_resources(self):
        self.assert_rejected(
            "Resource", allow("ec2:DescribeInstances", Resource=["arn:aws:ec2:*"])
        )

    def test_account_condition_must_be_exact(self):
        key = "aws:ResourceAccount"
        bad_conditions = [
            None,
            {},
            {"StringLike": {key: ACCOUNT}},
            {"StringEqualsIfExists": {key: ACCOUNT}},
            {"StringEquals": {key: "444455556666"}},
            {"StringEquals": {key: [ACCOUNT, "444455556666"]}},
        ]
        for condition in bad_conditions:
            with self.subTest(condition):
                self.assert_rejected(
                    "account condition",
                    allow("ec2:DescribeInstances", Condition=condition),
                )

    def test_not_elements_are_rejected(self):
        for element in ("NotAction", "NotResource", "Principal"):
            with self.subTest(element):
                self.assert_rejected(
                    element, allow("ec2:DescribeInstances", **{element: "x"})
                )

    def test_sts_is_never_allowed_even_with_a_deny(self):
        self.assert_rejected("sts", allow("sts:GetCallerIdentity"))
        self.assert_rejected("sts", allow("STS:Get*"), deny("sts:*"))

    def test_wildcard_service_is_rejected(self):
        for action in ("*", "*:*", "ec*:DescribeInstances", "s?s:AssumeRole"):
            with self.subTest(action):
                self.assert_rejected("service", allow(action))

    def test_unknown_service_and_dead_pattern(self):
        self.assert_rejected("no action list", allow("nosuch:Get*"))
        self.assert_rejected("matches no known action", allow("ec2:Descrbe*"))
        self.assert_rejected(
            "matches no known action",
            allow("ec2:DescribeInstances"),
            deny("ec2:Typo"),
        )

    def test_unknown_effect_and_empty_policy(self):
        self.assert_rejected("Effect", allow("ec2:DescribeInstances", Effect="allow"))
        self.assertTrue(self.violations())


class LoadingTest(unittest.TestCase):
    def write(self, text):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        path = Path(directory.name) / "file.json"
        path.write_text(text)
        return path

    def test_duplicate_keys_are_rejected(self):
        with self.assertRaises(ValueError):
            check_policy.load_json(self.write('{"Effect": "Deny", "Effect": "Allow"}'))

    def test_account_id_must_be_twelve_digits(self):
        for account in ("", "1234", "11112222333x", "*", "1111222233334"):
            with self.subTest(account), self.assertRaises(ValueError):
                check_policy.bind_to_account(policy(allow("ec2:X")), account)

    def test_binding_replaces_only_the_account_and_keeps_the_template(self):
        template = policy(allow("ec2:DescribeInstances"))
        bound = check_policy.bind_to_account(template, "444455556666")
        condition = bound["Statement"][0]["Condition"]
        self.assertEqual(
            {"StringEquals": {"aws:ResourceAccount": "444455556666"}}, condition
        )
        self.assertEqual(policy(allow("ec2:DescribeInstances")), template)

    def test_binding_does_not_add_a_missing_condition(self):
        bound = check_policy.bind_to_account(
            policy(allow("ec2:DescribeInstances", Condition=None)), ACCOUNT
        )
        self.assertNotIn("Condition", bound["Statement"][0])


class MainTest(unittest.TestCase):
    def test_failed_download_exits_non_zero(self):
        output = io.StringIO()
        with (
            mock.patch("urllib.request.urlopen", side_effect=OSError("offline")),
            contextlib.redirect_stdout(output),
            contextlib.redirect_stderr(output),
        ):
            self.assertNotEqual(0, check_policy.main([]))


if __name__ == "__main__":
    unittest.main()
