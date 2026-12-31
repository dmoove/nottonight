"""Offline check of the baseline policy. Needs no AWS credentials.

Downloads the public AWS action list, expands every wildcard and fails if the
policy is too long, allows more than harmless reads, or is not bound to one
account. Any doubt counts as a violation.
"""

import argparse
import copy
import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).parent
POLICY_FILE = HERE / "baseline.json"
SENSITIVE_FILE = HERE / "sensitive-reads.json"

MAX_POLICY_CHARACTERS = 2048
ACCOUNT_KEY = "aws:ResourceAccount"
EXAMPLE_ACCOUNT = "111122223333"
ACTION_LIST_URL = (
    "https://servicereference.us-east-1.amazonaws.com/v1/{service}/{service}.json"
)
WRITE_FLAGS = ("IsWrite", "IsPermissionManagement", "IsTaggingOnly")
STATEMENT_ELEMENTS = {
    "Allow": {"Sid", "Effect", "Action", "Resource", "Condition"},
    "Deny": {"Sid", "Effect", "Action", "Resource"},
}


def reject_duplicate_keys(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key in JSON object")
    return result


def load_json(path):
    return json.loads(
        Path(path).read_text(encoding="utf-8"),
        object_pairs_hook=reject_duplicate_keys,
    )


def bind_to_account(template, account):
    """Return a copy with the account ID set wherever the condition exists."""
    if not re.fullmatch(r"[0-9]{12}", account):
        raise ValueError("account ID must be 12 digits")
    policy = copy.deepcopy(template)
    for statement in policy["Statement"]:
        operator = statement.get("Condition", {}).get("StringEquals", {})
        if ACCOUNT_KEY in operator:
            operator[ACCOUNT_KEY] = account
    return policy


def serialize(policy):
    """The exact text that is measured and sent to STS."""
    return json.dumps(policy, separators=(",", ":"))


def service_of(pattern):
    return pattern.partition(":")[0].lower()


def expand(pattern, reference):
    """All known actions matching an IAM pattern, as 'service:Action'."""
    service, _, name = pattern.partition(":")
    regex = re.escape(name).replace(r"\*", ".*").replace(r"\?", ".")
    matcher = re.compile(regex, re.IGNORECASE)
    known = reference.get(service.lower(), {})
    return {f"{service.lower()}:{a}" for a in known if matcher.fullmatch(a)}


def is_plain_read(action, reference):
    service, _, name = action.partition(":")
    flags = reference[service][name]
    return all(flags.get(flag) is False for flag in WRITE_FLAGS)


def is_text_list(value):
    return (
        isinstance(value, list)
        and bool(value)
        and all(isinstance(entry, str) for entry in value)
    )


def statement_violations(statement, account):
    effect = statement.get("Effect")
    if effect not in STATEMENT_ELEMENTS:
        return [f"unknown Effect {effect!r}"]
    found = [
        f"element {element} is not permitted in a {effect} statement"
        for element in sorted(set(statement) - STATEMENT_ELEMENTS[effect])
    ]
    resource = statement.get("Resource")
    if resource != "*" and not (effect == "Deny" and is_text_list(resource)):
        found.append(f"{effect} statement has an unsupported Resource")
    if not is_text_list(statement.get("Action")):
        found.append(f"{effect} statement must have a non-empty Action list")
    expected_condition = {"StringEquals": {ACCOUNT_KEY: account}}
    if effect == "Allow" and statement.get("Condition") != expected_condition:
        found.append("Allow statement without the exact account condition")
    return found


def pattern_violations(pattern, reference):
    service = service_of(pattern)
    if not re.fullmatch(r"[a-z0-9-]+", service) or ":" not in pattern:
        return [f"{pattern}: service must be named exactly"]
    if service not in reference:
        return [f"{pattern}: no action list for this service"]
    if not expand(pattern, reference):
        return [f"{pattern}: matches no known action"]
    return []


def allowed_action_violations(allowed, denied_actions, reference, sensitive):
    sensitive_names = {action.lower() for action in sensitive}
    found = []
    for pattern in allowed:
        if service_of(pattern) == "sts":
            found.append(f"{pattern}: sts actions are never permitted")
        for action in sorted(expand(pattern, reference) - denied_actions):
            if not is_plain_read(action, reference):
                found.append(f"{pattern} allows {action}, which is not a plain read")
            if action.lower() in sensitive_names:
                found.append(f"{pattern} allows sensitive {action}")
    return found


def patterns_with_effect(policy, effect):
    return [
        pattern
        for statement in policy["Statement"]
        if statement["Effect"] == effect
        for pattern in statement["Action"]
    ]


def expand_all(patterns, reference):
    return set().union(*(expand(pattern, reference) for pattern in patterns))


def fully_denied_actions(policy, reference):
    """Actions denied on every resource. Denies for single resources do not count."""
    patterns = [
        pattern
        for statement in policy["Statement"]
        if statement["Effect"] == "Deny" and statement["Resource"] == "*"
        for pattern in statement["Action"]
    ]
    return expand_all(patterns, reference)


def effective_actions(policy, reference):
    """Actions that are allowed and not fully denied, after wildcard expansion."""
    allowed = expand_all(patterns_with_effect(policy, "Allow"), reference)
    return allowed - fully_denied_actions(policy, reference)


def sensitive_resource_violations(policy, reference, sensitive_resources):
    """Some actions are only sensitive on certain resources, e.g. API keys."""
    effective = effective_actions(policy, reference)
    found = []
    for action, resources in sensitive_resources.items():
        denied_resources = {
            resource
            for statement in policy["Statement"]
            if statement["Effect"] == "Deny" and action in statement["Action"]
            for resource in statement["Resource"]
        }
        if action in effective:
            found += [
                f"{action} is not denied on {resource}"
                for resource in resources
                if resource not in denied_resources
            ]
    return found


def find_violations(policy, account, reference, sensitive):
    found = []
    size = len(serialize(policy))
    if size > MAX_POLICY_CHARACTERS:
        found.append(f"{size} characters, limit is {MAX_POLICY_CHARACTERS}")
    if not policy["Statement"]:
        return found + ["policy has no statements"]
    for statement in policy["Statement"]:
        found += statement_violations(statement, account)
    if found:
        # Do not interpret statements whose shape is already wrong.
        return found

    allowed = patterns_with_effect(policy, "Allow")
    denied = patterns_with_effect(policy, "Deny")
    for pattern in allowed + denied:
        found += pattern_violations(pattern, reference)
    denied_actions = fully_denied_actions(policy, reference)
    found += allowed_action_violations(
        allowed, denied_actions, reference, sensitive["actions"]
    )
    return found + sensitive_resource_violations(
        policy, reference, sensitive["resources"]
    )


def download_actions(service):
    url = ACTION_LIST_URL.format(service=service)
    with urllib.request.urlopen(url, timeout=30) as response:
        document = json.load(response)
    return {
        action["Name"]: action.get("Annotations", {}).get("Properties", {})
        for action in document["Actions"]
    }


def download_reference(policy, sensitive_actions):
    patterns = sensitive_actions + [
        pattern
        for statement in policy["Statement"]
        for pattern in statement.get("Action", [])
    ]
    services = sorted({service_of(pattern) for pattern in patterns})
    with ThreadPoolExecutor(max_workers=8) as pool:
        return dict(zip(services, pool.map(download_actions, services)))


def check(account):
    """Check the committed policy. Return the bound policy, reference, violations."""
    policy = bind_to_account(load_json(POLICY_FILE), account)
    sensitive = load_json(SENSITIVE_FILE)
    sensitive_actions = sensitive["actions"] + list(sensitive["resources"])
    reference = download_reference(policy, sensitive_actions)
    violations = [
        f"sensitive list: {action} is not a known action"
        for action in sensitive_actions
        if not expand(action, reference)
    ]
    violations += find_violations(policy, account, reference, sensitive)
    return policy, reference, violations


def main(arguments):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--list", action="store_true", help="print every action the policy allows"
    )
    options = parser.parse_args(arguments)
    try:
        policy, reference, violations = check(EXAMPLE_ACCOUNT)
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        print(f"FAILED: check could not run: {error!r}", file=sys.stderr)
        return 2
    for violation in violations:
        print(f"VIOLATION: {violation}")
    if options.list and not violations:
        print("\n".join(sorted(effective_actions(policy, reference))))
    services = {service_of(p) for p in patterns_with_effect(policy, "Allow")}
    print(
        f"{len(serialize(policy))} of {MAX_POLICY_CHARACTERS} characters, "
        f"{len(services)} services, {len(violations)} violations"
    )
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
