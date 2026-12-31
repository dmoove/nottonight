package policy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// The patterns describe what is accepted. Everything else is rejected.
var (
	actionPattern       = regexp.MustCompile(`\A([a-z0-9-]+):([A-Za-z0-9]+)\z`)
	arnPrefixPattern    = regexp.MustCompile(`\Aarn:aws[a-z-]*:[a-z0-9-]+\z`)
	conditionKeyPattern = regexp.MustCompile(`\A[a-z0-9-]+:[ -~]+\z`)

	supportedOperators = []string{operatorEquals, "ArnEquals", "ForAllValues:StringEquals"}
)

// checkStatement rejects a statement if any action, resource or condition is
// not permitted for the account.
func checkStatement(statement Statement, account string) error {
	for _, action := range statement.Actions {
		if err := checkAction(action); err != nil {
			return err
		}
	}
	for _, resource := range statement.Resources {
		if err := checkResource(resource, account); err != nil {
			return err
		}
	}
	return checkConditions(statement.Conditions, account)
}

// checkAction rejects wildcards and blocked actions. A wildcard would grant
// actions that neither the lists nor the approving human have seen.
func checkAction(action string) error {
	parts := actionPattern.FindStringSubmatch(action)
	if parts == nil {
		return fmt.Errorf("action %q must name service and action exactly, without wildcards", action)
	}
	if reason := blockedReason(parts[1], parts[2]); reason != "" {
		return fmt.Errorf("action %q is blocked: %s", action, reason)
	}
	return nil
}

// checkResource accepts "*" or a complete ARN, and rejects ARNs of other
// accounts and policy variables. "*" stays bounded by the account condition
// that bindToAccount adds.
func checkResource(resource, account string) error {
	if resource == "*" {
		return nil
	}
	if err := rejectVariable(resource); err != nil {
		return err
	}
	// arn:partition:service:region:account:resource
	parts := strings.SplitN(resource, ":", 6)
	if len(parts) != 6 || parts[5] == "" || !arnPrefixPattern.MatchString(strings.Join(parts[:3], ":")) {
		return fmt.Errorf(`resource %q must be "*" or a complete ARN`, resource)
	}
	// Some ARNs have no account, e.g. S3 buckets. The account condition covers them.
	if owner := parts[4]; owner != "" && owner != account {
		return fmt.Errorf("resource %q does not belong to account %s", resource, account)
	}
	return nil
}

// checkConditions rejects unsupported operators and keys, duplicate keys,
// policy variables and any attempt to set the account condition differently.
func checkConditions(conditions []Condition, account string) error {
	type operatorAndKey struct{ operator, key string }
	seen := map[operatorAndKey]bool{}
	for _, condition := range conditions {
		if !slices.Contains(supportedOperators, condition.Operator) {
			return fmt.Errorf("condition operator %q is not supported", condition.Operator)
		}
		if !conditionKeyPattern.MatchString(condition.Key) {
			return fmt.Errorf("condition key %q is not supported", condition.Key)
		}
		// IAM ignores upper and lower case in condition keys.
		normalized := operatorAndKey{condition.Operator, strings.ToLower(condition.Key)}
		if seen[normalized] {
			return fmt.Errorf("condition key %q appears twice", condition.Key)
		}
		seen[normalized] = true
		for _, value := range condition.Values {
			if err := rejectVariable(value); err != nil {
				return err
			}
		}
		if strings.EqualFold(condition.Key, accountConditionKey) && !isAccountCondition(condition, account) {
			return fmt.Errorf("condition on %s is set by the broker", accountConditionKey)
		}
	}
	return nil
}

// isAccountCondition reports whether the condition is exactly the one that the
// broker would add itself.
func isAccountCondition(condition Condition, account string) bool {
	return condition.Operator == operatorEquals &&
		condition.Key == accountConditionKey &&
		slices.Equal(condition.Values, []string{account})
}

// rejectVariable rejects "${...}". AWS resolves it at request time, so the
// approving human could not see the effective value.
func rejectVariable(text string) error {
	if strings.Contains(text, "${") {
		return errors.New("policy variables are not supported")
	}
	return nil
}
