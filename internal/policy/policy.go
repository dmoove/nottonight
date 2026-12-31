// Package policy turns a policy requested by an agent into a validated one.
//
// It is pure logic: no AWS, no network. Anything unknown or ambiguous is
// rejected. See FR-05, FR-10 and FR-12 in docs/spec.md.
package policy

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
)

const (
	// maxDocumentLength is the limit of sts:GetScopedCredentials.
	maxDocumentLength = 2048
	// maxRequestLength leaves room for whitespace, but bounds the parsing work.
	maxRequestLength = 16 * 1024

	policyVersion       = "2012-10-17"
	effectAllow         = "Allow"
	operatorEquals      = "StringEquals"
	accountConditionKey = "aws:ResourceAccount"
)

// accountPattern matches an AWS account ID. \A and \z anchor the whole text.
var accountPattern = regexp.MustCompile(`\A[0-9]{12}\z`)

// Statement allows actions on resources if all conditions are met.
type Statement struct {
	Actions    []string
	Resources  []string
	Conditions []Condition
}

// Condition is met if the key has one of the values, compared by the operator.
type Condition struct {
	Operator string
	Key      string
	Values   []string
}

// Validated is a policy that passed Validate. It cannot be built or changed
// outside this package. The zero value is invalid.
type Validated struct {
	account    string
	statements []Statement
	document   string
}

// Validate checks a requested policy and binds it to the account. The result
// contains a newly generated document, never the text of the request.
func Validate(raw []byte, account string) (Validated, error) {
	if !accountPattern.MatchString(account) {
		return Validated{}, fmt.Errorf("account ID %q is not 12 digits", account)
	}
	if len(raw) > maxRequestLength {
		return Validated{}, fmt.Errorf("request has more than %d bytes", maxRequestLength)
	}
	statements, err := parsePolicy(raw)
	if err != nil {
		return Validated{}, err
	}
	for i := range statements {
		if err := checkStatement(statements[i], account); err != nil {
			return Validated{}, fmt.Errorf("statement %d: %w", i+1, err)
		}
		statements[i].Conditions = bindToAccount(statements[i].Conditions, account)
	}
	document, err := generateDocument(statements)
	if err != nil {
		return Validated{}, err
	}
	if len(document) > maxDocumentLength {
		return Validated{}, fmt.Errorf("policy has %d characters, limit is %d", len(document), maxDocumentLength)
	}
	return Validated{account: account, statements: statements, document: document}, nil
}

// IsValid reports whether the policy came from a successful Validate.
func (v Validated) IsValid() bool { return v.document != "" }

// Account returns the account the policy is bound to.
func (v Validated) Account() string { return v.account }

// Document returns the exact text to show, hash and send to STS.
func (v Validated) Document() string { return v.document }

// Statements returns a copy of the statements for display.
func (v Validated) Statements() []Statement {
	statements := slices.Clone(v.statements)
	for i, statement := range statements {
		statements[i].Actions = slices.Clone(statement.Actions)
		statements[i].Resources = slices.Clone(statement.Resources)
		statements[i].Conditions = slices.Clone(statement.Conditions)
		for j, condition := range statement.Conditions {
			statements[i].Conditions[j].Values = slices.Clone(condition.Values)
		}
	}
	return statements
}

// bindToAccount adds the account condition. checkStatement has made sure that
// an existing one is identical.
func bindToAccount(conditions []Condition, account string) []Condition {
	for _, condition := range conditions {
		if condition.Key == accountConditionKey {
			return conditions
		}
	}
	return append(conditions, Condition{
		Operator: operatorEquals,
		Key:      accountConditionKey,
		Values:   []string{account},
	})
}

// documentJSON is the shape of the generated policy. Only these fields can
// reach STS, whatever the request contained.
type documentJSON struct {
	Version   string
	Statement []statementJSON
}

// statementJSON is one statement of the generated policy.
type statementJSON struct {
	Effect    string
	Action    []string
	Resource  []string
	Condition map[string]map[string][]string
}

// generateDocument writes a new policy from the validated statements, so that
// no text of the request is passed on. The effect is always Allow.
func generateDocument(statements []Statement) (string, error) {
	document := documentJSON{Version: policyVersion}
	for _, statement := range statements {
		conditions := map[string]map[string][]string{}
		for _, condition := range statement.Conditions {
			if conditions[condition.Operator] == nil {
				conditions[condition.Operator] = map[string][]string{}
			}
			conditions[condition.Operator][condition.Key] = condition.Values
		}
		document.Statement = append(document.Statement, statementJSON{
			Effect:    effectAllow,
			Action:    statement.Actions,
			Resource:  statement.Resources,
			Condition: conditions,
		})
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	// Keep "&", "<" and ">" readable instead of escaping them for HTML.
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(document); err != nil {
		return "", fmt.Errorf("generate policy: %w", err)
	}
	return string(bytes.TrimSuffix(buffer.Bytes(), []byte("\n"))), nil
}
