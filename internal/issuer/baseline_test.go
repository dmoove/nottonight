package issuer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

const account = "111122223333"

// sensitiveReads are reads that return secrets or stored data. AWS classifies
// them as plain reads, so the list is maintained by hand. It is a copy from the
// spike.
type sensitiveReads struct {
	Actions []string `json:"actions"`
	// Resources names actions that are only sensitive on certain resources.
	Resources map[string][]string `json:"resources"`
}

func loadSensitiveReads(t *testing.T) sensitiveReads {
	t.Helper()
	raw, err := os.ReadFile("testdata/sensitive-reads.json")
	if err != nil {
		t.Fatal(err)
	}
	var sensitive sensitiveReads
	if err := json.Unmarshal(raw, &sensitive); err != nil {
		t.Fatal(err)
	}
	if len(sensitive.Actions) == 0 || len(sensitive.Resources) == 0 {
		t.Fatal("the list of sensitive reads is empty, so it would find nothing")
	}
	return sensitive
}

var exactService = regexp.MustCompile(`\A[a-z0-9-]+:[A-Za-z0-9*]+\z`)

// matches reports whether an IAM pattern covers an action. IAM ignores case.
func matches(pattern, action string) bool {
	expression := strings.ReplaceAll(regexp.QuoteMeta(pattern), `\*`, ".*")
	return regexp.MustCompile(`(?i)\A` + expression + `\z`).MatchString(action)
}

// baselineViolations returns everything that is wrong with a baseline policy.
func baselineViolations(statements []baselineStatement, sensitive sensitiveReads) []string {
	var found []string
	allows := 0
	for _, statement := range statements {
		switch statement.Effect {
		case "Allow":
			allows++
			found = append(found, allowViolations(statement, statements, sensitive)...)
		case "Deny":
			if statement.Condition != nil {
				found = append(found, "a deny has a condition, so it does not always apply")
			}
		default:
			found = append(found, fmt.Sprintf("unknown effect %q", statement.Effect))
		}
	}
	if allows == 0 {
		found = append(found, "nothing is allowed")
	}
	return found
}

func allowViolations(allow baselineStatement, all []baselineStatement, sensitive sensitiveReads) []string {
	var found []string
	bound := map[string]map[string]string{"StringEquals": {"aws:ResourceAccount": account}}
	if fmt.Sprint(allow.Condition) != fmt.Sprint(bound) {
		found = append(found, "an allow has no exact account condition")
	}
	for _, pattern := range allow.Action {
		if !exactService.MatchString(pattern) {
			found = append(found, pattern+" does not name the service exactly")
		}
		if strings.HasPrefix(strings.ToLower(pattern), "sts:") {
			found = append(found, pattern+" is an sts action")
		}
		for _, action := range sensitive.Actions {
			if matches(pattern, action) && !isDenied(all, action, "*") {
				found = append(found, pattern+" allows "+action)
			}
		}
		for action, resources := range sensitive.Resources {
			for _, resource := range resources {
				if matches(pattern, action) && !isDenied(all, action, resource) {
					found = append(found, pattern+" allows "+action+" on "+resource)
				}
			}
		}
	}
	return found
}

// isDenied reports whether a deny names the action on exactly this resource or
// on all resources.
func isDenied(statements []baselineStatement, action, resource string) bool {
	for _, statement := range statements {
		if statement.Effect != "Deny" {
			continue
		}
		covered := slices.Contains(statement.Resource, "*") || slices.Contains(statement.Resource, resource)
		if covered && slices.ContainsFunc(statement.Action, func(pattern string) bool { return matches(pattern, action) }) {
			return true
		}
	}
	return false
}

func TestBaselineHasNoViolations(t *testing.T) {
	for _, violation := range baselineViolations(baselineStatements(account), loadSensitiveReads(t)) {
		t.Error(violation)
	}
}

// TestBaselineCheckFindsMistakes makes sure that the check above is worth
// something: every mistake must be found and named.
func TestBaselineCheckFindsMistakes(t *testing.T) {
	allowing := func(pattern string) func([]baselineStatement) []baselineStatement {
		return func(statements []baselineStatement) []baselineStatement {
			statements[0].Action = append(statements[0].Action, pattern)
			return statements
		}
	}
	for name, test := range map[string]struct {
		change func([]baselineStatement) []baselineStatement
		want   string
	}{
		"wide lambda pattern": {allowing("lambda:Get*"), "lambda:Get* allows lambda:GetFunction"},
		"other case":          {allowing("S3:getobject"), "S3:getobject allows s3:GetObject"},
		"every service":       {allowing("*"), "* does not name the service exactly"},
		"sts":                 {allowing("sts:AssumeRole"), "sts:AssumeRole is an sts action"},
		"no account condition": {func(statements []baselineStatement) []baselineStatement {
			statements[0].Condition = nil
			return statements
		}, "an allow has no exact account condition"},
		"no denies": {func(statements []baselineStatement) []baselineStatement {
			return statements[:1]
		}, "apigateway:GET allows apigateway:GET on arn:aws:apigateway:*::/apikeys*"},
	} {
		t.Run(name, func(t *testing.T) {
			statements := baselineStatements(account)
			if len(statements) == 0 {
				t.Fatal("there is no policy")
			}
			found := baselineViolations(test.change(statements), loadSensitiveReads(t))
			if !slices.Contains(found, test.want) {
				t.Errorf("%q was not found, only %q", test.want, found)
			}
		})
	}
}

func TestBaselineFitsIntoTheLimit(t *testing.T) {
	document, err := baselineDocument(account)
	if err != nil {
		t.Fatal(err)
	}
	if len(document) != 1942 {
		t.Errorf("document has %d characters, expected 1942 of at most 2048", len(document))
	}
}

func TestOversizedPolicyIsRejected(t *testing.T) {
	statement := baselineStatement{Effect: "Allow", Action: []string{strings.Repeat("a", 2048)}, Resource: []string{"*"}}
	if document, err := encodeBaseline([]baselineStatement{statement}); err == nil || document != "" {
		t.Errorf("a document over the limit was accepted: %v", err)
	}
}

// TestBaselineIsTheConfirmedVersion fails after every change. The action list of
// AWS is needed to find out what a wildcard matches, and unit tests have no
// network. So check a new version by hand first, as spikes/baseline-policy
// describes, and only then update the file.
func TestBaselineIsTheConfirmedVersion(t *testing.T) {
	confirmed, err := os.ReadFile("testdata/baseline-confirmed.json")
	if err != nil {
		t.Fatal(err)
	}
	document, err := baselineDocument(account)
	if err != nil {
		t.Fatal(err)
	}
	if document != string(bytes.TrimSpace(confirmed)) {
		t.Error("the policy differs from the version that was checked against the action list of AWS")
	}
}
