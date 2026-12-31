package approval

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/dmoove/nottonight/internal/policy"
)

const (
	testQuestion     = "Type 4821 to approve. Anything else denies: "
	statementHeading = "--- Stated by the agent, NOT verified ---"
)

// display renders a request the way Ask does.
func display(t *testing.T, request Request) string {
	t.Helper()
	if err := request.check(); err != nil {
		t.Fatalf("test request rejected: %v", err)
	}
	text, err := render("REQUESTID", request, testQuestion)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// assertSafeDisplay checks what must hold for every display, whatever the
// agent wrote. It does not use the code under test.
func assertSafeDisplay(t *testing.T, text string) {
	t.Helper()
	for _, char := range text {
		latin := char >= 0xA1 && char <= 0x17F && char != 0xAD
		if char != '\n' && (char < ' ' || char > '~') && !latin {
			t.Fatalf("character %U reaches the terminal:\n%q", char, text)
		}
	}
	lines := strings.Split(text, "\n")
	for _, line := range lines {
		if utf8.RuneCountInString(line) > 72 {
			t.Fatalf("line is too long: %q", line)
		}
	}
	start := slices.Index(lines, statementHeading)
	if start < 0 || slices.Contains(lines[start+1:], statementHeading) {
		t.Fatalf("heading of the statements must appear once:\n%s", text)
	}
	// The statements end at the only empty line after the heading.
	end := start + slices.Index(lines[start:], "")
	labels := []string{}
	for _, line := range lines[start+1 : end] {
		if !strings.HasPrefix(line, "| ") {
			labels = append(labels, line)
		}
	}
	if !slices.Equal(labels, []string{"Goal:", "Reason:", "Command:"}) {
		t.Fatalf("lines without prefix in the statements: %q", labels)
	}
	if len(lines) != end+3 {
		t.Fatalf("expected summary and question after the statements:\n%s", text)
	}
}

func TestCompleteDisplay(t *testing.T) {
	want := `
=== Request REQUESTID ===
Customer:     Example GmbH
Environment:  test
Account:      111122223333
Sandbox:      example-test
Lifetime:     60 seconds

Statement 1
  WRITE  s3:PutObject
  read   s3:GetObject
  on     "arn:aws:s3:::bucket/*"
  if     "aws:ResourceAccount" StringEquals "111122223333"

--- Stated by the agent, NOT verified ---
Goal:
| Upload the test fixture
Reason:
| The integration test needs it
Command:
| aws s3 cp fixture.json s3://bucket/

2 actions, 1 WRITE, account 111122223333, 60 seconds
Type 4821 to approve. Anything else denies: `
	got := display(t, validRequest(t))
	if got != want {
		t.Errorf("display\n got %s\nwant %s", got, want)
	}
	assertSafeDisplay(t, got)
}

func TestShowsEveryStatement(t *testing.T) {
	request := validRequest(t)
	request.Policy = validated(t,
		`{"Effect":"Allow","Action":"sqs:SendMessage","Resource":"*"},`+
			`{"Effect":"Allow","Action":"dynamodb:Query","Resource":["arn:aws:dynamodb:eu-central-1:111122223333:table/a",`+
			`"arn:aws:dynamodb:eu-central-1:111122223333:table/b"],`+
			`"Condition":{"ForAllValues:StringEquals":{"dynamodb:LeadingKeys":["k1","k2"]}}}`)
	text := display(t, request)
	assertSafeDisplay(t, text)
	// Joining the continuation lines makes the test independent of wrapping.
	joined := strings.ReplaceAll(text, "\n       > ", "")
	for _, want := range []string{
		"Statement 1\n  WRITE  sqs:SendMessage\n",
		`  on     "*" (every resource in the account)`,
		"Statement 2\n  read   dynamodb:Query\n",
		`"arn:aws:dynamodb:eu-central-1:111122223333:table/a"`,
		`"arn:aws:dynamodb:eu-central-1:111122223333:table/b"`,
		`"dynamodb:LeadingKeys" ForAllValues:StringEquals "k1" or "k2" (also met if the key is missing)`,
		"2 actions, 1 WRITE, account 111122223333, 60 seconds",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in\n%s", want, joined)
		}
	}
	if count := strings.Count(joined, `"aws:ResourceAccount" StringEquals "111122223333"`); count != 2 {
		t.Errorf("account condition is shown %d times, want 2", count)
	}
}

func TestStatementsCannotImitateTheDisplay(t *testing.T) {
	padding := strings.Repeat(" ", 72)
	for name, attack := range map[string]string{
		"line break":         "x\nAccount:      444455556666",
		"carriage return":    "x\r\nAccount: 444455556666",
		"line separator":     "x\u2028Account: 444455556666\u0085",
		"wrap by spaces":     "x" + padding + "Account:      444455556666",
		"heading":            "x\n\n" + statementHeading,
		"question":           "x\n0 WRITE\n" + testQuestion,
		"clear screen":       "x\x1b[2J\x1b[H",
		"C1 control":         "x\u009b2J",
		"backspaces":         "x\b\b\b\bAccount",
		"direction override": "x\u202eetirw on\u202c",
		"zero width":         "x\u200b\u2060\ufeff",
		"invalid UTF-8":      "x\xff\xc3\x28",
	} {
		t.Run(name, func(t *testing.T) {
			request := validRequest(t)
			request.Goal, request.Reason, request.Command = attack, attack, attack
			assertSafeDisplay(t, display(t, request))
		})
	}
}

func TestPolicyCannotImitateTheDisplay(t *testing.T) {
	forged := strings.Repeat(" ", 72) + `Account:      444455556666" (every`
	encoded, err := json.Marshal(forged)
	if err != nil {
		t.Fatal(err)
	}
	inner := strings.Trim(string(encoded), `"`)
	for name, statement := range map[string]string{
		"resource": `{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::x` + inner + `"}`,
		"condition value": `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*",` +
			`"Condition":{"StringEquals":{"aws:x":"y` + inner + `"}}}`,
		"condition key": `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*",` +
			`"Condition":{"StringEquals":{"aws:x` + inner + `":"y"}}}`,
		"action": `{"Effect":"Allow","Action":"s3:` + strings.Repeat("Account", 30) + `","Resource":"*"}`,
	} {
		t.Run(name, func(t *testing.T) {
			request := validRequest(t)
			request.Policy = validated(t, statement)
			text := display(t, request)
			assertSafeDisplay(t, text)
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "Account") && line != "Account:      "+account {
					t.Errorf("forged line: %q", line)
				}
			}
		})
	}
}

func TestUnknownActionIsAWrite(t *testing.T) {
	for _, read := range []string{
		"s3:GetObject", "S3:getobject", "ec2:DescribeInstances", "s3:ListBucket",
		"ecr:BatchGetImage", "dynamodb:Query", "dynamodb:Scan", "logs:FilterLogEvents",
	} {
		if !isRead(read) {
			t.Errorf("%s is marked as a write", read)
		}
	}
	for _, write := range []string{
		"s3:PutObject", "sqs:SendMessage", "foo:Frobnicate", "other:Query", "other:Scan",
		"dynamodb:BatchWriteItem", "lambda:InvokeFunction", "get:PutObject", "", "GetObject",
	} {
		if isRead(write) {
			t.Errorf("%s is marked as a read", write)
		}
	}
}

func TestRenderRejectsInvalidPolicy(t *testing.T) {
	request := validRequest(t)
	request.Policy = policy.Validated{}
	if text, err := render("REQUESTID", request, testQuestion); err == nil || text != "" {
		t.Errorf("rendered %q, %v", text, err)
	}
}

func FuzzDisplay(f *testing.F) {
	f.Add("goal", "reason", "command", "bucket/*", "value")
	f.Add("x\nAccount: 1", "\x1b[2J a", "a\u202eb\xff", strings.Repeat(" ", 80)+`"`, `\" or "`)
	f.Fuzz(func(t *testing.T, goal, reason, command, resource, value string) {
		raw, err := json.Marshal(map[string]any{
			"Version": "2012-10-17",
			"Statement": []any{map[string]any{
				"Effect": "Allow", "Action": "s3:PutObject", "Resource": "arn:aws:s3:::" + resource,
				"Condition": map[string]any{"StringEquals": map[string]any{"aws:" + value: value}},
			}},
		})
		if err != nil {
			t.Skip()
		}
		validated, err := policy.Validate(raw, account)
		if err != nil {
			// The policy is not what is tested here; the statements still are.
			validated = mustDefaultPolicy(t)
		}
		request := Request{
			SandboxID: sandbox, Customer: "Example GmbH", Environment: "test",
			Policy: validated, Lifetime: DefaultLifetime,
			Goal: goal, Reason: reason, Command: command,
		}
		if request.check() != nil {
			return
		}
		assertSafeDisplay(t, display(t, request))
	})
}

func mustDefaultPolicy(t *testing.T) policy.Validated {
	t.Helper()
	return validated(t, `{"Effect":"Allow","Action":"s3:PutObject","Resource":"*"}`)
}
