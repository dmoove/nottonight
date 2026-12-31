package server

import (
	"encoding/json"
	"regexp"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/policy"
)

const (
	validPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::bucket/key"]}]}`
	validTexts  = `"goal":"fix the page","reason":"wrong color","command":"aws s3 cp key s3://bucket/key"`

	validContent = `{"policy":` + validPolicy + `,` + validTexts + `}`
)

func TestFaultyContentIsNotShown(t *testing.T) {
	b := startBroker(t)
	for name, attack := range map[string]struct{ content, problem string }{
		"empty":           {``, ""},
		"no object":       {`[]`, ""},
		"null":            {`null`, "policy"},
		"no policy":       {`{` + validTexts + `}`, "policy"},
		"null policy":     {`{"policy":null,` + validTexts + `}`, "policy"},
		"policy as text":  {`{"policy":"{}",` + validTexts + `}`, "policy"},
		"no goal":         {strings.Replace(validContent, `"goal":"fix the page",`, ``, 1), "goal"},
		"null goal":       {strings.Replace(validContent, `"fix the page"`, `null`, 1), "goal"},
		"no reason":       {strings.Replace(validContent, `"reason":"wrong color",`, ``, 1), "reason"},
		"no command":      {strings.Replace(validContent, `,"command":"aws s3 cp key s3://bucket/key"`, ``, 1), "command"},
		"long goal":       {strings.Replace(validContent, `fix the page`, strings.Repeat("a", 201), 1), "goal"},
		"unknown field":   {strings.Replace(validContent, `{`, `{"approved":true,`, 1), "approved"},
		"other sandbox":   {strings.Replace(validContent, `{`, `{"sandbox_id":"other",`, 1), "sandbox_id"},
		"other account":   {strings.Replace(validContent, `{`, `{"account":"444455556666",`, 1), "account"},
		"request ID":      {strings.Replace(validContent, `{`, `{"request_id":"X",`, 1), "request_id"},
		"goal twice":      {strings.Replace(validContent, `{`, `{"goal":"other",`, 1), "goal"},
		"policy twice":    {strings.Replace(validContent, `{`, `{"policy":`+validPolicy+`,`, 1), "policy"},
		"other case":      {strings.Replace(validContent, `"goal"`, `"Goal"`, 1), "Goal"},
		"invalid UTF-8":   {strings.Replace(validContent, `fix`, "fix\xff", 1), ""},
		"data after it":   {validContent + `{}`, ""},
		"half of it":      {validContent[:len(validContent)-1], ""},
		"wildcard action": {strings.Replace(validContent, `s3:PutObject`, `s3:*`, 1), ""},
		"blocked action":  {strings.Replace(validContent, `s3:PutObject`, `sts:AssumeRole`, 1), ""},
		"action twice":    {strings.Replace(validContent, `"Action"`, `"Action":["s3:GetObject"],"Action"`, 1), ""},
	} {
		got := b.send("/v1/elevate", attack.content)
		if got.status != 400 || strings.Contains(got.body, notTonight) || !strings.Contains(got.body, attack.problem) {
			t.Errorf("%s: %d %q", name, got.status, got.body)
		}
	}
	b.assertNothingShown()
	b.assertNothingIssued()
	for _, event := range b.audit.recorded() {
		if event.Kind != EventRejected || event.Detail == "" || event.RequestID != "" {
			t.Errorf("event %+v", event)
		}
	}
}

// The text of a rejection goes to the audit log, so the agent must not be able to
// fill the log with it. It also must not describe the inside of the broker.
func TestRejectionIsShortAndNamesNoInternals(t *testing.T) {
	b := startBroker(t)
	long := strings.Repeat("\u00e4", 7000)
	for name, content := range map[string]string{
		"long field":     strings.Replace(validContent, `{`, `{"`+long+`":1,`, 1),
		"long in policy": strings.Replace(validContent, `"Effect"`, `"`+long+`":1,"Effect"`, 1),
		"unknown field":  strings.Replace(validContent, `{`, `{"approved":true,`, 1),
		"wrong type":     strings.Replace(validContent, `"fix the page"`, `7`, 1),
		"no object":      `[]`,
		"no JSON":        `hello`,
	} {
		got := b.send("/v1/elevate", content)
		if got.status != 400 || len(got.body) > 600 || !utf8.ValidString(got.body) {
			t.Errorf("%s: %d, %d bytes", name, got.status, len(got.body))
		}
		if strings.Contains(got.body, "Go ") || strings.Contains(got.body, "server.") {
			t.Errorf("%s: %q", name, got.body)
		}
	}
	for _, event := range b.audit.recorded() {
		if len(event.Detail) > 600 {
			t.Errorf("detail has %d bytes", len(event.Detail))
		}
	}
}

func withLifetime(value string) string {
	return strings.Replace(validContent, `{`, `{"lifetime_seconds":`+value+`,`, 1)
}

func TestImpossibleLifetimeIsNotShown(t *testing.T) {
	b := startBroker(t)
	for _, value := range []string{
		"0", "-1", "-60", "901", "1.5", "0.5", `"60"`, "null", "true", "1e400",
		"9223372036854775807", "-9223372036854775808", "99999999999999999999",
		// Multiplied by 1e9, this one overflows to exactly 60 seconds.
		"36028797018964028",
	} {
		if got := b.send("/v1/elevate", withLifetime(value)); got.status != 400 {
			t.Errorf("%s: %d %q", value, got.status, got.body)
		}
	}
	b.assertNothingShown()
}

func TestShownLifetimeIsTheRequestedOne(t *testing.T) {
	for content, want := range map[string]string{
		validContent:        "60 seconds",
		withLifetime("1"):   "1 second",
		withLifetime("900"): "900 seconds",
	} {
		b := startBroker(t, func(b *broker) { b.terminal.react = func(code string) string { return code } })
		if got := b.send("/v1/elevate", content); got.status != 200 {
			t.Fatalf("%s: %d %q", want, got.status, got.body)
		}
		if !regexp.MustCompile(`\b` + want + `\b`).MatchString(b.terminal.text()) {
			t.Errorf("%q is not shown: %s", want, b.terminal.text())
		}
	}
}

// saysSomething is a rough version of the check in approval, written anew so that
// the fuzz test does not repeat a mistake from there.
func saysSomething(raw json.RawMessage) bool {
	var text string
	return json.Unmarshal(raw, &text) == nil && strings.ContainsFunc(text, func(r rune) bool {
		return unicode.IsLetter(r) || unicode.IsNumber(r)
	})
}

func FuzzElevateContent(f *testing.F) {
	for _, seed := range []string{
		validContent, withLifetime("900"), withLifetime("36028797018964028"), `{}`, `null`,
		strings.Replace(validContent, `"goal"`, `"Goal"`, 1), validContent + validContent,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, content []byte) {
		terminal := newFakeTerminal()
		terminal.react = func(string) string { return "no" }
		defer terminal.end()
		b := &broker{t: t, terminal: terminal, issuer: &fakeIssuer{}, audit: &fakeAudit{}}
		config := testConfig(terminal, b.audit)
		b.server = &Server{config: config, issuer: b.issuer}

		got := b.server.elevate(t.Context(), content, Event{})
		if got.status == 200 || b.issuer.callCount() != 0 {
			t.Fatal("issued without a yes")
		}
		if terminal.text() == "" {
			return
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(content, &fields); err != nil {
			t.Fatalf("shown, but not JSON: %v", err)
		}
		if _, err := policy.Validate(fields["policy"], testAccount); err != nil {
			t.Errorf("shown with a faulty policy: %v", err)
		}
		if !saysSomething(fields["goal"]) || !saysSomething(fields["reason"]) || !saysSomething(fields["command"]) {
			t.Error("shown without all statements")
		}
	})
}

var _ approval.Terminal = (*fakeTerminal)(nil)
