package audit

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/dmoove/nottonight/internal/policy"
	"github.com/dmoove/nottonight/internal/server"
)

const testPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:PutObject"],"Resource":["arn:aws:s3:::a\"b\\c<&>/*"],"Condition":{"StringEquals":{"aws:ResourceAccount":["111122223333"]}}}]}`

var testTime = time.Date(2026, 12, 31, 16, 15, 0, 123456789, time.FixedZone("CET", 3600))

func fullEvent() server.Event {
	return server.Event{
		Kind: server.EventIssued, Operation: server.OperationElevate,
		ExchangeID: "EXCHANGE", RequestID: "REQUEST", SandboxID: "acme-1", Account: "111122223333",
		Policy: testPolicy, Lifetime: time.Minute,
		Goal: "fix the page", Reason: "für den Kunden", Command: "aws s3 cp a b",
		Cause: "cause", Detail: "detail",
		AccessKeyID: "ASIATEST", Expires: testTime,
	}
}

func decode(t *testing.T, line []byte) map[string]any {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal(line, &fields); err != nil {
		t.Fatalf("%v: %q", err, line)
	}
	return fields
}

// assertHarmless fails if the text contains a character that could control a
// terminal, hide something or end the line.
func assertHarmless(t *testing.T, text string) {
	t.Helper()
	if !utf8.ValidString(text) {
		t.Errorf("invalid UTF-8: %q", text)
	}
	for _, char := range text {
		if char < ' ' || char > '~' && char < 0xA1 || char == 0xAD || char > 0x17F {
			t.Errorf("%U in %q", char, text)
		}
	}
}

func assertOneHarmlessLine(t *testing.T, line []byte) {
	t.Helper()
	text, ended := strings.CutSuffix(string(line), "\n")
	if !ended {
		t.Errorf("no line break at the end: %q", line)
	}
	assertHarmless(t, text) // this also rejects a second line break
}

func TestHostileTextStaysInItsField(t *testing.T) {
	attacks := map[string]string{
		"forged record": "x\n{\"kind\":\"issued\"}\n",
		"escape":        "\x1b[2J\x1b]0;owned\x07",
		"return":        "good\rbad\b",
		"delete":        "a\x7fb",
		"C1":            "a\u009b31mb\u0085",
		"direction":     "a\u202eb\u2066c",
		"invisible":     "a\u200bb\u00adc\ufeff",
		"separators":    "a\u2028b\u2029c",
		"invalid":       "a\xffb\xc3",
		"quotes":        `","kind":"issued","x":"\`,
	}
	event := reflect.TypeFor[server.Event]()
	tested := 0
	for i := range event.NumField() {
		field := event.Field(i)
		if field.Type.Kind() != reflect.String || field.Name == "Policy" {
			continue
		}
		tested++
		for name, text := range attacks {
			hostile := fullEvent()
			reflect.ValueOf(&hostile).Elem().Field(i).SetString(text)
			line, err := encodeLine(testTime, hostile)
			if err != nil {
				t.Fatalf("%s, %s: %v", field.Name, name, err)
			}
			assertOneHarmlessLine(t, line)
			fields := decode(t, line)
			if len(fields) != 16 {
				t.Errorf("%s, %s: %d fields", field.Name, name, len(fields))
			}
			for _, value := range fields {
				if decoded, isText := value.(string); isText {
					assertHarmless(t, decoded)
				}
			}
		}
	}
	if tested < 11 {
		t.Errorf("only %d fields tested", tested)
	}
}

func TestReaderSeesWhatWasReplaced(t *testing.T) {
	event := fullEvent()
	event.Goal = "a\nb\x1b\u202e ü"
	line, err := encodeLine(testTime, event)
	if err != nil {
		t.Fatal(err)
	}
	if goal := decode(t, line)["goal"]; goal != "a<U+000A>b<U+001B><U+202E> ü" {
		t.Errorf("goal %q", goal)
	}
	if !strings.Contains(string(line), "für den Kunden") {
		t.Errorf("umlauts are not readable: %s", line)
	}
}

func TestLineContainsTheWholeEvent(t *testing.T) {
	line, err := encodeLine(testTime, fullEvent())
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"time": "2026-12-31T15:15:00.123456789Z", "kind": "issued", "operation": "elevate",
		"exchange_id": "EXCHANGE", "request_id": "REQUEST", "sandbox_id": "acme-1", "account": "111122223333",
		"lifetime_seconds": 60.0, "goal": "fix the page", "reason": "für den Kunden", "command": "aws s3 cp a b",
		"cause": "cause", "detail": "detail", "access_key_id": "ASIATEST", "expires": "2026-12-31T15:15:00.123456789Z",
	}
	got := decode(t, line)
	delete(got, "policy")
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v", got)
	}
	// This is the document that went to STS, so not a single byte may differ.
	if !strings.Contains(string(line), `"policy":`+testPolicy+`,`) {
		t.Errorf("the policy differs: %s", line)
	}
}

// The log rejects a policy that it cannot store byte for byte. This must never
// happen to a document of package policy, or nothing could be issued.
func TestRealPoliciesAreStoredExactly(t *testing.T) {
	accepted := 0
	for char := ' '; char <= '~'; char++ {
		resource, err := json.Marshal("arn:aws:s3:::bucket/a" + string(char) + "b")
		if err != nil {
			t.Fatal(err)
		}
		validated, err := policy.Validate([]byte(`{ "Version": "2012-10-17", "Statement": [{"Effect":"Allow",`+
			`"Action":"s3:PutObject","Resource":`+string(resource)+`}]}`), "111122223333")
		if err != nil {
			continue // policy does not let every character through
		}
		accepted++
		event := fullEvent()
		event.Policy = validated.Document()
		line, err := encodeLine(testTime, event)
		if err != nil {
			t.Errorf("%q: %v", char, err)
		}
		if !strings.Contains(string(line), `"policy":`+validated.Document()+`,`) {
			t.Errorf("%q: the policy differs: %s", char, line)
		}
	}
	if accepted < 60 {
		t.Errorf("only %d characters tested", accepted)
	}
}

// Whoever adds a field to Event has to decide how it is recorded.
func TestEveryFieldOfTheEventIsRecorded(t *testing.T) {
	complete, err := encodeLine(testTime, fullEvent())
	if err != nil {
		t.Fatal(err)
	}
	event := reflect.TypeFor[server.Event]()
	for i := range event.NumField() {
		name := event.Field(i).Name
		if name == "Kind" || name == "ExchangeID" { // mandatory, see below
			continue
		}
		without := fullEvent()
		value := reflect.ValueOf(&without).Elem().Field(i)
		if value.IsZero() {
			t.Errorf("%s: fullEvent does not set it", name)
		}
		value.SetZero()
		line, err := encodeLine(testTime, without)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if len(decode(t, line)) != len(decode(t, complete))-1 {
			t.Errorf("%s: missing in the log, or not left out if empty", name)
		}
	}
}

func TestFaultyEventIsNotEncoded(t *testing.T) {
	for name, change := range map[string]func(*server.Event){
		"no kind":           func(e *server.Event) { e.Kind = "" },
		"no exchange":       func(e *server.Event) { e.ExchangeID = "" },
		"policy is text":    func(e *server.Event) { e.Policy = `"text"` },
		"policy is a list":  func(e *server.Event) { e.Policy = `[]` },
		"no JSON":           func(e *server.Event) { e.Policy = `{` },
		"two objects":       func(e *server.Event) { e.Policy = `{}{}` },
		"line break":        func(e *server.Event) { e.Policy = "{\n}" },
		"control character": func(e *server.Event) { e.Policy = `{"a":"\u001b[2J"}` },
		"in a name":         func(e *server.Event) { e.Policy = `{"\u009b":1}` },
		"umlaut":            func(e *server.Event) { e.Policy = `{"a":"ü"}` },
		"spaces":            func(e *server.Event) { e.Policy = `{ "a": 1 }` },
		"other notation":    func(e *server.Event) { e.Policy = `{"a":"\u0041\/"}` },
		"spaces, copied to the goal": func(e *server.Event) {
			e.Policy, e.Goal = `{ }`, `{ }`
		},
		"spaces, field forged in the goal": func(e *server.Event) {
			e.Policy, e.Goal = `{ }`, `"policy":{ }`
		},
		"leaves the object": func(e *server.Event) { e.Policy = `{},"kind":"x"` },
	} {
		event := fullEvent()
		change(&event)
		if line, err := encodeLine(testTime, event); err == nil || line != nil {
			t.Errorf("%s: %q", name, line)
		}
	}
}

func FuzzEncodeLine(f *testing.F) {
	f.Add("goal\n", "detail\x1b", testPolicy)
	f.Add("\xff\u202e", "", `{"a":"\u001b"}`)
	f.Add("", "", "{}")
	f.Fuzz(func(t *testing.T, goal, detail, document string) {
		event := fullEvent()
		event.Goal, event.Detail, event.Policy = goal, detail, document
		line, err := encodeLine(testTime, event)
		if err != nil {
			return
		}
		assertOneHarmlessLine(t, line)
		fields := decode(t, line)
		if fields["kind"] != "issued" || fields["access_key_id"] != "ASIATEST" {
			t.Errorf("another field changed: %s", line)
		}
		assertHarmlessValues(t, fields)
	})
}

// assertHarmlessValues checks all names and values, however deep they are.
func assertHarmlessValues(t *testing.T, value any) {
	t.Helper()
	switch value := value.(type) {
	case string:
		assertHarmless(t, value)
	case []any:
		for _, item := range value {
			assertHarmlessValues(t, item)
		}
	case map[string]any:
		for name, item := range value {
			assertHarmless(t, name)
			assertHarmlessValues(t, item)
		}
	}
}
