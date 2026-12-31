package approval

import (
	"strings"
	"testing"
	"time"

	"github.com/dmoove/nottonight/internal/policy"
)

const (
	account      = "111122223333"
	otherAccount = "444455556666"
	sandbox      = "example-test"
)

// validated returns a real validated policy with one statement.
func validated(t *testing.T, statement string) policy.Validated {
	t.Helper()
	raw := `{"Version":"2012-10-17","Statement":[` + statement + `]}`
	result, err := policy.Validate([]byte(raw), account)
	if err != nil {
		t.Fatalf("test policy rejected: %v", err)
	}
	return result
}

// validRequest is accepted as it is; every attack changes one thing.
func validRequest(t *testing.T) Request {
	t.Helper()
	return Request{
		SandboxID:   sandbox,
		Customer:    "Example GmbH",
		Environment: "test",
		Policy: validated(t, `{"Effect":"Allow","Action":["s3:PutObject","s3:GetObject"],`+
			`"Resource":"arn:aws:s3:::bucket/*"}`),
		Lifetime: DefaultLifetime,
		Goal:     "Upload the test fixture",
		Reason:   "The integration test needs it",
		Command:  "aws s3 cp fixture.json s3://bucket/",
	}
}

func TestAcceptsCompleteRequest(t *testing.T) {
	if err := validRequest(t).check(); err != nil {
		t.Fatal(err)
	}
}

func TestRejectsIncompleteRequest(t *testing.T) {
	attacks := map[string]struct {
		change func(*Request)
		names  string // the error must tell the agent what to correct
	}{
		"policy not validated": {func(r *Request) { r.Policy = policy.Validated{} }, "policy"},
		"no sandbox":           {func(r *Request) { r.SandboxID = "" }, "sandbox"},
		"no customer":          {func(r *Request) { r.Customer = "" }, "customer"},
		"no environment":       {func(r *Request) { r.Environment = "" }, "environment"},
		"no goal":              {func(r *Request) { r.Goal = "" }, "goal"},
		"no reason":            {func(r *Request) { r.Reason = "" }, "reason"},
		"no command":           {func(r *Request) { r.Command = "" }, "command"},
		"spaces only":          {func(r *Request) { r.Goal = " \t\n " }, "goal"},
		"punctuation only":     {func(r *Request) { r.Reason = "..." }, "reason"},
		"zero-width only":      {func(r *Request) { r.Goal = "\u200b\u200d\ufeff" }, "goal"},
		"invisible letters":    {func(r *Request) { r.Goal = "\u3164\u115f\uffa0" }, "goal"},
		"invalid UTF-8 only":   {func(r *Request) { r.Goal = "\xff\xfe" }, "goal"},
		"goal too long":        {func(r *Request) { r.Goal = strings.Repeat("a", 201) }, "goal"},
		"reason too long":      {func(r *Request) { r.Reason = strings.Repeat("a", 501) }, "reason"},
		"command too long":     {func(r *Request) { r.Command = strings.Repeat("a", 1001) }, "command"},
		// 30 characters become 8 each, so only the displayed form is too long.
		"too long when shown": {func(r *Request) { r.Goal = "a" + strings.Repeat("\u202e", 30) }, "goal"},
	}
	for name, attack := range attacks {
		t.Run(name, func(t *testing.T) {
			request := validRequest(t)
			attack.change(&request)
			err := request.check()
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), attack.names) {
				t.Errorf("error does not name %q: %v", attack.names, err)
			}
		})
	}
}

func TestAcceptsStatementsAtTheLimit(t *testing.T) {
	request := validRequest(t)
	request.Goal = strings.Repeat("ä", 200) // characters count, not bytes
	request.Reason = strings.Repeat("a", 500)
	request.Command = strings.Repeat("a", 1000)
	if err := request.check(); err != nil {
		t.Fatal(err)
	}
}

func TestLifetimeLimits(t *testing.T) {
	for _, lifetime := range []time.Duration{time.Second, DefaultLifetime, 15 * time.Minute} {
		request := validRequest(t)
		request.Lifetime = lifetime
		if err := request.check(); err != nil {
			t.Errorf("rejected %v: %v", lifetime, err)
		}
	}
	for _, lifetime := range []time.Duration{
		0, -time.Second, time.Millisecond, 1500 * time.Millisecond,
		15*time.Minute + time.Nanosecond, 15*time.Minute + time.Second, 36 * time.Hour,
	} {
		request := validRequest(t)
		request.Lifetime = lifetime
		if err := request.check(); err == nil {
			t.Errorf("accepted %v", lifetime)
		}
	}
}

func TestVisibleNotation(t *testing.T) {
	for text, want := range map[string]string{
		"Grüße, ça va? ~":      "Grüße, ça va? ~",
		"a\x1b[2Jb":            "a<U+001B>[2Jb",
		"a\rb\bc\nd\te":        "a<U+000D>b<U+0008>c<U+000A>d<U+0009>e",
		"a\u202eb\u200bc":      "a<U+202E>b<U+200B>c",
		"soft\u00adhyphen":     "soft<U+00AD>hyphen",
		"c1\u009b2J\u00a0x":    "c1<U+009B>2J<U+00A0>x",
		"bad\xffbyte":          "bad<0xFF>byte",
		"real\ufffdcharacter":  "real<U+FFFD>character",
		"dash\u2014\U0001f600": "dash<U+2014><U+1F600>",
	} {
		if got := visible(text); got != want {
			t.Errorf("visible(%q)\n got %s\nwant %s", text, got, want)
		}
	}
}
