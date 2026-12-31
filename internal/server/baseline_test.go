package server

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/issuer"
)

// assertCredentials checks the format that credential_process expects.
func assertCredentials(t *testing.T, got reply) {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(got.body), &fields); err != nil || got.status != 200 {
		t.Fatalf("got %d %q", got.status, got.body)
	}
	want := map[string]any{
		"Version": 1.0, "AccessKeyId": "ASIATEST", "SecretAccessKey": testSecret,
		"SessionToken": testSession, "Expiration": "2030-01-02T02:04:05Z",
	}
	if fmt.Sprint(fields) != fmt.Sprint(want) {
		t.Errorf("got %v", fields)
	}
	if got.header.Get("Cache-Control") != "no-store" || got.header.Get("Content-Type") != "application/json" {
		t.Errorf("header %v", got.header)
	}
}

func assertNoSecrets(t *testing.T, b *broker, events []Event) {
	t.Helper()
	text := fmt.Sprintf("%+v", events)
	for _, secret := range []string{testSecret, testSession, b.token} {
		if strings.Contains(text, secret) {
			t.Errorf("an event contains %q", secret)
		}
	}
}

func TestBaselineNeedsNoHuman(t *testing.T) {
	b := startBroker(t)
	assertCredentials(t, b.send("/v1/baseline", ""))
	b.assertNothingShown()
	events := b.assertKinds(EventIssuing, EventIssued)
	assertNoSecrets(t, b, events)
	for _, event := range events {
		if event.Operation != OperationBaseline || event.SandboxID != testSandbox || event.Account != testAccount ||
			event.ExchangeID == "" || event.ExchangeID != events[0].ExchangeID {
			t.Errorf("event %+v", event)
		}
	}
	if events[0].AccessKeyID != "" || events[1].AccessKeyID != "ASIATEST" || !events[1].Expires.Equal(fakeCredentials{}.Expires()) {
		t.Errorf("events %+v", events)
	}
}

func TestBaselineWithContentIsRejected(t *testing.T) {
	b := startBroker(t)
	for _, content := range []string{"{}", " ", validContent, `{"lifetime_seconds":900}`} {
		if got := b.send("/v1/baseline", content); got.status != 400 || strings.Contains(got.body, notTonight) {
			t.Errorf("%q: %d %q", content, got.status, got.body)
		}
	}
	b.assertKinds(EventRejected, EventRejected, EventRejected, EventRejected)
	b.assertNothingIssued()
}

func TestBaselineRefusedByIssuer(t *testing.T) {
	b := startBroker(t, func(b *broker) {
		b.issuer.during = func(context.Context) error {
			return &issuer.Refused{Cause: issuer.CauseAccount, Detail: "other account"}
		}
	})
	assertRefusal(t, b.send("/v1/baseline", ""), 403)
	events := b.assertKinds(EventIssuing, EventRefused)
	if events[1].Cause != "account" || events[1].Detail != "other account" {
		t.Errorf("event %+v", events[1])
	}
}

func TestNoRecordNoCredentials(t *testing.T) {
	for kind, calls := range map[EventKind]int{EventIssuing: 0, EventIssued: 1} {
		t.Run(string(kind), func(t *testing.T) {
			b := startBroker(t, func(b *broker) { b.audit.before = failOn(kind) })
			assertRefusal(t, b.send("/v1/baseline", ""), 403)
			if b.issuer.callCount() != calls {
				t.Errorf("the issuer was asked %d times", b.issuer.callCount())
			}
		})
	}
}

func TestBaselineClientGivesUp(t *testing.T) {
	b := startBroker(t, func(b *broker) { b.issuer.during = blockUntilCancelled })
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := b.sendAsync(ctx, "/v1/baseline", "")
	eventually(t, "issuance started", func() bool { return b.issuer.callCount() == 1 })
	cancel()
	<-result
	eventually(t, "refusal recorded", func() bool { return len(b.audit.recorded()) == 2 })
	b.assertKinds(EventIssuing, EventRefused)
}
