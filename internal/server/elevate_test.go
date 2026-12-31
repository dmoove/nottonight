package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/dmoove/nottonight/internal/issuer"
)

func approveAll(b *broker) { b.terminal.react = func(code string) string { return code } }
func denyAll(b *broker)    { b.terminal.react = func(string) string { return "no" } }

func TestApprovedRequestGetsCredentials(t *testing.T) {
	b := startBroker(t, approveAll)
	assertCredentials(t, b.send("/v1/elevate", validContent))

	events := b.assertKinds(EventIssuing, EventIssued)
	assertNoSecrets(t, b, events)
	grant := b.issuer.grant
	if grant.SandboxID() != testSandbox || grant.Lifetime() != time.Minute {
		t.Errorf("grant %+v", grant)
	}
	for _, event := range events {
		if event.Operation != OperationElevate || event.RequestID != grant.RequestID() || event.RequestID == "" ||
			event.Policy != grant.Policy().Document() || event.Lifetime != time.Minute ||
			event.Goal != "fix the page" || event.Reason != "wrong color" || event.Command == "" {
			t.Errorf("event %+v", event)
		}
	}
	if !strings.Contains(b.terminal.text(), "=== Request "+events[0].RequestID+" ===") {
		t.Error("the log names another request than the terminal")
	}
}

func TestDeniedRequestIsRecorded(t *testing.T) {
	b := startBroker(t, denyAll)
	assertRefusal(t, b.send("/v1/elevate", validContent), 403)
	b.assertNothingIssued()
	event := b.assertKinds(EventDenied)[0]
	if event.Cause != "answer" || event.Goal != "fix the page" || !strings.Contains(event.Policy, "s3:PutObject") ||
		event.RequestID == "" || !strings.Contains(b.terminal.text(), event.RequestID) {
		t.Errorf("event %+v", event)
	}
}

func TestAgentCannotApproveItself(t *testing.T) {
	b := startBroker(t, denyAll)
	got := b.send("/v1/elevate?approved=true&confirm=y", validContent, func(r *http.Request) {
		r.Header.Set("X-Approved", "true")
		r.Header.Set("X-Request-Id", "MINE")
		r.Header.Set("Cookie", "approved=true")
	})
	assertRefusal(t, got, 403)
	if text := b.terminal.text(); !strings.Contains(text, "to approve") || strings.Contains(text, "MINE") {
		t.Errorf("the terminal shows %q", text)
	}
	b.assertNothingIssued()
}

func TestSameRequestIsAskedAgain(t *testing.T) {
	b := startBroker(t)
	first := b.sendAsync(t.Context(), "/v1/elevate", validContent)
	b.terminal.enter(<-b.terminal.codes)
	if got := <-first; got.status != 200 {
		t.Fatalf("status %d", got.status)
	}
	second := b.sendAsync(t.Context(), "/v1/elevate", validContent)
	<-b.terminal.codes // asked again
	b.terminal.enter("no")
	assertRefusal(t, <-second, 403)
	if b.issuer.callCount() != 1 {
		t.Errorf("issued %d times", b.issuer.callCount())
	}
}

func TestParallelElevateIsDenied(t *testing.T) {
	b := startBroker(t)
	first := b.sendAsync(t.Context(), "/v1/elevate", validContent)
	code := <-b.terminal.codes
	before := b.terminal.text()
	assertRefusal(t, b.send("/v1/elevate", validContent), 403)
	if b.terminal.text() != before {
		t.Error("the second request reached the terminal")
	}
	if event := b.assertKinds(EventDenied)[0]; event.Cause != "busy" || event.RequestID != "" {
		t.Errorf("event %+v", event)
	}
	b.terminal.enter(code)
	if got := <-first; got.status != 200 {
		t.Errorf("status %d", got.status)
	}
}

func TestClientGivesUpWhileTheQuestionIsOpen(t *testing.T) {
	b := startBroker(t)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	result := b.sendAsync(ctx, "/v1/elevate", validContent)
	code := <-b.terminal.codes
	cancel()
	<-result
	eventually(t, "denial recorded", func() bool { return len(b.audit.recorded()) == 1 })
	if event := b.assertKinds(EventDenied)[0]; event.Cause != "cancelled" {
		t.Errorf("event %+v", event)
	}
	b.terminal.enter(code) // too late
	b.assertNothingIssued()
}

func TestNoRecordNoElevatedCredentials(t *testing.T) {
	for kind, calls := range map[EventKind]int{EventIssuing: 0, EventIssued: 1} {
		b := startBroker(t, approveAll, func(b *broker) { b.audit.before = failOn(kind) })
		assertRefusal(t, b.send("/v1/elevate", validContent), 403)
		if b.issuer.callCount() != calls {
			t.Errorf("%s: the issuer was asked %d times", kind, b.issuer.callCount())
		}
		// Once the log works again, the old yes must not help.
		b.audit.before = nil
		b.terminal.react = func(string) string { return "no" }
		assertRefusal(t, b.send("/v1/elevate", validContent), 403)
		if b.issuer.callCount() != calls {
			t.Errorf("%s: the approval was used later", kind)
		}
	}
}

func TestLogFailureNeverHelps(t *testing.T) {
	b := startBroker(t, denyAll, func(b *broker) {
		b.audit.before = func(Event) error { return errors.New("disk full") }
	})
	assertRefusal(t, b.send("/v1/elevate", validContent), 403)
	if got := b.send("/v1/elevate", "{}"); got.status != 400 {
		t.Errorf("status %d", got.status)
	}
	b.assertNothingIssued()
}

func TestEveryRefusalLooksTheSame(t *testing.T) {
	causes := map[string]func(*broker){
		"denied": denyAll,
		"refused": func(b *broker) {
			approveAll(b)
			b.issuer.during = func(context.Context) error { return &issuer.Refused{Cause: issuer.CauseSTS, Detail: "AccessDenied"} }
		},
		"not recorded": func(b *broker) { approveAll(b); b.audit.before = failOn(EventIssuing) },
		"crash": func(b *broker) {
			approveAll(b)
			b.issuer.during = func(context.Context) error { panic("secret detail") }
		},
	}
	seen := map[string]string{}
	for name, prepare := range causes {
		got := startBroker(t, prepare).send("/v1/elevate", validContent)
		assertRefusal(t, got, 403)
		got.header.Del("Date")
		if got.header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: may be cached", name)
		}
		seen[fmt.Sprint(got.header, got.body)] = name
	}
	if len(seen) != 1 {
		t.Errorf("the answers differ: %v", seen)
	}
}

// inSimulatedTime runs one elevate request without a network, because simulated
// time does not work with one.
func inSimulatedTime(t *testing.T, prepare func(*broker), check func(*broker, *httptest.ResponseRecorder)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		b := newBroker(t)
		prepare(b)
		request := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/v1/elevate", strings.NewReader(validContent))
		request.Host = b.address()
		request.Header.Set("Authorization", "Bearer "+b.token)
		answer := httptest.NewRecorder()
		b.server.handle(answer, request)
		check(b, answer)
		b.terminal.end()
	})
}

func TestNoAnswerInTime(t *testing.T) {
	inSimulatedTime(t, func(*broker) {}, func(b *broker, answer *httptest.ResponseRecorder) {
		if answer.Code != 403 || strings.TrimSpace(answer.Body.String()) != notTonight {
			b.t.Errorf("got %d %q", answer.Code, answer.Body)
		}
		if event := b.assertKinds(EventDenied)[0]; event.Cause != "timeout" {
			b.t.Errorf("event %+v", event)
		}
		b.assertNothingIssued()
	})
}

func TestLateYesStillWorks(t *testing.T) {
	inSimulatedTime(t, func(b *broker) {
		b.terminal.react = func(code string) string { time.Sleep(2*time.Minute - time.Second); return code }
	}, func(b *broker, answer *httptest.ResponseRecorder) {
		if answer.Code != 200 {
			b.t.Errorf("got %d %q", answer.Code, answer.Body)
		}
	})
}

// A log that hangs must not turn an old yes into credentials.
func TestSlowLogLetsTheApprovalExpire(t *testing.T) {
	inSimulatedTime(t, func(b *broker) {
		approveAll(b)
		b.audit.before = func(Event) error { time.Sleep(31 * time.Second); return nil }
	}, func(b *broker, answer *httptest.ResponseRecorder) {
		if answer.Code != 403 {
			b.t.Errorf("got %d", answer.Code)
		}
		b.assertNothingIssued()
	})
}
