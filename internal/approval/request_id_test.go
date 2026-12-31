package approval

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

// deniedRequestID returns the request ID of a denial. It fails if the denial
// tells the agent the ID.
func deniedRequestID(t *testing.T, result outcome) string {
	t.Helper()
	var denied *Denied
	if !errors.As(result.err, &denied) {
		t.Fatalf("not denied: %v", result.err)
	}
	if denied.Error() != "Not tonight." {
		t.Errorf("the denial says more than it may: %q", denied.Error())
	}
	return denied.RequestID
}

func assertShownID(t *testing.T, s *scene, requestID string) {
	t.Helper()
	if requestID == "" || !strings.Contains(s.terminal.text(), "=== Request "+requestID+" ===") {
		t.Errorf("request ID %q is not the one that was shown", requestID)
	}
}

func TestApprovalNamesTheShownRequestID(t *testing.T) {
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		result := s.ask(t.Context(), validRequest(t))
		s.terminal.enter(s.expected() + "\n")
		approval := (<-result).approval
		assertShownID(t, s, approval.RequestID())

		// Reading the ID, also twice, neither consumes nor revives the approval.
		grant, err := approval.Redeem(sandbox, account)
		if err != nil {
			t.Fatalf("reading the ID consumed the approval: %v", err)
		}
		if grant.RequestID() != approval.RequestID() {
			t.Error("approval and grant name different requests")
		}
		assertNothingReleased(t, approval, sandbox, account)
	})
}

func TestDenialNamesTheShownRequestID(t *testing.T) {
	for name, end := range map[string]func(s *scene, cancel context.CancelFunc){
		"no":        func(s *scene, _ context.CancelFunc) { s.terminal.enter("n\n") },
		"timeout":   func(_ *scene, _ context.CancelFunc) { time.Sleep(answerTimeout) },
		"cancelled": func(_ *scene, cancel context.CancelFunc) { cancel() },
	} {
		t.Run(name, func(t *testing.T) {
			play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				result := s.ask(ctx, validRequest(t))
				end(s, cancel)
				assertShownID(t, s, deniedRequestID(t, <-result))
			})
		})
	}
}

// An ID that nobody saw would suggest in the audit log that a human had decided.
func TestRequestThatWasNotShownHasNoID(t *testing.T) {
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		first := s.ask(t.Context(), validRequest(t))
		if id := deniedRequestID(t, <-s.ask(t.Context(), validRequest(t))); id != "" {
			t.Errorf("busy: request ID %q", id)
		}
		s.terminal.enter("n\n")
		<-first

		s.approver.codes = codeSupply{}
		if id := deniedRequestID(t, <-s.ask(t.Context(), validRequest(t))); id != "" {
			t.Errorf("codes exhausted: request ID %q", id)
		}
	})
	if id := (Approval{}).RequestID(); id != "" {
		t.Errorf("zero approval: request ID %q", id)
	}
}
