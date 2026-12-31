package approval

import (
	"context"
	"errors"
	"regexp"
	"testing"
	"testing/synctest"
	"time"
)

var shownCode = regexp.MustCompile(`Type ([0-9]{4}) to approve`)

var bothConfirmations = map[string]Confirmation{"code": ConfirmWithCode, "y": ConfirmWithY}

// outcome is the result of one call of Ask.
type outcome struct {
	approval Approval
	err      error
}

// scene is one approver with a fake terminal.
type scene struct {
	t        *testing.T
	terminal *fakeTerminal
	approver *Approver
}

// play runs a test with simulated time. Nothing in it waits for real.
func play(t *testing.T, confirmation Confirmation, test func(t *testing.T, s *scene)) {
	t.Helper()
	synctest.Test(t, func(t *testing.T) {
		terminal := newFakeTerminal()
		test(t, &scene{t: t, terminal: terminal, approver: NewApprover(terminal, confirmation)})
		terminal.end()        // releases a read that is still waiting
		time.Sleep(time.Hour) // lets slow output in the background finish
	})
}

// ask starts a question and returns once it is shown or decided.
func (s *scene) ask(ctx context.Context, request Request) <-chan outcome {
	result := make(chan outcome, 1)
	go func() {
		approval, err := s.approver.Ask(ctx, request)
		result <- outcome{approval, err}
	}()
	synctest.Wait()
	return result
}

// expected returns the answer that approves the latest question.
func (s *scene) expected() string {
	s.t.Helper()
	if s.approver.confirmation == ConfirmWithY {
		return "y"
	}
	codes := shownCode.FindAllStringSubmatch(s.terminal.text(), -1)
	if len(codes) == 0 {
		s.t.Fatal("no code is shown")
	}
	return codes[len(codes)-1][1]
}

func (s *scene) assertDenied(result <-chan outcome, cause Cause) {
	s.t.Helper()
	got := <-result
	synctest.Wait() // The message for the human is written in the background.
	var denied *Denied
	if !errors.As(got.err, &denied) {
		s.t.Fatalf("not denied: %v", got.err)
	}
	if denied.Cause != cause {
		s.t.Errorf("cause is %q, want %q", denied.Cause, cause)
	}
	if denied.Error() != "Not tonight." {
		s.t.Errorf("the agent learns more than it should: %q", denied.Error())
	}
	if _, err := got.approval.Redeem(sandbox, account); err == nil {
		s.t.Error("a denial can be redeemed")
	}
}

func (s *scene) assertApproved(result <-chan outcome) {
	s.t.Helper()
	got := <-result
	if got.err != nil {
		s.t.Fatalf("denied: %v", got.err)
	}
	if _, err := got.approval.Redeem(sandbox, account); err != nil {
		s.t.Errorf("approval does not work: %v", err)
	}
}
