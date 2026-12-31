package approval

import (
	"context"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// blockWrite makes the terminal stop at the given write, like Ctrl+S does. The
// returned function lets it continue. The first write is the request.
func blockWrite(terminal *fakeTerminal, number int) (release func()) {
	blocked := make(chan struct{})
	count := 0
	terminal.onWrite = func(string) {
		count++
		if count == number {
			<-blocked
		}
	}
	return func() { close(blocked) }
}

// assertReturned fails if Ask still waits. Reading from the channel instead
// would hang the test.
func assertReturned(t *testing.T, result <-chan outcome) {
	t.Helper()
	synctest.Wait()
	if len(result) == 0 {
		t.Error("Ask does not return while the output is blocked")
	}
}

// The first write is the request, the second one the message after the answer.
func TestBlockedOutputDoesNotDefeatTheTimeout(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				release := blockWrite(s.terminal, 1)
				result := s.ask(t.Context(), validRequest(t))
				time.Sleep(2 * time.Minute)
				assertReturned(t, result)
				release()
				s.assertDenied(result, CauseTimeout)
			})
		})
	}
}

func TestBlockedOutputDoesNotDefeatCancellation(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				release := blockWrite(s.terminal, 1)
				ctx, cancel := context.WithCancel(t.Context())
				result := s.ask(ctx, validRequest(t))
				cancel()
				assertReturned(t, result)
				release()
				s.assertDenied(result, CauseCancelled)
			})
		})
	}
}

// A yes counts for nothing while the terminal cannot even confirm it.
func TestBlockedConfirmationReleasesNothing(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				release := blockWrite(s.terminal, 2)
				result := s.ask(t.Context(), validRequest(t))
				s.terminal.enter(s.expected() + "\n")
				synctest.Wait()
				if len(result) != 0 {
					t.Error("decided while the output is blocked")
				}
				time.Sleep(2 * time.Minute)
				assertReturned(t, result)
				release()
				s.assertDenied(result, CauseTimeout)
				synctest.Wait()
				if !strings.HasSuffix(s.terminal.text(), "Not tonight. Time is up.\n") {
					t.Errorf("the terminal does not take the approval back:\n%s", s.terminal.text())
				}
			})
		})
	}
}

// While the old output hangs, and with input from that time, nothing is
// approved. Afterwards the approver works again.
func TestNothingIsApprovedWhileOldOutputHangs(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				release := blockWrite(s.terminal, 1)
				first := s.ask(t.Context(), validRequest(t))
				time.Sleep(2 * time.Minute)
				assertReturned(t, first)

				s.terminal.enter("y\n")
				second := s.ask(t.Context(), validRequest(t))
				time.Sleep(time.Minute)
				assertReturned(t, second)
				if text := s.terminal.text(); text != "" {
					t.Errorf("shown although the output is blocked: %q", text)
				}

				release()
				s.assertDenied(first, CauseTimeout)
				s.assertDenied(second, CauseBlockedOutput)
				synctest.Wait()
				// The old question appears now. The human must see that it is over.
				if !strings.HasSuffix(s.terminal.text(), "Not tonight. Time is up.\n") {
					t.Errorf("the late question looks open:\n%s", s.terminal.text())
				}

				// An answer to the late question must not reach the next one.
				s.terminal.enter(s.expected() + "\n")
				third := s.ask(t.Context(), validRequest(t))
				if len(third) != 0 {
					t.Fatal("the answer to the late question decided the next one")
				}
				s.terminal.enter(s.expected() + "\n")
				s.assertApproved(third)
			})
		})
	}
}

// Output that gets through at the last moment does not save an ended question.
func TestWriteAfterTheEndCountsForNothing(t *testing.T) {
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	for range 50 { // select picks at random if both are ready
		approver := NewApprover(newFakeTerminal(), ConfirmWithY)
		approver.writing = make(chan error, 1)
		approver.writing <- nil
		if err := approver.awaitWrite(ended); err == nil {
			t.Fatal("the question goes on after its end")
		}
	}
}
