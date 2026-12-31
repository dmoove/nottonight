package approval

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The rest of an overlong line must not answer the next question.
func TestRestOfOverlongLineIsNoAnswer(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				result := s.ask(t.Context(), validRequest(t))
				s.terminal.enter(strings.Repeat("x", maxAnswerLength) + "y\n")
				s.assertDenied(result, CauseAnswer)
				if s.terminal.typed != "" {
					t.Errorf("left in the terminal: %q", s.terminal.typed)
				}
			})
		})
	}
}

func TestTypedAheadInputDoesNotApprove(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		for _, typedAhead := range []string{"y", "y\n", "y\ny\ny"} {
			t.Run(name, func(t *testing.T) {
				play(t, confirmation, func(t *testing.T, s *scene) {
					s.terminal.enter(typedAhead)
					result := s.ask(t.Context(), validRequest(t))
					s.terminal.enter("\n")
					s.assertDenied(result, CauseAnswer)
				})
			})
		}
	}
}

// Input that arrives while the request is being written comes before the
// human can have read it.
func TestInputDuringDisplayDoesNotApprove(t *testing.T) {
	play(t, ConfirmWithY, func(t *testing.T, s *scene) {
		typed := false
		s.terminal.onWrite = func(string) {
			if !typed {
				typed = true
				s.terminal.enter("y\n")
			}
		}
		result := s.ask(t.Context(), validRequest(t))
		s.terminal.enter("\n")
		s.assertDenied(result, CauseAnswer)
	})
}

func TestReadsOnlyAfterDiscarding(t *testing.T) {
	play(t, ConfirmWithY, func(t *testing.T, s *scene) {
		synctest.Wait()
		if events := s.terminal.recordedEvents(); len(events) != 0 {
			t.Errorf("the terminal is used before the first question: %v", events)
		}
		// A slow terminal gives a read that starts too early the time to show up.
		s.terminal.onWrite = func(string) { time.Sleep(time.Second) }
		result := s.ask(t.Context(), validRequest(t))
		time.Sleep(2 * time.Second)
		synctest.Wait()
		if events := s.terminal.recordedEvents(); !slices.Equal(events, []string{"write", "discard", "read"}) {
			t.Errorf("wrong order: %v", events)
		}
		s.terminal.enter("\n")
		s.assertDenied(result, CauseAnswer)
	})
}

func TestFailedDiscarding(t *testing.T) {
	play(t, ConfirmWithY, func(t *testing.T, s *scene) {
		s.terminal.discardError = errors.New("not a terminal")
		s.terminal.enter("y\n")
		s.assertDenied(s.ask(t.Context(), validRequest(t)), CauseTerminal)
	})
	// The code does not depend on it.
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		s.terminal.discardError = errors.New("not a terminal")
		result := s.ask(t.Context(), validRequest(t))
		s.terminal.enter(s.expected() + "\n")
		s.assertApproved(result)
	})
}

func TestCodeOfEarlierRequestDoesNotApprove(t *testing.T) {
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		first := s.ask(t.Context(), validRequest(t))
		oldCode := s.expected()
		time.Sleep(answerTimeout)
		s.assertDenied(first, CauseTimeout)

		second := s.ask(t.Context(), validRequest(t))
		s.terminal.enter(oldCode + "\n")
		s.assertDenied(second, CauseAnswer)

		third := s.ask(t.Context(), validRequest(t))
		s.terminal.enter(s.expected() + "\n")
		s.assertApproved(third)
	})
}

func TestLateYDoesNotApproveTheNextRequest(t *testing.T) {
	play(t, ConfirmWithY, func(t *testing.T, s *scene) {
		first := s.ask(t.Context(), validRequest(t))
		s.terminal.enter("y") // without Enter
		time.Sleep(answerTimeout)
		s.assertDenied(first, CauseTimeout)
		if !strings.HasSuffix(s.terminal.text(), "Press Enter to accept new requests.\n") {
			t.Error("the terminal does not say what to do")
		}

		// The read is still waiting, so further requests are not even shown.
		before := s.terminal.text()
		s.assertDenied(s.ask(t.Context(), validRequest(t)), CauseUnfinishedInput)
		if s.terminal.text() != before {
			t.Error("a request was shown while input is unfinished")
		}

		// Enter completes the old line. It counts for nothing.
		s.terminal.enter("\n")
		synctest.Wait()
		third := s.ask(t.Context(), validRequest(t))
		if len(third) != 0 {
			t.Fatal("decided without an answer")
		}
		s.terminal.enter("y\n")
		s.assertApproved(third)
	})
}
