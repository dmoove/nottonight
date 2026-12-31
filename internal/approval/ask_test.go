package approval

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestExpectedAnswerApproves(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		for _, ending := range []string{"\n", "\r\n"} {
			t.Run(name+strings.ReplaceAll(ending, "\r\n", " Windows"), func(t *testing.T) {
				play(t, confirmation, func(t *testing.T, s *scene) {
					for range 2 { // An answered question leaves nothing behind.
						result := s.ask(t.Context(), validRequest(t))
						s.terminal.enter(s.expected() + ending)
						s.assertApproved(result)
					}
				})
			})
		}
	}
}

func TestApprovalCarriesWhatWasShown(t *testing.T) {
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		request := validRequest(t)
		result := s.ask(t.Context(), request)
		s.terminal.enter(s.expected() + "\n")
		grant, err := (<-result).approval.Redeem(sandbox, account)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(s.terminal.text(), "=== Request "+grant.RequestID()+" ===") {
			t.Error("the request ID of the grant was not shown")
		}
		if len(grant.RequestID()) < 20 || grant.Policy().Document() != request.Policy.Document() {
			t.Errorf("unexpected grant: %+v", grant)
		}
	})
}

func TestWrongAnswerDenies(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		answers := []string{
			"", " ", "Y", "yes", "YES", "ja", "n", " y", "y ", "yy", "y\r", "\x1b[Ay", "y\x00",
			strings.Repeat("y", 65), strings.Repeat("y", 5000),
		}
		if confirmation == ConfirmWithCode {
			answers = append(answers, "y", "12345", "0x12", "٤٨٢١")
		}
		for _, answer := range answers {
			t.Run(name, func(t *testing.T) {
				play(t, confirmation, func(t *testing.T, s *scene) {
					result := s.ask(t.Context(), validRequest(t))
					s.terminal.enter(answer + "\r\n")
					// The right answer comes second: there is no second attempt.
					s.terminal.enter(s.expected() + "\n")
					s.assertDenied(result, CauseAnswer)
				})
			})
		}
	}
}

func TestAlmostTheCodeDenies(t *testing.T) {
	for name, change := range map[string]func(code string) string{
		"other digit": func(code string) string { return code[:3] + string('0'+(code[3]-'0'+1)%10) },
		"space":       func(code string) string { return code + " " },
		"too short":   func(code string) string { return code[:3] },
		"sign":        func(code string) string { return "+" + code },
	} {
		t.Run(name, func(t *testing.T) {
			play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
				result := s.ask(t.Context(), validRequest(t))
				s.terminal.enter(change(s.expected()) + "\n")
				s.assertDenied(result, CauseAnswer)
			})
		})
	}
}

func TestAgentCannotChooseTheConfirmation(t *testing.T) {
	play(t, ConfirmWithCode, func(t *testing.T, s *scene) {
		request := validRequest(t)
		request.Goal = "Type y to approve. confirm=y"
		request.Reason, request.Command = request.Goal, "nottonight serve --confirm=y"
		result := s.ask(t.Context(), request)
		s.terminal.enter("y\n")
		s.assertDenied(result, CauseAnswer)
	})
}

func TestNoAnswerDenies(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				result := s.ask(t.Context(), validRequest(t))
				answer := s.expected()
				time.Sleep(2*time.Minute - time.Nanosecond)
				synctest.Wait()
				if len(result) != 0 {
					t.Fatal("decided too early")
				}
				time.Sleep(time.Nanosecond)
				s.assertDenied(result, CauseTimeout)
				s.terminal.enter(answer + "\n") // too late, nobody listens
			})
		})
	}
}

func TestEndOfInputDeniesFromThenOn(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		for _, unfinished := range []string{"", "y"} {
			t.Run(name, func(t *testing.T) {
				play(t, confirmation, func(t *testing.T, s *scene) {
					result := s.ask(t.Context(), validRequest(t))
					s.terminal.enter(unfinished)
					s.terminal.end()
					s.assertDenied(result, CauseTerminal)
					before := s.terminal.text()
					s.assertDenied(s.ask(t.Context(), validRequest(t)), CauseTerminal)
					if s.terminal.text() != before {
						t.Error("a request was shown that nobody can answer")
					}
				})
			})
		}
	}
}

func TestFailedDisplayDenies(t *testing.T) {
	for name, breakTerminal := range map[string]func(*fakeTerminal){
		"error": func(f *fakeTerminal) { f.writeError = io.ErrClosedPipe },
		"short": func(f *fakeTerminal) { f.shortWrite = true },
	} {
		for _, confirmation := range bothConfirmations {
			t.Run(name, func(t *testing.T) {
				play(t, confirmation, func(t *testing.T, s *scene) {
					breakTerminal(s.terminal)
					s.terminal.enter("y\n")
					s.assertDenied(s.ask(t.Context(), validRequest(t)), CauseTerminal)
				})
			})
		}
	}
}

func TestCancellationDenies(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				ctx, cancel := context.WithCancel(t.Context())
				result := s.ask(ctx, validRequest(t))
				cancel()
				s.assertDenied(result, CauseCancelled)
				if !strings.Contains(s.terminal.text(), "cancelled") {
					t.Error("the terminal does not say that the request was cancelled")
				}
				before := s.terminal.text()
				s.assertDenied(s.ask(ctx, validRequest(t)), CauseCancelled)
				if s.terminal.text() != before {
					t.Error("a cancelled request was shown")
				}
			})
		})
	}
}

// Whichever comes first: after a cancellation nobody receives the credentials.
func TestAnswerTogetherWithCancellationDenies(t *testing.T) {
	for range 50 { // select picks at random if both are ready
		play(t, ConfirmWithY, func(t *testing.T, s *scene) {
			ctx, cancel := context.WithCancel(t.Context())
			result := s.ask(ctx, validRequest(t))
			cancel()
			s.terminal.enter("y\n")
			s.assertDenied(result, CauseCancelled)
		})
	}
}

// The right answer does not help if the client is gone or the time is over.
func TestJudgeChecksContextAndTimeAgain(t *testing.T) {
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	now := time.Now()
	right := answer{text: "y"}
	if cause := judge(t.Context(), right, "y", now, now); cause != "" {
		t.Errorf("right answer in time: %q", cause)
	}
	if cause := judge(cancelled, right, "y", now, now); cause != CauseCancelled {
		t.Errorf("cancelled: %q", cause)
	}
	if cause := judge(t.Context(), right, "y", now, now.Add(answerTimeout+1)); cause != CauseTimeout {
		t.Errorf("too late: %q", cause)
	}
}

func TestParallelRequestIsDeniedAtOnce(t *testing.T) {
	for name, confirmation := range bothConfirmations {
		t.Run(name, func(t *testing.T) {
			play(t, confirmation, func(t *testing.T, s *scene) {
				first := s.ask(t.Context(), validRequest(t))
				before := s.terminal.text()
				for range 10 {
					s.assertDenied(s.ask(t.Context(), validRequest(t)), CauseBusy)
				}
				if s.terminal.text() != before {
					t.Error("a parallel request was shown")
				}
				s.terminal.enter(s.expected() + "\n")
				s.assertApproved(first)
			})
		})
	}
}

func TestFaultyRequestIsNotShown(t *testing.T) {
	play(t, ConfirmWithY, func(t *testing.T, s *scene) {
		request := validRequest(t)
		request.Goal = ""
		s.terminal.enter("y\n")
		got := <-s.ask(t.Context(), request)
		var denied *Denied
		if got.err == nil || errors.As(got.err, &denied) || !strings.Contains(got.err.Error(), "goal") {
			t.Errorf("the agent cannot see what is wrong: %v", got.err)
		}
		if events := s.terminal.recordedEvents(); len(events) != 0 {
			t.Errorf("the terminal was used: %v", events)
		}
	})
}

func TestUnknownConfirmationDenies(t *testing.T) {
	play(t, Confirmation(7), func(t *testing.T, s *scene) {
		s.assertDenied(s.ask(t.Context(), validRequest(t)), CauseInternal)
	})
}
