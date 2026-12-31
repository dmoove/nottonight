package approval

import (
	"context"
	"errors"
	"io"
	"time"
)

// outputGrace is how long a new request waits for earlier output to finish.
// Normally that takes no time at all.
const outputGrace = time.Second

// errNoAnswer is the reason why a question ends after answerTimeout.
var errNoAnswer = errors.New("no answer in time")

// endCause returns the cause of a denial for a question that has ended.
func endCause(question context.Context) Cause {
	if errors.Is(context.Cause(question), errNoAnswer) {
		return CauseTimeout
	}
	return CauseCancelled
}

// startWrite writes text in the background. A terminal can block a write for any
// time, for example after Ctrl+S, and the write cannot be cancelled. The timeout
// and the client must still be able to end the question.
//
// If an earlier write is still blocked, the text follows after it. The human
// then sees both in the right order, and never two texts mixed.
func (a *Approver) startWrite(text string) {
	earlier := a.writing
	done := make(chan error, 1) // The goroutine ends even if nobody waits.
	a.writing = done
	go func() {
		if earlier != nil {
			if err := <-earlier; err != nil {
				done <- err
				return
			}
		}
		written, err := io.WriteString(a.terminal, text)
		if err == nil && written != len(text) {
			err = io.ErrShortWrite
		}
		done <- err
	}()
}

// awaitWrite waits until everything is written. It denies if the question ends
// before that, and if the text did not reach the terminal completely.
func (a *Approver) awaitWrite(question context.Context) error {
	select {
	case <-question.Done():
		return &Denied{Cause: endCause(question)}
	case err := <-a.writing:
		a.writing = nil
		// select picks at random if both cases are ready.
		if question.Err() != nil {
			return &Denied{Cause: endCause(question)}
		}
		if err != nil {
			return &Denied{Cause: CauseTerminal}
		}
		return nil
	}
}

// settleEarlierOutput denies while output of an earlier question is blocked. The
// human would see the old question first and could answer that one.
func (a *Approver) settleEarlierOutput(question context.Context) error {
	if a.writing == nil {
		return nil
	}
	grace := time.NewTimer(outputGrace)
	defer grace.Stop()
	select {
	case <-question.Done():
		return &Denied{Cause: endCause(question)}
	case <-grace.C:
		return &Denied{Cause: CauseBlockedOutput}
	case <-a.writing:
		// An error does not matter here: a broken terminal also fails to show the
		// next request.
		a.writing = nil
		return nil
	}
}
