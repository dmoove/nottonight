package approval

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"time"
)

// answerTimeout is how long a question stays open. No answer means no (FR-07).
const answerTimeout = 2 * time.Minute

// answer is the result of reading one line.
type answer struct {
	text string
	err  error
}

// Approver asks a human about requests, one at a time. A broker creates exactly
// one per run, because the approver remembers which codes were used.
type Approver struct {
	terminal     Terminal
	confirmation Confirmation

	// codes are the codes that were not used yet.
	codes codeSupply

	// open is held while a question is open. It protects codes and all fields
	// below.
	open sync.Mutex
	// pending delivers the line of a read that has not returned yet. A blocked
	// read cannot be cancelled portably, so it may outlive its question.
	pending chan answer
	// writing delivers the result of the last write that nobody has waited for.
	writing chan error
	// inputEnded is set once the terminal cannot be read any more.
	inputEnded bool
}

// NewApprover returns an approver for the terminal. The confirmation cannot be
// changed afterwards.
func NewApprover(terminal Terminal, confirmation Confirmation) *Approver {
	return &Approver{terminal: terminal, confirmation: confirmation, codes: newCodeSupply()}
}

// Ask shows the request and waits for the answer. Only the expected answer
// leads to an approval.
//
// A faulty request returns an ordinary error that says what to correct. All
// other failures return *Denied. A second request while a question is open is
// denied at once: in a queue, an agent could pile up questions until somebody
// answers them without reading.
//
// The timeout covers the whole question, including the output. Ask therefore
// returns in time even if the terminal is blocked.
func (a *Approver) Ask(ctx context.Context, request Request) (Approval, error) {
	if err := request.check(); err != nil {
		return Approval{}, fmt.Errorf("invalid request: %w", err)
	}
	if !a.open.TryLock() {
		return Approval{}, &Denied{Cause: CauseBusy}
	}
	defer a.open.Unlock()

	question, end := context.WithTimeoutCause(ctx, answerTimeout, errNoAnswer)
	defer end()
	if question.Err() != nil {
		return Approval{}, &Denied{Cause: endCause(question)}
	}
	if err := a.settleEarlierOutput(question); err != nil {
		return Approval{}, err
	}
	if err := a.settleEarlierInput(); err != nil {
		return Approval{}, err
	}
	approval, err := a.askHuman(question, request)
	if err != nil {
		a.reportDenial(err)
		return Approval{}, err
	}
	return approval, nil
}

// askHuman gives the request its ID, prepares the question and asks it. It denies
// if either step fails. Only a denial after the output has started names the ID.
func (a *Approver) askHuman(question context.Context, request Request) (Approval, error) {
	requestID := rand.Text()
	text, expected, err := a.prepare(requestID, request)
	if err != nil {
		return Approval{}, err
	}
	approvedAt, err := a.askPrepared(question, text, expected)
	if err != nil {
		var denied *Denied
		if errors.As(err, &denied) {
			denied.RequestID = requestID
		}
		return Approval{}, err
	}
	return newApproval(requestID, request, approvedAt), nil
}

// askPrepared shows the question, waits for the yes and confirms it. It returns
// the time of the yes. It denies if any of these steps fails or takes too long.
// The confirmation counts too: while output is blocked nothing is approved,
// because the human does not see what happens.
func (a *Approver) askPrepared(question context.Context, text, expected string) (time.Time, error) {
	askedAt := time.Now()
	if err := a.show(question, text); err != nil {
		return time.Time{}, err
	}
	approvedAt, err := a.awaitAnswer(question, expected, askedAt)
	if err != nil {
		return time.Time{}, err
	}
	a.startWrite("Approved.\n")
	if err := a.awaitWrite(question); err != nil {
		return time.Time{}, err
	}
	return approvedAt, nil
}

// settleEarlierInput throws away a line that belongs to an earlier question. It
// denies if the input has ended. It also denies if a read is still waiting and
// "y" is enough to approve: the terminal may already hold the "y" for the
// earlier question. No code is used twice, so with a code the waiting read
// simply serves the next question.
func (a *Approver) settleEarlierInput() error {
	if a.pending != nil {
		select {
		case earlier := <-a.pending:
			a.finishRead(earlier)
		default:
			if a.confirmation != ConfirmWithCode {
				return &Denied{Cause: CauseUnfinishedInput}
			}
		}
	}
	if a.inputEnded {
		return &Denied{Cause: CauseTerminal}
	}
	return nil
}

// prepare returns the text to show and the answer that approves it. It denies if
// no code is left or the text cannot be generated. It writes nothing.
func (a *Approver) prepare(requestID string, request Request) (text, expected string, err error) {
	expected, err = a.expectedAnswer()
	if errors.Is(err, errCodesExhausted) {
		return "", "", &Denied{Cause: CauseCodesExhausted}
	}
	if err != nil {
		return "", "", &Denied{Cause: CauseInternal}
	}
	lastLine := fmt.Sprintf("Type %s to approve. Anything else denies: ", expected)
	text, err = render(requestID, request, lastLine)
	if err != nil {
		return "", "", &Denied{Cause: CauseInternal}
	}
	return text, expected, nil
}

// show writes the question. It denies if the text did not reach the terminal
// completely, because then the human did not see everything.
//
// Input is discarded after the request is written: whatever was typed before
// cannot be an answer to it. With "y" an error there denies. With a code it does
// not matter, because nobody can type a code before it is shown.
func (a *Approver) show(question context.Context, text string) error {
	a.startWrite(text)
	if err := a.awaitWrite(question); err != nil {
		return err
	}
	if err := a.terminal.DiscardInput(); err != nil && a.confirmation != ConfirmWithCode {
		return &Denied{Cause: CauseTerminal}
	}
	return nil
}

// awaitAnswer returns the time of the yes. It denies on any other answer, on a
// timeout, if the client gives up and if the terminal fails.
//
// Reading starts here and not earlier. A read that was already running could
// have taken a "y" just before the input was discarded.
func (a *Approver) awaitAnswer(question context.Context, expected string, askedAt time.Time) (time.Time, error) {
	if a.pending == nil {
		a.startRead()
	}
	select {
	case <-question.Done():
		return time.Time{}, &Denied{Cause: endCause(question)}
	case given := <-a.pending:
		a.finishRead(given)
		answeredAt := time.Now()
		if cause := judge(question, given, expected, askedAt, answeredAt); cause != "" {
			return time.Time{}, &Denied{Cause: cause}
		}
		return answeredAt, nil
	}
}

// judge returns why an answer does not approve, or "" if it does. The end of
// the question and the time are checked again: select picks at random if several
// cases are ready, and the timer stands still while the computer sleeps.
func judge(question context.Context, given answer, expected string, askedAt, answeredAt time.Time) Cause {
	switch {
	case question.Err() != nil:
		return endCause(question)
	case !within(askedAt, answeredAt, answerTimeout):
		return CauseTimeout
	case errors.Is(given.err, errAnswerTooLong):
		return CauseAnswer
	case given.err != nil:
		return CauseTerminal
	case given.text != expected:
		return CauseAnswer
	default:
		return ""
	}
}

// startRead reads one line in the background. The channel has room for it, so
// the goroutine ends even if nobody waits any more.
func (a *Approver) startRead() {
	lines := make(chan answer, 1)
	a.pending = lines
	go func() {
		text, err := readLine(a.terminal)
		lines <- answer{text: text, err: err}
	}()
}

// finishRead notes that no read is waiting any more, and whether the terminal
// can still be read. After an error it cannot, and every later question is
// denied.
func (a *Approver) finishRead(finished answer) {
	a.pending = nil
	if finished.err != nil && !errors.Is(finished.err, errAnswerTooLong) {
		a.inputEnded = true
	}
}

// reportDenial tells the human how the question ended, so that nobody answers
// a question that is no longer open. It does not wait for the terminal. If the
// question itself is still blocked, the message follows right after it.
func (a *Approver) reportDenial(err error) {
	message := err.Error()
	var denied *Denied
	if errors.As(err, &denied) {
		switch denied.Cause {
		case CauseTimeout:
			message = "\n" + message + " Time is up."
		case CauseCancelled:
			message = "\n" + message + " The request was cancelled."
		case CauseTerminal:
			message = "\n" + message + " The terminal failed."
		case CauseCodesExhausted:
			message += " All codes are used. Restart the broker."
		}
	}
	if a.inputEnded {
		message += " Restart the broker."
	}
	if a.pending != nil && a.confirmation != ConfirmWithCode {
		message += "\nPress Enter to accept new requests."
	}
	a.startWrite(message + "\n")
}
