package server

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/issuer"
)

const (
	testSecret  = "SECRET-KEY-MARKER"
	testSession = "SESSION-TOKEN-MARKER"
)

var shownCode = regexp.MustCompile(`Type ([0-9]{4}) to approve`)

// fakeTerminal passes the code of every shown question to the test.
type fakeTerminal struct {
	mutex sync.Mutex
	shown strings.Builder
	codes chan string
	// react answers a question at once, if set.
	react func(code string) string

	// keys are typed characters. Typing never blocks, also if nobody reads.
	keys  chan byte
	ended chan struct{}
}

func newFakeTerminal() *fakeTerminal {
	return &fakeTerminal{codes: make(chan string, 100), keys: make(chan byte, 1000), ended: make(chan struct{})}
}

func (f *fakeTerminal) Read(buffer []byte) (int, error) {
	select {
	case buffer[0] = <-f.keys:
		return 1, nil
	case <-f.ended:
		return 0, io.EOF
	}
}

func (f *fakeTerminal) DiscardInput() error { return nil }

func (f *fakeTerminal) Write(text []byte) (int, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if code := shownCode.FindSubmatch(text); code != nil {
		if f.react != nil {
			go f.enter(f.react(string(code[1])))
		} else {
			f.codes <- string(code[1])
		}
	}
	return f.shown.Write(text)
}

func (f *fakeTerminal) enter(line string) {
	for _, key := range []byte(line + "\n") {
		f.keys <- key
	}
}

// end releases a read that is still waiting.
func (f *fakeTerminal) end() { close(f.ended) }

func (f *fakeTerminal) text() string {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return f.shown.String()
}

// fakeAudit keeps events in memory.
type fakeAudit struct {
	mutex  sync.Mutex
	events []Event
	// before runs before each event is stored; an error prevents that.
	before func(Event) error
}

func (f *fakeAudit) Record(event Event) error {
	if f.before != nil {
		if err := f.before(event); err != nil {
			return err
		}
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.events = append(f.events, event)
	return nil
}

func (f *fakeAudit) recorded() []Event {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return append([]Event{}, f.events...)
}

// failOn lets the log fail for one kind of event.
func failOn(kind EventKind) func(Event) error {
	return func(event Event) error {
		if event.Kind == kind {
			return errors.New("disk full")
		}
		return nil
	}
}

type fakeCredentials struct{}

func (fakeCredentials) AccessKeyID() string     { return "ASIATEST" }
func (fakeCredentials) SecretAccessKey() string { return testSecret }
func (fakeCredentials) SessionToken() string    { return testSession }
func (fakeCredentials) Expires() time.Time {
	return time.Date(2030, 1, 2, 3, 4, 5, 6, time.FixedZone("CET", 3600))
}

// fakeIssuer redeems approvals like the real one, so a used or expired approval
// fails here too.
type fakeIssuer struct {
	mutex    sync.Mutex
	calls    int
	approved approval.Approval
	grant    approval.Grant
	// during runs in every call before the answer; an error is a refusal.
	during func(ctx context.Context) error
}

func (f *fakeIssuer) callCount() int {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return f.calls
}

func (f *fakeIssuer) call(ctx context.Context) (credentials, error) {
	f.mutex.Lock()
	f.calls++
	f.mutex.Unlock()
	if f.during != nil {
		if err := f.during(ctx); err != nil {
			return nil, err
		}
	}
	return fakeCredentials{}, nil
}

func (f *fakeIssuer) Baseline(ctx context.Context) (credentials, error) { return f.call(ctx) }

func (f *fakeIssuer) Elevate(ctx context.Context, approved approval.Approval, sandboxID string) (credentials, error) {
	grant, err := approved.Redeem(sandboxID, testAccount)
	if err != nil {
		return nil, &issuer.Refused{Cause: issuer.CauseApproval, Detail: err.Error()}
	}
	f.mutex.Lock()
	f.approved, f.grant = approved, grant
	f.mutex.Unlock()
	return f.call(ctx)
}

// blockUntilCancelled behaves like an AWS call that never answers.
func blockUntilCancelled(ctx context.Context) error {
	<-ctx.Done()
	return &issuer.Refused{Cause: issuer.CauseCancelled, Detail: "the client gave up"}
}
