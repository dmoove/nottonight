package main

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/audit"
	"github.com/dmoove/nottonight/internal/issuer"
	"github.com/dmoove/nottonight/internal/server"
)

// fakeAudit is an audit log that a test can break.
type fakeAudit struct {
	memoryLog
	scene  *scene
	broken chan struct{}
	err    error
}

func (f *fakeAudit) Broken() <-chan struct{} { return f.broken }
func (f *fakeAudit) Err() error              { return f.err }
func (f *fakeAudit) Path() string            { return "/logs/run.jsonl" }

// Close sets an error, as the real log does.
func (f *fakeAudit) Close() error {
	f.scene.did("close audit")
	if f.err == nil {
		f.err = errors.New("the audit log is closed")
	}
	return nil
}

func (f *fakeAudit) breakWith(reason string) {
	f.err = errors.New(reason)
	close(f.broken)
}

// scene is a host whose parts are all replaced. It records the order of the steps.
type scene struct {
	host     host
	steps    []string
	terminal *humanTerminal
	audit    *fakeAudit
	config   server.Config
	account  string
	mounted  []string
	// fail is the step that fails.
	fail string
	// serve is what the broker does.
	serve func(ctx context.Context) error
}

func (s *scene) did(step string) { s.steps = append(s.steps, step) }

// step records a step and returns the error if it is the one that fails.
func (s *scene) step(name string) error {
	s.did(name)
	if s.fail == name {
		return errors.New(name + " failed")
	}
	return nil
}

type fakeBroker func(ctx context.Context) error

func (f fakeBroker) Serve(ctx context.Context) error { return f(ctx) }

func newScene() *scene {
	s := &scene{terminal: newHumanTerminal(func(string) string { return "no" })}
	s.audit = &fakeAudit{scene: s, broken: make(chan struct{})}
	s.serve = func(ctx context.Context) error { <-ctx.Done(); return nil }
	s.host = host{
		openTerminal: func() (approval.Terminal, error) { return s.terminal, s.step("terminal") },
		openIssuer: func(_ context.Context, _, account string) (*issuer.Issuer, error) {
			s.account = account
			return &issuer.Issuer{}, s.step("issuer")
		},
		openAudit: func(config audit.Config) (auditLog, error) {
			s.mounted = config.Mounted
			return s.audit, s.step("audit")
		},
		listen: func(config server.Config) (broker, string, error) {
			s.config = config
			return fakeBroker(func(ctx context.Context) error {
				s.did("serve")
				return s.serve(ctx)
			}), brokerToken, s.step("listen")
		},
		silence: func() (func(), error) { return func() { s.did("release") }, s.step("silence") },
	}
	return s
}

func testSettings() settings {
	return settings{
		profile: "acme", account: "111122223333", sandbox: "acme-1", customer: "Acme",
		environment: "test", port: 8765, mounted: []string{"/work", "/data"},
	}
}

func endedContext() context.Context {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	return ctx
}

func TestStartInOrder(t *testing.T) {
	s := newScene()
	s.serve = func(context.Context) error {
		if !strings.Contains(s.terminal.text(), brokerToken) {
			t.Error("the setup lines come after the first request")
		}
		return nil
	}
	if err := s.host.serve(endedContext(), testSettings()); err != nil {
		t.Fatal(err)
	}
	expected := []string{"terminal", "issuer", "audit", "listen", "silence", "serve", "release", "close audit"}
	if !slices.Equal(s.steps, expected) {
		t.Errorf("steps %q", s.steps)
	}
	if s.account != "111122223333" || s.config.Account != s.account {
		t.Errorf("issuer checks %q, server uses %q", s.account, s.config.Account)
	}
	if !slices.Equal(s.mounted, []string{"/work", "/data"}) {
		t.Errorf("mounted directories %q", s.mounted)
	}
	if s.config.SandboxID != "acme-1" || s.config.Customer != "Acme" || s.config.Environment != "test" ||
		s.config.Port != 8765 || s.config.Audit != s.audit || s.config.Approver == nil || s.config.Issuer == nil {
		t.Errorf("unexpected configuration %+v", s.config)
	}
}

func TestNoStartWithAFailedPart(t *testing.T) {
	order := []string{"terminal", "issuer", "audit", "listen", "silence"}
	for index, name := range order {
		s := newScene()
		s.fail = name
		err := s.host.serve(t.Context(), testSettings())
		if err == nil || !strings.Contains(err.Error(), name+" failed") {
			t.Errorf("%s: %v", name, err)
			continue
		}
		expected := slices.Clone(order[:index+1])
		if index > slices.Index(order, "audit") {
			expected = append(expected, "close audit")
		}
		if !slices.Equal(s.steps, expected) {
			t.Errorf("%s: steps %q", name, s.steps)
		}
		if strings.Contains(s.terminal.text()+err.Error(), brokerToken) {
			t.Errorf("%s: the token is shown", name)
		}
	}
}

// brokenTerminal takes only a part of the text.
type brokenTerminal struct {
	*humanTerminal
	err error
}

func (b brokenTerminal) Write(text []byte) (int, error) { return len(text) / 2, b.err }

func TestNoStartWithoutTheSetupLines(t *testing.T) {
	for _, failure := range []error{errors.New("terminal is gone"), nil} {
		s := newScene()
		s.host.openTerminal = func() (approval.Terminal, error) { return brokenTerminal{s.terminal, failure}, nil }
		if err := s.host.serve(t.Context(), testSettings()); err == nil {
			t.Error("no error")
		}
		if slices.Contains(s.steps, "serve") || !slices.Contains(s.steps, "close audit") {
			t.Errorf("steps %q", s.steps)
		}
	}
}

func TestSetupLinesAreShownOnce(t *testing.T) {
	s := newScene()
	if err := s.host.serve(endedContext(), testSettings()); err != nil {
		t.Fatal(err)
	}
	text := s.terminal.text()
	for _, expected := range []string{
		"acme-1", "Acme", "test", "111122223333", "/logs/run.jsonl",
		"\n  export NOTTONIGHT_URL=http://host.docker.internal:8765\n",
		"\n  export NOTTONIGHT_TOKEN=" + brokerToken + "\n",
	} {
		if !strings.Contains(text, expected) {
			t.Errorf("%q is missing in %s", expected, text)
		}
	}
	if strings.Count(text, brokerToken) != 1 {
		t.Error("the token is not shown exactly once")
	}
}

func TestBrokenAuditLogStopsTheBroker(t *testing.T) {
	for _, alsoStopped := range []bool{false, true} {
		s := newScene()
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s.serve = func(ctx context.Context) error {
			s.audit.breakWith("the disk is full")
			if alsoStopped {
				cancel()
			}
			<-ctx.Done()
			return nil
		}
		err := s.host.serve(ctx, testSettings())
		if err == nil || err.Error() != "the disk is full" {
			t.Errorf("unexpected reason: %v", err)
		}
		if s.steps[len(s.steps)-1] != "close audit" {
			t.Errorf("steps %q", s.steps)
		}
	}
}

func TestExitCodeOfServe(t *testing.T) {
	for reason, expected := range map[string]int{"": 0, "accept failed": 1} {
		s := newScene()
		s.serve = func(context.Context) error {
			if reason == "" {
				return nil
			}
			return errors.New(reason)
		}
		var stdout, stderr strings.Builder
		code := s.host.run(slices.Concat(mandatoryFlags()...), streams{nil, &stdout, &stderr})
		if code != expected || !strings.Contains(stderr.String(), reason) || stdout.Len() != 0 {
			t.Errorf("%q: exit code %d, output %q, errors %q", reason, code, stdout.String(), stderr.String())
		}
	}
}

func TestFailedServeIsReported(t *testing.T) {
	s := newScene()
	s.serve = func(context.Context) error { return errors.New("accept failed") }
	if err := s.host.serve(t.Context(), testSettings()); err == nil || !strings.Contains(err.Error(), "accept failed") {
		t.Errorf("unexpected error: %v", err)
	}
}

func TestStopIsNoFailure(t *testing.T) {
	s := newScene()
	// Closing the log sets an error, which must not be taken for a broken log.
	if err := s.host.serve(endedContext(), testSettings()); err != nil {
		t.Errorf("unexpected error: %v", err)
	}
}
