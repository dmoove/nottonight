package main

import (
	"context"
	"net"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/client"
	"github.com/dmoove/nottonight/internal/issuer"
	"github.com/dmoove/nottonight/internal/server"
)

// humanTerminal is a terminal with a human who answers each question.
type humanTerminal struct {
	mutex   sync.Mutex
	shown   strings.Builder
	answers chan byte
	// reply returns the answer to a question.
	reply func(question string) string
	// onWrite runs after each text that is shown.
	onWrite func(text string)
}

func newHumanTerminal(reply func(string) string) *humanTerminal {
	return &humanTerminal{answers: make(chan byte, 100), reply: reply}
}

func (h *humanTerminal) Read(buffer []byte) (int, error) {
	buffer[0] = <-h.answers
	return 1, nil
}

func (h *humanTerminal) Write(text []byte) (int, error) {
	h.mutex.Lock()
	h.shown.Write(text)
	h.mutex.Unlock()
	if h.onWrite != nil {
		h.onWrite(string(text))
	}
	if strings.Contains(string(text), " to approve.") {
		for _, char := range []byte(h.reply(string(text)) + "\n") {
			h.answers <- char
		}
	}
	return len(text), nil
}

func (h *humanTerminal) DiscardInput() error { return nil }

func (h *humanTerminal) text() string {
	h.mutex.Lock()
	defer h.mutex.Unlock()
	return h.shown.String()
}

// memoryLog keeps the events of a test.
type memoryLog struct {
	mutex  sync.Mutex
	events []server.Event
}

func (m *memoryLog) Record(event server.Event) error {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.events = append(m.events, event)
	return nil
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestElevateWithTheRealBroker(t *testing.T) {
	for name, test := range map[string]struct {
		reply func(string) string
		kind  server.EventKind
	}{
		"no": {func(string) string { return "no" }, server.EventDenied},
		// The issuer is empty and crashes, so nothing is issued after the yes either.
		"yes": {func(question string) string {
			_, rest, _ := strings.Cut(question, "Type ")
			return rest[:4]
		}, server.EventFailed},
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t, "echo", mustNotBeAsked(t))
			policy := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::example/key"}]}`
			writeFile(t, s.policy, policy)
			terminal, log, port := newHumanTerminal(test.reply), &memoryLog{}, freePort(t)
			broker, token, err := server.Listen(server.Config{
				Port: port, SandboxID: "acme-1", Customer: "Acme", Environment: "test", Account: "111122223333",
				Approver: approval.NewApprover(terminal, approval.ConfirmWithCode),
				Issuer:   &issuer.Issuer{},
				Audit:    log,
			})
			if err != nil {
				t.Fatal(err)
			}
			ctx, stop := context.WithCancel(t.Context())
			ended := make(chan error, 1)
			go func() { ended <- broker.Serve(ctx) }()
			t.Setenv(client.URLVariable, "http://localhost:"+strconv.Itoa(port))
			t.Setenv(client.TokenVariable, token)

			code := s.run("elevate", "--policy", s.policy, "--goal", "goal", "--reason", "reason", "--lifetime", "2m",
				"--", "go", "a b", "$(id)", "it's")
			stop()
			if err := <-ended; err != nil {
				t.Error(err)
			}
			if code != 125 || !strings.Contains(s.stderr.String(), "Not tonight.") {
				t.Errorf("exit code %d, errors %q", code, s.stderr.String())
			}
			command := `go 'a b' '$(id)' 'it'\''s'`
			if !strings.Contains(terminal.text(), command) {
				t.Errorf("the human saw %s", terminal.text())
			}
			last := log.events[len(log.events)-1]
			if last.Kind != test.kind {
				t.Errorf("last event %q %q", last.Kind, last.Detail)
			}
		})
	}
}

func TestPolicyPathIsRelativeToTheDirectory(t *testing.T) {
	s := newSandbox(t, "echo", approve())
	t.Chdir(filepath.Dir(s.policy))
	if code := s.run("elevate", "--policy", "req.json", "--goal", "g", "--reason", "r", "--", "go", "version"); code == 125 {
		t.Errorf("errors %q", s.stderr.String())
	}
}
