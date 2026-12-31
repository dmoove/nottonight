package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
)

const (
	testAccount = "111122223333"
	testSandbox = "acme-1"
	notTonight  = "Not tonight."
)

// broker is a running server with a real approver on a fake terminal.
type broker struct {
	t        *testing.T
	terminal *fakeTerminal
	issuer   *fakeIssuer
	audit    *fakeAudit
	server   *Server
	token    string
	// stop ends Serve and waits for it. It can be called more than once.
	stop func()
}

func testConfig(terminal *fakeTerminal, audit AuditLog) Config {
	return Config{
		SandboxID: testSandbox, Customer: "Acme", Environment: "test", Account: testAccount,
		Approver: approval.NewApprover(terminal, approval.ConfirmWithCode),
		Audit:    audit,
	}
}

// newBroker takes a port, but does not serve yet.
func newBroker(t *testing.T) *broker {
	t.Helper()
	b := &broker{t: t, terminal: newFakeTerminal(), issuer: &fakeIssuer{}, audit: &fakeAudit{}}
	var err error
	b.server, b.token, err = listen(testConfig(b.terminal, b.audit), b.issuer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = b.server.listener.Close() })
	return b
}

// startBroker serves until the test ends.
func startBroker(t *testing.T, change ...func(*broker)) *broker {
	t.Helper()
	b := newBroker(t)
	for _, apply := range change {
		apply(b)
	}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		if err := b.server.Serve(ctx); err != nil {
			t.Errorf("serve: %v", err)
		}
	}()
	b.stop = func() { cancel(); <-ended }
	t.Cleanup(func() { b.stop(); b.terminal.end() })
	return b
}

func (b *broker) address() string { return b.server.listener.Addr().String() }

// reply is an answer as the sandbox sees it.
type reply struct {
	status int
	body   string
	header http.Header
}

// newRequest returns a request with a valid token.
func (b *broker) newRequest(ctx context.Context, method, path, body string) *http.Request {
	b.t.Helper()
	request, err := http.NewRequestWithContext(ctx, method, "http://"+b.address()+path, strings.NewReader(body))
	if err != nil {
		b.t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+b.token)
	return request
}

func (b *broker) do(request *http.Request) (reply, error) {
	response, err := http.DefaultClient.Do(request)
	if err != nil {
		return reply{}, err
	}
	defer func() { _ = response.Body.Close() }()
	body, err := io.ReadAll(response.Body)
	return reply{response.StatusCode, string(body), response.Header}, err
}

// send sends a request with a valid token, after change was applied to it.
func (b *broker) send(path, body string, change ...func(*http.Request)) reply {
	b.t.Helper()
	request := b.newRequest(b.t.Context(), http.MethodPost, path, body)
	for _, apply := range change {
		apply(request)
	}
	got, err := b.do(request)
	if err != nil {
		b.t.Fatal(err)
	}
	return got
}

// sendAsync sends a request that has to wait. The channel is closed without a
// reply if the client gets none.
func (b *broker) sendAsync(ctx context.Context, path, body string) <-chan reply {
	b.t.Helper()
	request := b.newRequest(ctx, http.MethodPost, path, body)
	result := make(chan reply, 1)
	go func() {
		defer close(result)
		if got, err := b.do(request); err == nil {
			result <- got
		}
	}()
	return result
}

// sendRaw sends bytes that no HTTP client would send and returns everything that
// comes back until the server closes the connection.
func (b *broker) sendRaw(text string) string {
	b.t.Helper()
	connection, err := net.Dial("tcp4", b.address())
	if err != nil {
		b.t.Fatal(err)
	}
	defer func() { _ = connection.Close() }()
	_ = connection.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.WriteString(connection, text); err != nil {
		b.t.Fatal(err)
	}
	answer, _ := io.ReadAll(connection)
	return string(answer)
}

// assertNoEffect fails if anything reached the terminal, the issuer or the log.
func (b *broker) assertNoEffect() {
	b.t.Helper()
	b.assertNothingShown()
	b.assertNothingIssued()
	if events := b.audit.recorded(); len(events) != 0 {
		b.t.Errorf("recorded: %+v", events)
	}
}

func (b *broker) assertNothingShown() {
	b.t.Helper()
	if text := b.terminal.text(); text != "" {
		b.t.Errorf("the terminal shows %q", text)
	}
}

func (b *broker) assertNothingIssued() {
	b.t.Helper()
	if calls := b.issuer.callCount(); calls != 0 {
		b.t.Errorf("the issuer was asked %d times", calls)
	}
}

// assertKinds compares the kinds of all events, in order.
func (b *broker) assertKinds(want ...EventKind) []Event {
	b.t.Helper()
	events := b.audit.recorded()
	var got []EventKind
	for _, event := range events {
		got = append(got, event.Kind)
	}
	if len(got) != len(want) {
		b.t.Fatalf("events %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			b.t.Fatalf("events %v, want %v", got, want)
		}
	}
	return events
}

// assertRefusal checks that an answer names no cause (FR-07).
func assertRefusal(t *testing.T, got reply, status int) {
	t.Helper()
	if got.status != status || strings.TrimSpace(got.body) != notTonight {
		t.Errorf("got %d %q, want %d %q", got.status, got.body, status, notTonight)
	}
}

// eventually waits until the condition is met. It is only for work that another
// goroutine finishes at once.
func eventually(t *testing.T, what string, condition func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(time.Millisecond) {
		if condition() {
			return
		}
	}
	t.Fatalf("timeout: %s", what)
}
