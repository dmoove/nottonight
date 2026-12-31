package audit

import (
	"context"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/issuer"
	"github.com/dmoove/nottonight/internal/server"
)

// unusedTerminal fails, because no test here may ask the human.
type unusedTerminal struct{ t *testing.T }

func (u unusedTerminal) Read([]byte) (int, error) { u.t.Error("read"); return 0, io.EOF }
func (u unusedTerminal) Write(text []byte) (int, error) {
	u.t.Errorf("shown: %q", text)
	return len(text), nil
}
func (u unusedTerminal) DiscardInput() error { return nil }

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = listener.Close() }()
	return listener.Addr().(*net.TCPAddr).Port
}

func TestServerRecordsIntoTheLog(t *testing.T) {
	log := openTestLog(t, filepath.Join(t.TempDir(), "logs"))
	port := freePort(t)
	broker, token, err := server.Listen(server.Config{
		Port: port, SandboxID: "acme-1", Customer: "Acme", Environment: "test", Account: "111122223333",
		Approver: approval.NewApprover(unusedTerminal{t}, approval.ConfirmWithCode),
		// It is empty and crashes if it is asked. The server would record that.
		Issuer: &issuer.Issuer{},
		Audit:  log,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, stop := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { ended <- broker.Serve(ctx) }()
	defer func() {
		stop()
		if err := <-ended; err != nil {
			t.Error(err)
		}
	}()
	send := func(path, content string) int {
		t.Helper()
		request, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
			"http://127.0.0.1:"+strconv.Itoa(port)+path, strings.NewReader(content))
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := http.DefaultClient.Do(request)
		if err != nil {
			t.Fatal(err)
		}
		_ = response.Body.Close()
		return response.StatusCode
	}

	if status := send("/v1/elevate", `{"\u001b[2J":1}`); status != 400 {
		t.Errorf("status %d", status)
	}
	lines := readLines(t, log.Path())
	if len(lines) != 1 {
		t.Fatalf("lines %q", lines)
	}
	assertOneHarmlessLine(t, []byte(lines[0]+"\n"))
	if fields := decode(t, []byte(lines[0])); fields["kind"] != "rejected" || fields["sandbox_id"] != "acme-1" {
		t.Errorf("fields %v", fields)
	}

	// Without a log the issuer must not even be asked.
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}
	if status := send("/v1/baseline", ""); status != 403 {
		t.Errorf("status %d without a log", status)
	}
	content := readFile(t, log.Path())
	if strings.Contains(string(content), token) || len(readLines(t, log.Path())) != 1 {
		t.Errorf("file %q", content)
	}
}
