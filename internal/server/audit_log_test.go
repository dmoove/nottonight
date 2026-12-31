package server_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/audit"
	"github.com/dmoove/nottonight/internal/server"
)

// The secrets are handed out for real here, so the test fails if any of them
// finds a way into the file.
func TestCompleteRunLeavesNoSecretInTheLog(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	log, err := audit.Open(audit.Config{Directory: directory, Mounted: []string{t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	run := server.StartWithLog(t, log)
	for name, request := range map[string]func() (int, string){"baseline": run.Baseline, "elevate": run.Elevate} {
		status, body := request()
		if status != 200 || !strings.Contains(body, server.SecretForTest) || !strings.Contains(body, server.SessionForTest) {
			t.Fatalf("%s: no credentials: %d", name, status)
		}
	}

	content, err := fs.ReadFile(os.DirFS(directory), filepath.Base(log.Path()))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{server.SecretForTest, server.SessionForTest, run.Token()} {
		if secret == "" || strings.Contains(string(content), secret) {
			t.Errorf("the log contains %q", secret)
		}
	}
	lines := strings.Split(strings.TrimSpace(string(content)), "\n")
	if len(lines) != 4 { // issuing and issued, twice
		t.Fatalf("%d lines", len(lines))
	}
	for _, line := range lines {
		assertNoCode(t, line, run.Code())
	}
}

// assertNoCode fails if a field contains the approval code. Four digits can also
// occur by chance, so times and random or fixed identifiers are left out.
func assertNoCode(t *testing.T, line, code string) {
	t.Helper()
	var fields map[string]any
	if err := json.Unmarshal([]byte(line), &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"time", "expires", "exchange_id", "request_id", "account", "policy"} {
		delete(fields, name)
	}
	for name, value := range fields {
		text, isText := value.(string)
		if code == "" || isText && strings.Contains(text, code) {
			t.Errorf("%s contains the code %q", name, code)
		}
	}
}
