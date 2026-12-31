package main

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/client"
)

// TestTokenIsOnlyOnTheTerminal uses the real server and the real audit log.
func TestTokenIsOnlyOnTheTerminal(t *testing.T) {
	s := newSandbox(t, "echo", mustNotBeAsked(t))
	fake := newScene()
	fake.host.openAudit, fake.host.listen = realHost().openAudit, realHost().listen
	wanted := testSettings()
	wanted.port = freePort(t)
	wanted.mounted, wanted.auditDirectory = []string{t.TempDir()}, filepath.Join(t.TempDir(), "logs")
	ctx, stop := context.WithCancel(t.Context())
	fake.host.silence = func() (func(), error) { return func() {}, nil }
	shown := make(chan struct{})
	fake.terminal.onWrite = func(text string) {
		if strings.Contains(text, client.TokenVariable) {
			close(shown)
		}
	}
	ended := make(chan error, 1)
	go func() { ended <- fake.host.serve(ctx, wanted) }()
	<-shown
	// Exactly these lines are for the shell in the sandbox.
	for line := range strings.SplitSeq(fake.terminal.text(), "\n") {
		if setting, found := strings.CutPrefix(line, "  export "); found {
			name, value, _ := strings.Cut(setting, "=")
			t.Setenv(name, strings.Replace(value, "host.docker.internal", "localhost", 1))
		}
	}
	token := os.Getenv(client.TokenVariable)
	if token == brokerToken || len(token) < 26 {
		t.Fatalf("unexpected token %q", token)
	}
	// The empty issuer crashes, so the request is refused, but it was recognized.
	if code := s.run("creds"); code == 0 || !strings.Contains(s.stderr.String(), "Not tonight. (status 403)") {
		t.Errorf("exit code %d, errors %q", code, s.stderr.String())
	}
	stop()
	if err := <-ended; err != nil {
		t.Error(err)
	}
	files, err := filepath.Glob(filepath.Join(wanted.auditDirectory, "*.jsonl"))
	if err != nil || len(files) != 1 {
		t.Fatalf("files %v, %v", files, err)
	}
	content, err := os.ReadFile(files[0])
	if err != nil || !strings.Contains(string(content), `"kind":"failed"`) {
		t.Errorf("unexpected log %s, %v", content, err)
	}
	if strings.Contains(string(content)+s.stdout.String()+s.stderr.String(), token) {
		t.Error("the token is in the log or in an output")
	}
}

func TestAuditLogInTheLastMountedDirectory(t *testing.T) {
	fake := newScene()
	fake.host.openAudit = realHost().openAudit
	wanted := testSettings()
	wanted.mounted = []string{t.TempDir(), t.TempDir(), t.TempDir()}
	wanted.auditDirectory = filepath.Join(wanted.mounted[2], "logs")
	if err := fake.host.serve(t.Context(), wanted); err == nil || slices.Contains(fake.steps, "listen") {
		t.Errorf("started: %v, %q", err, fake.steps)
	}
}

func TestPortIsTaken(t *testing.T) {
	fake := newScene()
	fake.host.listen = realHost().listen
	other := newScene()
	other.host.listen = realHost().listen
	wanted := testSettings()
	wanted.port = freePort(t)
	ctx, stop := context.WithCancel(t.Context())
	listening := make(chan struct{})
	other.terminal.onWrite = func(string) { close(listening) }
	ended := make(chan error, 1)
	go func() { ended <- other.host.serve(ctx, wanted) }()
	<-listening
	if err := fake.host.serve(t.Context(), wanted); err == nil || strings.Contains(fake.terminal.text(), "TOKEN") {
		t.Errorf("started: %v", err)
	}
	stop()
	if err := <-ended; err != nil {
		t.Error(err)
	}
}
