package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/dmoove/nottonight/internal/client"
)

// Variables that turn the test binary into the approved command. It is the only
// program that exists on every system and does what a test needs.
const (
	childMode   = "NOTTONIGHT_TEST_CHILD"
	childReport = "NOTTONIGHT_TEST_REPORT"
	reportFile  = "report"
)

const (
	secretKey    = "SECRET-KEY-VALUE"
	sessionToken = "SESSION-TOKEN-VALUE"
	brokerToken  = "BROKERTOKENVALUE"
	goodAnswer   = `{"Version":1,"AccessKeyId":"KEYID","SecretAccessKey":"` + secretKey +
		`","SessionToken":"` + sessionToken + `","Expiration":"2030-01-02T03:04:05Z"}`
)

func TestMain(m *testing.M) {
	switch mode := os.Getenv(childMode); mode {
	case "":
		os.Exit(m.Run())
	case "silence":
		os.Exit(silencedProcess())
	case "hang":
		os.Exit(hangingProcess())
	case "helper":
		os.Exit(helperProgram())
	default:
		os.Exit(approvedCommand(mode))
	}
}

// childView is what the approved command saw.
type childView struct{ Arguments, Environment []string }

// approvedCommand stores its report, so that a test can tell whether it ran.
func approvedCommand(mode string) int {
	terminated := make(chan os.Signal, 1)
	signal.Notify(terminated, syscall.SIGTERM)
	content, err := json.Marshal(childView{os.Args[1:], os.Environ()})
	if err != nil {
		return 90
	}
	directory, err := os.OpenRoot(os.Getenv(childReport))
	if err != nil {
		return 91
	}
	// The final name appears only with the whole content.
	if directory.WriteFile("part", content, 0o600) != nil || directory.Rename("part", reportFile) != nil {
		return 91
	}
	switch mode {
	case "echo":
		input, _ := io.ReadAll(os.Stdin)
		_, _ = os.Stdout.Write(append([]byte("out:"), input...))
		_, _ = os.Stderr.WriteString("err")
	case "exit3":
		return 3
	case "kill":
		self, _ := os.FindProcess(os.Getpid())
		_ = self.Kill()
		time.Sleep(time.Minute)
	case "wait":
		select {
		case <-terminated:
			return 7
		case <-time.After(20 * time.Second):
			return 92
		}
	}
	return 0
}

// sandbox is the environment of a test for creds and elevate.
type sandbox struct {
	t      *testing.T
	report string
	policy string
	stdout bytes.Buffer
	stderr bytes.Buffer
}

// newSandbox sets the variables so that the handler is the broker.
func newSandbox(t *testing.T, mode string, handler http.HandlerFunc) *sandbox {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	directory := t.TempDir()
	s := &sandbox{t: t, report: filepath.Join(directory, reportFile), policy: filepath.Join(directory, "req.json")}
	if err := os.WriteFile(s.policy, []byte(`{"Version":"2012-10-17"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(client.URLVariable, server.URL)
	t.Setenv(client.TokenVariable, brokerToken)
	t.Setenv(childMode, mode)
	t.Setenv(childReport, directory)
	return s
}

// run starts the program with the arguments and returns the exit code.
func (s *sandbox) run(arguments ...string) int {
	return run(arguments, streams{strings.NewReader("in"), &s.stdout, &s.stderr})
}

// elevate runs the test binary as the approved command.
func (s *sandbox) elevate(arguments ...string) int {
	return s.run(append([]string{"elevate", "--policy", s.policy, "--goal", "goal", "--reason", "reason", "--", os.Args[0]}, arguments...)...)
}

// childRan returns the report of the command, or nil if it did not run.
func (s *sandbox) childRan() *childView {
	s.t.Helper()
	content, err := os.ReadFile(s.report)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		s.t.Fatal(err)
	}
	result := &childView{}
	if err := json.Unmarshal(content, result); err != nil {
		s.t.Fatal(err)
	}
	return result
}

// expectNoSecret looks for secrets in everything that was printed.
func (s *sandbox) expectNoSecret() {
	s.t.Helper()
	for _, secret := range []string{secretKey, sessionToken, brokerToken} {
		if strings.Contains(s.stdout.String()+s.stderr.String(), secret) {
			s.t.Errorf("the output contains a secret: %q %q", s.stdout.String(), s.stderr.String())
		}
	}
}

// answer returns a handler that always gives the same answer.
func answer(status int, contentType, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

func approve() http.HandlerFunc { return answer(200, "application/json", goodAnswer) }

func mustNotBeAsked(t *testing.T) http.HandlerFunc {
	return func(http.ResponseWriter, *http.Request) { t.Error("the broker was asked") }
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}
