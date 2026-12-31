package main

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/client"
)

func TestElevateRejectsIncompleteRequests(t *testing.T) {
	s := newSandbox(t, "echo", mustNotBeAsked(t))
	write := func(name, content string) string {
		path := filepath.Join(t.TempDir(), name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	child := os.Args[0]
	with := func(policy string, rest ...string) []string {
		return append([]string{"--policy", policy, "--goal", "g", "--reason", "r"}, rest...)
	}
	for name, arguments := range map[string][]string{
		"nothing":            {},
		"no policy":          {"--goal", "g", "--reason", "r", "--", child},
		"no goal":            {"--policy", s.policy, "--reason", "r", "--", child},
		"no reason":          {"--policy", s.policy, "--goal", "g", "--", child},
		"empty goal":         {"--policy", s.policy, "--goal", "", "--reason", "r", "--", child},
		"no dashes":          with(s.policy, child),
		"dashes as goal":     {"--policy", s.policy, "--reason", "r", "--goal", "--", child},
		"argument before":    with(s.policy, "extra", "--", child),
		"no command":         with(s.policy, "--"),
		"empty command":      with(s.policy, "--", ""),
		"unknown command":    with(s.policy, "--", "nottonight-does-not-exist"),
		"unknown path":       with(s.policy, "--", filepath.Join(t.TempDir(), "none")),
		"directory":          with(s.policy, "--", t.TempDir()),
		"token flag":         with(s.policy, "--token", "x", "--", child),
		"approval flag":      with(s.policy, "--confirm", "y", "--", child),
		"missing file":       with(filepath.Join(t.TempDir(), "none"), "--", child),
		"directory as file":  with(t.TempDir(), "--", child),
		"empty file":         with(write("a", ""), "--", child),
		"no JSON":            with(write("b", "policy"), "--", child),
		"duplicate keys":     with(write("c", `{"a":1,"a":2}`), "--", child),
		"too large":          with(write("d", `{"a":"`+strings.Repeat("x", maxPolicyBytes)+`"}`), "--", child),
		"argument no UTF-8":  with(s.policy, "--", child, "\xff"),
		"fraction":           with(s.policy, "--lifetime", "1500ms", "--", child),
		"tiny fraction":      with(s.policy, "--lifetime", "1ns", "--", child),
		"lifetime no number": with(s.policy, "--lifetime", "long", "--", child),
		"lifetime no unit":   with(s.policy, "--lifetime", "60", "--", child),
		"empty lifetime":     with(s.policy, "--lifetime", "", "--", child),
		"help":               {"--help"},
	} {
		s.stderr.Reset()
		if code := s.run(append([]string{"elevate"}, arguments...)...); code != 125 {
			t.Errorf("%s: exit code %d", name, code)
		}
		if s.childRan() != nil {
			t.Fatalf("%s: the command ran", name)
		}
		if s.stdout.Len() != 0 || s.stderr.Len() == 0 {
			t.Errorf("%s: output %q, errors %q", name, s.stdout.String(), s.stderr.String())
		}
	}
}

func TestElevateSendsTheRequest(t *testing.T) {
	for lifetime, expected := range map[string]string{
		"":    ``,
		"90s": `,"lifetime_seconds":90`,
		"5m":  `,"lifetime_seconds":300`,
		// The broker rejects these. They must not become the default.
		"0s":  `,"lifetime_seconds":0`,
		"-1s": `,"lifetime_seconds":-1`,
	} {
		var body []byte
		s := newSandbox(t, "echo", func(w http.ResponseWriter, r *http.Request) {
			body, _ = io.ReadAll(r.Body)
			approve()(w, r)
		})
		arguments := []string{"elevate", "--policy", s.policy, "--goal", "g", "--reason", "r"}
		if lifetime != "" {
			arguments = append(arguments, "--lifetime", lifetime)
		}
		// Only what follows the first dashes is the command.
		if code := s.run(append(arguments, "--", "go", "version", "--", "a b")...); code == 125 {
			t.Errorf("exit code %d: %s", code, s.stderr.String())
		}
		content := `{"policy":{"Version":"2012-10-17"},"goal":"g","reason":"r","command":"go version -- 'a b'"` + expected + `}`
		if string(body) != content {
			t.Errorf("sent %s, expected %s", body, content)
		}
	}
}

func TestNothingRunsWithoutCredentials(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"denied":       answer(403, "text/plain; charset=utf-8", "Not tonight.\n"),
		"busy":         answer(503, "text/plain; charset=utf-8", "Not tonight.\n"),
		"empty":        answer(200, "application/json", ""),
		"incomplete":   answer(200, "application/json", strings.Replace(goodAnswer, sessionToken, "", 1)),
		"HTML":         answer(200, "text/html", "<html>"),
		"wrong status": answer(202, "application/json", goodAnswer),
		"disconnected": func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) },
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t, "echo", handler)
			if code := s.elevate(); code != 125 {
				t.Errorf("exit code %d", code)
			}
			if s.childRan() != nil {
				t.Error("the command ran")
			}
			if s.stdout.Len() != 0 || s.stderr.Len() == 0 {
				t.Errorf("output %q, errors %q", s.stdout.String(), s.stderr.String())
			}
			if name == "denied" && !strings.Contains(s.stderr.String(), "Not tonight.") {
				t.Errorf("errors %q", s.stderr.String())
			}
			s.expectNoSecret()
		})
	}
}

// credentialVariables are all variables that must not reach the command.
var credentialVariables = []string{
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE",
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CREDENTIAL_EXPIRATION",
	"AWS_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_FILE",
	"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE",
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
	"AWS_BEARER_TOKEN_BEDROCK", "AWS_BEARER_TOKEN_FUTURE_SERVICE",
	"aws_profile", "Aws_Security_Token",
}

func TestCommandGetsExactlyWhatWasApproved(t *testing.T) {
	s := newSandbox(t, "echo", approve())
	for _, name := range credentialVariables {
		t.Setenv(name, "OLD-VALUE")
	}
	kept := []string{"AWS_REGION=eu-central-1", "AWS_CONFIG_FILE=/config", "AWS_ENDPOINT_URL=http://localhost", "OTHER=a=b"}
	for _, setting := range kept {
		name, value, _ := strings.Cut(setting, "=")
		t.Setenv(name, value)
	}
	arguments := []string{"a b", "$(id)", "it's", "", "--", "*", "--policy"}
	if code := s.elevate(arguments...); code != 0 {
		t.Fatalf("exit code %d: %s", code, s.stderr.String())
	}
	seen := s.childRan()
	if seen == nil {
		t.Fatal("the command did not run")
	}
	if !slices.Equal(seen.Arguments, arguments) {
		t.Errorf("arguments %q", seen.Arguments)
	}
	for _, setting := range append(kept, "AWS_ACCESS_KEY_ID=KEYID", "AWS_SECRET_ACCESS_KEY="+secretKey, "AWS_SESSION_TOKEN="+sessionToken) {
		if !slices.Contains(seen.Environment, setting) {
			t.Errorf("%s is missing", setting)
		}
	}
	for _, setting := range seen.Environment {
		if strings.HasSuffix(setting, "=OLD-VALUE") {
			t.Errorf("the command sees %s", setting)
		}
	}
	if s.stdout.String() != "out:in" || s.stderr.String() != "err" {
		t.Errorf("output %q, errors %q", s.stdout.String(), s.stderr.String())
	}
	s.expectNoSecret()
}

func TestElevateWritesNoFile(t *testing.T) {
	s := newSandbox(t, "exit3", approve())
	directory := t.TempDir()
	t.Chdir(directory)
	for _, name := range []string{"TMPDIR", "TMP", "TEMP", "HOME", "USERPROFILE"} {
		t.Setenv(name, directory)
	}
	s.elevate()
	entries, err := os.ReadDir(directory)
	if err != nil || len(entries) != 0 {
		t.Errorf("files %v, %v", entries, err)
	}
}

func TestExitCodeIsPassedOn(t *testing.T) {
	if code := newSandbox(t, "exit3", approve()).elevate(); code != 3 {
		t.Errorf("exit code %d instead of 3", code)
	}
	if code := newSandbox(t, "kill", approve()).elevate(); code == 0 {
		t.Error("a killed command counts as a success")
	}
}

func TestCommandThatCannotStart(t *testing.T) {
	program := filepath.Join(t.TempDir(), "program.exe")
	if err := os.Link(os.Args[0], program); err != nil {
		t.Skipf("no link possible: %v", err)
	}
	// The program disappears while the human is thinking.
	s := newSandbox(t, "echo", func(w http.ResponseWriter, r *http.Request) {
		if err := os.Rename(program, program+".old"); err != nil {
			t.Error(err)
		}
		approve()(w, r)
	})
	if code := s.run("elevate", "--policy", s.policy, "--goal", "g", "--reason", "r", "--", program); code != 125 {
		t.Errorf("exit code %d", code)
	}
	s.expectNoSecret()
}

func TestSignalBeatsAnAnswerThatArrivesWithIt(t *testing.T) {
	signals := make(chan os.Signal, 1)
	if _, err := (outcome{}).unlessInterrupted(signals); err != nil {
		t.Errorf("without a signal: %v", err)
	}
	signals <- os.Interrupt
	if _, err := (outcome{}).unlessInterrupted(signals); err == nil {
		t.Error("the command would run")
	}
}

func TestElevateWithoutTheBroker(t *testing.T) {
	s := newSandbox(t, "echo", mustNotBeAsked(t))
	t.Setenv(client.TokenVariable, "")
	if code := s.elevate(); code != 125 || s.childRan() != nil {
		t.Errorf("exit code %d", code)
	}
}
