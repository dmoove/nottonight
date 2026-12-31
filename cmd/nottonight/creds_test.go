package main

import (
	"errors"
	"net/http"
	"testing"

	"github.com/dmoove/nottonight/internal/client"
)

func TestCredsPrintsOnlyTheCredentials(t *testing.T) {
	s := newSandbox(t, "echo", approve())
	if code := s.run("creds"); code != 0 {
		t.Errorf("exit code %d: %s", code, s.stderr.String())
	}
	if s.stdout.String() != goodAnswer || s.stderr.Len() != 0 {
		t.Errorf("output %q, errors %q", s.stdout.String(), s.stderr.String())
	}
}

func TestCredsPrintsNothingAfterAFailure(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"refused":      answer(403, "text/plain; charset=utf-8", "Not tonight.\n"),
		"incomplete":   answer(200, "application/json", `{"Version":1}`),
		"wrong status": answer(500, "application/json", goodAnswer),
		"redirect":     answer(302, "text/plain", ""),
	} {
		t.Run(name, func(t *testing.T) {
			s := newSandbox(t, "echo", handler)
			if code := s.run("creds"); code == 0 {
				t.Error("exit code 0")
			}
			if s.stdout.Len() != 0 || s.stderr.Len() == 0 {
				t.Errorf("output %q, errors %q", s.stdout.String(), s.stderr.String())
			}
			s.expectNoSecret()
		})
	}
}

func TestCredsWithoutTheBroker(t *testing.T) {
	for name, address := range map[string]string{"not set": "", "nobody listens": "http://127.0.0.1:1"} {
		s := newSandbox(t, "echo", mustNotBeAsked(t))
		t.Setenv(client.URLVariable, address)
		if code := s.run("creds"); code == 0 || s.stdout.Len() != 0 || s.stderr.Len() == 0 {
			t.Errorf("%s: exit code %d, output %q, errors %q", name, code, s.stdout.String(), s.stderr.String())
		}
	}
}

func TestCredsTakesNoArguments(t *testing.T) {
	for _, arguments := range [][]string{{"extra"}, {"--token", "x"}, {"--url=http://localhost:1"}, {"-h"}} {
		s := newSandbox(t, "echo", mustNotBeAsked(t))
		if code := s.run(append([]string{"creds"}, arguments...)...); code == 0 || s.stdout.Len() != 0 {
			t.Errorf("%q: exit code %d, output %q", arguments, code, s.stdout.String())
		}
	}
}

type brokenWriter struct{}

func (brokenWriter) Write([]byte) (int, error) { return 0, errors.New("broken pipe") }

func TestCredsReportsOutputThatFails(t *testing.T) {
	s := newSandbox(t, "echo", approve())
	if code := run([]string{"creds"}, streams{nil, brokenWriter{}, &s.stderr}); code == 0 {
		t.Error("exit code 0")
	}
	s.expectNoSecret()
}

func TestUnknownSubcommand(t *testing.T) {
	for _, arguments := range [][]string{nil, {""}, {"approve"}, {"--confirm", "y"}, {"Serve"}} {
		s := newSandbox(t, "echo", mustNotBeAsked(t))
		if code := s.run(arguments...); code != 2 || s.stdout.Len() != 0 || s.stderr.Len() == 0 {
			t.Errorf("%q: exit code %d", arguments, code)
		}
	}
}
