//go:build unix

package main

import (
	"io"
	"net/http"
	"os"
	"syscall"
	"testing"
	"time"
)

func signalSelf(t *testing.T, sent syscall.Signal) {
	t.Helper()
	if err := syscall.Kill(os.Getpid(), sent); err != nil {
		t.Error(err)
	}
}

func TestInterruptionEndsTheQuestion(t *testing.T) {
	for _, sent := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		gone := make(chan struct{})
		s := newSandbox(t, "echo", func(_ http.ResponseWriter, r *http.Request) {
			// Only then does Go notice that the client disconnects. The broker does
			// the same.
			_, _ = io.Copy(io.Discard, r.Body)
			signalSelf(t, sent)
			select {
			case <-r.Context().Done():
				close(gone)
			case <-time.After(10 * time.Second):
			}
		})
		if code := s.elevate(); code != 125 || s.childRan() != nil {
			t.Errorf("%s: exit code %d", sent, code)
		}
		select {
		case <-gone:
		case <-time.After(5 * time.Second):
			t.Errorf("%s: the connection stayed open", sent)
		}
	}
}

func TestInterruptionTogetherWithTheAnswer(t *testing.T) {
	s := newSandbox(t, "echo", func(w http.ResponseWriter, r *http.Request) {
		signalSelf(t, syscall.SIGTERM)
		time.Sleep(20 * time.Millisecond)
		approve()(w, r)
	})
	if code := s.elevate(); code != 125 || s.childRan() != nil {
		t.Errorf("exit code %d", code)
	}
}

func TestTerminationReachesTheCommand(t *testing.T) {
	s := newSandbox(t, "wait", approve())
	go func() {
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
			if _, err := os.Stat(s.report); err == nil {
				// The terminal sends this one to the command itself.
				signalSelf(t, syscall.SIGINT)
				time.Sleep(50 * time.Millisecond)
				signalSelf(t, syscall.SIGTERM)
				return
			}
		}
	}()
	if code := s.elevate(); code != 7 {
		t.Errorf("exit code %d instead of 7", code)
	}
}

func TestExitCodeOfASignal(t *testing.T) {
	if code := newSandbox(t, "kill", approve()).elevate(); code != 128+int(syscall.SIGKILL) {
		t.Errorf("exit code %d", code)
	}
}
