//go:build unix

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestSignalStopsTheBroker(t *testing.T) {
	for _, sent := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP} {
		s := newScene()
		s.serve = func(ctx context.Context) error {
			signalSelf(t, sent)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(5 * time.Second):
				return errors.New("not stopped")
			}
		}
		if err := s.host.serveUntilSignal(testSettings()); err != nil {
			t.Errorf("%s: %v", sent, err)
		}
	}
}

// hangingProcess is a broker that does not end after the first signal.
func hangingProcess() int {
	s := newScene()
	s.serve = func(ctx context.Context) error {
		fmt.Println("serving")
		<-ctx.Done()
		// The default behavior comes back shortly after the end of the context.
		time.Sleep(200 * time.Millisecond)
		fmt.Println("stopping")
		time.Sleep(30 * time.Second)
		return nil
	}
	_ = s.host.serveUntilSignal(testSettings())
	return 0
}

func TestSecondSignalEndsTheProgram(t *testing.T) {
	process := exec.Command(os.Args[0]) //nolint:gosec // starts the test binary itself
	process.Env = append(os.Environ(), childMode+"=hang")
	output, err := process.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := process.Start(); err != nil {
		t.Fatal(err)
	}
	lines := bufio.NewScanner(output)
	for _, expected := range []string{"serving", "stopping"} {
		if !lines.Scan() || lines.Text() != expected {
			t.Fatalf("got %q instead of %q", lines.Text(), expected)
		}
		if err := process.Process.Signal(syscall.SIGINT); err != nil {
			t.Fatal(err)
		}
	}
	started := time.Now()
	if exitCodeOf(process.Wait()) != 128+int(syscall.SIGINT) || time.Since(started) > 5*time.Second {
		t.Error("the program did not end at once")
	}
}
