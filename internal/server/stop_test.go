package server

import (
	"context"
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

// captureOutput returns what is written to standard output, standard error and
// the default logger meanwhile.
func captureOutput(t *testing.T, run func()) string {
	t.Helper()
	file, err := os.CreateTemp(t.TempDir(), "output")
	if err != nil {
		t.Fatal(err)
	}
	stdout, stderr, logger := os.Stdout, os.Stderr, log.Writer()
	os.Stdout, os.Stderr = file, file
	log.SetOutput(file)
	defer func() {
		os.Stdout, os.Stderr = stdout, stderr
		log.SetOutput(logger)
		_ = file.Close()
	}()
	run()
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	return string(text)
}

func TestStopDuringAQuestion(t *testing.T) {
	b := startBroker(t)
	result := b.sendAsync(t.Context(), "/v1/elevate", validContent)
	code := <-b.terminal.codes
	started := time.Now()
	b.stop()
	if time.Since(started) > 3*time.Second {
		t.Errorf("stopping took %s", time.Since(started))
	}
	assertRefusal(t, <-result, 403)
	b.terminal.enter(code)
	b.assertKinds(EventDenied)
	b.assertNothingIssued()
	if _, err := b.do(b.newRequest(t.Context(), "POST", "/v1/baseline", "")); err == nil {
		t.Error("a request after the stop was answered")
	}
}

func TestStopDuringAnIssuance(t *testing.T) {
	b := startBroker(t, func(b *broker) { b.issuer.during = blockUntilCancelled })
	result := b.sendAsync(t.Context(), "/v1/baseline", "")
	eventually(t, "issuance started", func() bool { return b.issuer.callCount() == 1 })
	b.stop()
	assertRefusal(t, <-result, 403)
	b.assertKinds(EventIssuing, EventRefused)
}

// Something that ignores the end of its context must not keep the broker alive.
func TestStopDoesNotWaitForever(t *testing.T) {
	release := make(chan struct{})
	b := startBroker(t, func(b *broker) {
		b.server.limits.stop = 100 * time.Millisecond
		b.issuer.during = func(context.Context) error { <-release; return nil }
	})
	result := b.sendAsync(t.Context(), "/v1/baseline", "")
	eventually(t, "issuance started", func() bool { return b.issuer.callCount() == 1 })
	b.stop()
	if got, answered := <-result; answered {
		t.Errorf("answered with %d", got.status)
	}
	close(release)
	eventually(t, "handler ended", noServerGoroutines)
}

func TestCrashIsRecordedAndSilent(t *testing.T) {
	b := startBroker(t, func(b *broker) {
		b.issuer.during = func(context.Context) error { panic("\x1b[2J secret detail") }
	})
	output := captureOutput(t, func() {
		for range maxParallel + 1 { // more than there are slots, so they must be freed
			assertRefusal(t, b.send("/v1/baseline", ""), 403)
		}
	})
	if output != "" {
		t.Errorf("output %q", output)
	}
	events := b.audit.recorded()
	last := events[len(events)-1]
	if last.Kind != EventFailed || last.ExchangeID == "" || strings.Contains(fmt.Sprint(events), "secret detail") {
		t.Errorf("event %+v", last)
	}
}

// If even the log crashes, the connection just ends.
func TestCrashOfTheLogHandsOutNothing(t *testing.T) {
	b := startBroker(t, func(b *broker) {
		b.audit.before = func(Event) error { panic("log") }
	})
	output := captureOutput(t, func() {
		if got, err := b.do(b.newRequest(t.Context(), "POST", "/v1/baseline", "")); err == nil && got.status == 200 {
			t.Errorf("got %d", got.status)
		}
	})
	if output != "" {
		t.Errorf("output %q", output)
	}
	b.assertNothingIssued()
}

func TestNothingStaysBehind(t *testing.T) {
	b := startBroker(t, denyAll)
	b.send("/v1/baseline", "")
	b.send("/v1/elevate", validContent)
	b.stop()
	eventually(t, "all goroutines ended", noServerGoroutines)
}

func noServerGoroutines() bool {
	stacks := make([]byte, 1<<20)
	stacks = stacks[:runtime.Stack(stacks, true)]
	return !strings.Contains(string(stacks), "server.(*Server)")
}
