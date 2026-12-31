package server

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestUnexpectedHostIsRefused(t *testing.T) {
	b := startBroker(t)
	_, port, err := net.SplitHostPort(b.address())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{
		"evil.example:" + port, "localhost.example.com:" + port, "localhost.:" + port,
		"localhost", "localhost:", "localhost:80", "localhost:1" + port, "127.0.0.2:" + port,
		"[::1]:" + port, "0.0.0.0:" + port, "user@localhost:" + port,
		"localho\u017ft:" + port, // U+017F equals "s" if case is ignored
	} {
		answer := b.sendRaw("POST /v1/baseline HTTP/1.1\r\nHost: " + host +
			"\r\nAuthorization: Bearer " + b.token + "\r\nContent-Length: 0\r\n\r\n")
		if !strings.HasPrefix(answer, "HTTP/1.1 4") {
			t.Errorf("host %q: %q", host, answer)
		}
	}
	// HTTP/1.0 has no Host header, and an absolute target replaces it.
	for _, start := range []string{
		"POST /v1/baseline HTTP/1.0\r\n",
		"POST http://evil.example/v1/baseline HTTP/1.1\r\nHost: localhost:" + port + "\r\n",
	} {
		answer := b.sendRaw(start + "Authorization: Bearer " + b.token + "\r\nContent-Length: 0\r\n\r\n")
		if !strings.Contains(answer, " 401 ") {
			t.Errorf("%q: %q", start, answer)
		}
	}
	b.assertNoEffect()
}

func TestPermittedHosts(t *testing.T) {
	b := startBroker(t)
	_, port, err := net.SplitHostPort(b.address())
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"127.0.0.1", "localhost", "LocalHost", "host.docker.internal"} {
		got := b.send("/v1/baseline", "", func(r *http.Request) { r.Host = host + ":" + port })
		if got.status != 200 {
			t.Errorf("host %q: %d", host, got.status)
		}
	}
}

func TestOnlyTheTokenCounts(t *testing.T) {
	b := startBroker(t)
	right := "Bearer " + b.token
	for name, authorization := range map[string][]string{
		"missing":          nil,
		"empty":            {""},
		"no token":         {"Bearer "},
		"wrong":            {"Bearer " + strings.Repeat("A", 26)},
		"start only":       {right[:len(right)-1]},
		"longer":           {right + "A"},
		"lower case":       {"Bearer " + strings.ToLower(b.token)},
		"no scheme":        {b.token},
		"other scheme":     {"Basic " + b.token},
		"right twice":      {right, right},
		"right then wrong": {right, "Bearer x"},
		"wrong then right": {"Bearer x", right},
		"joined":           {right + ", " + right},
	} {
		for _, path := range []string{"/v1/baseline", "/v1/elevate", "/unknown", "/v1/baseline?token=" + b.token} {
			got := b.send(path, "", func(r *http.Request) {
				r.Header["Authorization"] = authorization
				// Whoever trusts these can be told anything.
				r.Header.Set("X-Forwarded-For", "127.0.0.1")
				r.Header.Set("Forwarded", "for=127.0.0.1;host=localhost")
				r.Header.Set("X-Sandbox-Id", testSandbox)
			})
			if got.status != 401 || strings.TrimSpace(got.body) != notTonight {
				t.Errorf("%s, %s: %d %q", name, path, got.status, got.body)
			}
		}
	}
	b.assertNoEffect()
}

func TestBrowserGetsNoPermission(t *testing.T) {
	b := startBroker(t)
	request := b.newRequest(t.Context(), http.MethodOptions, "/v1/baseline", "")
	request.Header.Del("Authorization")
	request.Header.Set("Origin", "https://evil.example")
	request.Header.Set("Access-Control-Request-Method", "POST")
	request.Header.Set("Access-Control-Request-Headers", "authorization")
	got, err := b.do(request)
	if err != nil {
		t.Fatal(err)
	}
	assertRefusal(t, got, 401)
	b.assertNoEffect()

	allowed := b.send("/v1/baseline", "", func(r *http.Request) { r.Header.Set("Origin", "https://evil.example") })
	for _, header := range []http.Header{got.header, allowed.header} {
		for name := range header {
			if strings.HasPrefix(name, "Access-Control-") {
				t.Errorf("header %s", name)
			}
		}
	}
}

// Go answers this one itself unless told otherwise.
func TestGeneralOptionsRequestIsChecked(t *testing.T) {
	b := startBroker(t)
	answer := b.sendRaw("OPTIONS * HTTP/1.1\r\nHost: " + b.address() + "\r\n\r\n")
	if !strings.Contains(answer, " 401 ") {
		t.Errorf("answer %q", answer)
	}
}

func TestUnknownPathAndMethodWithToken(t *testing.T) {
	b := startBroker(t)
	for _, path := range []string{"/", "/v1", "/v1/baseline/", "//v1/baseline", "/v1/../v1/baseline", "/V1/baseline"} {
		if got := b.send(path, ""); got.status != 404 {
			t.Errorf("%s: %d", path, got.status)
		}
	}
	for _, method := range []string{"GET", "PUT", "DELETE", "OPTIONS"} {
		got, err := b.do(b.newRequest(t.Context(), method, "/v1/baseline", ""))
		if err != nil || got.status != 405 {
			t.Errorf("%s: %d, %v", method, got.status, err)
		}
	}
	b.assertNothingIssued()

	// Whoever has the token is recorded, also for requests that do nothing.
	events := b.audit.recorded()
	if len(events) != 10 {
		t.Fatalf("%d events for 10 requests", len(events))
	}
	for i, event := range events {
		cause, operation := "path", Operation("")
		if i >= 6 {
			cause, operation = "method", OperationBaseline
		}
		if event.Kind != EventRejected || event.Cause != cause || event.Operation != operation ||
			event.SandboxID != testSandbox || event.ExchangeID == "" {
			t.Errorf("event %+v", event)
		}
	}
}

func TestStrangersDoNotDisturbTheHuman(t *testing.T) {
	b := startBroker(t)
	result := b.sendAsync(t.Context(), "/v1/elevate", validContent)
	code := <-b.terminal.codes
	before := b.terminal.text()
	for range 50 {
		assertRefusal(t, b.send("/v1/elevate", validContent, func(r *http.Request) { r.Header.Set("Authorization", "Bearer x") }), 401)
	}
	if b.terminal.text() != before {
		t.Error("the terminal changed")
	}
	b.terminal.enter(code)
	if got := <-result; got.status != 200 {
		t.Errorf("the open question was disturbed: %d %q", got.status, got.body)
	}
}

func TestOversizedHeaderIsRefused(t *testing.T) {
	b := startBroker(t)
	answer := b.sendRaw("POST /v1/baseline HTTP/1.1\r\nHost: " + b.address() + "\r\nAuthorization: Bearer " + b.token +
		"\r\nX-Large: " + strings.Repeat("a", 13<<10) + "\r\nContent-Length: 0\r\n\r\n")
	if !strings.Contains(answer, " 431 ") {
		t.Errorf("answer %.100q", answer)
	}
	b.assertNoEffect()
}

func TestOversizedContentIsRejected(t *testing.T) {
	b := startBroker(t)
	// The content is valid, so only its size can be the reason.
	large := validContent + strings.Repeat(" ", maxContentBytes)
	for name, change := range map[string]func(*http.Request){
		"stated length": func(*http.Request) {},
		"no length":     func(r *http.Request) { r.ContentLength = -1 },
	} {
		if got := b.send("/v1/elevate", large, change); got.status != 413 {
			t.Errorf("%s: %d", name, got.status)
		}
	}
	b.assertNothingShown()
	b.assertNothingIssued()
}

func TestSlowClientIsCutOff(t *testing.T) {
	b := startBroker(t, func(b *broker) {
		b.server.limits.header, b.server.limits.request = 100*time.Millisecond, 200*time.Millisecond
	})
	head := "POST /v1/elevate HTTP/1.1\r\nHost: " + b.address() + "\r\nAuthorization: Bearer " + b.token + "\r\n"
	for name, start := range map[string]string{
		"header":  head,
		"content": head + "Content-Length: 5000\r\n\r\n{",
	} {
		started := time.Now()
		answer := b.sendRaw(start) // returns once the server closes the connection
		if time.Since(started) > 3*time.Second || strings.Contains(answer, " 200 ") {
			t.Errorf("%s: %q after %s", name, answer, time.Since(started))
		}
	}
	b.assertNothingShown()
	b.assertNothingIssued()
}

// After the limit the credentials must not leave the broker any more.
func TestLateAnswerHandsOutNothing(t *testing.T) {
	b := startBroker(t, func(b *broker) {
		b.server.limits.answer = 100 * time.Millisecond
		b.issuer.during = func(context.Context) error { time.Sleep(300 * time.Millisecond); return nil }
	})
	answer := b.sendRaw("POST /v1/baseline HTTP/1.1\r\nHost: " + b.address() + "\r\nAuthorization: Bearer " + b.token +
		"\r\nContent-Length: 0\r\n\r\n")
	if answer != "" || b.issuer.callCount() != 1 {
		t.Errorf("answer %q", answer)
	}
}

func TestTooManyRequestsAreRefusedAtOnce(t *testing.T) {
	release := make(chan struct{})
	b := startBroker(t, func(b *broker) {
		b.issuer.during = func(context.Context) error { <-release; return nil }
	})
	var open []<-chan reply
	for range maxParallel {
		open = append(open, b.sendAsync(t.Context(), "/v1/baseline", ""))
	}
	eventually(t, "all slots taken", func() bool { return b.issuer.callCount() == maxParallel })
	assertRefusal(t, b.send("/v1/baseline", ""), 503)
	assertRefusal(t, b.send("/v1/elevate", validContent), 503)
	if b.issuer.callCount() != maxParallel {
		t.Error("the surplus reached the issuer")
	}
	b.assertNothingShown()
	close(release)
	for _, result := range open {
		if got := <-result; got.status != 200 {
			t.Errorf("status %d", got.status)
		}
	}
	// The slots are free again.
	if got := b.send("/v1/baseline", ""); got.status != 200 {
		t.Errorf("status %d after the others ended", got.status)
	}
}

// Text of a client must not reach the terminal, not even through an error
// message of the HTTP server.
func TestFaultyHTTPIsAnsweredWithoutEffect(t *testing.T) {
	b := startBroker(t)
	output := captureOutput(t, func() {
		for _, text := range []string{
			"\x1b[2J\x1b]0;owned\x07\r\n\r\n",
			"\x16\x03\x01\x02\x00\x01", // the start of TLS
			"POST /v1/baseline HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
			"POST /v1/elevate HTTP/1.1\r\nHost: " + b.address() + "\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\n",
		} {
			connection, err := net.Dial("tcp4", b.address())
			if err != nil {
				t.Fatal(err)
			}
			_, _ = io.WriteString(connection, text)
			_ = connection.(*net.TCPConn).CloseWrite()
			_, _ = io.Copy(io.Discard, connection)
			_ = connection.Close()
		}
	})
	if output != "" {
		t.Errorf("output %q", output)
	}
	b.assertNoEffect()
}
