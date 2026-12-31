package client

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	secretKey    = "SECRET-KEY-VALUE"
	sessionToken = "SESSION-TOKEN-VALUE"
	goodAnswer   = `{"Version":1,"AccessKeyId":"KEYID","SecretAccessKey":"` + secretKey +
		`","SessionToken":"` + sessionToken + `","Expiration":"2030-01-02T03:04:05Z"}`
)

// testBroker returns a client whose broker is the handler.
func testBroker(t *testing.T, handler http.HandlerFunc) *Broker {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	broker, err := New(environment(server.URL, testToken))
	if err != nil {
		t.Fatal(err)
	}
	return broker
}

func testRequest() Request {
	return Request{Policy: []byte(`{"Version":"2012-10-17"}`), Goal: "goal", Reason: "reason", Command: "true"}
}

// expectFailure sends both kinds of requests. Neither may return credentials or an
// error with a secret in it.
func expectFailure(t *testing.T, broker *Broker) string {
	t.Helper()
	baseline, baselineErr := broker.Baseline(t.Context())
	elevated, elevateErr := broker.Elevate(t.Context(), testRequest())
	for _, result := range []struct {
		credentials Credentials
		err         error
	}{{baseline, baselineErr}, {elevated, elevateErr}} {
		if result.err == nil {
			t.Fatal("no error")
		}
		if len(result.credentials.ProcessJSON()) != 0 || len(result.credentials.Environment()) != 0 {
			t.Error("credentials together with an error")
		}
		for _, secret := range []string{secretKey, sessionToken, testToken} {
			if strings.Contains(result.err.Error(), secret) {
				t.Errorf("the error contains a secret: %v", result.err)
			}
		}
	}
	return elevateErr.Error()
}

func TestFaultyAnswersAreFailures(t *testing.T) {
	for name, body := range map[string]string{
		"empty":            "",
		"HTML":             "<html>Sign in</html>",
		"null":             "null",
		"list":             "[" + goodAnswer + "]",
		"two objects":      goodAnswer + goodAnswer,
		"cut off":          goodAnswer[:len(goodAnswer)-1],
		"other version":    strings.Replace(goodAnswer, `"Version":1`, `"Version":2`, 1),
		"no version":       strings.Replace(goodAnswer, `"Version":1,`, ``, 1),
		"no key ID":        strings.Replace(goodAnswer, `"AccessKeyId":"KEYID",`, ``, 1),
		"empty key ID":     strings.Replace(goodAnswer, `"KEYID"`, `""`, 1),
		"empty secret":     strings.Replace(goodAnswer, secretKey, ``, 1),
		"empty token":      strings.Replace(goodAnswer, sessionToken, ``, 1),
		"no expiry":        strings.Replace(goodAnswer, `,"Expiration":"2030-01-02T03:04:05Z"`, ``, 1),
		"faulty expiry":    strings.Replace(goodAnswer, `2030-01-02T03:04:05Z`, `tomorrow`, 1),
		"unknown field":    strings.Replace(goodAnswer, `{`, `{"Extra":1,`, 1),
		"duplicate field":  strings.Replace(goodAnswer, `{`, `{"AccessKeyId":"OTHER",`, 1),
		"other case":       strings.Replace(goodAnswer, `AccessKeyId`, `accesskeyid`, 1),
		"number as secret": strings.Replace(goodAnswer, `"`+secretKey+`"`, `5`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			expectFailure(t, testBroker(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = io.WriteString(w, body)
			}))
		})
	}
}

func TestOtherStatusIsAFailure(t *testing.T) {
	for _, status := range []int{201, 204, 206, 400, 401, 403, 500, 503} {
		expectFailure(t, testBroker(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, goodAnswer)
		}))
	}
}

func TestSizeOfAnAnswerIsLimited(t *testing.T) {
	padded := func(size int) string { return goodAnswer + strings.Repeat(" ", size-len(goodAnswer)) }
	send := func(body string) *Broker {
		return testBroker(t, func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, body) })
	}
	if _, err := send(padded(maxAnswerBytes)).Baseline(t.Context()); err != nil {
		t.Errorf("answer at the limit: %v", err)
	}
	expectFailure(t, send(padded(maxAnswerBytes+1)))
}

func TestEndlessAnswerIsAFailure(t *testing.T) {
	for _, status := range []int{http.StatusOK, http.StatusForbidden} {
		broker := testBroker(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			for {
				if _, err := io.WriteString(w, strings.Repeat("x", 4096)); err != nil {
					return
				}
			}
		})
		expectFailure(t, broker)
	}
}

func TestTextOfARefusalIsHarmless(t *testing.T) {
	message := expectFailure(t, testBroker(t, func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "Not tonight.\x1b[2J\u202e\nnext\n"+strings.Repeat("ü", 5000))
	}))
	if !strings.HasPrefix(message, "Not tonight.<U+001B>[2J<U+202E><U+000A>next") {
		t.Errorf("unexpected text: %.100q", message)
	}
	if count := len([]rune(message)); count > maxProblemCharacters+50 {
		t.Errorf("the text has %d characters", count)
	}
}

func TestSilentBrokerIsAFailure(t *testing.T) {
	released := make(chan struct{})
	broker := testBroker(t, func(http.ResponseWriter, *http.Request) { <-released })
	t.Cleanup(func() { close(released) }) // runs before the server is closed
	broker.baselineLimit, broker.elevateLimit = 50*time.Millisecond, 50*time.Millisecond
	expectFailure(t, broker)
}

func TestLimitsFitTheBroker(t *testing.T) {
	broker, err := New(environment("http://localhost:8765", testToken))
	if err != nil {
		t.Fatal(err)
	}
	// The broker ends every request after 3 minutes and an issuance after 20 seconds.
	// The clock of a sandbox can be about 10% too fast.
	if broker.elevateLimit <= 198*time.Second || broker.baselineLimit <= 22*time.Second {
		t.Errorf("the client gives up first: %s, %s", broker.elevateLimit, broker.baselineLimit)
	}
}

func TestNothingIsRepeated(t *testing.T) {
	var count atomic.Int32
	broker := testBroker(t, func(w http.ResponseWriter, _ *http.Request) {
		count.Add(1)
		connection, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		_ = connection.Close()
	})
	expectFailure(t, broker)
	if count.Load() != 2 {
		t.Errorf("%d requests instead of one baseline and one elevate", count.Load())
	}
}

func TestRequestsHaveTheFormOfTheBroker(t *testing.T) {
	type received struct{ method, path, token, body string }
	var requests []received
	broker := testBroker(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		requests = append(requests, received{r.Method, r.URL.Path, r.Header.Get("Authorization"), string(body)})
		_, _ = io.WriteString(w, goodAnswer)
	})
	lifetime := int64(0)
	withLifetime := testRequest()
	withLifetime.LifetimeSeconds = &lifetime
	credentials, err := broker.Baseline(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(credentials.ProcessJSON(), []byte(goodAnswer)) {
		t.Errorf("changed answer: %s", credentials.ProcessJSON())
	}
	for _, request := range []Request{testRequest(), withLifetime} {
		if _, err := broker.Elevate(t.Context(), request); err != nil {
			t.Fatal(err)
		}
	}
	content := `{"policy":{"Version":"2012-10-17"},"goal":"goal","reason":"reason","command":"true"`
	for index, expected := range []received{
		{"POST", "/v1/baseline", "Bearer " + testToken, ""},
		{"POST", "/v1/elevate", "Bearer " + testToken, content + "}"},
		// A zero must reach the broker, which rejects it. Leaving it out would turn it
		// into the default.
		{"POST", "/v1/elevate", "Bearer " + testToken, content + `,"lifetime_seconds":0}`},
	} {
		if requests[index] != expected {
			t.Errorf("got %+v, expected %+v", requests[index], expected)
		}
	}
}

func TestRequestThatCannotBeEncodedIsNotSent(t *testing.T) {
	broker := testBroker(t, func(http.ResponseWriter, *http.Request) { t.Error("sent") })
	for name, change := range map[string]func(*Request){
		"no policy":        func(r *Request) { r.Policy = nil },
		"no JSON":          func(r *Request) { r.Policy = []byte("policy") },
		"duplicate key":    func(r *Request) { r.Policy = []byte(`{"a":1,"a":2}`) },
		"two values":       func(r *Request) { r.Policy = []byte(`{} {}`) },
		"command no UTF-8": func(r *Request) { r.Command = "echo \xff" },
		"goal no UTF-8":    func(r *Request) { r.Goal = "\xff" },
	} {
		request := testRequest()
		change(&request)
		if _, err := broker.Elevate(t.Context(), request); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
