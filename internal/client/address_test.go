package client

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

const testToken = "TOKENVALUE234567"

// environment returns a lookup for the two variables of the broker.
func environment(address, token string) func(string) string {
	values := map[string]string{URLVariable: address, TokenVariable: token}
	return func(name string) string { return values[name] }
}

func TestNewRejectsAddressesThatAreNotTheBroker(t *testing.T) {
	for name, address := range map[string]string{
		"missing":           "",
		"other host":        "http://example.com:8765",
		"longer host":       "http://localhost.example.com:8765",
		"host as user":      "http://localhost@example.com:8765",
		"user name":         "http://user@localhost:8765",
		"https":             "https://localhost:8765",
		"no scheme":         "localhost:8765",
		"upper case scheme": "HTTP://localhost:8765",
		"path":              "http://localhost:8765/v1",
		"slash":             "http://localhost:8765/",
		"query":             "http://localhost:8765?a=b",
		"fragment":          "http://localhost:8765#a",
		"no port":           "http://localhost",
		"empty port":        "http://localhost:",
		"port zero":         "http://localhost:0",
		"port too large":    "http://localhost:65536",
		"port with sign":    "http://localhost:+80",
		"port by name":      "http://localhost:http",
		"no host":           "http://:8765",
		"any address":       "http://0.0.0.0:8765",
		"space":             " http://localhost:8765",
		"line break":        "http://localhost:8765\n",
		"token as address":  testToken,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(environment(address, testToken))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), URLVariable) {
				t.Errorf("the error does not name the variable: %v", err)
			}
			if address != "" && strings.Contains(err.Error(), address) || strings.Contains(err.Error(), testToken) {
				t.Errorf("the error contains a value: %v", err)
			}
		})
	}
}

func TestNewRejectsTokensThatCannotBeOne(t *testing.T) {
	for name, token := range map[string]string{
		"missing":     "",
		"space":       "TOKEN VALUE",
		"line break":  "TOKENVALUE\r\nX-Forged: yes",
		"escape":      "TOKENVALUE\x1b[2J",
		"not ASCII":   "TOKENVALÜE",
		"only spaces": "   ",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := New(environment("http://localhost:8765", token))
			if err == nil {
				t.Fatal("accepted")
			}
			if !strings.Contains(err.Error(), TokenVariable) {
				t.Errorf("the error does not name the variable: %v", err)
			}
			if token != "" && strings.Contains(err.Error(), token) {
				t.Errorf("the error contains the token: %v", err)
			}
		})
	}
}

func TestNewAcceptsTheNamesOfTheBroker(t *testing.T) {
	for _, host := range []string{"host.docker.internal", "localhost", "127.0.0.1"} {
		if _, err := New(environment("http://"+host+":8765", testToken)); err != nil {
			t.Errorf("%s: %v", host, err)
		}
	}
}

func TestRedirectIsNotFollowed(t *testing.T) {
	for _, status := range []int{http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		var reached atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			reached.Add(1)
			_, _ = w.Write([]byte(goodAnswer))
		}))
		broker := testBroker(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL, status)
		})
		expectFailure(t, broker)
		target.Close()
		if reached.Load() != 0 {
			t.Errorf("status %d: the target was reached", status)
		}
	}
}
