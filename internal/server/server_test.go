package server

import (
	"net"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/dmoove/nottonight/internal/issuer"
)

func TestOnlyReachableOnOneAddress(t *testing.T) {
	b := startBroker(t)
	_, port, err := net.SplitHostPort(b.address())
	if err != nil {
		t.Fatal(err)
	}
	others := []string{"127.0.0.2", "::1"}
	addresses, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatal(err)
	}
	for _, address := range addresses {
		network, isNetwork := address.(*net.IPNet)
		if isNetwork && network.IP.String() != localAddress && !network.IP.IsLinkLocalUnicast() {
			others = append(others, network.IP.String())
		}
	}
	for _, other := range others {
		connection, err := net.DialTimeout("tcp", net.JoinHostPort(other, port), time.Second)
		if err == nil {
			_ = connection.Close()
			t.Errorf("reachable on %s", other)
		}
	}
}

func TestTakenPortStartsNothing(t *testing.T) {
	first := newBroker(t)
	config := testConfig(newFakeTerminal(), &fakeAudit{})
	config.Port = first.server.listener.Addr().(*net.TCPAddr).Port
	server, token, err := listen(config, &fakeIssuer{})
	if err == nil || server != nil || token != "" {
		t.Errorf("started on a taken port: %v", err)
	}
}

func TestIncompleteConfigStartsNothing(t *testing.T) {
	for name, change := range map[string]func(*Config){
		"sandbox":     func(c *Config) { c.SandboxID = "" },
		"customer":    func(c *Config) { c.Customer = " " },
		"environment": func(c *Config) { c.Environment = "" },
		"account":     func(c *Config) { c.Account = "" },
		"approver":    func(c *Config) { c.Approver = nil },
		"audit log":   func(c *Config) { c.Audit = nil },
	} {
		config := testConfig(newFakeTerminal(), &fakeAudit{})
		change(&config)
		server, token, err := listen(config, &fakeIssuer{})
		if err == nil || !strings.Contains(err.Error(), name) || server != nil || token != "" {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestListenNeedsPortAndIssuer(t *testing.T) {
	config := testConfig(newFakeTerminal(), &fakeAudit{})
	config.Issuer = &issuer.Issuer{}
	for _, port := range []int{-1, 0, 65536} {
		config.Port = port
		if _, _, err := Listen(config); err == nil || !strings.Contains(err.Error(), "port") {
			t.Errorf("port %d: %v", port, err)
		}
	}
	config.Port, config.Issuer = 8765, nil
	if _, _, err := Listen(config); err == nil || !strings.Contains(err.Error(), "issuer") {
		t.Errorf("no issuer: %v", err)
	}
}

func TestEveryStartHasItsOwnToken(t *testing.T) {
	first, second := startBroker(t), startBroker(t)
	if first.token == second.token || len(first.token) < 26 { // 26 characters of base32 are 130 bits
		t.Errorf("tokens %q and %q", first.token, second.token)
	}
	second.token = first.token
	assertRefusal(t, second.send("/v1/baseline", ""), 401)
	second.assertNoEffect()
}

// The time for the human must fit between the time to receive the request and the
// time to issue. Otherwise a late yes issues credentials that nobody gets.
func TestLimitsLeaveTimeForTheHuman(t *testing.T) {
	const human, issuance = 2 * time.Minute, 20 * time.Second
	if defaultLimits.answer <= defaultLimits.request+human+issuance {
		t.Errorf("answers end after %s", defaultLimits.answer)
	}
}

// A field for a secret would sooner or later be filled.
func TestEventCannotHoldSecrets(t *testing.T) {
	event := reflect.TypeFor[Event]()
	for i := range event.NumField() {
		field := event.Field(i)
		for _, word := range []string{"secret", "token", "credential", "approval"} {
			if strings.Contains(strings.ToLower(field.Name), word) {
				t.Errorf("field %s", field.Name)
			}
		}
		kind := field.Type.Kind()
		if kind != reflect.String && field.Type != reflect.TypeFor[time.Time]() && field.Type != reflect.TypeFor[time.Duration]() {
			t.Errorf("field %s can hold anything: %s", field.Name, field.Type)
		}
	}
}
