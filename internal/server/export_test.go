package server

import "testing"

// Run is a running broker for tests outside of this package. Package audit
// imports this one, so a test with the real log cannot lie inside.
type Run struct{ broker *broker }

// Secrets that the fake issuer hands out.
const (
	SecretForTest  = testSecret
	SessionForTest = testSession
)

// StartWithLog starts a broker that writes into the log. The human approves
// every question; no AWS is involved.
func StartWithLog(t *testing.T, log AuditLog) Run {
	t.Helper()
	return Run{startBroker(t, approveAll, func(b *broker) { b.server.config.Audit = log })}
}

// Baseline requests baseline credentials and returns the answer.
func (r Run) Baseline() (status int, body string) {
	got := r.broker.send("/v1/baseline", "")
	return got.status, got.body
}

// Elevate sends a valid request and returns the answer.
func (r Run) Elevate() (status int, body string) {
	got := r.broker.send("/v1/elevate", validContent)
	return got.status, got.body
}

// Token returns the token of the broker.
func (r Run) Token() string { return r.broker.token }

// Code returns the approval code that was shown last.
func (r Run) Code() string {
	codes := shownCode.FindAllStringSubmatch(r.broker.terminal.text(), -1)
	if len(codes) == 0 {
		return ""
	}
	return codes[len(codes)-1][1]
}
