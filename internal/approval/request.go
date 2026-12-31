package approval

import (
	"errors"
	"fmt"
	"time"
	"unicode/utf8"

	"github.com/dmoove/nottonight/internal/plaintext"
	"github.com/dmoove/nottonight/internal/policy"
)

const (
	// DefaultLifetime is for requests that name no lifetime (FR-08). The caller
	// has to set it: a lifetime of zero is an error here.
	DefaultLifetime = 60 * time.Second
	// maxLifetime is the upper limit of FR-08.
	maxLifetime = 15 * time.Minute

	// The limits count characters as shown. They keep the statements short
	// enough that the permissions above them stay in view.
	maxGoalLength    = 200
	maxReasonLength  = 500
	maxCommandLength = 1000
)

// Request is what a human is asked to approve. The account is not a field of
// its own: it comes from the policy, so that the two cannot differ.
type Request struct {
	// SandboxID, Customer and Environment come from the broker, never from
	// anything the agent states (FR-11).
	SandboxID   string
	Customer    string
	Environment string

	// Policy is the validated policy. A raw request cannot get here.
	Policy policy.Validated
	// Lifetime is how long the credentials will be valid.
	Lifetime time.Duration

	// Goal, Reason and Command are statements by the agent. Nobody has verified
	// them, and they may try to mislead the reader (T5).
	Goal    string
	Reason  string
	Command string
}

// check rejects a request that must not be shown: one without a validated
// policy, with a missing or oversized text, or with a lifetime outside the
// limits. The error names the problem, so that the agent can correct it.
func (r Request) check() error {
	if !r.Policy.IsValid() {
		return errors.New("the policy was not validated")
	}
	for _, field := range []struct{ name, text string }{
		{"sandbox", r.SandboxID},
		{"customer", r.Customer},
		{"environment", r.Environment},
	} {
		if !saysSomething(field.text) {
			return fmt.Errorf("the %s is missing", field.name)
		}
	}
	for _, statement := range []struct {
		name, text string
		limit      int
	}{
		{"goal", r.Goal, maxGoalLength},
		{"reason", r.Reason, maxReasonLength},
		{"command", r.Command, maxCommandLength},
	} {
		if err := checkStatement(statement.name, statement.text, statement.limit); err != nil {
			return err
		}
	}
	return checkLifetime(r.Lifetime)
}

// checkStatement rejects a statement that is missing (FR-03) or too long. A
// long one is not shortened, because that would hide something from the human.
func checkStatement(name, text string, limit int) error {
	if !saysSomething(text) {
		return fmt.Errorf("the %s is missing", name)
	}
	if length := utf8.RuneCountInString(plaintext.Visible(text)); length > limit {
		return fmt.Errorf("the %s has %d characters as shown, limit is %d", name, length, limit)
	}
	return nil
}

// checkLifetime rejects lifetimes outside FR-08. Zero matters most: without a
// duration, sts:GetScopedCredentials returns credentials that live as long as
// the source session. Fractions are rejected because STS takes whole seconds
// and the display must show exactly what is issued.
func checkLifetime(lifetime time.Duration) error {
	if lifetime < time.Second || lifetime > maxLifetime {
		return fmt.Errorf("the lifetime must be between 1 second and %d seconds", maxLifetime/time.Second)
	}
	if lifetime%time.Second != 0 {
		return errors.New("the lifetime must be a whole number of seconds")
	}
	return nil
}
