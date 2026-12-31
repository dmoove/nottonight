// Package approval shows a validated request to a human and turns an explicit
// yes into an approval that works exactly once.
//
// Everything else is a denial: a wrong answer, no answer, an error or doubt.
// The package knows neither HTTP nor AWS. See FR-06, FR-07, FR-08 and FR-11 in
// docs/spec.md.
package approval

import (
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	"github.com/dmoove/nottonight/internal/policy"
)

// redeemWindow is how long an approval can be redeemed after the yes. The
// credentials are issued in the same call, so a longer wait means that something
// is wrong. It has nothing to do with the lifetime of the credentials.
const redeemWindow = 30 * time.Second

// Approval proves that a human approved a request. Only Ask creates one that
// works; the zero value releases nothing. Copies share their state, so copying
// does not turn one approval into two.
type Approval struct {
	state *approvalState
}

// approvalState holds what the human saw. Nothing but consumed ever changes.
type approvalState struct {
	consumed   atomic.Bool
	approvedAt time.Time
	requestID  string
	sandboxID  string
	policy     policy.Validated
	lifetime   time.Duration
}

// Grant is the content of a redeemed approval: what may be issued, once. All
// values are those that the human saw (FR-11).
type Grant struct {
	requestID string
	sandboxID string
	policy    policy.Validated
	lifetime  time.Duration
}

// RequestID returns the ID that the broker gave the request.
func (g Grant) RequestID() string { return g.requestID }

// SandboxID returns the sandbox that the credentials are for.
func (g Grant) SandboxID() string { return g.sandboxID }

// Policy returns the policy to send to STS.
func (g Grant) Policy() policy.Validated { return g.policy }

// Lifetime returns the lifetime of the credentials. It must not be changed: if
// it does not fit into the source session, nothing is issued (FR-08).
func (g Grant) Lifetime() time.Duration { return g.lifetime }

// RequestID returns the ID that the human saw, for the audit log. It is empty for
// an approval that nobody gave. Reading it does not consume the approval, and it
// proves nothing: only Redeem decides whether something may be issued.
func (a Approval) RequestID() string {
	if a.state == nil {
		return ""
	}
	return a.state.requestID
}

// newApproval records a yes. The request must have passed its check.
func newApproval(requestID string, request Request, approvedAt time.Time) Approval {
	return Approval{state: &approvalState{
		approvedAt: approvedAt,
		requestID:  requestID,
		sandboxID:  request.SandboxID,
		policy:     request.Policy,
		lifetime:   request.Lifetime,
	}}
}

// Redeem releases the content of the approval, at most once. The caller passes
// the sandbox ID derived from the token and the account that it has just read
// from AWS, never values from the approval or the request.
//
// It rejects an approval that nobody gave, that was used before, that is too
// old, or that belongs to another sandbox or account, and a policy that does
// not pass validation again. Every attempt consumes the approval, also a failed
// one: a mismatch means that something is wrong, and trying again must not help
// (FR-11).
func (a Approval) Redeem(sandboxID, account string) (Grant, error) {
	if a.state == nil {
		return Grant{}, errors.New("not an approval")
	}
	// This comes before all other checks. Of several parallel attempts, only one
	// gets past this line.
	if !a.state.consumed.CompareAndSwap(false, true) {
		return Grant{}, errors.New("the approval was already used")
	}
	if !within(a.state.approvedAt, time.Now(), redeemWindow) {
		return Grant{}, errors.New("the approval has expired")
	}
	if sandboxID != a.state.sandboxID {
		return Grant{}, errors.New("the approval belongs to another sandbox")
	}
	// Catches a switch of the AWS session after the yes (FR-10).
	if account != a.state.policy.Account() {
		return Grant{}, errors.New("the approval belongs to another account")
	}
	checked, err := revalidate(a.state.policy)
	if err != nil {
		return Grant{}, err
	}
	return Grant{
		requestID: a.state.requestID,
		sandboxID: a.state.sandboxID,
		policy:    checked,
		lifetime:  a.state.lifetime,
	}, nil
}

// revalidate runs the document of a policy through validation again, as FR-11
// requires. It rejects a policy that was never validated, and one whose
// document is not reproduced exactly: then it is unclear what was approved.
func revalidate(validated policy.Validated) (policy.Validated, error) {
	checked, err := policy.Validate([]byte(validated.Document()), validated.Account())
	if err != nil {
		return policy.Validated{}, fmt.Errorf("the policy is no longer valid: %w", err)
	}
	if checked.Document() != validated.Document() {
		return policy.Validated{}, errors.New("the policy changed when it was validated again")
	}
	return checked, nil
}

// within reports whether now is at most limit after start, and not before it.
func within(start, now time.Time, limit time.Duration) bool {
	wall := now.Round(0).Sub(start.Round(0)) // Round(0) removes the monotonic part.
	return bothWithin(now.Sub(start), wall, limit)
}

// bothWithin rejects if either clock objects. The monotonic clock cannot be set,
// but on Linux it stands still while the computer sleeps. The wall clock keeps
// running, but can be set back.
func bothWithin(monotonic, wall, limit time.Duration) bool {
	return monotonic >= 0 && monotonic <= limit && wall >= 0 && wall <= limit
}
