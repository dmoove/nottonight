package issuer

import (
	"context"
	"errors"

	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

// Cause says why nothing was issued. It is for the audit log and must not be
// sent to the agent.
type Cause string

// The causes of a refusal.
const (
	// CauseSession means that the source session could not be read, for example
	// because it has expired.
	CauseSession Cause = "session"
	// CauseAccount means that AWS did not confirm that the session belongs to
	// the customer account (FR-10).
	CauseAccount Cause = "account"
	// CauseApproval means that the approval could not be redeemed (FR-11).
	CauseApproval Cause = "approval"
	// CauseLifetime means that the session expires too soon (FR-08).
	CauseLifetime Cause = "lifetime"
	// CauseSTS means that STS rejected the request or did not answer.
	CauseSTS Cause = "sts"
	// CauseResponse means that the answer of STS was incomplete.
	CauseResponse Cause = "response"
	// CauseTimeout means that AWS took too long.
	CauseTimeout Cause = "timeout"
	// CauseCancelled means that the client gave up.
	CauseCancelled Cause = "cancelled"
)

// Refused is the error of every issuance that did not happen. Its text is always
// the same (FR-07), so it does not tell the agent the cause.
type Refused struct {
	// Cause is for the audit log only.
	Cause Cause
	// Detail explains the cause to the operator. It is a text of the broker, at
	// most with the error code of AWS, and never contains a message from AWS.
	Detail string
}

// Error implements error. It contains neither cause nor detail.
func (r *Refused) Error() string { return "Not tonight." }

// refuse returns the refusal for a step that failed. If the time is up or the
// client gave up, that is the cause, whatever error it led to.
func refuse(ctx context.Context, cause Cause, detail string) *Refused {
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		return &Refused{Cause: CauseTimeout, Detail: "AWS took too long: " + detail}
	case ctx.Err() != nil:
		return &Refused{Cause: CauseCancelled, Detail: "the client gave up"}
	default:
		return &Refused{Cause: cause, Detail: detail}
	}
}

// describe returns a text about a failed call that may be logged. Only awssts
// guarantees that its errors contain no message from AWS, so the text of any
// other error is dropped.
func describe(err error) string {
	var failed *awssts.Error
	if errors.As(err, &failed) {
		return failed.Error()
	}
	return "the call to AWS failed"
}
