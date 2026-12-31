package issuer

import (
	"context"
	"time"

	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

// sessionSource reads the source session. It is an interface so that unit tests
// need no AWS, not to support other providers.
type sessionSource interface {
	// Session returns the credentials that are valid now as a fixed copy.
	Session(ctx context.Context) (session, error)
}

// session is one fixed set of source credentials. All calls use exactly these,
// even if the operator logs in to another account meanwhile. Otherwise the
// account check would say nothing about the credentials that issue (FR-10).
type session interface {
	// Expires returns the end of the session, and false if it is not known. It
	// must be wall time without a monotonic part, because the monotonic clock
	// stands still while the computer sleeps.
	Expires() (time.Time, bool)
	// Identity asks AWS who the session belongs to.
	Identity(ctx context.Context) (awssts.Identity, error)
	// Scope requests scoped credentials, at most once.
	Scope(ctx context.Context, order awssts.Order) (awssts.Issued, error)
}
