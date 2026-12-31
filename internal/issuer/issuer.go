// Package issuer issues AWS credentials that are derived from the session of the
// operator. It is the only package that sees this session.
//
// There are two ways: Elevate needs an approval by a human, and Baseline always
// issues the same built-in read-only policy. Neither accepts a policy or a
// request. Every doubt is a refusal. See FR-02, FR-04, FR-08, FR-10 and FR-11 in
// docs/spec.md.
package issuer

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

const (
	// issueTimeout limits a whole issuance. It is shorter than the time in which
	// an approval can be redeemed.
	issueTimeout = 20 * time.Second

	// baselineLifetime is fixed. The AWS SDK renews a session from "aws login"
	// when less than 5 minutes are left, so a renewed one always lasts longer
	// than this. A longer lifetime would be refused again and again.
	baselineLifetime = 4 * time.Minute

	// maxLifetime is the upper limit of FR-08.
	maxLifetime = 15 * time.Minute
)

// Issuer issues credentials for one customer account. Only Open creates one that
// works. It can be used in parallel.
type Issuer struct {
	source  sessionSource
	account string
	// baseline is the policy document of the baseline credentials.
	baseline string
}

// newIssuer rejects a customer account that is not an account ID, and a session
// that cannot be read or belongs to another account. The broker must not start
// then (FR-01). The error is for the operator and names the problem.
func newIssuer(ctx context.Context, source sessionSource, account string) (*Issuer, error) {
	if !accountPattern.MatchString(account) {
		return nil, fmt.Errorf("account ID %q is not 12 digits", account)
	}
	baseline, err := baselineDocument(account)
	if err != nil {
		return nil, err
	}
	issuer := &Issuer{source: source, account: account, baseline: baseline}

	ctx, end := context.WithTimeout(ctx, issueTimeout)
	defer end()
	if _, _, refused := issuer.checkedSession(ctx); refused != nil {
		return nil, fmt.Errorf("check the AWS session: %s", refused.Detail)
	}
	return issuer, nil
}

// Elevate issues credentials for an approval, once, with exactly the policy and
// the lifetime that the human saw (FR-04, FR-11). The sandbox ID must come from
// the token of the caller, never from the request.
//
// It refuses if the session does not belong to the customer account or expires
// too soon, and if the approval cannot be redeemed. Every call consumes the
// approval, also if it fails before AWS is asked for credentials.
func (i *Issuer) Elevate(ctx context.Context, approved approval.Approval, sandboxID string) (Credentials, error) {
	ctx, end := context.WithTimeout(ctx, issueTimeout)
	defer end()

	current, account, refused := i.checkedSession(ctx)
	// This comes before the check of refused on purpose. After a failure the
	// account is empty and matches no approval, but the attempt still consumes
	// it. Otherwise the approval could be used once the failure is gone.
	grant, err := approved.Redeem(sandboxID, account)
	if refused != nil {
		return Credentials{}, refused
	}
	if err != nil {
		return Credentials{}, &Refused{Cause: CauseApproval, Detail: err.Error()}
	}
	return issue(ctx, current, awssts.Order{
		Policy:   grant.Policy().Document(),
		Lifetime: grant.Lifetime(),
		// The request ID comes from the broker. Nothing the agent wrote may get
		// into CloudTrail this way.
		Description: "nottonight elevate " + grant.RequestID(),
	})
}

// Baseline issues read-only credentials without an approval (FR-02). It takes no
// policy, account or lifetime, so that no caller can widen them.
//
// It refuses if the session does not belong to the customer account or expires
// too soon.
func (i *Issuer) Baseline(ctx context.Context) (Credentials, error) {
	ctx, end := context.WithTimeout(ctx, issueTimeout)
	defer end()

	current, _, refused := i.checkedSession(ctx)
	if refused != nil {
		return Credentials{}, refused
	}
	return issue(ctx, current, awssts.Order{
		Policy:      i.baseline,
		Lifetime:    baselineLifetime,
		Description: "nottonight baseline",
	})
}

// checkedSession reads the session once and asks AWS for its account (FR-10).
// The caller must issue with the returned session and not read another one: the
// operator may have logged in to a different account meanwhile.
//
// It refuses if the session cannot be read or does not belong to the customer
// account. The returned account is the one that AWS named, and empty after a
// refusal.
func (i *Issuer) checkedSession(ctx context.Context) (session, string, *Refused) {
	current, err := i.source.Session(ctx)
	if err != nil {
		return nil, "", refuse(ctx, CauseSession, `the AWS session cannot be read, log in again, for example with "aws login"`)
	}
	identity, err := current.Identity(ctx)
	if err != nil {
		return nil, "", refuse(ctx, CauseAccount, describe(err))
	}
	if err := checkIdentity(identity, i.account); err != nil {
		return nil, "", refuse(ctx, CauseAccount, err.Error())
	}
	return current, identity.Account, nil
}

// issue requests credentials from STS, at most once. The session must have
// passed checkedSession.
//
// It refuses if the session does not last long enough, if STS rejects the
// request or answers incompletely, and if nobody waits for the answer any more.
// It never tries again: STS may have issued credentials even if the answer got
// lost, and an approval is valid for one issuance (FR-08).
func issue(ctx context.Context, current session, order awssts.Order) (Credentials, error) {
	if err := checkLifetime(current, order.Lifetime); err != nil {
		return Credentials{}, refuse(ctx, CauseLifetime, err.Error())
	}
	if ctx.Err() != nil {
		return Credentials{}, refuse(ctx, CauseCancelled, "before credentials were requested")
	}
	issued, err := current.Scope(ctx, order)
	if err != nil {
		return Credentials{}, refuse(ctx, causeOf(err), describe(err))
	}
	if ctx.Err() != nil {
		return Credentials{}, refuse(ctx, CauseCancelled, "the answer came too late")
	}
	if issued.AccessKeyID == "" || issued.SecretAccessKey == "" || issued.SessionToken == "" || issued.Expires.IsZero() {
		return Credentials{}, &Refused{Cause: CauseResponse, Detail: "the answer of STS is incomplete"}
	}
	return newCredentials(issued.AccessKeyID, issued.SecretAccessKey, issued.SessionToken, issued.Expires), nil
}

// checkLifetime rejects a lifetime that does not fit into the session, also if
// the end of the session is not known. The lifetime is never shortened, because
// the human approved exactly this one (FR-08).
//
// It also rejects lifetimes that no approval can contain. A zero would be the
// worst: without a duration, STS returns credentials that live as long as the
// session.
func checkLifetime(current session, lifetime time.Duration) error {
	if lifetime < time.Second || lifetime > maxLifetime || lifetime%time.Second != 0 {
		return fmt.Errorf("the lifetime %s is not permitted", lifetime)
	}
	expires, known := current.Expires()
	if !known {
		return errors.New("the session does not say when it expires")
	}
	if remaining := time.Until(expires); remaining < lifetime {
		return fmt.Errorf("the session lasts %s, but %s are needed", remaining.Round(time.Second), lifetime)
	}
	return nil
}

// causeOf tells a session that is too short for STS from all other errors. The
// clock of STS counts, so this can happen although checkLifetime passed.
func causeOf(err error) Cause {
	var failed *awssts.Error
	if errors.As(err, &failed) && failed.Code == awssts.CodeSessionTooShort {
		return CauseLifetime
	}
	return CauseSTS
}
