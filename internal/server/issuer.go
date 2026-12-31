package server

import (
	"context"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/issuer"
)

// credentialIssuer issues credentials. It is an interface so that unit tests need
// no AWS, not to support other providers.
type credentialIssuer interface {
	// Baseline issues read-only credentials without an approval.
	Baseline(ctx context.Context) (credentials, error)
	// Elevate issues what the approval contains and consumes it in any case.
	Elevate(ctx context.Context, approved approval.Approval, sandboxID string) (credentials, error)
}

// credentials are issued credentials. The secrets are only available through
// their getters.
type credentials interface {
	AccessKeyID() string
	SecretAccessKey() string
	SessionToken() string
	Expires() time.Time
}

// awsIssuer connects package issuer with the interface of this package.
type awsIssuer struct{ issuer *issuer.Issuer }

// Baseline implements credentialIssuer. It returns no credentials together with
// an error.
func (a awsIssuer) Baseline(ctx context.Context) (credentials, error) {
	issued, err := a.issuer.Baseline(ctx)
	if err != nil {
		return nil, err
	}
	return issued, nil
}

// Elevate implements credentialIssuer. It returns no credentials together with
// an error.
func (a awsIssuer) Elevate(ctx context.Context, approved approval.Approval, sandboxID string) (credentials, error) {
	issued, err := a.issuer.Elevate(ctx, approved, sandboxID)
	if err != nil {
		return nil, err
	}
	return issued, nil
}
