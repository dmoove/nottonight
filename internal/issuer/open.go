package issuer

import (
	"context"

	"github.com/dmoove/nottonight/internal/issuer/internal/awssts"
)

// Open loads the AWS profile of the operator and checks that its session belongs
// to the customer account. The broker must not start if it fails (FR-01).
//
// It rejects an unknown profile, one without a region, and a session that cannot
// be read or belongs to another account. The error is for the operator.
func Open(ctx context.Context, profile, account string) (*Issuer, error) {
	return open(ctx, profile, account, nil)
}

// open is Open with a replaceable HTTP client, so that tests need no network.
func open(ctx context.Context, profile, account string, client awssts.HTTPClient) (*Issuer, error) {
	source, err := awssts.Open(ctx, profile, client)
	if err != nil {
		return nil, err
	}
	return newIssuer(ctx, awsSource{source}, account)
}

// awsSource connects awssts with the interface of this package.
type awsSource struct{ source *awssts.Source }

// Session implements sessionSource. It returns no session together with an
// error; a nil pointer inside the interface would look like a real one.
func (a awsSource) Session(ctx context.Context) (session, error) {
	current, err := a.source.Session(ctx)
	if err != nil {
		return nil, err
	}
	return current, nil
}
