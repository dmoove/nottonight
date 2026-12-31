package awssts

import (
	"context"
	"errors"
	"math"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// Session is one fixed set of source credentials. It never renews them, so all
// of its calls are signed by the same session.
type Session struct {
	client  *sts.Client
	expires time.Time
	known   bool
}

func newSession(loaded aws.Config, credentials aws.Credentials) *Session {
	client := sts.NewFromConfig(loaded, func(options *sts.Options) {
		options.Credentials = aws.CredentialsProviderFunc(func(context.Context) (aws.Credentials, error) {
			return credentials, nil
		})
		// AWS_ENDPOINT_URL or endpoint_url in the profile would send the session
		// token to another host, which could also answer the account check. Nil
		// means the regional endpoint of AWS.
		options.BaseEndpoint = nil
	})
	return &Session{client: client, expires: credentials.Expires, known: credentials.CanExpire}
}

// Expires returns the end of the session in wall time, and false if it is not
// known, for example with permanent access keys.
func (s *Session) Expires() (time.Time, bool) { return s.expires, s.known }

// Identity asks AWS who the session belongs to. It issues nothing, so the SDK
// may repeat the call.
func (s *Session) Identity(ctx context.Context) (Identity, error) {
	const operation = "GetCallerIdentity"
	answer, err := s.client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return Identity{}, newError(operation, err)
	}
	return Identity{Account: aws.ToString(answer.Account), ARN: aws.ToString(answer.Arn)}, nil
}

// Scope requests scoped credentials. It sends the request only once: if just the
// answer got lost, a repetition would issue a second set (FR-08).
//
// It rejects a lifetime that does not fit into the request, because it would
// arrive as another number.
func (s *Session) Scope(ctx context.Context, order Order) (Issued, error) {
	const operation = "GetScopedCredentials"
	seconds := order.Lifetime / time.Second
	if seconds < 0 || seconds > math.MaxInt32 {
		return Issued{}, &Error{Operation: operation}
	}
	answer, err := s.client.GetScopedCredentials(ctx, &sts.GetScopedCredentialsInput{
		Policy: aws.String(order.Policy),
		// Always sent, also if it is zero. Without it, the credentials would live
		// as long as the session.
		DurationSeconds:          aws.Int32(int32(seconds)),
		ScopedSessionDescription: aws.String(order.Description),
	}, func(options *sts.Options) {
		options.Retryer = aws.NopRetryer{}
	})
	if err != nil {
		return Issued{}, newError(operation, err)
	}
	if answer.Credentials == nil {
		return Issued{}, nil
	}
	return Issued{
		AccessKeyID:     aws.ToString(answer.Credentials.AccessKeyId),
		SecretAccessKey: aws.ToString(answer.Credentials.SecretAccessKey),
		SessionToken:    aws.ToString(answer.Credentials.SessionToken),
		Expires:         aws.ToTime(answer.Credentials.Expiration),
	}, nil
}

// newError keeps only the error code of AWS and drops all messages.
func newError(operation string, err error) *Error {
	var answered smithy.APIError
	if errors.As(err, &answered) {
		return &Error{Operation: operation, Code: answered.ErrorCode()}
	}
	return &Error{Operation: operation}
}
