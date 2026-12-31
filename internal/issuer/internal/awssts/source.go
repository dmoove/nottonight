package awssts

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/smithy-go/logging"
)

// HTTPClient sends requests to AWS.
type HTTPClient interface {
	Do(request *http.Request) (*http.Response, error)
}

// Source reads the session of one profile from the host. The SDK renews the
// session if the profile allows it, for example after "aws login".
type Source struct {
	config aws.Config
}

// Open loads a profile. It does not read the session yet. The client is for
// tests; with nil the SDK uses its own.
//
// It rejects an empty name, because the SDK would then take keys from the
// environment, and the operator would not notice that another session is used.
// It rejects a missing region, because GetScopedCredentials does not exist at
// the global endpoint of STS. The SDK takes the region from the profile or from
// AWS_REGION; unlike keys, a region cannot replace the session.
func Open(ctx context.Context, profile string, client HTTPClient) (*Source, error) {
	if profile == "" {
		return nil, errors.New("the name of the AWS profile is missing")
	}
	options := []func(*config.LoadOptions) error{
		// A profile that is named here wins over keys in the environment.
		config.WithSharedConfigProfile(profile),
		// The SDK writes warnings to standard error by default. While the broker
		// runs, only package approval may write to the terminal.
		config.WithLogger(logging.Nop{}),
	}
	if client != nil {
		options = append(options, config.WithHTTPClient(client))
	}
	loaded, err := config.LoadDefaultConfig(ctx, options...)
	if err != nil {
		return nil, fmt.Errorf("load AWS profile %q: %w", profile, err)
	}
	if loaded.Region == "" {
		return nil, fmt.Errorf("neither AWS profile %q nor AWS_REGION names a region", profile)
	}
	return &Source{config: loaded}, nil
}

// Session returns the credentials that are valid now as a fixed copy, and
// renews them before if necessary. It fails if there are none, for example
// because the operator has to log in again.
func (s *Source) Session(ctx context.Context) (*Session, error) {
	credentials, err := s.retrieve(ctx)
	if err != nil {
		return nil, newError("read the AWS session", err)
	}
	return newSession(s.config, credentials), nil
}

// retrieve returns the credentials of the SDK and makes sure that their expiry
// follows the wall clock.
//
// When the SDK renews a session from "aws login", it calculates the expiry from
// its own clock, including the monotonic part. That clock stands still on Linux
// while the computer sleeps. Afterwards the SDK would take an expired session for
// a valid one and not renew it, and every issuance would fail. The SDK has also
// written the session to the login file, and there the expiry is plain wall
// time. So it has to forget the session once and read it from the file.
func (s *Source) retrieve(ctx context.Context) (aws.Credentials, error) {
	credentials, err := s.config.Credentials.Retrieve(ctx)
	if err != nil || !isMonotonic(credentials.Expires) {
		return credentials, err
	}
	if cache, ok := s.config.Credentials.(*aws.CredentialsCache); ok {
		cache.Invalidate()
		if credentials, err = s.config.Credentials.Retrieve(ctx); err != nil {
			return aws.Credentials{}, err
		}
	}
	credentials.Expires = credentials.Expires.Round(0)
	return credentials, nil
}

// isMonotonic reports whether a time carries a monotonic part. Round(0) removes
// it, and only == sees the difference; Equal compares the moment.
func isMonotonic(moment time.Time) bool { return moment != moment.Round(0) }
