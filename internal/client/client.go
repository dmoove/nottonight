// Package client is the side of the sandbox: it asks the broker for credentials
// and checks the answer.
//
// It protects nobody against the sandbox, which can read the token and talk to
// the broker without this package. It prevents mistakes: a token that goes to
// somebody else, a command that runs although nobody approved it, and secrets in
// an output. Every doubt is therefore an error without credentials. See FR-02 and
// FR-03 in docs/spec.md.
package client

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

const (
	// maxAnswerBytes is far more than credentials need. The limit exists because
	// anybody could answer in place of the broker.
	maxAnswerBytes = 64 << 10

	// baselineLimit is longer than the 20 seconds of an issuance. It is shorter
	// than the minute that the AWS SDK waits for a credential_process, so that the
	// caller gets our error.
	baselineLimit = 40 * time.Second
	// elevateLimit is longer than the 3 minutes after which the broker gives up.
	// The human has 2 minutes of them. The broker decides how a request ends. The
	// reserve is needed: the clock of a sandbox was measured up to 9% too fast.
	elevateLimit = 3*time.Minute + 30*time.Second
)

// Request is what the sandbox asks a human for (FR-03).
type Request struct {
	// Policy is sent as it is. Only the broker interprets it.
	Policy []byte
	Goal   string
	Reason string
	// Command must be the text of exactly the command that will run.
	Command string
	// LifetimeSeconds is nil if the broker decides.
	LifetimeSeconds *int64
}

// elevateContent is the content of an elevate request, as the broker expects it.
type elevateContent struct {
	Policy          jsontext.Value `json:"policy"`
	Goal            string         `json:"goal"`
	Reason          string         `json:"reason"`
	Command         string         `json:"command"`
	LifetimeSeconds *int64         `json:"lifetime_seconds,omitzero"`
}

// Broker sends requests to the broker on the host. Only New creates one that
// works.
type Broker struct {
	address string
	token   string
	http    *http.Client
	// The limits are fields so that tests do not have to wait.
	baselineLimit, elevateLimit time.Duration
}

// New reads address and token of the broker from the environment.
//
// It rejects a missing token, and every address that is not one of the names of
// the broker with a port: the token would otherwise go to somebody else. The
// error names the variable but never its value, because the operator could have
// mixed up the two.
func New(getenv func(string) string) (*Broker, error) {
	address, token := getenv(URLVariable), getenv(TokenVariable)
	if err := checkAddress(address); err != nil {
		return nil, err
	}
	if err := checkToken(token); err != nil {
		return nil, err
	}
	return &Broker{
		address:       address,
		token:         token,
		http:          newHTTPClient(),
		baselineLimit: baselineLimit,
		elevateLimit:  elevateLimit,
	}, nil
}

// newHTTPClient returns a client that sends every request once, to one address.
func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			// The sandbox reaches the host through the proxy of sbx.
			Proxy: http.ProxyFromEnvironment,
			// Go only repeats a POST on a connection that was used before.
			DisableKeepAlives: true,
			// The limit for the size then counts what really arrives.
			DisableCompression:     true,
			MaxResponseHeaderBytes: maxAnswerBytes,
		},
		// The broker never redirects. Whoever does wants the token or the policy.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// Baseline asks for read-only credentials (FR-02).
func (b *Broker) Baseline(ctx context.Context) (Credentials, error) {
	return b.ask(ctx, "/v1/baseline", nil, b.baselineLimit)
}

// Elevate asks for the permissions of a policy and waits for the human (FR-03).
// If ctx ends, the connection is closed, and with it the question.
//
// It rejects a missing policy, one that is no JSON or has duplicate keys, and a
// text that is not valid UTF-8. Replacing faulty characters would show the human
// another command than the one that runs.
func (b *Broker) Elevate(ctx context.Context, request Request) (Credentials, error) {
	if len(request.Policy) == 0 {
		// It would be encoded as null.
		return Credentials{}, errors.New("the policy is empty")
	}
	content, err := json.Marshal(elevateContent{
		Policy:          jsontext.Value(request.Policy),
		Goal:            request.Goal,
		Reason:          request.Reason,
		Command:         request.Command,
		LifetimeSeconds: request.LifetimeSeconds,
	})
	if err != nil {
		return Credentials{}, fmt.Errorf("the request cannot be encoded: %w", err)
	}
	return b.ask(ctx, "/v1/elevate", content, b.elevateLimit)
}

// ask sends one request and never repeats it: each elevate request is a question
// to the human. It returns credentials only for status 200 and a complete answer.
func (b *Broker) ask(ctx context.Context, path string, content []byte, limit time.Duration) (Credentials, error) {
	ctx, end := context.WithTimeout(ctx, limit)
	defer end()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, b.address+path, bytes.NewReader(content))
	if err != nil {
		return Credentials{}, errors.New("the request to the broker cannot be created")
	}
	request.Header.Set("Authorization", "Bearer "+b.token)
	response, err := b.http.Do(request)
	if err != nil {
		return Credentials{}, fmt.Errorf("the broker cannot be reached: %w", withoutAddress(err))
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return Credentials{}, problemOf(response)
	}
	// One byte more than permitted shows that the answer is too large.
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAnswerBytes+1))
	if err != nil {
		return Credentials{}, fmt.Errorf("the answer did not arrive completely: %w", withoutAddress(err))
	}
	if len(body) > maxAnswerBytes {
		return Credentials{}, errors.New("the answer is too large to be from the broker")
	}
	return readCredentials(body)
}

// withoutAddress removes the address that package http adds to its errors.
func withoutAddress(err error) error {
	var failed *url.Error
	if errors.As(err, &failed) {
		return failed.Err
	}
	return err
}
