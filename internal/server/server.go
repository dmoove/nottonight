// Package server is the only way from a sandbox to the broker. It decides who is
// asking, keeps everybody else away from the terminal, and hands out credentials
// only at the end of the full path: policy, approval, audit log, issuer.
//
// All input is hostile. The identity of a caller comes from the token alone:
// requests of a sandbox arrive through a proxy on the host, so the source address
// says nothing. See FR-01, FR-02, FR-03, FR-07, FR-11 and T9 in docs/spec.md.
package server

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/issuer"
)

const (
	// localAddress is the only address that the server listens on (T9). It is not
	// a setting, so nobody can open the broker to a network.
	localAddress = "127.0.0.1"

	// maxHeaderBytes is enough for the token. Go adds 4 KiB to it.
	maxHeaderBytes = 8 << 10
	// maxContentBytes fits a policy and statements at their limits, also if every
	// character is escaped.
	maxContentBytes = 32 << 10
	// maxParallel limits requests with a valid token: one question and a few
	// baseline requests. It protects STS from a loop in the sandbox.
	maxParallel = 4
)

// limits are the times after which the server gives up. They are not constants so
// that tests do not have to wait.
type limits struct {
	// header and request limit how long header and whole request may take.
	header, request time.Duration
	// answer limits everything. After it, an answer no longer reaches the client.
	answer time.Duration
	// stop is how long open requests may take to end when the broker stops.
	stop time.Duration
}

// defaultLimits leave time for a request that arrives slowly (10 seconds), an
// answer of the human (2 minutes) and an issuance (20 seconds).
var defaultLimits = limits{
	header:  5 * time.Second,
	request: 10 * time.Second,
	answer:  3 * time.Minute,
	stop:    5 * time.Second,
}

// Config describes the one sandbox that a server is for (FR-01). All values come
// from the operator, none from a request.
type Config struct {
	// Port is the port on 127.0.0.1.
	Port int

	// SandboxID, Customer and Environment are names that the human recognizes in
	// the display. The token is bound to them.
	SandboxID   string
	Customer    string
	Environment string
	// Account must be the account that the issuer was opened with. With another
	// one no approval can be redeemed.
	Account string

	// Approver, Issuer and Audit are mandatory.
	Approver *approval.Approver
	Issuer   *issuer.Issuer
	Audit    AuditLog
}

// Server answers the requests of one sandbox. Only Listen creates one that works.
type Server struct {
	config   Config
	issuer   credentialIssuer
	listener net.Listener
	limits   limits

	// token recognizes the token, but does not contain it.
	token tokenHash
	// hosts are the permitted values of the Host header.
	hosts []string
	// slots holds one element per request in progress.
	slots chan struct{}
}

// Listen takes the port and creates the token of this run. The token is returned
// once and must only be given to the sandbox.
//
// It rejects an incomplete configuration, also one without an audit log: there is
// no default that would silently drop records. It fails if the port is taken and
// never uses another one, because the sandbox would then send its token to
// whoever has the port.
func Listen(config Config) (*Server, string, error) {
	if config.Port < 1 || config.Port > 65535 {
		return nil, "", fmt.Errorf("port %d is not between 1 and 65535", config.Port)
	}
	if config.Issuer == nil {
		return nil, "", errors.New("the issuer is missing")
	}
	return listen(config, awsIssuer{config.Issuer})
}

// listen is Listen with a replaceable issuer, so that tests need no AWS. It also
// accepts port 0, which means any free port.
func listen(config Config, credentialSource credentialIssuer) (*Server, string, error) {
	if err := config.check(); err != nil {
		return nil, "", err
	}
	// tcp4 matters: "tcp" could be extended to IPv6 without anybody noticing.
	listener, err := net.Listen("tcp4", net.JoinHostPort(localAddress, strconv.Itoa(config.Port)))
	if err != nil {
		return nil, "", fmt.Errorf("take the port: %w", err)
	}
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		return nil, "", errors.Join(fmt.Errorf("read the port: %w", err), listener.Close())
	}
	token, hash := newToken()
	return &Server{
		config:   config,
		issuer:   credentialSource,
		listener: listener,
		limits:   defaultLimits,
		token:    hash,
		hosts:    permittedHosts(port),
		slots:    make(chan struct{}, maxParallel),
	}, token, nil
}

// check rejects a configuration with a missing value.
func (c Config) check() error {
	for _, field := range []struct{ name, text string }{
		{"sandbox", c.SandboxID},
		{"customer", c.Customer},
		{"environment", c.Environment},
		{"account", c.Account},
	} {
		if strings.TrimSpace(field.text) == "" {
			return fmt.Errorf("the %s is missing", field.name)
		}
	}
	if c.Approver == nil {
		return errors.New("the approver is missing")
	}
	if c.Audit == nil {
		return errors.New("the audit log is missing")
	}
	return nil
}

// Serve answers requests until ctx ends. Then it accepts no new ones and cancels
// the open ones: a waiting question is denied, an issuance is refused. It can be
// called once.
func (s *Server) Serve(ctx context.Context) error {
	ctx, cancelRequests := context.WithCancel(ctx)
	defer cancelRequests()

	server := s.httpServer(ctx)
	ended := make(chan error, 1)
	go func() { ended <- server.Serve(s.listener) }()

	select {
	case err := <-ended:
		cancelRequests()
		return errors.Join(fmt.Errorf("accept requests: %w", err), server.Close())
	case <-ctx.Done():
	}
	// ctx has ended, but the open requests still get time to answer "no".
	grace, end := context.WithTimeout(context.WithoutCancel(ctx), s.limits.stop)
	defer end()
	err := server.Shutdown(grace)
	if err != nil {
		err = server.Close()
	}
	<-ended
	return err
}

// httpServer returns the HTTP server with all limits. The context of every
// request is derived from ctx.
func (s *Server) httpServer(ctx context.Context) *http.Server {
	server := &http.Server{
		Handler:           http.HandlerFunc(s.handle),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: s.limits.header,
		ReadTimeout:       s.limits.request,
		WriteTimeout:      s.limits.answer,
		MaxHeaderBytes:    maxHeaderBytes,
		// Otherwise Go answers "OPTIONS *" itself, without our checks.
		DisableGeneralOptionsHandler: true,
		// The default is standard error, which is the terminal of the operator. The
		// messages can contain text of the client, and only approval may write
		// there.
		ErrorLog: log.New(io.Discard, "", 0),
	}
	// One connection, one request: nothing of a request can reach the next one.
	server.SetKeepAlivesEnabled(false)
	return server
}
