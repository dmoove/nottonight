package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/audit"
	"github.com/dmoove/nottonight/internal/issuer"
	"github.com/dmoove/nottonight/internal/server"
)

// auditLog is what serve needs of the audit log.
type auditLog interface {
	server.AuditLog
	Broken() <-chan struct{}
	Err() error
	Path() string
	Close() error
}

// broker answers requests until ctx ends.
type broker interface {
	Serve(ctx context.Context) error
}

// host opens the parts of the broker. The functions are fields so that tests need
// neither AWS nor a terminal. Each one returns nothing usable with an error.
type host struct {
	openTerminal func() (approval.Terminal, error)
	openIssuer   func(ctx context.Context, profile, account string) (*issuer.Issuer, error)
	openAudit    func(config audit.Config) (auditLog, error)
	listen       func(config server.Config) (broker, string, error)
	silence      func() (release func(), err error)
}

// realHost returns the parts that a real run uses.
func realHost() host {
	return host{
		openTerminal: approval.OpenTerminal,
		openIssuer:   issuer.Open,
		// The wrappers only change the type. A nil pointer in an interface does not
		// matter, because the caller looks at the error first.
		openAudit: func(config audit.Config) (auditLog, error) { return audit.Open(config) },
		listen:    func(config server.Config) (broker, string, error) { return server.Listen(config) },
		silence:   silence,
	}
}

// runServe runs the broker with its real parts (FR-01).
func runServe(arguments []string, std streams) int { return realHost().run(arguments, std) }

// run returns 0 only if the operator stopped the broker. Errors go to the original standard error: before
// the first request nobody else uses it, and afterwards the approval display is no
// longer in use.
func (h host) run(arguments []string, std streams) int {
	wanted, err := parseServe(arguments, std.stderr)
	if err != nil {
		report(std.stderr, err)
		return exitUsage
	}
	if err := h.serveUntilSignal(wanted); err != nil {
		report(std.stderr, err)
		return exitFailure
	}
	return 0
}

// serveUntilSignal stops the broker at Ctrl+C, and when the system or the closed
// terminal ends the program. A second signal ends the program at once, in case the
// broker hangs.
func (h host) serveUntilSignal(wanted settings) error {
	ctx, restoreSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer restoreSignals()
	context.AfterFunc(ctx, restoreSignals)
	return h.serve(ctx, wanted)
}

// serve opens terminal, issuer and audit log, in this order, and then answers
// requests. It returns nil only if ctx ended the run.
//
// It does not start if one of them fails (FR-01, FR-07, FR-09). The audit log comes
// last, because it creates a file that nobody deletes: an expired login is the most
// frequent failure and should leave nothing behind.
func (h host) serve(ctx context.Context, wanted settings) error {
	terminal, err := h.openTerminal()
	if err != nil {
		return err
	}
	source, err := h.openIssuer(ctx, wanted.profile, wanted.account)
	if err != nil {
		return err
	}
	records, err := h.openAudit(audit.Config{Directory: wanted.auditDirectory, Mounted: wanted.mounted})
	if err != nil {
		return err
	}
	err = h.serveWith(ctx, wanted, terminal, source, records)
	// The log is closed after the last request, so that its outcome is recorded.
	return errors.Join(err, records.Close())
}

// serveWith takes the port, shows the setup lines and answers requests.
//
// It answers nothing if a step fails. The port is then closed by the end of the
// program; until that, nobody gets an answer.
func (h host) serveWith(ctx context.Context, wanted settings, terminal approval.Terminal, source *issuer.Issuer, records auditLog) error {
	listening, token, err := h.listen(server.Config{
		Port:        wanted.port,
		SandboxID:   wanted.sandbox,
		Customer:    wanted.customer,
		Environment: wanted.environment,
		// The same account that the issuer has checked (FR-10).
		Account: wanted.account,
		// There is one approver per run, because it remembers the used codes.
		Approver: approval.NewApprover(terminal, wanted.confirmation),
		Issuer:   source,
		Audit:    records,
	})
	if err != nil {
		return err
	}
	// Until here, a helper program of the AWS profile may talk to the operator.
	release, err := h.silence()
	if err != nil {
		return err
	}
	defer release()
	if err := showSetup(terminal, wanted, records.Path(), token); err != nil {
		return err
	}
	return answerRequests(ctx, listening, records)
}

// answerRequests runs the broker until ctx ends or the audit log breaks. Without a
// log nothing can be issued any more (FR-09), and only this message says why.
//
// The error of the log is read here, before anybody closes the log: closing sets an
// error too. It is reported also if ctx ended at the same time.
func answerRequests(ctx context.Context, listening broker, records auditLog) error {
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	go func() {
		select {
		case <-records.Broken():
			stop()
		case <-ctx.Done():
		}
	}()
	err := listening.Serve(ctx)
	return errors.Join(records.Err(), err)
}
