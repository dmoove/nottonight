package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"syscall"

	"github.com/dmoove/nottonight/internal/client"
)

// exitNotRun says that the command did not run. docker and sbx use the same code.
const exitNotRun = 125

// runElevate asks for permissions and runs one command with them (FR-03).
//
// Nothing runs unless the broker handed out complete credentials for exactly this
// command. After a yes, all output and the exit code come from the command.
func runElevate(arguments []string, std streams) int {
	wanted, err := parseElevate(arguments, std.stderr)
	if err != nil {
		report(std.stderr, err)
		return exitNotRun
	}
	broker, err := client.New(os.Getenv)
	if err != nil {
		report(std.stderr, err)
		return exitNotRun
	}
	// There is one channel for the whole time, so that no signal can get lost
	// between the question and the start of the command.
	signals := make(chan os.Signal, 8)
	signal.Notify(signals, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(signals)

	credentials, err := awaitCredentials(broker, wanted.request, signals)
	if err != nil {
		report(std.stderr, err)
		return exitNotRun
	}
	return runCommand(wanted.command, credentials, signals, std)
}

// errInterrupted ends elevate before the command runs.
var errInterrupted = errors.New("interrupted, the command does not run")

// outcome is how the request ended.
type outcome struct {
	credentials client.Credentials
	err         error
}

// awaitCredentials sends the request and waits for the human. A signal closes the
// connection, which ends the question in the broker.
func awaitCredentials(broker *client.Broker, request client.Request, signals <-chan os.Signal) (client.Credentials, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	answered := make(chan outcome, 1)
	go func() {
		credentials, err := broker.Elevate(ctx, request)
		answered <- outcome{credentials, err}
	}()

	select {
	case <-signals:
		cancel()
		<-answered // The connection is closed now.
		return client.Credentials{}, errInterrupted
	case answer := <-answered:
		return answer.unlessInterrupted(signals)
	}
}

// unlessInterrupted returns the outcome. It rejects credentials that arrive together
// with a signal: whoever interrupts does not expect the command to run. The check is
// needed because select picks at random if both have happened.
func (o outcome) unlessInterrupted(signals <-chan os.Signal) (client.Credentials, error) {
	if len(signals) > 0 {
		return client.Credentials{}, errInterrupted
	}
	return o.credentials, o.err
}
