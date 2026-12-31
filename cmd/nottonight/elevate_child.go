package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"

	"github.com/dmoove/nottonight/internal/client"
)

// otherCredentials are the variables from which AWS tools take credentials. An
// approved command must not see any of them: some win over the approved credentials,
// and the command would run with other permissions than those that were approved.
//
// A variable that is missing here gives nobody more permissions, because the sandbox
// had its value before.
var otherCredentials = []string{
	// Profiles, such as the one with the baseline credentials.
	"AWS_PROFILE", "AWS_DEFAULT_PROFILE",
	// Keys of an earlier run. The first three are set again afterwards.
	"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CREDENTIAL_EXPIRATION",
	// Old names. botocore looks at AWS_SECURITY_TOKEN before AWS_SESSION_TOKEN.
	"AWS_ACCESS_KEY", "AWS_SECRET_KEY", "AWS_SECURITY_TOKEN", "AWS_CREDENTIAL_FILE",
	// Roles that a tool assumes with a token file.
	"AWS_ROLE_ARN", "AWS_ROLE_SESSION_NAME", "AWS_WEB_IDENTITY_TOKEN_FILE",
	// Endpoints that hand out credentials in containers.
	"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
	"AWS_CONTAINER_AUTHORIZATION_TOKEN", "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
}

// otherPrefixes start the names of variables with a token for a single service,
// such as AWS_BEARER_TOKEN_BEDROCK. The service then ignores the keys.
var otherPrefixes = []string{"AWS_BEARER_TOKEN_"}

// commandEnvironment removes all other credentials and adds the approved ones.
// Everything else, such as AWS_REGION, stays as it is.
func commandEnvironment(environment []string, credentials client.Credentials) []string {
	kept := slices.DeleteFunc(slices.Clone(environment), func(setting string) bool {
		name, _, _ := strings.Cut(setting, "=")
		return holdsCredentials(name)
	})
	return append(kept, credentials.Environment()...)
}

// holdsCredentials ignores upper and lower case, because Windows does.
func holdsCredentials(name string) bool {
	upper := strings.ToUpper(name)
	return slices.Contains(otherCredentials, upper) ||
		slices.ContainsFunc(otherPrefixes, func(prefix string) bool { return strings.HasPrefix(upper, prefix) })
}

// runCommand runs the approved command and returns the exit code for the caller. The
// credentials exist only in the environment of the command: arguments are visible to
// others, and files stay behind.
func runCommand(command *exec.Cmd, credentials client.Credentials, signals <-chan os.Signal, std streams) int {
	command.Env = commandEnvironment(os.Environ(), credentials)
	command.Stdin, command.Stdout, command.Stderr = std.stdin, std.stdout, std.stderr
	if err := command.Start(); err != nil {
		report(std.stderr, fmt.Errorf("start the command: %w", err))
		return exitNotRun
	}
	ended := make(chan error, 1)
	go func() { ended <- command.Wait() }()
	for {
		select {
		case received := <-signals:
			passOn(command.Process, received)
		case err := <-ended:
			return exitCodeOf(err)
		}
	}
}

// passOn sends a signal to the command, so that it does not keep running with its
// credentials when somebody ends elevate.
//
// Ctrl+C is not passed on: the terminal sends it to the command as well, and many
// programs take the second one as an order to stop without cleaning up.
func passOn(process *os.Process, received os.Signal) {
	if received == os.Interrupt {
		return
	}
	// It fails if the command has just ended, and that is fine.
	_ = process.Signal(received)
}

// exitCodeOf returns the exit code of the command, or 128 plus the number of the
// signal that ended it, as shells do. An unknown result is never a success.
func exitCodeOf(err error) int {
	if err == nil {
		return 0
	}
	var failed *exec.ExitError
	if !errors.As(err, &failed) {
		return exitFailure
	}
	if status, ok := failed.Sys().(syscall.WaitStatus); ok && status.Signaled() {
		return 128 + int(status.Signal())
	}
	return failed.ExitCode()
}
