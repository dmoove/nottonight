// Command nottonight is the broker on the host and its client in the sandbox.
//
//	serve    host: answers one sandbox and asks the human
//	creds    sandbox: prints baseline credentials for credential_process
//	elevate  sandbox: asks for permissions and runs one command with them
//
// This package connects the internal packages and decides nothing about
// permissions. See docs/spec.md and docs/architecture.md.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/dmoove/nottonight/internal/plaintext"
)

// Exit codes of the program itself. elevate has its own for a command that did not
// run, because all others can come from the command.
const (
	exitFailure = 1
	exitUsage   = 2
)

const usage = `usage: nottonight <command>

  serve    on the host: answer one sandbox and ask the human
  creds    in the sandbox: print read-only credentials for credential_process
  elevate  in the sandbox: ask for permissions and run one command with them

"nottonight <command> -h" shows the flags.`

// streams are the standard streams, so that tests can replace them.
type streams struct {
	stdin          io.Reader
	stdout, stderr io.Writer
}

func main() {
	os.Exit(run(os.Args[1:], streams{os.Stdin, os.Stdout, os.Stderr}))
}

// run starts the subcommand and returns the exit code. It rejects everything that
// is not exactly the name of one.
func run(arguments []string, std streams) int {
	name := ""
	if len(arguments) > 0 {
		name = arguments[0]
	}
	switch name {
	case "serve":
		return runServe(arguments[1:], std)
	case "creds":
		return runCreds(arguments[1:], std)
	case "elevate":
		return runElevate(arguments[1:], std)
	default:
		_, _ = fmt.Fprintln(std.stderr, usage)
		return exitUsage
	}
}

// parseFlags reads the flags of a subcommand. It rejects arguments that are left
// over: with "confirm y" instead of "--confirm y", somebody would believe that a
// setting has an effect.
//
// The synopsis is shown with -h. Package flag only knows the flags, so without it an
// agent would not learn what else belongs to the command.
func parseFlags(flags *flag.FlagSet, synopsis string, arguments []string, stderr io.Writer) error {
	flags.SetOutput(io.Discard) // report prints the error, once
	err := flags.Parse(arguments)
	if errors.Is(err, flag.ErrHelp) {
		flags.SetOutput(stderr)
		_, _ = fmt.Fprintln(stderr, synopsis)
		flags.PrintDefaults()
		return errors.New("nothing was done, these are the flags")
	}
	if err != nil {
		return err
	}
	if flags.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", flags.Arg(0))
	}
	return nil
}

// report prints an error, line by line. Parts of it can come from outside, so
// control characters are made visible (T5).
func report(stderr io.Writer, err error) {
	for line := range strings.SplitSeq(err.Error(), "\n") {
		// Nothing useful can be done if even this fails. The exit code remains.
		_, _ = fmt.Fprintf(stderr, "nottonight: %s\n", plaintext.Visible(line))
	}
}
