package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"slices"
	"time"

	"github.com/dmoove/nottonight/internal/client"
)

// maxPolicyBytes is the limit of the broker for a whole request. A policy that is
// permitted is much smaller.
const maxPolicyBytes = 32 << 10

const elevateSynopsis = `usage: nottonight elevate --policy <file> --goal <text> --reason <text> [--lifetime <duration>] -- <command>

Asks a human for the permissions of the policy. After a yes it runs the command once
with them, otherwise nothing runs and the exit code is 125. The human has two minutes,
so allow at least four for this call.

  nottonight elevate --policy req.json --goal "Upload the report" \
    --reason "Baseline is read-only" -- aws s3 cp report.csv s3://bucket/report.csv
`

// elevation is what the caller wants: a request, and the command that runs with the
// credentials.
type elevation struct {
	request client.Request
	command *exec.Cmd
}

// parseElevate reads flags and command. It has no effect, and it sends nothing.
//
// It rejects a request with a missing part (FR-03), a command that does not exist,
// and a policy file that cannot be read. The human would otherwise be asked for
// nothing.
func parseElevate(arguments []string, stderr io.Writer) (elevation, error) {
	// The dashes are looked for before package flag sees them. It would accept a
	// command without them, and take them as the value of a flag.
	dashes := slices.Index(arguments, "--")
	flagArguments, words := arguments, []string(nil)
	if dashes >= 0 {
		flagArguments, words = arguments[:dashes], arguments[dashes+1:]
	}
	request, err := parseRequest(flagArguments, stderr)
	if err != nil {
		return elevation{}, err
	}
	if len(words) == 0 {
		return elevation{}, errors.New(`the command is missing, it comes last: -- <command>`)
	}
	if request.Command, err = describeCommand(words); err != nil {
		return elevation{}, err
	}
	// exec.Command alone would not check a program that is given with its path. It
	// also fails if the program was only found in the current directory.
	program, err := exec.LookPath(words[0])
	if err != nil {
		return elevation{}, fmt.Errorf("find the command: %w", err)
	}
	command := exec.Command(program, words[1:]...) //nolint:gosec // running the command of the caller is the purpose of elevate
	command.Args[0] = words[0]                     // The program sees the name that the human saw.
	return elevation{request: request, command: command}, nil
}

// parseRequest reads the flags and the policy file. It rejects missing flags. What
// the texts and the policy contain is checked by the broker.
func parseRequest(arguments []string, stderr io.Writer) (client.Request, error) {
	flags := flag.NewFlagSet("elevate", flag.ContinueOnError)
	policy := flags.String("policy", "", "`file` with the IAM policy that is requested")
	goal := flags.String("goal", "", "`text`: what you want to achieve")
	reason := flags.String("reason", "", "`text`: why this needs the permissions")
	var lifetime *int64
	flags.Func("lifetime", "`duration` of the credentials, such as 90s or 5m (default: the broker decides)", func(value string) error {
		seconds, err := parseLifetime(value)
		lifetime = &seconds
		return err
	})
	if err := parseFlags(flags, elevateSynopsis, arguments, stderr); err != nil {
		return client.Request{}, err
	}
	for _, field := range []struct{ name, value string }{
		{"policy", *policy}, {"goal", *goal}, {"reason", *reason},
	} {
		if field.value == "" {
			return client.Request{}, fmt.Errorf("--%s is missing", field.name)
		}
	}
	content, err := readPolicy(*policy)
	if err != nil {
		return client.Request{}, fmt.Errorf("read the policy: %w", err)
	}
	return client.Request{Policy: content, Goal: *goal, Reason: *reason, LifetimeSeconds: lifetime}, nil
}

// parseLifetime rejects fractions of a second, because they cannot be sent and must
// not be rounded (FR-08). Zero and negative values are passed on: the broker rejects
// them, and dropping them would silently lead to its default.
func parseLifetime(value string) (int64, error) {
	lifetime, err := time.ParseDuration(value)
	if err != nil {
		return 0, errors.New("use a duration such as 90s or 5m")
	}
	if lifetime%time.Second != 0 {
		return 0, errors.New("use whole seconds")
	}
	return int64(lifetime / time.Second), nil
}

// readPolicy reads the file once. It rejects a file that is larger than any request
// may be.
func readPolicy(path string) ([]byte, error) {
	file, err := os.Open(path) //nolint:gosec // the caller names the file and has the same rights
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	content, err := io.ReadAll(io.LimitReader(file, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(content) > maxPolicyBytes {
		return nil, fmt.Errorf("the file is larger than %d bytes", maxPolicyBytes)
	}
	return content, nil
}
