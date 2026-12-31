package main

import (
	"context"
	"flag"
	"fmt"
	"os"

	"github.com/dmoove/nottonight/internal/client"
)

const credsSynopsis = `usage: nottonight creds

Prints read-only credentials for credential_process. Takes no flags.`

// runCreds prints baseline credentials in the format of credential_process
// (FR-02).
//
// Standard output gets either the complete credentials or nothing, because an AWS
// tool reads it. It rejects all arguments: the baseline cannot be changed.
func runCreds(arguments []string, std streams) int {
	if err := printCredentials(arguments, std); err != nil {
		report(std.stderr, err)
		return exitFailure
	}
	return 0
}

// printCredentials asks the broker and writes its answer with a single write.
func printCredentials(arguments []string, std streams) error {
	if err := parseFlags(flag.NewFlagSet("creds", flag.ContinueOnError), credsSynopsis, arguments, std.stderr); err != nil {
		return err
	}
	broker, err := client.New(os.Getenv)
	if err != nil {
		return err
	}
	// Nobody waits for a human here, so an interruption may simply end the program.
	credentials, err := broker.Baseline(context.Background())
	if err != nil {
		return err
	}
	if _, err := std.stdout.Write(credentials.ProcessJSON()); err != nil {
		return fmt.Errorf("write the credentials: %w", err)
	}
	return nil
}
