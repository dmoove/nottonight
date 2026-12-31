package main

import (
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/dmoove/nottonight/internal/approval"
)

// defaultPort is the port in the documentation and in the rule for sbx.
const defaultPort = 8765

const serveSynopsis = `usage: nottonight serve --profile <name> --account <ID> --sandbox <name> \
         --customer <name> --environment <name> --mounted <directory> [flags]
`

// settings are what the operator chose for this run. No request can change them.
type settings struct {
	profile, account               string
	sandbox, customer, environment string
	port                           int
	confirmation                   approval.Confirmation
	// auditDirectory is empty for the default location.
	auditDirectory string
	// mounted are all directories of the host that the sandbox can see.
	mounted []string
}

// parseServe reads the flags of serve. It has no effect.
//
// It rejects a missing flag, a port that does not exist, and an unknown way to
// confirm (FR-06). It names no default for customer, account or mounted directories:
// a wrong one would show the human the wrong customer (T7) or put the audit log
// within reach of the sandbox (FR-09).
func parseServe(arguments []string, stderr io.Writer) (settings, error) {
	var wanted settings
	flags := flag.NewFlagSet("serve", flag.ContinueOnError)
	flags.StringVar(&wanted.profile, "profile", "", "`name` of the AWS profile whose session is scoped down")
	flags.StringVar(&wanted.account, "account", "", "`ID` of the customer account")
	flags.StringVar(&wanted.sandbox, "sandbox", "", "`name` of the sandbox")
	flags.StringVar(&wanted.customer, "customer", "", "`name` of the customer, shown with every request")
	flags.StringVar(&wanted.environment, "environment", "", "`name` of the environment, shown with every request")
	flags.IntVar(&wanted.port, "port", defaultPort, "`port` on 127.0.0.1")
	confirm := flags.String("confirm", "code", "how to approve: `code|y`")
	flags.StringVar(&wanted.auditDirectory, "audit-dir", "", "`directory` of the audit log (default: application state of the user)")
	flags.Func("mounted", "`directory` of the host that the sandbox can see, repeat for each one", func(directory string) error {
		if directory == "" {
			return errors.New("--mounted is empty")
		}
		wanted.mounted = append(wanted.mounted, directory)
		return nil
	})
	if err := parseFlags(flags, serveSynopsis, arguments, stderr); err != nil {
		return settings{}, err
	}
	if err := wanted.check(); err != nil {
		return settings{}, err
	}
	confirmation, err := approval.ParseConfirmation(*confirm)
	if err != nil {
		return settings{}, fmt.Errorf("--confirm: %w", err)
	}
	wanted.confirmation = confirmation
	return wanted, nil
}

// check rejects missing settings. Whether they are right is checked by the packages
// that use them.
func (s settings) check() error {
	for _, field := range []struct{ name, value string }{
		{"profile", s.profile},
		{"account", s.account},
		{"sandbox", s.sandbox},
		{"customer", s.customer},
		{"environment", s.environment},
	} {
		if field.value == "" {
			return fmt.Errorf("--%s is missing", field.name)
		}
	}
	if len(s.mounted) == 0 {
		return errors.New("--mounted is missing, name every directory that the sandbox can see")
	}
	// The server checks this too, but only after the audit log has created a file.
	if s.port < 1 || s.port > 65535 {
		return fmt.Errorf("--port %d is not between 1 and 65535", s.port)
	}
	return nil
}
