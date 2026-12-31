package main

import (
	"fmt"
	"io"

	"github.com/dmoove/nottonight/internal/client"
)

// showSetup shows how to connect the sandbox. It must be called once, before the
// first request is answered: only then can the text not mix with a question.
//
// The terminal is the only place for the token. Standard output could be redirected
// into a file. The lines are for a shell in the sandbox: a command for the host that
// contains the token would end up in its shell history.
//
// It fails if the text was not shown completely.
func showSetup(terminal io.Writer, wanted settings, auditPath, token string) error {
	text := fmt.Sprintf(`Sandbox %s, customer %s, environment %s, account %s
Audit log: %s

Run this in the sandbox. The token is shown only once:
  export %s=http://host.docker.internal:%d
  export %s=%s

Requests appear below. Ctrl+C stops the broker.
`,
		wanted.sandbox, wanted.customer, wanted.environment, wanted.account,
		auditPath,
		client.URLVariable, wanted.port,
		client.TokenVariable, token)
	written, err := io.WriteString(terminal, text)
	if err == nil && written != len(text) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("show the setup of the sandbox: %w", err)
	}
	return nil
}
