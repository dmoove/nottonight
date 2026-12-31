package main

import (
	"strings"
	"testing"
)

// An agent learns the commands from their help alone.
func TestHelpShowsTheWholeCommand(t *testing.T) {
	for name, expected := range map[string][]string{
		"serve": {"usage: nottonight serve ", "--profile", "--account", "--sandbox", "--customer", "--environment", "--mounted", "-confirm"},
		"creds": {"usage: nottonight creds\n"},
		"elevate": {
			"usage: nottonight elevate --policy <file> --goal <text> --reason <text> [--lifetime <duration>] -- <command>\n",
			"-lifetime", "nottonight elevate --policy req.json",
		},
	} {
		s := newSandbox(t, "echo", mustNotBeAsked(t))
		if code := s.run(name, "-h"); code == 0 || s.stdout.Len() != 0 {
			t.Errorf("%s: exit code %d, output %q", name, code, s.stdout.String())
		}
		for _, text := range expected {
			if !strings.Contains(s.stderr.String(), text) {
				t.Errorf("%s: %q is missing in %s", name, text, s.stderr.String())
			}
		}
	}
}
