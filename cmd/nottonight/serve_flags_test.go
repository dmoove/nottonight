package main

import (
	"io"
	"slices"
	"strings"
	"testing"

	"github.com/dmoove/nottonight/internal/approval"
)

// mandatoryFlags are the flags without a default, with a value each.
func mandatoryFlags() [][]string {
	return [][]string{
		{"--profile", "acme"}, {"--account", "111122223333"}, {"--sandbox", "acme-1"},
		{"--customer", "Acme"}, {"--environment", "test"}, {"--mounted", "/work"},
	}
}

func TestServeDefaults(t *testing.T) {
	wanted, err := parseServe(slices.Concat(mandatoryFlags()...), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if wanted.port != 8765 || wanted.confirmation != approval.ConfirmWithCode || wanted.auditDirectory != "" {
		t.Errorf("unexpected defaults: %+v", wanted)
	}
	if wanted.profile != "acme" || wanted.account != "111122223333" || wanted.sandbox != "acme-1" ||
		wanted.customer != "Acme" || wanted.environment != "test" || !slices.Equal(wanted.mounted, []string{"/work"}) {
		t.Errorf("unexpected settings: %+v", wanted)
	}
}

func TestServeAcceptsAllFlags(t *testing.T) {
	wanted, err := parseServe(slices.Concat(slices.Concat(mandatoryFlags()...),
		[]string{"--port", "9000", "--confirm", "y", "--audit-dir", "/logs", "--mounted", "/data", "--mounted", "/docs"}), io.Discard)
	if err != nil {
		t.Fatal(err)
	}
	if wanted.port != 9000 || wanted.confirmation != approval.ConfirmWithY || wanted.auditDirectory != "/logs" ||
		!slices.Equal(wanted.mounted, []string{"/work", "/data", "/docs"}) {
		t.Errorf("unexpected settings: %+v", wanted)
	}
}

func TestServeNamesAMissingFlag(t *testing.T) {
	for index, missing := range mandatoryFlags() {
		rest := slices.Delete(mandatoryFlags(), index, index+1)
		for _, arguments := range [][]string{slices.Concat(rest...), append(slices.Concat(rest...), missing[0], "")} {
			_, err := parseServe(arguments, io.Discard)
			if err == nil || !strings.Contains(err.Error(), missing[0]) {
				t.Errorf("%s: %v", missing[0], err)
			}
		}
	}
}

func TestServeRejectsFaultySettings(t *testing.T) {
	// No other source can choose the weaker confirmation.
	t.Setenv("NOTTONIGHT_CONFIRM", "y")
	for _, extra := range [][]string{
		{"--confirm", "Y"}, {"--confirm", "yes"}, {"--confirm", ""}, {"--confirm", "none"}, {"--confirm", " y"}, {"--confirm"},
		{"confirm", "y"}, {"--", "--confirm", "y"},
		{"--port", "0"}, {"--port", "65536"}, {"--port", "-1"}, {"--port", "http"},
		{"--token", "x"}, {"--address", "0.0.0.0"}, {"-h"},
	} {
		if wanted, err := parseServe(append(slices.Concat(mandatoryFlags()...), extra...), io.Discard); err == nil {
			t.Errorf("%q: accepted as %+v", extra, wanted)
		}
	}
}

func TestServeWithFaultyFlagsEndsWithTheUsageCode(t *testing.T) {
	var stderr strings.Builder
	if code := run([]string{"serve"}, streams{nil, io.Discard, &stderr}); code != 2 || stderr.Len() == 0 {
		t.Errorf("exit code %d, errors %q", code, stderr.String())
	}
}
