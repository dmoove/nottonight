package awssts

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/aws/smithy-go/logging"
)

func TestErrorsContainNoMessage(t *testing.T) {
	for name, test := range map[string]struct {
		internet *fakeInternet
		code     string
	}{
		"denied":    {&fakeInternet{status: 403, body: deniedAnswer}, "AccessDenied"},
		"too short": {&fakeInternet{status: 400, body: tooShortAnswer}, CodeSessionTooShort},
		"no answer": {&fakeInternet{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			prepareHost(t, 10*time.Minute)
			_, err := openSession(t, "login", test.internet).Scope(t.Context(), order)
			var failed *Error
			if !errors.As(err, &failed) {
				t.Fatalf("unexpected error %v", err)
			}
			if failed.Code != test.code {
				t.Errorf("code is %q, want %q", failed.Code, test.code)
			}
			for _, secret := range []string{"arn:", "111122223333", "amazonaws", "authorized"} {
				if strings.Contains(err.Error(), secret) {
					t.Errorf("the error contains %q: %s", secret, err)
				}
			}
		})
	}
}

// TestNothingIsWrittenToTheTerminal: only package approval may write there. A
// renewal that fails is a case in which the SDK writes a warning.
func TestNothingIsWrittenToTheTerminal(t *testing.T) {
	prepareHost(t, 90*time.Second)
	file, err := os.CreateTemp(t.TempDir(), "stderr")
	if err != nil {
		t.Fatal(err)
	}
	original := os.Stderr
	os.Stderr = file
	defer func() { os.Stderr = original }()

	source := openProfile(t, "login", &fakeInternet{})
	if _, silent := source.config.Logger.(logging.Nop); !silent {
		t.Errorf("the SDK logs with %T", source.config.Logger)
	}
	for range 2 { // the second time the SDK tries to renew the session
		current, err := source.Session(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = current.Scope(t.Context(), order)
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	written, err := io.ReadAll(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if len(written) != 0 {
		t.Errorf("written to standard error: %s", written)
	}
}

func TestIssuedDoesNotPrintSecrets(t *testing.T) {
	issued := Issued{AccessKeyID: "KEYID", SecretAccessKey: "SECRET-VALUE", SessionToken: "TOKEN-VALUE"}
	encoded, err := json.Marshal(issued)
	if err != nil {
		t.Fatal(err)
	}
	var logged bytes.Buffer
	slog.New(slog.NewJSONHandler(&logged, nil)).Info("issued", "answer", issued)
	slog.New(slog.NewTextHandler(&logged, nil)).Info("issued", "answer", issued)
	outputs := []string{string(encoded), logged.String()}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
		outputs = append(outputs, fmt.Sprintf(verb, issued), fmt.Sprintf(verb, &issued), fmt.Sprintf(verb, []Issued{issued}))
	}
	for _, output := range outputs {
		if strings.Contains(output, "SECRET-VALUE") || strings.Contains(output, "TOKEN-VALUE") {
			t.Errorf("a secret is shown: %s", output)
		}
	}
}
