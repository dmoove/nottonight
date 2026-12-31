package issuer

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

const (
	secretKey = "SECRET-KEY-VALUE"
	token     = "SESSION-TOKEN-VALUE"
)

func assertNoSecret(t *testing.T, how, output string) {
	t.Helper()
	// Some verbs print text as hexadecimal numbers, so look for those too.
	for _, secret := range []string{secretKey, token} {
		for _, form := range []string{secret, fmt.Sprintf("%x", secret), fmt.Sprintf("%X", secret), fmt.Sprintf("% x", secret)} {
			if strings.Contains(output, form) {
				t.Errorf("%s shows a secret: %s", how, output)
			}
		}
	}
}

func TestCredentialsDoNotPrintSecrets(t *testing.T) {
	credentials := newCredentials("KEYID", secretKey, token, time.Now())
	type exported struct{ Credentials Credentials }
	type unexported struct{ credentials Credentials }
	values := map[string]any{
		"value":            credentials,
		"pointer":          &credentials,
		"exported field":   exported{credentials},
		"unexported field": unexported{credentials},
		"slice":            []Credentials{credentials},
		"map":              map[string]Credentials{"a": credentials},
	}
	for name, value := range values {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "% x", "%d"} {
			assertNoSecret(t, name+" with "+verb, fmt.Sprintf(verb, value))
		}
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		assertNoSecret(t, name+" as JSON", string(encoded))
		var output bytes.Buffer
		slog.New(slog.NewTextHandler(&output, nil)).Info("issued", "credentials", value)
		slog.New(slog.NewJSONHandler(&output, nil)).Info("issued", "credentials", value)
		assertNoSecret(t, name+" in a log", output.String())
	}
}

func TestCredentialsReturnWhatWasIssued(t *testing.T) {
	expires := time.Now()
	credentials := newCredentials("KEYID", secretKey, token, expires)
	if credentials.AccessKeyID() != "KEYID" || credentials.SecretAccessKey() != secretKey ||
		credentials.SessionToken() != token || !credentials.Expires().Equal(expires) {
		t.Error("the credentials differ from what was issued")
	}
}

func TestZeroCredentialsAreEmpty(t *testing.T) {
	var credentials Credentials
	if credentials.AccessKeyID() != "" || credentials.SecretAccessKey() != "" ||
		credentials.SessionToken() != "" || !credentials.Expires().IsZero() {
		t.Error("zero credentials contain something")
	}
	_ = fmt.Sprint(credentials) // must not panic
}

func TestRefusalRevealsNothing(t *testing.T) {
	refused := &Refused{Cause: CauseSTS, Detail: "AccessDenied"}
	for _, verb := range []string{"%v", "%s", "%+v"} {
		if text := fmt.Sprintf(verb, refused); text != "Not tonight." {
			t.Errorf("the agent learns more than it should: %q", text)
		}
	}
}
