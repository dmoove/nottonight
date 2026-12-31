package client

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"
)

func TestCredentialsDoNotPrintSecrets(t *testing.T) {
	credentials, err := readCredentials([]byte(goodAnswer))
	if err != nil {
		t.Fatal(err)
	}
	type unexported struct{ credentials Credentials }
	for name, value := range map[string]any{
		"value":            credentials,
		"pointer":          &credentials,
		"unexported field": unexported{credentials},
		"slice":            []Credentials{credentials},
	} {
		var output bytes.Buffer
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%d"} {
			fmt.Fprintf(&output, verb+"\n", value)
		}
		slog.New(slog.NewTextHandler(&output, nil)).Info("issued", "credentials", value)
		slog.New(slog.NewJSONHandler(&output, nil)).Info("issued", "credentials", value)
		encoded, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		output.Write(encoded)
		for _, secret := range []string{secretKey, sessionToken} {
			if strings.Contains(output.String(), secret) || strings.Contains(output.String(), fmt.Sprintf("%x", secret)) {
				t.Errorf("%s shows a secret: %s", name, output.String())
			}
		}
	}
}

func TestCredentialsForACommand(t *testing.T) {
	credentials, err := readCredentials([]byte(goodAnswer))
	if err != nil {
		t.Fatal(err)
	}
	expected := []string{
		"AWS_ACCESS_KEY_ID=KEYID",
		"AWS_SECRET_ACCESS_KEY=" + secretKey,
		"AWS_SESSION_TOKEN=" + sessionToken,
	}
	if !slices.Equal(credentials.Environment(), expected) {
		t.Error("unexpected variables")
	}
}
