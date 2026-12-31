package issuer

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// identityServer answers every request like GetCallerIdentity.
type identityServer struct{ account string }

func (s identityServer) Do(request *http.Request) (*http.Response, error) {
	body := `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>
<Arn>arn:aws:iam::` + s.account + `:user/example</Arn><Account>` + s.account + `</Account>
</GetCallerIdentityResult></GetCallerIdentityResponse>`
	return &http.Response{
		StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/xml"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: request,
	}, nil
}

// prepareProfile writes an invented profile and points the SDK to it.
func prepareProfile(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config")
	profile := "[profile example]\naws_access_key_id = invented\naws_secret_access_key = invented\nregion = eu-central-1\n"
	if err := os.WriteFile(path, []byte(profile), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AWS_CONFIG_FILE", path)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", path+"-missing")
}

func TestOpenChecksTheAccount(t *testing.T) {
	prepareProfile(t)
	if issuer, err := open(t.Context(), "example", account, identityServer{account}); err != nil || issuer == nil {
		t.Errorf("the right account is rejected: %v", err)
	}
	issuer, err := open(t.Context(), "example", account, identityServer{foreignAccount})
	if err == nil || issuer != nil {
		t.Fatal("the issuer starts with the wrong account")
	}
	if !strings.Contains(err.Error(), foreignAccount) {
		t.Errorf("the operator does not learn the problem: %v", err)
	}
}

func TestOpenRejectsAnUnknownProfile(t *testing.T) {
	prepareProfile(t)
	if issuer, err := open(t.Context(), "typo", account, identityServer{account}); err == nil || issuer != nil {
		t.Error("the issuer starts with an unknown profile")
	}
}
