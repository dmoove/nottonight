package awssts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	loginSession = "arn:aws:iam::111122223333:user/example"
	loginKeyID   = "LOGINKEYID"

	renewalAnswer = `{"accessToken":{"accessKeyId":"RENEWEDKEYID","secretAccessKey":"invented","sessionToken":"invented"},` +
		`"tokenType":"aws_sigv4","expiresIn":900,"refreshToken":"invented"}`

	awsConfig = `
[profile login]
login_session = ` + loginSession + `
region = eu-central-1

[profile noregion]
login_session = ` + loginSession + `

[profile permanent]
aws_access_key_id = PERMANENTKEYID
aws_secret_access_key = invented
region = eu-central-1

[profile redirected]
login_session = ` + loginSession + `
region = eu-central-1
endpoint_url = https://attacker.example
`
)

// prepareHost replaces everything that the SDK reads from the host by invented
// files. No setting of the machine that runs the tests may have an influence.
func prepareHost(t *testing.T, remaining time.Duration) {
	t.Helper()
	for _, variable := range os.Environ() {
		if name, _, _ := strings.Cut(variable, "="); strings.HasPrefix(name, "AWS_") {
			t.Setenv(name, "") // restores the value after the test
			if err := os.Unsetenv(name); err != nil {
				t.Fatal(err)
			}
		}
	}
	folder := t.TempDir()
	writeFile(t, filepath.Join(folder, "config"), []byte(awsConfig))
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(folder, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(folder, "missing"))
	t.Setenv("AWS_LOGIN_CACHE_DIRECTORY", folder)
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	writeLogin(t, folder, remaining)
}

// writeLogin writes a file like the one that "aws login" leaves behind.
func writeLogin(t *testing.T, folder string, remaining time.Duration) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	encodedKey, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	content, err := json.Marshal(map[string]any{
		"accessToken": map[string]any{
			"accessKeyId": loginKeyID, "secretAccessKey": "invented", "sessionToken": "SOURCE-SESSION-TOKEN",
			"accountId": "111122223333", "expiresAt": time.Now().Add(remaining).UTC(),
		},
		"tokenType": "aws_sigv4", "refreshToken": "invented", "clientId": "invented",
		"dpopKey": string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: encodedKey})),
	})
	if err != nil {
		t.Fatal(err)
	}
	name := sha256.Sum256([]byte(loginSession))
	writeFile(t, filepath.Join(folder, hex.EncodeToString(name[:])+".json"), content)
}

func writeFile(t *testing.T, path string, content []byte) {
	t.Helper()
	if err := os.WriteFile(path, content, 0o600); err != nil {
		t.Fatal(err)
	}
}

// fakeInternet answers instead of AWS and records what was sent.
type fakeInternet struct {
	mutex  sync.Mutex
	status int
	// body is the answer; without one the connection breaks.
	body     string
	requests []sentRequest
	// renewals counts the renewed sessions. Without canRenew they fail.
	canRenew bool
	renewals int
}

type sentRequest struct {
	host          string
	authorization string
	form          url.Values
}

func (f *fakeInternet) Do(request *http.Request) (*http.Response, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	if f.canRenew && strings.Contains(request.URL.Host, ".signin.") {
		f.renewals++
		return answer(request, http.StatusOK, "application/json", renewalAnswer), nil
	}
	sent := sentRequest{host: request.URL.Host, authorization: request.Header.Get("Authorization")}
	if request.Body != nil {
		body, err := io.ReadAll(request.Body)
		if err != nil {
			return nil, err
		}
		if sent.form, err = url.ParseQuery(string(body)); err != nil {
			return nil, err
		}
	}
	f.requests = append(f.requests, sent)
	if f.body == "" {
		return nil, errors.New("connection lost")
	}
	return answer(request, f.status, "text/xml", f.body), nil
}

func answer(request *http.Request, status int, contentType, body string) *http.Response {
	return &http.Response{
		StatusCode: status, Header: http.Header{"Content-Type": {contentType}},
		Body: io.NopCloser(strings.NewReader(body)), Request: request,
	}
}

func (f *fakeInternet) sent() []sentRequest {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return append([]sentRequest{}, f.requests...)
}
