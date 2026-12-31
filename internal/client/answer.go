package client

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/dmoove/nottonight/internal/plaintext"
)

// maxProblemCharacters is how much of a refusal is shown.
const maxProblemCharacters = 1000

// processCredentials is the format that AWS defines for credential_process.
type processCredentials struct {
	Version         int    `json:"Version"`
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string `json:"SecretAccessKey"`
	SessionToken    string `json:"SessionToken"`
	Expiration      string `json:"Expiration"`
}

// readCredentials checks an answer with status 200.
//
// It rejects everything that is not exactly one complete object in the format of
// AWS, such as an error page of a proxy. An empty field matters most: an AWS tool
// would then look for other credentials. The error never quotes the answer.
func readCredentials(body []byte) (Credentials, error) {
	var fields processCredentials
	if err := json.Unmarshal(body, &fields, json.RejectUnknownMembers(true)); err != nil {
		return Credentials{}, errors.New("the answer does not contain credentials in the format of the broker")
	}
	if fields.Version != 1 {
		return Credentials{}, errors.New("the answer has an unknown version")
	}
	if fields.AccessKeyID == "" || fields.SecretAccessKey == "" || fields.SessionToken == "" {
		return Credentials{}, errors.New("the credentials in the answer are incomplete")
	}
	if _, err := time.Parse(time.RFC3339, fields.Expiration); err != nil {
		return Credentials{}, errors.New("the answer does not say when the credentials expire")
	}
	return newCredentials(body, fields), nil
}

// problemOf returns the text of an answer without credentials as an error. The
// text could come from anybody, so it is shortened and cannot control the
// terminal (T5).
//
// It does not show content of another type than the plain text of a refusal.
// Credentials with a wrong status would otherwise end up in the output.
func problemOf(response *http.Response) error {
	mediaType, _, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil || mediaType != "text/plain" {
		return fmt.Errorf("the broker did not hand out credentials (status %d)", response.StatusCode)
	}
	// Four bytes are the longest character. What does not arrive is not needed.
	body, _ := io.ReadAll(io.LimitReader(response.Body, 4*maxProblemCharacters))
	text := []rune(plaintext.Visible(strings.TrimSpace(string(body))))
	if len(text) > maxProblemCharacters {
		text = append(text[:maxProblemCharacters], []rune(" [shortened]")...)
	}
	if len(text) == 0 {
		return fmt.Errorf("the broker did not hand out credentials (status %d)", response.StatusCode)
	}
	return fmt.Errorf("%s (status %d)", string(text), response.StatusCode)
}
