package issuer

import (
	"fmt"
	"io"
	"log/slog"
	"time"
)

// hidden is what a general mechanism prints instead of credentials.
const hidden = "[AWS credentials]"

// Credentials are issued AWS credentials. Printing, logging or encoding them
// does not show the secrets; whoever needs those has to call the getters. The
// zero value contains nothing.
//
// The content sits behind a function. The methods below are not enough: package
// fmt does not call them for a private field of another struct, and would print
// the secrets. A pointer is not enough either, because fmt follows it for verbs
// that do not fit, such as %s. Of a function it only ever prints the address.
type Credentials struct {
	content func() credentialContent
}

// credentialContent is what STS issued.
type credentialContent struct {
	accessKeyID     string
	secretAccessKey string
	sessionToken    string
	expires         time.Time
}

func newCredentials(accessKeyID, secretAccessKey, sessionToken string, expires time.Time) Credentials {
	content := credentialContent{
		accessKeyID:     accessKeyID,
		secretAccessKey: secretAccessKey,
		sessionToken:    sessionToken,
		expires:         expires,
	}
	return Credentials{content: func() credentialContent { return content }}
}

// read returns the content, which is empty for the zero value.
func (c Credentials) read() credentialContent {
	if c.content == nil {
		return credentialContent{}
	}
	return c.content()
}

// AccessKeyID returns the ID of the access key. It is not a secret and belongs
// in the audit log (FR-09): in CloudTrail only this ID tells agent and human
// apart.
func (c Credentials) AccessKeyID() string { return c.read().accessKeyID }

// SecretAccessKey returns the secret key. It must only be sent to the sandbox.
func (c Credentials) SecretAccessKey() string { return c.read().secretAccessKey }

// SessionToken returns the session token. It must only be sent to the sandbox.
func (c Credentials) SessionToken() string { return c.read().sessionToken }

// Expires returns when the credentials stop working.
func (c Credentials) Expires() time.Time { return c.read().expires }

// Format implements fmt.Formatter for every verb, including %#v and %x.
func (c Credentials) Format(state fmt.State, _ rune) {
	// Nothing useful can be done about an error while printing.
	_, _ = io.WriteString(state, hidden)
}

// LogValue implements slog.LogValuer.
func (c Credentials) LogValue() slog.Value { return slog.StringValue(hidden) }
