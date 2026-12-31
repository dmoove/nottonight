package client

import (
	"fmt"
	"io"
	"log/slog"
)

// hidden is what a general mechanism prints instead of credentials.
const hidden = "[AWS credentials]"

// Credentials are what the broker handed out. Printing, logging or encoding them
// does not show the secrets; whoever needs those has to call a getter. The zero
// value contains nothing.
//
// The content sits behind a function for the same reason as in package issuer:
// fmt prints private fields of a struct, but of a function only the address.
type Credentials struct {
	content func() credentialContent
}

// credentialContent is the checked answer, as text and field by field.
type credentialContent struct {
	body   []byte
	fields processCredentials
}

// newCredentials hides an answer that has passed readCredentials.
func newCredentials(body []byte, fields processCredentials) Credentials {
	return Credentials{content: func() credentialContent { return credentialContent{body, fields} }}
}

// ProcessJSON returns the answer of the broker in the format of
// credential_process. It contains secrets and must only go to the AWS tool that
// asked for it.
func (c Credentials) ProcessJSON() []byte {
	if c.content == nil {
		return nil
	}
	return c.content().body
}

// Environment returns the variables from which AWS tools read the credentials. It
// contains secrets and must only go to the approved command.
func (c Credentials) Environment() []string {
	if c.content == nil {
		return nil
	}
	fields := c.content().fields
	return []string{
		"AWS_ACCESS_KEY_ID=" + fields.AccessKeyID,
		"AWS_SECRET_ACCESS_KEY=" + fields.SecretAccessKey,
		"AWS_SESSION_TOKEN=" + fields.SessionToken,
	}
}

// Format implements fmt.Formatter for every verb.
func (c Credentials) Format(state fmt.State, _ rune) {
	// Nothing useful can be done about an error while printing.
	_, _ = io.WriteString(state, hidden)
}

// LogValue implements slog.LogValuer.
func (c Credentials) LogValue() slog.Value { return slog.StringValue(hidden) }
