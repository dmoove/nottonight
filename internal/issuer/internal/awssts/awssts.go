// Package awssts is the only place that uses the AWS SDK. It reads the source
// session and calls AWS STS with it.
//
// It takes no decisions: which account is right, whether the session lasts long
// enough and what may be issued is up to package issuer. Because this package is
// internal to issuer, no other package can reach the source session.
package awssts

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"time"
)

// Identity is who AWS says the session belongs to. Fields that AWS did not
// return are empty.
type Identity struct {
	Account string
	ARN     string
}

// Order is what to request from STS.
type Order struct {
	Policy      string
	Lifetime    time.Duration
	Description string
}

// Issued is the answer of STS. Fields that are missing in the answer are empty.
// It contains secrets and must not leave package issuer.
//
// The methods below keep the secrets out of logs if somebody prints it by
// mistake. They do not work for a private field of another struct, so do not
// store it; issuer.Credentials is made for that.
type Issued struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string
	Expires         time.Time
}

// hidden is what a general mechanism prints instead of an answer.
const hidden = "[answer of STS]"

// Format implements fmt.Formatter for every verb.
func (i Issued) Format(state fmt.State, _ rune) {
	// Nothing useful can be done about an error while printing.
	_, _ = io.WriteString(state, hidden)
}

// LogValue implements slog.LogValuer.
func (i Issued) LogValue() slog.Value { return slog.StringValue(hidden) }

// MarshalJSON implements json.Marshaler.
func (i Issued) MarshalJSON() ([]byte, error) { return json.Marshal(hidden) }

// CodeSessionTooShort is the error code with which STS rejects a lifetime that
// is longer than what is left of the session.
const CodeSessionTooShort = "InsufficientSessionLifetime"

// Error is a failed call. It names the operation and the error code of AWS, but
// not the message: that can contain ARNs and account IDs, and messages of the
// SDK can contain paths and hosts.
type Error struct {
	Operation string
	// Code is empty if there is no answer from AWS.
	Code string
}

// Error implements error.
func (e *Error) Error() string {
	if e.Code == "" {
		return e.Operation + " failed without an error code from AWS"
	}
	return e.Operation + " failed: " + e.Code
}
