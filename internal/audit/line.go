package audit

import (
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/dmoove/nottonight/internal/plaintext"
	"github.com/dmoove/nottonight/internal/server"
)

// record is one line of the log. Empty fields are left out.
type record struct {
	Time            string         `json:"time"`
	Kind            string         `json:"kind"`
	Operation       string         `json:"operation,omitzero"`
	ExchangeID      string         `json:"exchange_id,omitzero"`
	RequestID       string         `json:"request_id,omitzero"`
	SandboxID       string         `json:"sandbox_id,omitzero"`
	Account         string         `json:"account,omitzero"`
	Policy          jsontext.Value `json:"policy,omitzero"`
	LifetimeSeconds float64        `json:"lifetime_seconds,omitzero"`
	Goal            string         `json:"goal,omitzero"`
	Reason          string         `json:"reason,omitzero"`
	Command         string         `json:"command,omitzero"`
	Cause           string         `json:"cause,omitzero"`
	Detail          string         `json:"detail,omitzero"`
	AccessKeyID     string         `json:"access_key_id,omitzero"`
	Expires         string         `json:"expires,omitzero"`
}

// encodeLine returns the line for an event, with its line break.
//
// It rejects an event without kind or exchange ID, because nobody could tell
// later what it means, and a policy that is not a harmless JSON object.
//
// All texts go through plaintext, also those that do not come from the agent.
// Escaping by JSON would keep the line in one piece, but a reader such as jq
// decodes it again and would send the characters to the terminal (T5).
func encodeLine(now time.Time, event server.Event) ([]byte, error) {
	if event.Kind == "" || event.ExchangeID == "" {
		return nil, errors.New("the event has no kind or no exchange ID")
	}
	var policy jsontext.Value // nil is left out, an empty one would be an error
	if event.Policy != "" {
		if err := checkPolicy(event.Policy); err != nil {
			return nil, fmt.Errorf("the policy cannot be recorded: %w", err)
		}
		policy = jsontext.Value(event.Policy)
	}
	line, err := record{
		Time:            formatTime(now),
		Kind:            plaintext.Visible(string(event.Kind)),
		Operation:       plaintext.Visible(string(event.Operation)),
		ExchangeID:      plaintext.Visible(event.ExchangeID),
		RequestID:       plaintext.Visible(event.RequestID),
		SandboxID:       plaintext.Visible(event.SandboxID),
		Account:         plaintext.Visible(event.Account),
		Policy:          policy,
		LifetimeSeconds: event.Lifetime.Seconds(),
		Goal:            plaintext.Visible(event.Goal),
		Reason:          plaintext.Visible(event.Reason),
		Command:         plaintext.Visible(event.Command),
		Cause:           plaintext.Visible(event.Cause),
		Detail:          plaintext.Visible(event.Detail),
		AccessKeyID:     plaintext.Visible(event.AccessKeyID),
		Expires:         formatTime(event.Expires),
	}.encode()
	if err != nil {
		return nil, err
	}
	// The encoder rewrites a document with spaces or another notation. The log
	// must show the bytes that went to STS, so this is an error. Documents of
	// package policy are never rewritten.
	//
	// The name of the field belongs to the search, otherwise a copy of the document
	// in the goal would be enough. No text can imitate the name, because its quotes
	// are escaped.
	if event.Policy != "" && !bytes.Contains(line, []byte(`"policy":`+event.Policy)) {
		return nil, errors.New("the policy cannot be recorded unchanged")
	}
	return line, nil
}

// encode returns the record as a line.
func (r record) encode() ([]byte, error) {
	line, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("encode the record: %w", err)
	}
	return append(line, '\n'), nil
}

// formatTime returns the time in UTC, and nothing for the zero value.
func formatTime(at time.Time) string {
	if at.IsZero() {
		return ""
	}
	return at.UTC().Format(time.RFC3339Nano)
}

// checkPolicy rejects everything but one JSON object of printable ASCII, also
// after decoding. A validated policy always passes. The policy is the only text
// that is recorded as it is, so this must not depend on the caller. Anything
// after the object is rejected by the encoder.
func checkPolicy(document string) error {
	if !isPrintableASCII(document) {
		return errors.New("it contains characters that are not printable ASCII")
	}
	decoder := jsontext.NewDecoder(bytes.NewReader([]byte(document)))
	if decoder.PeekKind() != '{' {
		return errors.New("it is not a JSON object")
	}
	for {
		token, err := decoder.ReadToken()
		if err != nil {
			return errors.New("it is not valid JSON")
		}
		if token.Kind() == '"' && !isPrintableASCII(token.String()) {
			return errors.New("it contains escaped characters that are not printable ASCII")
		}
		if decoder.StackDepth() == 0 { // the end of the object
			return nil
		}
	}
}

// isPrintableASCII reports whether text consists of space to tilde only.
func isPrintableASCII(text string) bool {
	for i := range len(text) {
		if text[i] < ' ' || text[i] > '~' {
			return false
		}
	}
	return true
}
