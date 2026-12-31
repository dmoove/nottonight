package server

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"time"

	"github.com/dmoove/nottonight/internal/approval"
	"github.com/dmoove/nottonight/internal/policy"
)

// maxLifetimeSeconds is the upper limit of FR-08.
const maxLifetimeSeconds = 15 * 60

// elevateContent is the content of an elevate request. Sandbox and account are
// missing on purpose: they come from the token (FR-11).
type elevateContent struct {
	// Policy stays raw, because only package policy may interpret it.
	Policy          jsontext.Value `json:"policy"`
	Goal            string         `json:"goal"`
	Reason          string         `json:"reason"`
	Command         string         `json:"command"`
	LifetimeSeconds int64          `json:"lifetime_seconds"`
}

// describeFault says what is wrong with the JSON and where. The errors of package
// json also name types of this program, which do not help the agent.
func describeFault(err error) error {
	var semantic *json.SemanticError
	var syntactic *jsontext.SyntacticError
	switch {
	case errors.Is(err, json.ErrUnknownName) && errors.As(err, &semantic):
		return fmt.Errorf("unknown field %q", semantic.JSONPointer)
	case errors.Is(err, jsontext.ErrDuplicateName) && errors.As(err, &syntactic):
		return fmt.Errorf("field %q appears twice", syntactic.JSONPointer)
	case errors.As(err, &semantic) && semantic.JSONPointer != "":
		return fmt.Errorf("field %q has the wrong type or an impossible value", semantic.JSONPointer)
	default:
		return errors.New("the content must be exactly one JSON object in valid UTF-8")
	}
}

// readElevate turns the content into a request for the human. The error says what
// to correct.
//
// It rejects JSON that two readers could understand differently: unknown fields,
// fields that appear twice or in other case, invalid UTF-8 and data after the
// object. Apart from unknown fields, version 2 of encoding/json rejects all of
// this by default; version 1 accepts it.
//
// It also rejects a policy that does not pass validation, and an impossible
// lifetime. Missing statements are rejected by approval.
func (s *Server) readElevate(content []byte) (approval.Request, error) {
	// A null overwrites the default with zero and is rejected below.
	fields := elevateContent{LifetimeSeconds: int64(approval.DefaultLifetime / time.Second)}
	if err := json.Unmarshal(content, &fields, json.RejectUnknownMembers(true)); err != nil {
		return approval.Request{}, describeFault(err)
	}
	if len(fields.Policy) == 0 {
		return approval.Request{}, errors.New("the policy is missing")
	}
	validated, err := policy.Validate(fields.Policy, s.config.Account)
	if err != nil {
		return approval.Request{}, fmt.Errorf("invalid policy: %w", err)
	}
	// This comes before the conversion: a huge number could overflow into a
	// permitted lifetime.
	if fields.LifetimeSeconds < 1 || fields.LifetimeSeconds > maxLifetimeSeconds {
		return approval.Request{}, fmt.Errorf("lifetime_seconds must be between 1 and %d", maxLifetimeSeconds)
	}
	return approval.Request{
		SandboxID:   s.config.SandboxID,
		Customer:    s.config.Customer,
		Environment: s.config.Environment,
		Policy:      validated,
		Lifetime:    time.Duration(fields.LifetimeSeconds) * time.Second,
		Goal:        fields.Goal,
		Reason:      fields.Reason,
		Command:     fields.Command,
	}, nil
}
