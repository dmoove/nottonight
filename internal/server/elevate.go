package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/dmoove/nottonight/internal/approval"
)

// elevate asks the human and issues what was approved (FR-03, FR-04).
//
// It rejects faulty requests before anything is shown, and refuses without a yes.
// The approval exists only in this function: if the issuance fails for any reason,
// also because of the audit log, nobody can use it later (FR-11).
func (s *Server) elevate(ctx context.Context, content []byte, event Event) answer {
	request, err := s.readElevate(content)
	if err != nil {
		return s.reject(event, http.StatusBadRequest, causeContent, err.Error())
	}
	approved, err := s.config.Approver.Ask(ctx, request)
	var denied *approval.Denied
	if err != nil && !errors.As(err, &denied) {
		// The only other error is a faulty request, and it was not shown.
		return s.reject(event, http.StatusBadRequest, causeContent, err.Error())
	}

	event.Policy, event.Lifetime = request.Policy.Document(), request.Lifetime
	event.Goal, event.Reason, event.Command = request.Goal, request.Reason, request.Command
	if denied != nil {
		event.RequestID = denied.RequestID
		s.recordFailure(event, EventDenied, string(denied.Cause), "")
		return refusal(http.StatusForbidden)
	}
	event.RequestID = approved.RequestID()
	return s.issue(event, func() (credentials, error) {
		// The sandbox ID comes from the token, never from the request.
		return s.issuer.Elevate(ctx, approved, s.config.SandboxID)
	})
}
