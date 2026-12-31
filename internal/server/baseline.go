package server

import (
	"context"
	"net/http"
)

// baseline issues read-only credentials without asking the human (FR-02).
//
// It rejects any content. The baseline cannot be changed, and an agent that asks
// for something else must not believe that it got it.
func (s *Server) baseline(ctx context.Context, content []byte, event Event) answer {
	if len(content) > 0 {
		return s.reject(event, http.StatusBadRequest, causeContent, "a baseline request must be empty")
	}
	return s.issue(event, func() (credentials, error) { return s.issuer.Baseline(ctx) })
}
