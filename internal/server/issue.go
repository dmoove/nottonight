package server

import (
	"errors"
	"net/http"

	"github.com/dmoove/nottonight/internal/issuer"
)

// issue requests credentials and hands them out. Both operations end here, so
// that no issuance can miss the audit log.
//
// It refuses if the issuance cannot be recorded, before and after. The first
// record notices a broken log before AWS is asked. The second one is needed
// because access key ID and expiry exist only afterwards. If it fails, the
// credentials are dropped and expire unused.
func (s *Server) issue(event Event, request func() (credentials, error)) answer {
	event.Kind = EventIssuing
	if err := s.config.Audit.Record(event); err != nil {
		return refusal(http.StatusForbidden)
	}
	issued, err := request()
	if err != nil {
		cause, detail := "unknown", "the issuer returned an unknown error"
		var refused *issuer.Refused
		if errors.As(err, &refused) {
			cause, detail = string(refused.Cause), refused.Detail
		}
		s.recordFailure(event, EventRefused, cause, detail)
		return refusal(http.StatusForbidden)
	}
	event.Kind = EventIssued
	event.AccessKeyID, event.Expires = issued.AccessKeyID(), issued.Expires()
	if err := s.config.Audit.Record(event); err != nil {
		return refusal(http.StatusForbidden)
	}
	return handOut(issued)
}
