package server

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
)

// Causes that the server itself records. The others come from approval and issuer.
const (
	causeBusy    = "busy"
	causeContent = "content"
	causeMethod  = "method"
	causePath    = "path"
	causeCrash   = "crash"
)

// maxProblemBytes limits the text of a rejection. It can quote the agent and goes
// to the audit log, which the agent must not be able to fill with it.
const maxProblemBytes = 500

// operation answers a request that passed the gate. The event contains what is
// known so far. An operation returns its answer instead of writing it, so that
// nothing leaves the broker before the operation is complete.
type operation func(ctx context.Context, content []byte, event Event) answer

// permittedHosts returns the names under which the broker can be reached. The
// proxy of the sandbox turns host.docker.internal into localhost; the name itself
// is for clients that do not use the proxy.
func permittedHosts(port string) []string {
	return []string{
		net.JoinHostPort(localAddress, port),
		net.JoinHostPort("localhost", port),
		net.JoinHostPort("host.docker.internal", port),
	}
}

// hostPermitted rejects every host that is not on the list. With DNS rebinding, a
// web page lets its own name point to 127.0.0.1 and can then talk to local
// servers, but the browser still sends the name of the page.
//
// EqualFold regards some characters outside of ASCII as equal to letters, but Go
// refuses such hosts before this check.
func (s *Server) hostPermitted(host string) bool {
	return slices.ContainsFunc(s.hosts, func(permitted string) bool {
		return strings.EqualFold(host, permitted)
	})
}

// handle is the gate for every request. The order matters: strangers are refused
// first, by header alone, and all in the same way, so that they learn neither what
// was wrong nor which paths exist. They are not recorded either; otherwise anybody
// could fill the log.
//
// It then rejects unknown paths and methods, and requests while too many others
// are open. There is no queue: the sandbox could fill it.
func (s *Server) handle(w http.ResponseWriter, r *http.Request) {
	if !s.hostPermitted(r.Host) || !s.token.matches(r.Header.Values("Authorization")) {
		refusal(http.StatusUnauthorized).write(w)
		return
	}
	name, run, known := s.operationAt(r.URL.Path)
	event := Event{
		Operation:  name,
		ExchangeID: rand.Text(),
		SandboxID:  s.config.SandboxID,
		Account:    s.config.Account,
	}
	if !known {
		s.reject(event, http.StatusNotFound, causePath, "unknown path").write(w)
		return
	}
	if r.Method != http.MethodPost {
		s.reject(event, http.StatusMethodNotAllowed, causeMethod, "only POST is supported").write(w)
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		s.recordFailure(event, EventRejected, causeBusy, "too many parallel requests")
		refusal(http.StatusServiceUnavailable).write(w)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxContentBytes)
	s.perform(run, r, event).write(w)
}

// operationAt finds the operation for exactly this path. Go's ServeMux would also
// redirect similar paths.
func (s *Server) operationAt(path string) (Operation, operation, bool) {
	switch path {
	case "/v1/baseline":
		return OperationBaseline, s.baseline, true
	case "/v1/elevate":
		return OperationElevate, s.elevate, true
	default:
		return "", nil, false
	}
}

// perform reads the content and runs the operation. It rejects content that is
// too large or does not arrive completely, and turns a crash into a refusal.
//
// The content is read to its end before anything else happens. Only then does Go
// notice that a client disconnects, and only then does a question end with it. Go
// does not notice it if the client sent more bytes after the content; then the
// question stays open until its timeout.
func (s *Server) perform(run operation, r *http.Request, event Event) (result answer) {
	defer func() {
		if recover() == nil {
			return
		}
		// The reason stays out of the record, because it could contain anything.
		s.recordFailure(event, EventFailed, causeCrash, "the server crashed while it processed the request")
		result = refusal(http.StatusForbidden)
	}()

	content, err := io.ReadAll(r.Body)
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return s.reject(event, http.StatusRequestEntityTooLarge, causeContent, "the content is too large")
	}
	if err != nil {
		return s.reject(event, http.StatusBadRequest, causeContent, "the content did not arrive completely")
	}
	return run(r.Context(), content, event)
}

// reject records a faulty request and tells the sandbox what to correct.
func (s *Server) reject(event Event, status int, cause, problem string) answer {
	if len(problem) > maxProblemBytes {
		// The cut can go through a character, which would be invalid UTF-8.
		problem = strings.ToValidUTF8(problem[:maxProblemBytes], "") + " [shortened]"
	}
	s.recordFailure(event, EventRejected, cause, problem)
	return rejection(status, problem)
}

// recordFailure records that a request ended without credentials. If that fails,
// nothing changes: the answer is a no in any case.
func (s *Server) recordFailure(event Event, kind EventKind, cause, detail string) {
	event.Kind, event.Cause, event.Detail = kind, cause, detail
	_ = s.config.Audit.Record(event)
}
