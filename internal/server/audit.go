package server

import "time"

// AuditLog stores what happened (FR-09). The server hands out credentials only if
// it could record the issuance.
type AuditLog interface {
	// Record returns nil only once the event is stored. Any doubt must be an
	// error, because nil permits the next step. It is called in parallel.
	//
	// There is no context on purpose: a client that gives up must not be able to
	// prevent a record.
	Record(event Event) error
}

// EventKind says what happened.
type EventKind string

// The kinds of events.
const (
	// EventRejected means that a request with a valid token was faulty or came
	// while too many others were open.
	EventRejected EventKind = "rejected"
	// EventDenied means that there was no yes.
	EventDenied EventKind = "denied"
	// EventIssuing means that AWS is about to be asked. If no other event of the
	// same exchange follows, it is not known whether credentials exist.
	EventIssuing EventKind = "issuing"
	// EventIssued means that AWS issued credentials. They are handed out only
	// after this event is stored.
	EventIssued EventKind = "issued"
	// EventRefused means that the issuer refused.
	EventRefused EventKind = "refused"
	// EventFailed means that the server crashed while it processed the request.
	EventFailed EventKind = "failed"
)

// Operation is what the sandbox asked for.
type Operation string

// The operations.
const (
	// OperationBaseline asks for read-only credentials (FR-02).
	OperationBaseline Operation = "baseline"
	// OperationElevate asks for the permissions of a policy (FR-03).
	OperationElevate Operation = "elevate"
)

// Event is one record. It has no field for a secret key, a session token or the
// token of the broker, so none of them can be recorded by mistake.
type Event struct {
	Kind EventKind
	// Operation is empty if the path was unknown.
	Operation Operation
	// ExchangeID is random and connects the events of one HTTP request.
	ExchangeID string
	// RequestID is the ID that the human saw. It is empty if nothing was shown.
	RequestID string

	SandboxID string
	Account   string

	// Policy and Lifetime are what was validated, not what the agent sent.
	Policy   string
	Lifetime time.Duration

	// Goal, Reason and Command are unverified statements by the agent. They can
	// contain control characters.
	Goal    string
	Reason  string
	Command string

	// Cause and Detail say why nothing was issued. Detail can quote the agent.
	Cause  string
	Detail string

	// AccessKeyID and Expires describe issued credentials. The ID is not a secret.
	// In CloudTrail only this ID tells agent and human apart.
	AccessKeyID string
	Expires     time.Time
}
