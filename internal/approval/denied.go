package approval

// Cause says why a request was denied. It is for the audit log and must not be
// sent to the agent.
type Cause string

// The causes of a denial.
const (
	// CauseAnswer means that the human entered something else than the expected
	// answer.
	CauseAnswer Cause = "answer"
	// CauseTimeout means that nobody answered in time.
	CauseTimeout Cause = "timeout"
	// CauseTerminal means that the request could not be shown or the answer could
	// not be read.
	CauseTerminal Cause = "terminal"
	// CauseCancelled means that the client gave up.
	CauseCancelled Cause = "cancelled"
	// CauseBusy means that another question was open.
	CauseBusy Cause = "busy"
	// CauseUnfinishedInput means that the input for an earlier question is not
	// finished, so a "y" could belong to that one.
	CauseUnfinishedInput Cause = "unfinished-input"
	// CauseInternal means that the broker could not prepare the question.
	CauseInternal Cause = "internal"
	// CauseBlockedOutput means that the terminal has not accepted the output for
	// an earlier question yet.
	CauseBlockedOutput Cause = "blocked-output"
	// CauseCodesExhausted means that every code was used in this run.
	CauseCodesExhausted Cause = "codes-exhausted"
)

// Denied is the error for every request that was not approved. Its text is
// always the same (FR-07), so it does not tell the agent the cause. The time
// until the denial still gives a hint: a busy approver denies at once, a missing
// answer takes until the timeout. That is accepted, see the design.
type Denied struct {
	// Cause is for the audit log only.
	Cause Cause
	// RequestID is the ID on the terminal, for the audit log only. It is empty if
	// the request was denied before anything was written, so that the log never
	// suggests that a human had seen it.
	RequestID string
}

// Error implements error. It does not contain the cause.
func (d *Denied) Error() string { return "Not tonight." }
