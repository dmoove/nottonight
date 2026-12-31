package approval

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/dmoove/nottonight/internal/plaintext"
	"github.com/dmoove/nottonight/internal/policy"
)

// Prefixes of lines whose content the agent can influence. An agent can fill a
// line with spaces, but it cannot get rid of the prefix.
const (
	statementPrefix    = "| "
	detailContinuation = "       > "
	fieldContinuation  = "            > "
)

// readPrefixes and readActions decide which actions count as reads. The list is
// separate from the one in package policy on purpose: that one blocks actions,
// and changing one must not silently change the other. Names are lower case,
// because IAM ignores the case of actions.
var (
	readPrefixes = []string{"batchget", "describe", "get", "list"}
	// Reads whose names have none of the prefixes.
	readActions = []string{"dynamodb:query", "dynamodb:scan", "logs:filterlogevents"}
)

// render returns the complete text that a human sees before the answer (FR-06).
// It rejects a policy that does not pass validation again, and shows the result
// of that validation. What the human reads therefore comes from the same
// document that is sent to STS.
func render(requestID string, request Request, question string) (string, error) {
	checked, err := revalidate(request.Policy)
	if err != nil {
		return "", err
	}
	statements := checked.Statements()

	var out strings.Builder
	fmt.Fprintf(&out, "\n=== Request %s ===\n", requestID)
	writeField(&out, "Customer", request.Customer)
	writeField(&out, "Environment", request.Environment)
	writeField(&out, "Account", checked.Account())
	writeField(&out, "Sandbox", request.SandboxID)
	writeField(&out, "Lifetime", seconds(request.Lifetime))
	for i, statement := range statements {
		fmt.Fprintf(&out, "\nStatement %d\n", i+1)
		writePermissions(&out, statement)
	}

	// The statements come after the permissions, so that they cannot frame how
	// the permissions are read.
	out.WriteString("\n--- Stated by the agent, NOT verified ---\n")
	writeStatement(&out, "Goal", request.Goal)
	writeStatement(&out, "Reason", request.Reason)
	writeStatement(&out, "Command", request.Command)

	// A long policy scrolls out of view. What matters most is repeated next to
	// the question.
	fmt.Fprintf(&out, "\n%s, account %s, %s\n%s",
		countActions(statements), checked.Account(), seconds(request.Lifetime), question)
	return out.String(), nil
}

// writeField writes a line of the header, for example "Account:      1111...".
func writeField(out *strings.Builder, name, value string) {
	writeWrapped(out, fmt.Sprintf("%-14s", name+":"), fieldContinuation, plaintext.Visible(value))
}

// writeStatement writes a text of the agent under its label. Every line has the
// prefix, so no text can pass as a line of the broker (T5).
func writeStatement(out *strings.Builder, label, text string) {
	out.WriteString(label + ":\n")
	writeWrapped(out, statementPrefix, statementPrefix, plaintext.Visible(text))
}

// writePermissions writes one statement of the policy. Resources, condition
// keys and condition values may contain spaces and quotation marks, so they are
// quoted and their continuation lines are marked.
func writePermissions(out *strings.Builder, statement policy.Statement) {
	for _, action := range statement.Actions {
		// The mark is a word, because color depends on the terminal.
		mark := "  WRITE  "
		if isRead(action) {
			mark = "  read   "
		}
		writeWrapped(out, mark, detailContinuation, plaintext.Visible(action))
	}
	for _, resource := range statement.Resources {
		text := strconv.QuoteToASCII(resource)
		if resource == "*" {
			text += " (every resource in the account)"
		}
		writeWrapped(out, "  on     ", detailContinuation, text)
	}
	for _, condition := range statement.Conditions {
		writeWrapped(out, "  if     ", detailContinuation, describeCondition(condition))
	}
}

// describeCondition returns a condition in readable form. It points out that
// ForAllValues also holds if the key is missing, because then the condition
// restricts less than it seems to.
func describeCondition(condition policy.Condition) string {
	values := make([]string, 0, len(condition.Values))
	for _, value := range condition.Values {
		values = append(values, strconv.QuoteToASCII(value))
	}
	text := fmt.Sprintf("%s %s %s",
		strconv.QuoteToASCII(condition.Key), condition.Operator, strings.Join(values, " or "))
	if strings.HasPrefix(condition.Operator, "ForAllValues:") {
		text += " (also met if the key is missing)"
	}
	return text
}

// isRead reports whether an action is known to be a read by its name. Anything
// unknown counts as a write, so that a gap in the list warns too much rather
// than too little. This is a hint for the human, not a check.
func isRead(action string) bool {
	action = strings.ToLower(action)
	if slices.Contains(readActions, action) {
		return true
	}
	_, name, found := strings.Cut(action, ":")
	return found && slices.ContainsFunc(readPrefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix)
	})
}

// countActions returns for example "2 actions, 1 WRITE".
func countActions(statements []policy.Statement) string {
	total, writes := 0, 0
	for _, statement := range statements {
		for _, action := range statement.Actions {
			total++
			if !isRead(action) {
				writes++
			}
		}
	}
	return fmt.Sprintf("%s, %d WRITE", plural(total, "action"), writes)
}

// seconds returns a lifetime in the unit that is sent to STS.
func seconds(lifetime time.Duration) string {
	return plural(int(lifetime/time.Second), "second")
}

func plural(count int, noun string) string {
	if count == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", count, noun)
}
