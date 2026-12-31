package approval

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
)

// Confirmation is the way in which a human says yes. It is set when the broker
// starts on the host; no request can change or name it (FR-06).
type Confirmation int

const (
	// ConfirmWithCode asks for a random code that is new for every request. It is
	// the zero value, so a forgotten setting leads to the strict way.
	ConfirmWithCode Confirmation = iota
	// ConfirmWithY asks for a plain "y". It is easier to confirm by habit (T6),
	// so an operator has to choose it.
	ConfirmWithY
)

// codeCount is the number of different codes, 0000 to 9999. The code protects
// against answers that belong to something else, not against guessing: the agent
// has no access to the terminal.
const codeCount = 10_000

// ParseConfirmation reads the setting from the start of the broker: "code" or
// "y". It rejects everything else, including other spellings and an empty text,
// and the broker must not start then. Falling back to a default would hide from
// the operator that a security setting was mistyped.
func ParseConfirmation(value string) (Confirmation, error) {
	switch value {
	case "code":
		return ConfirmWithCode, nil
	case "y":
		return ConfirmWithY, nil
	default:
		return ConfirmWithCode, fmt.Errorf(`unknown confirmation %q, use "code" or "y"`, value)
	}
}

// expectedAnswer returns the only answer that approves the next request. It
// fails if no code is left, and for a confirmation that is not one of the
// constants.
func (a *Approver) expectedAnswer() (string, error) {
	switch a.confirmation {
	case ConfirmWithCode:
		return a.codes.next()
	case ConfirmWithY:
		return "y", nil
	default:
		return "", fmt.Errorf("unknown confirmation %d", a.confirmation)
	}
}

// errCodesExhausted means that every code was used.
var errCodesExhausted = errors.New("all codes are used")

// codeSupply hands out every code once, in random order. An answer to an old
// question can then never fit a later one. The zero value is empty.
type codeSupply struct {
	remaining []int
}

func newCodeSupply() codeSupply {
	remaining := make([]int, codeCount)
	for code := range remaining {
		remaining[code] = code
	}
	return codeSupply{remaining: remaining}
}

// next removes a random code from the supply and returns it. It fails if none is
// left, because using one again would break the promise above.
func (s *codeSupply) next() (string, error) {
	count := len(s.remaining)
	if count == 0 {
		return "", errCodesExhausted
	}
	position, err := rand.Int(rand.Reader, big.NewInt(int64(count)))
	if err != nil {
		return "", fmt.Errorf("choose a code: %w", err)
	}
	index := int(position.Int64())
	code := s.remaining[index]
	s.remaining[index] = s.remaining[count-1]
	s.remaining = s.remaining[:count-1]
	return fmt.Sprintf("%04d", code), nil
}
