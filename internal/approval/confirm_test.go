package approval

import (
	"regexp"
	"testing"
)

func TestParseConfirmation(t *testing.T) {
	for value, want := range map[string]Confirmation{"code": ConfirmWithCode, "y": ConfirmWithY} {
		if got, err := ParseConfirmation(value); err != nil || got != want {
			t.Errorf("%q: got %v, %v", value, got, err)
		}
	}
	for _, value := range []string{
		"", " ", "Y", "yes", "Code", "CODE", " y", "y ", "y\n", "code,y", "none", "off", "0", "1", "true",
	} {
		if got, err := ParseConfirmation(value); err == nil {
			t.Errorf("accepted %q as %v", value, got)
		}
	}
}

// Whoever forgets the setting, or ignores the error, must get the strict way.
func TestZeroConfirmationIsTheCode(t *testing.T) {
	var forgotten Confirmation
	if forgotten != ConfirmWithCode {
		t.Error("the zero value is not the code")
	}
	if afterError, _ := ParseConfirmation("unknown"); afterError != ConfirmWithCode {
		t.Error("the value next to an error is not the code")
	}
}

func TestExpectedAnswer(t *testing.T) {
	digits := regexp.MustCompile(`\A[0-9]{4}\z`)
	approver := NewApprover(newFakeTerminal(), ConfirmWithCode)
	first, err := approver.expectedAnswer()
	if err != nil || !digits.MatchString(first) {
		t.Fatalf("bad code %q, %v", first, err)
	}
	// Ten codes in the same order as in another run do not happen by chance.
	other := NewApprover(newFakeTerminal(), ConfirmWithCode)
	sameOrder := true
	for range 10 {
		mine, _ := approver.expectedAnswer()
		theirs, _ := other.expectedAnswer()
		sameOrder = sameOrder && mine == theirs
	}
	if sameOrder {
		t.Error("the codes come in a fixed order")
	}

	if answer, err := NewApprover(newFakeTerminal(), ConfirmWithY).expectedAnswer(); err != nil || answer != "y" {
		t.Errorf("got %q, %v", answer, err)
	}
	if answer, err := NewApprover(newFakeTerminal(), Confirmation(7)).expectedAnswer(); err == nil {
		t.Errorf("unknown confirmation expects %q", answer)
	}
}
