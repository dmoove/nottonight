// Package plaintext makes text of an agent safe to look at.
//
// The approval display and the audit log share it, so that there is only one list
// of permitted characters. See T5 and the non-functional requirements in
// docs/spec.md.
package plaintext

import (
	"fmt"
	"strings"
	"unicode/utf8"
)

// Visible replaces every character that is not plain by a notation such as
// <U+202E>, or <0xFF> for an invalid byte. Nothing the agent writes can then
// control the terminal or hide in the display (T5). Replacing instead of
// removing shows that something was there: a removed line break would join two
// commands into one.
func Visible(text string) string {
	var result strings.Builder
	for len(text) > 0 {
		char, size := utf8.DecodeRuneInString(text)
		switch {
		case char == utf8.RuneError && size == 1:
			fmt.Fprintf(&result, "<0x%02X>", text[0])
		case isPlain(char):
			result.WriteRune(char)
		default:
			fmt.Fprintf(&result, "<U+%04X>", char)
		}
		text = text[size:]
	}
	return result.String()
}

// isPlain reports whether a character is shown as it is: printable ASCII and
// the letters and signs of Latin-1 and Latin Extended-A. This is an allowlist,
// because a list of dangerous characters would never be complete.
func isPlain(char rune) bool {
	const softHyphen = 0xAD // invisible in most terminals
	return char >= ' ' && char <= '~' || char >= 0xA1 && char <= 0x17F && char != softHyphen
}
