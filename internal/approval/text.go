package approval

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// lineWidth is the longest line that is ever shown, in characters. The package
// wraps by itself, because a line wrapped by the terminal has no prefix.
const lineWidth = 72

// visible replaces every character that is not plain by a notation such as
// <U+202E>, or <0xFF> for an invalid byte. Nothing the agent writes can then
// control the terminal or hide in the display (T5). Replacing instead of
// removing shows that something was there: a removed line break would join two
// commands into one.
func visible(text string) string {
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

// saysSomething rejects texts without a letter or digit. Some code points, such
// as the Hangul fillers, count as letters in Unicode but are invisible; they
// do not make a statement either.
func saysSomething(text string) bool {
	for _, char := range text {
		isInvisible := unicode.Is(unicode.Other_Default_Ignorable_Code_Point, char)
		if !isInvisible && (unicode.IsLetter(char) || unicode.IsDigit(char)) {
			return true
		}
	}
	return false
}

// writeWrapped writes text in lines of at most lineWidth characters. The first
// line starts with first, every other one with next, so that a reader can tell
// a continuation from a line of the broker. The text must be free of line
// breaks; visible and strconv.Quote make sure of that.
func writeWrapped(out *strings.Builder, first, next, text string) {
	prefix := first
	chars := []rune(text)
	for {
		size := min(len(chars), lineWidth-utf8.RuneCountInString(prefix))
		out.WriteString(prefix + string(chars[:size]) + "\n")
		chars = chars[size:]
		if len(chars) == 0 {
			return
		}
		prefix = next
	}
}
