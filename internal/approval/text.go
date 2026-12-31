package approval

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// lineWidth is the longest line that is ever shown, in characters. The package
// wraps by itself, because a line wrapped by the terminal has no prefix.
const lineWidth = 72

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
// breaks; plaintext.Visible and strconv.Quote make sure of that.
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
