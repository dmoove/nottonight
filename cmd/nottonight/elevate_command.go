package main

import (
	"errors"
	"strings"
	"unicode/utf8"
)

// harmlessSigns are the signs that a POSIX shell takes as they are, in every
// position after the program.
const harmlessSigns = "_@%+=:,./-"

// describeCommand returns the text that the human sees for a command. Different
// commands always have different texts, and a POSIX shell would read the text as
// exactly this command. The text itself is never executed.
//
// It rejects a command that has no exact text: invalid UTF-8 cannot be sent, and
// no program can receive a zero byte. The human would see something else than what
// runs.
func describeCommand(command []string) (string, error) {
	if len(command) == 0 {
		return "", errors.New("the command is missing")
	}
	words := make([]string, len(command))
	for index, argument := range command {
		if !utf8.ValidString(argument) || strings.ContainsRune(argument, 0) {
			return "", errors.New("the command contains characters that cannot be shown")
		}
		words[index] = quote(argument)
	}
	// A shell would take the first word as a variable, not as a program.
	if words[0] == command[0] && strings.Contains(command[0], "=") {
		words[0] = "'" + command[0] + "'"
	}
	return strings.Join(words, " "), nil
}

// quote puts an argument in single quotes unless it is harmless. Within them a
// shell gives no character a meaning, except for the quote itself.
func quote(argument string) string {
	if argument != "" && strings.IndexFunc(argument, needsQuotes) < 0 {
		return argument
	}
	return "'" + strings.ReplaceAll(argument, "'", `'\''`) + "'"
}

// needsQuotes is true for every character that is not known to be harmless.
func needsQuotes(char rune) bool {
	isLetter := char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
	isDigit := char >= '0' && char <= '9'
	return !isLetter && !isDigit && !strings.ContainsRune(harmlessSigns, char)
}
