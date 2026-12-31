package main

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"
)

// splitLikeAShell takes a text apart as a POSIX shell does, for the characters
// that describeCommand uses. Everything else with a meaning is an error.
func splitLikeAShell(text string) ([]string, error) {
	var words []string
	var word strings.Builder
	started, quoted := false, false
	for index := 0; index < len(text); index++ {
		char := text[index]
		switch {
		case quoted && char == '\'':
			quoted = false
		case quoted:
			word.WriteByte(char)
		case char == '\'':
			quoted, started = true, true
		case char == '\\' && index+1 < len(text):
			index++
			word.WriteByte(text[index])
			started = true
		case char == ' ':
			if started {
				words = append(words, word.String())
			}
			word.Reset()
			started = false
		case strings.IndexByte("$`\"\\;&|<>()*?[]{}#~!\n\t", char) >= 0:
			return nil, errors.New("character with a meaning outside of quotes")
		default:
			word.WriteByte(char)
			started = true
		}
	}
	if quoted {
		return nil, errors.New("open quote")
	}
	if started {
		words = append(words, word.String())
	}
	return words, nil
}

func TestDescribeCommand(t *testing.T) {
	for expected, command := range map[string][]string{
		`aws s3 cp a.txt s3://bucket/key`:   {"aws", "s3", "cp", "a.txt", "s3://bucket/key"},
		`echo 'a b'`:                        {"echo", "a b"},
		`echo a b`:                          {"echo", "a", "b"},
		`echo ''`:                           {"echo", ""},
		`echo 'it'\''s'`:                    {"echo", "it's"},
		`echo '$(id)' ';' '*' '"' '\' '~'`:  {"echo", "$(id)", ";", "*", `"`, `\`, "~"},
		`'A=b' --name=value`:                {"A=b", "--name=value"},
		"echo 'a\nb'":                       {"echo", "a\nb"},
		`echo 'Büro'`:                       {"echo", "Büro"},
		`'my program' -- -x`:                {"my program", "--", "-x"},
		"echo '\x1b[2J'":                    {"echo", "\x1b[2J"},
		`echo 'a'\'''\''b'`:                 {"echo", "a''b"},
		`echo '#x' '!x' '{a,b}' '[a]' '|x'`: {"echo", "#x", "!x", "{a,b}", "[a]", "|x"},
	} {
		text, err := describeCommand(command)
		if err != nil || text != expected {
			t.Errorf("got %q, %v, expected %q", text, err, expected)
		}
		words, err := splitLikeAShell(text)
		if err != nil || !slices.Equal(words, command) {
			t.Errorf("%q reads as %q, %v", text, words, err)
		}
	}
}

func TestDescribeCommandRejectsWhatCannotBeShown(t *testing.T) {
	for _, command := range [][]string{nil, {}, {"echo", "\xff"}, {"\xc3"}, {"echo", "a\x00b"}} {
		if text, err := describeCommand(command); err == nil {
			t.Errorf("%q became %q", command, text)
		}
	}
}

func FuzzDescribeCommand(f *testing.F) {
	f.Add("echo", "a b", "it's")
	f.Add("A=b", "", "\\'")
	f.Fuzz(func(t *testing.T, program, first, second string) {
		command := []string{program, first, second}
		text, err := describeCommand(command)
		if err != nil {
			joined := program + first + second
			if utf8.ValidString(program) && utf8.ValidString(first) && utf8.ValidString(second) && !strings.Contains(joined, "\x00") {
				t.Fatalf("%q was rejected: %v", command, err)
			}
			return
		}
		words, err := splitLikeAShell(text)
		if err != nil || !slices.Equal(words, command) {
			t.Fatalf("%q became %q, which reads as %q, %v", command, text, words, err)
		}
	})
}
