package approval

import (
	"errors"
	"fmt"
	"io"
	"strings"
)

// maxAnswerLength is more than any expected answer needs.
const maxAnswerLength = 64

// Terminal is where a human sees requests and answers them. It is an interface
// so that tests need no real terminal; the broker uses OpenTerminal.
type Terminal interface {
	io.ReadWriter
	// DiscardInput drops everything that was typed but not read yet, including
	// an unfinished line. If it cannot make sure of that, it returns an error.
	DiscardInput() error
}

// errAnswerTooLong is returned for a line that cannot be an answer.
var errAnswerTooLong = errors.New("the answer is too long")

// readLine reads one line and returns it without its line ending. Nothing else
// is removed, because an answer must match exactly.
//
// It rejects input that ends without a line ending: half a line is not an
// answer. It reads an overlong line to its end before it rejects it, so that the
// rest cannot become the next answer. Reading single bytes makes sure that
// nothing beyond the line is taken from the terminal, where DiscardInput could
// not reach it.
func readLine(input io.Reader) (string, error) {
	var line strings.Builder
	tooLong := false
	char := make([]byte, 1)
	for {
		if _, err := io.ReadFull(input, char); err != nil {
			return "", err
		}
		if char[0] == '\n' {
			break
		}
		if line.Len() == maxAnswerLength {
			tooLong = true
			continue
		}
		line.WriteByte(char[0])
	}
	if tooLong {
		return "", errAnswerTooLong
	}
	// Windows ends a line with \r\n.
	return strings.TrimSuffix(line.String(), "\r"), nil
}

// checkPlatform rejects every platform for which the way to discard input was
// not checked against the definitions of the system. The numbers for it differ
// between processors, and a wrong one can report success without discarding
// anything. The broker must then not start: a "y" typed ahead could approve.
func checkPlatform(system, processor string) error {
	switch system + "/" + processor {
	case "linux/amd64", "linux/arm64",
		"darwin/amd64", "darwin/arm64",
		"windows/amd64", "windows/arm64":
		return nil
	default:
		return fmt.Errorf("the terminal is not supported on %s/%s", system, processor)
	}
}
