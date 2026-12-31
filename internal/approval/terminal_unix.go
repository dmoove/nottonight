//go:build linux || darwin

package approval

import (
	"fmt"
	"os"
	"runtime"
)

// unixTerminal is the controlling terminal of the process.
type unixTerminal struct {
	*os.File
}

// OpenTerminal opens the terminal that the broker was started from. It does not
// use standard input and output, because those can be redirected: a program
// could then feed in answers, or nobody would see the question. It fails if the
// process has no terminal or the platform was not checked, and the broker must not start then.
func OpenTerminal() (Terminal, error) {
	if err := checkPlatform(runtime.GOOS, runtime.GOARCH); err != nil {
		return nil, err
	}
	file, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open the terminal: %w", err)
	}
	return unixTerminal{file}, nil
}

// DiscardInput implements Terminal. It never reports success on a platform that
// was not checked.
func (t unixTerminal) DiscardInput() error {
	if err := checkPlatform(runtime.GOOS, runtime.GOARCH); err != nil {
		return err
	}
	return discardInput(t.File)
}
