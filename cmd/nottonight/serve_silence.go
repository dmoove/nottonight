package main

import (
	"fmt"
	"io"
	"log"
	"os"
	"runtime"
)

// silence keeps everybody but package approval away from the terminal for the rest
// of the run. Approval opens the terminal itself and is not affected.
//
// Without it, other text could appear in the middle of a question. Worse, for a
// profile with credential_process the AWS SDK starts a program with the standard
// input of the broker, which could take the answer of the human.
//
// It changes global variables, because the SDK offers no option for these streams.
// It does not change them back: a request that is being cancelled could still use
// them. It does not stop a program that opens the terminal itself.
//
// The original streams stay open until the caller calls release at the end of the
// run. Go closes a file that nobody refers to any more. A network connection could
// then get the number of standard error, and the Go runtime would send it the message
// of a crash.
func silence() (release func(), err error) {
	nothing, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("silence the other outputs: %w", err)
	}
	originals := []*os.File{os.Stdin, os.Stdout, os.Stderr}
	os.Stdin, os.Stdout, os.Stderr = nothing, nothing, nothing
	// net/http writes here if it is given no logger. slog ends here as well.
	log.SetOutput(io.Discard)
	return func() { runtime.KeepAlive(originals) }, nil
}
