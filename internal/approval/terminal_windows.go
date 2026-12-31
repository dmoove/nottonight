package approval

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"syscall"
)

// flushConsoleInputBuffer comes from kernel32.dll, which Windows always loads
// from its system directory. No other DLL can take its place.
var flushConsoleInputBuffer = syscall.NewLazyDLL("kernel32.dll").NewProc("FlushConsoleInputBuffer")

// windowsTerminal is the console of the process. It compiles, but has not been
// run on Windows yet.
type windowsTerminal struct {
	input  *os.File
	output *os.File
}

// OpenTerminal opens the console that the broker was started from. It does not
// use standard input and output, because those can be redirected: a program
// could then feed in answers, or nobody would see the question. It fails if the
// process has no console or the platform was not checked, and the broker must not start then.
func OpenTerminal() (Terminal, error) {
	if err := checkPlatform(runtime.GOOS, runtime.GOARCH); err != nil {
		return nil, err
	}
	// Discarding input needs write access to the input as well.
	input, err := os.OpenFile("CONIN$", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open the console input: %w", err)
	}
	output, err := os.OpenFile("CONOUT$", os.O_RDWR, 0)
	if err != nil {
		return nil, errors.Join(fmt.Errorf("open the console output: %w", err), input.Close())
	}
	return windowsTerminal{input: input, output: output}, nil
}

// Read implements Terminal.
func (t windowsTerminal) Read(buffer []byte) (int, error) { return t.input.Read(buffer) }

// Write implements Terminal.
func (t windowsTerminal) Write(text []byte) (int, error) { return t.output.Write(text) }

// DiscardInput implements Terminal. It never reports success on a platform that
// was not checked.
func (t windowsTerminal) DiscardInput() error {
	if err := checkPlatform(runtime.GOOS, runtime.GOARCH); err != nil {
		return err
	}
	if succeeded, _, err := flushConsoleInputBuffer.Call(t.input.Fd()); succeeded == 0 {
		return fmt.Errorf("discard input: %w", err)
	}
	return nil
}
