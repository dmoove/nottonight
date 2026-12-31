package main

import (
	"fmt"
	"io"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
)

// silencedProcess does what a library in the broker could do. It runs in a process
// of its own, because silence changes the whole program.
func silencedProcess() int {
	before := inodes()
	release, err := silence()
	if err != nil {
		return 10
	}
	defer release()
	// Go closes a file that nobody refers to any more. A network connection could
	// then get the number of standard error, and with it the message of a crash.
	for range 3 {
		runtime.GC()
		time.Sleep(10 * time.Millisecond)
	}
	if !slices.Equal(before, inodes()) {
		return 13
	}
	log.Print("LEAK by log")
	slog.Error("LEAK by slog")
	fmt.Println("LEAK by standard output")
	_, _ = fmt.Fprintln(os.Stderr, "LEAK by standard error")
	// The AWS SDK starts a credential_process with exactly these streams.
	helper := exec.Command(os.Args[0]) //nolint:gosec // starts the test binary itself
	helper.Env = append(os.Environ(), childMode+"=helper")
	helper.Stdin, helper.Stderr = os.Stdin, os.Stderr
	if _, err := helper.Output(); err != nil {
		return 11
	}
	if input, err := io.ReadAll(os.Stdin); err != nil || len(input) > 0 {
		return 12
	}
	return 0
}

// helperProgram is a credential_process that asks the human for something.
func helperProgram() int {
	_, _ = os.Stderr.WriteString("LEAK by a helper program: enter MFA code")
	if input, err := io.ReadAll(os.Stdin); err != nil || len(input) > 0 {
		return 20
	}
	return 0
}

func TestSilence(t *testing.T) {
	process := exec.Command(os.Args[0]) //nolint:gosec // starts the test binary itself
	process.Env = append(os.Environ(), childMode+"=silence")
	process.Stdin = strings.NewReader("1234\n")
	output, err := process.CombinedOutput()
	if err != nil {
		t.Errorf("the process failed: %v", err)
	}
	if len(output) > 0 {
		t.Errorf("something was written: %s", output)
	}
}
