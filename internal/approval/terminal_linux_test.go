package approval

import (
	"bufio"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

// helperVariable makes the test binary act as the program in the terminal.
const helperVariable = "NOTTONIGHT_TERMINAL_HELPER"

// helperCommand starts the helper from a shell. The path comes from the
// environment, so that the command itself is constant.
const helperCommand = `exec "$NOTTONIGHT_TEST_BINARY" -test.run='^TestTerminalHelper$'`

func helperEnvironment(mode string) []string {
	return append(os.Environ(), "SHELL=/bin/sh", helperVariable+"="+mode, "NOTTONIGHT_TEST_BINARY="+os.Args[0])
}

// TestTerminalHelper is not a test. It runs as a child process that has a
// terminal of its own, and reports what it reads there.
func TestTerminalHelper(t *testing.T) {
	mode := os.Getenv(helperVariable)
	if mode == "" {
		t.Skip("only used as a child process")
	}
	terminal, err := OpenTerminal()
	if err != nil {
		t.Fatalf("no terminal: %v", err)
	}
	say := func(text string) {
		if _, err := io.WriteString(terminal, text+"\n"); err != nil {
			t.Fatal(err)
		}
	}
	if mode == "ask" {
		say("GOT[" + askWithRedirectedInput(t, terminal) + "]")
		return
	}
	say("READY")
	// The input has to arrive while nobody reads. Nothing tells a program that
	// an unfinished line is waiting, hence the fixed time.
	time.Sleep(500 * time.Millisecond)
	if mode == "discard" {
		if err := terminal.DiscardInput(); err != nil {
			t.Fatal(err)
		}
	}
	say("READING")
	answer, err := readLine(terminal)
	if err != nil {
		t.Fatal(err)
	}
	say("GOT[" + answer + "]")
}

// askWithRedirectedInput asks a question that "y" approves, while a program
// feeds "y" into standard input. It returns how the question ended and what
// standard input contained.
func askWithRedirectedInput(t *testing.T, terminal Terminal) string {
	_, err := NewApprover(terminal, ConfirmWithY).Ask(t.Context(), validRequest(t))
	result := "approved"
	var denied *Denied
	if errors.As(err, &denied) {
		result = "denied:" + string(denied.Cause)
	}
	piped, err := readLine(os.Stdin)
	if err != nil {
		t.Fatalf("nothing was piped in: %v", err)
	}
	return result + ", piped " + piped
}

// answerInTerminal types text before the helper reads, presses Enter
// afterwards, and returns the line that the helper got.
func answerInTerminal(t *testing.T, mode, typedAhead string) string {
	t.Helper()
	// script comes with util-linux and creates a terminal for the command.
	command := exec.Command("script", "-qec", helperCommand, "/dev/null")
	command.Env = helperEnvironment(mode)
	return converse(t, command, map[string]string{"READY": typedAhead, "READING": "\n"})
}

// converse runs a command and types the reply whenever a line of its output
// contains the marker. It returns what the helper reports in GOT[...].
func converse(t *testing.T, command *exec.Cmd, replies map[string]string) string {
	t.Helper()
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	output, err := command.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	watchdog := time.AfterFunc(20*time.Second, func() { _ = command.Process.Kill() })
	defer watchdog.Stop()

	send := func(text string) {
		if _, err := io.WriteString(input, text); err != nil {
			t.Fatal(err)
		}
	}
	answer, seen := "nothing", []string{}
	lines := bufio.NewScanner(output)
	for lines.Scan() {
		line := lines.Text()
		seen = append(seen, line)
		// The terminal echoes typed text, so a marker may follow on the same line.
		for marker, reply := range replies {
			if strings.Contains(line, marker) {
				send(reply)
			}
		}
		if _, rest, found := strings.Cut(line, "GOT["); found {
			answer, _, _ = strings.Cut(rest, "]")
		}
	}
	_ = input.Close()
	if err := command.Wait(); err != nil {
		t.Fatalf("helper failed: %v\n%s", err, strings.Join(seen, "\n"))
	}
	return answer
}

func TestDiscardInputDropsTypedAheadText(t *testing.T) {
	for name, typedAhead := range map[string]string{
		"without Enter": "y",
		"with Enter":    "y\n",
		"several lines": "y\ny\ny",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			// Without discarding, the text does arrive. Otherwise the second half
			// of the test would prove nothing.
			if answer := answerInTerminal(t, "keep", typedAhead); answer != "y" {
				t.Fatalf("typed-ahead text did not arrive: %q", answer)
			}
			if answer := answerInTerminal(t, "discard", typedAhead); answer != "" {
				t.Errorf("typed-ahead text survived: %q", answer)
			}
		})
	}
}

// The broker must not take answers from standard input, nor show the question on
// standard output, where nobody might see it.
func TestPipedAnswersDoNotApprove(t *testing.T) {
	t.Parallel()
	const pipeline = `yes y | "$NOTTONIGHT_TEST_BINARY" -test.run='^TestTerminalHelper$' >/dev/null`
	command := exec.Command("script", "-qec", pipeline, "/dev/null")
	command.Env = helperEnvironment("ask")
	// The summary is the last complete line before the question.
	answer := converse(t, command, map[string]string{"1 WRITE, account": "n\n"})
	if answer != "denied:answer, piped y" {
		t.Errorf("got %q", answer)
	}
}

func TestDiscardInputFailsWithoutTerminal(t *testing.T) {
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = reader.Close(), writer.Close() }()
	if err := discardInput(reader); err == nil {
		t.Error("discarding the input of a pipe reported success")
	}
}

// A process in a new session has no terminal, like a background service.
func TestOpenTerminalFailsWithoutTerminal(t *testing.T) {
	command := exec.Command("/bin/sh", "-c", helperCommand)
	command.Env = helperEnvironment("keep")
	command.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	output, err := command.CombinedOutput()
	if err == nil || !strings.Contains(string(output), "no terminal") {
		t.Errorf("expected a failure to open the terminal, got %v:\n%s", err, output)
	}
}
