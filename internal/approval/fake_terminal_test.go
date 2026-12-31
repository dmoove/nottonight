package approval

import (
	"io"
	"strings"
	"sync"
)

// fakeTerminal behaves like a real one in the points that matter for an attack:
// a read only returns once a line is complete, an unfinished line is invisible
// to the program, and discarding drops both.
type fakeTerminal struct {
	mutex   sync.Mutex
	changed *sync.Cond
	typed   string
	ended   bool
	shown   strings.Builder

	// events records the order of calls: "write", "discard", "read".
	events []string

	// onWrite runs before each write, without the lock.
	onWrite    func(text string)
	writeError error
	shortWrite bool
	// discardError makes DiscardInput fail and keep the input.
	discardError error
}

func newFakeTerminal() *fakeTerminal {
	terminal := &fakeTerminal{}
	terminal.changed = sync.NewCond(&terminal.mutex)
	return terminal
}

func (f *fakeTerminal) Read(buffer []byte) (int, error) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.events = append(f.events, "read")
	for !strings.Contains(f.typed, "\n") && !f.ended {
		f.changed.Wait()
	}
	if f.typed == "" {
		return 0, io.EOF
	}
	count := copy(buffer, f.typed)
	f.typed = f.typed[count:]
	return count, nil
}

func (f *fakeTerminal) Write(text []byte) (int, error) {
	if f.onWrite != nil {
		f.onWrite(string(text))
	}
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.events = append(f.events, "write")
	if f.writeError != nil {
		return 0, f.writeError
	}
	if f.shortWrite {
		return len(text) / 2, nil
	}
	return f.shown.Write(text)
}

func (f *fakeTerminal) DiscardInput() error {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.events = append(f.events, "discard")
	if f.discardError != nil {
		return f.discardError
	}
	f.typed = ""
	return nil
}

// enter simulates key presses.
func (f *fakeTerminal) enter(text string) {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.typed += text
	f.changed.Broadcast()
}

// end simulates the end of the input. It also releases a waiting read.
func (f *fakeTerminal) end() {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	f.ended = true
	f.changed.Broadcast()
}

func (f *fakeTerminal) text() string {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return f.shown.String()
}

func (f *fakeTerminal) recordedEvents() []string {
	f.mutex.Lock()
	defer f.mutex.Unlock()
	return append([]string{}, f.events...)
}
