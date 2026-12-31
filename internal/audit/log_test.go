package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/dmoove/nottonight/internal/server"
)

func openTestLog(t *testing.T, directory string) *Log {
	t.Helper()
	log, err := Open(Config{Directory: directory, Mounted: []string{t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = log.Close() })
	return log
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	content, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
	if err != nil {
		t.Fatal(err)
	}
	return content
}

// readLines returns the lines of a file. It fails if the last one is not complete.
func readLines(t *testing.T, path string) []string {
	t.Helper()
	content := readFile(t, path)
	if len(content) == 0 {
		return nil
	}
	text, ended := strings.CutSuffix(string(content), "\n")
	if !ended {
		t.Fatalf("half line in %q", content)
	}
	return strings.Split(text, "\n")
}

// fakeFile fails on demand and records what reaches it.
type fakeFile struct {
	content bytes.Buffer
	calls   []string
	write   func(line []byte) (int, error)
	sync    func() error
}

func (f *fakeFile) Write(line []byte) (int, error) {
	f.calls = append(f.calls, "write")
	if f.write != nil {
		return f.write(line)
	}
	return f.content.Write(line)
}

func (f *fakeFile) Sync() error {
	f.calls = append(f.calls, "sync")
	if f.sync != nil {
		return f.sync()
	}
	return nil
}

func (f *fakeFile) Close() error { f.calls = append(f.calls, "close"); return nil }

func isBroken(log *Log) bool {
	select {
	case <-log.Broken():
		return true
	default:
		return false
	}
}

func TestSuccessMeansWrittenAndSynced(t *testing.T) {
	fake := &fakeFile{}
	log := newLog(fake, "path", maxSize)
	if err := log.Record(fullEvent()); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(fake.calls) != "[write sync]" || isBroken(log) || log.Err() != nil {
		t.Errorf("calls %v, %v", fake.calls, log.Err())
	}
}

func TestFirstErrorEndsTheLog(t *testing.T) {
	diskFull := errors.New("disk full")
	for name, attack := range map[string]struct {
		fail func(*fakeFile)
		want string
	}{
		"nothing written": {func(f *fakeFile) { f.write = func([]byte) (int, error) { return 0, diskFull } }, "disk full"},
		"half written":    {func(f *fakeFile) { f.write = func(l []byte) (int, error) { return len(l) / 2, diskFull } }, "disk full"},
		"half, no error":  {func(f *fakeFile) { f.write = func(l []byte) (int, error) { return len(l) - 1, nil } }, "short write"},
		"not confirmed":   {func(f *fakeFile) { f.sync = func() error { return diskFull } }, "disk full"},
	} {
		for _, before := range []int{0, 3} {
			t.Run(fmt.Sprint(name, " after ", before), func(t *testing.T) {
				fake := &fakeFile{}
				log := newLog(fake, "path", maxSize)
				for range before {
					if err := log.Record(fullEvent()); err != nil {
						t.Fatal(err)
					}
				}
				attack.fail(fake)
				if err := log.Record(fullEvent()); err == nil || !strings.Contains(err.Error(), attack.want) {
					t.Fatalf("got %v", err)
				}
				// The disk works again, but it is not known what the file contains.
				fake.write, fake.sync, fake.calls = nil, nil, nil
				if err := log.Record(fullEvent()); err == nil {
					t.Error("a later record succeeded")
				}
				if len(fake.calls) != 0 {
					t.Errorf("tried again: %v", fake.calls)
				}
				if !isBroken(log) || log.Err() == nil || !strings.Contains(log.Err().Error(), attack.want) {
					t.Errorf("the broker is not told: %v", log.Err())
				}
				if err := log.Close(); err != nil || fmt.Sprint(fake.calls) != "[close]" {
					t.Errorf("close: %v, %v", err, fake.calls)
				}
			})
		}
	}
}

func TestFaultyEventDoesNotEndTheLog(t *testing.T) {
	fake := &fakeFile{}
	log := newLog(fake, "path", maxSize)
	if err := log.Record(server.Event{}); err == nil {
		t.Error("an empty event was recorded")
	}
	if len(fake.calls) != 0 || isBroken(log) {
		t.Errorf("calls %v", fake.calls)
	}
	if err := log.Record(fullEvent()); err != nil {
		t.Error(err)
	}
}

func TestNoRecordAfterClose(t *testing.T) {
	fake := &fakeFile{}
	log := newLog(fake, "path", maxSize)
	if err := errors.Join(log.Close(), log.Close()); err != nil {
		t.Error(err)
	}
	if err := log.Record(fullEvent()); err == nil || fmt.Sprint(fake.calls) != "[close]" {
		t.Errorf("%v, %v", err, fake.calls)
	}
}

func TestZeroLogRecordsNothing(t *testing.T) {
	if err := new(Log).Record(fullEvent()); err == nil {
		t.Error("recorded")
	}
}

func TestParallelRecordsDoNotMix(t *testing.T) {
	log := openTestLog(t, filepath.Join(t.TempDir(), "logs"))
	const names, each = "abcdefgh", 25
	var group sync.WaitGroup
	for writer, name := range names {
		group.Go(func() {
			for i := range each {
				event := fullEvent()
				event.ExchangeID = fmt.Sprintf("%d-%d", writer, i)
				event.Goal = strings.Repeat(string(name), 200)
				if err := log.Record(event); err != nil {
					t.Error(err)
				}
			}
		})
	}
	group.Wait()
	seen := map[any]bool{}
	last := ""
	for _, line := range readLines(t, log.Path()) {
		fields := decode(t, []byte(line))
		id := fields["exchange_id"].(string)
		if seen[id] || fields["goal"] != strings.Repeat(string(names[id[0]-'0']), 200) {
			t.Errorf("mixed or doubled: %s", line)
		}
		seen[id] = true
		if now := fields["time"].(string); len(now) == len(last) && now < last {
			t.Errorf("time goes back from %s to %s", last, now)
		} else {
			last = now
		}
	}
	if len(seen) != len(names)*each {
		t.Errorf("%d records", len(seen))
	}
}

func TestEveryRunHasItsOwnFile(t *testing.T) {
	directory := filepath.Join(t.TempDir(), "logs")
	first := openTestLog(t, directory)
	// The run ends in the middle of a line.
	half := []byte(`{"time":"2026-12-31T16:15:00Z","kind":"iss`)
	if err := os.WriteFile(first.Path(), half, 0o600); err != nil {
		t.Fatal(err)
	}
	paths := map[string]bool{first.Path(): true}
	for range 20 { // all in the same second
		log := openTestLog(t, directory)
		if err := log.Record(fullEvent()); err != nil {
			t.Fatal(err)
		}
		if len(readLines(t, log.Path())) != 1 {
			t.Error("the file contains something else")
		}
		paths[log.Path()] = true
	}
	if len(paths) != 21 || len(logFiles(t, directory)) != 21 {
		t.Errorf("%d files for 21 runs", len(paths))
	}
	if content := readFile(t, first.Path()); !bytes.Equal(content, half) {
		t.Errorf("the earlier file changed: %q", content)
	}
}

func TestExistingFileIsNotOpened(t *testing.T) {
	directory, target := filepath.Join(t.TempDir(), "logs"), filepath.Join(t.TempDir(), "target")
	makeDirectories(t, directory)
	// Without this, a refusal below could have another reason.
	created, err := createFile(directory, "new")
	if err != nil {
		t.Fatal(err)
	}
	if err := created.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, create := range map[string]func(path string) error{
		"file":          func(path string) error { return os.WriteFile(path, []byte("old"), 0o600) },
		"link":          func(path string) error { return os.Symlink(target, path) },
		"dangling link": func(path string) error { return os.Symlink(target+"-new", path) },
	} {
		if err := create(filepath.Join(directory, name)); err != nil {
			t.Skip(err)
		}
		if opened, err := createFile(directory, name); err == nil {
			_ = opened.Close()
			t.Errorf("%s: opened", name)
		}
	}
	if content := readFile(t, target); string(content) != "old" {
		t.Errorf("the target changed: %q", content)
	}
	if _, err := os.Stat(target + "-new"); err == nil {
		t.Error("the target of the link was created")
	}
}

// The file must also refuse to overwrite, not only this package.
func TestFileOnlyAppends(t *testing.T) {
	log := openTestLog(t, filepath.Join(t.TempDir(), "logs"))
	if err := log.Record(fullEvent()); err != nil {
		t.Fatal(err)
	}
	first := readFile(t, log.Path())
	if _, err := log.file.(*os.File).Seek(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := log.Record(fullEvent()); err != nil {
		t.Fatal(err)
	}
	if content := readFile(t, log.Path()); !bytes.HasPrefix(content, first) || len(content) == len(first) {
		t.Errorf("the first record was overwritten: %q", content)
	}
}

func TestFullLogSaysSoAndEnds(t *testing.T) {
	const limit = 20_000
	fake := &fakeFile{}
	log := newLog(fake, "path", limit)
	kinds := []server.EventKind{server.EventRejected, server.EventIssuing, server.EventDenied}
	recorded := 0
	var err error
	for ; err == nil && recorded < 1000; recorded++ {
		event := fullEvent()
		event.Kind = kinds[recorded%len(kinds)]
		err = log.Record(event)
	}
	recorded-- // the last one failed
	if fake.content.Len() > limit || fake.content.Len() < limit-2000 {
		t.Errorf("%d bytes", fake.content.Len())
	}
	lines := strings.Split(strings.TrimSuffix(fake.content.String(), "\n"), "\n")
	if len(lines) != recorded+1 {
		t.Fatalf("%d lines for %d records", len(lines), recorded)
	}
	for i, line := range lines[:recorded] {
		if kind := decode(t, []byte(line))["kind"]; kind != string(kinds[i%len(kinds)]) {
			t.Errorf("line %d: kind %v", i, kind)
		}
	}
	last := decode(t, []byte(lines[recorded]))
	if last["kind"] != "log-full" || last["time"] == nil || !strings.Contains(fmt.Sprint(last["detail"]), "restart") {
		t.Errorf("last line %v", last)
	}
	if !isBroken(log) || log.Err() == nil || !strings.Contains(log.Err().Error(), "full") {
		t.Errorf("the broker is not told: %v", log.Err())
	}
	// A small event would still fit, but there must be no gap.
	small := server.Event{Kind: server.EventIssuing, ExchangeID: "X"}
	before := fake.content.Len()
	if err := log.Record(small); err == nil || fake.content.Len() != before {
		t.Error("recorded after the log was full")
	}
}

// Whatever sizes the lines have, the last record must fit.
func TestLastRecordAlwaysFits(t *testing.T) {
	for limit := int64(1000); limit < 3000; limit += 7 {
		fake := &fakeFile{}
		log := newLog(fake, "path", limit)
		for range 1000 {
			if log.Record(server.Event{Kind: server.EventRejected, ExchangeID: "X"}) != nil {
				break
			}
		}
		if int64(fake.content.Len()) > limit || !strings.Contains(fake.content.String(), "log-full") {
			t.Fatalf("limit %d: %d bytes", limit, fake.content.Len())
		}
	}
}
