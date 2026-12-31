// Package audit stores what the broker did as JSON Lines (FR-09).
//
// The server hands out credentials only after their issuance was recorded. An
// error of this package therefore stops the issuance, and a wrong success would
// be the worst fault: credentials that nobody knows of. Every doubt is an error.
//
// The texts come from the agent. They must not break a line or control the
// terminal of whoever reads the log.
package audit

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"sync"
	"time"

	"github.com/dmoove/nottonight/internal/server"
)

const (
	// maxSize is the most that one run writes. Whoever has the token can cause
	// records without a human and would otherwise fill the disk of the host.
	maxSize = 64 << 20
	// reservedSize is kept free for the last record, which says that the log is
	// full.
	reservedSize = 512

	// kindFull is the kind of that record. It is not an event of the server.
	kindFull = "log-full"
)

var (
	errClosed = errors.New("the audit log is closed")
	errFull   = errors.New("the audit log of this run is full, restart the broker")
)

// Config says where the log lies. All values come from the operator.
type Config struct {
	// Directory is the directory of the log. If it is empty, the log lies in the
	// directory of the user for application state.
	Directory string
	// Mounted are all directories of the host that the sandbox can see. At least
	// one is needed.
	Mounted []string
}

// file is what the log needs of a file. It is an interface so that tests can let
// the disk fail.
type file interface {
	io.WriteCloser
	// Sync returns nil only if everything written is on the disk.
	Sync() error
}

// Log is the audit log of one run. Only Open creates one that works. It can be
// used in parallel.
type Log struct {
	path  string
	limit int64
	// broken is closed together with the first err.
	broken chan struct{}

	// mutex protects everything below. It is held while a line is written, so
	// lines cannot mix.
	mutex  sync.Mutex
	file   file
	size   int64
	closed bool
	// err is why nothing more is accepted.
	err error
}

var _ server.AuditLog = (*Log)(nil)

// Open creates the file for this run. Files of earlier runs are not touched, also
// if one ends with half a line.
//
// It rejects a directory that the sandbox can see or that others have access to,
// and a configuration that names no mounted directory. The broker must not start
// then. The error is for the operator.
func Open(config Config) (*Log, error) {
	directory, err := findDirectory(config)
	if err != nil {
		return nil, err
	}
	name := newFileName(time.Now())
	created, err := createFile(directory, name)
	if err != nil {
		return nil, err
	}
	return newLog(created, filepath.Join(directory, name), maxSize), nil
}

func newLog(empty file, path string, limit int64) *Log {
	return &Log{file: empty, path: path, limit: limit, broken: make(chan struct{})}
}

// Record implements server.AuditLog. It returns nil only after the system has
// confirmed that the whole line is on the disk.
//
// It rejects a faulty event without any effect. It also rejects everything after
// the first failed write, after Close, and once the log is full. There is no gap:
// no kind of event is left out to save space, because an agent could then flood
// the log first and act without records afterwards.
func (l *Log) Record(event server.Event) error {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.file == nil {
		return errClosed // the zero value
	}
	if l.err != nil {
		return fmt.Errorf("nothing more is recorded: %w", l.err)
	}
	// The time is taken under the lock, so that the lines are in its order.
	now := time.Now()
	line, err := encodeLine(now, event)
	if err != nil {
		return err
	}
	if l.size+int64(len(line)) > l.limit-reservedSize {
		l.end(errors.Join(errFull, l.storeLast(now)))
		return l.err
	}
	if err := l.store(line); err != nil {
		l.end(err)
		return l.err
	}
	return nil
}

// store writes a line and waits until it is on the disk. It fails if the line was
// not written completely or the system does not confirm it.
//
// The caller must not try again. After a failed Sync, Linux can forget the data
// and report success the next time. After half a line, the next one would continue
// it.
func (l *Log) store(line []byte) error {
	written, err := l.file.Write(line)
	l.size += int64(written)
	if err == nil && written != len(line) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("write the audit log: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return fmt.Errorf("store the audit log on the disk: %w", err)
	}
	return nil
}

// storeLast writes the record that explains why the file ends.
func (l *Log) storeLast(now time.Time) error {
	line, err := record{Time: formatTime(now), Kind: kindFull, Detail: errFull.Error()}.encode()
	if err != nil {
		return err
	}
	return l.store(line)
}

// end makes the log reject everything from now on.
func (l *Log) end(reason error) {
	l.err = reason
	close(l.broken)
}

// Broken returns a channel that is closed once the log accepts nothing more. The
// broker should stop then: every issuance would be refused, and only Err says why.
func (l *Log) Broken() <-chan struct{} { return l.broken }

// Err returns why the log accepts nothing more, or nil if it still does.
func (l *Log) Err() error {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	return l.err
}

// Path returns the file of this run.
func (l *Log) Path() string { return l.path }

// Close closes the file. Later records are rejected. Further calls do nothing.
func (l *Log) Close() error {
	l.mutex.Lock()
	defer l.mutex.Unlock()
	if l.file == nil || l.closed {
		return nil
	}
	l.closed = true
	if l.err == nil {
		l.end(errClosed)
	}
	return l.file.Close()
}
