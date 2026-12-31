package audit

import (
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"time"
)

// newFileName returns a name for the file of this run. The time is for the human,
// the random part separates brokers that start in the same second.
func newFileName(now time.Time) string {
	return now.UTC().Format("20060102T150405Z") + "-" + rand.Text()[:8] + ".jsonl"
}

// createFile creates the file in the directory and stores its entry there.
//
// It rejects a directory or a file that others have access to, and a name that
// exists already, also as a link: nothing of an earlier run is ever opened. The
// file can only be appended to.
func createFile(directory, name string) (*os.File, error) {
	// Everything goes through this handle, so the checked directory is also the
	// one that is used.
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open the directory of the audit log: %w", err)
	}
	defer func() { _ = root.Close() }()

	info, err := root.Stat(".")
	if err != nil {
		return nil, fmt.Errorf("check the directory of the audit log: %w", err)
	}
	if err := checkPrivate(directory, info); err != nil {
		return nil, err
	}
	created, err := root.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create the audit log: %w", err)
	}
	if err := finishFile(directory, created); err != nil {
		return nil, errors.Join(err, created.Close())
	}
	return created, nil
}

// finishFile checks the permissions of the new file and stores its entry in the
// directory. It rejects a file that others have access to: the file system then
// ignores permissions.
func finishFile(directory string, created *os.File) error {
	info, err := created.Stat()
	if err != nil {
		return fmt.Errorf("check the audit log: %w", err)
	}
	if err := checkPrivate(created.Name(), info); err != nil {
		return err
	}
	if err := syncDirectory(directory); err != nil {
		return fmt.Errorf("store the audit log in its directory: %w", err)
	}
	return nil
}
