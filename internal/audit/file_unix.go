//go:build !windows

package audit

import (
	"errors"
	"fmt"
	"os"
)

// checkPrivate rejects a file or directory if group or others have any access.
// It does not correct the permissions: somebody may have read the log already,
// and the operator should know.
func checkPrivate(path string, info os.FileInfo) error {
	const groupAndOthers = 0o077
	mode := info.Mode().Perm()
	if mode&groupAndOthers == 0 {
		return nil
	}
	return fmt.Errorf("others have access to %q (mode %04o): use chmod to restrict it to the owner, "+
		"or another file system if that has no effect", path, mode)
}

// syncDirectory stores the entries of a directory on the disk. Without it, a new
// file can be gone after a hard stop, although its content was stored.
func syncDirectory(path string) error {
	root, err := os.OpenRoot(path)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	directory, err := root.Open(".")
	if err != nil {
		return err
	}
	return errors.Join(directory.Sync(), directory.Close())
}
