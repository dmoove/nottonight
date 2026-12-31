//go:build !windows

package audit

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDirectoryOpenToOthersIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o755, 0o750, 0o710, 0o701, 0o720, 0o702, 0o777} {
		root := t.TempDir()
		logs := filepath.Join(root, "logs")
		makeDirectories(t, logs)
		if err := os.Chmod(logs, mode); err != nil {
			t.Fatal(err)
		}
		assertNotOpened(t, Config{Directory: logs, Mounted: []string{t.TempDir()}}, root, "chmod")
		info, err := os.Stat(logs)
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("the mode was changed from %o to %o", mode, info.Mode().Perm())
		}
	}
}

func TestOnlyTheOwnerHasAccess(t *testing.T) {
	old := syscall.Umask(0) // the most permissive one
	defer syscall.Umask(old)
	directory := filepath.Join(t.TempDir(), "a", "b")
	log := openTestLog(t, directory)
	for path, want := range map[string]os.FileMode{
		log.Path(): 0o600, directory: 0o700, filepath.Dir(directory): 0o700,
	} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != want {
			t.Errorf("%s: %v, %v", path, info.Mode(), err)
		}
	}
}

// The entry of the file must be stored too. Only a crash of the system would show
// if this is missing, so the test checks that a failure is not ignored.
func TestDirectoryThatCannotBeStoredIsRefused(t *testing.T) {
	log := openTestLog(t, filepath.Join(t.TempDir(), "logs"))
	if err := finishFile(filepath.Join(t.TempDir(), "missing"), log.file.(*os.File)); err == nil {
		t.Error("accepted")
	}
}

// This is what a file system looks like that ignores permissions.
func TestFileOpenToOthersIsRefused(t *testing.T) {
	for _, mode := range []os.FileMode{0o777, 0o640, 0o604} {
		assertFileRefused(t, mode)
	}
}

func assertFileRefused(t *testing.T, mode os.FileMode) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil {
		t.Fatal(err)
	}
	opened, err := os.OpenInRoot(filepath.Dir(path), "file")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = opened.Close() }()
	if err := finishFile(filepath.Dir(path), opened); err == nil {
		t.Errorf("accepted with mode %o", mode)
	}
}
