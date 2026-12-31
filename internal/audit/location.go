package audit

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

// findDirectory returns the absolute path of the directory for the log. It
// creates missing directories, readable by the owner only.
//
// It rejects a directory that the sandbox can see. The agent could otherwise read
// the log, change it, or replace the directory by a link (T11).
func findDirectory(config Config) (string, error) {
	directory := config.Directory
	if directory == "" {
		location, err := defaultDirectory(runtime.GOOS)
		if err != nil {
			return "", err
		}
		directory = location
	}
	directory, err := filepath.Abs(directory)
	if err != nil {
		return "", fmt.Errorf("find the directory of the audit log: %w", err)
	}
	if err := createDirectory(directory); err != nil {
		return "", fmt.Errorf("create the directory of the audit log: %w", err)
	}
	// From here on only the real path counts, so that a link cannot hide where the
	// log lies.
	directory, err = filepath.EvalSymlinks(directory)
	if err != nil {
		return "", fmt.Errorf("find the directory of the audit log: %w", err)
	}
	if err := checkOutside(directory, config.Mounted); err != nil {
		return "", err
	}
	return directory, nil
}

// defaultDirectory returns where a program keeps its state on the system. It
// fails if this is not known: any other place, such as the current directory,
// could be the workspace of the sandbox.
func defaultDirectory(system string) (string, error) {
	base, err := stateDirectory(system)
	if err != nil {
		return "", fmt.Errorf("find a directory for the audit log: %w", err)
	}
	if !filepath.IsAbs(base) {
		return "", errors.New("find a directory for the audit log: the home directory is not an absolute path")
	}
	return filepath.Join(base, "nottonight", "audit"), nil
}

// stateDirectory returns the directory of the user for application state.
func stateDirectory(system string) (string, error) {
	switch system {
	case "darwin":
		return os.UserConfigDir() // ~/Library/Application Support
	case "windows":
		return os.UserCacheDir() // %LocalAppData%, which is not only for caches
	}
	// The XDG specification says that a relative path must be ignored.
	if state := os.Getenv("XDG_STATE_HOME"); filepath.IsAbs(state) {
		return state, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".local", "state"), nil
}

// createDirectory creates a directory and its missing parents. Each new one is
// stored in its parent, otherwise a hard stop of the computer could lose the
// directory together with the log.
func createDirectory(path string) error {
	_, err := os.Stat(path)
	if !errors.Is(err, os.ErrNotExist) {
		return err // nil if it exists
	}
	parent := filepath.Dir(path)
	if err := createDirectory(parent); err != nil {
		return err
	}
	// Another broker can create it at the same moment.
	if err := os.Mkdir(path, 0o700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	return syncDirectory(parent)
}

// checkOutside rejects a directory that is one of the mounted ones or lies below
// one. It also rejects an empty list and a mounted directory that does not exist:
// the operator has then forgotten or mistyped it, and the check would say nothing.
//
// It compares the directories themselves and not their names. Names differ for
// links, and for upper and lower case on macOS and Windows.
func checkOutside(directory string, mounted []string) error {
	if len(mounted) == 0 {
		return errors.New("no mounted directory is named, so it is not known what the sandbox can see")
	}
	for _, mount := range mounted {
		visible, err := os.Stat(mount)
		if err != nil {
			return fmt.Errorf("check the mounted directory %q: %w", mount, err)
		}
		if !visible.IsDir() {
			return fmt.Errorf("the mounted directory %q is not a directory", mount)
		}
		inside, err := liesIn(directory, visible)
		if err != nil {
			return fmt.Errorf("check the directory of the audit log: %w", err)
		}
		if inside {
			return fmt.Errorf("the sandbox can see the audit log: %q lies in %q", directory, mount)
		}
	}
	return nil
}

// liesIn reports whether the directory or one of its parents is the other one.
// The path must be absolute and free of links.
func liesIn(directory string, other os.FileInfo) (bool, error) {
	for {
		info, err := os.Stat(directory)
		if err != nil {
			return false, err
		}
		if os.SameFile(info, other) {
			return true, nil
		}
		parent := filepath.Dir(directory)
		if parent == directory {
			return false, nil
		}
		directory = parent
	}
}
