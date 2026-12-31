package audit

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func makeDirectories(t *testing.T, paths ...string) {
	t.Helper()
	for _, path := range paths {
		if err := os.MkdirAll(path, 0o700); err != nil {
			t.Fatal(err)
		}
	}
}

// assertNotOpened fails if a log was opened or a file was created below root.
func assertNotOpened(t *testing.T, config Config, root, problem string) {
	t.Helper()
	log, err := Open(config)
	if err == nil {
		_ = log.Close()
		t.Fatalf("opened %s", log.Path())
	}
	if !strings.Contains(err.Error(), problem) {
		t.Errorf("the error does not name %q: %v", problem, err)
	}
	if files := logFiles(t, root); len(files) != 0 {
		t.Errorf("created %v", files)
	}
}

func logFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(path string, entry os.DirEntry, err error) error {
		if err == nil && !entry.IsDir() && strings.HasSuffix(path, ".jsonl") {
			files = append(files, path)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestLogInTheSandboxIsRefused(t *testing.T) {
	for name, directory := range map[string]string{
		"mounted itself": "app",
		"below":          "app/logs",
		"far below":      "app/a/b/c",
		"dots":           "logs/../app/logs",
		"link":           "link",
		"below a link":   "link/logs",
		"link into it":   "deep-link", // none of its parents is the mounted directory
	} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			app := filepath.Join(root, "app")
			makeDirectories(t, filepath.Join(app, "deep"), filepath.Join(root, "logs"), filepath.Join(root, "other"))
			if err := os.Symlink(app, filepath.Join(root, "link")); err != nil {
				t.Skip(err) // Windows permits links only to administrators.
			}
			if err := os.Symlink(filepath.Join(app, "deep"), filepath.Join(root, "deep-link")); err != nil {
				t.Fatal(err)
			}
			config := Config{Directory: root + "/" + directory, Mounted: []string{filepath.Join(root, "other"), app}}
			assertNotOpened(t, config, root, "sandbox")
		})
	}
}

func TestMountedThroughALinkIsRecognized(t *testing.T) {
	root := t.TempDir()
	app, link := filepath.Join(root, "app"), filepath.Join(root, "link")
	makeDirectories(t, app)
	if err := os.Symlink(app, link); err != nil {
		t.Skip(err)
	}
	assertNotOpened(t, Config{Directory: filepath.Join(app, "logs"), Mounted: []string{link}}, root, "sandbox")
}

// Names differ only in upper and lower case on macOS and Windows.
func TestOtherCaseIsRecognized(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	makeDirectories(t, app)
	other := filepath.Join(root, "APP")
	if _, err := os.Stat(other); err != nil {
		t.Skip("this file system distinguishes upper and lower case")
	}
	assertNotOpened(t, Config{Directory: filepath.Join(other, "logs"), Mounted: []string{app}}, root, "sandbox")
}

func TestRelativeDirectoryIsChecked(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	assertNotOpened(t, Config{Directory: "logs", Mounted: []string{root}}, root, "sandbox")
}

func TestMountedDirectoriesMustBeNamed(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, mounted := range map[string][]string{
		"none":           nil,
		"empty name":     {""},
		"does not exist": {filepath.Join(root, "missing")},
		"one is missing": {t.TempDir(), filepath.Join(root, "missing")},
		"a file":         {file},
	} {
		t.Run(name, func(t *testing.T) {
			assertNotOpened(t, Config{Directory: filepath.Join(root, "logs"), Mounted: mounted}, root, "mounted")
		})
	}
}

func TestSimilarNameIsPermitted(t *testing.T) {
	root := t.TempDir()
	app := filepath.Join(root, "app")
	makeDirectories(t, app)
	log, err := Open(Config{Directory: filepath.Join(root, "app-logs"), Mounted: []string{app}})
	if err != nil {
		t.Fatal(err)
	}
	if err := log.Close(); err != nil {
		t.Error(err)
	}
}

func TestDefaultDirectoryOnLinux(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("/var/me is not an absolute path on Windows")
	}
	t.Setenv("HOME", "/home/me")
	for state, want := range map[string]string{
		"":          "/home/me/.local/state/nottonight/audit",
		"/var/me":   "/var/me/nottonight/audit",
		"relative":  "/home/me/.local/state/nottonight/audit",
		"./.state":  "/home/me/.local/state/nottonight/audit",
		"~/.states": "/home/me/.local/state/nottonight/audit",
	} {
		t.Setenv("XDG_STATE_HOME", state)
		if got, err := defaultDirectory("linux"); err != nil || filepath.ToSlash(got) != want {
			t.Errorf("%q: %q, %v", state, got, err)
		}
	}
}

func TestNoHomeNoLog(t *testing.T) {
	if os.PathSeparator != '/' {
		t.Skip("Windows does not use these variables")
	}
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	root := t.TempDir()
	t.Chdir(root)
	for _, home := range []string{"", "relative"} {
		t.Setenv("HOME", home)
		for _, system := range []string{"linux", "darwin", "windows"} {
			if got, err := defaultDirectory(system); err == nil {
				t.Errorf("home %q on %s: %q", home, system, got)
			}
		}
		assertNotOpened(t, Config{Mounted: []string{t.TempDir()}}, root, "directory")
	}
}

func TestDefaultDirectoryIsUsed(t *testing.T) {
	// The log resolves links, and the temporary directory of macOS is one.
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("XDG_STATE_HOME", "")
	t.Setenv("LocalAppData", home)
	base := filepath.Join(home, ".local", "state")
	switch runtime.GOOS {
	case "darwin":
		base = filepath.Join(home, "Library", "Application Support")
	case "windows":
		base = home
	}
	log, err := Open(Config{Mounted: []string{t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = log.Close() }()
	if filepath.Dir(log.Path()) != filepath.Join(base, "nottonight", "audit") {
		t.Errorf("log lies in %s", log.Path())
	}
}
