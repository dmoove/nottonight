package audit

import "os"

// checkPrivate rejects nothing, because the modes of Go say nothing about access
// on Windows. The default location lies in the profile of the user, which other
// normal users cannot read.
func checkPrivate(string, os.FileInfo) error { return nil }

// syncDirectory does nothing, because the standard library cannot store a
// directory on Windows.
func syncDirectory(string) error { return nil }
