package approval

import "testing"

// The numbers behind discarding input differ between processors. On MIPS and
// PowerPC, Linux uses another one than on x86 and ARM.
func TestOnlyCheckedPlatformsAreSupported(t *testing.T) {
	for _, system := range []string{"linux", "darwin", "windows"} {
		for _, processor := range []string{"amd64", "arm64"} {
			if err := checkPlatform(system, processor); err != nil {
				t.Errorf("%s/%s: %v", system, processor, err)
			}
		}
		for _, processor := range []string{
			"mips", "mipsle", "mips64", "mips64le", "ppc64", "ppc64le", "386", "arm", "riscv64", "s390x", "loong64", "",
		} {
			if err := checkPlatform(system, processor); err == nil {
				t.Errorf("accepted %s/%s", system, processor)
			}
		}
	}
	for _, system := range []string{"freebsd", "js", ""} {
		if err := checkPlatform(system, "amd64"); err == nil {
			t.Errorf("accepted %s/amd64", system)
		}
	}
}
