package approval

import (
	"fmt"
	"os"
	"syscall"
)

// tcflsh is the ioctl request TCFLSH. Package syscall does not define it on
// amd64. The value is the same on amd64 and arm64, but not on every processor;
// checkPlatform rejects the others.
const tcflsh = 0x540B

// discardInput drops the input that the kernel holds for the terminal. It fails
// if the file is not a terminal.
func discardInput(file *os.File) error {
	connection, err := file.SyscallConn()
	if err != nil {
		return fmt.Errorf("discard input: %w", err)
	}
	var result syscall.Errno
	err = connection.Control(func(descriptor uintptr) {
		_, _, result = syscall.Syscall(syscall.SYS_IOCTL, descriptor, tcflsh, syscall.TCIFLUSH)
	})
	if err != nil {
		return fmt.Errorf("discard input: %w", err)
	}
	if result != 0 {
		return fmt.Errorf("discard input: %w", result)
	}
	return nil
}
