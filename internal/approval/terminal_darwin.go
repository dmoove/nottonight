package approval

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

// discardInput drops the input that the kernel holds for the terminal. It fails
// if the file is not a terminal. It compiles, but has not been
// run on macOS yet.
func discardInput(file *os.File) error {
	connection, err := file.SyscallConn()
	if err != nil {
		return fmt.Errorf("discard input: %w", err)
	}
	// FREAD selects the input queue. Unlike Linux, macOS wants a pointer to it.
	const fread = 1
	queue := int32(fread)
	var result syscall.Errno
	err = connection.Control(func(descriptor uintptr) {
		//nolint:gosec // The ioctl needs a pointer. It is converted inside the call, as package unsafe requires.
		_, _, result = syscall.Syscall(syscall.SYS_IOCTL, descriptor, syscall.TIOCFLUSH, uintptr(unsafe.Pointer(&queue)))
	})
	if err != nil {
		return fmt.Errorf("discard input: %w", err)
	}
	if result != 0 {
		return fmt.Errorf("discard input: %w", result)
	}
	return nil
}
