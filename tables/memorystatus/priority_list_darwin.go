//go:build darwin

package memorystatus

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	sysMemorystatusControl = 440 // memorystatus_control in bsd/kern/syscalls.master in XNU
	cmdGetPriorityList     = 1   // MEMORYSTATUS_CMD_GET_PRIORITY_LIST, which only reads

	// maxBufferSize is MEMORYSTATUS_BUFFERSIZE_MAX, the largest buffer the kernel accepts for the whole list. It holds 2730 processes.
	maxBufferSize = 65536
)

/*
priorityList returns the kernel's memorystatus_priority_entry_t for one pid, or for every process if pid is allPIDs. A pid that does not exist is an empty list. It needs root.

memorystatus_control is not in the macOS SDK, only in Apple's published XNU source, so it is called by number. For one pid the buffer has to be exactly one entry. For the whole list it is always the largest one allowed: the kernel fails the call if the list does not fit, and asking for the size first would leave a gap for more processes to start.
*/
func priorityList(pid int32) ([]byte, error) {
	size := entrySize
	if pid == allPIDs {
		size = maxBufferSize
	}
	buf := make([]byte, size)
	n, _, errno := unix.Syscall6(sysMemorystatusControl, cmdGetPriorityList, uintptr(pid), 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)), 0)
	if errno != 0 {
		if pid != allPIDs && errors.Is(errno, unix.ESRCH) {
			return nil, nil
		}
		if errors.Is(errno, unix.EPERM) {
			return nil, fmt.Errorf("memorystatus_control needs root: %w", errno)
		}
		return nil, fmt.Errorf("memorystatus_control: %w", errno)
	}
	if n > uintptr(len(buf)) {
		return nil, fmt.Errorf("memorystatus_control returned %d bytes for a buffer of %d", n, len(buf))
	}
	return buf[:n], nil
}
