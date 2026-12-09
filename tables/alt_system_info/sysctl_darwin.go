package alt_system_info

import "golang.org/x/sys/unix"

// hostSysctl reads the running host's sysctl values.
type hostSysctl struct{}

func (hostSysctl) String(name string) (string, error) { return unix.Sysctl(name) }
func (hostSysctl) Uint32(name string) (uint32, error) { return unix.SysctlUint32(name) }
func (hostSysctl) Uint64(name string) (uint64, error) { return unix.SysctlUint64(name) }
