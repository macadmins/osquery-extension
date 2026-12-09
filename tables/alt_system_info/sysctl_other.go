//go:build !darwin

package alt_system_info

import "errors"

var errSysctlUnsupported = errors.New("sysctl is only read on macOS")

// hostSysctl has no values off macOS: the table is only registered there, and this keeps the package building.
type hostSysctl struct{}

func (hostSysctl) String(string) (string, error) { return "", errSysctlUnsupported }
func (hostSysctl) Uint32(string) (uint32, error) { return 0, errSysctlUnsupported }
func (hostSysctl) Uint64(string) (uint64, error) { return 0, errSysctlUnsupported }
