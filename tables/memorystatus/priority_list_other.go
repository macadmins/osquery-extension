//go:build !darwin

package memorystatus

import "errors"

// priorityList has nothing to read off macOS, where the table is not registered.
func priorityList(pid int32) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
