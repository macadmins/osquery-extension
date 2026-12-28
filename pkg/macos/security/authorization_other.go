//go:build !darwin

package security

import "errors"

// RightDefinition has no Security.framework to read off macOS, where the table using it is not registered.
func RightDefinition(name string) ([]byte, error) {
	return nil, errors.ErrUnsupported
}
