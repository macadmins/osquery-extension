//go:build !darwin

package notify

import "errors"

// ThermalPressureLevel has no notify(3) to read off macOS, where the table using it is not registered.
func ThermalPressureLevel() (int, error) {
	return 0, errors.ErrUnsupported
}
