//go:build !darwin

package touchid

import "errors"

// hardwareModel has no hw.model to read off macOS, where the tables are not registered.
func hardwareModel() (string, error) {
	return "", errors.New("hw.model is only available on macOS")
}
