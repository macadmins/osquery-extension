package touchid

import "golang.org/x/sys/unix"

// hardwareModel returns the hw.model sysctl, the Mac's model identifier (e.g. "Mac16,5").
func hardwareModel() (string, error) {
	return unix.Sysctl("hw.model")
}
