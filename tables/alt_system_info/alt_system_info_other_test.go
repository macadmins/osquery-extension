//go:build !darwin

package alt_system_info_test

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/macadmins/osquery-extension/tables/alt_system_info"
)

// Off macOS there is no sysctl to read, so every read is an error rather than an empty value.
func TestNewSystemHasNoSysctl(t *testing.T) {
	system := alt_system_info.NewSystem()
	_, err := system.Sysctl.String("machdep.cpu.brand_string")
	assert.Error(t, err)
	_, err = system.Sysctl.Uint32("hw.cputype")
	assert.Error(t, err)
	_, err = system.Sysctl.Uint64("hw.memsize")
	assert.Error(t, err)
}
