//go:build darwin

package alt_system_info_test

import (
	"testing"

	alt_system_info "github.com/macadmins/osquery-extension/tables/alt_system_info"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewSystemReadsTheHost reads the running Mac through the real sysctl and file paths, which the mocks do not reach: the sysctl value sizes are checked by the kernel, so a wrong width fails here and nowhere else.
func TestNewSystemReadsTheHost(t *testing.T) {
	system := alt_system_info.NewSystem()

	cpuType, err := alt_system_info.GetCPUType(system.Sysctl)
	require.NoError(t, err)
	assert.Contains(t, []string{"arm64", "arm64e", "arm64v8", "x86_64", "x86_64h"}, cpuType)

	sysctl, err := alt_system_info.GetSysctlData(system.Sysctl)
	require.NoError(t, err)
	assert.NotEmpty(t, sysctl.CPUBrand)
	assert.NotEqual(t, "0", sysctl.CPUPhysicalCores)
	assert.NotEqual(t, "0", sysctl.CPULogicalCores)
	assert.NotEqual(t, "0", sysctl.PhysicalMemory)

	if _, err := alt_system_info.GetHostData(system); err != nil {
		// The preferences file can be missing or unreadable on a minimal CI image.
		t.Skipf("host names not readable here: %v", err)
	}
}
