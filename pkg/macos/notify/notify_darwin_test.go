package notify

import (
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The level read through libnotify is the one notifyutil prints for the same name. The level can change between the reads, so notifyutil is read before and after and either value is accepted.
func TestThermalPressureLevel(t *testing.T) {
	if _, err := os.Stat("/usr/bin/notifyutil"); err != nil {
		t.Skip("notifyutil not present")
	}
	before := notifyutilLevel(t)
	level, err := ThermalPressureLevel()
	require.NoError(t, err)
	after := notifyutilLevel(t)
	assert.Contains(t, []int{before, after}, level)
}

func notifyutilLevel(t *testing.T) int {
	t.Helper()
	out, err := exec.Command("/usr/bin/notifyutil", "-g", thermalPressureLevelName).Output()
	require.NoError(t, err)
	fields := strings.Fields(string(out))
	require.Len(t, fields, 2, "notifyutil output %q", out)
	level, err := strconv.Atoi(fields[1])
	require.NoError(t, err)
	return level
}

func fakeLibnotify(registerStatus, getStatus uint32, state uint64, cancelled *[]int32) *libnotify {
	return &libnotify{
		registerCheck: func(name string, outToken *int32) uint32 {
			*outToken = 7
			return registerStatus
		},
		getState: func(token int32, state64 *uint64) uint32 {
			*state64 = state
			return getStatus
		},
		cancel: func(token int32) uint32 {
			*cancelled = append(*cancelled, token)
			return statusOK
		},
	}
}

func TestThermalPressureLevelFromState(t *testing.T) {
	var cancelled []int32
	lib := fakeLibnotify(statusOK, statusOK, 2, &cancelled)
	level, err := thermalPressureLevel(func() (*libnotify, error) { return lib, nil })
	require.NoError(t, err)
	assert.Equal(t, 2, level)
	assert.Equal(t, []int32{7}, cancelled)
}

func TestThermalPressureLevelLoadError(t *testing.T) {
	_, err := thermalPressureLevel(func() (*libnotify, error) {
		return nil, errors.New("resolving notify_get_state: symbol not found")
	})
	assert.ErrorContains(t, err, "notify_get_state")
}

func TestThermalPressureLevelRegisterError(t *testing.T) {
	var cancelled []int32
	lib := fakeLibnotify(1000000, statusOK, 0, &cancelled)
	_, err := thermalPressureLevel(func() (*libnotify, error) { return lib, nil })
	assert.ErrorContains(t, err, "notify_register_check com.apple.system.thermalpressurelevel: status 1000000")
	assert.Empty(t, cancelled)
}

func TestThermalPressureLevelGetStateError(t *testing.T) {
	var cancelled []int32
	lib := fakeLibnotify(statusOK, 2, 0, &cancelled)
	_, err := thermalPressureLevel(func() (*libnotify, error) { return lib, nil })
	assert.ErrorContains(t, err, "notify_get_state com.apple.system.thermalpressurelevel: status 2")
	assert.Equal(t, []int32{7}, cancelled)
}
