//go:build !darwin

package notify

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestThermalPressureLevelUnsupported(t *testing.T) {
	level, err := ThermalPressureLevel()
	require.ErrorIs(t, err, errors.ErrUnsupported)
	assert.Zero(t, level)
}
