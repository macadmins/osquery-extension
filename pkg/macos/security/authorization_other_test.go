//go:build !darwin

package security

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRightDefinitionUnsupported(t *testing.T) {
	definition, err := RightDefinition("system.preferences")
	require.ErrorIs(t, err, errors.ErrUnsupported)
	assert.Nil(t, definition)
}
