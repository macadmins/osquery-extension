//go:build !darwin

package touchid

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// Off macOS there is no hw.model to read, which is an error rather than an empty model.
func TestHardwareModelUnsupported(t *testing.T) {
	model, err := hardwareModel()
	assert.Error(t, err)
	assert.Empty(t, model)
}
