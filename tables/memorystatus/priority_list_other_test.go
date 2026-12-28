//go:build !darwin

package memorystatus

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestPriorityListUnsupported(t *testing.T) {
	list, err := priorityList(allPIDs)
	assert.ErrorIs(t, err, errors.ErrUnsupported)
	assert.Empty(t, list)
}
