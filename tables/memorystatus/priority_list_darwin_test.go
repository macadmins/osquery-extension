//go:build darwin

package memorystatus

import (
	"context"
	"os"
	"strconv"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
)

// As root the kernel's real list has this process in it once. Without root the query is an error.
func TestMemorystatusGenerateReadsTheKernel(t *testing.T) {
	rows, err := MemorystatusGenerate(context.Background(), table.QueryContext{})
	if os.Geteuid() != 0 {
		require.ErrorIs(t, err, unix.EPERM)
		assert.Empty(t, rows)
		return
	}
	require.NoError(t, err)
	pids := map[string]int{}
	for _, row := range rows {
		pids[row["pid"]]++
	}
	assert.Equal(t, 1, pids[strconv.Itoa(os.Getpid())])
}

// As root, asking for one pid gives that process and nothing else, and a pid that does not exist gives no rows and no error.
func TestMemorystatusGenerateReadsOnePID(t *testing.T) {
	self := strconv.Itoa(os.Getpid())
	query := func(pid string) ([]map[string]string, error) {
		return MemorystatusGenerate(context.Background(), pidQuery(table.Constraint{Operator: table.OperatorEquals, Expression: pid}))
	}
	rows, err := query(self)
	if os.Geteuid() != 0 {
		require.ErrorIs(t, err, unix.EPERM)
		assert.Empty(t, rows)
		return
	}
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, self, rows[0]["pid"])

	rows, err = query("99999999")
	require.NoError(t, err)
	assert.Empty(t, rows)
}
