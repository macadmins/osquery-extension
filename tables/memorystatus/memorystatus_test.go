package memorystatus

import (
	"encoding/binary"
	"errors"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// entry builds a memorystatus_priority_entry_t. user_data is filled in so a read at the wrong offset shows up.
func entry(pid, priority, limit int32, state uint32) []byte {
	b := binary.LittleEndian.AppendUint32(nil, uint32(pid))
	b = binary.LittleEndian.AppendUint32(b, uint32(priority))
	b = binary.LittleEndian.AppendUint64(b, 0x1122334455667788)
	b = binary.LittleEndian.AppendUint32(b, uint32(limit))
	return binary.LittleEndian.AppendUint32(b, state)
}

func TestGenerate(t *testing.T) {
	list := append(entry(501, 0, 500, 0x18), entry(1, 180, -1, 0)...)
	rows, err := generate(table.QueryContext{}, func(int32) ([]byte, error) { return list, nil })
	require.NoError(t, err)
	assert.Equal(t, []map[string]string{
		{"pid": "501", "priority": "0", "memory_limit_mb": "500", "tracked": "1", "idle_exit": "1", "dirty": "0"},
		{"pid": "1", "priority": "180", "memory_limit_mb": "-1", "tracked": "0", "idle_exit": "0", "dirty": "0"},
	}, rows)
}

func pidQuery(constraints ...table.Constraint) table.QueryContext {
	return table.QueryContext{Constraints: map[string]table.ConstraintList{"pid": {Constraints: constraints}}}
}

// Only a query for exactly one pid reads one process. Everything else reads the whole list.
func TestRequestedPID(t *testing.T) {
	equals := func(pid string) table.Constraint {
		return table.Constraint{Operator: table.OperatorEquals, Expression: pid}
	}
	for _, tc := range []struct {
		name  string
		query table.QueryContext
		want  int32
	}{
		{"no constraint", table.QueryContext{}, allPIDs},
		{"one pid", pidQuery(equals("730")), 730},
		{"two pids", pidQuery(equals("730"), equals("731")), allPIDs},
		{"greater than", pidQuery(table.Constraint{Operator: table.OperatorGreaterThan, Expression: "730"}), allPIDs},
		{"launchd", pidQuery(equals("1")), 1},
		{"not a number", pidQuery(equals("abc")), allPIDs},
		{"too big for a pid", pidQuery(equals("4294967297")), allPIDs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got int32 = -1
			_, err := generate(tc.query, func(pid int32) ([]byte, error) {
				got = pid
				return nil, nil
			})
			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

// Each reported flag follows its own bit, and the bits the table does not report change nothing.
func TestStateBits(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		state                    uint32
		tracked, idleExit, dirty string
	}{
		{"none", 0, "0", "0", "0"},
		{"tracked", 0x08, "1", "0", "0"},
		{"idle exit", 0x10, "0", "1", "0"},
		{"dirty", 0x20, "0", "0", "1"},
		{"all", 0x38, "1", "1", "1"},
		{"only unreported bits", ^uint32(0x38), "0", "0", "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rows, err := parse(entry(1, 0, 0, tc.state))
			require.NoError(t, err)
			require.Len(t, rows, 1)
			assert.Equal(t, tc.tracked, rows[0]["tracked"])
			assert.Equal(t, tc.idleExit, rows[0]["idle_exit"])
			assert.Equal(t, tc.dirty, rows[0]["dirty"])
		})
	}
}

// A list that is not whole entries means the layout is not the one the table knows, so there are no rows rather than wrong ones.
func TestPartialEntryIsError(t *testing.T) {
	rows, err := parse(append(entry(1, 0, 0, 0), 1, 2, 3))
	assert.Error(t, err)
	assert.Empty(t, rows)
}

func TestReadErrorIsError(t *testing.T) {
	readErr := errors.New("not permitted")
	rows, err := generate(table.QueryContext{}, func(int32) ([]byte, error) { return nil, readErr })
	assert.ErrorIs(t, err, readErr)
	assert.Empty(t, rows)
}

// Every row has exactly the columns the table declares.
func TestColumnsMatchRows(t *testing.T) {
	rows, err := parse(entry(1, 0, 0, 0))
	require.NoError(t, err)
	names := []string{}
	for _, c := range MemorystatusColumns() {
		names = append(names, c.Name)
	}
	keys := []string{}
	for k := range rows[0] {
		keys = append(keys, k)
	}
	assert.ElementsMatch(t, names, keys)
}
