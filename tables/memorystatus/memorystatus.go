// Package memorystatus implements the macos_memorystatus osquery table, which reports the memorystatus (jetsam) state the macOS kernel keeps for each process.
package memorystatus

import (
	"context"
	"encoding/binary"
	"fmt"
	"strconv"

	"github.com/osquery/osquery-go/plugin/table"
)

// entrySize is the size of memorystatus_priority_entry_t in bsd/sys/kern_memorystatus.h in XNU: pid (int32), priority (int32), user_data (uint64), limit in MB (int32) and state (uint32).
const entrySize = 24

// allPIDs is the pid that makes the kernel return every process.
const allPIDs = 0

// The bits of an entry's state that the table reports, from the same header.
const (
	stateTracked          = 0x08 // kMemorystatusTracked
	stateSupportsIdleExit = 0x10 // kMemorystatusSupportsIdleExit
	stateDirty            = 0x20 // kMemorystatusDirty
)

func MemorystatusColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.IntegerColumn("pid"),
		table.IntegerColumn("priority"),
		table.IntegerColumn("memory_limit_mb"),
		table.IntegerColumn("tracked"),
		table.IntegerColumn("idle_exit"),
		table.IntegerColumn("dirty"),
	}
}

func MemorystatusGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	return generate(queryContext, priorityList)
}

func generate(queryContext table.QueryContext, priorityList func(pid int32) ([]byte, error)) ([]map[string]string, error) {
	list, err := priorityList(requestedPID(queryContext))
	if err != nil {
		return nil, fmt.Errorf("macos_memorystatus: %w", err)
	}
	return parse(list)
}

// requestedPID returns the pid to read when the query asks for exactly one, and otherwise allPIDs. osquery filters the rows itself, so reading them all only costs time. A join from processes asks for one pid at a time.
func requestedPID(queryContext table.QueryContext) int32 {
	constraints := queryContext.Constraints["pid"].Constraints
	if len(constraints) != 1 || constraints[0].Operator != table.OperatorEquals {
		return allPIDs
	}
	pid, err := strconv.ParseInt(constraints[0].Expression, 10, 32)
	if err != nil {
		return allPIDs
	}
	return int32(pid)
}

// parse returns one row per entry of a priority list, with the values as the kernel gives them. Both Mac architectures are little-endian.
func parse(list []byte) ([]map[string]string, error) {
	if len(list)%entrySize != 0 {
		return nil, fmt.Errorf("macos_memorystatus: the priority list is %d bytes, not a multiple of %d", len(list), entrySize)
	}
	rows := make([]map[string]string, 0, len(list)/entrySize)
	for ; len(list) > 0; list = list[entrySize:] {
		state := binary.LittleEndian.Uint32(list[20:])
		rows = append(rows, map[string]string{
			"pid":             formatInt32(list[0:]),
			"priority":        formatInt32(list[4:]),
			"memory_limit_mb": formatInt32(list[16:]),
			"tracked":         formatBit(state, stateTracked),
			"idle_exit":       formatBit(state, stateSupportsIdleExit),
			"dirty":           formatBit(state, stateDirty),
		})
	}
	return rows, nil
}

func formatInt32(b []byte) string {
	return strconv.Itoa(int(int32(binary.LittleEndian.Uint32(b))))
}

func formatBit(state, bit uint32) string {
	if state&bit != 0 {
		return "1"
	}
	return "0"
}
