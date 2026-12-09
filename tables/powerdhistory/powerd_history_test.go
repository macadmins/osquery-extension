package powerdhistory

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestPowerdHistoryColumns(t *testing.T) {
	assert.Equal(t, []table.ColumnDefinition{
		table.BigIntColumn("time"),
		table.TextColumn("domain"),
		table.TextColumn("message"),
		table.TextColumn("details"),
	}, PowerdHistoryColumns())
}

// writeStore writes one store file per day, named as powerd's store names them, each holding the fixture records for noon local time on that day.
func writeStore(t *testing.T, days ...time.Time) string {
	t.Helper()
	dir := t.TempDir()
	for _, day := range days {
		noon := time.Date(day.Year(), day.Month(), day.Day(), 12, 0, 0, 0, time.Local)
		data, _ := buildASL(fixtureRecords(noon.Unix()))
		require.NoError(t, os.WriteFile(filepath.Join(dir, day.Format("2006.01.02")+".asl"), data, 0o644))
	}
	return dir
}

func timeConstraints(cs ...table.Constraint) table.QueryContext {
	return table.QueryContext{Constraints: map[string]table.ConstraintList{"time": {Constraints: cs}}}
}

func day(y int, m time.Month, d int) time.Time { return time.Date(y, m, d, 0, 0, 0, 0, time.Local) }

func TestGenerateRows(t *testing.T) {
	dir := writeStore(t, day(2026, 12, 8))
	rows, err := generate(table.QueryContext{}, dir)
	require.NoError(t, err)
	require.Len(t, rows, 6)

	noon := day(2026, 12, 8).Add(12 * time.Hour).Unix()
	assert.Equal(t, map[string]string{
		"time":    strconv.FormatInt(noon, 10),
		"domain":  "Start",
		"message": "powerd process is started",
		"details": "{}",
	}, rows[0])

	assert.Equal(t, "Sleep", rows[1]["domain"])
	var details map[string]string
	require.NoError(t, json.Unmarshal([]byte(rows[1]["details"]), &details))
	assert.Equal(t, map[string]string{
		"batterypercentage":    "76",
		"powersource":          "Batt",
		"signature":            "success",
		"uuid":                 "8F0E2C1A-5B7D-4E6F-9A0B-1C2D3E4F5A6B",
		"tcpkeepaliveplatform": "active",
	}, details)

	assert.Equal(t, "DarkWake", rows[2]["domain"])
	assert.Equal(t, "DarkWake from Deep Idle [CDNP] : due to SMC.OutboxNotEmpty/", rows[2]["message"])

	assert.Equal(t, "Wake", rows[3]["domain"])
	assert.Contains(t, rows[3]["details"], `"OSActivityID":""`)

	assert.Equal(t, "Assertions", rows[4]["domain"])
	assert.Contains(t, rows[4]["details"], `"AssertType":"UserIsActive"`)
	assert.Equal(t, "Notification", rows[5]["domain"])
}

func TestGenerateMissingStore(t *testing.T) {
	rows, err := generate(table.QueryContext{}, filepath.Join(t.TempDir(), "absent"))
	assert.NoError(t, err)
	assert.Empty(t, rows)
}

func TestGenerateTimeConstraints(t *testing.T) {
	var days []time.Time
	for d := 1; d <= 8; d++ {
		days = append(days, day(2026, 12, d))
	}
	dir := writeStore(t, days...)
	unix := func(t time.Time) string { return strconv.FormatInt(t.Unix(), 10) }

	t.Run("no constraint returns every file", func(t *testing.T) {
		rows, err := generate(table.QueryContext{}, dir)
		require.NoError(t, err)
		assert.Len(t, rows, 8*6)
	})

	t.Run("lower bound", func(t *testing.T) {
		rows, err := generate(timeConstraints(table.Constraint{Operator: table.OperatorGreaterThanOrEquals, Expression: unix(day(2026, 12, 6))}), dir)
		require.NoError(t, err)
		assert.Len(t, rows, 3*6)
	})

	t.Run("lower and upper bound", func(t *testing.T) {
		rows, err := generate(timeConstraints(
			table.Constraint{Operator: table.OperatorGreaterThan, Expression: unix(day(2026, 12, 3))},
			table.Constraint{Operator: table.OperatorLessThan, Expression: unix(day(2026, 12, 5))},
		), dir)
		require.NoError(t, err)
		assert.Len(t, rows, 2*6)
		assert.Equal(t, unix(day(2026, 12, 3).Add(12*time.Hour)), rows[0]["time"])
	})

	t.Run("upper bound", func(t *testing.T) {
		rows, err := generate(timeConstraints(table.Constraint{Operator: table.OperatorLessThanOrEquals, Expression: unix(day(2026, 12, 3))}), dir)
		require.NoError(t, err)
		assert.Len(t, rows, 2*6)
	})

	t.Run("equality", func(t *testing.T) {
		rows, err := generate(timeConstraints(table.Constraint{Operator: table.OperatorEquals, Expression: unix(day(2026, 12, 2).Add(12*time.Hour + time.Minute))}), dir)
		require.NoError(t, err)
		require.Len(t, rows, 1)
		assert.Equal(t, "Sleep", rows[0]["domain"])
	})

	t.Run("empty range", func(t *testing.T) {
		rows, err := generate(timeConstraints(
			table.Constraint{Operator: table.OperatorGreaterThan, Expression: unix(day(2026, 12, 5))},
			table.Constraint{Operator: table.OperatorLessThan, Expression: unix(day(2026, 12, 3))},
		), dir)
		require.NoError(t, err)
		assert.Empty(t, rows)
	})

	t.Run("unparsable bound is ignored", func(t *testing.T) {
		rows, err := generate(timeConstraints(table.Constraint{Operator: table.OperatorGreaterThan, Expression: "yesterday"}), dir)
		require.NoError(t, err)
		assert.Len(t, rows, 8*6)
	})
}

func TestGenerateTruncatedFile(t *testing.T) {
	dir := writeStore(t, day(2026, 12, 7), day(2026, 12, 8))
	path := filepath.Join(dir, "2026.12.08.asl")
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	_, offsets := buildASL(fixtureRecords(0))
	require.NoError(t, os.WriteFile(path, data[:offsets[3]+40], 0o644))

	// The file still being written, or cut short, gives the rows read before the damage, and the other days are unaffected.
	rows, err := generate(table.QueryContext{}, dir)
	require.NoError(t, err)
	assert.Len(t, rows, 6+3)
	assert.Equal(t, "Notification", rows[5]["domain"])
	assert.Equal(t, "DarkWake", rows[8]["domain"])
}

func TestGenerateSkipsOtherFiles(t *testing.T) {
	dir := writeStore(t, day(2026, 12, 8))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "StoreData"), []byte{0, 0, 0, 0, 0, 1, 0x64, 0xe5}, 0o644))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "2026.12.07.asl"), []byte("garbage"), 0o644))
	require.NoError(t, os.Mkdir(filepath.Join(dir, "2026.12.06.asl"), 0o755))
	rows, err := generate(table.QueryContext{}, dir)
	require.NoError(t, err)
	assert.Len(t, rows, 6)
}

func TestRowKeepsTrailingSpaces(t *testing.T) {
	// Only a trailing newline is removed; powerd's wake message without a reason ends in spaces before it.
	got := row(aslRecord{message: "Wake from Deep Idle [CDNPB]  \n"})
	assert.Equal(t, "Wake from Deep Idle [CDNPB]  ", got["message"])
}

// testdata/2026.12.06.asl is one day of powerd's store from a Mac Studio running macOS 27.2.1, with the host name replaced by Mac-Studio-000 (same length, so every offset is unchanged). It holds assertion and display notification messages only; the Mac did not sleep that day.
func TestGenerateRealStoreFile(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("testdata", "2026.12.06.asl"))
	require.NoError(t, err)
	records, err := parseASL(data)
	require.NoError(t, err)
	require.Len(t, records, 307)

	// Copied, because Bazel's runfiles are symlinks and the table reads regular files only.
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(filepath.Join(dir, "2026.12.06.asl"), data, 0o644))
	rows, err := generate(table.QueryContext{}, dir)
	require.NoError(t, err)
	require.Len(t, rows, 307)

	domains := map[string]int{}
	actions := map[string]int{}
	for _, r := range rows {
		domains[r["domain"]]++
		var details map[string]string
		require.NoError(t, json.Unmarshal([]byte(r["details"]), &details))
		actions[details["Action"]]++
	}
	assert.Equal(t, map[string]int{"Assertions": 305, "Notification": 2}, domains)
	assert.Equal(t, map[string]int{"Summary": 199, "Released": 69, "Created": 36, "TimedOut": 1, "": 2}, actions)

	assert.Equal(t, map[string]string{
		"time":    "1796544030",
		"domain":  "Assertions",
		"message": "[System: DeclUser SRPrevSleep kCPU kDisp]",
		"details": `{"Action":"Created","AssertAge":"00:00:00 ","AssertId":"0xd0000a738","AssertName":"Holding in darkwake for up to 20 seconds to query model for inactivity prediction","AssertType":"InternalPreventSleep","Process":"555","ProcessName":"powerd","SenderMachUUID":"E3151816-9A9C-3B9B-A4D0-8330A2519A68"}`,
	}, rows[0])
	assert.Equal(t, map[string]string{
		"time":    "1796572800",
		"domain":  "Notification",
		"message": "Display is turned on",
		"details": `{"SenderMachUUID":"E3151816-9A9C-3B9B-A4D0-8330A2519A68"}`,
	}, rows[109])
	assert.Equal(t, "1796572802", rows[111]["time"])
	assert.Contains(t, rows[111]["details"], `"Action":"TimedOut"`)
	assert.Contains(t, rows[111]["details"], `"AssertName":"com.apple.powermanagement.wakeschedule"`)
	assert.Equal(t, "Display is turned off", rows[114]["message"])
	assert.Equal(t, "1796630196", rows[306]["time"])
	assert.Contains(t, rows[306]["details"], `"ProcessName":"AddressBookSourceSync"`)
}
