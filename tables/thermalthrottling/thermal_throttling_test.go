package thermalthrottling

import (
	"errors"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
)

func TestThermalPressureColumns(t *testing.T) {
	assert.Equal(t, []table.ColumnDefinition{
		table.TextColumn("thermal_pressure"),
		table.IntegerColumn("is_throttling"),
		table.IntegerColumn("interval", table.AdditionalColumn()),
	}, ThermalPressureColumns())
}

func TestParseInterval(t *testing.T) {
	assert.Equal(t, defaultInterval, parseInterval(table.QueryContext{}))
	assert.Equal(t, 5000, parseInterval(table.QueryContext{Constraints: map[string]table.ConstraintList{
		"interval": {Constraints: []table.Constraint{{
			Operator:   table.OperatorEquals,
			Expression: "5000",
		}}},
	}}))
	assert.Equal(t, defaultInterval, parseInterval(table.QueryContext{Constraints: map[string]table.ConstraintList{
		"interval": {Constraints: []table.Constraint{{
			Operator:   table.OperatorEquals,
			Expression: "bad",
		}}},
	}}))
}

func TestBuildOutput(t *testing.T) {
	assert.Equal(t, []map[string]string{{
		"thermal_pressure": "Nominal",
		"is_throttling":    "0",
		"interval":         "1000",
	}}, buildOutput("Nominal", 1000))

	assert.Equal(t, []map[string]string{{
		"thermal_pressure": "Heavy",
		"is_throttling":    "1",
		"interval":         "5000",
	}}, buildOutput("Heavy", 5000))
}

// The notify(3) levels map to the labels powermetrics' thermal sampler prints, including its "Undefined" for a level it does not know.
func TestThermalPressureStringMapping(t *testing.T) {
	for level, expected := range map[int]string{
		-1: "Undefined",
		0:  "Nominal",
		1:  "Moderate",
		2:  "Heavy",
		3:  "Trapping",
		4:  "Sleeping",
		5:  "Undefined",
	} {
		assert.Equal(t, expected, pressureLevelName(level), "level %d", level)
	}
}

func TestThermalPressureFromNotify(t *testing.T) {
	results, err := generate(table.QueryContext{}, func() (int, error) { return 2, nil })
	assert.NoError(t, err)
	assert.Equal(t, []map[string]string{{
		"thermal_pressure": "Heavy",
		"is_throttling":    "1",
		"interval":         "1000",
	}}, results)

	results, err = generate(table.QueryContext{}, func() (int, error) { return 0, nil })
	assert.NoError(t, err)
	assert.Equal(t, "Nominal", results[0]["thermal_pressure"])
	assert.Equal(t, "0", results[0]["is_throttling"])
}

// The interval column reports the requested interval, so an existing query with an interval constraint still gets its row.
func TestThermalPressureReportsInterval(t *testing.T) {
	results, err := generate(table.QueryContext{Constraints: map[string]table.ConstraintList{
		"interval": {Constraints: []table.Constraint{{
			Operator:   table.OperatorEquals,
			Expression: "5000",
		}}},
	}}, func() (int, error) { return 0, nil })
	assert.NoError(t, err)
	assert.Equal(t, []map[string]string{{
		"thermal_pressure": "Nominal",
		"is_throttling":    "0",
		"interval":         "5000",
	}}, results)
}

// When libnotify cannot be loaded or a symbol is missing, the query fails with that error and returns no rows.
func TestThermalPressureErrorWhenNotifyUnavailable(t *testing.T) {
	loadErr := errors.New("resolving notify_get_state: symbol not found")
	results, err := generate(table.QueryContext{}, func() (int, error) { return 0, loadErr })
	assert.ErrorIs(t, err, loadErr)
	assert.Empty(t, results)
}
