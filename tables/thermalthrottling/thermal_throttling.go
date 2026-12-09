package thermalthrottling

import (
	"context"
	"fmt"
	"strconv"

	"github.com/macadmins/osquery-extension/pkg/macos/notify"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/pkg/errors"
)

const defaultInterval = 1000

// pressureLevelNames are the labels powermetrics prints for each OSThermalPressureLevel, in level order: nominal, moderate, heavy, trapping, sleeping.
var pressureLevelNames = []string{"Nominal", "Moderate", "Heavy", "Trapping", "Sleeping"}

func ThermalPressureColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("thermal_pressure"),
		table.IntegerColumn("is_throttling"),
		table.IntegerColumn("interval", table.AdditionalColumn()),
	}
}

func ThermalPressureGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	return generate(queryContext, notify.ThermalPressureLevel)
}

// generate reads the thermal pressure level macOS publishes through notify(3), which is the value powermetrics' thermal sampler prints. If the level cannot be read (libSystem or a symbol unavailable, or notify(3) returning an error), that is the query's error. The interval column reports the requested interval, which no longer affects the read.
func generate(queryContext table.QueryContext, level func() (int, error)) ([]map[string]string, error) {
	current, err := level()
	if err != nil {
		err = errors.Wrap(err, "reading thermal pressure level")
		fmt.Println(err)
		return nil, err
	}
	return buildOutput(pressureLevelName(current), parseInterval(queryContext)), nil
}

// pressureLevelName returns the label powermetrics prints for level, which is "Undefined" for a level it does not know.
func pressureLevelName(level int) string {
	if level < 0 || level >= len(pressureLevelNames) {
		return "Undefined"
	}
	return pressureLevelNames[level]
}

// parseInterval returns the interval a query asks for, so that a query with an interval constraint still gets a row. The value is only reported.
func parseInterval(queryContext table.QueryContext) int {
	interval := defaultInterval
	if constraintList, present := queryContext.Constraints["interval"]; present {
		for _, constraint := range constraintList.Constraints {
			if constraint.Operator == table.OperatorEquals {
				if parsed, err := strconv.Atoi(constraint.Expression); err == nil {
					interval = parsed
				}
			}
		}
	}

	return interval
}

func buildOutput(thermalPressure string, interval int) []map[string]string {
	isThrottling := 0
	if thermalPressure != "" && thermalPressure != "Nominal" {
		isThrottling = 1
	}

	return []map[string]string{{
		"thermal_pressure": thermalPressure,
		"is_throttling":    strconv.Itoa(isThrottling),
		"interval":         strconv.Itoa(interval),
	}}
}
