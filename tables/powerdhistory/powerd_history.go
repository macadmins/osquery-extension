package powerdhistory

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/osquery/osquery-go/plugin/table"
)

// storeDir is where powerd's ASL store keeps one file per local day (/etc/asl/com.apple.iokit.power: store_dir /var/log/powermanagement rotate=local). These are the files `pmset -g log` reads.
const storeDir = "/var/log/powermanagement"

// maxFileSize bounds how much of one store file is read. A day of powerd messages is about a megabyte at most; a larger file is read up to this size and returns the messages that fit.
const maxFileSize = 64 << 20

// domainKey is the key powerd stores each message's event type under (kPMASLDomainKey in PowerManagement's common/CommonLib.h).
const domainKey = "com.apple.iokit.domain"

func PowerdHistoryColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.BigIntColumn("time"),
		table.TextColumn("domain"),
		table.TextColumn("message"),
		table.TextColumn("details"),
	}
}

// PowerdHistoryGenerate returns one row for every message in powerd's ASL store: sleeps, wakes, dark wakes, power assertions and the other events `pmset -g log` shows. Interpreting them is left to the query.
func PowerdHistoryGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	return generate(queryContext, storeDir)
}

func generate(queryContext table.QueryContext, dir string) ([]map[string]string, error) {
	from, to := timeWindow(queryContext)
	results := []map[string]string{}
	if from > to {
		return results, nil
	}

	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return results, nil
	}
	if err != nil {
		return nil, err
	}

	// The names sort by day, so rows come out in the order powerd wrote them.
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() || filepath.Ext(name) != ".asl" {
			continue
		}
		records, err := readStoreFile(filepath.Join(dir, name))
		if err != nil {
			// Today's file is being written and a damaged file can end early; report what was read.
			log.Printf("macos_powerd_history: %s: %v", name, err)
		}
		for _, record := range records {
			if record.time < from || record.time > to {
				continue
			}
			results = append(results, row(record))
		}
	}
	return results, nil
}

func readStoreFile(path string) ([]aslRecord, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err := f.Close(); err != nil {
			log.Printf("macos_powerd_history: close %s: %v", path, err)
		}
	}()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize))
	if err != nil {
		return nil, err
	}
	return parseASL(data)
}

func row(record aslRecord) map[string]string {
	domain := ""
	details := map[string]string{}
	for _, kv := range record.kv {
		if kv.key == domainKey {
			domain = kv.value
			continue
		}
		details[kv.key] = kv.value
	}
	// json.Marshal of a map of strings cannot fail; it sorts the keys and replaces invalid UTF-8.
	detailsJSON, _ := json.Marshal(details)
	// powerd ends some messages with a newline; only that newline is removed.
	message := strings.ToValidUTF8(strings.TrimSuffix(record.message, "\n"), "\uFFFD")
	return map[string]string{
		"time":    strconv.FormatInt(record.time, 10),
		"domain":  strings.ToValidUTF8(domain, "\uFFFD"),
		"message": message,
		"details": string(detailsJSON),
	}
}

// timeWindow returns the inclusive range of Unix times the query asks for, or all of time. SQLite applies the constraints itself, so this only saves sending rows it would drop.
func timeWindow(queryContext table.QueryContext) (int64, int64) {
	from, to := int64(math.MinInt64), int64(math.MaxInt64)
	if constraintList, present := queryContext.Constraints["time"]; present {
		for _, constraint := range constraintList.Constraints {
			v, err := strconv.ParseFloat(constraint.Expression, 64)
			if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || math.Abs(v) > 1<<62 {
				continue
			}
			lower, upper := int64(math.Floor(v)), int64(math.Ceil(v))
			switch constraint.Operator {
			case table.OperatorEquals:
				from, to = max(from, lower), min(to, upper)
			case table.OperatorGreaterThan, table.OperatorGreaterThanOrEquals:
				from = max(from, lower)
			case table.OperatorLessThan, table.OperatorLessThanOrEquals:
				to = min(to, upper)
			}
		}
	}
	return from, to
}
