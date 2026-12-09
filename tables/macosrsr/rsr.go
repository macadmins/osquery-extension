package macosrsr

import (
	"context"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/pkg/errors"
)

type RSROutput struct {
	RSRVersion   string
	MacOSVersion string
	FullVersion  string
	RSRSupported bool
}

type SystemVersionPlist struct {
	ProductBuildVersion string `plist:"ProductBuildVersion"`
	ProductVersion      string `plist:"ProductVersion"`
	// ProductVersionExtra is the Rapid Security Response (or Background Security Improvement) suffix, for example "(a)". It is absent when none is applied.
	ProductVersionExtra string `plist:"ProductVersionExtra"`
}

const systemVersionPath = "/System/Library/CoreServices/SystemVersion.plist"

// cryptexVersionPath is the cryptex copy of SystemVersion.plist. Tracing /usr/bin/sw_vers --ProductVersionExtra with fs_usage on macOS 27.2.1 shows it opening this file (through its /System/Volumes/Preboot/Cryptexes/OS target) and not the standard plist.
const cryptexVersionPath = "/System/Cryptexes/OS/System/Library/CoreServices/SystemVersion.plist"

func MacOSRsrColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("rsr_version"),
		table.TextColumn("macos_version"),
		table.TextColumn("full_macos_version"),
		table.TextColumn("rsr_supported"),
	}
}

func MacOSRsrGenerate(ctx context.Context, queryContext table.QueryContext) ([]map[string]string, error) {
	systemVersion, err := getSystemVersion()
	if err != nil {
		return nil, errors.Wrap(err, "getSystemVersion")
	}
	// only run on macOS 13 and greater
	isRsrCompatible, err := rsrCompatible(systemVersion)
	if err != nil {
		return nil, errors.Wrap(err, "rsrCompatible")
	}

	versionExtra := ""
	if isRsrCompatible {
		versionExtra = getVersionExtra(systemVersion)
	}

	rsrOutput := buildOutput(versionExtra, systemVersion, isRsrCompatible)

	return generateResults(rsrOutput), nil
}

func generateResults(rsrOutput RSROutput) []map[string]string {
	var results []map[string]string
	results = append(results, map[string]string{
		"rsr_version":        rsrOutput.RSRVersion,
		"macos_version":      rsrOutput.MacOSVersion,
		"full_macos_version": rsrOutput.FullVersion,
		"rsr_supported":      strconv.FormatBool(rsrOutput.RSRSupported),
	})

	return results
}

var readCryptexVersionPlistToBytes = readCryptexVersionPlistToBytesFile

func readCryptexVersionPlistToBytesFile() ([]byte, error) {
	return os.ReadFile(cryptexVersionPath)
}

// getVersionExtra returns the RSR suffix. The cryptex plist is preferred, and the standard plist (already read by the caller) is the fallback when the cryptex plist is missing, unreadable, does not parse or has no extra.
func getVersionExtra(systemVersion SystemVersionPlist) string {
	if cryptexBytes, err := readCryptexVersionPlistToBytes(); err == nil {
		if cryptexVersion, err := unmarshalSystemVersionBytesToStruct(cryptexBytes); err == nil {
			if extra := strings.TrimSpace(cryptexVersion.ProductVersionExtra); extra != "" {
				return extra
			}
		}
	}

	return strings.TrimSpace(systemVersion.ProductVersionExtra)
}

func buildOutput(versionExtra string, systemVersion SystemVersionPlist, rsrSupported bool) RSROutput {
	var out RSROutput
	out.RSRVersion = versionExtra

	if out.RSRVersion != "" {
		out.FullVersion = systemVersion.ProductVersion + " " + out.RSRVersion
	} else {
		out.FullVersion = systemVersion.ProductVersion
	}
	out.MacOSVersion = systemVersion.ProductVersion
	out.RSRSupported = rsrSupported

	return out
}

func getSystemVersion() (SystemVersionPlist, error) {

	bytes, err := readSystemVersionPlistToBytes()
	if err != nil {
		// Could not read system version plist to bytes
		return SystemVersionPlist{}, errors.Wrap(err, "readSystemVersionPlistToBytes")
	}

	return unmarshalSystemVersionBytesToStruct(bytes)
}

var readSystemVersionPlistToBytes = readSystemVersionPlistToBytesFile

func readSystemVersionPlistToBytesFile() ([]byte, error) {
	var byteValue []byte

	plistFile, err := os.Open(systemVersionPath)
	if err != nil {
		// could not open file
		return byteValue, err
	}

	byteValue, err = io.ReadAll(plistFile)
	if err != nil {
		// could not read file to bytes
		return byteValue, err
	}

	return byteValue, nil
}

func unmarshalSystemVersionBytesToStruct(byteValue []byte) (SystemVersionPlist, error) {
	var systemVersionPlist SystemVersionPlist
	err := plist.Unmarshal(byteValue, &systemVersionPlist)
	if err != nil {
		// could not unmarshal file from bytes to systemVersionPlist struct
		return systemVersionPlist, err
	}

	return systemVersionPlist, nil
}

// Checks whether we are running on a macOS version that supports RSRs
func rsrCompatible(systemVersion SystemVersionPlist) (bool, error) {
	majorVersion := strings.Split(systemVersion.ProductVersion, ".")[0]

	majorVersionInt, err := strconv.Atoi(majorVersion)
	if err != nil {
		return false, err
	}

	if majorVersionInt >= 13 {
		return true, nil
	}

	return false, nil
}
