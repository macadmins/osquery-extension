package macosrsr

import (
	"context"
	_ "embed"
	"errors"
	"io/fs"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

//go:embed test_SystemVersion.plist
var testSystemVersion []byte

//go:embed test_SystemVersion_extra.plist
var testSystemVersionExtra []byte

func withReadSystemVersionPlistToBytes(t *testing.T, fn func() ([]byte, error)) {
	t.Helper()
	original := readSystemVersionPlistToBytes
	readSystemVersionPlistToBytes = fn
	t.Cleanup(func() {
		readSystemVersionPlistToBytes = original
	})
}

func withReadCryptexVersionPlistToBytes(t *testing.T, fn func() ([]byte, error)) {
	t.Helper()
	original := readCryptexVersionPlistToBytes
	readCryptexVersionPlistToBytes = fn
	t.Cleanup(func() {
		readCryptexVersionPlistToBytes = original
	})
}

func errNotExist() ([]byte, error) {
	return nil, fs.ErrNotExist
}

func TestMacOSRsrColumns(t *testing.T) {
	assert.Equal(t, []table.ColumnDefinition{
		table.TextColumn("rsr_version"),
		table.TextColumn("macos_version"),
		table.TextColumn("full_macos_version"),
		table.TextColumn("rsr_supported"),
	}, MacOSRsrColumns())
}

func TestMacOSRsrGenerate(t *testing.T) {
	t.Parallel()
	type testData struct {
		expectedRows  []map[string]string
		systemVersion SystemVersionPlist
		extra         string
	}

	testCases := []testData{
		{
			systemVersion: SystemVersionPlist{
				ProductVersion:      "13.3.1",
				ProductBuildVersion: "22E261",
			},
			extra: "(a)",
			expectedRows: []map[string]string{
				{

					"full_macos_version": "13.3.1 (a)",
					"macos_version":      "13.3.1",
					"rsr_supported":      "true",
					"rsr_version":        "(a)",
				},
			},
		},

		{
			systemVersion: SystemVersionPlist{
				ProductVersion:      "13.3.1",
				ProductBuildVersion: "22E261",
			},
			extra: "",
			expectedRows: []map[string]string{
				{

					"full_macos_version": "13.3.1",
					"macos_version":      "13.3.1",
					"rsr_supported":      "true",
					"rsr_version":        "",
				},
			},
		},
		{
			systemVersion: SystemVersionPlist{
				ProductVersion:      "12.3.1",
				ProductBuildVersion: "ABC123",
			},
			extra: "",
			expectedRows: []map[string]string{
				{

					"full_macos_version": "12.3.1",
					"macos_version":      "12.3.1",
					"rsr_supported":      "false",
					"rsr_version":        "",
				},
			},
		},
	}

	for _, test := range testCases {
		isRsrCompatible, err := rsrCompatible(test.systemVersion)
		if err != nil {
			assert.Nil(t, err)
		}

		rsrOutput := buildOutput(test.extra, test.systemVersion, isRsrCompatible)

		rows := generateResults(rsrOutput)
		assert.Equal(t, rows, test.expectedRows)
	}

}

func TestBuildOutput(t *testing.T) {
	t.Parallel()
	type buildOutputTest struct {
		extra          string
		systemVersion  SystemVersionPlist
		expectedOutput RSROutput
	}
	testCases := []buildOutputTest{
		// rsr installed
		{
			extra: "(a)",
			systemVersion: SystemVersionPlist{
				ProductVersion:      "13.3.1",
				ProductBuildVersion: "22E261",
			},
			expectedOutput: RSROutput{
				RSRVersion:   "(a)",
				FullVersion:  "13.3.1 (a)",
				MacOSVersion: "13.3.1",
				RSRSupported: true,
			},
		},
		// rsr not installed
		{
			extra: "",
			systemVersion: SystemVersionPlist{
				ProductVersion:      "13.3.1",
				ProductBuildVersion: "22E261",
			},
			expectedOutput: RSROutput{
				RSRVersion:   "",
				FullVersion:  "13.3.1",
				MacOSVersion: "13.3.1",
				RSRSupported: true,
			},
		},
	}

	for _, test := range testCases {
		isRsrCompatible, err := rsrCompatible(test.systemVersion)
		if err != nil {
			assert.Nil(t, err)
		}
		rsrOutput := buildOutput(test.extra, test.systemVersion, isRsrCompatible)
		assert.Equal(t, test.expectedOutput, rsrOutput)
	}

}

func TestUnmarshalSystemVersionBytesToStruct(t *testing.T) {
	t.Parallel()
	expectedOutput := SystemVersionPlist{
		ProductVersion:      "13.3.1",
		ProductBuildVersion: "22E261",
	}

	out, err := unmarshalSystemVersionBytesToStruct(testSystemVersion)
	assert.Nil(t, err, "unmarshalSystemVersionBytesToStruct erorr not nil")

	assert.Equal(t, expectedOutput, out, "output from unmarshalSystemVersionBytesToStruct does not match expected output")
}

func TestUnmarshalSystemVersionBytesToStructWithExtra(t *testing.T) {
	t.Parallel()
	out, err := unmarshalSystemVersionBytesToStruct(testSystemVersionExtra)
	require.NoError(t, err)
	assert.Equal(t, SystemVersionPlist{
		ProductVersion:      "13.3.1",
		ProductBuildVersion: "22E261",
		ProductVersionExtra: "(a)",
	}, out)
}

func TestUnmarshalSystemVersionBytesToStructInvalidPlist(t *testing.T) {
	t.Parallel()
	out, err := unmarshalSystemVersionBytesToStruct([]byte("not plist"))
	assert.Error(t, err)
	assert.Empty(t, out)
}

func TestGetSystemVersionReadError(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return nil, errors.New("read failed")
	})

	out, err := getSystemVersion()
	assert.Error(t, err)
	assert.Empty(t, out)
	assert.ErrorContains(t, err, "readSystemVersionPlistToBytes")
}

func TestRSRFromCryptexPlist(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersion, nil
	})
	withReadCryptexVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersionExtra, nil
	})

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Equal(t, []map[string]string{{
		"full_macos_version": "13.3.1 (a)",
		"macos_version":      "13.3.1",
		"rsr_supported":      "true",
		"rsr_version":        "(a)",
	}}, rows)
}

func TestRSRCryptexPlistPreferredOverSystemPlist(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return []byte(`<plist version="1.0"><dict>
<key>ProductVersion</key><string>13.3.1</string>
<key>ProductVersionExtra</key><string>(stale)</string>
</dict></plist>`), nil
	})
	withReadCryptexVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersionExtra, nil
	})

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "(a)", rows[0]["rsr_version"])
}

func TestRSRFallbackToSystemPlist(t *testing.T) {
	for name, cryptex := range map[string]func() ([]byte, error){
		"cryptex plist missing":    errNotExist,
		"cryptex plist unreadable": func() ([]byte, error) { return nil, errors.New("permission denied") },
		"cryptex plist no extra":   func() ([]byte, error) { return testSystemVersion, nil },
	} {
		t.Run(name, func(t *testing.T) {
			withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
				return testSystemVersionExtra, nil
			})
			withReadCryptexVersionPlistToBytes(t, cryptex)

			rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
			require.NoError(t, err)
			assert.Equal(t, []map[string]string{{
				"full_macos_version": "13.3.1 (a)",
				"macos_version":      "13.3.1",
				"rsr_supported":      "true",
				"rsr_version":        "(a)",
			}}, rows)
		})
	}
}

func TestRSRNoExtraKey(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersion, nil
	})
	withReadCryptexVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersion, nil
	})

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Equal(t, []map[string]string{{
		"full_macos_version": "13.3.1",
		"macos_version":      "13.3.1",
		"rsr_supported":      "true",
		"rsr_version":        "",
	}}, rows)
}

func TestRSRNoExtraKeyAnywhere(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersion, nil
	})
	withReadCryptexVersionPlistToBytes(t, errNotExist)

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "", rows[0]["rsr_version"])
	assert.Equal(t, "13.3.1", rows[0]["full_macos_version"])
}

func TestRSRInvalidCryptexPlistFallsBack(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersionExtra, nil
	})
	withReadCryptexVersionPlistToBytes(t, func() ([]byte, error) {
		return []byte("not plist"), nil
	})

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "(a)", rows[0]["rsr_version"])

	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return testSystemVersion, nil
	})
	rows, err = MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	require.Len(t, rows, 1)
	assert.Equal(t, "", rows[0]["rsr_version"])
}

func TestMacOSRsrGenerateUnsupportedSkipsCryptexPlist(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ProductVersion</key><string>12.6.1</string>
<key>ProductBuildVersion</key><string>21G217</string>
</dict></plist>`), nil
	})
	cryptexRead := false
	withReadCryptexVersionPlistToBytes(t, func() ([]byte, error) {
		cryptexRead = true
		return testSystemVersionExtra, nil
	})

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.False(t, cryptexRead)
	assert.Equal(t, []map[string]string{{
		"full_macos_version": "12.6.1",
		"macos_version":      "12.6.1",
		"rsr_supported":      "false",
		"rsr_version":        "",
	}}, rows)
}

func TestMacOSRsrGenerateCompatibilityError(t *testing.T) {
	withReadSystemVersionPlistToBytes(t, func() ([]byte, error) {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>ProductVersion</key><string>not-a-version</string>
</dict></plist>`), nil
	})

	rows, err := MacOSRsrGenerate(context.Background(), table.QueryContext{})
	assert.Error(t, err)
	assert.Nil(t, rows)
	assert.ErrorContains(t, err, "rsrCompatible")
}

func TestRsrCompatible(t *testing.T) {
	type testData struct {
		input          SystemVersionPlist
		expectedOutput bool
		shouldErr      bool
	}

	tests := []testData{
		{
			input:          SystemVersionPlist{ProductVersion: "13.3.1"},
			expectedOutput: true,
			shouldErr:      false,
		},
		{
			input:          SystemVersionPlist{ProductVersion: "12.3.1"},
			expectedOutput: false,
			shouldErr:      false,
		},
		{
			input:          SystemVersionPlist{ProductVersion: "14.3.1"},
			expectedOutput: true,
			shouldErr:      false,
		},
		{
			input:          SystemVersionPlist{ProductVersion: "abc123"},
			expectedOutput: false,
			shouldErr:      true,
		},
	}

	for _, test := range tests {
		out, err := rsrCompatible(test.input)
		if test.shouldErr {
			// we expect this to fail
			assert.NotNil(t, err)
		} else {
			assert.Nil(t, err)
		}

		assert.Equal(t, out, test.expectedOutput, test.input)

	}
}
