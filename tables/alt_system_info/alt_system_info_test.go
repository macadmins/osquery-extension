package alt_system_info_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/utils"
	alt_system_info "github.com/macadmins/osquery-extension/tables/alt_system_info"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type errorOsqueryClienter struct {
	err error
}

func (e errorOsqueryClienter) NewOsqueryClient() (utils.OsqueryClient, error) {
	return nil, e.err
}

var mockIOReg = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>IORegistryEntryChildren</key>
	<array>
		<dict>
			<key>IOPlatformSerialNumber</key>
			<string>MYSERIAL</string>
			<key>IOPlatformUUID</key>
			<string>F6C0D60A-C485-4E40-A4DC-FE6A38C42CE3</string>
			<key>manufacturer</key>
			<data>
			QXBwbGUgSW5jLgA=
			</data>
			<key>model</key>
			<data>
			TWFjMTQsNQA=
			</data>
			<key>version</key>
			<data>
			MS4wAA==
			</data>
		</dict>
	</array>
	<key>IORegistryEntryID</key>
	<integer>4294967552</integer>
	<key>IORegistryEntryName</key>
	<string>Root</string>
</dict>
</plist> `

// preferencesPlist is the part of /Library/Preferences/SystemConfiguration/preferences.plist that matters here, with an unrelated key and a sibling of each name around them.
const preferencesPlist = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CurrentSet</key>
	<string>/Sets/6E5F4E7A-0A72-4D8A-9C65-6A4A4B2D3F11</string>
	<key>System</key>
	<dict>
		<key>Network</key>
		<dict>
			<key>HostNames</key>
			<dict>
				<key>LocalHostName</key>
				<string>mylocalhostname</string>
			</dict>
		</dict>
		<key>System</key>
		<dict>
			<key>ComputerName</key>
			<string>mycomputername</string>
			<key>ComputerNameEncoding</key>
			<integer>0</integer>
			<key>HostName</key>
			<string>mylocalhostname.example.test</string>
		</dict>
	</dict>
</dict>
</plist>
`

// mockSysctl answers from maps and fails for any name it has no value for, as the kernel does.
type mockSysctl struct {
	strings map[string]string
	uint32s map[string]uint32
	uint64s map[string]uint64
}

func (m mockSysctl) String(name string) (string, error) {
	if v, ok := m.strings[name]; ok {
		return v, nil
	}
	return "", fmt.Errorf("sysctl %s: no such file or directory", name)
}

func (m mockSysctl) Uint32(name string) (uint32, error) {
	if v, ok := m.uint32s[name]; ok {
		return v, nil
	}
	return 0, fmt.Errorf("sysctl %s: no such file or directory", name)
}

func (m mockSysctl) Uint64(name string) (uint64, error) {
	if v, ok := m.uint64s[name]; ok {
		return v, nil
	}
	return 0, fmt.Errorf("sysctl %s: no such file or directory", name)
}

// newMockSysctl reports an Apple M2 Max, which `machine` prints as arm64e.
func newMockSysctl() mockSysctl {
	return mockSysctl{
		strings: map[string]string{"machdep.cpu.brand_string": "Apple M2 Max"},
		uint32s: map[string]uint32{
			"hw.cputype":               alt_system_info.CPUTypeARM64,
			"hw.cpusubtype":            alt_system_info.CPUSubtypeARM64E,
			"machdep.cpu.core_count":   12,
			"machdep.cpu.thread_count": 12,
		},
		uint64s: map[string]uint64{"hw.memsize": 34359738368},
	}
}

// newMockSystem returns a System whose names come from preferencesPlist written to a temporary file.
func newMockSystem(t *testing.T) alt_system_info.System {
	t.Helper()
	path := filepath.Join(t.TempDir(), "preferences.plist")
	require.NoError(t, os.WriteFile(path, []byte(preferencesPlist), 0o600))
	return alt_system_info.System{
		Sysctl:           newMockSysctl(),
		Hostname:         func() (string, error) { return "myhostname.local", nil },
		PreferencesPlist: path,
	}
}

// mockCmdRunner answers the one command the table still runs.
var mockCmdRunner = &utils.MultiMockCmdRunner{
	Commands: map[string]utils.MockCmdRunner{
		"ioreg -d2 -c IOPlatformExpertDevice -a": {Output: mockIOReg},
	},
}

// TestCPUTypeName: the names are the ones `machine` prints for the CPU types and subtypes seen on Macs.
func TestCPUTypeName(t *testing.T) {
	for _, tt := range []struct {
		name    string
		cpuType uint32
		subtype uint32
		want    string
	}{
		{"apple silicon arm64e", alt_system_info.CPUTypeARM64, alt_system_info.CPUSubtypeARM64E, "arm64e"},
		{"arm64 all", alt_system_info.CPUTypeARM64, 0, "arm64"},
		{"arm64v8", alt_system_info.CPUTypeARM64, 1, "arm64v8"},
		{"arm64e with pointer authentication ABI bits", alt_system_info.CPUTypeARM64, 0x80000002, "arm64e"},
		{"intel", alt_system_info.CPUTypeX8664, 3, "x86_64"},
		{"intel haswell", alt_system_info.CPUTypeX8664, 8, "x86_64h"},
		{"unknown arm64 subtype", alt_system_info.CPUTypeARM64, 9, "arm64"},
		{"unknown x86_64 subtype", alt_system_info.CPUTypeX8664, 99, "x86_64"},
		{"unknown type", 0x1234, 0, "unknown"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, alt_system_info.CPUTypeName(tt.cpuType, tt.subtype))
		})
	}
}

func TestGetCPUType(t *testing.T) {
	cpuType, err := alt_system_info.GetCPUType(newMockSysctl())
	require.NoError(t, err)
	assert.Equal(t, "arm64e", cpuType)
}

func TestGetCPUTypeSysctlError(t *testing.T) {
	_, err := alt_system_info.GetCPUType(mockSysctl{})
	require.Error(t, err)
	assert.ErrorContains(t, err, "hw.cputype")

	_, err = alt_system_info.GetCPUType(mockSysctl{uint32s: map[string]uint32{"hw.cputype": alt_system_info.CPUTypeARM64}})
	require.Error(t, err)
	assert.ErrorContains(t, err, "hw.cpusubtype")
}

func TestGetIORegData(t *testing.T) {
	data, err := alt_system_info.GetIORegData(mockCmdRunner)
	require.NoError(t, err)
	assert.Equal(t, "F6C0D60A-C485-4E40-A4DC-FE6A38C42CE3", data.UUID)
	assert.Equal(t, "Apple Inc.", data.HardwareVendor)
	assert.Equal(t, "Mac14,5", data.HardwareModel)
	assert.Equal(t, "1.0", data.HardwareVersion)
	assert.Equal(t, "MYSERIAL", data.HardwareSerial)
}

func TestGetIORegDataErrors(t *testing.T) {
	t.Run("command error", func(t *testing.T) {
		_, err := alt_system_info.GetIORegData(utils.MockCmdRunner{Err: errors.New("ioreg failed")})
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not run ioreg command")
	})

	t.Run("invalid plist", func(t *testing.T) {
		_, err := alt_system_info.GetIORegData(utils.MockCmdRunner{Output: "not plist"})
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not unmarshal plist")
	})

	t.Run("no children", func(t *testing.T) {
		plistWithoutChildren := `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict></dict></plist>`
		_, err := alt_system_info.GetIORegData(utils.MockCmdRunner{Output: plistWithoutChildren})
		require.Error(t, err)
		assert.ErrorContains(t, err, "no children found")
	})
}

func TestGetSysctlData(t *testing.T) {
	data, err := alt_system_info.GetSysctlData(newMockSysctl())
	require.NoError(t, err)
	assert.Equal(t, "Apple M2 Max", data.CPUBrand)
	assert.Equal(t, "12", data.CPUPhysicalCores)
	assert.Equal(t, "12", data.CPULogicalCores)
	assert.Equal(t, "34359738368", data.PhysicalMemory)
}

// TestGetSysctlDataTrimsBrand: `sysctl` output was trimmed, so a brand string with padding is too.
func TestGetSysctlDataTrimsBrand(t *testing.T) {
	m := newMockSysctl()
	m.strings["machdep.cpu.brand_string"] = "  Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz \n"
	data, err := alt_system_info.GetSysctlData(m)
	require.NoError(t, err)
	assert.Equal(t, "Intel(R) Core(TM) i7-8700B CPU @ 3.20GHz", data.CPUBrand)
}

func TestGetSysctlDataErrors(t *testing.T) {
	for _, key := range []string{
		"machdep.cpu.brand_string",
		"machdep.cpu.core_count",
		"machdep.cpu.thread_count",
		"hw.memsize",
	} {
		t.Run(key, func(t *testing.T) {
			m := newMockSysctl()
			delete(m.strings, key)
			delete(m.uint32s, key)
			delete(m.uint64s, key)
			_, err := alt_system_info.GetSysctlData(m)
			require.Error(t, err)
			assert.ErrorContains(t, err, key)
		})
	}
}

func TestComputerNameFromPreferencesPlist(t *testing.T) {
	name, err := alt_system_info.ComputerNameFromPreferencesPlist([]byte(preferencesPlist))
	require.NoError(t, err)
	assert.Equal(t, "mycomputername", name)
}

func TestComputerNameFromPreferencesPlistTrims(t *testing.T) {
	plist := `<plist version="1.0"><dict><key>System</key><dict><key>System</key><dict>` +
		`<key>ComputerName</key><string> padded name
</string></dict></dict></dict></plist>`
	name, err := alt_system_info.ComputerNameFromPreferencesPlist([]byte(plist))
	require.NoError(t, err)
	assert.Equal(t, "padded name", name)
}

func TestComputerNameFromPreferencesPlistErrors(t *testing.T) {
	t.Run("invalid plist", func(t *testing.T) {
		_, err := alt_system_info.ComputerNameFromPreferencesPlist([]byte("not plist"))
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not unmarshal")
	})

	// scutil --get ComputerName exits non-zero when the name is not set, and the table errored then.
	t.Run("not set", func(t *testing.T) {
		plist := `<plist version="1.0"><dict><key>System</key><dict><key>Network</key><dict/></dict></dict></plist>`
		_, err := alt_system_info.ComputerNameFromPreferencesPlist([]byte(plist))
		require.Error(t, err)
		assert.ErrorContains(t, err, "ComputerName is not set")
	})
}

func TestLocalHostNameFromPreferencesPlist(t *testing.T) {
	name, err := alt_system_info.LocalHostNameFromPreferencesPlist([]byte(preferencesPlist))
	require.NoError(t, err)
	assert.Equal(t, "mylocalhostname", name)
}

func TestLocalHostNameFromPreferencesPlistErrors(t *testing.T) {
	t.Run("invalid plist", func(t *testing.T) {
		_, err := alt_system_info.LocalHostNameFromPreferencesPlist([]byte("not plist"))
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not unmarshal")
	})

	t.Run("not set", func(t *testing.T) {
		plist := `<plist version="1.0"><dict><key>System</key><dict><key>System</key><dict>` +
			`<key>ComputerName</key><string>x</string></dict></dict></dict></plist>`
		_, err := alt_system_info.LocalHostNameFromPreferencesPlist([]byte(plist))
		require.Error(t, err)
		assert.ErrorContains(t, err, "LocalHostName is not set")
	})
}

func TestGetHostData(t *testing.T) {
	data, err := alt_system_info.GetHostData(newMockSystem(t))
	require.NoError(t, err)
	assert.Equal(t, "myhostname.local", data.Hostname)
	assert.Equal(t, "mycomputername", data.ComputerName)
	assert.Equal(t, "mylocalhostname", data.LocalHostname)
}

// TestGetHostDataEmptyHostname: an unset kernel hostname is an empty string, not an error, as it was for `hostname`.
func TestGetHostDataEmptyHostname(t *testing.T) {
	system := newMockSystem(t)
	system.Hostname = func() (string, error) { return "", nil }
	data, err := alt_system_info.GetHostData(system)
	require.NoError(t, err)
	assert.Empty(t, data.Hostname)
	assert.Equal(t, "mycomputername", data.ComputerName)
}

func TestGetHostDataErrors(t *testing.T) {
	t.Run("hostname", func(t *testing.T) {
		system := newMockSystem(t)
		system.Hostname = func() (string, error) { return "", errors.New("hostname failed") }
		_, err := alt_system_info.GetHostData(system)
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not get hostname")
		assert.ErrorContains(t, err, "hostname failed")
	})

	t.Run("preferences file missing", func(t *testing.T) {
		system := newMockSystem(t)
		system.PreferencesPlist = filepath.Join(t.TempDir(), "missing.plist")
		_, err := alt_system_info.GetHostData(system)
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not read")
	})

	t.Run("preferences file invalid", func(t *testing.T) {
		system := newMockSystem(t)
		require.NoError(t, os.WriteFile(system.PreferencesPlist, []byte("not plist"), 0o600))
		_, err := alt_system_info.GetHostData(system)
		require.Error(t, err)
		assert.ErrorContains(t, err, "could not unmarshal")
	})
}

// panickingCmdRunner panics on every command, standing in for a fault in code a worker runs.
type panickingCmdRunner struct{}

func (panickingCmdRunner) RunCmd(string, ...string) ([]byte, error) { panic("command fault") }

func (panickingCmdRunner) RunCmdWithStdin(string, string, ...string) ([]byte, error) {
	panic("command fault")
}

// TestGenerateInfoRecoversAWorkerPanic: a panic in one of the errgroup workers becomes the
// table's internal error instead of ending the process.
func TestGenerateInfoRecoversAWorkerPanic(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{
		isMacOS15Query: {{"version": "15.0"}},
	}}
	_, err := alt_system_info.GenerateInfo(context.Background(), panickingCmdRunner{},
		newMockSystem(t), mockOsquery, new(alt_system_info.Cache))
	require.Error(t, err)
	assert.ErrorContains(t, err, "alt_system_info: internal error")
}

var (
	isMacOS15Query  = "select * from os_version where name = 'macOS' and major = '15' and minor = 0;"
	systemInfoQuery = "select * from system_info;"
)

func TestIsMacOS15(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClient{
		Data: map[string][]map[string]string{
			isMacOS15Query: {},
		},
	}

	isMacOS15, err := alt_system_info.IsMacOS150(context.Background(), mockOsquery)
	require.NoError(t, err)
	assert.False(t, isMacOS15)

	mockOsquery.Data[isMacOS15Query] = []map[string]string{{"version": "15.0"}}
	isMacOS15, err = alt_system_info.IsMacOS150(context.Background(), mockOsquery)
	require.NoError(t, err)
	assert.True(t, isMacOS15)
}

func TestIsMacOS15QueryError(t *testing.T) {
	_, err := alt_system_info.IsMacOS150(context.Background(),
		utils.ErrorOsqueryClient{Err: errors.New("query failed")})
	require.Error(t, err)
	assert.ErrorContains(t, err, "query failed")
}

func TestFallback(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClient{
		Data: map[string][]map[string]string{
			systemInfoQuery: {{"key": "value"}},
		},
	}

	value, err := alt_system_info.Fallback(context.Background(), mockOsquery)
	require.NoError(t, err)
	assert.Equal(t, mockOsquery.Data[systemInfoQuery], value)
}

func TestFallbackQueryError(t *testing.T) {
	_, err := alt_system_info.Fallback(context.Background(),
		utils.ErrorOsqueryClient{Err: errors.New("system_info failed")})
	require.Error(t, err)
	assert.ErrorContains(t, err, "system_info failed")
}

// TestGenerateInfoCachesHostData: the host names are read once and served from the cache for
// five minutes, so a second query does not read them again.
func TestGenerateInfoCachesHostData(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{
		isMacOS15Query: {{"version": "15.0"}},
	}}
	system := newMockSystem(t)
	hostnames := 0
	system.Hostname = func() (string, error) {
		hostnames++
		return "myhostname.local", nil
	}
	cache := new(alt_system_info.Cache)
	for range 2 {
		data, err := alt_system_info.GenerateInfo(context.Background(), mockCmdRunner, system, mockOsquery, cache)
		require.NoError(t, err)
		assert.Equal(t, "myhostname.local", data[0]["hostname"])
	}
	assert.Equal(t, 1, hostnames)
}

func TestGenerateInfo(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClienter{
		Data: map[string][]map[string]string{
			isMacOS15Query:  {{"version": "15.0"}},
			systemInfoQuery: {{"key": "value"}},
		},
	}

	// Test with macOS 15.0 multiple times to ensure cache is working
	cache := new(alt_system_info.Cache)
	for i := 0; i < 3; i++ {
		data, err := alt_system_info.GenerateInfo(context.Background(), mockCmdRunner,
			newMockSystem(t), mockOsquery, cache)
		require.NoError(t, err)
		require.Len(t, data, 1)
		assert.Equal(t, "arm64e", data[0]["cpu_type"])
		assert.Equal(t, "F6C0D60A-C485-4E40-A4DC-FE6A38C42CE3", data[0]["uuid"])
		assert.Equal(t, "Apple Inc.", data[0]["hardware_vendor"])
		assert.Equal(t, "Mac14,5", data[0]["hardware_model"])
		assert.Equal(t, "1.0", data[0]["hardware_version"])
		assert.Equal(t, "MYSERIAL", data[0]["hardware_serial"])
		assert.Equal(t, "Apple M2 Max", data[0]["cpu_brand"])
		assert.Equal(t, "12", data[0]["cpu_physical_cores"])
		assert.Equal(t, "12", data[0]["cpu_logical_cores"])
		assert.Equal(t, "34359738368", data[0]["physical_memory"])
		assert.Equal(t, "myhostname.local", data[0]["hostname"])
		assert.Equal(t, "mycomputername", data[0]["computer_name"])
		assert.Equal(t, "mylocalhostname", data[0]["local_hostname"])
		require.NotNil(t, cache.IsMacOS15)
		assert.True(t, *cache.IsMacOS15)
	}

	// Test not macOS 15.0 multiple times to ensure cache is working
	mockOsquery.Data[isMacOS15Query] = []map[string]string{}
	cache = new(alt_system_info.Cache)
	for i := 0; i < 3; i++ {
		data, err := alt_system_info.GenerateInfo(context.Background(), mockCmdRunner,
			newMockSystem(t), mockOsquery, cache)
		require.NoError(t, err)
		require.Len(t, data, 1)
		assert.Equal(t, "value", data[0]["key"])
		require.NotNil(t, cache.IsMacOS15)
		assert.False(t, *cache.IsMacOS15)
	}
}

func TestGenerateInfoClientCreationError(t *testing.T) {
	_, err := alt_system_info.GenerateInfo(
		context.Background(),
		mockCmdRunner,
		newMockSystem(t),
		errorOsqueryClienter{err: errors.New("socket unavailable")},
		new(alt_system_info.Cache),
	)
	require.Error(t, err)
	assert.ErrorContains(t, err, "could not create osquery client")
}

func TestGenerateInfoCPUTypeError(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClienter{
		Data: map[string][]map[string]string{
			isMacOS15Query: {{"version": "15.0"}},
		},
	}
	// Only the CPU type fails. The workers run concurrently and the first error wins, so a second failing worker (the other sysctl values, ioreg, the host names) would make the asserted text vary.
	system := newMockSystem(t)
	sysctl := newMockSysctl()
	delete(sysctl.uint32s, "hw.cputype")
	system.Sysctl = sysctl

	_, err := alt_system_info.GenerateInfo(context.Background(), mockCmdRunner, system, mockOsquery,
		new(alt_system_info.Cache))
	require.Error(t, err)
	assert.ErrorContains(t, err, "could not get cpu type")
}

func TestGenerateInfoIORegError(t *testing.T) {
	mockOsquery := &utils.MockOsqueryClienter{
		Data: map[string][]map[string]string{
			isMacOS15Query: {{"version": "15.0"}},
		},
	}
	runner := utils.MockCmdRunner{Err: errors.New("ioreg failed")}

	_, err := alt_system_info.GenerateInfo(context.Background(), runner, newMockSystem(t), mockOsquery,
		new(alt_system_info.Cache))
	require.Error(t, err)
	assert.ErrorContains(t, err, "could not get ioreg data")
}

func TestGenerateInfoCancelledContextOpensNoClient(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	clienter := &utils.CancelAfterQueryClienter{
		Inner: &utils.MockOsqueryClienter{
			Data: map[string][]map[string]string{
				isMacOS15Query: {{"version": "15.0"}},
			},
		},
		Cancel: func() {},
	}

	_, err := alt_system_info.GenerateInfo(ctx, mockCmdRunner, newMockSystem(t), clienter, new(alt_system_info.Cache))
	require.ErrorIs(t, err, context.Canceled)
	assert.Zero(t, clienter.Opened)
}
