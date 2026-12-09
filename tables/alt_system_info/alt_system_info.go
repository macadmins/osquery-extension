package alt_system_info

import (
	"context"
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
	"golang.org/x/sync/errgroup"
)

// TableName is the name main.go registers this table under, and the name a worker's recovered
// panic is reported under.
const TableName = "alt_system_info"

// Sysctl reads kernel values by name, as the sysctl command does.
type Sysctl interface {
	String(name string) (string, error)
	Uint32(name string) (uint32, error)
	Uint64(name string) (uint64, error)
}

// System is where the table reads the values it no longer gets from the machine, sysctl, hostname and scutil commands.
type System struct {
	Sysctl Sysctl
	// Hostname returns the kernel hostname, as os.Hostname does.
	Hostname func() (string, error)
	// PreferencesPlist is the path of the system preferences that hold ComputerName and LocalHostName.
	PreferencesPlist string
}

// PreferencesPlistPath is where the system persists ComputerName and LocalHostName, which scutil --get reads.
const PreferencesPlistPath = "/Library/Preferences/SystemConfiguration/preferences.plist"

// NewSystem returns the System backed by the running host.
func NewSystem() System {
	return System{
		Sysctl:           hostSysctl{},
		Hostname:         os.Hostname,
		PreferencesPlist: PreferencesPlistPath,
	}
}

// Mach CPU types and subtypes from <mach/machine.h>.
const (
	cpuArchABI64 = 0x01000000

	CPUTypeX8664 uint32 = 7 | cpuArchABI64
	CPUTypeARM64 uint32 = 12 | cpuArchABI64

	cpuSubtypeMask = 0xff000000

	cpuSubtypeX8664H         = 8
	cpuSubtypeARM64V8        = 1
	CPUSubtypeARM64E  uint32 = 2
)

// CPUTypeName returns the architecture name the machine command prints for a Mach CPU type and subtype.
// The capability bits in the top byte of the subtype (such as the pointer authentication ABI version) are ignored.
// A subtype with no name of its own gets the name of its CPU type, and an unknown CPU type is "unknown".
func CPUTypeName(cpuType, cpuSubtype uint32) string {
	switch cpuType {
	case CPUTypeARM64:
		switch cpuSubtype &^ cpuSubtypeMask {
		case CPUSubtypeARM64E:
			return "arm64e"
		case cpuSubtypeARM64V8:
			return "arm64v8"
		}
		return "arm64"
	case CPUTypeX8664:
		if cpuSubtype&^cpuSubtypeMask == cpuSubtypeX8664H {
			return "x86_64h"
		}
		return "x86_64"
	}
	return "unknown"
}

func GetCPUType(sysctl Sysctl) (string, error) {
	cpuType, err := sysctl.Uint32("hw.cputype")
	if err != nil {
		return "", fmt.Errorf("could not read hw.cputype: %w", err)
	}
	cpuSubtype, err := sysctl.Uint32("hw.cpusubtype")
	if err != nil {
		return "", fmt.Errorf("could not read hw.cpusubtype: %w", err)
	}
	return CPUTypeName(cpuType, cpuSubtype), nil
}

type IORegData struct {
	UUID            string
	HardwareVendor  string
	HardwareModel   string
	HardwareVersion string
	HardwareSerial  string
}

func GetIORegData(cmder utils.CmdRunner) (*IORegData, error) {
	type data struct {
		Children []*struct {
			UUID            string `plist:"IOPlatformUUID"`
			HardwareVendor  []byte `plist:"manufacturer"`
			HardwareModel   []byte `plist:"model"`
			HardwareVersion []byte `plist:"version"`
			HardwareSerial  string `plist:"IOPlatformSerialNumber"`
		} `plist:"IORegistryEntryChildren"`
	}

	buf, err := cmder.RunCmd("ioreg", "-d2", "-c", "IOPlatformExpertDevice", "-a")
	if err != nil {
		return nil, fmt.Errorf("could not run ioreg command: %w", err)
	}

	d := new(data)
	if err := plist.Unmarshal(buf, d); err != nil {
		return nil, fmt.Errorf("could not unmarshal plist: %w", err)
	}

	if len(d.Children) == 0 {
		return nil, fmt.Errorf("no children found in IORegistryEntryChildren")
	}

	return &IORegData{
		UUID:            d.Children[0].UUID,
		HardwareVendor:  strings.TrimRight(string(d.Children[0].HardwareVendor), "\x00"),
		HardwareModel:   strings.TrimRight(string(d.Children[0].HardwareModel), "\x00"),
		HardwareVersion: strings.TrimRight(string(d.Children[0].HardwareVersion), "\x00"),
		HardwareSerial:  d.Children[0].HardwareSerial,
	}, nil
}

type SysctlData struct {
	CPUBrand         string
	CPUPhysicalCores string
	CPULogicalCores  string
	PhysicalMemory   string
}

func GetSysctlData(sysctl Sysctl) (*SysctlData, error) {
	brand, err := sysctl.String("machdep.cpu.brand_string")
	if err != nil {
		return nil, fmt.Errorf("could not read machdep.cpu.brand_string: %w", err)
	}
	cores, err := sysctl.Uint32("machdep.cpu.core_count")
	if err != nil {
		return nil, fmt.Errorf("could not read machdep.cpu.core_count: %w", err)
	}
	threads, err := sysctl.Uint32("machdep.cpu.thread_count")
	if err != nil {
		return nil, fmt.Errorf("could not read machdep.cpu.thread_count: %w", err)
	}
	memory, err := sysctl.Uint64("hw.memsize")
	if err != nil {
		return nil, fmt.Errorf("could not read hw.memsize: %w", err)
	}

	return &SysctlData{
		CPUBrand:         strings.TrimSpace(brand),
		CPUPhysicalCores: strconv.FormatUint(uint64(cores), 10),
		CPULogicalCores:  strconv.FormatUint(uint64(threads), 10),
		PhysicalMemory:   strconv.FormatUint(memory, 10),
	}, nil
}

type HostData struct {
	Hostname      string
	ComputerName  string
	LocalHostname string
}

// systemPreferences is the part of the system preferences plist that holds the host names.
type systemPreferences struct {
	System struct {
		System struct {
			ComputerName string `plist:"ComputerName"`
		} `plist:"System"`
		Network struct {
			HostNames struct {
				LocalHostName string `plist:"LocalHostName"`
			} `plist:"HostNames"`
		} `plist:"Network"`
	} `plist:"System"`
}

func parsePreferences(data []byte) (*systemPreferences, error) {
	prefs := new(systemPreferences)
	if err := plist.Unmarshal(data, prefs); err != nil {
		return nil, fmt.Errorf("could not unmarshal preferences plist: %w", err)
	}
	return prefs, nil
}

// ComputerNameFromPreferencesPlist returns System/System/ComputerName from the system preferences plist, which is what scutil --get ComputerName prints. Like scutil, it fails when the name is not set.
func ComputerNameFromPreferencesPlist(data []byte) (string, error) {
	prefs, err := parsePreferences(data)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(prefs.System.System.ComputerName)
	if name == "" {
		return "", fmt.Errorf("ComputerName is not set")
	}
	return name, nil
}

// LocalHostNameFromPreferencesPlist returns System/Network/HostNames/LocalHostName from the system preferences plist, which is what scutil --get LocalHostName prints. Like scutil, it fails when the name is not set.
func LocalHostNameFromPreferencesPlist(data []byte) (string, error) {
	prefs, err := parsePreferences(data)
	if err != nil {
		return "", err
	}
	name := strings.TrimSpace(prefs.System.Network.HostNames.LocalHostName)
	if name == "" {
		return "", fmt.Errorf("LocalHostName is not set")
	}
	return name, nil
}

func GetHostData(system System) (*HostData, error) {
	hostname, err := system.Hostname()
	if err != nil {
		return nil, fmt.Errorf("could not get hostname: %w", err)
	}

	buf, err := os.ReadFile(system.PreferencesPlist)
	if err != nil {
		return nil, fmt.Errorf("could not read %s: %w", system.PreferencesPlist, err)
	}
	computerName, err := ComputerNameFromPreferencesPlist(buf)
	if err != nil {
		return nil, fmt.Errorf("could not get computer name: %w", err)
	}
	localHostname, err := LocalHostNameFromPreferencesPlist(buf)
	if err != nil {
		return nil, fmt.Errorf("could not get local hostname: %w", err)
	}

	return &HostData{
		Hostname:      strings.TrimSpace(hostname),
		ComputerName:  computerName,
		LocalHostname: localHostname,
	}, nil
}

func AltSystemInfoColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("hostname"),
		table.TextColumn("uuid"),
		table.TextColumn("cpu_type"),
		table.TextColumn("cpu_subtype"),
		table.TextColumn("cpu_brand"),
		table.IntegerColumn("cpu_physical_cores"),
		table.IntegerColumn("cpu_logical_cores"),
		table.IntegerColumn("cpu_sockets"),
		table.BigIntColumn("cpu_microcode"),
		table.TextColumn("physical_memory"),
		table.TextColumn("hardware_vendor"),
		table.TextColumn("hardware_model"),
		table.TextColumn("hardware_version"),
		table.TextColumn("hardware_serial"),
		table.TextColumn("board_vendor"),
		table.TextColumn("board_model"),
		table.TextColumn("board_version"),
		table.TextColumn("board_serial"),
		table.TextColumn("computer_name"),
		table.TextColumn("local_hostname"),
	}
}

// IsMacOS150 returns true if the host is running macOS 15.0
func IsMacOS150(ctx context.Context, client utils.OsqueryClient) (bool, error) {
	versionQuery := "select * from os_version where name = 'macOS' and major = '15' and minor = 0;"

	// osquery-go sends the query even when the context is done, so check it before the call.
	if err := ctx.Err(); err != nil {
		return false, err
	}
	resp, err := client.QueryRowsContext(ctx, versionQuery)
	if err != nil {
		return false, err
	}

	return len(resp) > 0, nil
}

// Fallback returns the fields from the system_info table
func Fallback(ctx context.Context, client utils.OsqueryClient) ([]map[string]string, error) {
	infoQuery := "select * from system_info;"

	// osquery-go sends the query even when the context is done, so check it before the call.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resp, err := client.QueryRowContext(ctx, infoQuery)
	if err != nil {
		return nil, err
	}
	return []map[string]string{resp}, nil
}

type Cache struct {
	IsMacOS15  *bool
	CPUType    string
	IORegData  *IORegData
	SysctlData *SysctlData
	HostData   *HostData
	lastHost   time.Time
	mu         sync.Mutex
}

// nolint:gochecknoglobals
var globalCache = new(Cache)

// AltSystemInfoGenerate returns system information about the host, mirroring osquery's builtin system_info table.
// Most data is cached forever because it never changes. Hostname data is cached for 5 minutes.
func AltSystemInfoGenerate(ctx context.Context, queryContext table.QueryContext, socketPath string) ([]map[string]string, error) {
	return GenerateInfo(
		ctx,
		utils.NewRunner().Runner,
		NewSystem(),
		utils.SocketClienter(socketPath),
		globalCache,
	)
}

func GenerateInfo(
	ctx context.Context,
	runner utils.CmdRunner,
	system System,
	clienter utils.OsqueryClienter,
	cache *Cache,
) ([]map[string]string, error) {
	// osquery-go cancels the context only once osquery has closed the connection, so a query
	// already cancelled has no reader, and opening a client can wait out the client's timeout.
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cache.mu.Lock()
	defer cache.mu.Unlock()

	// If not macOS 15, fallback to system_info table
	if cache.IsMacOS15 != nil && !*cache.IsMacOS15 {
		osqueryClient, err := clienter.NewOsqueryClient()
		if err != nil {
			return nil, fmt.Errorf("could not create osquery client: %w", err)
		}
		defer osqueryClient.Close()

		return Fallback(ctx, osqueryClient)
	}

	if cache.IsMacOS15 == nil {
		// this is the first time we're running this query, so check if we're on macOS 15.0
		osqueryClient, err := clienter.NewOsqueryClient()
		if err != nil {
			return nil, fmt.Errorf("could not create osquery client: %w", err)
		}
		defer osqueryClient.Close()

		isMacOS15, err := IsMacOS150(ctx, osqueryClient)
		if err != nil {
			return nil, fmt.Errorf("could not determine if host is running macOS 15.0: %w", err)
		}

		cache.IsMacOS15 = &isMacOS15

		// if the host is not running macOS 15.0, fallback to the system_info table
		if !isMacOS15 {
			return Fallback(ctx, osqueryClient)
		}
	}

	var wg errgroup.Group
	if cache.CPUType == "" {
		wg.Go(utils.RecoverWorker(TableName, func() error {
			var err error
			cache.CPUType, err = GetCPUType(system.Sysctl)
			if err != nil {
				return fmt.Errorf("could not get cpu type: %w", err)
			}
			return nil
		}))
	}

	if cache.IORegData == nil {
		wg.Go(utils.RecoverWorker(TableName, func() error {
			var err error
			cache.IORegData, err = GetIORegData(runner)
			if err != nil {
				return fmt.Errorf("could not get ioreg data: %w", err)
			}
			return nil
		}))
	}

	if cache.SysctlData == nil {
		wg.Go(utils.RecoverWorker(TableName, func() error {
			var err error
			cache.SysctlData, err = GetSysctlData(system.Sysctl)
			if err != nil {
				return fmt.Errorf("could not get sysctl data: %w", err)
			}
			return nil
		}))
	}

	if time.Since(cache.lastHost) > 5*time.Minute {
		wg.Go(utils.RecoverWorker(TableName, func() error {
			var err error
			cache.HostData, err = GetHostData(system)
			if err != nil {
				return fmt.Errorf("could not get host data: %w", err)
			}
			cache.lastHost = time.Now()
			return nil
		}))

	}

	if err := wg.Wait(); err != nil {
		return nil, err
	}

	return []map[string]string{{
		"hostname":           cache.HostData.Hostname,
		"uuid":               cache.IORegData.UUID,
		"cpu_type":           cache.CPUType,
		"cpu_subtype":        "", // always empty
		"cpu_brand":          cache.SysctlData.CPUBrand,
		"cpu_physical_cores": cache.SysctlData.CPUPhysicalCores,
		"cpu_logical_cores":  cache.SysctlData.CPULogicalCores,
		"cpu_sockets":        "", // always empty
		"cpu_microcode":      "", // always empty
		"physical_memory":    cache.SysctlData.PhysicalMemory,
		"hardware_vendor":    cache.IORegData.HardwareVendor,
		"hardware_model":     cache.IORegData.HardwareModel,
		"hardware_version":   cache.IORegData.HardwareVersion,
		"hardware_serial":    cache.IORegData.HardwareSerial,
		"board_vendor":       "", // always empty
		"board_model":        "", // always empty
		"board_version":      "", // always empty
		"board_serial":       "", // always empty
		"computer_name":      cache.HostData.ComputerName,
		"local_hostname":     cache.HostData.LocalHostname,
	}}, nil
}
