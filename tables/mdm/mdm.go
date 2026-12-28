package mdm

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/micromdm/plist"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/pkg/errors"
)

type profilesOutput struct {
	ComputerLevel []profilePayload `plist:"_computerlevel"`
}

type profilePayload struct {
	ProfileIdentifier  string
	ProfileInstallDate string
	ProfileItems       []profileItem
}

type profileItem struct {
	PayloadContent *payloadContent
	PayloadType    string
}

type payloadContent struct {
	AccessRights            int
	CheckInURL              string
	ServerURL               string
	ServerCapabilities      []string
	Topic                   string
	IdentityCertificateUUID string
	SignMessage             bool
}

type profileStatus struct {
	DEPEnrolled  bool
	UserApproved bool
}

type depStatus struct {
	DEPCapable bool `json:"dep_capable"`
}

// cloudConfigSettingsDir is where macOS keeps what it last learned about the Mac's activation record.
const cloudConfigSettingsDir = "/private/var/db/ConfigurationProfiles/Settings"

const CloudConfigRecordFound = cloudConfigSettingsDir + "/.cloudConfigRecordFound"

const CloudConfigRecordNotFound = cloudConfigSettingsDir + "/.cloudConfigRecordNotFound"

// Empty flag files. macOS writes one of the two when it checks for an activation record, which on the macOS 27 Macs checked it did shortly after boot.
const (
	cloudConfigHasActivationRecord = ".cloudConfigHasActivationRecord"
	cloudConfigNoActivationRecord  = ".cloudConfigNoActivationRecord"
)

func MDMInfoColumns() []table.ColumnDefinition {
	return []table.ColumnDefinition{
		table.TextColumn("enrolled"),
		table.TextColumn("server_url"),
		table.TextColumn("checkin_url"),
		table.IntegerColumn("access_rights"),
		table.TextColumn("install_date"),
		table.TextColumn("payload_identifier"),
		table.TextColumn("topic"),
		table.TextColumn("sign_message"),
		table.TextColumn("identity_certificate_uuid"),
		table.TextColumn("has_scep_payload"),
		table.TextColumn("installed_from_dep"),
		table.TextColumn("user_approved"),
		table.TextColumn("dep_capable"),
	}
}

func MDMInfoGenerate(
	ctx context.Context,
	queryContext table.QueryContext,
) ([]map[string]string, error) {
	fs := utils.OSFileSystem{}
	// There might not be any profiles installed, but we still care if the device is DEP capable, so only fail if profiles could not be started
	profiles, err := getMDMProfileFunc()
	var startErr *os.PathError
	if errors.As(err, &startErr) {
		return nil, err
	}

	depEnrolled, userApproved := "unknown", "unknown"
	status, err := getMDMProfileStatusFunc(fs)
	if err == nil { // only supported on 10.13.4+
		depEnrolled = strconv.FormatBool(status.DEPEnrolled)
		userApproved = strconv.FormatBool(status.UserApproved)
	}

	depstatus := getDEPStatusFunc(status)
	depCapable := strconv.FormatBool(depstatus.DEPCapable)

	var enrollProfileItems []profileItem
	var results []map[string]string
	var mdmResults map[string]string
	if profiles != nil {
		for _, payload := range profiles.ComputerLevel {
			for _, item := range payload.ProfileItems {
				if item.PayloadContent == nil {
					continue
				}
				if item.PayloadType == "com.apple.mdm" {
					enrollProfile := item.PayloadContent
					enrollProfileItems = payload.ProfileItems
					mdmResults = map[string]string{
						"enrolled":                  "true",
						"server_url":                enrollProfile.ServerURL,
						"checkin_url":               enrollProfile.CheckInURL,
						"access_rights":             strconv.Itoa(enrollProfile.AccessRights),
						"install_date":              payload.ProfileInstallDate,
						"payload_identifier":        payload.ProfileIdentifier,
						"sign_message":              strconv.FormatBool(enrollProfile.SignMessage),
						"topic":                     enrollProfile.Topic,
						"identity_certificate_uuid": enrollProfile.IdentityCertificateUUID,
						"installed_from_dep":        depEnrolled,
						"user_approved":             userApproved,
					}
					break
				}
			}
		}
	}
	if len(enrollProfileItems) != 0 {
		for _, item := range enrollProfileItems {
			if item.PayloadType == "com.apple.security.scep" {
				mdmResults["has_scep_payload"] = "true"
			}
		}
		results = append(results, mdmResults)
	} else {
		results = []map[string]string{{"enrolled": "false"}}
	}
	results[0]["dep_capable"] = depCapable
	return results, nil
}

var getMDMProfileFunc = getMDMProfile
var getMDMProfileStatusFunc = getMDMProfileStatus
var getDEPStatusFunc = getDEPStatus

func getMDMProfile() (*profilesOutput, error) {
	out, err := runProfilesListCmd()
	if err != nil {
		return nil, errors.Wrap(err, "calling /usr/bin/profiles to get MDM profile payload")
	}

	var profiles profilesOutput
	if err := plist.Unmarshal(out, &profiles); err != nil {
		return nil, errors.Wrap(err, "unmarshal profiles output")
	}

	return &profiles, nil
}

var runProfilesListCmd = func() ([]byte, error) {
	cmd := exec.Command("/usr/bin/profiles", "-L", "-o", "stdout-xml")
	return cmd.Output()
}

func getMDMProfileStatus(fs utils.FileSystem) (profileStatus, error) {
	if _, err := fs.Stat("/usr/bin/profiles"); err != nil {
		return profileStatus{}, errors.New("mdm: /usr/bin/profiles does not exist")
	}
	out, err := runProfilesStatusCmd()
	if err != nil {
		return profileStatus{}, errors.Wrap(
			err,
			"calling /usr/bin/profiles to get MDM profile status",
		)
	}
	return parseMDMProfileStatus(out)
}

var runProfilesStatusCmd = func() ([]byte, error) {
	cmd := exec.Command("/usr/bin/profiles", "status", "-type", "enrollment")
	return cmd.Output()
}

func parseMDMProfileStatus(out []byte) (profileStatus, error) {
	lines := bytes.Split(out, []byte("\n"))
	if len(lines) < 2 {
		return profileStatus{}, errors.Errorf(
			"mdm: could not split the DEP Enrollment status %s",
			string(out),
		)
	}
	depEnrollmentParts := bytes.SplitN(lines[0], []byte(":"), 2)
	if len(depEnrollmentParts) < 2 {
		return profileStatus{}, errors.Errorf(
			"mdm: could not split the DEP Enrollment source %s",
			string(out),
		)
	}
	enrollmentStatusParts := bytes.SplitN(lines[1], []byte(":"), 2)
	if len(enrollmentStatusParts) < 2 {
		return profileStatus{}, errors.Errorf(
			"mdm: could not split the DEP Enrollment status %s",
			string(out),
		)
	}
	return profileStatus{
		DEPEnrolled:  bytes.Contains(depEnrollmentParts[1], []byte("Yes")),
		UserApproved: bytes.Contains(enrollmentStatusParts[1], []byte("Approved")),
	}, nil
}

// getDEPStatus reports whether the Mac has an activation record, as macOS itself last found out. It does not ask Apple: profiles show -type enrollment would, and it is rate limited.
func getDEPStatus(status profileStatus) depStatus {
	if runtime.GOOS != "darwin" {
		return depStatus{}
	}
	return getDEPStatusAt(status, cloudConfigSettingsDir)
}

// getDEPStatusAt is getDEPStatus reading the hint files in dir, so a test can stage them. When the hints do not say, the Mac is reported as not DEP capable, as it always has been.
func getDEPStatusAt(status profileStatus, dir string) depStatus {
	// if we are enrolled via dep, we are by definion dep capable
	if status.DEPEnrolled {
		return depStatus{DEPCapable: true}
	}
	// An error is a hint that could not be checked, which leaves the answer unknown like no hints at all. The table has no other way to report it, so it is dropped on purpose.
	depCapable, err := readActivationRecordHints(dir)
	if err != nil || depCapable == nil {
		return depStatus{}
	}
	return depStatus{DEPCapable: *depCapable}
}

// readActivationRecordHints reads the files macOS leaves in dir about the Mac's activation record. depCapable is nil when there are none.
//
// Positive evidence wins: the Mac is DEP capable if .cloudConfigHasActivationRecord exists or .cloudConfigRecordFound holds a record the server recognized, even if .cloudConfigNoActivationRecord or .cloudConfigRecordNotFound is there too, because a check that failed (for example while offline) must not turn an assigned Mac into an unassigned one. Otherwise any hint file present means not DEP capable.
func readActivationRecordHints(dir string) (depCapable *bool, err error) {
	notFound := filepath.Base(CloudConfigRecordNotFound)
	found := filepath.Base(CloudConfigRecordFound)
	present := map[string]bool{}
	for _, name := range []string{cloudConfigHasActivationRecord, cloudConfigNoActivationRecord, notFound, found} {
		_, err := os.Stat(filepath.Join(dir, name))
		switch {
		case err == nil:
			present[name] = true
		case !errors.Is(err, os.ErrNotExist):
			// Not knowing whether a hint is there leaves the answer unknown, not "no".
			return nil, errors.Wrap(err, "mdm: checking activation record hints")
		}
	}
	if len(present) == 0 {
		return nil, nil
	}

	capable := present[cloudConfigHasActivationRecord] || (present[found] && cachedDEPStatus(filepath.Join(dir, found)))
	return &capable, nil
}

// cachedDEPStatus returns true if the cloud config record at foundPath is one the server recognized, or false if not or if it cannot be read.
func cachedDEPStatus(foundPath string) bool {
	var cloudConfigRecordFound map[string]interface{}
	plistFile, err := os.Open(foundPath)
	if err != nil {
		// could not open file
		return false
	}
	defer func() { _ = plistFile.Close() }()

	byteValue, err := io.ReadAll(plistFile)
	if err != nil {
		// could not read file to bytes
		return false
	}

	err = plist.Unmarshal(byteValue, &cloudConfigRecordFound)
	if err != nil {
		// could not unmarshal file from bytes to cloudConfigRecordFound interface
		return false
	}

	// if the CloudConfigFetchError key is present, this isn't a valid serial, else it looks good
	_, ok := cloudConfigRecordFound["CloudConfigFetchError"]
	return !ok
}
