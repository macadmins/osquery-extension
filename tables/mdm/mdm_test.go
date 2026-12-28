package mdm

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/utils"
	"github.com/osquery/osquery-go/plugin/table"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func withMDMProfileFunc(t *testing.T, fn func() (*profilesOutput, error)) {
	t.Helper()
	original := getMDMProfileFunc
	getMDMProfileFunc = fn
	t.Cleanup(func() {
		getMDMProfileFunc = original
	})
}

func withMDMProfileStatusFunc(t *testing.T, fn func(utils.FileSystem) (profileStatus, error)) {
	t.Helper()
	original := getMDMProfileStatusFunc
	getMDMProfileStatusFunc = fn
	t.Cleanup(func() {
		getMDMProfileStatusFunc = original
	})
}

func withDEPStatusFunc(t *testing.T, fn func(profileStatus) depStatus) {
	t.Helper()
	original := getDEPStatusFunc
	getDEPStatusFunc = fn
	t.Cleanup(func() {
		getDEPStatusFunc = original
	})
}

func withRunProfilesListCmd(t *testing.T, fn func() ([]byte, error)) {
	t.Helper()
	original := runProfilesListCmd
	runProfilesListCmd = fn
	t.Cleanup(func() {
		runProfilesListCmd = original
	})
}

func withRunProfilesStatusCmd(t *testing.T, fn func() ([]byte, error)) {
	t.Helper()
	original := runProfilesStatusCmd
	runProfilesStatusCmd = fn
	t.Cleanup(func() {
		runProfilesStatusCmd = original
	})
}

// TestMDMInfoColumns tests if the MDMInfoColumns function returns the correct columns
func TestMDMInfoColumns(t *testing.T) {
	columns := MDMInfoColumns()
	expectedColumns := []table.ColumnDefinition{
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

	assert.Equal(t, expectedColumns, columns)
}

// TestMDMInfoGenerate tests the MDMInfoGenerate function
func TestMDMInfoGenerate(t *testing.T) {
	withMDMProfileFunc(t, func() (*profilesOutput, error) {
		return &profilesOutput{ComputerLevel: []profilePayload{{
			ProfileIdentifier:  "com.example.mdm",
			ProfileInstallDate: "2026-01-01 00:00:00 +0000",
			ProfileItems: []profileItem{
				{
					PayloadType: "com.apple.mdm",
					PayloadContent: &payloadContent{
						AccessRights:            8191,
						CheckInURL:              "https://mdm.example.com/checkin",
						ServerURL:               "https://mdm.example.com/server",
						Topic:                   "com.apple.mgmt.External.example",
						IdentityCertificateUUID: "identity-uuid",
						SignMessage:             true,
					},
				},
				{PayloadType: "com.apple.security.scep"},
			},
		}}}, nil
	})
	withMDMProfileStatusFunc(t, func(fs utils.FileSystem) (profileStatus, error) {
		return profileStatus{DEPEnrolled: true, UserApproved: true}, nil
	})
	withDEPStatusFunc(t, func(status profileStatus) depStatus {
		return depStatus{DEPCapable: true}
	})

	results, err := MDMInfoGenerate(context.Background(), table.QueryContext{})
	assert.NoError(t, err)
	assert.Equal(t, []map[string]string{{
		"enrolled":                  "true",
		"server_url":                "https://mdm.example.com/server",
		"checkin_url":               "https://mdm.example.com/checkin",
		"access_rights":             "8191",
		"install_date":              "2026-01-01 00:00:00 +0000",
		"payload_identifier":        "com.example.mdm",
		"sign_message":              "true",
		"topic":                     "com.apple.mgmt.External.example",
		"identity_certificate_uuid": "identity-uuid",
		"installed_from_dep":        "true",
		"user_approved":             "true",
		"has_scep_payload":          "true",
		"dep_capable":               "true",
	}}, results)
}

func TestMDMInfoGenerateUnenrolledWhenProfileMissing(t *testing.T) {
	withMDMProfileFunc(t, func() (*profilesOutput, error) {
		return nil, errors.New("profiles failed")
	})
	withMDMProfileStatusFunc(t, func(fs utils.FileSystem) (profileStatus, error) {
		return profileStatus{}, errors.New("status unsupported")
	})
	withDEPStatusFunc(t, func(status profileStatus) depStatus {
		return depStatus{}
	})

	results, err := MDMInfoGenerate(context.Background(), table.QueryContext{})
	assert.NoError(t, err)
	assert.Equal(t, []map[string]string{{
		"enrolled":    "false",
		"dep_capable": "false",
	}}, results)
}

func TestMDMInfoGenerateErrorsWhenProfilesCannotStart(t *testing.T) {
	withRunProfilesListCmd(t, func() ([]byte, error) {
		return nil, &os.PathError{Op: "fork/exec", Path: "/usr/bin/profiles", Err: syscall.EAGAIN}
	})

	results, err := MDMInfoGenerate(context.Background(), table.QueryContext{})
	assert.ErrorIs(t, err, syscall.EAGAIN)
	assert.Nil(t, results)
}

// The testdata directories hold the hint files macOS leaves in /var/db/ConfigurationProfiles/Settings: "assigned" and "not-assigned" are laid out as on Macs with and without an activation record, the others as a Mac that only has the record files.
func TestDEPCapableFromRecordFound(t *testing.T) {
	for _, dir := range []string{
		"assigned",
		"record-found",
		"has-flag-alone",
		// The record from Setup Assistant said not found, but a later check found one.
		"assigned-after-setup",
		// A check that failed, for example on an offline boot, must not hide the record.
		"no-flag-record-found",
		"both-flags",
	} {
		t.Run(dir, func(t *testing.T) {
			depCapable, err := readActivationRecordHints(filepath.Join("testdata", dir))
			require.NoError(t, err)
			require.NotNil(t, depCapable)
			assert.True(t, *depCapable)
			assert.True(t, getDEPStatusAt(profileStatus{}, filepath.Join("testdata", dir)).DEPCapable)
		})
	}
}

func TestDEPCapableFromRecordNotFound(t *testing.T) {
	for _, dir := range []string{
		"not-assigned",
		"record-not-found",
		// A record holding CloudConfigFetchError is one the server did not recognize.
		"fetch-error",
	} {
		t.Run(dir, func(t *testing.T) {
			depCapable, err := readActivationRecordHints(filepath.Join("testdata", dir))
			require.NoError(t, err)
			require.NotNil(t, depCapable)
			assert.False(t, *depCapable)
			assert.False(t, getDEPStatusAt(profileStatus{}, filepath.Join("testdata", dir)).DEPCapable)
		})
	}
}

// Without hint files the answer is unknown, and the table reports "false" for it as it always has. A .cloudConfigTimerCheck on its own is not a hint.
func TestDEPCapableNoHintFiles(t *testing.T) {
	for _, dir := range []string{filepath.Join("testdata", "no-hints"), t.TempDir()} {
		depCapable, err := readActivationRecordHints(dir)
		require.NoError(t, err)
		assert.Nil(t, depCapable)
		assert.False(t, getDEPStatusAt(profileStatus{}, dir).DEPCapable)
	}

	withMDMProfileFunc(t, func() (*profilesOutput, error) { return &profilesOutput{}, nil })
	withMDMProfileStatusFunc(t, func(utils.FileSystem) (profileStatus, error) { return profileStatus{}, nil })
	withDEPStatusFunc(t, func(status profileStatus) depStatus {
		return getDEPStatusAt(status, filepath.Join("testdata", "no-hints"))
	})
	results, err := MDMInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Equal(t, []map[string]string{{"enrolled": "false", "dep_capable": "false"}}, results)
}

// A hint that cannot be checked is not a "no": the answer is unknown.
func TestDEPCapableUnreadableHints(t *testing.T) {
	notADir := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(notADir, nil, 0o600))

	depCapable, err := readActivationRecordHints(notADir)
	assert.Error(t, err)
	assert.Nil(t, depCapable)
	assert.False(t, getDEPStatusAt(profileStatus{}, notADir).DEPCapable)
}

// A Mac enrolled through ADE is DEP capable whatever the hint files say.
func TestDEPCapableWhenDEPEnrolled(t *testing.T) {
	assert.True(t, getDEPStatusAt(profileStatus{DEPEnrolled: true}, filepath.Join("testdata", "not-assigned")).DEPCapable)
}

// The Mac here is not DEP enrolled and has no recent .cloudConfigTimerCheck, which is when the table used to run profiles show. dep_capable comes from the hint files instead.
func TestMDMInfoGenerateReadsDEPCapableFromHints(t *testing.T) {
	withRunProfilesListCmd(t, func() ([]byte, error) {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><dict><key>_computerlevel</key><array/></dict></plist>`), nil
	})
	withRunProfilesStatusCmd(t, func() ([]byte, error) {
		return []byte("Enrolled via DEP: No\nMDM enrollment: No\n"), nil
	})
	// Stat /usr/bin/profiles is answered by a mock, so the host does not matter.
	withMDMProfileStatusFunc(t, func(utils.FileSystem) (profileStatus, error) {
		return getMDMProfileStatus(utils.MockFileSystem{FileExists: true})
	})
	withDEPStatusFunc(t, func(status profileStatus) depStatus {
		return getDEPStatusAt(status, filepath.Join("testdata", "assigned"))
	})

	results, err := MDMInfoGenerate(context.Background(), table.QueryContext{})
	require.NoError(t, err)
	assert.Equal(t, []map[string]string{{"enrolled": "false", "dep_capable": "true"}}, results)
}

func TestGetMDMProfile(t *testing.T) {
	withRunProfilesListCmd(t, func() ([]byte, error) {
		return []byte(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>_computerlevel</key><array>
<dict>
<key>ProfileIdentifier</key><string>com.example.mdm</string>
<key>ProfileInstallDate</key><string>2026-01-01</string>
<key>ProfileItems</key><array/>
</dict>
</array>
</dict></plist>`), nil
	})

	profiles, err := getMDMProfile()
	assert.NoError(t, err)
	assert.Equal(t, "com.example.mdm", profiles.ComputerLevel[0].ProfileIdentifier)
}

func TestGetMDMProfileErrors(t *testing.T) {
	t.Run("command error", func(t *testing.T) {
		withRunProfilesListCmd(t, func() ([]byte, error) {
			return nil, errors.New("profiles failed")
		})
		profiles, err := getMDMProfile()
		assert.Error(t, err)
		assert.Nil(t, profiles)
		assert.ErrorContains(t, err, "calling /usr/bin/profiles")
	})

	t.Run("invalid plist", func(t *testing.T) {
		withRunProfilesListCmd(t, func() ([]byte, error) {
			return []byte("not plist"), nil
		})
		profiles, err := getMDMProfile()
		assert.Error(t, err)
		assert.Nil(t, profiles)
		assert.ErrorContains(t, err, "unmarshal profiles output")
	})
}

func TestGetMDMProfileStatus(t *testing.T) {
	withRunProfilesStatusCmd(t, func() ([]byte, error) {
		return []byte("Enrolled via DEP: Yes\nMDM enrollment: User Approved\n"), nil
	})
	fs := utils.MockFileSystem{FileExists: true, Err: nil}
	status, err := getMDMProfileStatus(fs)

	assert.NoError(t, err)
	assert.Equal(t, profileStatus{DEPEnrolled: true, UserApproved: true}, status)
}

func TestParseMDMProfileStatusErrors(t *testing.T) {
	_, err := parseMDMProfileStatus([]byte("Enrolled via DEP Yes\nMDM enrollment: User Approved\n"))
	assert.Error(t, err)
	assert.ErrorContains(t, err, "could not split the DEP Enrollment source")

	_, err = parseMDMProfileStatus([]byte("Enrolled via DEP: Yes\nMDM enrollment User Approved\n"))
	assert.Error(t, err)
	assert.ErrorContains(t, err, "could not split the DEP Enrollment status")

	_, err = parseMDMProfileStatus([]byte("Enrolled via DEP: Yes"))
	assert.Error(t, err)
	assert.ErrorContains(t, err, "could not split the DEP Enrollment status")
}

// TestGetDEPStatus tests the getDEPStatus function
func TestGetDEPStatus(t *testing.T) {
	status := profileStatus{
		DEPEnrolled:  true,
		UserApproved: true,
	}

	depStatus := getDEPStatus(status)

	assert.NotNil(t, depStatus)
}

// TestGetCachedDEPStatus tests the cachedDEPStatus function
func TestGetCachedDEPStatus(t *testing.T) {
	record := func(t *testing.T, key string) string {
		path := filepath.Join(t.TempDir(), ".cloudConfigRecordFound")
		contents := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict><key>` + key + `</key><string>x</string></dict></plist>`
		if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	missing := filepath.Join(t.TempDir(), "absent")

	// A record without CloudConfigFetchError is a device the server recognized.
	assert.True(t, cachedDEPStatus(record(t, "ConfigurationURL")))
	// CloudConfigFetchError means the serial was not recognized.
	assert.False(t, cachedDEPStatus(record(t, "CloudConfigFetchError")))
	// No record, or one that is not a plist, is not DEP capable.
	assert.False(t, cachedDEPStatus(missing))
	garbled := filepath.Join(t.TempDir(), "garbled")
	if err := os.WriteFile(garbled, []byte("not a plist"), 0o600); err != nil {
		t.Fatal(err)
	}
	assert.False(t, cachedDEPStatus(garbled))
}
