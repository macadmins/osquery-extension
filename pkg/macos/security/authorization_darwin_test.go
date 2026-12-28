package security

import (
	"errors"
	"os"
	"os/exec"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/macadmins/osquery-extension/pkg/macos/corefoundation"
	"github.com/macadmins/osquery-extension/pkg/macos/dylib"
	"github.com/micromdm/plist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const coreFoundationPath = "/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation"

// The definition read through AuthorizationRightGet is the plist security authorizationdb read prints for the same right, byte for byte. Reading a right does not need root.
func TestRightDefinitionMatchesSecurityCommand(t *testing.T) {
	if _, err := os.Stat("/usr/bin/security"); err != nil {
		t.Skip("security not present")
	}
	for _, name := range []string{"system.preferences", "system.login.console", "authenticate-admin-nonshared", ""} {
		t.Run(name, func(t *testing.T) {
			expected, err := exec.Command("/usr/bin/security", "authorizationdb", "read", name).Output()
			require.NoError(t, err)

			definition, err := RightDefinition(name)
			require.NoError(t, err)
			assert.Equal(t, string(expected), string(definition))
		})
	}
}

func TestRightDefinitionMissingRight(t *testing.T) {
	definition, err := RightDefinition("com.github.macadmins.does-not-exist")
	assert.ErrorContains(t, err, "AuthorizationRightGet com.github.macadmins.does-not-exist: OSStatus -60005")
	assert.Nil(t, definition)
}

func TestRightDefinitionRejectsNUL(t *testing.T) {
	_, err := rightDefinition(func() (*libsecurity, error) {
		t.Fatal("loaded Security.framework for a name with a NUL byte")
		return nil, nil
	}, "system.preferences\x00.extra", time.Second)
	assert.ErrorContains(t, err, "contains a NUL byte")
}

func TestRightDefinitionLoadError(t *testing.T) {
	_, err := rightDefinition(func() (*libsecurity, error) {
		return nil, errors.New("resolving AuthorizationRightGet: symbol not found")
	}, "system.preferences", time.Second)
	assert.ErrorContains(t, err, "AuthorizationRightGet system.preferences: resolving AuthorizationRightGet: symbol not found")
	assert.NotErrorIs(t, err, errRightTimeout)
}

// testCF binds the CoreFoundation functions the tests use to build and inspect objects.
type testCF struct {
	*corefoundation.Lib
	dataCreate     func(allocator uintptr, bytes []byte, length int) uintptr
	createWithData func(allocator, data uintptr, options uint, format *int, err *uintptr) uintptr
	retain         func(cf uintptr) uintptr
	retainCount    func(cf uintptr) int
}

func loadTestCF(t *testing.T) *testCF {
	t.Helper()
	lib, err := corefoundation.Load()
	require.NoError(t, err)
	cf := testCF{Lib: lib}
	require.NoError(t, dylib.Load(coreFoundationPath,
		dylib.Func{Name: "CFDataCreate", Ptr: &cf.dataCreate},
		dylib.Func{Name: "CFPropertyListCreateWithData", Ptr: &cf.createWithData},
		dylib.Func{Name: "CFRetain", Ptr: &cf.retain},
		dylib.Func{Name: "CFGetRetainCount", Ptr: &cf.retainCount},
	))
	return &cf
}

// propertyList returns a new CoreFoundation object, owned by the caller, for an XML plist.
func (cf *testCF) propertyList(t *testing.T, xml string) uintptr {
	t.Helper()
	data := cf.dataCreate(0, []byte(xml), len(xml))
	require.NotZero(t, data)
	defer cf.Release(data)
	ref := cf.createWithData(0, data, 0, nil, nil)
	require.NotZero(t, ref)
	return ref
}

const fixture = `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0">
<dict>
	<key>class</key><string>rule</string>
	<key>rule</key><array><string>allow</string></array>
	<key>version</key><integer>0</integer>
</dict>
</plist>`

// The dictionary AuthorizationRightGet returns is written out as XML and released exactly once.
func TestRightDefinitionReleasesDefinition(t *testing.T) {
	cf := loadTestCF(t)
	ref := cf.propertyList(t, fixture)
	// Keep one reference of our own, so the object survives the release under test.
	cf.retain(ref)
	defer cf.Release(ref)

	lib := &libsecurity{
		cf: cf.Lib,
		rightGet: func(rightName string, rightDefinition *uintptr) int32 {
			*rightDefinition = ref
			return errAuthorizationSuccess
		},
	}
	definition, err := rightDefinition(func() (*libsecurity, error) { return lib, nil }, "fixture", time.Second)
	require.NoError(t, err)
	assert.Equal(t, 1, cf.retainCount(ref))

	var got map[string]any
	require.NoError(t, plist.Unmarshal(definition, &got))
	assert.Equal(t, map[string]any{"class": "rule", "rule": []any{"allow"}, "version": uint64(0)}, got)
}

func TestRightDefinitionNoDefinition(t *testing.T) {
	lib := &libsecurity{
		rightGet: func(rightName string, rightDefinition *uintptr) int32 { return errAuthorizationSuccess },
	}
	_, err := rightDefinition(func() (*libsecurity, error) { return lib, nil }, "fixture", time.Second)
	assert.ErrorContains(t, err, "no definition returned")
}

// A call that does not return in time is an error. While it is still out, no other call starts and the error wraps errRightTimeout as well. Calls start again once it returns.
func TestRightDefinitionTimeout(t *testing.T) {
	release := make(chan struct{})
	var releaseOnce sync.Once
	t.Cleanup(func() {
		// Let the fake return and wait for the abandoned call, so a failed assertion here does not leave later tests refused.
		releaseOnce.Do(func() { close(release) })
		deadline := time.Now().Add(time.Second)
		for abandoned.Load() != 0 && time.Now().Before(deadline) {
			time.Sleep(time.Millisecond)
		}
		abandoned.Store(0)
	})

	var calls atomic.Int32
	lib := &libsecurity{
		rightGet: func(rightName string, rightDefinition *uintptr) int32 {
			calls.Add(1)
			<-release
			return -60005
		},
	}
	load := func() (*libsecurity, error) { return lib, nil }

	_, err := rightDefinition(load, "stuck", 10*time.Millisecond)
	assert.ErrorContains(t, err, "AuthorizationRightGet stuck: no answer after 10ms")
	assert.ErrorIs(t, err, errRightTimeout)

	_, err = rightDefinition(load, "next", time.Second)
	assert.ErrorIs(t, err, errRightTimeout)
	assert.ErrorContains(t, err, "AuthorizationRightGet next: not called, an earlier call has not returned")

	releaseOnce.Do(func() { close(release) })
	require.Eventually(t, func() bool { return abandoned.Load() == 0 }, time.Second, time.Millisecond)

	_, err = rightDefinition(load, "after", time.Second)
	assert.ErrorContains(t, err, "AuthorizationRightGet after: OSStatus -60005")
	assert.Equal(t, int32(2), calls.Load())
}
