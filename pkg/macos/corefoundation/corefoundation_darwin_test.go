package corefoundation

import (
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/macos/dylib"
	"github.com/micromdm/plist"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testLib adds the CoreFoundation functions the tests use to build objects, each owned by the test and released when it ends.
type testLib struct {
	*Lib
	stringCreateWithBytes func(allocator uintptr, bytes []byte, numBytes int, encoding uint32, isExternal uint8) uintptr
	dataCreate            func(allocator uintptr, bytes []byte, length int) uintptr
	createWithData        func(allocator, data uintptr, options uint, format *int, err *uintptr) uintptr
}

func loadTestLib(t *testing.T) *testLib {
	t.Helper()
	lib, err := Load()
	require.NoError(t, err)
	tl := testLib{Lib: lib}
	require.NoError(t, dylib.Load(coreFoundationPath,
		dylib.Func{Name: "CFStringCreateWithBytes", Ptr: &tl.stringCreateWithBytes},
		dylib.Func{Name: "CFDataCreate", Ptr: &tl.dataCreate},
		dylib.Func{Name: "CFPropertyListCreateWithData", Ptr: &tl.createWithData},
	))
	return &tl
}

func (tl *testLib) owned(t *testing.T, ref uintptr) uintptr {
	t.Helper()
	require.NotZero(t, ref)
	t.Cleanup(func() { tl.Release(ref) })
	return ref
}

func (tl *testLib) string(t *testing.T, s string) uintptr {
	return tl.owned(t, tl.stringCreateWithBytes(0, []byte(s), len(s), stringEncodingUTF8, 0))
}

func (tl *testLib) data(t *testing.T, b []byte) uintptr {
	return tl.owned(t, tl.dataCreate(0, b, len(b)))
}

func (tl *testLib) propertyList(t *testing.T, xml string) uintptr {
	data := tl.data(t, []byte(xml))
	return tl.owned(t, tl.createWithData(0, data, 0, nil, nil))
}

func TestString(t *testing.T) {
	tl := loadTestLib(t)
	for _, s := range []string{
		"",
		"system.preferences",
		"Ünïcödé ✓ 日本 🔐",
		"before\x00after",
		strings.Repeat("authenticate-admin-nonshared ", 200),
	} {
		got, err := tl.String(tl.string(t, s))
		require.NoError(t, err)
		assert.Equal(t, s, got)
	}
}

func TestBytes(t *testing.T) {
	tl := loadTestLib(t)
	for _, b := range [][]byte{{}, {0}, {0, 1, 2, 0xff, 0}, []byte(strings.Repeat("x", 100000))} {
		got, err := tl.Bytes(tl.data(t, b))
		require.NoError(t, err)
		assert.Equal(t, b, got)
	}
}

func TestWrongType(t *testing.T) {
	tl := loadTestLib(t)

	_, err := tl.String(tl.data(t, []byte("not a string")))
	assert.ErrorContains(t, err, "want a CFString")
	_, err = tl.Bytes(tl.string(t, "not data"))
	assert.ErrorContains(t, err, "want a CFData")

	_, err = tl.String(0)
	assert.ErrorContains(t, err, "NULL")
	_, err = tl.Bytes(0)
	assert.ErrorContains(t, err, "NULL")
	_, err = tl.XMLPropertyList(0)
	assert.ErrorContains(t, err, "NULL")
}

const header = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
`

// XMLPropertyList writes every property list type, and the plist it returns reads back to the same values.
func TestXMLPropertyList(t *testing.T) {
	tl := loadTestLib(t)
	ref := tl.propertyList(t, header+`<dict>
	<key>class</key><string>user</string>
	<key>unicode</key><string>Ünïcödé ✓ 日本</string>
	<key>created</key><real>730353220.36463201</real>
	<key>timeout</key><integer>2147483647</integer>
	<key>negative</key><integer>-60005</integer>
	<key>shared</key><true/>
	<key>allow-root</key><false/>
	<key>rule</key><array><string>is-admin</string><string>authenticate-session-owner</string></array>
	<key>default-prompt</key><dict><key>en</key><string>prompt</string></dict>
	<key>blob</key><data>AAEC</data>
	<key>date</key><date>2026-01-01T00:00:00Z</date>
</dict>
</plist>`)

	out, err := tl.XMLPropertyList(ref)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(string(out), `<?xml version="1.0" encoding="UTF-8"?>`), "%s", out)

	var got struct {
		Class         string            `plist:"class"`
		Unicode       string            `plist:"unicode"`
		Created       float64           `plist:"created"`
		Timeout       int               `plist:"timeout"`
		Negative      int               `plist:"negative"`
		Shared        bool              `plist:"shared"`
		AllowRoot     bool              `plist:"allow-root"`
		Rule          []string          `plist:"rule"`
		DefaultPrompt map[string]string `plist:"default-prompt"`
		Blob          []byte            `plist:"blob"`
	}
	require.NoError(t, plist.Unmarshal(out, &got))
	assert.Equal(t, "user", got.Class)
	assert.Equal(t, "Ünïcödé ✓ 日本", got.Unicode)
	assert.InDelta(t, 730353220.36463201, got.Created, 0)
	assert.Equal(t, 2147483647, got.Timeout)
	assert.Equal(t, -60005, got.Negative)
	assert.True(t, got.Shared)
	assert.False(t, got.AllowRoot)
	assert.Equal(t, []string{"is-admin", "authenticate-session-owner"}, got.Rule)
	assert.Equal(t, map[string]string{"en": "prompt"}, got.DefaultPrompt)
	assert.Equal(t, []byte{0, 1, 2}, got.Blob)
	assert.Contains(t, string(out), "<date>2026-01-01T00:00:00Z</date>")
}
