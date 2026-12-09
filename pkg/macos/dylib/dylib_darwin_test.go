package dylib

import (
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const libSystem = "/usr/lib/libSystem.B.dylib"

func TestLoad(t *testing.T) {
	var getpid func() int32
	require.NoError(t, Load(libSystem, Func{Name: "getpid", Ptr: &getpid}))
	assert.Equal(t, int32(os.Getpid()), getpid())
}

func TestLoadMissingLibrary(t *testing.T) {
	var getpid func() int32
	err := Load("/usr/lib/libDoesNotExist.dylib", Func{Name: "getpid", Ptr: &getpid})
	assert.ErrorContains(t, err, "opening /usr/lib/libDoesNotExist.dylib")
	assert.Nil(t, getpid)
}

func TestLoadMissingSymbol(t *testing.T) {
	var missing func() int32
	err := Load(libSystem, Func{Name: "macadmins_does_not_exist", Ptr: &missing})
	assert.ErrorContains(t, err, "resolving macadmins_does_not_exist")
	assert.Nil(t, missing)
}

func TestLoadBadSignatureIsError(t *testing.T) {
	var notAFunc int
	assert.NotPanics(t, func() {
		err := Load(libSystem, Func{Name: "getpid", Ptr: &notAFunc})
		assert.ErrorContains(t, err, "binding getpid")
	})
}
