package authdb

import (
	"os"
	"os/exec"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/macos/security"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A right read through Security.framework gives the same row as the plist security authorizationdb read prints for it. Reading a right does not need root.
func TestNativeRuleMatchesSecurityCommand(t *testing.T) {
	if _, err := os.Stat("/usr/bin/security"); err != nil {
		t.Skip("security not present")
	}
	names := []string{"system.preferences", "system.login.console", "authenticate-admin-nonshared"}

	native, err := getRules(security.RightDefinition, names)
	require.NoError(t, err)
	command, err := getRules(func(name string) ([]byte, error) {
		return exec.Command("/usr/bin/security", "authorizationdb", "read", name).Output()
	}, names)
	require.NoError(t, err)

	require.Len(t, native, len(names))
	assert.Equal(t, buildOutput(command), buildOutput(native))
}
