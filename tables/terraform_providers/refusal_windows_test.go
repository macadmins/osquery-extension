//go:build windows

package terraform_providers

import (
	"path/filepath"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAJunctionedProjectIsNotReadOnWindows: a project recorded through a junction is not read,
// even when the junction's target stays inside the same home. The refusal is silent, as it is
// for a symlinked project directory on POSIX.
func TestAJunctionedProjectIsNotReadOnWindows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "real", "proj", lockFile), lockBlock(awsSource, "5.0.0", ""))
	testutil.Junction(t, filepath.Join(home, "Developer"), filepath.Join(home, "real"))
	claudeList(t, home, filepath.Join(home, "Developer", "proj"))

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := providers(rows); len(got) != 0 {
		t.Errorf("a provider was read through a junction: %v", got)
	}
}

// init gives every test in this package the conventional roaming location on Windows. The
// tests' homes are temporary directories with no registry hive, so the real lookup would add an
// appdata_undetermined finding to each of them.
func init() {
	seams.RoamingAppDataFor = func(string, string) (string, bool, bool) { return "", false, true }
}
