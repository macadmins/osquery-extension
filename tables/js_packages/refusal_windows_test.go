//go:build windows

package js_packages

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAJunctionedProjectIsNotReadOnWindows: a project recorded through a junction is not read,
// even when the junction's target stays inside the same home. The refusal is silent, as it is
// for a symlinked project directory on POSIX.
func TestAJunctionedProjectIsNotReadOnWindows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	testutil.WriteFile(t, filepath.Join(home, "real", "proj", packageLockFile), minimalLock("a", "1.0.0"))
	testutil.Junction(t, filepath.Join(home, "Developer"), filepath.Join(home, "real"))
	claudeList(t, home, filepath.Join(home, "Developer", "proj"))

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("a package was read through a junction: %v", got)
	}
}

// TestAnInHomeSymlinkStaysRefusedOnWindows: a lockfile that is a symbolic link to a file in the
// same home is followed on POSIX and refused here, because fsscan has no Windows link reader.
// The refusal is a source_link_refused finding. Creating a symlink needs a privilege or
// Developer Mode, so it can skip.
func TestAnInHomeSymlinkStaysRefusedOnWindows(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	testutil.WriteFile(t, filepath.Join(home, "shared", "lock.json"), minimalLock("a", "1.0.0"))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, "shared", "lock.json"), filepath.Join(project, packageLockFile)); err != nil {
		t.Skipf("creating a symlink needs a privilege here: %v", err)
	}
	claudeList(t, home, project)

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("a lockfile was read through a symlink: %v", got)
	}
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], packageLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one source_link_refused row", got)
	}
}

// TestAHardLinkedLockfileIsRefusedOnWindows: an NTFS hard link to another file passes every path
// check, so the read refuses a lockfile with more than one link and says so.
func TestAHardLinkedLockfileIsRefusedOnWindows(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	elsewhere := filepath.Join(root, "elsewhere.json")
	testutil.WriteFile(t, elsewhere, minimalLock("a", "1.0.0"))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(elsewhere, filepath.Join(project, packageLockFile)); err != nil {
		t.Skipf("hard links unavailable on this volume: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("packages from a hard-linked file were listed: %v", got)
	}
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], packageLockFile+": "+warnSentences[projectscan.WarnProjectRefused]) {
		t.Errorf("warnings = %v, want one project_read_refused", got)
	}
}

// init gives every test in this package the conventional roaming location on Windows. The
// tests' homes are temporary directories with no registry hive, so the real lookup would add an
// appdata_undetermined finding to each of them.
func init() {
	seams.RoamingAppDataFor = func(string, string) (string, bool, bool) { return "", false, true }
}
