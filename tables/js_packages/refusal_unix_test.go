//go:build unix

package js_packages

import (
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAHardLinkedLockfileIsRefused: a hard link to another file passes every path check, so the
// read refuses a file with more than one link. The table reports the refusal and outputs
// nothing from the linked file.
func TestAHardLinkedLockfileIsRefused(t *testing.T) {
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
		t.Skipf("hard links unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("packages from a hard-linked file were listed: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], packageLockFile+": "+warnSentences[projectscan.WarnProjectRefused]) {
		t.Errorf("warnings = %v, want one project_read_refused", got)
	}
}

// TestASymlinkedLockfileOutsideTheHomeIsReported: a link out of the home is not followed. The
// refusal is reported even when no other lockfile is readable, rather than read as a project
// with no packages.
func TestASymlinkedLockfileOutsideTheHomeIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	outside := filepath.Join(root, "bob", "shared.json")
	testutil.WriteFile(t, outside, minimalLock("a", "1.0.0"))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(project, packageLockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 0 {
		t.Errorf("packages from outside the home were listed: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], packageLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one source_link_refused", got)
	}
}

// TestAnInHomeSymlinkedLockfileIsFollowedOneHop: a lockfile shared between checkouts by a link
// inside the home is read, and a link to a link is not.
func TestAnInHomeSymlinkedLockfileIsFollowedOneHop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	shared := filepath.Join(home, "shared", "lock.json")
	testutil.WriteFile(t, shared, minimalLock("a", "1.0.0"))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "shared", "lock.json"), filepath.Join(project, packageLockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || len(warnings(rows)) != 0 || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want the shared lockfile's package and no warning", rows)
	}

	chain := filepath.Join(home, "shared", "chain.json")
	if err := os.Symlink("lock.json", chain); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	if err := os.Remove(filepath.Join(project, packageLockFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "shared", "chain.json"), filepath.Join(project, packageLockFile)); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(packages(rows)) != 0 || len(got) != 1 ||
		!strings.HasPrefix(got[0], packageLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("rows = %v, want a link to a link refused", rows)
	}
}

// TestARefusedLinkBesideAReadableLockfileIsReported: the readable lockfile's rows are listed,
// complete because scan_complete describes their own lockfile, with a finding that names the
// refused one.
func TestARefusedLinkBesideAReadableLockfileIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	testutil.WriteFile(t, filepath.Join(project, packageLockFile), minimalLock("a", "1.0.0"))
	testutil.WriteFile(t, filepath.Join(root, "bob", "yarn.lock"), "# yarn lockfile v1\n")
	if err := os.Symlink(filepath.Join(root, "bob", "yarn.lock"), filepath.Join(project, yarnLockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	claudeList(t, home, project)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], yarnLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one yarn.lock source_link_refused", got)
	}
	if listed := packages(rows); !reflect.DeepEqual(listed, []string{"a@1.0.0 " + packageLockFile}) {
		t.Errorf("packages = %v, want the package-lock.json row", listed)
	}
	for _, r := range rows {
		if want := map[bool]string{true: "1", false: "0"}[r["package_name"] != ""]; r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
}

// TestASymlinkedBinaryBunLockfileIsCounted: a bun.lockb that is a link inside the home to a
// regular file counts, a link out of the home counts unopened, and a link to nothing or to a
// directory does not.
func TestASymlinkedBinaryBunLockfileIsCounted(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	testutil.WriteFile(t, filepath.Join(home, "shared", "bun.lockb"), "binary")
	testutil.WriteFile(t, filepath.Join(root, "bob", "bun.lockb"), "binary")
	if err := os.MkdirAll(filepath.Join(home, "shared", "dir"), 0o755); err != nil {
		t.Fatal(err)
	}
	var recorded []string
	for name, target := range map[string]string{
		"inhome":   filepath.Join("..", "shared", "bun.lockb"),
		"outhome":  filepath.Join(root, "bob", "bun.lockb"),
		"dangling": filepath.Join("..", "shared", "missing"),
		"todir":    filepath.Join("..", "shared", "dir"),
	} {
		project := filepath.Join(home, name)
		if err := os.MkdirAll(project, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(target, filepath.Join(project, bunBinaryFile)); err != nil {
			t.Skipf("symlinks unavailable here: %v", err)
		}
		recorded = append(recorded, project)
	}
	claudeList(t, home, recorded...)
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[warnBinaryBunLockfile]) || !strings.Contains(got[0], "count=2") {
		t.Errorf("warnings = %v, want one bun_lockb_unsupported row with count=2", got)
	}
}

// TestAnUnreadableHomeIsOneRow: a home this process cannot open is one row for the account, not
// one per client list.
func TestAnUnreadableHomeIsOneRow(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens any directory")
	}
	home := filepath.Join(t.TempDir(), "alice")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(home, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(home, 0o755) })
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnHomeUnreadable]) ||
		rows[0]["uid"] != wantUID {
		t.Errorf("rows = %v, want one home_unreadable row", rows)
	}
}

// TestASymlinkedDirectoryAboveAnInstallRecordIsRefused: an install record is read one component
// at a time with symbolic links refused, so a node_modules, or a .pnpm, that is a link is not
// entered, even to a directory inside the home. Each record below it, and pnpm's .modules.yaml,
// is a source_link_refused row, and the lockfile's rows stay complete.
func TestASymlinkedDirectoryAboveAnInstallRecordIsRefused(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	testutil.WriteFile(t, filepath.Join(project, packageLockFile), minimalLock("a", "1.0.0"))
	elsewhere := filepath.Join(home, "elsewhere")
	testutil.WriteFile(t, filepath.Join(elsewhere, ".package-lock.json"), minimalLockHidden("a", "1.0.0"))
	testutil.WriteFile(t, filepath.Join(elsewhere, ".pnpm", "lock.yaml"), "lockfileVersion: '9.0'\n")
	if err := os.Symlink(elsewhere, filepath.Join(project, "node_modules")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{npmHiddenLockFile, pnpmInstalledLockFile, yarnStateFile, pnpmModulesFile}
	got := warnings(rows)
	if len(got) != len(want) {
		t.Fatalf("warnings = %v, want a source_link_refused for each of %v", got, want)
	}
	for index, file := range want {
		if !strings.HasPrefix(got[index], file+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
			t.Errorf("warning %q, want source_link_refused about %s", got[index], file)
		}
	}
	if listed := packages(rows); len(listed) != 1 || listed[0] != "a@1.0.0 "+packageLockFile {
		t.Errorf("packages = %v, want only the lockfile's", listed)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a lockfile row is incomplete: %v", r)
		}
	}

	if err := os.Remove(filepath.Join(project, "node_modules")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(project, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(elsewhere, ".pnpm"), filepath.Join(project, "node_modules", ".pnpm")); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(got) != 1 ||
		!strings.HasPrefix(got[0], pnpmInstalledLockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one source_link_refused about %s", got, pnpmInstalledLockFile)
	}
}

// TestAnInstallRecordThatIsALinkIsFollowedOneHop: a record whose last component is a link inside
// the home is read, as a lockfile is, and the link is read in the directory that contains it.
func TestAnInstallRecordThatIsALinkIsFollowedOneHop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "web")
	claudeList(t, home, project)
	testutil.WriteFile(t, filepath.Join(home, "shared", "hidden.json"), minimalLockHidden("a", "1.0.0"))
	if err := os.MkdirAll(filepath.Join(project, "node_modules"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "..", "shared", "hidden.json"),
		filepath.Join(project, "node_modules", ".package-lock.json")); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "a@1.0.0 "+npmHiddenLockFile || len(warnings(rows)) != 0 ||
		rows[0]["source"] != sourceInstalled {
		t.Errorf("rows = %v, want the linked record's package", rows)
	}
}

// TestALinkedCacheIsOneRefusalPerCorepackFolder: a ~/.cache that is a symbolic link is not
// followed, and each Corepack folder below it is one source_link_refused row, not one per package
// manager.
func TestALinkedCacheIsOneRefusalPerCorepackFolder(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	elsewhere := filepath.Join(t.TempDir(), "cache")
	testutil.WriteFile(t, filepath.Join(elsewhere, "node", "corepack", "v1", "yarn", "4.5.0", corepackMarkerFile), `{}`)
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, filepath.Join(home, ".cache")); err != nil {
		t.Fatal(err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	var refusals []string
	for _, r := range rows {
		if strings.HasPrefix(r["warning"], corepackMarkerFile+": this lockfile or install record is a symbolic link") {
			refusals = append(refusals, r["project_path"])
		}
	}
	sort.Strings(refusals)
	folders := corepackFolders()
	want := []string{filepath.Join(home, folders[1]), filepath.Join(home, folders[0])}
	if len(packages(rows)) != 0 || !reflect.DeepEqual(refusals, want) {
		t.Errorf("packages %v, refusals in %q, want none and %q", packages(rows), refusals, want)
	}
}
