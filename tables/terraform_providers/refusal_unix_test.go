//go:build unix

package terraform_providers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
)

// TestAHardLinkedLockFileIsRefused: a hard link to another file passes every path check, so the
// read refuses a file with more than one link. The table reports the refusal and outputs
// nothing from the linked file.
func TestAHardLinkedLockFileIsRefused(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "infra")
	claudeList(t, home, project)
	elsewhere := filepath.Join(root, "elsewhere.hcl")
	testutil.WriteFile(t, elsewhere, lockBlock(awsSource, "5.0.0", ""))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(elsewhere, filepath.Join(project, lockFile)); err != nil {
		t.Skipf("hard links unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := providers(rows); len(got) != 0 {
		t.Errorf("providers from a hard-linked file were reported: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], lockFile+": "+warnSentences[projectscan.WarnProjectRefused]) {
		t.Errorf("warnings = %v, want one project_read_refused", got)
	}
}

// TestASymlinkedLockFileOutsideTheHomeIsReported: a link out of the home is not followed. The
// lock file is the project's only source, so the refusal is reported rather than read as a
// project with no providers.
func TestASymlinkedLockFileOutsideTheHomeIsReported(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "infra")
	claudeList(t, home, project)
	outside := filepath.Join(root, "bob", "shared.hcl")
	testutil.WriteFile(t, outside, lockBlock(awsSource, "5.0.0", ""))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(project, lockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := providers(rows); len(got) != 0 {
		t.Errorf("providers from outside the home were reported: %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], lockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("warnings = %v, want one source_link_refused", got)
	}
}

// TestAnInHomeSymlinkedLockFileIsFollowedOneHop: a lock file shared between checkouts by a link
// inside the home is read, and a link to a link is not.
func TestAnInHomeSymlinkedLockFileIsFollowedOneHop(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "infra")
	claudeList(t, home, project)
	shared := filepath.Join(home, "shared", "lock.hcl")
	testutil.WriteFile(t, shared, lockBlock(awsSource, "5.0.0", ""))
	if err := os.MkdirAll(project, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "shared", "lock.hcl"), filepath.Join(project, lockFile)); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := providers(rows); len(got) != 1 || len(warnings(rows)) != 0 || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want the shared lock file's provider and no warning", rows)
	}

	chain := filepath.Join(home, "shared", "chain.hcl")
	if err := os.Symlink("lock.hcl", chain); err != nil {
		t.Skipf("symlinks unavailable here: %v", err)
	}
	if err := os.Remove(filepath.Join(project, lockFile)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", "shared", "chain.hcl"), filepath.Join(project, lockFile)); err != nil {
		t.Fatal(err)
	}
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := warnings(rows); len(providers(rows)) != 0 || len(got) != 1 ||
		!strings.HasPrefix(got[0], lockFile+": "+warnSentences[projectscan.WarnSourceLinkRefused]) {
		t.Errorf("rows = %v, want a link to a link refused", rows)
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
