package terraform_providers

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// otherAccount is an identity that is not the account running the test, as the roster reports
// it: the uid one past the process's on POSIX, and a made-up SID on Windows.
func otherAccount() (uid, uuid string) {
	mine, sid := testutil.Account()
	if sid != "" {
		return "1001", "S-1-5-21-1-2-3-1001"
	}
	number, err := strconv.Atoi(mine)
	if err != nil {
		panic("the test account's uid is not a number: " + mine)
	}
	return strconv.Itoa(number + 1), ""
}

// TestAFileOwnedByAnotherAccountIsRefusedAndReported: the project list and the lock file under a
// home whose roster identity is not the files' owner are refused. Without a constraint the list
// is refused, so a project_list_unreadable row has reason=owner_mismatch and no provider is
// listed; with project_path named the lock file is read directly, and a project_read_refused row
// has the same reason. The files belong to the test account and the roster names another,
// which is the same refusal as another account's file under this one's home. Under the account
// that owns them the provider is listed, so the refusal is the owner check and not the fixture.
func TestAFileOwnedByAnotherAccountIsRefusedAndReported(t *testing.T) {
	home, project := projectWithLock(t, lockBlock(awsSource, "5.0.0", "~> 5.0", zipHash))
	if err := testutil.OwnAsTestAccount(home); err != nil {
		t.Logf("the fixture keeps the owner Windows gave it: %v", err)
	}
	if testutil.PrivilegedOwner(filepath.Join(project, lockFile)) {
		t.Skip("a privileged account owns the fixture, and a privileged owner passes the check")
	}

	uid, uuid := otherAccount()
	notOwner := &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: {
		{"uid": uid, "uuid": uuid, "username": "alice", "directory": home, "shell": "/bin/zsh"},
	}}}
	reason := "reason=" + string(fsscan.ClassOwnerMismatch)
	for name, testCase := range map[string]struct {
		query    table.QueryContext
		sentence string
	}{
		"the project list": {table.QueryContext{},
			warnSentences[projectscan.WarnProjectListUnreadable]},
		"the lock file": {onPath(project),
			lockFile + ": " + warnSentences[projectscan.WarnProjectRefused]},
	} {
		rows := run(t, notOwner, testCase.query)
		if got := providers(rows); len(got) != 0 {
			t.Errorf("%s: providers were listed from a file owned by another account: %v", name, got)
		}
		reported := false
		for _, got := range warnings(rows) {
			reported = reported || (strings.HasPrefix(got, testCase.sentence) &&
				strings.Contains(got, reason))
		}
		if !reported {
			t.Errorf("%s: rows = %v, want a row with %s", name, rows, reason)
		}
	}

	own := roster(map[string]string{"alice": home})
	for name, query := range map[string]table.QueryContext{
		"the project list": {}, "the lock file": onPath(project),
	} {
		if rows := run(t, own, query); len(providers(rows)) == 0 {
			t.Errorf("%s: the same files under the account that owns them listed nothing: %v",
				name, rows)
		}
	}
}
