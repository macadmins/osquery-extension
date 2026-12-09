package js_packages

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/osquery/osquery-go/plugin/table"

	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/projectscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// wantUID is the uid column the test account reports.
var wantUID, _ = testutil.Account()

// ownerID is the owner the test account's files have, in the form the scan's reads take: the
// whole SID on Windows and the uid on POSIX.
func ownerID() string {
	uid, uuid := testutil.Account()
	if uuid != "" {
		return uuid
	}
	return uid
}

// roster answers the users query with one login account per home. Every account is the account
// running the test, because the files under its home belong to that account and a different
// identity would make the table refuse them.
func roster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{
			"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh",
		})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

type unreachable struct{}

func (unreachable) NewOsqueryClient() (utils.OsqueryClient, error) {
	return nil, errors.New("no socket")
}

func run(t *testing.T, clienter utils.OsqueryClienter, qc table.QueryContext) []map[string]string {
	t.Helper()
	rows, err := generate(context.Background(), qc, clienter)
	if err != nil {
		t.Fatal(err)
	}
	return rows
}

func onPath(paths ...string) table.QueryContext {
	var constraints []table.Constraint
	for _, path := range paths {
		constraints = append(constraints, table.Constraint{Operator: table.OperatorEquals, Expression: path})
	}
	return table.QueryContext{Constraints: map[string]table.ConstraintList{"project_path": {Constraints: constraints}}}
}

// claudeList writes a ~/.claude.json recording the given project directories.
func claudeList(t testing.TB, home string, projects ...string) {
	t.Helper()
	var entries []string
	for _, project := range projects {
		entries = append(entries, strconv.Quote(project)+`:{"lastSessionFirstPrompt":"never read"}`)
	}
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strings.Join(entries, ",")+`}}`)
}

// packages returns "<name>@<version> <source_file>" for each package row.
func packages(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["package_name"] != "" {
			out = append(out, r["package_name"]+"@"+r["version"]+" "+r["source_file"])
		}
	}
	sort.Strings(out)
	return out
}

func warnings(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["warning"] != "" {
			out = append(out, r["warning"])
		}
	}
	return out
}

// minimalLock is a version 3 package-lock.json with one package.
func minimalLock(name, version string) string {
	return `{"lockfileVersion": 3, "packages": {"": {"dependencies": {"` + name + `": "^1"}},
	  "node_modules/` + name + `": {"version": "` + version + `", "resolved": "https://registry.npmjs.org/` +
		name + `/-/` + name + `-` + version + `.tgz", "integrity": "` + integrityA + `"}}}`
}

// projectWith writes a project containing the given files and records it in Claude Code's list.
func projectWith(t *testing.T, files map[string]string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "web")
	for name, content := range files {
		testutil.WriteFile(t, filepath.Join(project, name), content)
	}
	claudeList(t, home, project)
	return home, project
}

// TestListsPackagesFromARecordedProject: a recorded project's lockfile is listed under the
// account that recorded it, with every column the table reports.
func TestListsPackagesFromARecordedProject(t *testing.T) {
	home, project := projectWith(t, map[string]string{packageLockFile: npmV3})
	other := filepath.Join(home, "notes")
	testutil.WriteFile(t, filepath.Join(other, "README"), "no lockfile")
	claudeList(t, home, project, other, filepath.Join(home, "deleted"))

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 10 || len(warnings(rows)) != 0 {
		t.Fatalf("rows = %d, warnings %v, want the ten packages and no warning for a project without a lockfile",
			len(rows), warnings(rows))
	}
	byName := map[string]map[string]string{}
	for _, r := range rows {
		byName[r["package_name"]] = r
	}
	for column, want := range map[string]string{
		"package_name": "lodash", "version": "4.17.21", "relationship": "direct_root",
		"dependency_type": "prod", "source": "lockfile", "source_file": packageLockFile, "lockfile_version": "3", "resolved_kind": "remote",
		"resolved_host": "registry.npmjs.org", "has_install_script": "0",
		"project_path": project, "user": "alice", "uid": wantUID,
		"user_id": ownerID(), "integrity_recorded": "1", "integrity": integrityA, "scan_complete": "1", "warning": "",
	} {
		if got := byName["lodash"][column]; got != want {
			t.Errorf("%s = %q, want %q", column, got, want)
		}
	}
	if len(byName["lodash"]) != len(JSPackagesColumns()) {
		t.Errorf("a row has %d columns, the schema %d", len(byName["lodash"]), len(JSPackagesColumns()))
	}
	if got := byName["@scope/pkg"]["resolved_host"]; got != "npm.corp.example.com:8443" {
		t.Errorf("private registry host = %q", got)
	}
	if got := byName["typescript"]; got["dependency_type"] != "dev" || got["relationship"] != "direct_root" {
		t.Errorf("a dev dependency = %v", got)
	}
}

// TestEveryFormatIsReadFromTheRoot: each lockfile name is read by its own parser, a project with
// several lockfiles lists each with its source_file, and a shrinkwrap is an npm lockfile.
func TestEveryFormatIsReadFromTheRoot(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("from-npm", "1.0.0"),
		shrinkwrapFile:  minimalLock("from-shrinkwrap", "1.0.0"),
		pnpmLockFile:    "lockfileVersion: '9.0'\npackages:\n  from-pnpm@1.0.0:\n    resolution: {integrity: " + integrityA + "}\n",
		yarnLockFile:    "# yarn lockfile v1\n\nfrom-yarn@^1:\n  version \"1.0.0\"\n",
		bunLockFile:     `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"from-bun": ["from-bun@1.0.0", "", {}, ""]}}`,
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	want := []string{"from-bun@1.0.0 bun.lock", "from-npm@1.0.0 package-lock.json",
		"from-pnpm@1.0.0 pnpm-lock.yaml", "from-shrinkwrap@1.0.0 npm-shrinkwrap.json", "from-yarn@1.0.0 yarn.lock"}
	if got := packages(rows); strings.Join(got, ",") != strings.Join(want, ",") || len(warnings(rows)) != 0 {
		t.Errorf("packages = %v, warnings %v, want %v", got, warnings(rows), want)
	}
	for _, r := range rows {
		if r["scan_complete"] != "1" {
			t.Errorf("a clean project has an incomplete row: %v", r)
		}
	}
}

// TestAPackageInTwoLockfilesIsARowForEach: source_file tells the rows apart.
func TestAPackageInTwoLockfilesIsARowForEach(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("shared", "1.0.0"),
		yarnLockFile:    "# yarn lockfile v1\n\nshared@^1:\n  version \"1.0.0\"\n",
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 2 || got[0] != "shared@1.0.0 package-lock.json" || got[1] != "shared@1.0.0 yarn.lock" {
		t.Errorf("packages = %v", got)
	}
}

// TestAFileDependencyIsListedAsLocal: a project with a `file:../external` dependency and no
// workspaces lists the linked package as local, and its rows are complete.
func TestAFileDependencyIsListedAsLocal(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: `{"lockfileVersion": 3, "packages": {
	  "": {"dependencies": {"review-external": "file:../external"}},
	  "node_modules/review-external": {"resolved": "../external", "link": true},
	  "../external": {"name": "review-external", "version": "1.0.0"}}}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 1 || rows[0]["package_name"] != "review-external" || rows[0]["resolved_kind"] != "local" ||
		rows[0]["resolved_host"] != "" || rows[0]["relationship"] != "direct_root" || rows[0]["scan_complete"] != "1" {
		t.Errorf("rows = %v, want review-external, local and complete", rows)
	}
}

// TestFileFindingsReachTheTable: each reason a lockfile's listing is short is one warning row
// about the file, and the package rows beside it are marked incomplete.
func TestFileFindingsReachTheTable(t *testing.T) {
	var many strings.Builder
	many.WriteString(`{"lockfileVersion": 3, "packages": {`)
	for index := range maxEntriesPerFile + 1 {
		if index > 0 {
			many.WriteString(",")
		}
		many.WriteString(`"node_modules/p` + strconv.Itoa(index) + `": {"version": "1.0.0"}`)
	}
	many.WriteString("}}")
	for _, testCase := range []struct {
		name      string
		file      string
		content   string
		code      projectscan.Code
		listed    int
		detailed  string
		completed bool
	}{
		{"malformed npm", packageLockFile, `{"lockfileVersion": 3, "packages": {`, warnLockfileMalformed, 0, "", false},
		{"malformed with a line", packageLockFile, "{\n\"a\": }", warnLockfileMalformed, 0, "line=2", false},
		{"an unsupported npm version", packageLockFile, `{"lockfileVersion": 7}`, warnLockfileUnsupported, 0, "", false},
		{"an unsupported pnpm version", pnpmLockFile, "lockfileVersion: '12.0'\n", warnLockfileUnsupported, 0, "", false},
		{"a malformed yarn.lock", yarnLockFile, "not a lockfile:\n  version 1\n", warnLockfileMalformed, 0, "", false},
		{"an unterminated bun.lock comment", bunLockFile, `{"lockfileVersion": 1, /*`, warnLockfileMalformed, 0, "", false},
		{"a dropped entry", packageLockFile, `{"lockfileVersion": 3, "packages": {"node_modules/ok": {"version": "1.0.0"},
		  "node_modules/bad": {"version": "git+https://example.com/x.git"}}}`, warnEntriesDropped, 1, "count=1", false},
		{"a dropped value", packageLockFile, `{"lockfileVersion": 3, "packages": {"node_modules/ok": {"version": "1.0.0",
		  "resolved": "https://user:pw@example.com/x.tgz"}}}`, warnValuesDropped, 1, "count=1", false},
		{"too many packages", packageLockFile, many.String(), warnEntriesTruncated, maxEntriesPerFile,
			"limit=" + strconv.Itoa(maxEntriesPerFile), false},
		{"an oversized file", packageLockFile, strings.Repeat(" ", maxLockfileSize+1), projectscan.WarnSourceTooLarge, 0, "", false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			home, _ := projectWith(t, map[string]string{testCase.file: testCase.content})
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got := warnings(rows)
			if len(got) != 1 || !strings.HasPrefix(got[0], testCase.file+": "+warnSentences[testCase.code]) ||
				!strings.Contains(got[0], testCase.detailed) {
				t.Fatalf("warnings = %v, want one %s about %s with %q", got, testCase.code, testCase.file, testCase.detailed)
			}
			if listed := len(packages(rows)); listed != testCase.listed {
				t.Errorf("%d packages listed, want %d", listed, testCase.listed)
			}
			for _, r := range rows {
				if r["scan_complete"] != "0" {
					t.Errorf("a row of an incomplete project reads scan_complete = 1: %v", r)
					break
				}
				// The warning prefix names the file, and source_file is empty, as the README says.
				if r["warning"] != "" && (r["source_file"] != "" || r["source"] != "") {
					t.Errorf("a diagnostic row has source_file %q and source %q", r["source_file"], r["source"])
				}
			}
		})
	}
}

// TestAFindingInOneLockfileLeavesTheOthersComplete: scan_complete describes the row's own
// lockfile, so a malformed lockfile beside a good one leaves the good one's rows complete, and the
// project has the diagnostic row about the malformed one. A finding about a lockfile that lists
// packages marks only that lockfile's rows.
func TestAFindingInOneLockfileLeavesTheOthersComplete(t *testing.T) {
	home, _ := projectWith(t, map[string]string{
		packageLockFile: minimalLock("good", "1.0.0"),
		pnpmLockFile:    "lockfileVersion: '9.0'\n\tpackages:\n",
	})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 || got[0] != "good@1.0.0 package-lock.json" {
		t.Errorf("packages = %v", got)
	}
	for _, r := range rows {
		if want := map[bool]string{true: "1", false: "0"}[r["package_name"] != ""]; r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
	if got := warnings(rows); len(got) != 1 || !strings.HasPrefix(got[0], "pnpm-lock.yaml: "+warnSentences[warnLockfileMalformed]) {
		t.Errorf("warnings = %v", got)
	}

	home, _ = projectWith(t, map[string]string{
		packageLockFile: minimalLock("good", "1.0.0"),
		yarnLockFile:    "# yarn lockfile v1\n\nbad@^1:\n  version \"not-a-version\"\n\nok@^1:\n  version \"1.0.0\"\n",
	})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	for _, r := range rows {
		want := "0"
		if r["source_file"] == packageLockFile {
			want = "1"
		}
		if r["scan_complete"] != want {
			t.Errorf("row = %v, want scan_complete = %s", r, want)
		}
	}
	if got := packages(rows); len(got) != 2 {
		t.Errorf("packages = %v, want good and ok", got)
	}
}

// TestACraftedValueNeverReachesAColumn: a credential in a lockfile is dropped before it reaches
// any column, including the warning.
func TestACraftedValueNeverReachesAColumn(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	home, _ := projectWith(t, map[string]string{packageLockFile: `{"lockfileVersion": 3, "packages": {
	  "node_modules/` + token + `": {"version": "1.0.0"},
	  "node_modules/leaky": {"version": "1.0.0", "resolved": "https://user:hunter2@registry.example.com/leaky.tgz?token=` + token + `"},
	  "node_modules/viaquery": {"version": "1.0.0", "resolved": "https://registry.example.com/x.tgz?_authToken=opaque"},
	  "node_modules/ok": {"version": "1.0.0"}}}`})
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"ghp_", "hunter2", "_authToken", "opaque", "token="} {
		if strings.Contains(string(encoded), leak) {
			t.Errorf("%q reached the output: %s", leak, encoded)
		}
	}
	if got := packages(rows); len(got) != 3 {
		t.Errorf("packages = %v, want leaky, viaquery and ok listed", got)
	}
	// The values_dropped sentence promises the packages are listed and a location's kind and host
	// are still reported. The test checks it against the words themselves and the rows.
	dropped := 0
	for _, r := range rows {
		if strings.HasPrefix(r["warning"], packageLockFile+": "+warnSentences[warnValuesDropped]) {
			dropped++
		}
	}
	if dropped != 1 {
		t.Errorf("%d values_dropped rows, want 1", dropped)
	}
	for _, r := range rows {
		switch {
		case r["package_name"] == "viaquery" && (r["resolved_kind"] != "remote" || r["resolved_host"] != "registry.example.com"):
			t.Errorf("a location with a query lost its kind or host: %v", r)
		case strings.HasPrefix(r["warning"], packageLockFile+": "+warnSentences[warnValuesDropped]):
			if !strings.Contains(r["warning"], "the packages are listed without them") ||
				!strings.Contains(r["warning"], "kind and host are still reported") || !strings.Contains(r["warning"], "count=2") {
				t.Errorf("values_dropped = %q", r["warning"])
			}
		}
	}
}

// TestRosterFailures: an unreachable roster and a requested account that does not exist are
// reported rather than answered with no rows.
func TestRosterFailures(t *testing.T) {
	rows := run(t, unreachable{}, table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnRosterUnreachable]) {
		t.Errorf("rows = %v, want one roster_unreachable", rows)
	}
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0")})
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{Constraints: map[string]table.ConstraintList{
		"user": {Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: "nobody"}}}}})
	if len(rows) != 1 || rows[0]["user"] != "nobody" ||
		!strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnAccountNotInRoster]) {
		t.Errorf("rows = %v, want one account_not_in_roster for nobody", rows)
	}
}

// TestANamedProjectIsReadAlone: a project_path constraint reads the named directory whether or
// not a client recorded it, and a named path with no lockfile says so.
func TestANamedProjectIsReadAlone(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	named := filepath.Join(home, "terminal-only")
	empty := filepath.Join(home, "empty")
	testutil.WriteFile(t, filepath.Join(named, pnpmLockFile), "lockfileVersion: '9.0'\npackages:\n  a@1.0.0:\n")
	testutil.WriteFile(t, filepath.Join(empty, "README"), "x")

	rows := run(t, roster(map[string]string{"alice": home}), onPath(named, empty))
	if got := packages(rows); len(got) != 1 || got[0] != "a@1.0.0 pnpm-lock.yaml" {
		t.Errorf("packages = %v, want the named project's", got)
	}
	got := warnings(rows)
	// Checked against the words themselves, not the catalog that produced them.
	if len(got) != 1 || got[0] != warnSentences[projectscan.WarnNamedPathNoRows] ||
		!strings.Contains(got[0], "no package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, yarn.lock, bun.lock or install record") ||
		!strings.Contains(got[0], "its lockfiles and install records list no packages or were not read") {
		t.Errorf("warnings = %v, want one project_path_without_rows naming every lockfile", got)
	}
}

// TestTheRowCapIsReported: past the row cap a user's remaining packages are cut, the project it
// stops in keeps what fits and is marked incomplete, and the next user is told.
func TestTheRowCapIsReported(t *testing.T) {
	aliceHome, _ := projectWith(t, map[string]string{packageLockFile: `{"lockfileVersion": 3, "packages": {
	  "node_modules/a": {"version": "1.0.0"}, "node_modules/b": {"version": "1.0.0"}}}`})
	bobHome, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("c", "1.0.0")})
	found := scanner.DiscoverWithin(context.Background(),
		roster(map[string]string{"alice": aliceHome, "bob": bobHome}), nil, nil,
		projectscan.Limits{Rows: 1, Bytes: maxOutputBytes})
	var rows []map[string]string
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	if got := packages(rows); len(got) != 1 {
		t.Errorf("packages = %v, want one", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 2 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnRowLimitPreHome]) ||
		!strings.HasPrefix(got[1], warnSentences[projectscan.WarnRowLimitInHome]) {
		t.Errorf("warnings = %v, want row_limit_reached_during_home and _before_home", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "0" {
			t.Errorf("a row kept from the project the cap stopped in is complete: %v", r)
		}
	}
}

// TestTheByteCapMeasuresThePublishedRow: the estimate is at least the encoded row, and a cap
// below one row keeps none.
func TestTheByteCapMeasuresThePublishedRow(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: npmV3})
	account := fsscan.UserHome{Name: "alice", UID: wantUID, ID: ownerID(), Path: home}
	unlimited := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}), nil, nil,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	if len(unlimited) != 10 {
		t.Fatalf("rows = %d, want ten", len(unlimited))
	}
	encoded, err := json.Marshal(publish(unlimited[0]))
	if err != nil {
		t.Fatal(err)
	}
	size := scanner.RowBytes(unlimited[0], account)
	if size < len(encoded) || size > len(encoded)+len(encoded)/4 {
		t.Errorf("RowBytes = %d for %d encoded bytes", size, len(encoded))
	}
	found := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}), nil, nil,
		projectscan.Limits{Rows: maxRows, Bytes: 1})
	var rows []map[string]string
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	got := warnings(rows)
	if len(packages(rows)) != 0 || len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnOutputSizeInHome]) {
		t.Errorf("rows = %v, want no package and one output_size_reached_during_home", rows)
	}
}

// TestProjectsStoredElsewhereAreCounted: a project in a cloud provider's folder and one a network
// filesystem stores are counted and not read, and a lockfile whose content is not on this disk is
// a finding about that file. The local project is listed and stays complete.
func TestProjectsStoredElsewhereAreCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	local := filepath.Join(home, "local")
	cloudFolder := filepath.Join(home, "cloud")
	network := filepath.Join(home, "network")
	evicted := filepath.Join(home, "evicted")
	for _, project := range []string{local, cloudFolder, network, evicted} {
		testutil.WriteFile(t, filepath.Join(project, packageLockFile), minimalLock("a", "1.0.0"))
	}
	claudeList(t, home, local, cloudFolder, network, evicted)

	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.UnderCloudStorage = func(rel string) bool { return rel == "cloud" }
	seams.ProbeProject = func(base, rel string) error {
		if rel == "network" {
			return fsscan.ErrNetworkFilesystem
		}
		return saved.ProbeProject(base, rel)
	}
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return strings.Contains(file.Name(), "evicted"), nil
	}

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); len(got) != 1 {
		t.Errorf("packages = %v, want only the local project's", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 3 || got[0] != packageLockFile+": "+warnSentences[projectscan.WarnSourceCloudPlaceholder] ||
		!strings.HasPrefix(got[1], warnSentences[projectscan.WarnProjectOnNetworkFS]) ||
		!strings.Contains(got[1], "count=1") || !strings.HasPrefix(got[2], warnSentences[projectscan.WarnProjectInCloudStorage]) ||
		!strings.Contains(got[2], "count=1") {
		t.Errorf("warnings = %v, want the evicted lockfile's row, one network row and one cloud row, each with count=1", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a descriptive count marked the local project incomplete: %v", r)
		}
	}
}

// TestACancelledQueryAfterTheRosterReportsEachAccount: a query cancelled after the roster is
// read reports each account with a cancelled_before_home row that has its uid.
func TestACancelledQueryAfterTheRosterReportsEachAccount(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0")})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clienter := &utils.CancelAfterQueryClienter{Inner: roster(map[string]string{"alice": home}), Cancel: cancel}
	rows, err := generate(ctx, table.QueryContext{}, clienter)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnCancelledPreHome]) ||
		rows[0]["user"] != "alice" || rows[0]["uid"] != wantUID {
		t.Errorf("rows = %v, want one cancelled_before_home row for alice with uid %s", rows, wantUID)
	}
}

// TestACancelledQueryReportsCancellationWithoutAnAccount: once the context is done the roster
// read fails, and the answer is a cancelled_before_home row with no account rather than a
// roster failure.
func TestACancelledQueryReportsCancellationWithoutAnAccount(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("a", "1.0.0")})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	rows, err := generate(ctx, table.QueryContext{}, roster(map[string]string{"alice": home}))
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnCancelledPreHome]) ||
		rows[0]["user"] != "" || rows[0]["uid"] != "" || rows[0]["user_id"] != "" {
		t.Errorf("rows = %v, want one cancelled_before_home row with no account", rows)
	}
}

// TestTheAccountAndPathColumnsAreIndexed: user and project_path are the constraints the scan
// narrows by, so they are declared as indexed and optimized columns.
func TestTheAccountAndPathColumnsAreIndexed(t *testing.T) {
	want := table.TextColumn("user", table.IndexColumn(), table.OptimizedColumn())
	wantPath := table.TextColumn("project_path", table.IndexColumn(), table.OptimizedColumn())
	wantUID := table.BigIntColumn("uid", table.OptimizedColumn())
	found := 0
	for _, column := range JSPackagesColumns() {
		switch column.Name {
		case "user":
			found++
			if column != want {
				t.Errorf("user column = %+v, want %+v", column, want)
			}
		case "project_path":
			found++
			if column != wantPath {
				t.Errorf("project_path column = %+v, want %+v", column, wantPath)
			}
		case "uid":
			found++
			if column != wantUID {
				t.Errorf("uid column = %+v, want %+v", column, wantUID)
			}
		}
	}
	if found != 3 {
		t.Errorf("found %d of the user, project_path and uid columns, want 3", found)
	}
}

// TestABinaryBunLockfileIsCounted: a bun.lockb is never read, and the projects that have one are
// counted in one warning. A bun.lock beside it is still listed, and the count does not mark a
// project incomplete.
func TestABinaryBunLockfileIsCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	onlyBinary := filepath.Join(home, "binary")
	both := filepath.Join(home, "both")
	plain := filepath.Join(home, "plain")
	directory := filepath.Join(home, "directory")
	testutil.WriteFile(t, filepath.Join(onlyBinary, bunBinaryFile), "#!/usr/bin/env bun\nbinary")
	testutil.WriteFile(t, filepath.Join(both, bunBinaryFile), "binary")
	testutil.WriteFile(t, filepath.Join(both, bunLockFile), `{"lockfileVersion": 1, "workspaces": {"": {}}, "packages": {"a": ["a@1.0.0", "", {}, ""]}}`)
	testutil.WriteFile(t, filepath.Join(plain, "README"), "x")
	testutil.WriteFile(t, filepath.Join(directory, bunBinaryFile, "inside"), "x")
	claudeList(t, home, onlyBinary, both, plain, directory)

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[warnBinaryBunLockfile]) || !strings.Contains(got[0], "count=2") ||
		!strings.HasPrefix(got[0], "recorded projects have a binary bun.lockb") ||
		!strings.Contains(got[0], "the packages of a bun.lock beside it are listed") {
		t.Errorf("warnings = %v, want one descriptive bun_lockb_unsupported row with count=2", got)
	}
	if got := packages(rows); len(got) != 1 || got[0] != "a@1.0.0 bun.lock" {
		t.Errorf("packages = %v", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a bun.lockb count marked a package row incomplete: %v", r)
		}
	}
}

// TestACloudHeldBinaryBunLockfileIsCountedUnopened: a bun.lockb a storage provider stores, or one
// that is there and that a check refuses to open, is counted without being opened, and a missing
// one or one that is not a regular file is not.
func TestACloudHeldBinaryBunLockfileIsCountedUnopened(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	project := filepath.Join(home, "proj")
	testutil.WriteFile(t, filepath.Join(project, bunBinaryFile), "binary")
	claudeList(t, home, project)
	saved := openBunBinary
	t.Cleanup(func() { openBunBinary = saved })
	for _, refusal := range []error{fsscan.ErrCloudPlaceholder, fs.ErrPermission, fsscan.ErrOwnerMismatch} {
		openBunBinary = func(base, rel string) (*os.File, error) { return nil, refusal }
		rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
		if got := warnings(rows); len(got) != 1 || !strings.Contains(got[0], "count=1") {
			t.Errorf("%v: warnings = %v, want one bun_lockb_unsupported row with count=1", refusal, got)
		}
	}
	for _, refusal := range []error{fs.ErrNotExist, fsscan.ErrNotRegular} {
		openBunBinary = func(base, rel string) (*os.File, error) { return nil, refusal }
		if got := warnings(run(t, roster(map[string]string{"alice": home}), table.QueryContext{})); len(got) != 0 {
			t.Errorf("%v: warnings = %v, want none", refusal, got)
		}
	}
}

// TestEveryWarningHasASentence: every code in the catalog renders as its sentence, so none can
// reach the warning column as the unclassified fallback, and every code this table reports is
// in it.
func TestEveryWarningHasASentence(t *testing.T) {
	for code, sentence := range warnSentences {
		if sentence == "" || !strings.HasPrefix(projectscan.Warning{Code: code}.Render(warnSentences), sentence) {
			t.Errorf("%s does not render as its sentence", code)
		}
	}
	for _, code := range []warnCode{warnLockfileMalformed, warnLockfileUnsupported, warnBinaryBunLockfile,
		warnEntriesTruncated, warnWorkspacesTruncated, warnEntriesDropped, warnPnpmModulesUnread,
		warnPnpScriptUnread, warnPnpDataMissing, warnValuesDropped, projectscan.WarnSourceUnreadable,
		projectscan.WarnSourceLinkRefused, projectscan.WarnSourceTooLarge, projectscan.WarnProjectRefused,
		projectscan.WarnSourceUserspaceFS, projectscan.WarnSourceCloudPlaceholder} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
	for code, sentence := range warnSentences {
		if strings.ContainsAny(sentence, "{}") || strings.Contains(sentence, "module") ||
			strings.Contains(sentence, "go.mod") || strings.Contains(sentence, "lock file") {
			t.Errorf("%s speaks of another table: %q", code, sentence)
		}
	}
}

// TestPublicationRules covers each column rule that publish applies.
func TestPublicationRules(t *testing.T) {
	r := publish(row{UserID: "not-an-id", Entry: lockEntry{
		Name: "bad name", Version: "v1", SourceFile: "../x", LockfileVersion: "latest",
		Relationship: "maybe", DependencyType: "weird", Kind: "ftp", Host: "user:pw@host",
		InstallScript: "true", Integrity: "sha512-short"}})
	for _, column := range []string{"user_id", "package_name", "version", "relationship", "dependency_type",
		"source", "source_file", "lockfile_version", "resolved_kind", "resolved_host", "has_install_script", "integrity"} {
		if r[column] != "" {
			t.Errorf("%s = %q, a value outside its form was reported", column, r[column])
		}
	}
	if got := publish(row{Entry: lockEntry{Host: "Registry.NPMJS.org"}})["resolved_host"]; got != "" {
		t.Errorf("a host not in lowercase was reported as %q", got)
	}
	token := "ghp_" + strings.Repeat("A1b2", 9)
	if got := publish(row{Entry: lockEntry{Name: token, Version: "1.0.0"}}); got["package_name"] != "" || got["version"] != "" {
		t.Errorf("a name containing a token was reported: %v", got)
	}
	if got := publish(row{Entry: lockEntry{Host: token + ".example.com"}})["resolved_host"]; got != "" {
		t.Errorf("a host containing a token was reported: %q", got)
	}
	finding := projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
	rendered := finding.Render(warnSentences)
	if got := publish(row{SourceFile: yarnLockFile, Warning: finding})["warning"]; got != yarnLockFile+": "+rendered {
		t.Errorf("a finding about yarn.lock = %q, want the file prefix", got)
	}
	if got := publish(row{SourceFile: "../x", Warning: finding})["warning"]; got != rendered {
		t.Errorf("a file name outside the closed set was reported as a prefix: %q", got)
	}
	home := filepath.Join(t.TempDir(), "alice")
	if got := publish(row{Home: home, ProjectPath: filepath.Join(home, "repo --token=opaque")})["project_path"]; got !=
		filepath.Join(home, "repo --token=[REDACTED]") {
		t.Errorf("project_path = %q, want the credential assignment redacted", got)
	}
	if got := publish(row{Home: home, ProjectPath: filepath.Join(filepath.Dir(home), "bob", "x")})["project_path"]; got != "" {
		t.Errorf("a project outside the home was reported as %q", got)
	}
	full := publish(row{Entry: lockEntry{Name: "a", Version: "1.0.0", SourceFile: bunLockFile, LockfileVersion: "1",
		Relationship: relationshipDirectWorkspace, DependencyType: dependencyTypePeer, Kind: kindGit,
		Host: "github.com:22", InstallScript: installScriptYes, IntegrityRecorded: true, Integrity: integrityA}})
	for column, want := range map[string]string{"package_name": "a", "version": "1.0.0", "source": "lockfile", "source_file": "bun.lock",
		"lockfile_version": "1", "relationship": "direct_workspace", "dependency_type": "peer",
		"resolved_kind": "git",
		"resolved_host": "github.com:22", "has_install_script": "1",
		"integrity_recorded": "1", "integrity": integrityA} {
		if full[column] != want {
			t.Errorf("%s = %q, want %q", column, full[column], want)
		}
	}
}

// TestACloudHeldLockfileBesideALocalOneIsAFinding: a second lockfile whose content a cloud
// storage provider stores is one warning about that file, and the local lockfile's packages are listed complete.
func TestACloudHeldLockfileBesideALocalOneIsAFinding(t *testing.T) {
	home, _ := projectWith(t, map[string]string{packageLockFile: minimalLock("lodash", "4.17.21"),
		yarnLockFile: "# yarn lockfile v1\n"})
	saved := seams
	t.Cleanup(func() { seams = saved })
	seams.CloudPlaceholder = func(file *os.File) (bool, error) {
		return filepath.Base(file.Name()) == yarnLockFile, nil
	}
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if got := packages(rows); !reflect.DeepEqual(got, []string{"lodash@4.17.21 " + packageLockFile}) {
		t.Errorf("packages = %v, want lodash", got)
	}
	if got := warnings(rows); !reflect.DeepEqual(got,
		[]string{yarnLockFile + ": " + warnSentences[projectscan.WarnSourceCloudPlaceholder]}) {
		t.Errorf("warnings = %v, want one about the cloud-held yarn.lock", got)
	}
	for _, r := range rows {
		if r["package_name"] != "" && r["scan_complete"] != "1" {
			t.Errorf("the local lockfile's row is incomplete: %v", r)
		}
	}
}
