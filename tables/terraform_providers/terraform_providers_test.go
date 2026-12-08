package terraform_providers

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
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

const awsSource = "registry.terraform.io/hashicorp/aws"

// providers returns "<source>@<version> <constraints> <hash count>" for each provider row.
func providers(rows []map[string]string) []string {
	var out []string
	for _, r := range rows {
		if r["provider_source"] != "" {
			out = append(out, r["provider_source"]+"@"+r["version"]+" ["+r["constraints"]+"] "+r["hash_count"])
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

// projectWithLock writes a project containing a lock file and records it in Claude Code's list.
func projectWithLock(t *testing.T, content string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "infra")
	testutil.WriteFile(t, filepath.Join(project, lockFile), content)
	claudeList(t, home, project)
	return home, project
}

// TestListsProvidersFromARecordedProject: a recorded project's lock file is listed under the
// account that recorded it, with every column the table reports.
func TestListsProvidersFromARecordedProject(t *testing.T) {
	home, project := projectWithLock(t, lockHeader+
		lockBlock(awsSource, "5.31.0", "~> 5.0", zipHash, dirHash)+
		lockBlock("registry.corp.example.com/platform/internal", "0.4.1", "", otherDirHash))
	other := filepath.Join(home, "notes")
	testutil.WriteFile(t, filepath.Join(other, "README"), "no lock file")
	claudeList(t, home, project, other, filepath.Join(home, "deleted"))

	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	if len(rows) != 2 {
		t.Fatalf("rows = %v, want the two providers and no warning for a project without a lock file", rows)
	}
	first := rows[0]
	for column, want := range map[string]string{
		"provider_source": awsSource, "registry": "registry.terraform.io", "namespace": "hashicorp",
		"provider_name": "aws", "version": "5.31.0", "constraints": "~> 5.0", "project_path": project,
		"user": "alice", "uid": wantUID, "user_id": ownerID(), "hashes_recorded": "1", "hash_count": "2",
		"hashes": zipHash + "," + dirHash, "scan_complete": "1", "warning": "",
	} {
		if first[column] != want {
			t.Errorf("%s = %q, want %q", column, first[column], want)
		}
	}
	if len(first) != len(TerraformProvidersColumns()) {
		t.Errorf("a row has %d columns, the schema %d", len(first), len(TerraformProvidersColumns()))
	}
	if second := rows[1]; second["registry"] != "registry.corp.example.com" || second["constraints"] != "" ||
		second["hash_count"] != "1" || second["scan_complete"] != "1" {
		t.Errorf("private registry row = %v", second)
	}
}

// TestAProjectWithoutHashesIsListed: a lock with no hashes lists the provider with the count
// at zero, and a recorded list the parser could not use is told apart from an absent one.
func TestAProjectWithoutHashesIsListed(t *testing.T) {
	home, _ := projectWithLock(t, lockBlock(awsSource, "5.31.0", "")+
		"provider \"registry.terraform.io/hashicorp/random\" {\n  version = \"3.6.0\"\n  hashes = [\"nope\"]\n}\n")
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	byProvider := map[string]map[string]string{}
	for _, r := range rows {
		if r["provider_source"] != "" {
			byProvider[r["provider_name"]] = r
		}
	}
	// The project is incomplete because the other provider's hash was dropped.
	if got := byProvider["aws"]; got["hashes_recorded"] != "0" || got["hash_count"] != "0" || got["hashes"] != "" ||
		got["scan_complete"] != "0" {
		t.Errorf("a provider with no hashes list = %v", got)
	}
	if got := byProvider["random"]; got["hashes_recorded"] != "1" || got["hash_count"] != "0" ||
		got["scan_complete"] != "0" {
		t.Errorf("a provider whose only hash is malformed = %v", got)
	}
	got := warnings(rows)
	if len(got) != 1 || !strings.HasPrefix(got[0], lockFile+": "+warnSentences[warnValuesDropped]) ||
		!strings.Contains(got[0], "count=1") {
		t.Errorf("warnings = %v, want one values_dropped about the lock file", got)
	}
}

// TestFileFindingsReachTheTable: each reason a lock file's listing is short is one warning row
// about the file, and the provider rows beside it are marked incomplete.
func TestFileFindingsReachTheTable(t *testing.T) {
	var many strings.Builder
	for index := range maxEntriesPerFile + 1 {
		many.WriteString(lockBlock("registry.terraform.io/hashicorp/p"+strconv.Itoa(index), "1.0.0", ""))
	}
	for _, testCase := range []struct {
		name      string
		content   string
		code      projectscan.Code
		listed    int
		completed bool
	}{
		{"malformed", lockBlock(awsSource, "5.0.0", "") + "provider \"x\" {\n", warnLockMalformed, 0, false},
		{"a dropped provider", lockBlock(awsSource, "5.0.0", "") + lockBlock("hashicorp/aws", "1.0.0", ""),
			warnEntriesDropped, 1, false},
		{"a repeated provider", lockBlock(awsSource, "5.0.0", "") + lockBlock(awsSource, "6.0.0", ""),
			warnEntriesDropped, 1, false},
		{"a non-ASCII source", lockBlock(awsSource, "5.0.0", "") + lockBlock("bücher.example/team/cloud", "1.0.0", ""),
			warnEntriesNonASCII, 1, false},
		{"a dropped value", lockBlock(awsSource, "5.0.0", "latest"), warnValuesDropped, 1, false},
		{"too many providers", many.String(), warnEntriesTruncated, maxEntriesPerFile, false},
		{"an oversized file", strings.Repeat("#", maxLockFileSize+1), projectscan.WarnSourceTooLarge, 0, false},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			home, _ := projectWithLock(t, testCase.content)
			rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
			got := warnings(rows)
			if len(got) != 1 || !strings.HasPrefix(got[0], lockFile+": "+warnSentences[testCase.code]) {
				t.Fatalf("warnings = %v, want one %s about the lock file", got, testCase.code)
			}
			if listed := len(providers(rows)); listed != testCase.listed {
				t.Errorf("%d providers listed, want %d", listed, testCase.listed)
			}
			for _, r := range rows {
				if r["scan_complete"] != "0" {
					t.Errorf("a row of an incomplete project reads scan_complete = 1: %v", r)
				}
			}
		})
	}
}

// TestACraftedValueNeverReachesAColumn: a credential in a lock file is dropped before it
// reaches any column, including the warning.
func TestACraftedValueNeverReachesAColumn(t *testing.T) {
	token := "ghp_" + strings.Repeat("A1b2", 9)
	home, _ := projectWithLock(t, lockBlock("registry.terraform.io/"+token+"/aws", "1.0.0", "")+
		lockBlock(awsSource, "5.0.0", ">= 1.0.0-glpat-"+strings.Repeat("x", 24)))
	rows := run(t, roster(map[string]string{"alice": home}), table.QueryContext{})
	encoded, err := json.Marshal(rows)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "ghp_") || strings.Contains(string(encoded), "glpat-") {
		t.Errorf("a credential reached the output: %s", encoded)
	}
	if got := providers(rows); len(got) != 1 || got[0] != awsSource+"@5.0.0 [] 0" {
		t.Errorf("providers = %v, want aws with its constraints dropped", got)
	}
}

// TestRosterFailures: an unreachable roster and a requested account that does not exist are
// reported rather than answered with no rows.
func TestRosterFailures(t *testing.T) {
	rows := run(t, unreachable{}, table.QueryContext{})
	if len(rows) != 1 || !strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnRosterUnreachable]) {
		t.Errorf("rows = %v, want one roster_unreachable", rows)
	}
	home, _ := projectWithLock(t, lockBlock(awsSource, "5.0.0", ""))
	rows = run(t, roster(map[string]string{"alice": home}), table.QueryContext{Constraints: map[string]table.ConstraintList{
		"user": {Constraints: []table.Constraint{{Operator: table.OperatorEquals, Expression: "nobody"}}}}})
	if len(rows) != 1 || rows[0]["user"] != "nobody" ||
		!strings.HasPrefix(rows[0]["warning"], warnSentences[projectscan.WarnAccountNotInRoster]) {
		t.Errorf("rows = %v, want one account_not_in_roster for nobody", rows)
	}
}

// TestANamedProjectIsReadAlone: a project_path constraint reads the named directory whether or
// not a client recorded it, and a named path with no lock file, or with a valid lock file that
// lists no providers, says so, naming both possibilities.
func TestANamedProjectIsReadAlone(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	named := filepath.Join(home, "terminal-only")
	empty := filepath.Join(home, "empty")
	noProviders := filepath.Join(home, "no-providers")
	testutil.WriteFile(t, filepath.Join(named, lockFile), lockBlock(awsSource, "5.0.0", ""))
	testutil.WriteFile(t, filepath.Join(empty, "README"), "x")
	testutil.WriteFile(t, filepath.Join(noProviders, lockFile), lockHeader)

	rows := run(t, roster(map[string]string{"alice": home}), onPath(named, empty, noProviders))
	if got := providers(rows); len(got) != 1 || got[0] != awsSource+"@5.0.0 [] 0" {
		t.Errorf("providers = %v, want the named project's", got)
	}
	flagged := map[string]bool{}
	for _, r := range rows {
		if r["warning"] == "" {
			continue
		}
		flagged[r["project_path"]] = true
		// Checked against the words themselves, not the catalogue that produced them.
		if r["warning"] != warnSentences[projectscan.WarnNamedPathNoRows] ||
			!strings.Contains(r["warning"], "no .terraform.lock.hcl") ||
			!strings.Contains(r["warning"], "lists no providers") {
			t.Errorf("warning for %q = %q, want project_path_without_rows naming a missing lock "+
				"file and one that lists no providers", r["project_path"], r["warning"])
		}
	}
	if len(flagged) != 2 || !flagged[empty] || !flagged[noProviders] {
		t.Errorf("warnings for %v, want one each for %q and %q", flagged, empty, noProviders)
	}
}

// TestTheRowCapIsReported: past the row cap a user's remaining providers are cut, the project
// it stops in keeps what fits and is marked incomplete, and the next user is told.
func TestTheRowCapIsReported(t *testing.T) {
	aliceHome, _ := projectWithLock(t, lockBlock(awsSource, "5.0.0", "")+
		lockBlock("registry.terraform.io/hashicorp/random", "3.0.0", ""))
	bobHome, _ := projectWithLock(t, lockBlock(awsSource, "5.0.0", ""))
	found := scanner.DiscoverWithin(context.Background(),
		roster(map[string]string{"alice": aliceHome, "bob": bobHome}), nil, nil,
		projectscan.Limits{Rows: 1, Bytes: maxOutputBytes})
	var rows []map[string]string
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	if got := providers(rows); len(got) != 1 {
		t.Errorf("providers = %v, want one", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 2 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnRowLimitPreHome]) ||
		!strings.HasPrefix(got[1], warnSentences[projectscan.WarnRowLimitInHome]) {
		t.Errorf("warnings = %v, want row_limit_reached_during_home and _before_home", got)
	}
	for _, r := range rows {
		if r["provider_source"] != "" && r["scan_complete"] != "0" {
			t.Errorf("a row kept from the project the cap stopped in is complete: %v", r)
		}
	}
}

// TestTheByteCapMeasuresThePublishedRow: the estimate is at least the encoded row, including
// the hashes, and a cap below one row keeps none.
func TestTheByteCapMeasuresThePublishedRow(t *testing.T) {
	home, _ := projectWithLock(t, lockBlock(awsSource, "5.0.0", "~> 5.0", zipHash, dirHash, otherZipHash))
	account := fsscan.UserHome{Name: "alice", UID: wantUID, ID: ownerID(), Path: home}
	unlimited := scanner.DiscoverWithin(context.Background(), roster(map[string]string{"alice": home}), nil, nil,
		projectscan.Limits{Rows: maxRows, Bytes: maxOutputBytes})
	if len(unlimited) != 1 {
		t.Fatalf("rows = %+v, want one", unlimited)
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
		projectscan.Limits{Rows: maxRows, Bytes: size - 1})
	var rows []map[string]string
	for _, r := range found {
		rows = append(rows, publish(r))
	}
	got := warnings(rows)
	if len(providers(rows)) != 0 || len(got) != 1 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnOutputSizeInHome]) {
		t.Errorf("rows = %v, want no provider and one output_size_reached_during_home", rows)
	}
}

// TestProjectsStoredElsewhereAreCounted: a project in a cloud provider's folder, one a network
// filesystem hosts and one whose lock file's content is not on this disk are counted and not
// read. The local project is listed and stays complete.
func TestProjectsStoredElsewhereAreCounted(t *testing.T) {
	home := filepath.Join(t.TempDir(), "alice")
	local := filepath.Join(home, "local")
	cloudFolder := filepath.Join(home, "cloud")
	network := filepath.Join(home, "network")
	evicted := filepath.Join(home, "evicted")
	for _, project := range []string{local, cloudFolder, network, evicted} {
		testutil.WriteFile(t, filepath.Join(project, lockFile), lockBlock(awsSource, "5.0.0", ""))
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
	if got := providers(rows); len(got) != 1 {
		t.Errorf("providers = %v, want only the local project's", got)
	}
	got := warnings(rows)
	sort.Strings(got)
	if len(got) != 2 || !strings.HasPrefix(got[0], warnSentences[projectscan.WarnProjectOnNetworkFS]) ||
		!strings.Contains(got[0], "count=1") || !strings.HasPrefix(got[1], warnSentences[projectscan.WarnProjectInCloudStorage]) ||
		!strings.Contains(got[1], "count=2") {
		t.Errorf("warnings = %v, want one network row with count=1 and one cloud row with count=2", got)
	}
	for _, r := range rows {
		if r["provider_source"] != "" && r["scan_complete"] != "1" {
			t.Errorf("a descriptive count marked the local project incomplete: %v", r)
		}
	}
}

// TestACancelledQueryAfterTheRosterReportsEachAccount: a query cancelled after the roster is
// read reports each account with a cancelled_before_home row with its uid.
func TestACancelledQueryAfterTheRosterReportsEachAccount(t *testing.T) {
	home, _ := projectWithLock(t, lockBlock(awsSource, "5.0.0", ""))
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
	home, _ := projectWithLock(t, lockBlock(awsSource, "5.0.0", ""))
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
	for _, column := range TerraformProvidersColumns() {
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

// TestEveryWarningHasASentence: every code in the catalog renders as its sentence, so none can
// reach the warning column as the unclassified fallback, and every code this table reports is
// in it.
func TestEveryWarningHasASentence(t *testing.T) {
	for code, sentence := range warnSentences {
		if sentence == "" || !strings.HasPrefix(projectscan.Warning{Code: code}.Render(warnSentences), sentence) {
			t.Errorf("%s does not render as its sentence", code)
		}
	}
	for _, code := range []warnCode{warnLockMalformed, warnEntriesTruncated, warnEntriesDropped,
		warnEntriesNonASCII, warnValuesDropped, projectscan.WarnSourceUnreadable, projectscan.WarnSourceLinkRefused,
		projectscan.WarnSourceTooLarge, projectscan.WarnProjectRefused, projectscan.WarnSourceUserspaceFS} {
		if warnSentences[code] == "" {
			t.Errorf("%s has no sentence", code)
		}
	}
	for code, sentence := range warnSentences {
		if strings.ContainsAny(sentence, "{}") || strings.Contains(sentence, "module") ||
			strings.Contains(sentence, "go.mod") {
			t.Errorf("%s speaks of another table: %q", code, sentence)
		}
	}
}

// TestPublicationRules covers each column rule that publish applies.
func TestPublicationRules(t *testing.T) {
	r := publish(row{UserID: "not-an-id", Entry: lockEntry{
		Source: "hashicorp/aws", Version: "v1", Constraints: "latest", Hashes: []string{"zh:short", dirHash}}})
	for _, column := range []string{"user_id", "provider_source", "registry", "namespace", "provider_name",
		"version", "constraints"} {
		if r[column] != "" {
			t.Errorf("%s = %q, a value outside its form was reported", column, r[column])
		}
	}
	if r["hash_count"] != "1" || r["hashes"] != dirHash {
		t.Errorf("hash_count %q hashes %q, want only the well-formed hash", r["hash_count"], r["hashes"])
	}
	finding := projectscan.Warning{Code: projectscan.WarnSourceUnreadable}
	rendered := finding.Render(warnSentences)
	if got := publish(row{SourceFile: lockFile, Warning: finding})["warning"]; got != lockFile+": "+rendered {
		t.Errorf("a finding about the lock file = %q, want the file prefix", got)
	}
	if got := publish(row{SourceFile: "../x", Warning: finding})["warning"]; got != rendered {
		t.Errorf("a file name outside the closed set was reported as a prefix: %q", got)
	}
	if got := publish(row{SourceFile: lockFile})["warning"]; got != "" {
		t.Errorf("a provider row with a file name got a warning: %q", got)
	}
	home := filepath.Join(t.TempDir(), "alice")
	if got := publish(row{Home: home, ProjectPath: filepath.Join(home, "repo --token=opaque")})["project_path"]; got !=
		filepath.Join(home, "repo --token=[REDACTED]") {
		t.Errorf("project_path = %q, want the credential assignment redacted", got)
	}
	if got := publish(row{Home: home, ProjectPath: filepath.Join(filepath.Dir(home), "bob", "x")})["project_path"]; got != "" {
		t.Errorf("a project outside the home was reported as %q", got)
	}
}
