package projectscan

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"testing"

	"github.com/macadmins/osquery-extension/pkg/devclients"
	"github.com/macadmins/osquery-extension/pkg/fsscan"
	"github.com/macadmins/osquery-extension/pkg/testutil"
	"github.com/macadmins/osquery-extension/pkg/utils"
)

// testEntry is one line of the fixture file.
type testEntry struct{ Name string }

func (entry testEntry) Listed() bool { return entry.Name != "" }

const fixtureFile = "marker.txt"

var fixtureSentences = Catalogue(Vocabulary{Row: "line row", Rows: "line rows", Items: "lines",
	File: "marker file", Files: "marker files", Sources: fixtureFile, Unread: "its marker file was not read"}, nil)

// fixtureScanner lists one row per non-empty line of marker.txt, and reports a finding for a line
// named "bad" without listing it.
func fixtureScanner() Scanner[testEntry, struct{}, []string] {
	return Scanner[testEntry, struct{}, []string]{
		Files:          []string{fixtureFile},
		MaxFileSize:    1 << 10,
		MaxRows:        100,
		MaxOutputBytes: 1 << 20,
		Parse: func(_ string, data []byte) Parsed[[]string] {
			var parsed Parsed[[]string]
			for _, line := range strings.Fields(string(data)) {
				if line == "bad" {
					parsed.Findings = append(parsed.Findings, Warning{Code: "fixture_bad_line"})
					continue
				}
				parsed.Value = append(parsed.Value, line)
			}
			return parsed
		},
		Build: func(_ devclients.Project, values [][]string) []Row[testEntry, struct{}] {
			var rows []Row[testEntry, struct{}]
			for _, name := range values[0] {
				rows = append(rows, Row[testEntry, struct{}]{Entry: testEntry{Name: name}})
			}
			return rows
		},
		Publish: func(r Row[testEntry, struct{}]) map[string]string {
			published := PublishBase(r, fixtureSentences, map[string]struct{}{fixtureFile: {}})
			published["name"] = r.Entry.Name
			return published
		},
	}
}

// fixtureRoster answers the users query with one login account per home. Every account is the
// account running the test, because the files under its home belong to that account and the owner
// check refuses them for any other identity.
func fixtureRoster(homes map[string]string) utils.OsqueryClienter {
	names := make([]string, 0, len(homes))
	for name := range homes {
		names = append(names, name)
	}
	sort.Strings(names)
	var rows []map[string]string
	uid, uuid := testutil.Account()
	for _, name := range names {
		rows = append(rows, map[string]string{"uid": uid, "uuid": uuid, "username": name,
			"directory": homes[name], "shell": "/bin/zsh"})
	}
	return &utils.MockOsqueryClienter{Data: map[string][]map[string]string{fsscan.UsersQuery: rows}}
}

// fixtureHome writes a home with one project recorded by Claude Code and returns both paths.
func fixtureHome(t *testing.T, marker string) (home, project string) {
	t.Helper()
	home = filepath.Join(t.TempDir(), "alice")
	project = filepath.Join(home, "svc")
	testutil.WriteFile(t, filepath.Join(project, fixtureFile), marker)
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"),
		`{"projects":{`+strconv.Quote(project)+`:{}}}`)
	return home, project
}

func rowWarnings(rows []Row[testEntry, struct{}]) []Code {
	var codes []Code
	for _, r := range rows {
		if !r.Warning.Empty() {
			codes = append(codes, r.Warning.Code)
		}
	}
	return codes
}

// TestScanListsARecordedProject: a recorded project's file is parsed and listed, complete, under
// the account that recorded it, and a finding marks the listing incomplete beside a row naming
// the file.
func TestScanListsARecordedProject(t *testing.T) {
	home, project := fixtureHome(t, "one two")
	found := fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 2 {
		t.Fatalf("rows = %+v, want two", found)
	}
	wantUID, _ := testutil.Account()
	for _, r := range found {
		if r.User != "alice" || r.UID != wantUID || r.ProjectPath != project || !r.ScanComplete {
			t.Errorf("row = %+v, want a complete row for alice in %s", r, project)
		}
	}

	home, _ = fixtureHome(t, "one bad")
	found = fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 2 || found[0].Entry.Name != "one" || !found[0].Warning.Empty() ||
		found[0].ScanComplete || found[1].SourceFile != fixtureFile ||
		found[1].Warning.Code != "fixture_bad_line" {
		t.Errorf("rows = %+v, want an incomplete row for one and a finding about %s", found,
			fixtureFile)
	}
}

// TestAnUnusableSourceWithoutFindingsIsReported: a parser that refuses one of a project's files
// without a finding still leaves that project's listing incomplete, with a source_unusable row
// naming the file, beside the rows its other file lists.
func TestAnUnusableSourceWithoutFindingsIsReported(t *testing.T) {
	const other = "other.txt"
	scan := fixtureScanner()
	scan.Files = []string{fixtureFile, other}
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		if file == other {
			return Parsed[[]string]{Unusable: true}
		}
		return parse(file, data)
	}
	home, project := fixtureHome(t, "one")
	testutil.WriteFile(t, filepath.Join(project, other), "unparseable")
	found := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, nil)
	if len(found) != 2 || found[0].Entry.Name != "one" || found[0].ScanComplete ||
		found[1].Warning.Code != WarnSourceUnusable || found[1].SourceFile != other {
		t.Errorf("rows = %+v, want an incomplete row for one and a %s finding about %s", found,
			WarnSourceUnusable, other)
	}
}

// TestARosterFailureNamesEachRequestedPath: when osquery cannot be reached for the roster, a
// query naming project paths gets the failure once for each path, with that path as
// project_path, so the constraint keeps it; a path redaction would change gets none.
func TestARosterFailureNamesEachRequestedPath(t *testing.T) {
	failing := &utils.MockOsqueryClienter{Err: errors.New("users table unavailable")}
	named, secret := "/Users/alice/svc", "/Users/alice/ghp_"+strings.Repeat("a1", 12)
	found := fixtureScanner().DiscoverAll(context.Background(), failing, nil,
		map[string]struct{}{named: {}, secret: {}})
	if len(found) != 1 || found[0].ProjectPath != named || !found[0].NamedPath ||
		found[0].Warning.Code != WarnRosterUnreachable {
		t.Errorf("rows = %+v, want one %s row for %s", found, WarnRosterUnreachable, named)
	}
	if found = fixtureScanner().DiscoverAll(context.Background(), failing, nil, nil); len(found) != 1 ||
		found[0].ProjectPath != "" || found[0].Warning.Code != WarnRosterUnreachable {
		t.Errorf("unconstrained rows = %+v, want one %s row with no project_path", found,
			WarnRosterUnreachable)
	}
}

// TestScanCapsRows: the row cap keeps the rows that fit, marks them incomplete, and reports the
// cap for the account it stopped in and before the account after it.
func TestScanCapsRows(t *testing.T) {
	aliceHome, _ := fixtureHome(t, "one two three")
	bobHome, _ := fixtureHome(t, "four")
	found := fixtureScanner().DiscoverWithin(context.Background(),
		fixtureRoster(map[string]string{"alice": aliceHome, "bob": bobHome}), nil, nil,
		Limits{Rows: 2, Bytes: 1 << 20})
	listed := 0
	for _, r := range found {
		if r.Entry.Listed() {
			listed++
			if r.ScanComplete || r.User != "alice" {
				t.Errorf("kept row %+v, want an incomplete row for alice", r)
			}
		}
	}
	codes := rowWarnings(found)
	if listed != 2 || len(codes) != 2 || codes[0] != WarnRowLimitInHome || codes[1] != WarnRowLimitPreHome {
		t.Errorf("listed %d, warnings %v, want 2 rows then %s and %s", listed, codes,
			WarnRowLimitInHome, WarnRowLimitPreHome)
	}
}

// TestRowBytesCountsTheBraces: an object with no columns is two bytes, and one with a single
// column has no comma.
func TestRowBytesCountsTheBraces(t *testing.T) {
	scan := fixtureScanner()
	scan.Publish = func(Row[testEntry, struct{}]) map[string]string { return map[string]string{} }
	if got := scan.RowBytes(Row[testEntry, struct{}]{}, fsscan.UserHome{}); got != 2 {
		t.Errorf("empty row = %d bytes, want 2 for {}", got)
	}
	scan.Publish = func(Row[testEntry, struct{}]) map[string]string { return map[string]string{"a": "b"} }
	if got := scan.RowBytes(Row[testEntry, struct{}]{}, fsscan.UserHome{}); got != len(`{"a":"b"}`) {
		t.Errorf("one-column row = %d bytes, want %d", got, len(`{"a":"b"}`))
	}
}

// TestKeptRowsAreMeasuredIncomplete: a row the byte cap keeps is measured as it is kept, marked
// incomplete, so a table whose incomplete form is longer cannot overrun the cap by a byte.
func TestKeptRowsAreMeasuredIncomplete(t *testing.T) {
	scan := fixtureScanner()
	scan.Publish = func(r Row[testEntry, struct{}]) map[string]string {
		complete := "false"
		if r.ScanComplete {
			complete = "true"
		}
		return map[string]string{"name": r.Entry.Name, "scan_complete": complete}
	}
	row := Row[testEntry, struct{}]{Entry: testEntry{Name: "one"}, ScanComplete: true}
	completeSize := scan.RowBytes(row, fsscan.UserHome{})
	kept, _, byBytes := scan.keepListedRows([]Row[testEntry, struct{}]{row},
		Limits{Rows: 10, Bytes: completeSize}, fsscan.UserHome{})
	if len(kept) != 0 || !byBytes {
		t.Errorf("kept %+v, byBytes %v, want the row refused: incomplete it is one byte over", kept, byBytes)
	}
}

// TestScanReportsANamedPathItReadNothingFor: a project_path the query names inside a home that has
// no row for it is reported under the path the query wrote.
func TestScanReportsANamedPathItReadNothingFor(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	empty := filepath.Join(home, "empty")
	testutil.WriteFile(t, filepath.Join(empty, "other.txt"), "x")
	found := fixtureScanner().DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}),
		nil, map[string]struct{}{empty: {}})
	if len(found) != 1 || found[0].Warning.Code != WarnNamedPathNoRows || found[0].ProjectPath != empty ||
		!found[0].NamedPath {
		t.Errorf("rows = %+v, want one %s row for %s", found, WarnNamedPathNoRows, empty)
	}
}

func TestWarningRender(t *testing.T) {
	w := Warning{Code: WarnWorkspaceListTruncated, Count: 3, Limit: 500, Line: 7,
		Class: fsscan.ClassTooLarge, Reason: fsscan.OmittedHomeMissing}
	want := fixtureSentences[WarnWorkspaceListTruncated] +
		" [count=3; limit=500; line=7; reason=" + string(fsscan.ClassTooLarge) + "; reason=home_missing]"
	if got := w.Render(fixtureSentences); got != want {
		t.Errorf("render = %q, want %q", got, want)
	}
	if got := (Warning{}).Render(fixtureSentences); got != "" {
		t.Errorf("empty warning rendered %q", got)
	}
	if got := (Warning{Code: "invented"}).Render(fixtureSentences); got != "unclassified finding (invented)" {
		t.Errorf("unknown code rendered %q", got)
	}
}

// TestCatalogueUsesTheTablesVocabulary: no placeholder survives, the table's own sentence for a
// code replaces the scan's, and every sentence renders as itself.
func TestCatalogueUsesTheTablesVocabulary(t *testing.T) {
	sentences := Catalogue(Vocabulary{Row: "provider row", Rows: "provider rows", Items: "providers",
		File: "lock file", Files: "lock files", Sources: ".terraform.lock.hcl",
		Unread: "its lock file was not read"},
		map[Code]string{WarnSourceTooLarge: "replaced"})
	if len(sentences) != len(sentenceTemplates) {
		t.Errorf("catalogue holds %d sentences, want %d", len(sentences), len(sentenceTemplates))
	}
	for code, sentence := range sentences {
		if sentence == "" || strings.ContainsAny(sentence, "{}") ||
			(Warning{Code: code}).Render(sentences) != sentence {
			t.Errorf("%s renders from %q", code, sentence)
		}
	}
	if sentences[WarnSourceTooLarge] != "replaced" ||
		!strings.Contains(sentences[WarnRowLimitInHome], "provider rows") ||
		!strings.Contains(sentences[WarnNamedPathNoRows], ".terraform.lock.hcl") {
		t.Errorf("vocabulary or override not applied: %q", sentences)
	}
}

// TestADiagnosticRowFromBuildIsIncomplete: a diagnostic row Build returns, with no Incomplete mark
// and no finding about its file, is reported incomplete, as every diagnostic row is.
func TestADiagnosticRowFromBuildIsIncomplete(t *testing.T) {
	home, _ := fixtureHome(t, "one")
	scan := fixtureScanner()
	build := scan.Build
	scan.Build = func(project devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		return append(build(project, values), Row[testEntry, struct{}]{SourceFile: fixtureFile,
			Warning: Warning{Code: "fixture_note"}})
	}
	found := scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if len(found) != 2 || !found[0].ScanComplete || found[1].Warning.Code != "fixture_note" ||
		found[1].ScanComplete {
		t.Errorf("rows = %+v, want a complete row for one and an incomplete diagnostic row", found)
	}
}

// TestNotedMarksAFileWithAFinding: Build sees a file the scan has a finding about, here one over
// MaxFileSize, through Noted, and an absent file stays the zero value.
func TestNotedMarksAFileWithAFinding(t *testing.T) {
	scan := fixtureScanner()
	scan.Noted = func(value []string) []string { return append(value, "noted") }
	var seen [][]string
	build := scan.Build
	scan.Build = func(project devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		seen = append(seen, values[0])
		return build(project, values)
	}
	home, project := fixtureHome(t, strings.Repeat("x", 2<<10))
	scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if err := os.Remove(filepath.Join(project, fixtureFile)); err != nil {
		t.Fatal(err)
	}
	scan.DiscoverAll(context.Background(), fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if len(seen) != 2 || !reflect.DeepEqual(seen[0], []string{"noted"}) || seen[1] != nil {
		t.Errorf("Build saw %q, want the oversized file noted and the absent one empty", seen)
	}
}

// TestHomeRowsFollowTheProjects: HomeRows' rows come after a home's project rows, labeled with the
// account, count against the row cap per directory, are not read for a project_path constraint
// that does not name their directory, and are not read once the projects reached a cap. A stop
// while HomeRows reads is reported.
func TestHomeRowsFollowTheProjects(t *testing.T) {
	home, project := fixtureHome(t, "one")
	cache := filepath.Join(home, ".cache")
	legacy := filepath.Join(home, ".legacy")
	scan := fixtureScanner()
	calls, wantedCache := 0, false
	var interrupt func()
	scan.HomeRows = func(scope HomeScope) []Row[testEntry, struct{}] {
		calls++
		var rows []Row[testEntry, struct{}]
		if wantedCache = scope.Wanted(cache); wantedCache && scope.Continue() {
			rows = append(rows,
				Row[testEntry, struct{}]{ProjectPath: cache, Entry: testEntry{Name: "cached"}, ScanComplete: true})
		}
		if interrupt != nil {
			interrupt()
		}
		if scope.Wanted(legacy) && scope.Continue() {
			rows = append(rows,
				Row[testEntry, struct{}]{ProjectPath: legacy, Entry: testEntry{Name: "old"}, ScanComplete: true})
		}
		return rows
	}
	roster := fixtureRoster(map[string]string{"alice": home})
	found := scan.DiscoverAll(context.Background(), roster, nil, nil)
	if len(found) != 3 || found[0].ProjectPath != project || found[1].Entry.Name != "cached" ||
		found[1].User != "alice" || found[1].Home != home || !found[1].ScanComplete {
		t.Errorf("rows = %+v, want the project's row, then the home rows for alice", found)
	}
	found = scan.DiscoverAll(context.Background(), roster, nil, map[string]struct{}{project: {}})
	if len(found) != 1 || found[0].ProjectPath != project || wantedCache {
		t.Errorf("project_path = the project: rows = %+v, cache wanted %v, want its row only and the cache unread",
			found, wantedCache)
	}
	found = scan.DiscoverAll(context.Background(), roster, nil, map[string]struct{}{cache: {}})
	if len(found) != 1 || found[0].ProjectPath != cache {
		t.Errorf("project_path = the cache: rows = %+v, want the cache row", found)
	}
	// Room for the project and the cache: the cache fits whole and stays complete.
	found = scan.DiscoverWithin(context.Background(), roster, nil, nil, Limits{Rows: 2, Bytes: 1 << 20})
	if codes := rowWarnings(found); len(found) != 3 || !found[1].ScanComplete ||
		!reflect.DeepEqual(codes, []Code{WarnRowLimitInHome}) {
		t.Errorf("a row cap of 2: rows = %+v, want two listed, the cache complete, and %s", found,
			WarnRowLimitInHome)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interrupt = cancel
	found = scan.DiscoverAll(ctx, roster, nil, nil)
	interrupt = nil
	if codes := rowWarnings(found); len(found) != 3 || found[1].Entry.Name != "cached" ||
		!reflect.DeepEqual(codes, []Code{WarnCancelledInHome}) {
		t.Errorf("cancelled between reads: rows = %+v, want the cache row and %s, not the legacy row",
			found, WarnCancelledInHome)
	}
	// Cancelled after the project with only the project named: nothing in the home is read, so
	// no stop is reported.
	expired, cancelExpired := context.WithCancel(context.Background())
	build := scan.Build
	scan.Build = func(project devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		cancelExpired()
		return build(project, values)
	}
	found = scan.DiscoverAll(expired, roster, nil, map[string]struct{}{project: {}})
	scan.Build = build
	if codes := rowWarnings(found); len(found) != 1 || len(codes) != 0 {
		t.Errorf("project only, cancelled after it: rows = %+v, want the project's row and no warning", found)
	}
	calls = 0
	twoLines, _ := fixtureHome(t, "one two")
	scan.DiscoverWithin(context.Background(), fixtureRoster(map[string]string{"alice": twoLines}), nil,
		nil, Limits{Rows: 1, Bytes: 1 << 20})
	if calls != 0 {
		t.Errorf("HomeRows called %d times after the projects reached the cap, want none", calls)
	}
}

// TestAFileLeftUnreadByAStopIsNoted: a file the scan stops before reading reaches Build through
// Noted, as a file with a finding does, so Build does not take it for an absent one.
func TestAFileLeftUnreadByAStopIsNoted(t *testing.T) {
	home, project := fixtureHome(t, "one")
	testutil.WriteFile(t, filepath.Join(project, "second.txt"), "two")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scan := fixtureScanner()
	scan.Files = []string{fixtureFile, "second.txt"}
	parse := scan.Parse
	scan.Parse = func(file string, data []byte) Parsed[[]string] {
		cancel()
		return parse(file, data)
	}
	scan.Noted = func([]string) []string { return []string{"noted"} }
	var seen [][]string
	scan.Build = func(_ devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		seen = values
		return nil
	}
	scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if !reflect.DeepEqual(seen, [][]string{{"one"}, {"noted"}}) {
		t.Errorf("values = %q, want the first file read and the second noted", seen)
	}
}

// TestAStopBeforeTheFirstFileMarksTheProjectIncomplete: a cancellation during the project's own
// probe stops the scan before its first file, and any row Build makes from the noted inputs is
// incomplete.
func TestAStopBeforeTheFirstFileMarksTheProjectIncomplete(t *testing.T) {
	root := t.TempDir()
	home := filepath.Join(root, "alice")
	project := filepath.Join(home, "web")
	testutil.WriteFile(t, filepath.Join(project, fixtureFile), "x")
	testutil.WriteFile(t, filepath.Join(home, ".claude.json"), `{"projects":{`+strconv.Quote(project)+`:{}}}`)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	scan := fixtureScanner()
	scan.Noted = func(value []string) []string { return append(value, "noted") }
	scan.Seams = func() Seams {
		seams := DefaultSeams()
		seams.ProbeProject = func(base, rel string) error {
			if rel == "web" {
				cancel()
			}
			return fsscan.ProbeProjectDir(base, rel)
		}
		return seams
	}
	rows := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	listed := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			listed++
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop before any file was read", r)
			}
		}
	}
	if listed == 0 {
		t.Errorf("rows = %+v, want Build's rows from the noted inputs", rows)
	}
}

// TestASourceDirectoryIsProbedBeforeItsFilesAreRead: a directory below the project root is probed
// once however many files it contains. One whose probe fails is not opened, and each file below it
// is a finding, or, with no CompletePerSource, a project stored with a cloud provider. A stop
// during the probe, which can stall on a mount, leaves the files below it unread.
func TestASourceDirectoryIsProbedBeforeItsFilesAreRead(t *testing.T) {
	const nested, deeper = "sub/first.txt", "sub/deep/second.txt"
	file := filepath.Join(t.TempDir(), "file")
	testutil.WriteFile(t, file, "")
	notDirectory := fsscan.ProbeProjectDir(filepath.Dir(file), "file")
	if !fsscan.IsNotDirectory(notDirectory) {
		t.Fatalf("probing a regular file: %v, want not a directory", notDirectory)
	}
	for name, testCase := range map[string]struct {
		probe  error
		cancel bool
		read   []string
		want   []Warning
	}{
		"local": {read: []string{fixtureFile, nested, deeper}},
		"network": {probe: fsscan.ErrNetworkFilesystem, read: []string{fixtureFile},
			want: []Warning{{Code: WarnSourceDirElsewhere, Class: fsscan.ClassNetworkFilesystem},
				{Code: WarnSourceDirElsewhere, Class: fsscan.ClassNetworkFilesystem}}},
		"denied": {probe: os.ErrPermission, read: []string{fixtureFile},
			want: []Warning{{Code: WarnSourceUnreadable, Class: fsscan.ClassDenied},
				{Code: WarnSourceUnreadable, Class: fsscan.ClassDenied}}},
		"cloud": {probe: fsscan.ErrCloudPlaceholder, read: []string{fixtureFile},
			want: []Warning{{Code: WarnProjectInCloudStorage, Count: 1}}},
		"stopped": {cancel: true, read: []string{fixtureFile}, want: []Warning{{Code: WarnCancelledInHome}}},
		// The files are there, so a read after either answer would show in read.
		"absent":          {probe: fs.ErrNotExist, read: []string{fixtureFile}},
		"not a directory": {probe: notDirectory, read: []string{fixtureFile}},
	} {
		t.Run(name, func(t *testing.T) {
			home, project := fixtureHome(t, "root")
			testutil.WriteFile(t, filepath.Join(project, nested), "one")
			testutil.WriteFile(t, filepath.Join(project, deeper), "two")
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			scan := fixtureScanner()
			scan.Files = []string{fixtureFile, nested, deeper}
			parse := scan.Parse
			var read []string
			scan.Parse = func(file string, data []byte) Parsed[[]string] {
				read = append(read, file)
				return parse(file, data)
			}
			probes := map[string]int{}
			scan.Seams = func() Seams {
				seams := DefaultSeams()
				seams.ProbeProject = func(base, rel string) error {
					probes[rel]++
					if rel != filepath.Join("svc", "sub") {
						return fsscan.ProbeProjectDir(base, rel)
					}
					if testCase.cancel {
						cancel()
					}
					return testCase.probe
				}
				return seams
			}
			rows := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
			var got []Warning
			for _, r := range rows {
				if !r.Warning.Empty() {
					got = append(got, r.Warning)
				}
			}
			if !reflect.DeepEqual(read, testCase.read) || !reflect.DeepEqual(got, testCase.want) {
				t.Errorf("read %v with warnings %+v, want %v with %+v", read, got, testCase.read, testCase.want)
			}
			if probes[filepath.Join("svc", "sub")] != 1 {
				t.Errorf("probes = %v, want one of sub", probes)
			}
		})
	}
}

// TestAStopBelowAnUnreadDirectoryIsReported: the budget is checked before each file, one below a
// directory already found on other storage included. A stop during the probe that found it leaves
// that finding on the first file, and the stop marks every row of the project incomplete.
func TestAStopBelowAnUnreadDirectoryIsReported(t *testing.T) {
	home, _ := fixtureHome(t, "root")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	scan := fixtureScanner()
	scan.CompletePerSource = true
	scan.Files = []string{fixtureFile, "sub/first.txt", "sub/second.txt"}
	build := scan.Build
	scan.Build = func(project devclients.Project, values [][]string) []Row[testEntry, struct{}] {
		rows := build(project, values)
		for index := range rows {
			rows[index].SourceFile = fixtureFile
		}
		return rows
	}
	scan.Seams = func() Seams {
		seams := DefaultSeams()
		seams.ProbeProject = func(base, rel string) error {
			if rel == filepath.Join("svc", "sub") {
				cancel()
				return fsscan.ErrNetworkFilesystem
			}
			return fsscan.ProbeProjectDir(base, rel)
		}
		return seams
	}
	rows := scan.DiscoverAll(ctx, fixtureRoster(map[string]string{"alice": home}), nil, nil)
	if got := rowWarnings(rows); !reflect.DeepEqual(got, []Code{WarnCancelledInHome, WarnSourceDirElsewhere}) {
		t.Errorf("warnings = %v, want the stop and one finding about the first file", got)
	}
	listed := 0
	for _, r := range rows {
		if r.Entry.Listed() {
			listed++
			if r.ScanComplete {
				t.Errorf("row %+v is complete after a stop", r)
			}
		}
	}
	if listed != 1 {
		t.Errorf("rows = %+v, want the root file's row", rows)
	}
}
